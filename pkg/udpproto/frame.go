package udpproto

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/zsancc/mirai/pkg/protocol"
)

const (
	FramePadding           uint8 = 0x00
	FrameAck               uint8 = 0x01 // 多区间 SACK 确认
	FrameStreamOpen        uint8 = 0x02 // 新建代理 TCP 流（携带目标地址与初始接收窗口）
	FrameStreamData        uint8 = 0x03 // 代理流数据切片
	FrameStreamDataFin     uint8 = 0x04 // 代理流数据切片并携带 FIN
	FrameStreamFin         uint8 = 0x05 // 代理流半关闭（无附带数据）
	FrameStreamReset       uint8 = 0x06 // 代理流异常复位
	FrameStreamWindow      uint8 = 0x07 // 单流接收窗口上限更新
	FrameConnWindow        uint8 = 0x08 // 会话总接收窗口上限更新
	FrameDatagram          uint8 = 0x09 // 原生不可靠 UDP Datagram 代理通道（0 ARQ / 0 HOL）
	FramePing              uint8 = 0x0A // 保活/探测（适配 60s NAT 老化）
	FrameMigrate           uint8 = 0x0B // 客户端源端口迁移请求
	FrameMigrateAck        uint8 = 0x0C // 服务端源端口迁移确认
	FrameClose             uint8 = 0x0D // 优雅关闭会话
	FrameStreamStopSending uint8 = 0x0E // 请求对端立即停止发送该流数据（QUIC RFC 9000 STOP_SENDING 语义，防中途关流泄漏）

	MaxAckRanges = 192
)

var (
	ErrTruncatedFrame = errors.New("mirai/udpproto: truncated frame")
	ErrUnknownFrame   = errors.New("mirai/udpproto: unknown frame type")
)

// AckRange 表示一个闭区间 [Start, End] 已收到的单调递增 Packet Number。
type AckRange struct {
	Start uint64
	End   uint64
}

// AckFrame 承载多区间 SACK、接收端处理延迟（微秒）及可选实测交付速率估计。
type AckFrame struct {
	LargestAcked uint64
	AckDelayUs   uint64
	Ranges       []AckRange // 降序排列，Ranges[0].End == LargestAcked
}

// StreamOpenFrame 在单条 UDP 会话内打开一个独立代理 TCP 流。
type StreamOpenFrame struct {
	StreamID   uint64
	Target     protocol.Address
	InitWindow uint64
}

// StreamDataFrame 承载某条逻辑流指定偏移量的数据（可合并 FIN）。
type StreamDataFrame struct {
	StreamID uint64
	Offset   uint64
	Fin      bool
	Data     []byte
}

// StreamFinFrame 表示某条流在 FinalOffset 处结束写入。
type StreamFinFrame struct {
	StreamID    uint64
	FinalOffset uint64
}

// StreamResetFrame 立即异常终止某条流。
type StreamResetFrame struct {
	StreamID uint64
	ErrCode  uint64
}

// StreamStopSendingFrame 通知对端本端已不再读取该流，请立即中止下行发送并释放上游资源（不影响我方写队列排空）。
type StreamStopSendingFrame struct {
	StreamID uint64
	ErrCode  uint64
}

// StreamWindowFrame 通知对端某条流的最新允许最大字节偏移量。
type StreamWindowFrame struct {
	StreamID  uint64
	MaxOffset uint64
}

// ConnWindowFrame 通知对端整个会话的最新允许最大累计数据字节数。
type ConnWindowFrame struct {
	MaxData uint64
}

// DatagramFrame 承载原生不可靠代理 UDP 数据报（游戏/DNS/语音/QUIC 零队头阻塞透传）。
type DatagramFrame struct {
	FlowID uint64
	Addr   protocol.Address
	Data   []byte
}

// MigrateFrame / MigrateAckFrame 用于客户端源端口主动轮转与无感迁移确认。
type MigrateFrame struct {
	Seq uint64
}

// CloseFrame 携带错误码优雅关闭会话。
type CloseFrame struct {
	ErrCode uint64
}

// AppendAckFrame 将多区间 SACK 编码追加到 dst。
// 编码格式：type(1) | largest(uvarint) | delayUs(uvarint) | firstRangeLen(uvarint) | extraCount(uvarint) | [gap, len]...
// 其中 firstRangeLen = Ranges[0].End - Ranges[0].Start；
// 后续每个区间的 gap = prev.Start - cur.End - 2（因为区间互不相邻至少间隔 1 个丢包），len = cur.End - cur.Start。
func AppendAckFrame(dst []byte, f AckFrame) []byte {
	if len(f.Ranges) == 0 {
		return dst
	}
	maxCnt := len(f.Ranges)
	if maxCnt > MaxAckRanges {
		maxCnt = MaxAckRanges
	}
	// 先计算合法互不相邻区间数量，确保声明的 extraCount 与实际编码数量严格一致
	first := f.Ranges[0]
	validCnt := 1
	prevStart := first.Start
	for i := 1; i < maxCnt; i++ {
		r := f.Ranges[i]
		if r.End+2 > prevStart {
			break
		}
		validCnt++
		prevStart = r.Start
	}

	dst = append(dst, FrameAck)
	dst = binary.AppendUvarint(dst, first.End)
	dst = binary.AppendUvarint(dst, f.AckDelayUs)
	dst = binary.AppendUvarint(dst, first.End-first.Start)
	dst = binary.AppendUvarint(dst, uint64(validCnt-1))
	prevStart = first.Start
	for i := 1; i < validCnt; i++ {
		r := f.Ranges[i]
		gap := prevStart - r.End - 2
		rlen := r.End - r.Start
		dst = binary.AppendUvarint(dst, gap)
		dst = binary.AppendUvarint(dst, rlen)
		prevStart = r.Start
	}
	return dst
}

// ParseAckFrame 从 b（不含类型字节）解析 AckFrame，返回解析结果与消耗字节数。
func ParseAckFrame(b []byte) (AckFrame, int, error) {
	return ParseAckFrameInto(b, nil)
}

// ParseAckFrameInto 将 AckFrame 的 SACK 区间零堆分配写入调用方复用切片 dst。
func ParseAckFrameInto(b []byte, dst []AckRange) (AckFrame, int, error) {
	var f AckFrame
	off := 0
	largest, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	delayUs, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	firstLen, n := binary.Uvarint(b[off:])
	if n <= 0 || firstLen > largest {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	extraCnt, n := binary.Uvarint(b[off:])
	if n <= 0 || extraCnt > MaxAckRanges {
		return f, 0, ErrTruncatedFrame
	}
	off += n

	need := 1 + int(extraCnt)
	if cap(dst) < need {
		dst = make([]AckRange, 0, need)
	} else {
		dst = dst[:0]
	}

	f.LargestAcked = largest
	f.AckDelayUs = delayUs
	curStart := largest - firstLen
	dst = append(dst, AckRange{Start: curStart, End: largest})

	for i := uint64(0); i < extraCnt; i++ {
		gap, n1 := binary.Uvarint(b[off:])
		if n1 <= 0 {
			return f, 0, ErrTruncatedFrame
		}
		off += n1
		rlen, n2 := binary.Uvarint(b[off:])
		if n2 <= 0 {
			return f, 0, ErrTruncatedFrame
		}
		off += n2
		if curStart < gap+2 {
			return f, 0, ErrTruncatedFrame
		}
		end := curStart - gap - 2
		if rlen > end {
			return f, 0, ErrTruncatedFrame
		}
		start := end - rlen
		dst = append(dst, AckRange{Start: start, End: end})
		curStart = start
	}
	f.Ranges = dst
	return f, off, nil
}

func AppendStreamOpenFrame(dst []byte, f StreamOpenFrame) ([]byte, error) {
	dst = append(dst, FrameStreamOpen)
	dst = binary.AppendUvarint(dst, f.StreamID)
	var err error
	dst, err = f.Target.AppendTo(dst)
	if err != nil {
		return nil, err
	}
	dst = binary.AppendUvarint(dst, f.InitWindow)
	return dst, nil
}

func ParseStreamOpenFrame(b []byte) (StreamOpenFrame, int, error) {
	var f StreamOpenFrame
	off := 0
	sid, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	addr, consumed, err := protocol.UnmarshalAddress(b[off:])
	if err != nil {
		return f, 0, err
	}
	off += consumed
	initWin, n := binary.Uvarint(b[off:])
	if n <= 0 || initWin == 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	f.StreamID = sid
	f.Target = addr
	f.InitWindow = initWin
	return f, off, nil
}

func AppendStreamDataFrame(dst []byte, f StreamDataFrame) []byte {
	if f.Fin {
		dst = append(dst, FrameStreamDataFin)
	} else {
		dst = append(dst, FrameStreamData)
	}
	dst = binary.AppendUvarint(dst, f.StreamID)
	dst = binary.AppendUvarint(dst, f.Offset)
	dst = binary.AppendUvarint(dst, uint64(len(f.Data)))
	dst = append(dst, f.Data...)
	return dst
}

func uvarintLen(x uint64) int {
	n := 1
	for x >= 0x80 {
		x >>= 7
		n++
	}
	return n
}

// StreamDataHeaderLen 返回编码 StreamDataFrame 头部所需字节数，供发包凑满 MTU 精算。
func StreamDataHeaderLen(streamID, offset uint64, dataLen int) int {
	return 1 + uvarintLen(streamID) + uvarintLen(offset) + uvarintLen(uint64(dataLen))
}

func ParseStreamDataFrame(b []byte, fin bool) (StreamDataFrame, int, error) {
	var f StreamDataFrame
	f.Fin = fin
	off := 0
	sid, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	so, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	dlen, n := binary.Uvarint(b[off:])
	if n <= 0 || off+int(dlen) > len(b) || dlen > 65535 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	f.StreamID = sid
	f.Offset = so
	f.Data = b[off : off+int(dlen)]
	off += int(dlen)
	return f, off, nil
}

func AppendStreamFinFrame(dst []byte, f StreamFinFrame) []byte {
	dst = append(dst, FrameStreamFin)
	dst = binary.AppendUvarint(dst, f.StreamID)
	dst = binary.AppendUvarint(dst, f.FinalOffset)
	return dst
}

func ParseStreamFinFrame(b []byte) (StreamFinFrame, int, error) {
	var f StreamFinFrame
	off := 0
	sid, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	fo, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	f.StreamID = sid
	f.FinalOffset = fo
	return f, off, nil
}

func AppendStreamResetFrame(dst []byte, f StreamResetFrame) []byte {
	dst = append(dst, FrameStreamReset)
	dst = binary.AppendUvarint(dst, f.StreamID)
	dst = binary.AppendUvarint(dst, f.ErrCode)
	return dst
}

func ParseStreamResetFrame(b []byte) (StreamResetFrame, int, error) {
	var f StreamResetFrame
	off := 0
	sid, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	ec, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	f.StreamID = sid
	f.ErrCode = ec
	return f, off, nil
}

func AppendStreamWindowFrame(dst []byte, f StreamWindowFrame) []byte {
	dst = append(dst, FrameStreamWindow)
	dst = binary.AppendUvarint(dst, f.StreamID)
	dst = binary.AppendUvarint(dst, f.MaxOffset)
	return dst
}

func ParseStreamWindowFrame(b []byte) (StreamWindowFrame, int, error) {
	var f StreamWindowFrame
	off := 0
	sid, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	mo, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	f.StreamID = sid
	f.MaxOffset = mo
	return f, off, nil
}

func AppendConnWindowFrame(dst []byte, f ConnWindowFrame) []byte {
	dst = append(dst, FrameConnWindow)
	dst = binary.AppendUvarint(dst, f.MaxData)
	return dst
}

func ParseConnWindowFrame(b []byte) (ConnWindowFrame, int, error) {
	var f ConnWindowFrame
	md, n := binary.Uvarint(b)
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	f.MaxData = md
	return f, n, nil
}

// DatagramFrameLen 精确计算单条 DatagramFrame 编码后的字节总长（与 AppendDatagramFrame 严格一致，零分配）。
func DatagramFrameLen(flowID uint64, addr protocol.Address, dataLen int) (int, error) {
	if dataLen < 0 || dataLen > 65535 {
		return 0, ErrDatagramTooLarge
	}
	addrLen, err := addr.EncodedLen()
	if err != nil {
		return 0, err
	}
	return 1 + uvarintLen(flowID) + addrLen + uvarintLen(uint64(dataLen)) + dataLen, nil
}

func AppendDatagramFrame(dst []byte, f DatagramFrame) ([]byte, error) {
	dst = append(dst, FrameDatagram)
	dst = binary.AppendUvarint(dst, f.FlowID)
	var err error
	dst, err = f.Addr.AppendTo(dst)
	if err != nil {
		return nil, err
	}
	dst = binary.AppendUvarint(dst, uint64(len(f.Data)))
	dst = append(dst, f.Data...)
	return dst, nil
}

func ParseDatagramFrame(b []byte) (DatagramFrame, int, error) {
	var f DatagramFrame
	off := 0
	fid, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	addr, consumed, err := protocol.UnmarshalAddress(b[off:])
	if err != nil {
		return f, 0, err
	}
	off += consumed
	dlen, n := binary.Uvarint(b[off:])
	if n <= 0 || off+int(dlen) > len(b) || dlen > 65535 {
		return f, 0, ErrTruncatedFrame
	}
	off += n
	f.FlowID = fid
	f.Addr = addr
	f.Data = b[off : off+int(dlen)]
	off += int(dlen)
	return f, off, nil
}

func AppendPingFrame(dst []byte, token uint64) []byte {
	dst = append(dst, FramePing)
	return binary.AppendUvarint(dst, token)
}

func ParsePingFrame(b []byte) (uint64, int, error) {
	tok, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0, ErrTruncatedFrame
	}
	return tok, n, nil
}

func AppendMigrateFrame(dst []byte, ack bool, seq uint64) []byte {
	if ack {
		dst = append(dst, FrameMigrateAck)
	} else {
		dst = append(dst, FrameMigrate)
	}
	return binary.AppendUvarint(dst, seq)
}

func ParseMigrateFrame(b []byte) (uint64, int, error) {
	seq, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0, ErrTruncatedFrame
	}
	return seq, n, nil
}

func AppendCloseFrame(dst []byte, errCode uint64) []byte {
	dst = append(dst, FrameClose)
	return binary.AppendUvarint(dst, errCode)
}

func ParseCloseFrame(b []byte) (uint64, int, error) {
	ec, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0, ErrTruncatedFrame
	}
	return ec, n, nil
}

func AppendStreamStopSendingFrame(dst []byte, f StreamStopSendingFrame) []byte {
	dst = append(dst, FrameStreamStopSending)
	dst = binary.AppendUvarint(dst, f.StreamID)
	dst = binary.AppendUvarint(dst, f.ErrCode)
	return dst
}

func ParseStreamStopSendingFrame(b []byte) (StreamStopSendingFrame, int, error) {
	var f StreamStopSendingFrame
	sid, n1 := binary.Uvarint(b)
	if n1 <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	ec, n2 := binary.Uvarint(b[n1:])
	if n2 <= 0 {
		return f, 0, ErrTruncatedFrame
	}
	f.StreamID = sid
	f.ErrCode = ec
	return f, n1 + n2, nil
}

// FrameHandler 定义单次包解码回调，避免按帧分配切片。
type FrameHandler struct {
	OnAck               func(AckFrame)
	OnStreamOpen        func(StreamOpenFrame)
	OnStreamData        func(StreamDataFrame)
	OnStreamFin         func(StreamFinFrame)
	OnStreamReset       func(StreamResetFrame)
	OnStreamStopSending func(StreamStopSendingFrame)
	OnStreamWindow      func(StreamWindowFrame)
	OnConnWindow        func(ConnWindowFrame)
	OnDatagram          func(DatagramFrame)
	OnPing              func(uint64)
	OnMigrate           func(uint64)
	OnMigrateAck        func(uint64)
	OnClose             func(uint64)
}

// DecodeFrames 顺序解析单个 UDP 报文解密后的所有帧，并报告该包是否属于 ack-eliciting（需要触发 ACK）。
func DecodeFrames(payload []byte, h FrameHandler) (ackEliciting bool, err error) {
	return DecodeFramesInto(payload, h, nil)
}

// DecodeFramesInto 与 DecodeFrames 相同，但复用调用方的 ackScratch 解析 SACK 区间，彻底消除每 ACK 2.4KB 堆垃圾！
func DecodeFramesInto(payload []byte, h FrameHandler, ackScratch []AckRange) (ackEliciting bool, err error) {
	off := 0
	for off < len(payload) {
		ft := payload[off]
		off++
		switch ft {
		case FramePadding:
			continue
		case FrameAck:
			f, n, e := ParseAckFrameInto(payload[off:], ackScratch[:0])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			if h.OnAck != nil {
				h.OnAck(f)
			}
		case FrameStreamOpen:
			f, n, e := ParseStreamOpenFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			ackEliciting = true
			if h.OnStreamOpen != nil {
				h.OnStreamOpen(f)
			}
		case FrameStreamData, FrameStreamDataFin:
			f, n, e := ParseStreamDataFrame(payload[off:], ft == FrameStreamDataFin)
			if e != nil {
				return ackEliciting, e
			}
			off += n
			ackEliciting = true
			if h.OnStreamData != nil {
				h.OnStreamData(f)
			}
		case FrameStreamFin:
			f, n, e := ParseStreamFinFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			ackEliciting = true
			if h.OnStreamFin != nil {
				h.OnStreamFin(f)
			}
		case FrameStreamReset:
			f, n, e := ParseStreamResetFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			ackEliciting = true
			if h.OnStreamReset != nil {
				h.OnStreamReset(f)
			}
		case FrameStreamWindow:
			f, n, e := ParseStreamWindowFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			ackEliciting = true
			if h.OnStreamWindow != nil {
				h.OnStreamWindow(f)
			}
		case FrameConnWindow:
			f, n, e := ParseConnWindowFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			ackEliciting = true
			if h.OnConnWindow != nil {
				h.OnConnWindow(f)
			}
		case FrameDatagram:
			f, n, e := ParseDatagramFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			// RFC 9221：Datagram 零重传但必须触发 ACK，驱动发送端释放 inFlightBytes 并反馈 RTT/丢包/拥塞控制
			ackEliciting = true
			if h.OnDatagram != nil {
				h.OnDatagram(f)
			}
		case FramePing:
			tok, n, e := ParsePingFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			ackEliciting = true
			if h.OnPing != nil {
				h.OnPing(tok)
			}
		case FrameMigrate:
			seq, n, e := ParseMigrateFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			ackEliciting = true
			if h.OnMigrate != nil {
				h.OnMigrate(seq)
			}
		case FrameMigrateAck:
			seq, n, e := ParseMigrateFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			if h.OnMigrateAck != nil {
				h.OnMigrateAck(seq)
			}
		case FrameClose:
			ec, n, e := ParseCloseFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			if h.OnClose != nil {
				h.OnClose(ec)
			}
		case FrameStreamStopSending:
			f, n, e := ParseStreamStopSendingFrame(payload[off:])
			if e != nil {
				return ackEliciting, e
			}
			off += n
			ackEliciting = true
			if h.OnStreamStopSending != nil {
				h.OnStreamStopSending(f)
			}
		default:
			return ackEliciting, fmt.Errorf("%w: 0x%02x", ErrUnknownFrame, ft)
		}
	}
	return ackEliciting, nil
}
