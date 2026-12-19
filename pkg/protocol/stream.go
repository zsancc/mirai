package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/obfs"
)

const (
	FrameData        uint8 = 1
	FrameClose       uint8 = 2
	FrameKeepAlive   uint8 = 3
	FrameOpenTarget  uint8 = 4 // 惰性复用隧道开启新目标请求：[Address | 2B earlyLen | earlyData]，epoch 放 plainHdr[5]
	FrameStreamEnd   uint8 = 5 // 惰性复用隧道正常结束当前逻辑流（保留底层 TCP 回归空闲）
	FrameStreamReset uint8 = 6 // 惰性复用隧道客户端主动中断当前逻辑流（通知服务端关目标并保留热隧道！）

	HeaderSize      = 6
	FrameOverhead   = HeaderSize + mcrypto.TagSize // 6B 掩码帧头 + 16B 单次 AEAD Tag = 22B
	MaxFramePayload = 32 * 1024
	MaxDataPadLen   = 1024

	smallReadBufSize   = 4 * 1024
	bulkReadBufSize    = 256 * 1024
	poolBufCapacity    = HeaderSize + MaxFramePayload + mcrypto.TagSize + MaxDataPadLen
	writeBatchCapacity = 2 * poolBufCapacity
	prefetchQueueCap   = 32
	prefetchMinFrames  = 8 // 连续收到 >=8 帧 >=16KB (≈256KB) 才拉起大流异步预读，低流量/网页/AI 零协程零内存开销
)

var (
	ErrInvalidFrame = errors.New("mirai/protocol: invalid frame header")
	ErrStreamEnded  = errors.New("mirai/protocol: logical stream ended")
)

var (
	frameBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, poolBufCapacity)
			return &b
		},
	}
	smallReadBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, smallReadBufSize)
			return &b
		},
	}
	bulkReadBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, bulkReadBufSize)
			return &b
		},
	}
	writeBatchBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, writeBatchCapacity)
			return &b
		},
	}
)

type prefetchedFrame struct {
	data   []byte
	bufPtr *[]byte
	err    error
}

type bulkPrefetcher struct {
	ch       chan prefetchedFrame
	stopCh   chan struct{}
	doneCh   chan struct{}
	dlNotify chan struct{}
	stopOnce sync.Once
	epoch    uint8
}

func (p *bulkPrefetcher) stop() {
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
}

func (p *bulkPrefetcher) notifyDeadline() {
	select {
	case p.dlNotify <- struct{}{}:
	default:
	}
}

// StreamConn 实现基于 22B 精简帧头、按需分级池化读缓冲（空闲 0B / 小流 4KB / 大流 256KB + 按需异步预读）
// 与多帧合并写出的极速低内存加密 net.Conn。
type StreamConn struct {
	raw     net.Conn
	enc     *mcrypto.DirectionalCipher
	dec     *mcrypto.DirectionalCipher
	profile obfs.Profile

	totalBytes       atomic.Int64
	corrupted        atomic.Bool
	closed           atomic.Bool
	readDeadlineNano atomic.Int64 // 0 表示无读超时
	prefetchPtr      atomic.Pointer[bulkPrefetcher]

	rMu              sync.Mutex
	rBuf             []byte
	rBufPtr          *[]byte
	rBufBulk         bool
	rOff             int
	rEnd             int
	bulkStreak       uint8
	largeFrameStreak uint8
	unread           []byte
	unreadPool       *[]byte

	wMu              sync.Mutex
	writeFrameIndex  uint64
	bytesSinceSample uint64
	writeClosed      bool
	lastEpoch        uint8
}

func newStreamConn(raw net.Conn, leftover []byte, enc, dec *mcrypto.DirectionalCipher, profile obfs.Profile) *StreamConn {
	sc := &StreamConn{
		raw:     raw,
		enc:     enc,
		dec:     dec,
		profile: profile,
	}
	if len(leftover) > 0 {
		if len(leftover) <= smallReadBufSize {
			ptr := smallReadBufPool.Get().(*[]byte)
			buf := *ptr
			copy(buf, leftover)
			sc.rBuf = buf
			sc.rBufPtr = ptr
			sc.rBufBulk = false
			sc.rEnd = len(leftover)
		} else {
			ptr := bulkReadBufPool.Get().(*[]byte)
			buf := *ptr
			if len(leftover) > len(buf) {
				sc.rBuf = leftover
				sc.rEnd = len(leftover)
			} else {
				copy(buf, leftover)
				sc.rBuf = buf
				sc.rBufPtr = ptr
				sc.rBufBulk = true
				sc.rEnd = len(leftover)
			}
		}
	}
	return sc
}

// RawConn 返回底层原始 net.Conn（供服务端单 Socket 设置拥塞控制或采集 TCP_INFO）。
func (s *StreamConn) RawConn() net.Conn { return s.raw }

// TotalBytes 返回该底层连接累计传输的有效载荷总字节数（用于单连接寿命轮换，防超长超大流特征）。
func (s *StreamConn) TotalBytes() int64 { return s.totalBytes.Load() }

// Corrupted 返回底层帧边界是否因中途半帧打断而失步（失步的连接严禁归还复用池）。
func (s *StreamConn) Corrupted() bool { return s.corrupted.Load() }

// SetEpoch 设置最近使用的复用逻辑流代次（1..255）。
func (s *StreamConn) SetEpoch(epoch uint8) {
	s.wMu.Lock()
	s.lastEpoch = epoch
	s.wMu.Unlock()
}

// AllocEpoch 分配下一个非零单调复用代次（1..255 循环，占用已有的 1B 帧头字段，零线缆额外开销）。
func (s *StreamConn) AllocEpoch() uint8 {
	s.wMu.Lock()
	next := s.lastEpoch + 1
	if next == 0 {
		next = 1
	}
	s.lastEpoch = next
	s.wMu.Unlock()
	return next
}

// ReleaseIdleReadBuf 在连接空闲（回池或服务端等待下一请求）时立刻把未占用的读缓冲归还 sync.Pool，实现空闲连接 0 读缓冲占用！
func (s *StreamConn) ReleaseIdleReadBuf() {
	if s.prefetchPtr.Load() != nil {
		return
	}
	s.rMu.Lock()
	if s.prefetchPtr.Load() == nil {
		s.releaseIdleReadBufLocked()
	}
	s.rMu.Unlock()
}

func (s *StreamConn) releaseRawReadBufOnly() {
	if s.rBuf != nil && s.rOff == s.rEnd {
		if s.rBufPtr != nil {
			if s.rBufBulk {
				bulkReadBufPool.Put(s.rBufPtr)
			} else {
				smallReadBufPool.Put(s.rBufPtr)
			}
			s.rBufPtr = nil
		}
		s.rBuf = nil
		s.rBufBulk = false
		s.rOff = 0
		s.rEnd = 0
	}
}

func (s *StreamConn) releaseIdleReadBufLocked() {
	s.releaseRawReadBufOnly()
	if len(s.unread) == 0 && s.unreadPool != nil {
		frameBufPool.Put(s.unreadPool)
		s.unreadPool = nil
		s.unread = nil
	}
}

func (s *StreamConn) discardUnreadLocked() {
	if s.unreadPool != nil {
		frameBufPool.Put(s.unreadPool)
		s.unreadPool = nil
	}
	s.unread = nil
}

func (s *StreamConn) ensureReadBufLocked() {
	if s.rBuf != nil {
		// 收到任意大帧 (>=8KB) 且当前缓冲读空后，立刻无缝升级至 256KB 池化大缓冲以抽干内核 SO_RCVBUF
		if !s.rBufBulk && s.bulkStreak >= 1 && s.rOff == s.rEnd {
			if s.rBufPtr != nil {
				smallReadBufPool.Put(s.rBufPtr)
			}
			ptr := bulkReadBufPool.Get().(*[]byte)
			s.rBuf = *ptr
			s.rBufPtr = ptr
			s.rBufBulk = true
			s.rOff = 0
			s.rEnd = 0
		}
		return
	}
	if s.bulkStreak >= 1 {
		ptr := bulkReadBufPool.Get().(*[]byte)
		s.rBuf = *ptr
		s.rBufPtr = ptr
		s.rBufBulk = true
	} else {
		ptr := smallReadBufPool.Get().(*[]byte)
		s.rBuf = *ptr
		s.rBufPtr = ptr
		s.rBufBulk = false
	}
	s.rOff = 0
	s.rEnd = 0
}

// readExact 精确读取 len(dst) 字节；若在读满前中断且已消费 >0 字节，立即标记 corrupted 防复用池帧失步。
// 当内部读缓冲为空且目标很小时（如空闲等待 6B 帧头），直接从 raw 读取而不提前借用读缓冲，实现空闲 0 缓冲占用。
func (s *StreamConn) readExact(dst []byte) (int, error) {
	got := 0
	for got < len(dst) {
		if s.rOff < s.rEnd {
			n := copy(dst[got:], s.rBuf[s.rOff:s.rEnd])
			s.rOff += n
			got += n
			if s.rOff == s.rEnd {
				s.rOff = 0
				s.rEnd = 0
			}
			continue
		}

		// 若处于空闲释放态（rBuf==nil）且正在等待极小帧头，直接读入 dst，避免空闲连接持仓 4KB/64KB 缓冲
		if s.rBuf == nil && len(dst) <= HeaderSize {
			n, err := s.raw.Read(dst[got:])
			got += n
			if err != nil {
				if got > 0 {
					s.corrupted.Store(true)
				}
				return got, err
			}
			continue
		}

		// 剩余待读大于当前小缓冲容量时直接读进目标切片，减少一次内存拷贝
		s.ensureReadBufLocked()
		if len(dst)-got >= len(s.rBuf) {
			n, err := s.raw.Read(dst[got:])
			got += n
			if err != nil {
				if got > 0 {
					s.corrupted.Store(true)
				}
				return got, err
			}
			continue
		}

		n, err := s.raw.Read(s.rBuf)
		if n > 0 {
			s.rOff = 0
			s.rEnd = n
			c := copy(dst[got:], s.rBuf[:n])
			s.rOff = c
			got += c
			if s.rOff == s.rEnd {
				s.rOff = 0
				s.rEnd = 0
			}
		}
		if err != nil && got < len(dst) {
			if got > 0 {
				s.corrupted.Store(true)
			}
			return got, err
		}
	}
	return got, nil
}

func (s *StreamConn) discardExact(n int) error {
	for n > 0 {
		if s.rOff < s.rEnd {
			skip := s.rEnd - s.rOff
			if skip > n {
				skip = n
			}
			s.rOff += skip
			n -= skip
			if s.rOff == s.rEnd {
				s.rOff = 0
				s.rEnd = 0
			}
			continue
		}
		s.ensureReadBufLocked()
		nr, err := s.raw.Read(s.rBuf)
		if nr > 0 {
			s.rOff = 0
			s.rEnd = nr
			skip := nr
			if skip > n {
				skip = n
			}
			s.rOff = skip
			n -= skip
			if s.rOff == s.rEnd {
				s.rOff = 0
				s.rEnd = 0
			}
		}
		if err != nil && n > 0 {
			s.corrupted.Store(true)
			return err
		}
	}
	return nil
}

func (s *StreamConn) observePayloadSizeLocked(payloadLen int) {
	if payloadLen >= 8*1024 {
		if s.bulkStreak < 2 {
			s.bulkStreak++
		}
	} else if payloadLen < 2*1024 && s.bulkStreak > 0 {
		s.bulkStreak--
	}
	if payloadLen >= 16*1024 {
		if s.largeFrameStreak < prefetchMinFrames {
			s.largeFrameStreak++
		}
	} else if payloadLen < 8*1024 {
		s.largeFrameStreak = 0
	}
}

// drainPrefetchChannel 归还预读通道内残留的所有池化帧缓冲，杜绝内存泄漏。
func drainPrefetchChannel(ch chan prefetchedFrame) {
	for {
		select {
		case item := <-ch:
			if item.bufPtr != nil {
				frameBufPool.Put(item.bufPtr)
			}
		default:
			return
		}
	}
}

// startPrefetchLocked 在已确认进入大流下载（连续 >=8 帧 >=16KB）时启动按需异步预读协程：
// 后台独占 s.raw/s.rBuf/s.dec 全速抽干 Linux SO_RCVBUF 并原地解密，把明文帧投递至 1MB 池化管道，
// 彻底消除跨国大 RTT 下同步读造成的客户端 rwnd_limited 瓶颈；流结束或 Close 时自动退出归还全部资源。
func (s *StreamConn) startPrefetchLocked(expectedEpoch uint8) *bulkPrefetcher {
	pf := &bulkPrefetcher{
		ch:       make(chan prefetchedFrame, prefetchQueueCap),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
		dlNotify: make(chan struct{}, 1),
		epoch:    expectedEpoch,
	}
	s.prefetchPtr.Store(pf)
	go s.runPrefetchLoop(pf)
	return pf
}

func (s *StreamConn) runPrefetchLoop(pf *bulkPrefetcher) {
	defer close(pf.doneCh)
	defer func() {
		// 若是正常 EOF 结束，及时归还 256KB 大读缓冲避免闲置回池占用内存；
		// 此处不持有 rMu，严禁触碰归前台 ReadForEpoch 独占的 s.unread/s.unreadPool
		s.releaseRawReadBufOnly()
	}()

	push := func(item prefetchedFrame) bool {
		select {
		case pf.ch <- item:
			return true
		case <-pf.stopCh:
			if item.bufPtr != nil {
				frameBufPool.Put(item.bufPtr)
			}
			return false
		}
	}

	for {
		select {
		case <-pf.stopCh:
			return
		default:
		}

		var maskedHdr [HeaderSize]byte
		if n, err := s.readExact(maskedHdr[:]); err != nil {
			if n > 0 || !isTimeoutError(err) {
				s.corrupted.Store(true)
			}
			push(prefetchedFrame{err: err})
			return
		}
		plainHdr, seq, err := s.dec.UnmaskNextHeader(maskedHdr)
		if err != nil {
			s.corrupted.Store(true)
			push(prefetchedFrame{err: err})
			return
		}

		frameType := plainHdr[0]
		payloadLen := int(binary.BigEndian.Uint16(plainHdr[1:3]))
		padLen := int(binary.BigEndian.Uint16(plainHdr[3:5]))
		hdrEpoch := plainHdr[5]

		if payloadLen > MaxFramePayload || padLen > MaxDataPadLen {
			s.corrupted.Store(true)
			push(prefetchedFrame{err: fmt.Errorf("%w: payload=%d pad=%d", ErrInvalidFrame, payloadLen, padLen)})
			return
		}

		ctLen := payloadLen + mcrypto.TagSize
		bufPtr := frameBufPool.Get().(*[]byte)
		ctBuf := (*bufPtr)[:ctLen]
		if _, err := s.readExact(ctBuf); err != nil {
			frameBufPool.Put(bufPtr)
			s.corrupted.Store(true)
			push(prefetchedFrame{err: err})
			return
		}

		plain, err := s.dec.OpenPayload(ctBuf[:0], maskedHdr, ctBuf, seq)
		if err != nil {
			frameBufPool.Put(bufPtr)
			s.corrupted.Store(true)
			push(prefetchedFrame{err: fmt.Errorf("mirai/protocol: decrypt frame failed: %w", err)})
			return
		}
		if padLen > 0 {
			if err := s.discardExact(padLen); err != nil {
				frameBufPool.Put(bufPtr)
				s.corrupted.Store(true)
				push(prefetchedFrame{err: err})
				return
			}
		}

		stale := pf.epoch != 0 && hdrEpoch != 0 && hdrEpoch != pf.epoch && frameType != FrameClose && frameType != FrameKeepAlive
		if stale {
			frameBufPool.Put(bufPtr)
			continue
		}

		switch frameType {
		case FrameData:
			if len(plain) == 0 {
				frameBufPool.Put(bufPtr)
				continue
			}
			s.totalBytes.Add(int64(len(plain)))
			if !push(prefetchedFrame{data: plain, bufPtr: bufPtr}) {
				return
			}
		case FrameClose, FrameStreamEnd, FrameStreamReset:
			frameBufPool.Put(bufPtr)
			push(prefetchedFrame{err: io.EOF})
			return
		case FrameKeepAlive:
			frameBufPool.Put(bufPtr)
			continue
		default:
			frameBufPool.Put(bufPtr)
			s.corrupted.Store(true)
			push(prefetchedFrame{err: fmt.Errorf("%w: unknown type %d", ErrInvalidFrame, frameType)})
			return
		}
	}
}

func (s *StreamConn) readFromPrefetchLocked(pf *bulkPrefetcher, p []byte) (int, error) {
	var item prefetchedFrame
	// 优先非阻塞消费已解密的帧，避免热路径分配 timer 与多路 select 开销
	select {
	case item = <-pf.ch:
	default:
		for {
			var timer *time.Timer
			var timerC <-chan time.Time
			if dl := s.readDeadlineNano.Load(); dl != 0 {
				rem := time.Until(time.Unix(0, dl))
				if rem <= 0 {
					return 0, os.ErrDeadlineExceeded
				}
				timer = time.NewTimer(rem)
				timerC = timer.C
			}

			var got bool
			select {
			case item = <-pf.ch:
				got = true
			case <-pf.stopCh:
				if timer != nil {
					timer.Stop()
				}
				return 0, net.ErrClosed
			case <-timerC:
				return 0, os.ErrDeadlineExceeded
			case <-pf.dlNotify:
				if timer != nil {
					timer.Stop()
				}
				continue
			case <-pf.doneCh:
				if timer != nil {
					timer.Stop()
				}
				select {
				case item = <-pf.ch:
					got = true
				default:
					s.prefetchPtr.CompareAndSwap(pf, nil)
					s.largeFrameStreak = 0
					return 0, io.EOF
				}
			}
			if timer != nil {
				timer.Stop()
			}
			if got {
				break
			}
		}
	}

	if item.err != nil {
		if item.bufPtr != nil {
			frameBufPool.Put(item.bufPtr)
		}
		<-pf.doneCh
		drainPrefetchChannel(pf.ch)
		s.prefetchPtr.CompareAndSwap(pf, nil)
		s.largeFrameStreak = 0
		return 0, item.err
	}

	n := copy(p, item.data)
	if n < len(item.data) {
		s.unread = item.data[n:]
		s.unreadPool = item.bufPtr
	} else if item.bufPtr != nil {
		frameBufPool.Put(item.bufPtr)
	}
	return n, nil
}

func isTimeoutError(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// InterruptAndCleanRead 中断正在阻塞的并发 Read，等待读锁释放后清除 deadline 并丢弃废弃未读碎片，
// 供 PooledConn 在客户端先关闭连接时安全回收底层热隧道。
func (s *StreamConn) InterruptAndCleanRead() {
	if pf := s.prefetchPtr.Load(); pf != nil {
		// 大流预读仅在读取 >=256KB 后触发（本身已超过 MaxFastResetBytes 不会走 FastReset 回池），直接安全终止
		pf.stop()
		s.corrupted.Store(true)
	}
	_ = s.raw.SetReadDeadline(time.Now())
	s.rMu.Lock()
	if pf := s.prefetchPtr.Swap(nil); pf != nil {
		pf.stop()
		_ = s.raw.SetReadDeadline(time.Now())
		<-pf.doneCh
		drainPrefetchChannel(pf.ch)
	}
	s.readDeadlineNano.Store(0)
	_ = s.raw.SetReadDeadline(time.Time{})
	s.discardUnreadLocked()
	s.largeFrameStreak = 0
	s.releaseIdleReadBufLocked()
	s.rMu.Unlock()
}

// WriteControlFrame 发送默认代次(0)的控制帧。
func (s *StreamConn) WriteControlFrame(frameType uint8, payload []byte) error {
	return s.WriteControlFrameEpoch(frameType, 0, payload)
}

// WriteControlFrameEpoch 发送带 8 位复用代次的控制帧（FrameOpenTarget / FrameStreamEnd / FrameStreamReset）。
func (s *StreamConn) WriteControlFrameEpoch(frameType, epoch uint8, payload []byte) error {
	if len(payload) > MaxFramePayload {
		return fmt.Errorf("%w: control payload too large %d", ErrInvalidFrame, len(payload))
	}
	s.wMu.Lock()
	defer s.wMu.Unlock()

	if s.writeClosed || s.closed.Load() {
		return net.ErrClosed
	}

	bufPtr := frameBufPool.Get().(*[]byte)
	defer frameBufPool.Put(bufPtr)

	var padLen uint16
	var padKind uint8
	if frameType == FrameOpenTarget {
		padLen, padKind = obfs.ComputeDataFramePadLen(len(payload), s.writeFrameIndex, &s.bytesSinceSample, s.profile)
		s.writeFrameIndex++
	}

	var plainHdr [HeaderSize]byte
	plainHdr[0] = frameType
	binary.BigEndian.PutUint16(plainHdr[1:3], uint16(len(payload)))
	binary.BigEndian.PutUint16(plainHdr[3:5], padLen)
	plainHdr[5] = epoch

	wire, err := s.enc.SealFrame((*bufPtr)[:0], plainHdr, payload)
	if err != nil {
		return err
	}
	if padLen > 0 {
		wire = obfs.FillDataFramePadding(wire, padLen, padKind)
	}
	if _, err := s.raw.Write(wire); err != nil {
		return err
	}
	s.totalBytes.Add(int64(len(payload)))
	return nil
}

// ReadFrame 读取并解密一帧完整数据（返回帧类型与载荷）。
func (s *StreamConn) ReadFrame() (uint8, []byte, error) {
	ft, _, payload, err := s.ReadFrameWithEpoch()
	return ft, payload, err
}

// ReadFrameWithEpoch 读取并解密一帧完整数据，同时返回 8 位复用代次 epoch。
// 在阻塞等待首 6B 帧头期间不提前借用任何 34KB 帧缓冲，保证空闲连接零内存持仓。
func (s *StreamConn) ReadFrameWithEpoch() (frameType uint8, epoch uint8, payload []byte, err error) {
	s.rMu.Lock()
	defer s.rMu.Unlock()

	var maskedHdr [HeaderSize]byte
	if got, err := s.readExact(maskedHdr[:]); err != nil {
		if got > 0 || !isTimeoutError(err) {
			s.corrupted.Store(true)
		}
		return 0, 0, nil, err
	}
	plainHdr, seq, err := s.dec.UnmaskNextHeader(maskedHdr)
	if err != nil {
		s.corrupted.Store(true)
		return 0, 0, nil, err
	}
	frameType = plainHdr[0]
	payloadLen := int(binary.BigEndian.Uint16(plainHdr[1:3]))
	padLen := int(binary.BigEndian.Uint16(plainHdr[3:5]))
	epoch = plainHdr[5]

	if payloadLen > MaxFramePayload || padLen > MaxDataPadLen {
		s.corrupted.Store(true)
		return 0, 0, nil, fmt.Errorf("%w: payload=%d pad=%d", ErrInvalidFrame, payloadLen, padLen)
	}

	ctLen := payloadLen + mcrypto.TagSize
	bufPtr := frameBufPool.Get().(*[]byte)
	ctBuf := (*bufPtr)[:ctLen]
	if _, err := s.readExact(ctBuf); err != nil {
		frameBufPool.Put(bufPtr)
		s.corrupted.Store(true)
		return 0, 0, nil, err
	}

	var out []byte
	if payloadLen > 0 {
		out = make([]byte, 0, payloadLen)
	}
	plain, err := s.dec.OpenPayload(out, maskedHdr, ctBuf, seq)
	frameBufPool.Put(bufPtr)
	if err != nil {
		s.corrupted.Store(true)
		return 0, 0, nil, fmt.Errorf("mirai/protocol: decrypt frame failed: %w", err)
	}
	if padLen > 0 {
		if err := s.discardExact(padLen); err != nil {
			s.corrupted.Store(true)
			return 0, 0, nil, err
		}
	}
	s.observePayloadSizeLocked(payloadLen)
	s.totalBytes.Add(int64(len(plain)))
	return frameType, epoch, plain, nil
}

// ReadFrameInto 零分配读取并原地解密一帧完整数据到调用方提供的缓冲 dst（要求 len(dst) >= MaxFramePayload）。
func (s *StreamConn) ReadFrameInto(dst []byte) (frameType uint8, epoch uint8, n int, err error) {
	s.rMu.Lock()
	defer s.rMu.Unlock()

	var maskedHdr [HeaderSize]byte
	if got, err := s.readExact(maskedHdr[:]); err != nil {
		if got > 0 || !isTimeoutError(err) {
			s.corrupted.Store(true)
		}
		return 0, 0, 0, err
	}
	plainHdr, seq, err := s.dec.UnmaskNextHeader(maskedHdr)
	if err != nil {
		s.corrupted.Store(true)
		return 0, 0, 0, err
	}
	frameType = plainHdr[0]
	payloadLen := int(binary.BigEndian.Uint16(plainHdr[1:3]))
	padLen := int(binary.BigEndian.Uint16(plainHdr[3:5]))
	epoch = plainHdr[5]

	if payloadLen > MaxFramePayload || padLen > MaxDataPadLen || payloadLen > len(dst) {
		s.corrupted.Store(true)
		return 0, 0, 0, fmt.Errorf("%w: payload=%d pad=%d dst=%d", ErrInvalidFrame, payloadLen, padLen, len(dst))
	}

	ctLen := payloadLen + mcrypto.TagSize
	bufPtr := frameBufPool.Get().(*[]byte)
	ctBuf := (*bufPtr)[:ctLen]
	if _, err := s.readExact(ctBuf); err != nil {
		frameBufPool.Put(bufPtr)
		s.corrupted.Store(true)
		return 0, 0, 0, err
	}

	plain, err := s.dec.OpenPayload(dst[:0], maskedHdr, ctBuf, seq)
	frameBufPool.Put(bufPtr)
	if err != nil {
		s.corrupted.Store(true)
		return 0, 0, 0, fmt.Errorf("mirai/protocol: decrypt frame failed: %w", err)
	}
	if padLen > 0 {
		if err := s.discardExact(padLen); err != nil {
			s.corrupted.Store(true)
			return 0, 0, 0, err
		}
	}
	s.observePayloadSizeLocked(payloadLen)
	s.totalBytes.Add(int64(len(plain)))
	return frameType, epoch, len(plain), nil
}

// Read 实现高性能标准 net.Conn.Read（适用于 ModeTCP / ModeUDP，epoch=0 不过滤代次）。
func (s *StreamConn) Read(p []byte) (int, error) {
	return s.ReadForEpoch(p, 0)
}

// ReadForEpoch 读取指定逻辑流代次 epoch 的业务数据：
// 当 epoch > 0 时，自动静默丢弃之前快速重置(FrameStreamReset)残留在跨国在途中的旧代次帧，确保热复用绝不串流！
func (s *StreamConn) ReadForEpoch(p []byte, expectedEpoch uint8) (int, error) {
	s.rMu.Lock()
	defer s.rMu.Unlock()
	return s.readForEpochLocked(p, expectedEpoch)
}

func (s *StreamConn) readForEpochLocked(p []byte, expectedEpoch uint8) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for {
		if len(s.unread) > 0 {
			n := copy(p, s.unread)
			s.unread = s.unread[n:]
			if len(s.unread) == 0 && s.unreadPool != nil {
				frameBufPool.Put(s.unreadPool)
				s.unreadPool = nil
				s.unread = nil
			}
			return n, nil
		}

		// 若已进入大流异步预读模式，直接从预解密管道消费（后台协程全速抽干内核 SO_RCVBUF）
		if pf := s.prefetchPtr.Load(); pf != nil {
			return s.readFromPrefetchLocked(pf, p)
		}

		var maskedHdr [HeaderSize]byte
		if n, err := s.readExact(maskedHdr[:]); err != nil {
			if n > 0 || !isTimeoutError(err) {
				s.corrupted.Store(true)
			}
			return 0, err
		}
		plainHdr, seq, err := s.dec.UnmaskNextHeader(maskedHdr)
		if err != nil {
			s.corrupted.Store(true)
			return 0, err
		}

		frameType := plainHdr[0]
		payloadLen := int(binary.BigEndian.Uint16(plainHdr[1:3]))
		padLen := int(binary.BigEndian.Uint16(plainHdr[3:5]))
		hdrEpoch := plainHdr[5]

		if payloadLen > MaxFramePayload || padLen > MaxDataPadLen {
			s.corrupted.Store(true)
			return 0, fmt.Errorf("%w: payload=%d pad=%d", ErrInvalidFrame, payloadLen, padLen)
		}

		ctLen := payloadLen + mcrypto.TagSize
		bufPtr := frameBufPool.Get().(*[]byte)
		ctBuf := (*bufPtr)[:ctLen]
		if _, err := s.readExact(ctBuf); err != nil {
			frameBufPool.Put(bufPtr)
			s.corrupted.Store(true)
			return 0, err
		}

		stale := expectedEpoch != 0 && hdrEpoch != 0 && hdrEpoch != expectedEpoch && frameType != FrameClose && frameType != FrameKeepAlive

		// 就地解密零拷贝：目标切片足够大且属于当前期望代次时，直接解进 p
		if !stale && frameType == FrameData && payloadLen > 0 && len(p) >= payloadLen {
			plain, err := s.dec.OpenPayload(p[:0], maskedHdr, ctBuf, seq)
			frameBufPool.Put(bufPtr)
			if err != nil {
				s.corrupted.Store(true)
				return 0, fmt.Errorf("mirai/protocol: decrypt frame failed: %w", err)
			}
			if padLen > 0 {
				if err := s.discardExact(padLen); err != nil {
					s.corrupted.Store(true)
					return 0, err
				}
			}
			s.observePayloadSizeLocked(payloadLen)
			s.totalBytes.Add(int64(len(plain)))
			if s.largeFrameStreak >= prefetchMinFrames && s.readDeadlineNano.Load() == 0 {
				s.startPrefetchLocked(expectedEpoch)
			}
			return len(plain), nil
		}

		plain, err := s.dec.OpenPayload(ctBuf[:0], maskedHdr, ctBuf, seq)
		if err != nil {
			frameBufPool.Put(bufPtr)
			s.corrupted.Store(true)
			return 0, fmt.Errorf("mirai/protocol: decrypt frame failed: %w", err)
		}
		if padLen > 0 {
			if err := s.discardExact(padLen); err != nil {
				frameBufPool.Put(bufPtr)
				s.corrupted.Store(true)
				return 0, err
			}
		}

		// 旧代次残留帧已通过 AEAD 认证推进 Nonce，直接安全丢弃
		if stale {
			frameBufPool.Put(bufPtr)
			continue
		}

		switch frameType {
		case FrameData:
			if len(plain) == 0 {
				frameBufPool.Put(bufPtr)
				continue
			}
			s.observePayloadSizeLocked(payloadLen)
			s.totalBytes.Add(int64(len(plain)))
			n := copy(p, plain)
			if n < len(plain) {
				s.unread = plain[n:]
				s.unreadPool = bufPtr
			} else {
				frameBufPool.Put(bufPtr)
			}
			if s.largeFrameStreak >= prefetchMinFrames && s.readDeadlineNano.Load() == 0 {
				s.startPrefetchLocked(expectedEpoch)
			}
			return n, nil
		case FrameClose, FrameStreamEnd, FrameStreamReset:
			frameBufPool.Put(bufPtr)
			s.largeFrameStreak = 0
			return 0, io.EOF
		case FrameKeepAlive:
			frameBufPool.Put(bufPtr)
			continue
		default:
			frameBufPool.Put(bufPtr)
			s.corrupted.Store(true)
			return 0, fmt.Errorf("%w: unknown type %d", ErrInvalidFrame, frameType)
		}
	}
}

func (s *StreamConn) Write(p []byte) (int, error) {
	return s.WriteForEpoch(p, 0)
}

// WriteForEpoch 加密并写出带代次标识的数据帧（原地零分配填充，冷启动渐进帧长，大流多帧自动合并单次 syscall 写出）。
func (s *StreamConn) WriteForEpoch(p []byte, epoch uint8) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	s.wMu.Lock()
	defer s.wMu.Unlock()

	if s.writeClosed || s.closed.Load() {
		return 0, net.ErrClosed
	}

	// 大流多帧写入（如 64KB 拆 2 帧）合并进单次 raw.Write，减少 1 vCPU syscall 开销并促发内核大 TSO 聚合；
	// 小包与冷启动前 3 帧单帧即写，保证最低首字延迟与零额外内存借用。
	useBatch := len(p) > MaxFramePayload && s.writeFrameIndex >= 3
	var bufPtr *[]byte
	if useBatch {
		bufPtr = writeBatchBufPool.Get().(*[]byte)
		defer writeBatchBufPool.Put(bufPtr)
	} else {
		bufPtr = frameBufPool.Get().(*[]byte)
		defer frameBufPool.Put(bufPtr)
	}

	written := 0
	batch := (*bufPtr)[:0]
	batchPlain := 0

	flushBatch := func() error {
		if len(batch) == 0 {
			return nil
		}
		if _, err := s.raw.Write(batch); err != nil {
			return err
		}
		written += batchPlain
		s.totalBytes.Add(int64(batchPlain))
		batch = (*bufPtr)[:0]
		batchPlain = 0
		return nil
	}

	for len(p) > 0 {
		// 冷启动渐进帧长：新建连接前 2 帧(4KB+8KB=12KB) 完整装入 TCP 初始窗口 IW=10，
		// 消除首帧跨窗等待 1.5 RTT 的延迟；复用热连接 writeFrameIndex >= 3 直接满速 32KB！
		maxChunk := MaxFramePayload
		switch s.writeFrameIndex {
		case 0:
			maxChunk = 4 * 1024
		case 1:
			maxChunk = 8 * 1024
		case 2:
			maxChunk = 16 * 1024
		}
		chunkLen := len(p)
		if chunkLen > maxChunk {
			chunkLen = maxChunk
		}
		chunk := p[:chunkLen]

		padLen, padKind := obfs.ComputeDataFramePadLen(chunkLen, s.writeFrameIndex, &s.bytesSinceSample, s.profile)
		needCap := FrameOverhead + chunkLen + int(padLen)
		if len(batch) > 0 && len(batch)+needCap > cap(batch) {
			if err := flushBatch(); err != nil {
				return written, err
			}
		}

		s.writeFrameIndex++

		var plainHdr [HeaderSize]byte
		plainHdr[0] = FrameData
		binary.BigEndian.PutUint16(plainHdr[1:3], uint16(chunkLen))
		binary.BigEndian.PutUint16(plainHdr[3:5], padLen)
		plainHdr[5] = epoch

		var err error
		batch, err = s.enc.SealFrame(batch, plainHdr, chunk)
		if err != nil {
			return written, err
		}
		if padLen > 0 {
			batch = obfs.FillDataFramePadding(batch, padLen, padKind)
		}
		batchPlain += chunkLen
		p = p[chunkLen:]

		// 冷启动前 3 帧或非批量写路径立即刷出，保证最低 TTFB 延迟
		if !useBatch || s.writeFrameIndex <= 3 {
			if err := flushBatch(); err != nil {
				return written, err
			}
		}
	}
	if err := flushBatch(); err != nil {
		return written, err
	}
	return written, nil
}

// EndLogicalStream 发送指定代次的 FrameStreamEnd，结束当前逻辑流但保留底层加密隧道。
func (s *StreamConn) EndLogicalStream(epoch uint8) error {
	return s.WriteControlFrameEpoch(FrameStreamEnd, epoch, nil)
}

// ResetLogicalStream 发送指定代次的 FrameStreamReset，立即中止对端目标连接并保留底层热隧道。
func (s *StreamConn) ResetLogicalStream(epoch uint8) error {
	return s.WriteControlFrameEpoch(FrameStreamReset, epoch, nil)
}

// CloseWrite 发送加密关闭帧并通知对端本端写方向结束。
func (s *StreamConn) CloseWrite() error {
	s.wMu.Lock()
	defer s.wMu.Unlock()

	if s.writeClosed {
		return nil
	}
	s.writeClosed = true

	var plainHdr [HeaderSize]byte
	plainHdr[0] = FrameClose
	bufPtr := frameBufPool.Get().(*[]byte)
	defer frameBufPool.Put(bufPtr)

	wire, err := s.enc.SealFrame((*bufPtr)[:0], plainHdr, nil)
	if err != nil {
		return err
	}
	_, err = s.raw.Write(wire)
	return err
}

const closeWriteTimeout = 50 * time.Millisecond

// Close 立即终止底层连接并释放读缓冲与预读协程：
// 当无并发写占用 wMu 时，限时（<=50ms）尽力发送 FrameClose 优雅通知对端；
// 若写方向正被阻塞（如对端停读/拥塞），通过 TryLock 立刻跳过 CloseWrite 直接关闭底层 raw 连接，
// 彻底杜绝写阻塞期间 Close() 自身死锁（保障踢人、连接回收与服务退出永不卡死）。
func (s *StreamConn) Close() error {
	s.closed.Store(true)
	if s.wMu.TryLock() {
		if !s.writeClosed && s.raw.SetWriteDeadline(time.Now().Add(closeWriteTimeout)) == nil {
			s.writeClosed = true
			var plainHdr [HeaderSize]byte
			plainHdr[0] = FrameClose
			bufPtr := frameBufPool.Get().(*[]byte)
			if wire, err := s.enc.SealFrame((*bufPtr)[:0], plainHdr, nil); err == nil {
				_, _ = s.raw.Write(wire)
			}
			frameBufPool.Put(bufPtr)
		}
		s.wMu.Unlock()
	}
	// 先发停止信号再关底层连接，立刻唤醒阻塞在 s.raw.Read / s.raw.Write 的协程，严禁在持有 rMu 时等待以免死锁
	if pf := s.prefetchPtr.Load(); pf != nil {
		pf.stop()
	}
	err := s.raw.Close()
	if pf := s.prefetchPtr.Swap(nil); pf != nil {
		pf.stop()
		<-pf.doneCh
		drainPrefetchChannel(pf.ch)
	}

	s.rMu.Lock()
	s.discardUnreadLocked()
	s.rOff = 0
	s.rEnd = 0
	s.largeFrameStreak = 0
	s.releaseIdleReadBufLocked()
	s.rMu.Unlock()
	return err
}

func (s *StreamConn) LocalAddr() net.Addr  { return s.raw.LocalAddr() }
func (s *StreamConn) RemoteAddr() net.Addr { return s.raw.RemoteAddr() }

func (s *StreamConn) SetDeadline(t time.Time) error {
	if t.IsZero() {
		s.readDeadlineNano.Store(0)
	} else {
		s.readDeadlineNano.Store(t.UnixNano())
	}
	// 大流异步预读运行期间，不把读超时直接透传到 raw.Read 以免截断半帧导致失步，仅唤醒预读等待并透传写超时
	if pf := s.prefetchPtr.Load(); pf != nil {
		pf.notifyDeadline()
		return s.raw.SetWriteDeadline(t)
	}
	return s.raw.SetDeadline(t)
}

func (s *StreamConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		s.readDeadlineNano.Store(0)
	} else {
		s.readDeadlineNano.Store(t.UnixNano())
	}
	if pf := s.prefetchPtr.Load(); pf != nil {
		pf.notifyDeadline()
		return nil
	}
	return s.raw.SetReadDeadline(t)
}

func (s *StreamConn) SetWriteDeadline(t time.Time) error { return s.raw.SetWriteDeadline(t) }
