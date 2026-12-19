package udpproto

import (
	"errors"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zsancc/mirai/pkg/protocol"
)

const (
	defaultInitStreamRecvBuf   = 2 * 1024         // 初始惰性 2KB，小流量/多并发极省内存（适配 64~128MB 小内存容器），大流按需倍增
	defaultMaxStreamRecvWindow = 12 * 1024 * 1024 // 单流最大接收窗口 12MB（覆盖 500Mbps/160ms=10MB BDP，按需惰性分配）
	defaultMaxStreamSendQueue  = 2 * 1024 * 1024  // 单流最大发送待发缓冲 2MB（500M 下 32ms 解耦永不饿死，4T 仅 8MB 防 OOM！）
	smallChunkSize             = 1536             // 1.5KB 小块池专供跨块拼包与重传解绑，彻底杜绝大块锁死放大！
	writeChunkSize             = 16 * 1024        // 16KB 引用计数池化写块（每块 12 包，兼顾 92% 零拷贝快切与极低在途碎片！）
)

var (
	smallChunkPool = sync.Pool{
		New: func() any {
			return &refChunk{buf: make([]byte, smallChunkSize)}
		},
	}
	writeChunkPool = sync.Pool{
		New: func() any {
			return &refChunk{buf: make([]byte, writeChunkSize)}
		},
	}
)

// refChunk 为分级池化发送缓冲块（1.5KB / 32KB），通过原子引用计数安全跨越 Stream.wQueue -> ReliableFrame -> SentPacketTracker 生命周期。
type refChunk struct {
	buf  []byte
	refs atomic.Int32
}

func acquireWriteChunk(n int) *refChunk {
	if n <= smallChunkSize {
		c := smallChunkPool.Get().(*refChunk)
		c.buf = c.buf[:n]
		c.refs.Store(1)
		return c
	}
	if n <= writeChunkSize {
		c := writeChunkPool.Get().(*refChunk)
		c.buf = c.buf[:n]
		c.refs.Store(1)
		return c
	}
	c := &refChunk{buf: make([]byte, n)}
	c.refs.Store(1)
	return c
}

func (c *refChunk) Retain() {
	if c != nil {
		c.refs.Add(1)
	}
}

func (c *refChunk) Release() {
	if c == nil {
		return
	}
	if c.refs.Add(-1) == 0 {
		switch cap(c.buf) {
		case smallChunkSize:
			c.buf = c.buf[:smallChunkSize]
			smallChunkPool.Put(c)
		case writeChunkSize:
			c.buf = c.buf[:writeChunkSize]
			writeChunkPool.Put(c)
		}
	}
}

var (
	ErrStreamClosed = errors.New("mirai/udpproto: stream closed")
	ErrStreamReset  = errors.New("mirai/udpproto: stream reset by peer")
)

type oooChunk struct {
	offset uint64
	data   []byte
	chunk  *refChunk // 复用 1.5KB 池化块，彻底消除丢包乱序期每秒数十 MB 的 OOO 堆垃圾！
}

// Stream 表示单条 UDP 会话内的独立双向可靠字节流（实现 net.Conn），
// 各流拥有独立偏移量、独立乱序重组与独立流控窗口，彻底消除跨流队头阻塞（HOL）。
type Stream struct {
	sess      *Session
	id        uint64
	target    protocol.Address
	isClient  bool
	opened    bool  // 收到 StreamOpenFrame 后为 true；若 Data/Fin 因乱序早到则先以 opened=false 预建缓冲数据防死锁
	createdAt int64 // UnixNano，用于清理长期未收到 StreamOpen 的孤儿预建流

	// ---- 接收侧（仅受 rMu 保护）----
	rMu            sync.Mutex
	rNotify        chan struct{}
	rBuf           []byte // 环形可读有序数据
	rHead          int
	rLen           int
	rMaxWindow     uint64
	rNextOffset    uint64 // 下一个期望顺序到达的字节偏移
	rHighestOffset uint64 // 本流已见到的最高合法接收偏移（用于 RFC 9000 §4.1 会话级流控精确守恒）
	rConnAccounted uint64 // 本流已向会话级 connDataConsumed 归还的累计字节偏移
	rReadTotal     uint64 // 应用层累计已读字节数
	rAdvertisedMax uint64 // 已通告给对端的最大允许偏移
	rOOO           []oooChunk
	rOOOBufBytes   int
	rFinReceived   bool
	rFinOffset     uint64
	rClosed        bool
	rErr           error
	resetCh        chan struct{} // 按需订阅双向中止，STOP_SENDING 不触发
	readDeadline   atomic.Int64  // UnixNano，0 表示无超时

	// ---- 发送侧（仅受 wMu 保护）----
	wMu             sync.Mutex
	wNotify         chan struct{}
	wQueue          []*refChunk // 池化引用计数待发送字节块，发送端大流 0 堆垃圾
	wHeadOff        int         // wQueue[0] 内已发出的字节偏移
	wQueuedBytes    int
	wMaxQueue       int
	wNextOffset     uint64 // 下一个待分配给数据帧的流偏移
	wPeerMaxOff     uint64 // 对端通告的最大允许发送偏移
	wPeerWinUpdated bool   // 是否已收到对端显式 StreamWindow 更新（用于区分初始窗口校准与窗口推进）
	wFinQueued      bool
	wFinSent        bool
	wClosed         bool
	wErr            error
	writeDeadline   atomic.Int64 // UnixNano，0 表示无超时
	writeAbortCh    chan struct{}
	writeAbortOnce  sync.Once

	closeOnce sync.Once
	closed    atomic.Bool
}

func newStream(sess *Session, id uint64, target protocol.Address, isClient bool, maxRecvWin, initAdvertisedRecvWin, peerInitWin uint64, maxSendQ int) *Stream {
	if maxRecvWin < defaultInitStreamRecvBuf {
		maxRecvWin = defaultInitStreamRecvBuf
	}
	if initAdvertisedRecvWin == 0 {
		initAdvertisedRecvWin = maxRecvWin
	}
	if initAdvertisedRecvWin < defaultInitStreamRecvBuf {
		initAdvertisedRecvWin = defaultInitStreamRecvBuf
	}
	if maxSendQ <= 0 {
		maxSendQ = defaultMaxStreamSendQueue
		if maxRecvWin <= 8*1024*1024 {
			maxSendQ = 1 * 1024 * 1024 // 小内存模式（<=8MB 总窗）单流写队进一步收紧至 1MB
		}
	}
	if int(maxRecvWin) < maxSendQ {
		maxSendQ = int(maxRecvWin)
	}
	if maxSendQ < 64*1024 {
		maxSendQ = 64 * 1024
	}
	return &Stream{
		sess:           sess,
		id:             id,
		target:         target,
		isClient:       isClient,
		opened:         true,
		createdAt:      time.Now().UnixNano(),
		rNotify:        make(chan struct{}, 1),
		rMaxWindow:     maxRecvWin,
		rAdvertisedMax: initAdvertisedRecvWin,
		wNotify:        make(chan struct{}, 1),
		wMaxQueue:      maxSendQ,
		wPeerMaxOff:    peerInitWin,
		writeAbortCh:   make(chan struct{}),
	}
}

func (s *Stream) signalWriteAborted() {
	s.writeAbortOnce.Do(func() {
		close(s.writeAbortCh)
	})
}

// WriteAborted 返回在写方向被对端 STOP_SENDING / Reset 或会话关闭中止时立刻关闭的通知通道。
// 正常半关闭 CloseWrite 不会关闭该通道，便于服务端区分正常半关闭与强制中止、实时唤醒阻塞中的静默上游读。
func (s *Stream) WriteAborted() <-chan struct{} {
	return s.writeAbortCh
}

func (s *Stream) flushConnAccountedLocked() uint64 {
	if s.rHighestOffset > s.rConnAccounted {
		delta := s.rHighestOffset - s.rConnAccounted
		s.rConnAccounted = s.rHighestOffset
		return delta
	}
	return 0
}

func (s *Stream) connAccountedOffset() uint64 {
	s.rMu.Lock()
	off := s.rConnAccounted
	if s.rHighestOffset > off {
		off = s.rHighestOffset
	}
	s.rMu.Unlock()
	return off
}

func (s *Stream) ID() uint64               { return s.id }
func (s *Stream) Target() protocol.Address { return s.target }
func (s *Stream) LocalAddr() net.Addr      { return s.sess.LocalAddr() }
func (s *Stream) RemoteAddr() net.Addr     { return s.sess.RemoteAddr() }

func signalChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Read 从有序环形接收缓冲读取数据，并在应用消费 >= 25% 窗口时自动触发对端窗口更新。
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.rMu.Lock()
		if s.rLen > 0 {
			n := s.readRingLocked(p)
			s.rReadTotal += uint64(n)
			var connCredit uint64
			if s.rReadTotal > s.rConnAccounted {
				connCredit = s.rReadTotal - s.rConnAccounted
				s.rConnAccounted = s.rReadTotal
			}
			needWinUpdate := false
			newMax := s.rReadTotal + s.rMaxWindow
			// 小窗口也必须在额度用尽前发更新，避免双方互等。
			step := min(max(s.rMaxWindow/8, 128<<10), s.rMaxWindow/2)
			if newMax >= s.rAdvertisedMax+step {
				s.rAdvertisedMax = newMax
				needWinUpdate = true
			}
			readDoneNow := s.rLen == 0 && s.rFinReceived && s.rNextOffset >= s.rFinOffset
			s.rMu.Unlock()

			if connCredit > 0 {
				s.sess.onConnBytesConsumed(connCredit)
			}
			if needWinUpdate {
				s.sess.enqueueControlFrame(ReliableFrame{
					Kind:     RFStreamWindow,
					StreamID: s.id,
					Offset:   newMax,
				})
			}
			if readDoneNow {
				s.sess.removeStreamIfDone(s)
			}
			return n, nil
		}
		if s.rErr != nil {
			err := s.rErr
			s.rMu.Unlock()
			return 0, err
		}
		if s.rFinReceived && s.rNextOffset >= s.rFinOffset {
			s.rMu.Unlock()
			s.sess.removeStreamIfDone(s)
			return 0, io.EOF
		}
		if s.rClosed {
			s.rMu.Unlock()
			return 0, net.ErrClosed
		}
		s.rMu.Unlock()

		dl := s.readDeadline.Load()
		if dl > 0 {
			wait := time.Until(time.Unix(0, dl))
			if wait <= 0 {
				return 0, osTimeoutError{}
			}
			tm := time.NewTimer(wait)
			select {
			case <-s.rNotify:
				tm.Stop()
			case <-tm.C:
				return 0, osTimeoutError{}
			case <-s.sess.done:
				tm.Stop()
				return 0, io.EOF
			}
		} else {
			select {
			case <-s.rNotify:
			case <-s.sess.done:
				// 会话关闭后可能还有残留数据，回循环再检查一次
				s.rMu.Lock()
				rem := s.rLen
				err := s.rErr
				s.rMu.Unlock()
				if rem > 0 {
					continue
				}
				if err != nil {
					return 0, err
				}
				return 0, io.EOF
			}
		}
	}
}

// Write 将应用数据写入流发送队列（带反压与 WriteDeadline 支持），并立即唤醒会话发包协程。
func (s *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for written < len(p) {
		s.wMu.Lock()
		if s.wErr != nil {
			err := s.wErr
			s.wMu.Unlock()
			return written, err
		}
		if s.wClosed || s.wFinQueued {
			s.wMu.Unlock()
			return written, net.ErrClosed
		}
		space := s.wMaxQueue - s.wQueuedBytes
		if space > 0 {
			take := len(p) - written
			if take > space {
				take = space
			}
			// 切分成 32KB 池化引用计数块，彻底消除 500Mbps~1Gbps 大流 62MB/s 堆垃圾分配！
			if take > writeChunkSize {
				take = writeChunkSize
			}
			ch := acquireWriteChunk(take)
			copy(ch.buf, p[written:written+take])
			s.wQueue = append(s.wQueue, ch)
			s.wQueuedBytes += take
			written += take
			s.wMu.Unlock()

			s.sess.markStreamWritable(s)
			continue
		}
		s.wMu.Unlock()

		dl := s.writeDeadline.Load()
		if dl > 0 {
			wait := time.Until(time.Unix(0, dl))
			if wait <= 0 {
				return written, osTimeoutError{}
			}
			tm := time.NewTimer(wait)
			select {
			case <-s.wNotify:
				tm.Stop()
			case <-tm.C:
				return written, osTimeoutError{}
			case <-s.sess.done:
				tm.Stop()
				return written, io.ErrClosedPipe
			}
		} else {
			select {
			case <-s.wNotify:
			case <-s.sess.done:
				return written, io.ErrClosedPipe
			}
		}
	}
	return written, nil
}

// CloseWrite 半关闭写方向（发送 FIN，继续允许读取对端剩余回包）。
func (s *Stream) CloseWrite() error {
	s.wMu.Lock()
	if s.wFinQueued || s.wClosed {
		s.wMu.Unlock()
		return nil
	}
	s.wFinQueued = true
	s.wMu.Unlock()
	signalChan(s.wNotify)
	s.sess.markStreamWritable(s)
	return nil
}

// Close 优雅关闭本条流：
// 遵循标准 Go net.Conn / QUIC 语义——绝不发 RESET 破坏自身已写入待排空的发送数据，
// 而是自动触发写方向 FIN 排队让 sendLoop 把缓冲数据全部可靠送达对端，同时释放本端读缓冲。
func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)

		s.wMu.Lock()
		needWakeWrite := false
		s.wClosed = true
		if !s.wFinQueued && !s.wFinSent && s.wErr == nil {
			s.wFinQueued = true
			needWakeWrite = true
		} else if s.wQueuedBytes > 0 || (s.wFinQueued && !s.wFinSent) {
			needWakeWrite = true
		}
		s.wMu.Unlock()
		signalChan(s.wNotify)

		s.rMu.Lock()
		// 若对端尚未发完 FIN（或尚有未收齐空洞），立即告知对端 STOP_SENDING，避免对端大下行流卡死在 st.Write 永久泄漏上游连接与协程
		needStopSending := s.rErr == nil && (!s.rFinReceived || s.rNextOffset < s.rFinOffset)
		s.rClosed = true
		s.rBuf = nil
		s.rLen = 0
		for i := range s.rOOO {
			s.rOOO[i].chunk.Release()
			s.rOOO[i] = oooChunk{}
		}
		s.rOOO = nil
		s.rOOOBufBytes = 0
		connCredit := s.flushConnAccountedLocked()
		s.rMu.Unlock()
		signalChan(s.rNotify)
		if connCredit > 0 {
			s.sess.onConnBytesConsumed(connCredit)
		}
		if needStopSending {
			s.sess.enqueueControlFrame(ReliableFrame{
				Kind:     RFStreamStopSending,
				StreamID: s.id,
				Offset:   0,
			})
		}

		if needWakeWrite {
			s.sess.markStreamWritable(s)
		}
		s.sess.removeStreamIfDone(s)
	})
	return nil
}

// Reset 异常强制中止本条流（丢弃尚未发出的写缓冲并向对端发送 RFStreamReset，用于上游拨号失败/踢人等场景）。
func (s *Stream) Reset(errCode uint64) error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)

		s.wMu.Lock()
		s.wClosed = true
		s.wErr = ErrStreamReset
		for i, ch := range s.wQueue {
			ch.Release()
			s.wQueue[i] = nil
		}
		s.wQueue = nil
		s.wQueuedBytes = 0
		s.wMu.Unlock()
		s.signalWriteAborted()
		signalChan(s.wNotify)

		s.rMu.Lock()
		s.rClosed = true
		s.setResetLocked(ErrStreamReset)
		s.rBuf = nil
		s.rLen = 0
		for i := range s.rOOO {
			s.rOOO[i].chunk.Release()
			s.rOOO[i] = oooChunk{}
		}
		s.rOOO = nil
		s.rOOOBufBytes = 0
		connCredit := s.flushConnAccountedLocked()
		s.rMu.Unlock()
		signalChan(s.rNotify)
		if connCredit > 0 {
			s.sess.onConnBytesConsumed(connCredit)
		}

		s.sess.enqueueControlFrame(ReliableFrame{
			Kind:     RFStreamReset,
			StreamID: s.id,
			Offset:   errCode,
		})
		s.sess.removeStreamIfDone(s)
	})
	return nil
}

func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	_ = s.SetWriteDeadline(t)
	return nil
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		s.readDeadline.Store(0)
	} else {
		s.readDeadline.Store(t.UnixNano())
	}
	signalChan(s.rNotify)
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		s.writeDeadline.Store(0)
	} else {
		s.writeDeadline.Store(t.UnixNano())
	}
	signalChan(s.wNotify)
	return nil
}

// ---- 供 Session 调用的内部收发方法 ----

// popSendData 在会话发包循环中提取最多 maxBytes（同时受对端流控与会话流控约束）的待发分片。
func (s *Stream) popSendData(maxBytes int, connCredit uint64) (frame ReliableFrame, hasFrame bool, morePending bool) {
	finJustSent := false
	// 利用 defer LIFO：先释放 wMu，再在必要时调用 removeStreamIfDone，杜绝与 isFullyDone 的锁重入死锁
	defer func() {
		if finJustSent {
			s.sess.removeStreamIfDone(s)
		}
	}()

	s.wMu.Lock()
	defer s.wMu.Unlock()

	if s.wErr != nil {
		return ReliableFrame{}, false, false
	}

	// 计算可用单流与会话额度
	var peerAvail uint64
	if s.wPeerMaxOff > s.wNextOffset {
		peerAvail = s.wPeerMaxOff - s.wNextOffset
	}
	avail := uint64(maxBytes)
	if peerAvail < avail {
		avail = peerAvail
	}
	if connCredit < avail {
		avail = connCredit
	}

	if s.wQueuedBytes > 0 && avail > 0 {
		take := int(avail)
		if take > s.wQueuedBytes {
			take = s.wQueuedBytes
		}
		var chunk []byte
		var owner *refChunk
		// 95%+ 热路径快切：直接从队首 32KB 池化块零拷贝切片并 Retain，ACK 后自动归池，彻底零分配！
		front := s.wQueue[0]
		if rem := len(front.buf) - s.wHeadOff; rem >= take {
			chunk = front.buf[s.wHeadOff : s.wHeadOff+take]
			front.Retain()
			owner = front
			s.wHeadOff += take
			if s.wHeadOff == len(front.buf) {
				front.Release()
				s.wQueue[0] = nil
				s.wQueue = s.wQueue[1:]
				if len(s.wQueue) == 0 {
					if cap(s.wQueue) > 128 {
						s.wQueue = nil
					} else {
						s.wQueue = s.wQueue[:0]
					}
				}
				s.wHeadOff = 0
			}
		} else {
			owner = acquireWriteChunk(take)
			chunk = owner.buf
			copied := 0
			for copied < take && len(s.wQueue) > 0 {
				f := s.wQueue[0]
				r := len(f.buf) - s.wHeadOff
				need := take - copied
				if r <= need {
					copy(chunk[copied:], f.buf[s.wHeadOff:])
					copied += r
					f.Release()
					s.wQueue[0] = nil
					s.wQueue = s.wQueue[1:]
					if len(s.wQueue) == 0 {
						if cap(s.wQueue) > 128 {
							s.wQueue = nil
						} else {
							s.wQueue = s.wQueue[:0]
						}
					}
					s.wHeadOff = 0
				} else {
					copy(chunk[copied:], f.buf[s.wHeadOff:s.wHeadOff+need])
					s.wHeadOff += need
					copied += need
				}
			}
		}
		s.wQueuedBytes -= take
		off := s.wNextOffset
		s.wNextOffset += uint64(take)

		fin := false
		if s.wQueuedBytes == 0 && s.wFinQueued && !s.wFinSent {
			fin = true
			s.wFinSent = true
			finJustSent = true
		}
		signalChan(s.wNotify)

		more := (s.wQueuedBytes > 0 && s.wPeerMaxOff > s.wNextOffset) || (s.wFinQueued && !s.wFinSent)
		return ReliableFrame{
			Kind:     RFStreamData,
			StreamID: s.id,
			Offset:   off,
			Fin:      fin,
			Data:     chunk,
			Chunk:    owner,
		}, true, more
	}

	if s.wQueuedBytes == 0 && s.wFinQueued && !s.wFinSent {
		s.wFinSent = true
		finJustSent = true
		return ReliableFrame{
			Kind:     RFStreamFin,
			StreamID: s.id,
			Offset:   s.wNextOffset,
		}, true, false
	}

	return ReliableFrame{}, false, false
}

func (s *Stream) hasWritableData() bool {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.wErr != nil {
		return false
	}
	if s.wQueuedBytes > 0 && s.wPeerMaxOff > s.wNextOffset {
		return true
	}
	return s.wQueuedBytes == 0 && s.wFinQueued && !s.wFinSent
}

func (s *Stream) setPeerInitialWindow(initWin uint64) {
	s.wMu.Lock()
	if !s.wPeerWinUpdated {
		s.wPeerMaxOff = initWin
	} else if initWin > s.wPeerMaxOff {
		s.wPeerMaxOff = initWin
	}
	hasMore := s.wQueuedBytes > 0 && s.wPeerMaxOff > s.wNextOffset
	s.wMu.Unlock()
	if hasMore {
		s.sess.markStreamWritable(s)
	}
}

func (s *Stream) onPeerWindowUpdate(maxOff uint64) {
	s.wMu.Lock()
	s.wPeerWinUpdated = true
	advanced := false
	if maxOff > s.wPeerMaxOff {
		s.wPeerMaxOff = maxOff
		advanced = true
	}
	hasMore := s.wQueuedBytes > 0 && s.wPeerMaxOff > s.wNextOffset
	s.wMu.Unlock()
	if advanced && hasMore {
		s.sess.markStreamWritable(s)
	}
}

// onPeerData 接收对端可靠流数据帧，返回 accepted 表示该帧是否已被安全接收（或属于已关流/重复帧）。
// 若流仍打开且数据超出本端已通告接收窗口上限，返回 false 且不写入/不标记 FIN，由外层拒绝确认该包防静默丢数据！
func (s *Stream) onPeerData(offset uint64, data []byte, fin bool) bool {
	end := offset + uint64(len(data))
	if end < offset {
		return false
	}
	s.rMu.Lock()
	if s.rClosed || s.rErr != nil {
		var connCredit uint64
		if len(data) > 0 {
			// 流关闭后晚到的在途数据仍须将新增最高偏移归还会话流控窗口，防止对端 connPeerMaxData 永久枯竭死锁
			if end > s.rHighestOffset && end <= s.rAdvertisedMax+64*1024 {
				s.rHighestOffset = end
				connCredit = s.flushConnAccountedLocked()
			}
		}
		s.rMu.Unlock()
		if connCredit > 0 {
			s.sess.onConnBytesConsumed(connCredit)
		}
		return true
	}

	// 只有数据全部保存后才能推进最高偏移和 FIN，外层据此决定是否 ACK 整个包。
	if end > s.rAdvertisedMax {
		s.rMu.Unlock()
		return false
	}
	if len(data) > 0 && end > s.rNextOffset {
		if offset <= s.rNextOffset {
			s.writeRingLocked(data[s.rNextOffset-offset:])
			s.rNextOffset = end
			s.drainOOOLocked()
		} else if !s.insertOOOLocked(offset, data) {
			s.rMu.Unlock()
			return false
		}
		s.rHighestOffset = max(s.rHighestOffset, end)
	}
	if fin && (!s.rFinReceived || end < s.rFinOffset) {
		s.rFinReceived = true
		s.rFinOffset = end
	}

	doneRead := s.rFinReceived && s.rNextOffset >= s.rFinOffset
	s.rMu.Unlock()

	signalChan(s.rNotify)
	if doneRead {
		s.sess.removeStreamIfDone(s)
	}
	return true
}

func (s *Stream) onPeerFin(finalOffset uint64) bool {
	return s.onPeerData(finalOffset, nil, true)
}

// ResetDone 在流被重置或会话关闭时唤醒上游，正常半关闭和单向停发均不触发。
func (s *Stream) ResetDone() <-chan struct{} {
	s.rMu.Lock()
	defer s.rMu.Unlock()
	if s.resetCh == nil {
		s.resetCh = make(chan struct{})
		if s.rErr != nil {
			close(s.resetCh)
		}
	}
	return s.resetCh
}

func (s *Stream) setResetLocked(err error) {
	if s.rErr != nil {
		return
	}
	s.rErr = err
	if s.resetCh != nil {
		close(s.resetCh)
	}
}

func (s *Stream) onPeerReset(err error) {
	if err == nil {
		err = ErrStreamReset
	}
	s.rMu.Lock()
	s.setResetLocked(err)
	s.rClosed = true
	s.rBuf = nil
	s.rLen = 0
	for i := range s.rOOO {
		s.rOOO[i].chunk.Release()
		s.rOOO[i] = oooChunk{}
	}
	s.rOOO = nil
	s.rOOOBufBytes = 0
	connCredit := s.flushConnAccountedLocked()
	s.rMu.Unlock()
	signalChan(s.rNotify)
	if connCredit > 0 {
		s.sess.onConnBytesConsumed(connCredit)
	}

	s.wMu.Lock()
	if s.wErr == nil {
		s.wErr = err
	}
	for i, ch := range s.wQueue {
		ch.Release()
		s.wQueue[i] = nil
	}
	s.wQueue = nil
	s.wQueuedBytes = 0
	s.wMu.Unlock()
	s.signalWriteAborted()
	signalChan(s.wNotify)
}

// onPeerStopSending 收到对端 FrameStreamStopSending：仅立即中止本端写方向并释放全部 wQueue 缓冲、
// 唤醒阻塞在 Write() 的协程退出（不破坏本端读方向），1 RTT 内彻底消除中途关流导致的服务端连接与协程泄漏。
func (s *Stream) onPeerStopSending(err error) {
	if err == nil {
		err = ErrStreamReset
	}
	s.wMu.Lock()
	if s.wErr == nil {
		s.wErr = err
	}
	for i, ch := range s.wQueue {
		ch.Release()
		s.wQueue[i] = nil
	}
	s.wQueue = nil
	s.wQueuedBytes = 0
	s.wMu.Unlock()
	s.signalWriteAborted()
	signalChan(s.wNotify)
	s.sess.removeStreamIfDone(s)
}

// IsWriteAborted 返回本流写方向是否已被对端通过 STOP_SENDING / Reset 中止（正常 CloseWrite 半关闭返回 false）。
func (s *Stream) IsWriteAborted() bool {
	s.wMu.Lock()
	aborted := s.wErr != nil
	s.wMu.Unlock()
	return aborted
}

func (s *Stream) writeRingLocked(p []byte) {
	need := s.rLen + len(p)
	if need > len(s.rBuf) {
		newCap := len(s.rBuf) * 2
		if newCap < defaultInitStreamRecvBuf {
			newCap = defaultInitStreamRecvBuf
		}
		for newCap < need {
			newCap *= 2
		}
		newBuf := make([]byte, newCap)
		if s.rLen > 0 {
			first := len(s.rBuf) - s.rHead
			if first > s.rLen {
				first = s.rLen
			}
			copy(newBuf, s.rBuf[s.rHead:s.rHead+first])
			if s.rLen > first {
				copy(newBuf[first:], s.rBuf[:s.rLen-first])
			}
		}
		s.rBuf = newBuf
		s.rHead = 0
	}

	tail := (s.rHead + s.rLen) % len(s.rBuf)
	first := len(s.rBuf) - tail
	if first >= len(p) {
		copy(s.rBuf[tail:], p)
	} else {
		copy(s.rBuf[tail:], p[:first])
		copy(s.rBuf[0:], p[first:])
	}
	s.rLen += len(p)
}

func (s *Stream) readRingLocked(p []byte) int {
	n := len(p)
	if n > s.rLen {
		n = s.rLen
	}
	first := len(s.rBuf) - s.rHead
	if first >= n {
		copy(p, s.rBuf[s.rHead:s.rHead+n])
		s.rHead += n
		if s.rHead == len(s.rBuf) {
			s.rHead = 0
		}
	} else {
		copy(p, s.rBuf[s.rHead:s.rHead+first])
		copy(p[first:], s.rBuf[:n-first])
		s.rHead = n - first
	}
	s.rLen -= n
	if s.rLen == 0 {
		s.rHead = 0
		if len(s.rBuf) > 256*1024 {
			s.rBuf = nil
		}
	}
	return n
}

func (s *Stream) insertOOOLocked(offset uint64, data []byte) bool {
	idx := sort.Search(len(s.rOOO), func(i int) bool {
		return s.rOOO[i].offset >= offset
	})
	// 先去重再分配，杜绝重复乱序包白分配缓冲！
	if idx < len(s.rOOO) && s.rOOO[idx].offset == offset && len(s.rOOO[idx].data) >= len(data) {
		return true
	}
	// 乱序区以未兑现的通告额度为界。rMaxWindow 是下一轮更新的目标，缩窗后可能更小。
	if uint64(s.rOOOBufBytes)+uint64(len(data)) > s.rAdvertisedMax-s.rNextOffset {
		return false
	}
	ch := acquireWriteChunk(len(data))
	copy(ch.buf, data)
	s.rOOO = append(s.rOOO, oooChunk{})
	copy(s.rOOO[idx+1:], s.rOOO[idx:])
	s.rOOO[idx] = oooChunk{offset: offset, data: ch.buf, chunk: ch}
	s.rOOOBufBytes += len(data)
	return true
}

func (s *Stream) drainOOOLocked() {
	for len(s.rOOO) > 0 {
		head := s.rOOO[0]
		if head.offset > s.rNextOffset {
			break
		}
		s.rOOO[0] = oooChunk{} // 清除指针防底层数组滞留引用
		s.rOOO = s.rOOO[1:]
		s.rOOOBufBytes -= len(head.data)
		end := head.offset + uint64(len(head.data))
		if end > s.rNextOffset {
			trim := s.rNextOffset - head.offset
			s.writeRingLocked(head.data[trim:])
			s.rNextOffset = end
		}
		head.chunk.Release()
	}
	if len(s.rOOO) == 0 {
		if cap(s.rOOO) > 256 {
			s.rOOO = nil
		} else {
			s.rOOO = s.rOOO[:0]
		}
	}
}

func (s *Stream) isFullyDone() bool {
	s.rMu.Lock()
	rDone := s.rClosed || (s.rFinReceived && s.rNextOffset >= s.rFinOffset && s.rLen == 0)
	s.rMu.Unlock()
	s.wMu.Lock()
	wDone := (s.wFinSent || s.wErr != nil) && s.wQueuedBytes == 0
	s.wMu.Unlock()
	return rDone && wDone
}

// osTimeoutError 实现 net.Error 超时语义，兼容标准库与 mihomo 超时检测。
type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }
