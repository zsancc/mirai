package udpproto

import (
	"sync"
	"time"
)

const (
	minPacketLossThreshold = 3   // 无乱序链路保持极致 3 包快重传
	maxPacketLossThreshold = 128 // 高抖动/ECMP 链路自动抬高乱序容忍上限，杜绝误杀完好包
	maxTrackedAckRanges    = 512
	initSentRingCap        = 256   // 初始仅 ~32KB/会话，高速大流时通过 growLocked 自动倍增至 32768
	maxSentRingCap         = 32768 // 32K 槽 (~4.0MB) 支撑 44MB 在途包 (千兆跨国链路绰绰有余)，空闲自动缩回 256 槽
)

// ==================== 接收端多区间 SACK 跟踪器 ====================

// RecvAckTracker 维护已收到单调包号的降序闭区间列表，零 map 开销生成精确 SACK。
type RecvAckTracker struct {
	mu               sync.Mutex
	ranges           []AckRange // 严格降序、互不相邻，ranges[0].End 为最大已收包号
	largestRecvAt    int64
	ackElicitingCnt  int
	needImmediateAck bool
	ackPending       bool
	ackDeadlineNs    int64
}

func NewRecvAckTracker() *RecvAckTracker {
	return &RecvAckTracker{
		ranges: make([]AckRange, 0, 16),
	}
}

// OnRecv 记录收到的 pktNum，返回是否应当立即发送 ACK（例如发现丢包乱序空洞或累积 2 包）。
func (t *RecvAckTracker) OnRecv(pktNum uint64, ackEliciting bool, nowNs int64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(t.ranges) == 0 {
		t.ranges = append(t.ranges, AckRange{Start: pktNum, End: pktNum})
		t.largestRecvAt = nowNs
	} else {
		prevLargest := t.ranges[0].End
		t.insertRangeLocked(pktNum)
		if pktNum > prevLargest {
			t.largestRecvAt = nowNs
			// 如果新最大包号与之前最大包号之间出现跳号，立刻触发 ACK 加速对端 SACK 补洞！
			if pktNum > prevLargest+1 {
				t.needImmediateAck = true
			}
		} else if pktNum < prevLargest {
			// 乱序包到达，立刻刷新 ACK 消除空洞
			t.needImmediateAck = true
		}
	}

	if ackEliciting {
		t.ackElicitingCnt++
		if !t.ackPending {
			t.ackPending = true
			t.ackDeadlineNs = nowNs + int64(2*time.Millisecond)
		}
		// 顺序高速收包每 4 包（或 2ms）合并发 1 个 ACK，将回程 ACK 频率和发送端锁开销减半；
		// 出现乱序/跳号时上面已置 needImmediateAck=true 零延迟回报！
		if t.ackElicitingCnt >= 4 {
			t.needImmediateAck = true
		}
	}
	return t.needImmediateAck
}

func (t *RecvAckTracker) insertRangeLocked(pktNum uint64) {
	// 绝大多数包都在最前端（ranges[0].End + 1），做 O(1) 快路径
	if len(t.ranges) > 0 {
		r0 := &t.ranges[0]
		if pktNum == r0.End+1 {
			r0.End = pktNum
			return
		}
		if pktNum > r0.End+1 {
			t.ranges = append(t.ranges, AckRange{})
			copy(t.ranges[1:], t.ranges)
			t.ranges[0] = AckRange{Start: pktNum, End: pktNum}
			if len(t.ranges) > maxTrackedAckRanges {
				t.ranges = t.ranges[:maxTrackedAckRanges]
			}
			return
		}
		if pktNum >= r0.Start && pktNum <= r0.End {
			return
		}
	}

	// 乱序插洞并自动合并相邻区间
	idx := 0
	for idx < len(t.ranges) && pktNum < t.ranges[idx].Start {
		idx++
	}
	if idx < len(t.ranges) && pktNum >= t.ranges[idx].Start && pktNum <= t.ranges[idx].End {
		return
	}

	mergeHigh := idx > 0 && pktNum+1 == t.ranges[idx-1].Start
	mergeLow := idx < len(t.ranges) && pktNum == t.ranges[idx].End+1

	switch {
	case mergeHigh && mergeLow:
		t.ranges[idx-1].Start = t.ranges[idx].Start
		copy(t.ranges[idx:], t.ranges[idx+1:])
		t.ranges = t.ranges[:len(t.ranges)-1]
	case mergeHigh:
		t.ranges[idx-1].Start = pktNum
	case mergeLow:
		t.ranges[idx].End = pktNum
	default:
		if len(t.ranges) >= maxTrackedAckRanges && idx >= maxTrackedAckRanges {
			return
		}
		t.ranges = append(t.ranges, AckRange{})
		copy(t.ranges[idx+1:], t.ranges[idx:])
		t.ranges[idx] = AckRange{Start: pktNum, End: pktNum}
		if len(t.ranges) > maxTrackedAckRanges {
			t.ranges = t.ranges[:maxTrackedAckRanges]
		}
	}
}

// ShouldSendAck 判断当前时刻是否应发送 ACK，同时返回距离延迟 ACK 到期的时间。
func (t *RecvAckTracker) ShouldSendAck(nowNs int64) (sendNow bool, nextDue time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.ackPending || len(t.ranges) == 0 {
		return false, 0
	}
	if t.needImmediateAck || nowNs >= t.ackDeadlineNs {
		return true, 0
	}
	return false, time.Duration(t.ackDeadlineNs - nowNs)
}

// PruneUpTo 依据 RFC 9000 Section 13.2.4：当对端已确认收到本端发出的含 LargestAcked=confirmed 的 ACK 包后，
// 立即剪除所有已陈旧的历史空洞（r.End <= confirmed），彻底消灭单调包号永不复用导致的“僵尸 SACK 空洞”！
func (t *RecvAckTracker) PruneUpTo(confirmed uint64) {
	if confirmed == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.ranges) <= 1 {
		return
	}
	// 找到首个 r.End <= confirmed 的位置，保留它作为底线锚点（或如果它是 ranges[0] 则保留 ranges[0]），剪掉其后所有更老区间
	cut := len(t.ranges)
	for i := 1; i < len(t.ranges); i++ {
		if t.ranges[i].End <= confirmed {
			cut = i
			break
		}
	}
	if cut < len(t.ranges) {
		t.ranges = t.ranges[:cut]
	}
}

// RangeCount 返回当前跟踪的 SACK 区间总数（用于触发低频 PING 协助剪枝老空洞）。
func (t *RecvAckTracker) RangeCount() int {
	t.mu.Lock()
	n := len(t.ranges)
	t.mu.Unlock()
	return n
}

// BuildAckFrameInto 将当前 SACK 帧写入调用方复用切片 dst（0 堆分配）并复位 pending 标志。
func (t *RecvAckTracker) BuildAckFrameInto(dst []AckRange, maxRanges int, nowNs int64) (AckFrame, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.ranges) == 0 {
		return AckFrame{}, false
	}
	if maxRanges <= 0 || maxRanges > MaxAckRanges {
		maxRanges = MaxAckRanges
	}
	cnt := len(t.ranges)
	if cnt > maxRanges {
		cnt = maxRanges
	}
	if cap(dst) < cnt {
		dst = make([]AckRange, cnt)
	} else {
		dst = dst[:cnt]
	}
	copy(dst, t.ranges[:cnt])

	delayUs := uint64(0)
	if nowNs > t.largestRecvAt {
		delayUs = uint64((nowNs - t.largestRecvAt) / 1000)
	}
	t.ackElicitingCnt = 0
	t.needImmediateAck = false
	t.ackPending = false

	return AckFrame{
		LargestAcked: dst[0].End,
		AckDelayUs:   delayUs,
		Ranges:       dst,
	}, true
}

// ==================== 发送端 O(1) 环形在途包跟踪与 SACK 判丢 ====================

type ReliableFrameKind uint8

const (
	RFStreamOpen ReliableFrameKind = iota + 1
	RFStreamData
	RFStreamFin
	RFStreamReset
	RFStreamStopSending
	RFStreamWindow
	RFConnWindow
	RFMigrate
)

// ReliableFrame 表示一条需要可靠送达（若所在包丢了需原样重传）的轻量帧记录。
type ReliableFrame struct {
	Kind     ReliableFrameKind
	StreamID uint64
	Offset   uint64 // StreamData offset / FinalOffset / MaxOffset / MaxData / ErrCode / MigrateSeq
	Fin      bool
	Data     []byte    // 仅 RFStreamData 持有引用；RFStreamOpen 存编码后的 Address+InitWindow
	Chunk    *refChunk // 可选：归属的 32KB 池化写块，ACK 确认释放时自动归池实现 0 GC！
}

func (rf *ReliableFrame) Release() {
	if rf.Chunk != nil {
		rf.Chunk.Release()
		rf.Chunk = nil
	}
	rf.Data = nil
}

// detachLargeChunk 在帧被判丢进入重传队列前，将其从共享的 16KB 大块中解绑拷入 1.5KB 小块并立刻归还大块，
// 彻底消灭跨国丢包下“1 个重传包锁死整块 16KB 大内存”的 12× 活堆放大效应！
func (rf *ReliableFrame) detachLargeChunk() {
	if rf.Kind != RFStreamData || rf.Chunk == nil || len(rf.Data) == 0 {
		return
	}
	if cap(rf.Chunk.buf) <= smallChunkSize || len(rf.Data) > smallChunkSize {
		return
	}
	small := acquireWriteChunk(len(rf.Data))
	copy(small.buf, rf.Data)
	rf.Chunk.Release()
	rf.Chunk = small
	rf.Data = small.buf
}

type sentSlotState uint8

const (
	slotEmpty sentSlotState = iota
	slotInFlight
	slotAcked
	slotLost
)

type sentPacketSlot struct {
	state          sentSlotState
	hasFirst       bool
	ackEliciting   bool
	wireBytes      uint16
	pktNum         uint64
	sentAt         int64
	delivBytesAt   uint64
	delivTimeAt    int64
	ackLargestSent uint64        // 本包若携带 ACK 帧，记录其 LargestAcked（对端确认本包时触发接收端 SACK 剪枝）
	firstFrame     ReliableFrame // 99.9% 大数据包仅含 1 个 RFStreamData，单帧内联 0 堆分配且单槽体积直降 57%！
	extraFrames    []ReliableFrame
}

func (sl *sentPacketSlot) clearFrames() {
	if sl.hasFirst {
		sl.firstFrame.Release()
		sl.firstFrame = ReliableFrame{}
		sl.hasFirst = false
	}
	for i := range sl.extraFrames {
		sl.extraFrames[i].Release()
	}
	sl.extraFrames = nil
}

func (sl *sentPacketSlot) appendLostTo(dst []ReliableFrame) []ReliableFrame {
	if sl.hasFirst {
		sl.firstFrame.detachLargeChunk()
		dst = append(dst, sl.firstFrame)
		sl.firstFrame = ReliableFrame{}
		sl.hasFirst = false
	}
	if len(sl.extraFrames) > 0 {
		for i := range sl.extraFrames {
			sl.extraFrames[i].detachLargeChunk()
		}
		dst = append(dst, sl.extraFrames...)
		sl.extraFrames = nil
	}
	return dst
}

// SentPacketTracker 使用按 pktNum 索引的动态环形数组跟踪全部在途包，
// 实现 O(1) 插入/查表/头部回收，零 B-Tree 与 map 分配开销。
type SentPacketTracker struct {
	mu sync.Mutex

	ring            []sentPacketSlot
	mask            uint64
	maxCap          int
	nextPktNum      uint64
	smallestUnacked uint64
	largestAcked    uint64
	hasLargestAcked bool

	inFlightBytes       int
	inFlightAckElicit   int
	lastAckElicitSentAt int64

	// 自适应乱序容忍门限（RFC 9002 / Linux RACK 同源）：
	// 无乱序时=3；检测到真实乱序到达或虚假判丢(Spurious Loss)时自动抬高，防止高抖动/ECMP 下误杀完好包！
	pktLossThreshold uint64
	lastReorderAt    int64
	recentLostPkts   [32]uint64
	recentLostIdx    int

	// 精确交付速率状态（供 Mirai-BBR+ 计算 deliveryRate）
	deliveredBytes uint64
	deliveredTime  int64
}

func NewSentPacketTracker() *SentPacketTracker {
	return NewSentPacketTrackerWithMaxCap(maxSentRingCap)
}

// NewSentPacketTrackerWithMaxCap 允许按宿主机/容器内存档位限制环形槽上限（0 表示默认 maxSentRingCap；须为 2 的幂，128MB 小机如 8192≈1MB）。
func NewSentPacketTrackerWithMaxCap(maxCap int) *SentPacketTracker {
	if maxCap <= 0 || maxCap > maxSentRingCap {
		maxCap = maxSentRingCap
	}
	if maxCap < initSentRingCap {
		maxCap = initSentRingCap
	}
	// 向下规整至 2 的幂（保证 bitmask 索引正确）
	pow := initSentRingCap
	for pow*2 <= maxCap {
		pow *= 2
	}
	return &SentPacketTracker{
		ring:             make([]sentPacketSlot, initSentRingCap),
		mask:             initSentRingCap - 1,
		maxCap:           pow,
		nextPktNum:       1,
		smallestUnacked:  1,
		pktLossThreshold: minPacketLossThreshold,
	}
}

// HasRingCapacity 判断在途包号跨度是否仍留有充足环形槽空间（为高优先 ACK/重传预留 txBatchCap 缓冲），
// 防止 64MB/128MB 小机在极端乱序丢包下写穿环形槽覆盖未确认帧导致流死锁！
func (s *SentPacketTracker) HasRingCapacity() bool {
	s.mu.Lock()
	limit := s.maxCap
	if limit <= 0 {
		limit = maxSentRingCap
	}
	used := s.nextPktNum - s.smallestUnacked
	s.mu.Unlock()
	reserve := uint64(txBatchCap * 2)
	if uint64(limit) <= reserve {
		return used < uint64(limit)
	}
	return used < uint64(limit)-reserve
}

func (s *SentPacketTracker) growLocked() bool {
	limit := s.maxCap
	if limit <= 0 {
		limit = maxSentRingCap
	}
	if len(s.ring) >= limit {
		return false
	}
	newCap := len(s.ring) * 2
	newRing := make([]sentPacketSlot, newCap)
	newMask := uint64(newCap - 1)
	for p := s.smallestUnacked; p < s.nextPktNum; p++ {
		old := &s.ring[p&s.mask]
		if old.state != slotEmpty && old.pktNum == p {
			newRing[p&newMask] = *old
		}
	}
	s.ring = newRing
	s.mask = newMask
	return true
}

// AllocPktNum 分配下一个单调递增包号。
func (s *SentPacketTracker) AllocPktNum() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.nextPktNum
	s.nextPktNum++
	return p
}

// OnPacketSent 登记一个刚发出的 UDP 包。
func (s *SentPacketTracker) OnPacketSent(pktNum uint64, wireBytes int, ackEliciting bool, frames []ReliableFrame, nowNs int64) {
	s.OnPacketSentWithAck(pktNum, wireBytes, ackEliciting, 0, frames, nowNs)
}

// OnPacketSentWithAck 登记刚发出的 UDP 包及可选捎带的 ACK 最大确认号。
func (s *SentPacketTracker) OnPacketSentWithAck(pktNum uint64, wireBytes int, ackEliciting bool, ackLargestSent uint64, frames []ReliableFrame, nowNs int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trackSentLocked(pktNum, wireBytes, ackEliciting, ackLargestSent, frames, nowNs)
}

// AllocAndTrackSent 单锁合并包号分配与在途登记，消除高速发包热路径的重复加锁。
func (s *SentPacketTracker) AllocAndTrackSent(wireBytes int, ackEliciting bool, ackLargestSent uint64, frames []ReliableFrame, nowNs int64) uint64 {
	s.mu.Lock()
	p := s.nextPktNum
	s.nextPktNum++
	s.trackSentLocked(p, wireBytes, ackEliciting, ackLargestSent, frames, nowNs)
	s.mu.Unlock()
	return p
}

func (s *SentPacketTracker) trackSentLocked(pktNum uint64, wireBytes int, ackEliciting bool, ackLargestSent uint64, frames []ReliableFrame, nowNs int64) {
	// 纯 ACK 只消耗包号，不等待对端再确认。让空环前沿随包号前进，
	// 有在途数据时保留原前沿，绝不因 ACK 绕环而覆盖待重传帧。
	// 迁移和保活探针可在满环时发出，此时也不占用可靠槽位。
	if len(frames) == 0 && (!ackEliciting || pktNum >= s.smallestUnacked+uint64(s.maxCap)) {
		if pktNum == s.smallestUnacked {
			s.smallestUnacked++
		}
		return
	}
	for pktNum >= s.smallestUnacked+uint64(len(s.ring)) {
		if !s.growLocked() {
			// 极端保护：强制回收最老槽位避免覆盖未确认数据
			s.advanceSmallestLocked()
			if pktNum >= s.smallestUnacked+uint64(len(s.ring)) {
				break
			}
		}
	}

	slot := &s.ring[pktNum&s.mask]
	if slot.state == slotInFlight {
		if slot.ackEliciting {
			s.inFlightBytes -= int(slot.wireBytes)
			if s.inFlightBytes < 0 {
				s.inFlightBytes = 0
			}
			s.inFlightAckElicit--
			if s.inFlightAckElicit < 0 {
				s.inFlightAckElicit = 0
			}
		}
		slot.clearFrames()
	}
	// 在途包清空后，下一批的交付计时从重新发送开始。
	// 同一批尚未收到确认的包使用同一个起点。
	if ackEliciting && s.inFlightAckElicit == 0 {
		s.deliveredTime = nowNs
	}
	*slot = sentPacketSlot{
		state:          slotInFlight,
		pktNum:         pktNum,
		sentAt:         nowNs,
		wireBytes:      uint16(wireBytes),
		ackEliciting:   ackEliciting,
		delivBytesAt:   s.deliveredBytes,
		delivTimeAt:    s.deliveredTime,
		ackLargestSent: ackLargestSent,
	}
	if n := len(frames); n > 0 {
		slot.hasFirst = true
		slot.firstFrame = frames[0]
		if n > 1 {
			slot.extraFrames = append([]ReliableFrame(nil), frames[1:]...)
		}
	}
	if slot.delivTimeAt == 0 {
		slot.delivTimeAt = nowNs
	}
	// RFC 9002 §7：仅 ack-eliciting 包（含可靠帧/Datagram/Ping）计入在途拥塞字节，纯 ACK 包不占用 cwnd
	if ackEliciting {
		s.inFlightBytes += wireBytes
		s.inFlightAckElicit++
		s.lastAckElicitSentAt = nowNs
	}
}

// AckOutcome 返回处理单个 AckFrame 产出的全部统计与待重传帧。
type AckOutcome struct {
	AckedBytes       int
	LostBytes        int
	RTTSample        time.Duration
	AckDelay         time.Duration
	DeliveryRateBps  float64
	ConfirmedPeerPkt uint64 // 本次被对端确认的包中所携带的最大 ackLargestSent，用于接收端剪枝老 SACK 空洞
	LostFrames       []ReliableFrame
}

// OnAckReceived 处理对端发来的多区间 SACK，瞬间完成确认、RTT 采样、交付率测算与快速丢包回收。
func (s *SentPacketTracker) OnAckReceived(ack AckFrame, rttStats *RTTStats, nowNs int64) AckOutcome {
	var out AckOutcome
	if len(ack.Ranges) == 0 {
		return out
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prevLargest := s.largestAcked
	hadPrevLargest := s.hasLargestAcked
	if !s.hasLargestAcked || ack.LargestAcked > s.largestAcked {
		s.largestAcked = ack.LargestAcked
		s.hasLargestAcked = true
	}

	// 0. 检测虚假判丢（Spurious Loss）：若此前已判丢并移出环形槽的包号如今竟然完好出现在 ACK 中，
	// 立即按真实乱序跨度动态抬高 pktLossThreshold！
	for i := range s.recentLostPkts {
		lp := s.recentLostPkts[i]
		if lp == 0 {
			continue
		}
		for _, r := range ack.Ranges {
			if lp >= r.Start && lp <= r.End {
				s.recentLostPkts[i] = 0
				if s.largestAcked > lp {
					span := s.largestAcked - lp + 2
					if span > maxPacketLossThreshold {
						span = maxPacketLossThreshold
					}
					if span > s.pktLossThreshold {
						s.pktLossThreshold = span
					}
					s.lastReorderAt = nowNs
				}
				break
			}
		}
	}

	var bestDelivBytes uint64
	var bestDelivTime int64
	var newlyAckedLargest bool

	// 1. 按 SACK 区间确认所有已送达包，并探测真实乱序到达（p < prevLargest）
	for _, r := range ack.Ranges {
		start := r.Start
		end := r.End
		if end < s.smallestUnacked {
			continue
		}
		if start < s.smallestUnacked {
			start = s.smallestUnacked
		}
		if end >= s.nextPktNum {
			end = s.nextPktNum - 1
		}
		for p := start; p <= end; p++ {
			slot := &s.ring[p&s.mask]
			if slot.pktNum != p {
				continue
			}
			if slot.state == slotLost {
				slot.state = slotAcked
				if s.largestAcked > p {
					span := s.largestAcked - p + 2
					if span > maxPacketLossThreshold {
						span = maxPacketLossThreshold
					}
					if span > s.pktLossThreshold {
						s.pktLossThreshold = span
					}
					s.lastReorderAt = nowNs
				}
				continue
			}
			if slot.state != slotInFlight {
				continue
			}
			// 仅当该包严格早于上一轮已确认最大包号 prevLargest 时，才确认为链路自然乱序！
			if hadPrevLargest && p < prevLargest {
				span := prevLargest - p + 2
				if span > maxPacketLossThreshold {
					span = maxPacketLossThreshold
				}
				if span > s.pktLossThreshold {
					s.pktLossThreshold = span
				}
				s.lastReorderAt = nowNs
			}
			slot.state = slotAcked
			wb := int(slot.wireBytes)
			if slot.ackEliciting {
				s.inFlightBytes -= wb
				if s.inFlightBytes < 0 {
					s.inFlightBytes = 0
				}
				s.inFlightAckElicit--
				if s.inFlightAckElicit < 0 {
					s.inFlightAckElicit = 0
				}
				out.AckedBytes += wb
				s.deliveredBytes += uint64(wb)
				s.deliveredTime = nowNs
			}

			if p == ack.LargestAcked {
				newlyAckedLargest = true
				if nowNs > slot.sentAt {
					out.RTTSample = time.Duration(nowNs - slot.sentAt)
					out.AckDelay = time.Duration(ack.AckDelayUs) * time.Microsecond
				}
			}
			if slot.delivTimeAt > 0 && (bestDelivTime == 0 || slot.delivTimeAt < bestDelivTime) {
				bestDelivTime = slot.delivTimeAt
				bestDelivBytes = slot.delivBytesAt
			}
			if slot.ackLargestSent > out.ConfirmedPeerPkt {
				out.ConfirmedPeerPkt = slot.ackLargestSent
			}
			slot.clearFrames() // 及时释放数据切片引用，降低 GC 压力
		}
	}

	if newlyAckedLargest && out.RTTSample > 0 {
		rttStats.Update(out.RTTSample, out.AckDelay, nowNs)
	}

	if out.AckedBytes > 0 && bestDelivTime > 0 && nowNs > bestDelivTime {
		dtSec := float64(nowNs-bestDelivTime) / 1e9
		// 要求时间跨度 >= 5ms，避免 1ms ACK 聚合产生虚假带宽尖峰干扰拥塞控制
		if dtSec >= 0.005 && s.deliveredBytes > bestDelivBytes {
			out.DeliveryRateBps = float64(s.deliveredBytes-bestDelivBytes) / dtSec
		}
	}

	// 若连续 4 秒未再观测到乱序，将乱序容忍门限平滑回落向 minPacketLossThreshold
	if s.pktLossThreshold > minPacketLossThreshold && s.lastReorderAt > 0 && nowNs-s.lastReorderAt > int64(4*time.Second) {
		s.pktLossThreshold = (s.pktLossThreshold + minPacketLossThreshold) / 2
		if s.pktLossThreshold < minPacketLossThreshold {
			s.pktLossThreshold = minPacketLossThreshold
		}
		s.lastReorderAt = nowNs
	}

	// 2. 依据自适应 Packet Threshold 与 Time Threshold 瞬间标出所有真实丢失包并提取重传帧
	lossTimeTh := int64(rttStats.LossTimeThreshold())
	pktTh := s.pktLossThreshold
	for p := s.smallestUnacked; p < s.largestAcked && p < s.nextPktNum; p++ {
		slot := &s.ring[p&s.mask]
		if slot.state != slotInFlight || slot.pktNum != p {
			continue
		}
		pktLost := s.largestAcked >= p+pktTh
		timeLost := nowNs-slot.sentAt >= lossTimeTh
		if !pktLost && !timeLost {
			break // 后续包更新且未越过门限，直接早停！
		}
		slot.state = slotLost
		s.recentLostPkts[s.recentLostIdx] = p
		s.recentLostIdx = (s.recentLostIdx + 1) % len(s.recentLostPkts)
		wb := int(slot.wireBytes)
		if slot.ackEliciting {
			s.inFlightBytes -= wb
			if s.inFlightBytes < 0 {
				s.inFlightBytes = 0
			}
			s.inFlightAckElicit--
			if s.inFlightAckElicit < 0 {
				s.inFlightAckElicit = 0
			}
			out.LostBytes += wb
		}
		out.LostFrames = slot.appendLostTo(out.LostFrames)
	}

	s.advanceSmallestLocked()
	return out
}

// DetectTimeLoss 扫描超时未确认的早期在途包（例如无新 ACK 到达时的时间判丢或 PTO 尾包探测）。
func (s *SentPacketTracker) DetectTimeLoss(rttStats *RTTStats, nowNs int64) (lostBytes int, lostFrames []ReliableFrame, nextTimeout time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.inFlightAckElicit == 0 {
		return 0, nil, 0
	}

	lossTh := int64(rttStats.LossTimeThreshold())
	ptoNs := int64(rttStats.PTO())

	// 若有比 largestAcked 更早的包超过 TimeThreshold，直接判丢
	if s.hasLargestAcked {
		for p := s.smallestUnacked; p < s.largestAcked && p < s.nextPktNum; p++ {
			slot := &s.ring[p&s.mask]
			if slot.state != slotInFlight || slot.pktNum != p {
				continue
			}
			age := nowNs - slot.sentAt
			if age >= lossTh {
				slot.state = slotLost
				wb := int(slot.wireBytes)
				if slot.ackEliciting {
					s.inFlightBytes -= wb
					if s.inFlightBytes < 0 {
						s.inFlightBytes = 0
					}
					s.inFlightAckElicit--
					if s.inFlightAckElicit < 0 {
						s.inFlightAckElicit = 0
					}
					lostBytes += wb
				}
				lostFrames = slot.appendLostTo(lostFrames)
			} else {
				rem := time.Duration(lossTh - age)
				if nextTimeout == 0 || rem < nextTimeout {
					nextTimeout = rem
				}
				break
			}
		}
		s.advanceSmallestLocked()
	}

	// 尾包 PTO 探测：若最早未确认包超过 PTO 仍无响应，提取最多 4 个含可靠帧的在途包重传（不重置窗口！），
	// 同时无重传放大风险的纯无可靠帧包（如纯 Datagram / Ping）可顺带释放 inFlightBytes（单次至多 64 包）。
	if s.inFlightAckElicit > 0 && nowNs-s.lastAckElicitSentAt >= ptoNs {
		requeued := 0
		unreliableReaped := 0
		for p := s.smallestUnacked; p < s.nextPktNum && requeued < 4 && unreliableReaped < 64; p++ {
			slot := &s.ring[p&s.mask]
			if slot.state != slotInFlight || slot.pktNum != p {
				continue
			}
			if nowNs-slot.sentAt < ptoNs {
				break
			}
			hasRel := slot.hasFirst
			slot.state = slotLost
			wb := int(slot.wireBytes)
			if slot.ackEliciting {
				s.inFlightBytes -= wb
				if s.inFlightBytes < 0 {
					s.inFlightBytes = 0
				}
				s.inFlightAckElicit--
				if s.inFlightAckElicit < 0 {
					s.inFlightAckElicit = 0
				}
				lostBytes += wb
			}
			lostFrames = slot.appendLostTo(lostFrames)
			if hasRel {
				requeued++
			} else {
				unreliableReaped++
			}
		}
		s.advanceSmallestLocked()
		s.lastAckElicitSentAt = nowNs
	}

	if s.inFlightAckElicit > 0 {
		ptoDue := time.Duration(s.lastAckElicitSentAt + ptoNs - nowNs)
		if ptoDue < 5*time.Millisecond {
			ptoDue = 5 * time.Millisecond
		}
		if nextTimeout == 0 || ptoDue < nextTimeout {
			nextTimeout = ptoDue
		}
	}
	return lostBytes, lostFrames, nextTimeout
}

func (s *SentPacketTracker) advanceSmallestLocked() {
	for s.smallestUnacked < s.nextPktNum {
		slot := &s.ring[s.smallestUnacked&s.mask]
		if slot.state == slotInFlight && slot.pktNum == s.smallestUnacked {
			break
		}
		*slot = sentPacketSlot{}
		s.smallestUnacked++
	}
	// 空闲自动缩容：所有在途包均已确认清空且 ring 曾扩至 >1024 槽时，立刻回收内存至 256 槽 (~32KB)！
	if s.inFlightBytes == 0 && s.smallestUnacked == s.nextPktNum && len(s.ring) > 1024 {
		s.ring = make([]sentPacketSlot, initSentRingCap)
		s.mask = initSentRingCap - 1
	}
}

func (s *SentPacketTracker) InFlightBytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inFlightBytes
}

func (s *SentPacketTracker) HasInFlightAckEliciting() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inFlightAckElicit > 0
}

// OldestInFlightAckElicitingSentAt 返回当前最早一个尚未确认的 ack-eliciting 在途包的发送时间戳（UnixNano），
// 供黑洞逃逸检测确认「在途包自身已等待至少 BlackholeTimeout 仍无回包」，杜绝静默后再发新包时的误触发。
func (s *SentPacketTracker) OldestInFlightAckElicitingSentAt() (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlightAckElicit <= 0 {
		return 0, false
	}
	for p := s.smallestUnacked; p < s.nextPktNum; p++ {
		slot := &s.ring[p&s.mask]
		if slot.state == slotInFlight && slot.pktNum == p && slot.ackEliciting {
			return slot.sentAt, true
		}
	}
	return 0, false
}

// ReleaseAll 在会话关闭时释放所有仍在途槽位持有的池化 Chunk 引用，确保 0 内存泄漏。
func (s *SentPacketTracker) ReleaseAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.ring {
		if s.ring[i].state == slotInFlight {
			s.ring[i].clearFrames()
			s.ring[i].state = slotEmpty
		}
	}
	s.inFlightBytes = 0
	s.inFlightAckElicit = 0
}
