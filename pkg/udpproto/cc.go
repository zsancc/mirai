package udpproto

import (
	"math"
	"slices"
	"sync"
	"time"
)

const (
	defaultInitialRTT = 150 * time.Millisecond
	minPTO            = 25 * time.Millisecond
	maxPTO            = 2 * time.Second
	maxAckDelay       = 4 * time.Millisecond
)

// RTTStats 维护抗伪低跳变的精确往返时延估算（移植 tcp_mirai v2.2 三样本滤波思想）。
type RTTStats struct {
	mu            sync.RWMutex
	hasSample     bool
	managedMinRTT bool // 由 MiraiCC 托管空闲刷新与按需 ProbeRTT 时，关闭满载 115% 盲目漂移
	latestRTT     time.Duration
	sampledAt     int64
	sampleSeq     uint64
	srtt          time.Duration
	rttvar        time.Duration
	minRTT        time.Duration
	minRTTAt      int64
	lowCandidate  time.Duration
	lowCandCnt    int
}

// SetManagedMinRTT 切换是否由拥塞控制器的空闲刷新与按需 ProbeRTT 统一管理 minRTT 过期刷新。
func (r *RTTStats) SetManagedMinRTT(v bool) {
	r.mu.Lock()
	r.managedMinRTT = v
	r.mu.Unlock()
}

func NewRTTStats() *RTTStats {
	return &RTTStats{
		srtt:   defaultInitialRTT,
		rttvar: defaultInitialRTT / 2,
		minRTT: defaultInitialRTT,
	}
}

func (r *RTTStats) Update(sample time.Duration, ackDelay time.Duration, nowNs int64) {
	if sample <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.sampleSeq++
	r.sampledAt = nowNs
	if !r.hasSample {
		r.hasSample = true
		r.latestRTT = sample
		r.srtt = sample
		r.rttvar = sample / 2
		r.minRTT = sample
		r.minRTTAt = nowNs
		return
	}

	// 仅在不低于 minRTT 时扣减对端处理延迟，避免过扣产生伪低 RTT
	adj := sample
	if ackDelay > 0 && ackDelay <= maxAckDelay*4 && sample > r.minRTT+ackDelay {
		adj = sample - ackDelay
	}
	r.latestRTT = adj

	// 3 样本抗伪低 RTT 滤波（防止偶发异常低样本把 minRTT 锁死）
	if adj < r.minRTT {
		// 小幅下降直接采信；大幅突降超过 25% 需连续 3 样本确认
		if adj*4 >= r.minRTT*3 || (!r.managedMinRTT && nowNs-r.minRTTAt > int64(10*time.Second)) {
			r.minRTT = adj
			r.minRTTAt = nowNs
			r.lowCandCnt = 0
		} else {
			if r.lowCandCnt == 0 || adj < r.lowCandidate {
				r.lowCandidate = adj
			}
			r.lowCandCnt++
			if r.lowCandCnt >= 3 {
				r.minRTT = r.lowCandidate
				r.minRTTAt = nowNs
				r.lowCandCnt = 0
			}
		}
	} else {
		r.lowCandCnt = 0
		// 未托管刷新时保留 10 秒 115% 被动漂移；托管时交由空闲刷新与按需 ProbeRTT，防止满载站立队列被吞进 minRTT。
		if !r.managedMinRTT && nowNs-r.minRTTAt > int64(10*time.Second) && adj < r.minRTT*115/100 {
			r.minRTT = adj
			r.minRTTAt = nowNs
		}
	}

	diff := r.srtt - adj
	if diff < 0 {
		diff = -diff
	}
	r.rttvar = (3*r.rttvar + diff) / 4
	r.srtt = (7*r.srtt + adj) / 8
}

func (r *RTTStats) Snapshot() (srtt, minRTT, latestRTT, rttvar time.Duration) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.srtt, r.minRTT, r.latestRTT, r.rttvar
}

// HasSample 返回是否已采到至少一个真实 RTT 样本（区分假默认值 defaultInitialRTT）。
func (r *RTTStats) HasSample() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.hasSample
}

// LossTimeThreshold 返回 RFC 9002 时间判丢阈值：max(9/8 * max(srtt, latest), 10ms)。
func (r *RTTStats) LossTimeThreshold() time.Duration {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m := r.srtt
	if r.latestRTT > m {
		m = r.latestRTT
	}
	th := m * 9 / 8
	if th < 10*time.Millisecond {
		th = 10 * time.Millisecond
	}
	return th
}

// PTO 返回尾包探测超时时间：srtt + max(4*rttvar, 10ms) + maxAckDelay。
func (r *RTTStats) PTO() time.Duration {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v := 4 * r.rttvar
	if v < 10*time.Millisecond {
		v = 10 * time.Millisecond
	}
	pto := r.srtt + v + maxAckDelay
	if pto < minPTO {
		pto = minPTO
	}
	if pto > maxPTO {
		pto = maxPTO
	}
	return pto
}

// CongestionController 统一抽象 UDP 拥塞控制引擎（默认自研统一融合引擎 MiraiCC，兼容可选 Brutal）。
type CongestionController interface {
	OnAck(ackedBytes int, lostBytes int, deliveryRateBps float64, srtt, minRTT, rttvar time.Duration, inFlightBytes int, nowNs int64)
	PacingRateBps() float64
	CongestionWindow() int
	SetMaxCwnd(maxBytes int)
	LossRate() float64
	Name() string
}

// lossWindow 用 10 个等宽时间桶构建精确滑动丢包统计，零内存分配。
type lossWindow struct {
	bucketNs int64
	curIdx   int
	curStart int64
	acked    [10]int64
	lost     [10]int64
}

func newLossWindow(bucket time.Duration) lossWindow {
	return lossWindow{bucketNs: int64(bucket)}
}

func (w *lossWindow) advance(nowNs int64) {
	if w.curStart == 0 {
		w.curStart = nowNs
		return
	}
	if nowNs <= w.curStart {
		return
	}
	steps := int((nowNs - w.curStart) / w.bucketNs)
	if steps <= 0 {
		return
	}
	if steps >= len(w.acked) {
		w.acked = [10]int64{}
		w.lost = [10]int64{}
		w.curIdx = 0
		w.curStart = nowNs
		return
	}
	for i := 0; i < steps; i++ {
		w.curIdx = (w.curIdx + 1) % len(w.acked)
		w.acked[w.curIdx] = 0
		w.lost[w.curIdx] = 0
	}
	w.curStart += int64(steps) * w.bucketNs
}

func (w *lossWindow) add(ackedBytes, lostBytes int, nowNs int64) {
	w.advance(nowNs)
	w.acked[w.curIdx] += int64(ackedBytes)
	w.lost[w.curIdx] += int64(lostBytes)
}

func (w *lossWindow) rate(nowNs int64) float64 {
	w.advance(nowNs)
	var a, l int64
	for i := range w.acked {
		a += w.acked[i]
		l += w.lost[i]
	}
	tot := a + l
	if tot <= 0 {
		return 0
	}
	return float64(l) / float64(tot)
}

// ==================== 自研统一融合引擎：MiraiCC（融合 BBRv2/tcp_mirai 队列与边际收益检验 + Brutal 抗丢包爆发） ====================

type miraiPhase uint8

const (
	miraiStartup miraiPhase = iota
	miraiDrain
	miraiCruise
	miraiProbeUp
)

// MiraiCC 结合交付带宽、排队变化和两个 RTT 内的交付收益控制发送速率。
// 应用受限时保留已学带宽，满载时按需排空并验证路径基线。
type MiraiCC struct {
	mu sync.Mutex

	mtu          int
	maxRateBps   float64 // 物理/配置速率天花板（默认 1200 Mbps）
	hintRateBps  float64 // 可选软参考目标速率（0 表示纯自动探测）
	maxCwndBytes int

	phase       miraiPhase
	phaseAt     int64
	roundAt     int64
	wasLimited  bool
	cruiseRnds  int
	drainForced bool

	// 10 轮滑动最大有效交付带宽（B/s）
	bwSamples [10]float64
	bwIdx     int
	maxBW     float64
	sampledBW bool // 已获得至少一轮满载交付样本

	// 动态真拥塞软天花板（遇窄口排队时锚定防盲灌，无严重拥塞后自动平滑解锁重探）
	bwCeiling   float64
	bwCeilingAt int64

	// STARTUP 满载停涨检测
	fullBW      float64
	fullBWCount int

	drainSevere   bool
	startupDrain  bool
	drainStartQ   time.Duration
	drainPeakQ    time.Duration
	drainMinQ     time.Duration
	observeUntil  int64
	sharedSince   int64
	sharedUntil   int64
	sharedFloor   time.Duration
	sharedPeak    time.Duration
	sharedBaseQ   time.Duration
	sharedGoodput float64
	priorFloor    time.Duration
	priorDrainAt  int64

	// 精确 2-RTT 窗口边际交付收益检验（抗单包 ACK 聚合噪声）
	lossWin         lossWindow
	background      lossProbe
	compCap         float64 // 动态丢包补偿上限 [1.0, 3.5]
	winStartNs      int64
	winAckedBytes   int64
	winLostBytes    int64
	prevWinGoodput  float64
	prevWinSendRate float64
	prevWinLoss     float64
	probeStartGP    float64

	path pathProbe

	pacingRate float64
	cwnd       int
	lastLoss   float64
}

type rttManagedCC interface {
	OnAckWithRTT(ackedBytes int, lostBytes int, deliveryRateBps float64, rttStats *RTTStats, inFlightBytes int, nowNs int64)
}

// NewMiraiCC 创建自研统一融合拥塞控制器。
// targetMbps=0 表示纯零配置自动探测（上限 1200 Mbps）；>0 作为软引导目标与发射上限。
func NewMiraiCC(mtu int, targetMbps uint32, maxCwndBytes int) *MiraiCC {
	if mtu < MinMTU {
		mtu = DefaultMTU
	}
	maxRate := 1200.0 * 1e6 / 8.0
	hintRate := 0.0
	if targetMbps > 0 {
		hintRate = float64(targetMbps) * 1e6 / 8.0
		// 允许带丢包补偿时超过有效目标最多 2.5x，但物理单会话封顶 1500 Mbps
		maxRate = hintRate * 2.5
		if maxRate > 1500.0*1e6/8.0 {
			maxRate = 1500.0 * 1e6 / 8.0
		}
	}
	if maxCwndBytes <= 0 {
		maxCwndBytes = 16 * 1024 * 1024
	}

	// 起步速率 80 Mbps（若有软目标则从 max(80M, 0.5*target) 起步），彻底根治 259ms/304ms RTT 冷启动慢爬
	initRate := 80.0 * 1e6 / 8.0
	if hintRate > 0 && hintRate*0.5 > initRate {
		initRate = hintRate * 0.5
	}
	if initRate > maxRate {
		initRate = maxRate
	}
	// 尚无路径反馈时至多放行两个发送批次，避免把假定的起步速率
	// 当成已测得的容量，在窄链路上积压数秒的重传。
	initCwnd := min(maxCwndBytes, 2*txBatchCap*mtu)

	return &MiraiCC{
		mtu:          mtu,
		maxRateBps:   maxRate,
		hintRateBps:  hintRate,
		maxCwndBytes: maxCwndBytes,
		phase:        miraiStartup,
		maxBW:        initRate * 0.5,
		lossWin:      newLossWindow(150 * time.Millisecond),
		compCap:      3.5,
		pacingRate:   initRate,
		cwnd:         initCwnd,
	}
}

func (m *MiraiCC) Name() string { return "mirai-cc" }

func (m *MiraiCC) SetMaxCwnd(maxBytes int) {
	if maxBytes < 256*1024 {
		maxBytes = 256 * 1024
	}
	m.mu.Lock()
	m.maxCwndBytes = maxBytes
	if m.cwnd > maxBytes {
		m.cwnd = maxBytes
	}
	m.mu.Unlock()
}

// InProbeRTT 报告当前是否处于按需延迟基线探测期。
func (m *MiraiCC) InProbeRTT() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.path.active()
}

func (m *MiraiCC) OnAck(ackedBytes int, lostBytes int, deliveryRateBps float64, srtt, minRTT, rttvar time.Duration, inFlightBytes int, nowNs int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onAckCore(ackedBytes, lostBytes, deliveryRateBps, rttReading{srtt: srtt, minRTT: minRTT, latest: srtt, variation: rttvar}, nil, inFlightBytes, nowNs)
}

// OnAckWithRTT 让会话与拥塞控制器使用同一条路径基线。
func (m *MiraiCC) OnAckWithRTT(ackedBytes int, lostBytes int, deliveryRateBps float64, rttStats *RTTStats, inFlightBytes int, nowNs int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onAckCore(ackedBytes, lostBytes, deliveryRateBps, rttStats.reading(), rttStats, inFlightBytes, nowNs)
}

// 换路时确认可能先集中到达，随后才有足够样本确认 RTT 缩短。
// 交付样本在轮次边界会同时写入当前槽和下一槽，清掉两者才能
// 避免排空后再次选中同一个峰值。没有更早的样本时等新一轮交付。
func (m *MiraiCC) discardTransitionRates() {
	previous := (m.bwIdx + len(m.bwSamples) - 1) % len(m.bwSamples)
	m.bwSamples[previous], m.bwSamples[m.bwIdx] = 0, 0
	if best := slices.Max(m.bwSamples[:]); best > 0 {
		m.maxBW = best
	}
}

func (m *MiraiCC) onAckCore(ackedBytes int, lostBytes int, deliveryRateBps float64, sample rttReading, stats *RTTStats, inFlightBytes int, nowNs int64) {
	m.lossWin.add(ackedBytes, lostBytes, nowNs)
	m.lastLoss = m.lossWin.rate(nowNs)

	if m.roundAt == 0 {
		// 首个 ACK 之前只记录损失，尚无交付证据可用于调整起步窗口。
		if ackedBytes == 0 {
			return
		}
		m.roundAt = nowNs
		m.phaseAt = nowNs
		m.winStartNs = nowNs
	} else {
		m.winAckedBytes += int64(ackedBytes)
		m.winLostBytes += int64(lostBytes)
	}

	if sample.minRTT <= 0 {
		sample.minRTT = defaultInitialRTT
	}
	effRTT := max(15*time.Millisecond, sample.srtt, sample.minRTT)
	estBDP := m.maxBW * effRTT.Seconds()
	// 起步窗口小于预估 BDP 时，填满窗口的发送方仍是满载。
	expectedFlight := min(estBDP, float64(m.cwnd))
	// 测量背景损失期间按主动限速后的在途量判断。用降速前的峰值
	// 会把批量确认后的满载发送误判为空闲，反复中断并重启测量。
	if m.background.active() {
		expectedFlight = min(expectedFlight, m.background.pace*effRTT.Seconds())
	}
	const smallWindow = 256 << 10
	appLimited := float64(inFlightBytes) < expectedFlight*0.40 && inFlightBytes < smallWindow
	// 空闲时间不构成一个完整的带宽采样轮次。等恢复满载后收到一轮
	// 反馈再滚动带宽窗口，避免首个小 ACK 淘汰初始估计。
	if m.wasLimited && !appLimited {
		m.roundAt, m.winStartNs = nowNs, nowNs
		m.winAckedBytes, m.winLostBytes = 0, 0
	}
	m.wasLimited = appLimited
	discardRate := false
	if stats != nil && sample.seq != 0 {
		wasProbing := m.path.active()
		wasUnverified := m.path.unverified
		// 大幅下降尚在等待三样本确认时，RTT 基线未变，但交付率
		// 已经可能受到 ACK 压缩影响。
		discardRate = sample.latest < sample.minRTT
		target := m.path.target(estBDP, m.mtu, m.maxCwndBytes)
		m.path.update(stats, &sample, nowNs, ackedBytes, inFlightBytes, target, m.mtu, appLimited, m.lastLoss)
		if !wasUnverified && m.path.unverified {
			m.discardTransitionRates()
			estBDP = m.maxBW * effRTT.Seconds()
		}
		// 路由缩短时，集中返回的 ACK 会在数十毫秒内把交付率放大数倍。
		// 排空期间只保留切换前的估计。新基线确认后重新收集损失，
		// 避免把旧路径的溢出补偿到新路径上。探测超时不清除历史。
		discardRate = discardRate || (m.path.active() && m.path.unverified) || (wasProbing && wasUnverified)
		if discardRate {
			deliveryRateBps = 0
		}
		if wasUnverified && !m.path.unverified {
			m.lossWin = newLossWindow(time.Duration(m.lossWin.bucketNs))
			m.lastLoss = 0
			m.background = lossProbe{}
		}
		if m.path.active() || m.path.unverified {
			m.sharedUntil, m.observeUntil, m.priorDrainAt = 0, 0, 0
		}
		if wasProbing && !m.path.active() {
			m.phase, m.phaseAt, m.cruiseRnds = miraiCruise, nowNs, 0
			m.drainForced = false
		}
	}

	rttNs := int64(max(15*time.Millisecond, sample.minRTT))
	q := sample.queue()
	shared := m.observeDrain(q, nowNs, ackedBytes > 0 && (stats == nil || sample.sampledAt == nowNs))
	if shared {
		// 让出带宽后仍持续排队，给竞争流回填留出余量。
		q.target = max(q.target, min(38*time.Millisecond, sample.minRTT/3))
	}
	isSevereQueue := q.delay >= q.severe

	// 更新滑动最大有效交付带宽（防瞬时 ACK 聚合毛刺超过 maxRate）
	if deliveryRateBps > 0 {
		capped := deliveryRateBps
		if capped > m.maxRateBps {
			capped = m.maxRateBps
		}
		if capped > m.maxBW {
			m.maxBW = capped
		}
		if capped > m.bwSamples[m.bwIdx] {
			m.bwSamples[m.bwIdx] = capped
		}
	}

	// 仅在非 app-limited 且有实质交付样本时推进 10-RTT 带宽窗口
	newRound := nowNs-m.roundAt >= rttNs && !appLimited && !discardRate && !m.path.active() && (deliveryRateBps > 0 || m.winAckedBytes >= int64(8*m.mtu))
	if newRound {
		roundSample := deliveryRateBps
		if winDt := float64(nowNs-m.winStartNs) / 1e9; winDt >= 0.02 && m.winAckedBytes > 0 {
			winGP := float64(m.winAckedBytes) / winDt
			if winGP > roundSample {
				roundSample = winGP
			}
		}
		if roundSample > m.maxRateBps {
			roundSample = m.maxRateBps
		}
		m.roundAt = nowNs
		if roundSample > 0 {
			m.bwIdx = (m.bwIdx + 1) % len(m.bwSamples)
			m.bwSamples[m.bwIdx] = roundSample
			m.maxBW = slices.Max(m.bwSamples[:])
			m.sampledBW = true
			m.path.checkInitialFlight(m.maxBW, m.lastLoss, q)
		}
	}

	// 每 2 RTT（至少 200ms）比较交付收益。应用受限和测量路径期间清空统计。
	mgInterval := 2 * rttNs
	if mgInterval < int64(200*time.Millisecond) {
		mgInterval = int64(200 * time.Millisecond)
	}
	var lastWinGP float64
	if appLimited || discardRate || m.path.active() {
		m.prevWinSendRate = 0
		m.winStartNs = nowNs
		m.winAckedBytes = 0
		m.winLostBytes = 0
	} else if nowNs-m.winStartNs >= mgInterval {
		dtSec := float64(nowNs-m.winStartNs) / 1e9
		totBytes := m.winAckedBytes + m.winLostBytes
		if dtSec > 0 && totBytes > 0 {
			winGP := float64(m.winAckedBytes) / dtSec
			winSend := float64(totBytes) / dtSec
			winLoss := float64(m.winLostBytes) / float64(totBytes)
			lastWinGP = winGP

			saturated := m.winAckedBytes >= int64(16*m.mtu) && winSend >= m.maxBW*0.50
			// 只用完整的满载窗口核对放宽排队预算后的收益。若交付已提高，
			// 后续维持相同份额也是有效的，不能只与紧邻的上一轮比较。
			if saturated && shared && m.winStartNs >= m.sharedSince {
				if m.sharedGoodput == 0 {
					m.sharedGoodput = winGP
				} else if winGP < m.sharedGoodput*1.05 && q.delay >= q.target && q.delay >= m.sharedBaseQ+q.target/3 {
					// 额外排队没有换来交付增长，撤销本次共享判断及其排空记录。
					m.sharedUntil, m.observeUntil, m.priorDrainAt = 0, 0, 0
					shared = false
					q = sample.queue()
				}
			}
			if saturated && m.prevWinSendRate > 0 && m.prevWinGoodput > 0 {
				sendUp := winSend > m.prevWinSendRate*1.10
				gpFlat := winGP < m.prevWinGoodput*1.05
				lossSpike := winLoss > m.prevWinLoss+0.045

				if sendUp && gpFlat && (lossSpike || (isSevereQueue && winLoss > 0.05)) {
					m.compCap = math.Max(1.0, m.compCap-0.30)
					m.drainForced = true
					// 仅当真实严重排队且高溢出（>10%）时设置短期软天花板（2.5s 解锁），避免轻度竞争探尾自缚手脚。
					if isSevereQueue && winLoss > 0.10 {
						ceil := math.Max(winGP*1.12, m.maxBW*0.92)
						if m.bwCeiling == 0 || ceil < m.bwCeiling {
							m.bwCeiling = ceil
						}
						m.bwCeilingAt = nowNs
					}
				} else if !isSevereQueue && !lossSpike && (winLoss >= 0.015 || m.lastLoss >= 0.015) && winGP >= m.prevWinGoodput*0.95 {
					m.compCap = math.Min(3.5, m.compCap+0.40)
					if m.bwCeiling > 0 && winGP >= m.bwCeiling*0.92 {
						m.bwCeiling = 0
					}
				} else if !isSevereQueue && winGP > m.prevWinGoodput*1.06 {
					m.bwCeiling = 0
					m.compCap = math.Min(3.5, m.compCap+0.20)
				}
			}

			// 2.5 秒未再触发严重溢出拥塞即解锁历史软天花板
			if m.bwCeiling > 0 && nowNs-m.bwCeilingAt >= int64(2500*time.Millisecond) && !isSevereQueue {
				m.bwCeiling = 0
			}

			if saturated {
				m.prevWinGoodput = winGP
				m.prevWinSendRate = winSend
				m.prevWinLoss = winLoss
			}
			if winGP > m.maxBW && winGP <= m.maxRateBps {
				m.maxBW = winGP
			}
		}
		m.winStartNs = nowNs
		m.winAckedBytes = 0
		m.winLostBytes = 0
	}

	if m.path.active() || m.path.unverified || appLimited || discardRate {
		m.background.until = 0
	} else {
		// 单次交付率可能被 ACK 聚合放大，也可能只包含很小的一批数据。
		// 探测参考值限定在近期峰值的一半到峰值之间。
		recent := max(m.maxBW/2, min(m.maxBW, deliveryRateBps))
		canStart := newRound && ackedBytes > 0 && m.phase != miraiStartup
		m.background.update(nowNs, effRTT, ackedBytes, lostBytes, m.mtu, recent, m.lastLoss, canStart)
	}
	effCompScale := q.compensation()
	// 队列持续回填时，降速后测得的背景损失仍会消耗带宽。
	// 只恢复已测部分，新增损失受 compensated 限制，严重排空仍暂停补偿。
	if shared && m.background.measuredAt != 0 && q.latest < 2*q.severe {
		effCompScale = 1
	}
	if m.path.unverified || m.path.initialFlightRate > 0 {
		effCompScale = 0
	}
	effLoss := m.background.compensated(m.lastLoss)
	gain := m.advancePhase(q, shared, appLimited, newRound, lastWinGP, nowNs, rttNs, effRTT)
	// 常速下的损失明显高于降速测量值时，减小下一轮探顶造成的溢出。
	if m.phase == miraiProbeUp && m.lastLoss > effLoss+0.02 {
		gain = min(gain, 1.12)
	}
	baseBW := m.maxBW
	if m.bwCeiling > 0 && baseBW > m.bwCeiling {
		baseBW = m.bwCeiling
	}
	if m.hintRateBps > 0 && baseBW > m.hintRateBps {
		baseBW = m.hintRateBps
	}

	// 最小窗口可容纳四包，但窄链路一个 RTT 可能送不完四包。
	// 排空与巡航共用单包速率下限，避免下限本身制造持续排队。
	minRate := min(4e6/8, float64(m.mtu)/effRTT.Seconds())
	if m.path.active() {
		frac := 0.65
		if m.path.unverified || isSevereQueue {
			frac = 0.25
		}
		m.pacingRate = min(m.maxRateBps, max(minRate, baseBW*frac))
		m.cwnd = m.path.target(estBDP, m.mtu, m.maxCwndBytes)
		return
	}

	// 起步增益已在主动探测容量。尚未分离背景损失时，叠加补偿
	// 会放大起步溢出，并抵消第一次排空。严重积压时也暂停补偿。
	if m.phase == miraiStartup || (m.phase == miraiDrain && (m.startupDrain || m.drainSevere)) {
		effCompScale = 0.0
	}

	comp := 1.0
	if effLoss > 0.005 && effCompScale > 0 {
		if effLoss > 0.72 {
			effLoss = 0.72
		}
		rawComp := 1.0 / (1.0 - effLoss)
		if rawComp > m.compCap {
			rawComp = m.compCap
		}
		comp = 1.0 + (rawComp-1.0)*effCompScale
	}

	rate := baseBW * gain * comp
	if m.background.active() {
		rate = min(rate, m.background.pace)
	}
	rate = min(m.maxRateBps, max(minRate, rate))
	m.pacingRate = rate

	// 自适应拥塞窗口，受会话预算约束。
	cwndGain := 2.6
	if m.phase == miraiStartup {
		cwndGain = 2.8
	} else if m.phase == miraiProbeUp {
		cwndGain = 2.7
	}
	if isSevereQueue {
		cwndGain = 1.9
	}

	bdp := baseBW * (float64(effRTT) / 1e9)
	targetCwnd := int(bdp * cwndGain * comp)
	paceCwnd := int(rate * (float64(effRTT) / 1e9) * 1.35)
	if !isSevereQueue && paceCwnd > targetCwnd {
		targetCwnd = paceCwnd
	}
	targetCwnd = max(targetCwnd, smallWindow)
	if !m.sampledBW {
		// 小请求可以测出 RTT，不能证明起步带宽。首轮满载前保留小流窗口，
		// 连续空闲 ACK 不累加额度。满载后只按已交付字节扩窗。
		budget := max(m.cwnd, inFlightBytes)
		if !appLimited {
			budget += 2 * ackedBytes
		} else if ackedBytes > 0 && m.path.initialFlightRate == 0 {
			budget = max(budget, smallWindow)
		}
		targetCwnd = min(targetCwnd, budget)
	}
	m.cwnd = min(targetCwnd, m.maxCwndBytes)
}

func (m *MiraiCC) PacingRateBps() float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pacingRate
}

func (m *MiraiCC) CongestionWindow() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cwnd
}

func (m *MiraiCC) LossRate() float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastLoss
}

// ==================== 显式可选引擎：Brutal（供特殊专线强制定速或基准对照使用） ====================

// BrutalCC 按配置/协商的目标有效速率 targetMbps，结合实时滑动丢包率动态放大发射速率，
// 在极端跨国丢包下强制锁定目标速率（附带最大冗余倍数与极端排队刹车保护）。
type BrutalCC struct {
	mu sync.Mutex

	targetBps    float64
	maxRateBps   float64
	maxCwndBytes int
	lossWin      lossWindow

	pacingRate float64
	cwnd       int
	lastLoss   float64
}

func NewBrutalCC(targetMbps uint32, maxCwndBytes int) *BrutalCC {
	if targetMbps == 0 {
		targetMbps = 200
	}
	if maxCwndBytes <= 0 {
		maxCwndBytes = 16 * 1024 * 1024
	}
	targetBps := float64(targetMbps) * 1e6 / 8.0
	initCwnd := int(targetBps * 0.15 * 2.0)
	if initCwnd < 512*1024 {
		initCwnd = 512 * 1024
	}
	if initCwnd > maxCwndBytes {
		initCwnd = maxCwndBytes
	}
	return &BrutalCC{
		targetBps:    targetBps,
		maxRateBps:   targetBps * 2.5,
		maxCwndBytes: maxCwndBytes,
		lossWin:      newLossWindow(200 * time.Millisecond),
		pacingRate:   targetBps,
		cwnd:         initCwnd,
	}
}

func (c *BrutalCC) Name() string { return "brutal" }

func (c *BrutalCC) SetMaxCwnd(maxBytes int) {
	if maxBytes < 256*1024 {
		maxBytes = 256 * 1024
	}
	c.mu.Lock()
	c.maxCwndBytes = maxBytes
	if c.cwnd > maxBytes {
		c.cwnd = maxBytes
	}
	c.mu.Unlock()
}

func (c *BrutalCC) OnAck(ackedBytes int, lostBytes int, _ float64, srtt, minRTT, _ time.Duration, _ int, nowNs int64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.lossWin.add(ackedBytes, lostBytes, nowNs)
	loss := c.lossWin.rate(nowNs)
	c.lastLoss = loss

	ackRate := 1.0 - loss
	if ackRate < 0.25 {
		ackRate = 0.25
	}
	rate := c.targetBps / ackRate
	if rate > c.maxRateBps {
		rate = c.maxRateBps
	}

	if minRTT > 0 && srtt > minRTT*5/2 && rate > c.targetBps {
		rate = c.targetBps
	}
	c.pacingRate = rate

	effRTT := srtt
	if minRTT > effRTT {
		effRTT = minRTT
	}
	rttSec := float64(effRTT) / 1e9
	if rttSec < 0.02 {
		rttSec = 0.02
	}
	cwnd := int(rate * rttSec * 2.5)
	if cwnd < 512*1024 {
		cwnd = 512 * 1024
	}
	if cwnd > c.maxCwndBytes {
		cwnd = c.maxCwndBytes
	}
	c.cwnd = cwnd
}

func (c *BrutalCC) PacingRateBps() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pacingRate
}

func (c *BrutalCC) CongestionWindow() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cwnd
}

func (c *BrutalCC) LossRate() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastLoss
}

// ==================== 微秒级令牌桶平滑 Pacer ====================

// Pacer 在发送循环中提供微秒级平滑发射节奏，兼顾批量 sendmmsg/GSO 效率与浅缓冲防突发。
type Pacer struct {
	nextSendNs int64
	mtu        int
	minBurst   int
	maxBurst   int
}

func NewPacer(mtu int) *Pacer {
	if mtu < MinMTU {
		mtu = DefaultMTU
	}
	return &Pacer{
		mtu:      mtu,
		minBurst: 8 * mtu,
		maxBurst: 32 * mtu,
	}
}

// WaitDuration 返回距离下一次允许发送的等待时间。
func (p *Pacer) WaitDuration(nowNs int64, rateBps float64) time.Duration {
	if p.nextSendNs == 0 || rateBps <= 0 {
		return 0
	}
	burstBytes := rateBps * 0.0005 // 0.5ms 突发预算
	if burstBytes < float64(p.minBurst) {
		burstBytes = float64(p.minBurst)
	}
	if burstBytes > float64(p.maxBurst) {
		burstBytes = float64(p.maxBurst)
	}
	horizonNs := int64(burstBytes * 1e9 / rateBps)
	if horizonNs > int64(time.Millisecond) {
		horizonNs = int64(time.Millisecond)
	}
	if p.nextSendNs <= nowNs+horizonNs {
		return 0
	}
	return time.Duration(p.nextSendNs - (nowNs + horizonNs))
}

// OnSent 在发送 bytes 字节后推进虚拟发射时间轴。
func (p *Pacer) OnSent(bytes int, rateBps float64, nowNs int64) {
	if rateBps <= 0 {
		return
	}
	if p.nextSendNs == 0 || nowNs-p.nextSendNs > int64(20*time.Millisecond) {
		p.nextSendNs = nowNs
	}
	durNs := int64(float64(bytes) * 1e9 / rateBps)
	p.nextSendNs += durNs
}
