package udpproto

import (
	"math"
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
	mu           sync.RWMutex
	hasSample    bool
	latestRTT    time.Duration
	srtt         time.Duration
	rttvar       time.Duration
	minRTT       time.Duration
	minRTTAt     int64
	lowCandidate time.Duration
	lowCandCnt   int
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
		if adj*4 >= r.minRTT*3 || nowNs-r.minRTTAt > int64(10*time.Second) {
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
		// 10 秒窗口刷新防止陈旧 minRTT 永不更新（兼容跨国路由漂移如 160ms <-> 304ms）
		if nowNs-r.minRTTAt > int64(10*time.Second) && adj < r.minRTT*115/100 {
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

// MiraiCC 是自研的统一融合用户态 UDP 拥塞控制引擎（默认唯一推荐引擎），
// 彻底终结“选 BBR 还是选 Brutal”的割裂：
//  1. 抗抖动排队感知：基于 queueDelay = srtt - minRTT 与 max(25ms, 2*rttvar) 动态门限，
//     在跨国公网自然路由抖动下不误刹车，真正出现排队膨胀时立即排空；
//  2. 极速起步 + 无排队连跳探顶：足够大的初始 cwnd（不卡 259ms/304ms 首 RTT），
//     起步即开启随机丢包免疫补偿；巡航期只要满载无排队且交付上涨就连续 PROBE_UP，1~2s 摸满 500M~1Gbps；
//  3. 窗口级边际交付收益检验（Marginal Goodput Check）：用整 2-RTT 窗口平均好吞吐与发送率对比
//     （而非易抖动的单包瞬时样本），精准分离：
//     - 浅缓冲/窄口真拥塞（如窄带宽容器瓶颈、高延迟拥堵点）：多发不增交付且排队/丢包飙升 → 立刻 Drain 排空 + 设动态软天花板，绝不自爆；
//     - 跨国晚高峰随机/比例丢包（3%~30%+）：队列健康且增发带来线性交付增长 → 自动推满 3.5x Brutal 级丢包补偿，免手填带宽也能硬刚高丢包；
//  4. 可选软引导速率 targetMbps：若用户填了带宽，仅作为起飞引导与上限保护，绝不盲灌撞墙；
//  5. 应用受限（App-Limited）保护：AI-SSE / 网页短流不冲刷已学带宽，保持零排队与极低首包延迟。
type MiraiCC struct {
	mu sync.Mutex

	mtu          int
	maxRateBps   float64 // 物理/配置速率天花板（默认 1200 Mbps）
	hintRateBps  float64 // 可选软参考目标速率（0 表示纯自动探测）
	maxCwndBytes int

	phase       miraiPhase
	phaseAt     int64
	roundAt     int64
	roundCnt    int
	cruiseRnds  int
	drainForced bool

	// 10 轮滑动最大有效交付带宽（B/s）
	bwSamples [10]float64
	bwIdx     int
	maxBW     float64

	// 动态真拥塞软天花板（遇窄口排队时锚定防盲灌，6 秒无拥塞后自动平滑解锁重探）
	bwCeiling   float64
	bwCeilingAt int64

	// STARTUP 满载停涨检测
	fullBW      float64
	fullBWCount int

	// 精确 2-RTT 窗口边际交付收益检验（抗单包 ACK 聚合噪声）
	lossWin         lossWindow
	compCap         float64 // 动态丢包补偿上限 [1.0, 3.5]
	winStartNs      int64
	winAckedBytes   int64
	winLostBytes    int64
	prevWinGoodput  float64
	prevWinSendRate float64
	prevWinLoss     float64
	probeStartGP    float64

	pacingRate float64
	cwnd       int
	lastLoss   float64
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
	// 初始 cwnd 至少覆盖 250ms 起步 BDP 或 2MB（受 maxCwndBytes 严格约束，保护 128MB 小机）
	initCwnd := int(initRate * 0.25)
	if initCwnd < 2*1024*1024 {
		initCwnd = 2 * 1024 * 1024
	}
	if initCwnd > maxCwndBytes {
		initCwnd = maxCwndBytes
	}
	if initCwnd < 256*1024 {
		initCwnd = 256 * 1024
	}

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

func (m *MiraiCC) OnAck(ackedBytes int, lostBytes int, deliveryRateBps float64, srtt, minRTT, rttvar time.Duration, inFlightBytes int, nowNs int64) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.lossWin.add(ackedBytes, lostBytes, nowNs)
	m.lastLoss = m.lossWin.rate(nowNs)
	m.winAckedBytes += int64(ackedBytes)
	m.winLostBytes += int64(lostBytes)

	if m.roundAt == 0 {
		m.roundAt = nowNs
		m.phaseAt = nowNs
		m.winStartNs = nowNs
	}

	rttNs := int64(minRTT)
	if rttNs < int64(15*time.Millisecond) {
		rttNs = int64(15 * time.Millisecond)
	}

	// 1. 抗公网抖动排队延迟感知（取代僵硬的 rttRatio 一刀切）
	var queueDelay time.Duration
	if srtt > minRTT {
		queueDelay = srtt - minRTT
	}
	jitterMargin := 2 * rttvar
	if jitterMargin < 25*time.Millisecond {
		jitterMargin = 25 * time.Millisecond
	}
	if jitterMargin > 80*time.Millisecond {
		jitterMargin = 80 * time.Millisecond
	}
	rttRatio := 1.0
	if minRTT > 0 && srtt > 0 {
		rttRatio = float64(srtt) / float64(minRTT)
	}
	isQueueing := queueDelay > jitterMargin && rttRatio >= 1.25
	severeMargin := 3 * rttvar
	if severeMargin < 60*time.Millisecond {
		severeMargin = 60 * time.Millisecond
	}
	if severeMargin > 150*time.Millisecond {
		severeMargin = 150 * time.Millisecond
	}
	isSevereQueue := queueDelay > severeMargin && rttRatio >= 1.55

	// 2. 判定是否为应用受限（App-Limited，如 AI-SSE 小包或间歇浏览）
	effRTT := srtt
	if minRTT > effRTT {
		effRTT = minRTT
	}
	if effRTT < 15*time.Millisecond {
		effRTT = 15 * time.Millisecond
	}
	estBDP := m.maxBW * (float64(effRTT) / 1e9)
	appLimited := float64(inFlightBytes) < estBDP*0.35 && inFlightBytes < 256*1024 && ackedBytes < 4*m.mtu

	// 3. 更新滑动最大有效交付带宽（防瞬时 ACK 聚合毛刺超过 maxRate）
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
	newRound := nowNs-m.roundAt >= rttNs && !appLimited && (deliveryRateBps > 0 || m.winAckedBytes >= int64(8*m.mtu))
	if newRound {
		// 融合窗口实时交付率，平滑掉单包采样毛刺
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
		m.roundCnt++
		if roundSample > 0 {
			m.bwIdx = (m.bwIdx + 1) % len(m.bwSamples)
			m.bwSamples[m.bwIdx] = roundSample
			best := 0.0
			for _, v := range m.bwSamples {
				if v > best {
					best = v
				}
			}
			if best > 0 {
				m.maxBW = best
			}
		}
	}

	// 4. 每 2 RTT（至少 200ms）执行无噪声窗口级边际交付收益检验（Marginal Goodput Check）
	mgInterval := 2 * rttNs
	if mgInterval < int64(200*time.Millisecond) {
		mgInterval = int64(200 * time.Millisecond)
	}
	var lastWinGP float64
	if nowNs-m.winStartNs >= mgInterval {
		dtSec := float64(nowNs-m.winStartNs) / 1e9
		totBytes := m.winAckedBytes + m.winLostBytes
		if dtSec > 0 && totBytes > 0 {
			winGP := float64(m.winAckedBytes) / dtSec
			winSend := float64(totBytes) / dtSec
			winLoss := float64(m.winLostBytes) / float64(totBytes)
			lastWinGP = winGP

			// 只要本窗口发包速率贴近/超过已知带宽（或已观察到排队/明显丢包），即处于非空闲探测态，执行边际拥塞判别。
			// 注：绝不可拿虚高的 pacingRate(含 gain*comp) 做分母，否则高补偿倍率下会误判为“未满载”而屏蔽真拥塞检测！
			saturated := m.winAckedBytes >= int64(16*m.mtu) && (winSend >= m.maxBW*0.70 || isQueueing || winLoss >= 0.05)
			if saturated && m.prevWinSendRate > 0 && m.prevWinGoodput > 0 {
				sendUp := winSend > m.prevWinSendRate*1.10
				gpFlat := winGP < m.prevWinGoodput*1.05
				lossSpike := winLoss > m.prevWinLoss+0.035

				if sendUp && gpFlat && (isQueueing || lossSpike) {
					// 浅缓冲 / 窄口真拥塞：多发不增效且队列/丢包抬升 → 削减补偿 + 排空 + 设动态软天花板
					m.compCap = math.Max(1.0, m.compCap-0.35)
					m.drainForced = true
					ceil := math.Max(winGP*1.12, m.maxBW*0.90)
					if m.bwCeiling == 0 || ceil < m.bwCeiling {
						m.bwCeiling = ceil
					}
					m.bwCeilingAt = nowNs
				} else if !isQueueing && (winLoss >= 0.015 || m.lastLoss >= 0.015) && winGP >= m.prevWinGoodput*0.96 {
					// 队列健康 + 随机/比例丢包 + 交付稳健/上涨 → 释放 Brutal 级丢包免疫补偿并解除压制
					m.compCap = math.Min(3.5, m.compCap+0.40)
					if m.bwCeiling > 0 && winGP >= m.bwCeiling*0.92 {
						m.bwCeiling = 0
					}
				} else if !isQueueing && winGP > m.prevWinGoodput*1.08 {
					// 有效带宽仍在实打实上涨，清除旧天花板继续爬坡
					m.bwCeiling = 0
					m.compCap = math.Min(3.5, m.compCap+0.20)
				}
			}

			// 若 6 秒未再触发真拥塞，自动解除历史软天花板允许重新探索提速
			if m.bwCeiling > 0 && nowNs-m.bwCeilingAt >= int64(6*time.Second) && !isQueueing {
				m.bwCeiling = 0
			}

			if saturated {
				m.prevWinGoodput = winGP
				m.prevWinSendRate = winSend
				m.prevWinLoss = winLoss
			}
			// 用无噪声窗口好吞吐兜底更新 maxBW，避免极高丢包下个别 ACK 估算偏低
			if winGP > m.maxBW && winGP <= m.maxRateBps {
				m.maxBW = winGP
			}
		}
		m.winStartNs = nowNs
		m.winAckedBytes = 0
		m.winLostBytes = 0
	}

	// 5. 统一融合状态机：STARTUP -> DRAIN -> CRUISE <-> PROBE_UP
	switch m.phase {
	case miraiStartup:
		if isSevereQueue {
			m.phase = miraiDrain
			m.phaseAt = nowNs
		} else if newRound {
			if m.maxBW >= m.fullBW*1.15 {
				m.fullBW = m.maxBW
				m.fullBWCount = 0
			} else {
				m.fullBWCount++
				if m.fullBWCount >= 3 {
					m.phase = miraiDrain
					m.phaseAt = nowNs
				}
			}
		}

	case miraiDrain:
		if nowNs-m.phaseAt >= rttNs || (!isQueueing && rttRatio < 1.15) {
			m.phase = miraiCruise
			m.phaseAt = nowNs
			m.cruiseRnds = 0
		}

	case miraiCruise:
		if m.drainForced || isSevereQueue {
			m.drainForced = false
			m.phase = miraiDrain
			m.phaseAt = nowNs
		} else if nowNs-m.phaseAt >= rttNs {
			m.phaseAt = nowNs
			if !appLimited && !isQueueing {
				m.cruiseRnds++
				// 无排队满载状态下每 2 RTT 主动上探一次（若配置了软目标且尚未摸到则 1 RTT 即探）
				probeGap := 2
				if m.hintRateBps > 0 && m.maxBW < m.hintRateBps*0.85 && m.bwCeiling == 0 {
					probeGap = 1
				}
				if m.cruiseRnds >= probeGap {
					m.phase = miraiProbeUp
					m.cruiseRnds = 0
					m.probeStartGP = m.maxBW
					if lastWinGP > 0 {
						m.probeStartGP = lastWinGP
					}
				}
			}
		}

	case miraiProbeUp:
		if m.drainForced || isQueueing {
			m.drainForced = false
			m.phase = miraiDrain
			m.phaseAt = nowNs
		} else if nowNs-m.phaseAt >= rttNs {
			m.phaseAt = nowNs
			// 连续探顶：队列依然健康且带宽创出新高（或未达软引导目标且有效交付维持高位）→ 不刹车继续探！
			curGP := m.maxBW
			if lastWinGP > curGP {
				curGP = lastWinGP
			}
			grew := m.probeStartGP > 0 && curGP > m.probeStartGP*1.05
			underHint := m.hintRateBps > 0 && m.maxBW < m.hintRateBps*0.90 && m.bwCeiling == 0 && !appLimited
			if !appLimited && (grew || underHint) {
				m.probeStartGP = curGP
			} else {
				m.phase = miraiCruise
				m.cruiseRnds = 0
			}
		}
	}

	// 6. 计算目标有效发送速率与动态随机丢包免疫补偿
	var gain float64
	switch m.phase {
	case miraiStartup:
		gain = 2.60
	case miraiDrain:
		gain = 0.80
	case miraiProbeUp:
		gain = 1.35
	default: // miraiCruise
		gain = 1.05
		if isQueueing {
			gain = 0.90
		}
	}

	// 基准有效带宽（受软天花板与可选软目标约束）
	baseBW := m.maxBW
	if m.bwCeiling > 0 && baseBW > m.bwCeiling {
		baseBW = m.bwCeiling
	}
	if m.hintRateBps > 0 && baseBW > m.hintRateBps {
		baseBW = m.hintRateBps
	}

	// 融合 Brutal 抗丢包免疫补偿：仅在无严重排队时按 1/(1-effLoss) 补足有效速率（受 compCap 动态管制）
	comp := 1.0
	if m.lastLoss > 0.005 && !isSevereQueue {
		effLoss := m.lastLoss
		if effLoss > 0.72 {
			effLoss = 0.72
		}
		comp = 1.0 / (1.0 - effLoss)
		if comp > m.compCap {
			comp = m.compCap
		}
	}

	rate := baseBW * gain * comp
	minRate := 4.0 * 1e6 / 8.0 // 保底 4 Mbps 防止极端丢包饿死探针
	if rate < minRate {
		rate = minRate
	}
	if rate > m.maxRateBps {
		rate = m.maxRateBps
	}
	m.pacingRate = rate

	// 7. 计算自适应拥塞窗口（兼顾 304ms 长肥管道满速与 128MB 小机严格封顶）
	cwndGain := 2.5
	if m.phase == miraiStartup {
		cwndGain = 3.0
	} else if m.phase == miraiProbeUp {
		cwndGain = 2.8
	}
	if isSevereQueue {
		cwndGain = 1.5
	} else if isQueueing {
		cwndGain = 1.9
	}

	// cwnd 既参考 baseBW*cwndGain*comp，又保底 pacingRate*1.2*effRTT 确保高随机丢包下不卡窗
	bdp := baseBW * (float64(effRTT) / 1e9)
	targetCwnd := int(bdp * cwndGain * comp)
	paceCwnd := int(rate * (float64(effRTT) / 1e9) * 1.35)
	if !isQueueing && paceCwnd > targetCwnd {
		targetCwnd = paceCwnd
	}
	if targetCwnd < 256*1024 {
		targetCwnd = 256 * 1024
	}
	if targetCwnd > m.maxCwndBytes {
		targetCwnd = m.maxCwndBytes
	}
	m.cwnd = targetCwnd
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
