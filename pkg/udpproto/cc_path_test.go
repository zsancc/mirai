package udpproto

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func TestDeliveryRateAfterIdle(t *testing.T) {
	const rtt = 120 * time.Millisecond
	tr := NewSentPacketTracker()
	stats := NewRTTStats()
	send := func(start time.Duration, count int) float64 {
		first := tr.AllocAndTrackSent(1200, true, 0, nil, int64(start))
		last := first
		for i := 1; i < count; i++ {
			last = tr.AllocAndTrackSent(1200, true, 0, nil, int64(start))
		}
		ack := AckFrame{LargestAcked: last, Ranges: []AckRange{{Start: first, End: last}}}
		return tr.OnAckReceived(ack, stats, int64(start+rtt)).DeliveryRateBps
	}
	send(time.Second, 1)
	if got := send(5*time.Second, 20); got != 20*1200/rtt.Seconds() {
		t.Fatalf("恢复发送的交付速率计入了空闲期: %.0f B/s", got)
	}
}

func TestMiraiCCFirstAckAfterIdle(t *testing.T) {
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	const base = 120 * time.Millisecond
	cc.OnAck(1200, 0, 10000, base, base, 0, 0, int64(time.Second))
	before := cc.PacingRateBps()
	// 首批仍在途中，只收到一个小 ACK，尚未测完一轮。
	cc.OnAck(1200, 0, 10000, base, base, 0, 1<<20, int64(4*time.Second))
	if cc.PacingRateBps() < before/2 || cc.CongestionWindow() < 1<<20 {
		t.Fatalf("首个小 ACK 错误地结束带宽采样轮次: 速率 %.1f Mbps，窗口 %d", cc.PacingRateBps()*8e-6, cc.CongestionWindow())
	}
}

func TestMiraiCCSmallWarmupBeforeFirstFullRound(t *testing.T) {
	const base = 120 * time.Millisecond
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	ack := func(now time.Duration, n, flight int, rate float64) {
		rtt.Update(base, 0, int64(now))
		cc.OnAckWithRTT(n, 0, rate, rtt, flight, int64(now))
	}
	// 低频回显能测得 RTT，但没有测出满载带宽。空闲期不能累加发送额度。
	const smallWindow = 256 << 10
	for i := 1; i <= 4; i++ {
		ack(time.Duration(i)*time.Second, 1200, 0, 10000)
		if got := cc.CongestionWindow(); got != smallWindow {
			t.Fatalf("第 %d 次小包确认后的窗口 %d，期望保留小流窗口 %d", i, got, smallWindow)
		}
	}
	const start = 5 * time.Second
	ack(start, 1200, smallWindow-1200, 10000)
	before := cc.CongestionWindow()
	if before > smallWindow+2400 {
		t.Fatalf("首个满载 ACK 释放了过多额度，窗口 %d", before)
	}
	ack(start+base, 240000, smallWindow, 2e6)
	if cc.CongestionWindow() <= before+2*240000 {
		t.Fatalf("测得完整一轮交付后窗口仍受起步限制，窗口 %d", cc.CongestionWindow())
	}
}

func TestMiraiCCInitialRandomLossDoesNotForceDrain(t *testing.T) {
	const base = 120 * time.Millisecond
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	// 每 10 ms 发 100 kB，随机损失 40%，往返时间不变。
	for i := 0; i < 500; i++ {
		now := int64(time.Second + time.Duration(i)*10*time.Millisecond)
		rtt.Update(base, 0, now)
		cc.OnAckWithRTT(60000, 40000, 6e6, rtt, 1200000, now)
		if cc.InProbeRTT() {
			t.Fatalf("稳定随机损失导致启动误排空，第 %d 个样本", i+1)
		}
	}
}

func TestMiraiCCColdStartUnderLoss(t *testing.T) {
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	// 冷启动阶段还没有一轮交付反馈。首批 ACK 到达后，损失和排队
	// 同时上升时不能继续扩大窗口并按初始带宽乘上丢包补偿。
	first := cc.CongestionWindow()
	const acked = 2 * DefaultMTU
	rtt.Update(50*time.Millisecond, 0, int64(time.Second))
	cc.OnAckWithRTT(acked, 0, 50000, rtt, first-acked, int64(time.Second))
	before := cc.PacingRateBps()
	now := int64(time.Second + 40*time.Millisecond)
	rtt.Update(90*time.Millisecond, 0, now)
	cc.OnAckWithRTT(acked, first/2, 100000, rtt, first/2, now)
	if cc.CongestionWindow() > first+4*acked || cc.PacingRateBps() > before || first > 128*DefaultMTU {
		t.Fatalf("未测量带宽时超发，初始窗口 %d，当前窗口 %d，速率 %.1f Mbps", first, cc.CongestionWindow(), cc.PacingRateBps()*8e-6)
	}
}

func TestMiraiCCLossBeforeFirstDelivery(t *testing.T) {
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	first, rate := cc.CongestionWindow(), cc.PacingRateBps()
	cc.OnAckWithRTT(0, DefaultMTU, 0, NewRTTStats(), first-DefaultMTU, int64(time.Second))
	if cc.CongestionWindow() > first || cc.PacingRateBps() > rate {
		t.Fatal("未收到确认时，仅判丢就扩大了起步窗口或提高了发送速率")
	}
}

func TestMiraiCCDelayedDrainFeedback(t *testing.T) {
	const ms = time.Millisecond
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	q := queueEstimate{delay: 16 * ms, latest: 16 * ms, target: 15 * ms, severe: 44 * ms}
	cc.enterDrain(q, int64(time.Second), false)
	cc.observeUntil = int64(time.Second + 240*ms)
	cc.drainMinQ = q.latest
	// 降速命令发出后，前一轮探测的反馈才到达。若只比较两端，
	// 16 -> 18 ms 像是竞争流回填，实际队列已从 30 ms 下降了 12 ms。
	for i, delay := range []int{18, 24, 30, 27, 21, 18} {
		q.delay = time.Duration(delay) * ms
		q.latest = q.delay
		if cc.observeDrain(q, int64(time.Second+time.Duration(i+1)*40*ms), true) {
			t.Fatal("本端探测造成的延迟峰值被误判为竞争流回填")
		}
	}
}

func TestMiraiCCDrainFallBeforeRebound(t *testing.T) {
	const ms = time.Millisecond
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	q := queueEstimate{delay: 17 * ms, latest: 17 * ms, target: 15 * ms, severe: 44 * ms}
	cc.enterDrain(q, int64(time.Second), false)
	cc.observeUntil = int64(time.Second + 200*ms)
	cc.drainMinQ, cc.drainPeakQ = 20*ms, 20*ms
	// 单次降速后，探测的反馈先到，队列明显回落后才重新上升。
	// 仅按结束时的 23 ms 比较会漏掉从 26 ms 到 17 ms 的下降。
	for i, delay := range []time.Duration{24, 26, 22, 17, 23} {
		q.delay, q.latest = delay*ms, delay*ms
		if cc.observeDrain(q, int64(time.Second+time.Duration(i+1)*40*ms), true) {
			t.Fatal("降速期间已明显排空，单轮回升被误判为持续回填")
		}
	}
}

func TestMiraiCCWaitsForSharedDrainFeedback(t *testing.T) {
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	const rtt = 120 * time.Millisecond
	q := queueEstimate{delay: 54 * time.Millisecond, latest: 54 * time.Millisecond, target: 38 * time.Millisecond, severe: 44 * time.Millisecond}
	cc.phase = miraiCruise
	start := int64(time.Second)
	step := func(dt time.Duration) float64 {
		return cc.advancePhase(q, true, false, false, 0, start+int64(dt), int64(rtt), rtt+q.delay)
	}
	if step(0) >= 1 || step(rtt) != 1 {
		t.Fatal("共享队列中降速后，在一个反馈周期内又重复降速")
	}
}

func TestMiraiCCSharedQueuePressure(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name          string
		delay, latest time.Duration
		loss          float64
		drain         bool
	}{
		{"stable_loss", 46 * ms, 46 * ms, .10, false},
		{"rapid_growth", 35 * ms, 95 * ms, .01, true},
		{"full_queue", 55 * ms, 55 * ms, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
			cc.phase, cc.lastLoss = miraiCruise, tc.loss
			q := queueEstimate{delay: tc.delay, latest: tc.latest, target: 38 * ms, severe: 44 * ms}
			gain := cc.advancePhase(q, true, false, false, 0, int64(time.Second), int64(120*ms), 120*ms+q.delay)
			if (gain < 1) != tc.drain {
				t.Fatalf("共享队列延迟 %v，最新 %v，丢包 %.1f%%，发送增益 %.2f", q.delay, q.latest, tc.loss*100, gain)
			}
		})
	}
}

// 共享队列即使在降速后也会部分回填。让交付率跟随发送率，
// 验证排队在目标值或严重排队门限附近波动时仍有机会重新探测。
func TestMiraiCCSharedQueueRefill(t *testing.T) {
	const (
		dt       = 10 * time.Millisecond
		base     = 120 * time.Millisecond
		capacity = 16e6
		loss     = 0.03
	)
	for _, queue := range []int{15, 47} {
		t.Run(fmt.Sprintf("queue%d", queue), func(t *testing.T) {
			rtt := NewRTTStats()
			rtt.SetManagedMinRTT(true)
			cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
			rtt.Update(base, 0, int64(time.Second))
			cc.OnAckWithRTT(160000, 0, capacity, rtt, 2<<20, int64(time.Second))
			var delivered float64
			for i := 1; i <= 1200; i++ {
				now := int64(time.Second + time.Duration(i)*dt)
				delay := float64(queue) + 5*math.Sin(float64(i)*2*math.Pi/32)
				sample := base + time.Duration(delay*float64(time.Millisecond))
				rtt.Update(sample, 0, now)
				sent := min(capacity, cc.PacingRateBps())
				received := sent * (1 - loss)
				cc.OnAckWithRTT(int(received*dt.Seconds()), int(sent*loss*dt.Seconds()), received, rtt, int(sent*sample.Seconds()), now)
				if i > 900 {
					delivered += received * dt.Seconds()
				}
			}
			if use := delivered / (capacity * (1 - loss) * 3); use < 0.85 {
				t.Fatalf("回填后持续让速，最后三秒利用率 %.1f%%", use*100)
			}
		})
	}
}

// 复用闭环链路模型。用队列的字节守恒计算实际交付，避免将发送速率
// 或测试结束时尚未送达的积压当成吞吐。
func TestMiraiCCSustainedDelivery(t *testing.T) {
	type linkCase struct {
		mbps, baseMS, depthMS, lossPct, maxAvgMS int
	}
	cases := []linkCase{
		{1, 20, 60, 0, 12},
		{1, 20, 1000, 35, 12},
		{10, 20, 1000, 0, 12},
		{10, 42, 1000, 0, 15},
		{10, 80, 1000, 10, 22},
		{10, 120, 1000, 10, 28},
		{10, 240, 1000, 0, 28},
		{10, 280, 1000, 10, 28},
		{20, 20, 60, 0, 12},
		{20, 42, 60, 0, 15},
		{40, 42, 60, 0, 15},
		{100, 20, 60, 0, 12},
		{100, 20, 200, 0, 12},
		{50, 120, 300, 0, 28},
		{50, 120, 1000, 0, 28},
	}
	for _, loss := range []int{30, 34, 35, 36, 40, 50} {
		cases = append(cases, linkCase{50, 120, 60, loss, 28})
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%dM_%dms_queue%dms_loss%d", tc.mbps, tc.baseMS, tc.depthMS, tc.lossPct), func(t *testing.T) {
			const dt = 10 * time.Millisecond
			const tail = 20 * time.Second
			rtt := NewRTTStats()
			rtt.SetManagedMinRTT(true)
			cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
			rate := float64(tc.mbps) * 1e6 / 8
			link := fluidLink{
				rateBps: rate, base: time.Duration(tc.baseMS) * time.Millisecond,
				capBytes: rate * float64(tc.depthMS) / 1000, loss: float64(tc.lossPct) / 100,
			}
			var delivered, overflow, queueMS float64
			var probes int
			for elapsed := time.Duration(0); elapsed < 2*tail; elapsed += dt {
				before, probing := link.queued, cc.InProbeRTT()
				step := link.step(t, cc, rtt, dt, int64(time.Second+elapsed))
				if elapsed < tail {
					continue
				}
				if !probing && cc.InProbeRTT() {
					probes++
				}
				delivered += (before + step.sent - step.overflow - link.queued) * (1 - link.loss)
				overflow += step.overflow
				queueMS += link.queued / rate * 1000
				_, base, _, _ := rtt.Snapshot()
				if base > link.base+10*time.Millisecond {
					t.Fatalf("延迟基线包含自身排队: %v (真实 %v)", base, link.base)
				}
			}
			avg := queueMS / float64(tail/dt)
			use := delivered / (tail.Seconds() * rate * (1 - link.loss))
			t.Logf("有效带宽利用率 %.1f%%，平均排队 %.1fms，探测 %d 次", use*100, avg, probes)
			if use < 0.95 || probes > 2 || avg > float64(tc.maxAvgMS) || overflow > 0.01*rate*tail.Seconds() {
				t.Fatalf("稳态退化，溢出 %.0f 字节", overflow)
			}
		})
	}
}

// 队列可能在达到排队目标前就溢出。压满链路后，应区分随机丢包与
// 探测本身造成的溢出，否则每轮补偿都会制造下一轮的丢包。
func TestMiraiCCShallowQueueLoss(t *testing.T) {
	const dt = 10 * time.Millisecond
	const capacity = 6.25e6
	for _, base := range []int{20, 120} {
		for _, depth := range []int{0, 5, 10, 20, 30, 40} {
			for _, losses := range [][2]int{{0, 0}, {10, 10}, {40, 40}, {50, 50}, {40, 0}, {10, 40}} {
				initial, final := losses[0], losses[1]
				t.Run(fmt.Sprintf("rtt%dms_queue%dms_loss%d_to_%d", base, depth, initial, final), func(t *testing.T) {
					cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
					rtt := NewRTTStats()
					rtt.SetManagedMinRTT(true)
					link := fluidLink{rateBps: capacity, base: time.Duration(base) * time.Millisecond,
						capBytes: capacity * float64(depth) / 1000, loss: float64(initial) / 100}
					start := 10 * time.Second
					if initial != final {
						start += 15 * time.Second
					}
					var delivered, overflow float64
					for elapsed := time.Duration(0); elapsed < start+20*time.Second; elapsed += dt {
						if elapsed == 9*time.Second {
							link.loss = float64(final) / 100
						}
						before := link.queued
						step := link.step(t, cc, rtt, dt, int64(time.Second+elapsed))
						if elapsed >= start {
							delivered += (before + step.sent - step.overflow - link.queued) * (1 - link.loss)
							overflow += step.overflow
						}
					}
					use := delivered / (20 * capacity * (1 - link.loss))
					excess := overflow / (20 * capacity)
					if use < 0.95 || excess > 0.08 {
						t.Fatalf("有效交付 %.1f%%，额外溢出占链路容量 %.1f%%", 100*use, 100*excess)
					}
				})
			}
		}
	}
}

// 建连时的小请求已经取得基线，首次满载时仍没有背景损失样本。
// 固定交付率和往返时间后，新增丢包本身不能放大起步或排空速率。
func TestMiraiCCStartupLossDoesNotMultiplyGain(t *testing.T) {
	const base = 120 * time.Millisecond
	const capacity = 6.25e6
	clean := NewMiraiCC(DefaultMTU, 0, 24<<20)
	lossy := NewMiraiCC(DefaultMTU, 0, 24<<20)
	for _, cc := range []*MiraiCC{clean, lossy} {
		cc.OnAck(DefaultMTU, 0, 10000, base, base, 0, 0, int64(time.Second))
	}
	for i := 1; i <= 60; i++ {
		now := int64(time.Second + time.Duration(i)*10*time.Millisecond)
		clean.OnAck(62500, 0, capacity, base, base, 0, 1<<20, now)
		lossy.OnAck(62500, 62500, capacity, base, base, 0, 1<<20, now)
		if clean.phase != miraiStartup && clean.phase != miraiDrain {
			break
		}
		if lossy.PacingRateBps() > clean.PacingRateBps() {
			t.Fatalf("交付未增长，丢包使起步或排空速率从 %.1f 提高至 %.1f Mbps",
				clean.PacingRateBps()*8e-6, lossy.PacingRateBps()*8e-6)
		}
	}
}

func TestMiraiCCLossProbeRejectsInvalidSamples(t *testing.T) {
	const rtt = 120 * time.Millisecond
	const start = int64(time.Second)
	for _, tc := range []struct {
		name        string
		delay       time.Duration
		acked, lost int
	}{
		{"late", time.Second, 16 * DefaultMTU, 16 * DefaultMTU},
		{"loss_only", 0, 0, 16 * DefaultMTU},
		{"too_small", 0, DefaultMTU, DefaultMTU},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := lossProbe{residual: 0.10, measuredAt: start}
			p.update(start, rtt, DefaultMTU, 0, DefaultMTU, 6.25e6, 0.45, true)
			if !p.active() {
				t.Fatal("未测量新增损失")
			}
			p.update(p.sampleAt-1, rtt, 20*DefaultMTU, 0, DefaultMTU, 6.25e6, 0.45, false)
			p.update(p.until+int64(tc.delay), rtt, tc.acked, tc.lost, DefaultMTU, 6.25e6, 0.45, false)
			if p.active() || p.compensated(0.45) != 0.10 || p.measuredAt != start {
				t.Fatalf("无效测量改变了补偿上限或未结束: %+v", p)
			}
		})
	}
}

// 在主动降低发送速率时，按探测目标发满一轮仍然是满载。
// 真实空闲时则要丢弃尚未结束的样本。
func TestMiraiCCLossProbeFlight(t *testing.T) {
	const base = 120 * time.Millisecond
	const capacity = 5e6
	for _, idle := range []bool{false, true} {
		t.Run(fmt.Sprintf("idle_%t", idle), func(t *testing.T) {
			cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
			const start = int64(time.Second)
			cc.OnAck(50000, 0, capacity, base, base, 0, 600000, start)
			cc.phase = miraiCruise
			cc.background.update(start, base, 50000, 5000, DefaultMTU, capacity/2, .10, true)
			// 一次批量确认后，在途量略低于主动限速时的 BDP。
			flight := int(0.9 * base.Seconds() * cc.background.pace)
			if idle {
				flight = 0
			}
			for dt := 10 * time.Millisecond; dt <= 300*time.Millisecond; dt += 10 * time.Millisecond {
				cc.OnAck(18000, 2000, 2e6, base, base, 0, flight, start+int64(dt))
			}
			measured := cc.background.measuredAt != 0
			if cc.background.active() || measured == idle || cc.wasLimited != idle {
				t.Fatalf("空闲 %v，实际受限 %v，测量结果 %+v", idle, cc.wasLimited, cc.background)
			}
		})
	}
}

// 共享瓶颈的排队可以在本端减速后持续存在。将已确认的背景损失
// 随排队一起清零，会使下一轮的交付带宽继续下降。
func TestMiraiCCSharedBackgroundLoss(t *testing.T) {
	const capacity = 5e6
	const dt = 2 * time.Millisecond
	const base = 120 * time.Millisecond
	for _, loss := range []float64{.10, .20} {
		t.Run(fmt.Sprintf("loss%.0f", loss*100), func(t *testing.T) {
			cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
			rtt := NewRTTStats()
			rtt.SetManagedMinRTT(true)
			now := int64(time.Second)
			rtt.Update(base, 0, now)
			peak := capacity * (1 - loss)
			cc.OnAckWithRTT(10000, 0, peak, rtt, int(capacity*base.Seconds()), now)
			// 延迟一轮反馈，按最近一轮实际交付计算速率。
			const loaded = base + 52*time.Millisecond
			var pending [loaded / dt]float64
			for i := range pending {
				pending[i] = capacity
			}
			var delivered, excess float64
			rate := peak
			for i := 0; i < int(14*time.Second/dt); i++ {
				now += int64(dt)
				delay := time.Duration(float64(6*time.Millisecond) * math.Sin(math.Pi*float64(i)/float64(len(pending))))
				rtt.Update(loaded+delay, 0, now)
				slot := i % len(pending)
				sent := pending[slot]
				recv := min(capacity, sent) * (1 - loss)
				pending[slot] = cc.PacingRateBps()
				cc.OnAckWithRTT(int(recv*dt.Seconds()), int((sent-recv)*dt.Seconds()), rate, rtt, int(sent*loaded.Seconds()), now)
				rate += (min(capacity, pending[slot])*(1-loss) - recv) / float64(len(pending))
				if i >= int(10*time.Second/dt) {
					delivered += recv * dt.Seconds()
					excess += max(0, sent-capacity) * dt.Seconds()
				}
			}
			if use := delivered / (4 * peak); use < 0.85 || excess > 0.1*4*capacity {
				t.Fatalf("末四秒利用率 %.1f%%，溢出 %.1f%%", 100*use, 100*excess/(4*capacity))
			}
		})
	}
}

func TestMiraiCCLossProbeRejectsSparseFeedback(t *testing.T) {
	const rtt = 280 * time.Millisecond
	p := lossProbe{}
	p.update(int64(time.Second), rtt, 90000, 10000, DefaultMTU, 6.25e6, .10, true)
	// 总量超过八包，但远低于探测速率。不能仅凭零散 ACK 提高补偿上限。
	p.update(p.sampleAt, rtt, 90000, 10000, DefaultMTU, 6.25e6, .10, false)
	p.update(p.until, rtt, 90000, 10000, DefaultMTU, 6.25e6, .10, false)
	if p.measuredAt != 0 || p.active() {
		t.Fatalf("采信了零散反馈: %+v", p)
	}
}

func TestMiraiCCRecurringDrainFloor(t *testing.T) {
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	const ms = time.Millisecond
	q := queueEstimate{target: 16 * ms, severe: 44 * ms, delay: 30 * ms, latest: 30 * ms}
	now := int64(time.Second)
	for i := 0; i < 2; i++ {
		cc.enterDrain(q, now, false)
		cc.observeUntil = now + int64(450*ms)
		cc.drainMinQ, cc.drainPeakQ = 20*ms, 36*ms
		now += int64(680 * ms)
		if shared := cc.observeDrain(q, now, true); shared != (i == 1) {
			t.Fatalf("第 %d 轮降速后回填判断为 %v", i+1, shared)
		}
	}
}

// 加速本身也能维持队列。只有与加速前相比，才能区分交付增加后趋稳
// 和交付不变却额外堆出的排队。
func TestMiraiCCSharedQueueDeliveryGain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		beforeMS  int
		afterMS   int
		afterRate float64
		keep      bool
	}{
		{"self_queue", 18, 42, 6.25e6, false},
		{"more_delivery", 18, 42, 7.25e6, true},
		{"standing_queue", 42, 42, 6.25e6, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const dt = 10 * time.Millisecond
			const base = 120 * time.Millisecond
			const rate = 6.25e6
			cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
			rtt := NewRTTStats()
			rtt.SetManagedMinRTT(true)
			now := int64(time.Second)
			step := func(queueMS int, delivered float64) {
				now += int64(dt)
				rtt.Update(base+time.Duration(queueMS)*time.Millisecond, 0, now)
				cc.OnAckWithRTT(int(delivered*dt.Seconds()), 0, delivered, rtt, 1<<20, now)
			}
			for i := 0; i < 100; i++ {
				step(0, rate)
			}
			for i := 0; i < 150 && now >= cc.sharedUntil; i++ {
				step(tc.beforeMS, rate)
			}
			if now >= cc.sharedUntil {
				t.Fatal("未检测到降速后仍有的排队")
			}
			start := now
			for now-start < int64(time.Second) && now < cc.sharedUntil {
				step(tc.afterMS, tc.afterRate)
			}
			if now-start < int64(2*base) {
				t.Fatal("未等完整交付窗口就结束了共享判断")
			}
			if shared := now < cc.sharedUntil; shared != tc.keep {
				t.Fatalf("排队从 %d 到 %d ms，交付 %.1f Mbps，仍判定共享 %v", tc.beforeMS, tc.afterMS, tc.afterRate*8e-6, shared)
			}
		})
	}
}

func TestMiraiCCProbeNeedsFreshSettledSamples(t *testing.T) {
	for _, mode := range []string{"falling", "timeout", "loss_only", "stale_ack"} {
		t.Run(mode, func(t *testing.T) {
			const base = 120 * time.Millisecond
			rtt := NewRTTStats()
			rtt.SetManagedMinRTT(true)
			cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
			now := time.Second
			rtt.Update(base, 0, int64(now))
			cc.OnAckWithRTT(20000, 0, 6.25e6, rtt, 1<<20, int64(now))
			for ; now < 5*time.Second && !cc.InProbeRTT(); now += 20 * time.Millisecond {
				rtt.Update(450*time.Millisecond, 0, int64(now))
				cc.OnAckWithRTT(20000, 0, 6.25e6, rtt, 3<<20, int64(now))
			}
			if !cc.InProbeRTT() {
				t.Fatal("持续排队没有触发探测")
			}
			start := now
			for ; now < start+3*time.Second && cc.InProbeRTT(); now += 20 * time.Millisecond {
				acked, lost, flight := 20000, 0, 10000
				switch mode {
				case "falling":
					rtt.Update(450*time.Millisecond-(now-start)/8, 0, int64(now))
				case "timeout":
					flight = 3 << 20
					rtt.Update(450*time.Millisecond, 0, int64(now))
				case "loss_only":
					acked, lost = 0, 1400
				case "stale_ack":
					// 对旧包的确认没有产生新的 RTT。
				}
				cc.OnAckWithRTT(acked, lost, 0, rtt, flight, int64(now))
			}
			_, got, _, _ := rtt.Snapshot()
			if cc.InProbeRTT() || got != base {
				t.Fatalf("探测未按时退出或错误更新基线: active=%v minRTT=%v", cc.InProbeRTT(), got)
			}
		})
	}
}

// ACK 在旧路径和新路径上交错到达，单次 RTT 降幅都不到 12%。
// 过渡期的确认集中到达，不能将短时间内的速率翻倍当作新增容量。
func TestMiraiCCGradualRTTDropWithCompressedACKs(t *testing.T) {
	const capacity = 6.25e6
	const dt = 10 * time.Millisecond
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	now := time.Second
	step := func(ms int, rate float64, lost, flight int) {
		now += dt
		rtt.Update(time.Duration(ms)*time.Millisecond, 0, int64(now))
		cc.OnAckWithRTT(int(rate*dt.Seconds()), lost, rate, rtt, flight, int64(now))
	}
	for i := 0; i < 300; i++ {
		step(280, capacity, 0, 1750000)
	}
	for _, ms := range []int{260, 241, 220, 200, 181, 165, 155} {
		step(ms, capacity*280/float64(ms), 0, 1250000)
	}
	probed := false
	for i := 0; i < 150; i++ {
		if cc.InProbeRTT() {
			probed = true
			step(120, capacity/4, 0, 100000)
		} else if !probed {
			step(180, capacity, 62500, 1500000)
		} else {
			break
		}
	}
	_, base, _, _ := rtt.Snapshot()
	if !probed || cc.InProbeRTT() || base != 120*time.Millisecond || cc.PacingRateBps() > 1.25*capacity {
		t.Fatalf("路径收短后未恢复: probe=%v base=%v 速率 %.1f Mbps", probed, base, cc.PacingRateBps()*8e-6)
	}
}

// 换路前沿的一批确认可能跨过带宽采样轮次，然后才满足路径缩短条件。
func TestMiraiCCCompressedACKsBeforeRouteChange(t *testing.T) {
	const capacity = 6.25e6
	const dt = 10 * time.Millisecond
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	now := time.Second
	step := func(ms int, rate float64, flight int) {
		now += dt
		rtt.Update(time.Duration(ms)*time.Millisecond, 0, int64(now))
		cc.OnAckWithRTT(int(rate*dt.Seconds()), 0, rate, rtt, flight, int64(now))
	}
	for i := 0; i < 280; i++ {
		step(280, capacity, 1750000)
	}
	// 新旧路径的确认交错到达。带宽窗口恰好滚动，峰值跨越两个槽位。
	step(270, 2*capacity, 1650000)
	step(255, 2*capacity, 1500000)
	step(225, 2*capacity, 1250000)
	if !cc.InProbeRTT() {
		t.Fatal("累计降幅未触发路径复测")
	}
	for i := 0; i < 100 && cc.InProbeRTT(); i++ {
		step(120, capacity/4, 100000)
	}
	if cc.InProbeRTT() || cc.PacingRateBps() > 1.25*capacity || cc.PacingRateBps() < 0.75*capacity {
		t.Fatalf("路径复测后未恢复到先前的稳定交付率，当前 %.1f Mbps", cc.PacingRateBps()*8e-6)
	}
	// 后续再滚动时也不能把同一批确认重新计入峰值。
	for i := 0; i < 30; i++ {
		step(120, capacity, 750000)
		if cc.maxBW > 1.25*capacity {
			t.Fatalf("带宽窗口滚动后重新采信压缩样本，当前 %.1f Mbps", cc.maxBW*8e-6)
		}
	}
}

// 大幅缩短的 RTT 要连续三次确认。前两次 ACK 已经受到压缩，
// 探测结束的 ACK 也可能携带跨路径的速率，不能污染后续带宽。
func TestMiraiCCCompressedACKsAcrossProbe(t *testing.T) {
	const capacity = 6.25e6
	const dt = 10 * time.Millisecond
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	now := time.Second
	step := func(sample time.Duration, rate float64, flight int) {
		now += dt
		rtt.Update(sample, 0, int64(now))
		cc.OnAckWithRTT(62500, 0, rate, rtt, flight, int64(now))
	}
	for i := 0; i < 300; i++ {
		step(280*time.Millisecond, capacity, 1750000)
	}
	for _, base := range []time.Duration{180 * time.Millisecond, 120 * time.Millisecond} {
		for i := 0; i < 3; i++ {
			step(base, 2*capacity, 1500000)
		}
		if !cc.InProbeRTT() {
			t.Fatalf("已确认 RTT 降至 %v，未及时排空", base)
		}
		for i := 0; i < 100 && cc.InProbeRTT(); i++ {
			step(base, capacity/4, 100000)
		}
		if cc.InProbeRTT() || cc.PacingRateBps() > capacity*1.25 {
			t.Fatalf("RTT 降至 %v 后仍使用压缩的交付样本，速率 %.1f Mbps", base, cc.PacingRateBps()*8e-6)
		}
	}
}

// 持续回填时，降速让出的带宽会立刻被其他流占用。即使每轮排空
// 都无法让队列降到严重排队阈值以下，也不能无限重复降速。
func TestMiraiCCPersistentRefillStillProbes(t *testing.T) {
	const dt = 10 * time.Millisecond
	const capacity = 16e6
	const base = 120 * time.Millisecond
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	rtt.Update(base, 0, int64(time.Second))
	cc.OnAckWithRTT(160000, 0, capacity, rtt, 2<<20, int64(time.Second))
	var delivered float64
	for i := 1; i <= 1200; i++ {
		now := int64(time.Second + time.Duration(i)*dt)
		sample := base + 53*time.Millisecond + time.Duration(float64(time.Millisecond)*math.Sin(float64(i)/7))
		rtt.Update(sample, 0, now)
		sent := min(cc.PacingRateBps(), capacity)
		good := sent * 0.97
		cc.OnAckWithRTT(int(good*dt.Seconds()), int((sent-good)*dt.Seconds()), good, rtt, int(sent*sample.Seconds()), now)
		if i > 900 {
			delivered += good * dt.Seconds()
		}
	}
	if use := delivered / (3 * capacity * 0.97); use < 0.85 {
		t.Fatalf("持续回填时未能恢复，末三秒交付率 %.1f%%", 100*use)
	}
}

// 背景流量使队列往复升降。确认对应约一个 RTT 前的发送，交付率也跨
// 整个 RTT 采样，避免把瞬时探测速率直接反馈给控制器。
func TestMiraiCCDelayedRefill(t *testing.T) {
	const (
		base     = 120 * time.Millisecond
		dt       = 2 * time.Millisecond
		capacity = 10e6
		loss     = 0.03
		steps    = int(172 * time.Millisecond / dt)
	)
	for _, period := range []int{360, 400, 440, 520} {
		t.Run(fmt.Sprintf("%dms", period), func(t *testing.T) {
			cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
			rtt := NewRTTStats()
			rtt.SetManagedMinRTT(true)
			now := int64(time.Second)
			rtt.Update(base, 0, now)
			cc.OnAckWithRTT(20000, 0, capacity, rtt, 1200000, now)
			var sent [steps]float64
			for i := range sent {
				sent[i] = capacity
			}
			var delivered, overflow float64
			for i := 0; i < int(12*time.Second/dt); i++ {
				now += int64(dt)
				delay := 52 + 6*math.Sin(2*math.Pi*float64(i)*dt.Seconds()*1000/float64(period))
				rtt.Update(base+time.Duration(delay*float64(time.Millisecond)), 0, now)
				var flight, rate float64
				for _, s := range sent {
					flight += s * dt.Seconds()
					rate += min(capacity, s) * (1 - loss) / float64(steps)
				}
				s := sent[i%steps]
				recv := min(s, capacity) * (1 - loss)
				sent[i%steps] = cc.PacingRateBps()
				cc.OnAckWithRTT(int(recv*dt.Seconds()), int((s-recv)*dt.Seconds()), rate, rtt, int(flight), now)
				if i >= int(9*time.Second/dt) {
					delivered += recv * dt.Seconds()
					overflow += max(0, s-capacity) * dt.Seconds()
				}
			}
			use := delivered / (3 * capacity * (1 - loss))
			if use < 0.85 || overflow > 0.1*3*capacity {
				t.Errorf("延迟反馈下末三秒交付率 %.1f%%，溢出 %.1f%%", 100*use, 100*overflow/(3*capacity))
			}
		})
	}
}

func TestMiraiCCMinRTTRejectsStaleConfirmation(t *testing.T) {
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	rtt.Update(120*time.Millisecond, 0, int64(time.Second))
	before := rtt.reading()
	rtt.Update(100*time.Millisecond, 0, int64(2*time.Second))
	if rtt.confirmMin(before, 180*time.Millisecond) {
		t.Fatal("用过期探测覆盖了新样本")
	}
	rtt.Update(10*time.Millisecond, 0, int64(14*time.Second))
	if got := rtt.reading().minRTT; got != 100*time.Millisecond {
		t.Fatalf("基线过期时单个异常样本绕过了三样本确认: %v", got)
	}
}

// 外部流始终填回队列。本端降速后，下一轮的交付率也会降低，
// 不能让带宽滤波器把连续主动让速当成容量越来越小。
func TestMiraiCCSharedQueueDoesNotRatchetDown(t *testing.T) {
	const capacity = 6.25e6
	const dt = 10 * time.Millisecond
	const loadedRTT = 166 * time.Millisecond
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	rtt.Update(120*time.Millisecond, 0, int64(time.Second))
	cc.OnAckWithRTT(62500, 0, capacity, rtt, 750000, int64(time.Second))
	var delivered float64
	for elapsed := dt; elapsed <= 12*time.Second; elapsed += dt {
		now := int64(time.Second + elapsed)
		rate := min(capacity, cc.PacingRateBps())
		rtt.Update(loadedRTT, 0, now)
		cc.OnAckWithRTT(int(rate*dt.Seconds()), 0, rate, rtt, int(rate*loadedRTT.Seconds()), now)
		if elapsed > 9*time.Second {
			delivered += rate * dt.Seconds()
		}
	}
	if use := delivered / (3 * capacity); use < 0.85 {
		t.Fatalf("竞争队列中持续主动降速，最后三秒利用率 %.1f%%", use*100)
	}
}
