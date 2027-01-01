package udpproto

import (
	"crypto/rand"
	"net"
	"testing"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/protocol"
)

// 验证高 RTT(280ms) + 50ms 浅缓冲排队（rttRatio=1.18 < 1.25）时，不再落入队列盲区且排队期停止放大 comp。
func TestMiraiCCQueueBlindspot280ms(t *testing.T) {
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	now := int64(time.Second)
	rtt.Update(280*time.Millisecond, 0, now)

	// 先稳定在 50 Mbps (6.25 MB/s)
	for i := 0; i < 8; i++ {
		now += int64(300 * time.Millisecond)
		rtt.Update(280*time.Millisecond, 0, now)
		cc.OnAckWithRTT(200000, 0, 6.25e6, rtt, 1_800_000, now)
	}
	// 出现 50ms 排队（srtt->330ms, rttRatio=1.18 < 1.25）并伴随 10% 队列溢出丢包
	for i := 0; i < 16; i++ {
		now += int64(150 * time.Millisecond)
		rtt.Update(330*time.Millisecond, 0, now)
		cc.OnAckWithRTT(90000, 10000, 6.25e6, rtt, 2_200_000, now)
	}
	// 排队期不应继续按 1.05 * 1/(1-0.1) > 7.3MB/s 盲灌，必须温和压低至 <= 6.25MB/s
	if cc.PacingRateBps() > 6.25e6 {
		t.Fatalf("280ms+50ms 浅缓冲排队未止爆: pacing=%.2f MB/s", cc.PacingRateBps()/1e6)
	}
}

// 验证尚未采到真实 RTT 前的丢包不会把默认 150ms 锁死为 280ms 链路的 minRTT。
func TestMiraiCCUnmeasuredMinRTTNotLatched(t *testing.T) {
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	cc := NewMiraiCC(DefaultMTU, 0, 16<<20)
	now := int64(time.Second)

	cc.OnAckWithRTT(0, 1300, 0, rtt, 10000, now)
	if rtt.HasSample() {
		t.Fatal("未收到真实样本前不应标记 hasSample")
	}
	now += int64(300 * time.Millisecond)
	rtt.Update(280*time.Millisecond, 0, now)
	cc.OnAckWithRTT(20000, 0, 6e6, rtt, 50000, now)
	_, minRTT, _, _ := rtt.Snapshot()
	if minRTT != 280*time.Millisecond {
		t.Fatalf("首样本到达后 minRTT 应为 280ms，实际 %v", minRTT)
	}
}

// 验证应用受限小包（偶发 ACK > 4*MTU）不会因反向排队冲刷已学 maxBW 或误触发软天花板。
func TestMiraiCCAppLimitedDoesNotFlushMaxBW(t *testing.T) {
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	cc := NewMiraiCC(DefaultMTU, 0, 16<<20)
	now := int64(time.Second)
	rtt.Update(120*time.Millisecond, 0, now)
	cc.OnAckWithRTT(200000, 0, 25e6, rtt, 3_000_000, now)

	for i := 0; i < 30; i++ {
		now += int64(130 * time.Millisecond)
		rtt.Update(165*time.Millisecond, 0, now)
		cc.OnAckWithRTT(6000, 600, 50000, rtt, 24000, now)
	}
	if cc.maxBW < 24e6 {
		t.Fatalf("应用受限小包误冲刷 maxBW: got=%.1fM want>=192M", cc.maxBW*8/1e6)
	}
	if cc.bwCeiling != 0 {
		t.Fatalf("应用受限小包误触发 bwCeiling: %.1fM", cc.bwCeiling*8/1e6)
	}
	if cc.PacingRateBps() < 20e6 {
		t.Fatalf("应用受限小包导致速率崩塌: got=%.1fM", cc.PacingRateBps()*8/1e6)
	}
	if cc.CongestionWindow() <= 256*1024 {
		t.Fatalf("应用受限小包导致 cwnd 跌到底部: %d", cc.CongestionWindow())
	}
}

// 验证空闲路由漂移（160ms -> 304ms）刷新后，后续连续 50 次 ACK 稳定保持新基线，绝不回退。
func TestMiraiCCPathChangeIdleRefreshStays(t *testing.T) {
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)

	for i := 0; i <= 160; i++ {
		now := int64(time.Second + time.Duration(i)*100*time.Millisecond)
		sample := 304 * time.Millisecond
		if i == 0 {
			sample = 160 * time.Millisecond
		}
		rtt.Update(sample, 0, now)
		cc.OnAckWithRTT(1000, 0, 1e6, rtt, 1000, now)
		if i >= 102 {
			_, minRTT, _, _ := rtt.Snapshot()
			if minRTT < 290*time.Millisecond {
				t.Fatalf("第 %d 次 ACK 后基线退回旧值: %v", i, minRTT)
			}
		}
	}
}

// 验证按需 ProbeRTT：
//  1. 满载路由变远（120ms -> 280ms）持续排队时触发探测、刷新至新基线并干净退出；
//  2. 低 BDP 线路（40M/42ms、20M/150ms）持续排队进入 ProbeRTT 后 < 1s 退出，绝不卡死；
//  3. 平稳无排队满载 30 秒绝不无故触发 ProbeRTT 制造延迟抖动。
func TestMiraiCCOnDemandProbeRTT(t *testing.T) {
	t.Run("loaded_route_drift_refreshes", func(t *testing.T) {
		rtt := NewRTTStats()
		rtt.SetManagedMinRTT(true)
		cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
		for i := 0; i <= 180; i++ {
			now := int64(time.Second + time.Duration(i)*100*time.Millisecond)
			sample := 280 * time.Millisecond
			if i == 0 {
				sample = 120 * time.Millisecond
			}
			rtt.Update(sample, 0, now)
			inFlight := min(cc.CongestionWindow(), 3<<20)
			cc.OnAckWithRTT(50000, 0, 12e6, rtt, inFlight, now)
		}
		_, minRTT, _, _ := rtt.Snapshot()
		if minRTT < 265*time.Millisecond {
			t.Fatalf("满载路由变远后按需 ProbeRTT 未刷新基线: %v", minRTT)
		}
		if cc.InProbeRTT() {
			t.Fatal("满载路由变远刷新后仍卡在 ProbeRTT")
		}
	})

	t.Run("low_bdp_exits_promptly", func(t *testing.T) {
		cases := []struct {
			name    string
			rateBps float64
			baseMs  int
			queueMs int
		}{
			{"40M_42ms", 5e6, 42, 75},
			{"20M_150ms", 2.5e6, 150, 210},
		}
		for _, tc := range cases {
			rtt := NewRTTStats()
			rtt.SetManagedMinRTT(true)
			cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
			var entered, longest time.Duration
			probes := 0
			wasIn := false
			for i := 0; i <= 2500; i++ {
				now := time.Second + time.Duration(i)*10*time.Millisecond
				sample := time.Duration(tc.queueMs) * time.Millisecond
				if i == 0 {
					sample = time.Duration(tc.baseMs) * time.Millisecond
				}
				rtt.Update(sample, 0, int64(now))
				inFlight := cc.CongestionWindow()
				acked := max(int(tc.rateBps*0.01), DefaultMTU)
				cc.OnAckWithRTT(acked, 0, tc.rateBps, rtt, inFlight, int64(now))
				in := cc.InProbeRTT()
				if in && !wasIn {
					probes++
					entered = now
				}
				if in {
					longest = max(longest, now-entered)
				}
				wasIn = in
			}
			if probes == 0 {
				t.Fatalf("%s 持续排队未触发按需 ProbeRTT", tc.name)
			}
			if longest > time.Second {
				t.Fatalf("%s 卡在 ProbeRTT 过久: %v", tc.name, longest)
			}
		}
	})

	t.Run("steady_low_queue_never_disrupted", func(t *testing.T) {
		rtt := NewRTTStats()
		rtt.SetManagedMinRTT(true)
		cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
		for i := 0; i <= 3000; i++ {
			now := int64(time.Second + time.Duration(i)*10*time.Millisecond)
			sample := 122 * time.Millisecond
			if i == 0 {
				sample = 120 * time.Millisecond
			}
			rtt.Update(sample, 0, now)
			cc.OnAckWithRTT(100000, 0, 100e6, rtt, 12<<20, now)
			if cc.InProbeRTT() {
				t.Fatalf("平稳无排队满载在第 %d 步不应无故触发 ProbeRTT", i)
			}
		}
	})
}

// fluidLink 是单瓶颈流体模型：发送受 pacing 与 cwnd/RTT 约束，超出队列上限的字节溢出丢弃，
// 随机丢包按比例作用于交付字节。用于在 CC 单测里复现排队与溢出的闭环反馈。
type fluidLink struct {
	rateBps  float64
	base     time.Duration
	capBytes float64
	queued   float64
	loss     float64
}

type fluidStep struct {
	sent, overflow float64
}

func (l *fluidLink) step(t *testing.T, cc *MiraiCC, rtt *RTTStats, dt time.Duration, now int64) fluidStep {
	t.Helper()
	sec := dt.Seconds()
	cur := l.base + time.Duration(l.queued/l.rateBps*float64(time.Second))
	send := min(cc.PacingRateBps(), float64(cc.CongestionWindow())/cur.Seconds())
	l.queued += send * sec
	delivered := min(l.queued, l.rateBps*sec)
	l.queued -= delivered
	overflow := max(l.queued-l.capBytes, 0)
	l.queued -= overflow
	randomLost := delivered * l.loss
	sample := l.base + time.Duration(l.queued/l.rateBps*float64(time.Second))
	rtt.Update(sample, 0, now)
	acked := delivered - randomLost
	cc.OnAckWithRTT(int(acked), int(overflow+randomLost), acked/sec, rtt, int(send*sample.Seconds()), now)
	return fluidStep{sent: send * sec, overflow: overflow}
}

// 验证满载路由变近（280ms -> 120ms）且切换时队列已被旧窗口灌满：
// 3 样本确认会把含满队列的 180ms 采为新基线，排队检测随之失明。控制器不能把持续溢出
// 当随机丢包按最高 3.5 倍补偿下去，必须在有限时间内排空验证基线并停止超发。
func TestMiraiCCQueueInflatedBaselineRevalidated(t *testing.T) {
	const dt = 20 * time.Millisecond
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	link := &fluidLink{rateBps: 6.25e6, base: 280 * time.Millisecond, capBytes: 6.25e6 * 0.060, loss: 0.10}
	now := time.Second
	for ; now < 15*time.Second; now += dt {
		link.step(t, cc, rtt, dt, int64(now))
	}

	link.base, link.loss, link.queued = 120*time.Millisecond, 0, link.capBytes
	start := now
	var lastBad time.Duration
	var tailSent, tailOverflow float64
	for ; now < start+30*time.Second; now += dt {
		s := link.step(t, cc, rtt, dt, int64(now))
		if s.sent > 0 && s.overflow > 0.05*s.sent {
			lastBad = now - start
		}
		if now >= start+25*time.Second {
			tailSent += s.sent
			tailOverflow += s.overflow
		}
	}
	_, minRTT, _, _ := rtt.Snapshot()
	t.Logf("路由变近后最后一次溢出超过 5%% 发生在 %v，最终 minRTT=%v", lastBad, minRTT)
	if lastBad > 15*time.Second {
		t.Fatalf("路由变近后持续溢出 %v 仍未恢复（minRTT=%v pacing=%.1fM comp上限=%.2f）",
			lastBad, minRTT, cc.PacingRateBps()*8/1e6, cc.compCap)
	}
	if rate := tailSent / 5 / link.rateBps; rate > 1.2 || tailOverflow > 0.02*tailSent {
		t.Fatalf("恢复后仍在超发：末 5 秒发送 %.2f 倍链路、溢出 %.1f%%（minRTT=%v）", rate, 100*tailOverflow/tailSent, minRTT)
	}
	if minRTT > 130*time.Millisecond {
		t.Fatalf("基线未重新验证到真实 120ms: %v", minRTT)
	}
}

// 验证路由突然变远（120ms/3% -> 280ms/10%）在 4 秒内完成基线刷新并恢复速率，不再被 10 秒冷却压速。
func TestMiraiCCFastRouteShiftFarther(t *testing.T) {
	const dt = 20 * time.Millisecond
	rtt := NewRTTStats()
	rtt.SetManagedMinRTT(true)
	cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
	link := &fluidLink{rateBps: 6.25e6, base: 120 * time.Millisecond, capBytes: 6.25e6 * 0.060, loss: 0.03}
	now := time.Second
	for ; now < 12*time.Second; now += dt {
		link.step(t, cc, rtt, dt, int64(now))
	}

	link.base, link.loss = 280*time.Millisecond, 0.10
	shiftAt := now
	var refreshedAt time.Duration
	for ; now < shiftAt+8*time.Second; now += dt {
		link.step(t, cc, rtt, dt, int64(now))
		_, minRTT, _, _ := rtt.Snapshot()
		if refreshedAt == 0 && minRTT >= 265*time.Millisecond {
			refreshedAt = now - shiftAt
		}
	}
	t.Logf("路由变远后刷新至 280ms 基线耗时=%v 末速=%.1fM", refreshedAt, cc.PacingRateBps()*8/1e6)
	if refreshedAt == 0 || refreshedAt > 4*time.Second {
		_, minRTT, _, _ := rtt.Snapshot()
		t.Fatalf("路由变远刷新过慢: refreshedAt=%v minRTT=%v", refreshedAt, minRTT)
	}
}

// 验证主动排空闭环辨识：单流浅缓冲排空后绝不误锁竞争态；外部竞争流回填队列时能维持份额不萎缩。
func TestMiraiCCSoloDrainVsCompetingQueue(t *testing.T) {
	t.Run("solo_stays_low_queue_and_low_overflow", func(t *testing.T) {
		const dt = 20 * time.Millisecond
		rtt := NewRTTStats()
		rtt.SetManagedMinRTT(true)
		cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
		link := &fluidLink{rateBps: 6.25e6, base: 120 * time.Millisecond, capBytes: 6.25e6 * 0.060, loss: 0}
		now := time.Second
		var tailSent, tailOvf, tailQSum float64
		var tailN int
		for ; now < 20*time.Second; now += dt {
			s := link.step(t, cc, rtt, dt, int64(now))
			if now >= 8*time.Second {
				tailSent += s.sent
				tailOvf += s.overflow
				tailQSum += link.queued / link.rateBps * 1000
				tailN++
			}
		}
		ovfPct := 100 * tailOvf / max(tailSent, 1)
		avgQ := tailQSum / float64(max(tailN, 1))
		t.Logf("单流 50M/120ms/0%%: ovf=%.2f%% avgQ=%.1fms", ovfPct, avgQ)
		if ovfPct > 2.0 || avgQ > 28.0 {
			t.Fatalf("单流浅缓冲误触发高排队或高溢出: ovf=%.2f%% avgQ=%.1fms", ovfPct, avgQ)
		}
	})

	t.Run("competing_standing_queue_detected_and_defended", func(t *testing.T) {
		rtt := NewRTTStats()
		rtt.SetManagedMinRTT(true)
		cc := NewMiraiCC(DefaultMTU, 0, 24<<20)
		now := int64(time.Second)
		rtt.Update(120*time.Millisecond, 0, now)
		cc.OnAckWithRTT(100000, 0, 12e6, rtt, 1_500_000, now)
		// 模拟外部 4 条 Reno 持续把队列维持在 32ms（即使 Mirai 降速排空也不下降）
		for i := 0; i < 60; i++ {
			now += int64(50 * time.Millisecond)
			rtt.Update(152*time.Millisecond, 0, now)
			cc.OnAckWithRTT(60000, 0, 12e6, rtt, 1_800_000, now)
		}
		if cc.PacingRateBps() < 12e6 {
			t.Fatalf("外部竞争流常驻 32ms 队列下仍持续让速: pacing=%.2f MB/s < 12.0 MB/s", cc.PacingRateBps()/1e6)
		}
	})
}

// 验证可靠重传始终严格优先于不可靠 Datagram（绝不被 32 个 1200B 数据报抢占）。
func TestMiraiRetransmitPriorityOverDatagrams(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	dst := listen()
	sock, err := NewPacketSocket(listen(), 0)
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	masker, err := NewCIDMasker(pub, "")
	if err != nil {
		t.Fatal(err)
	}
	var key, mask [mcrypto.KeySize]byte
	var nonce [mcrypto.NonceSize]byte
	for _, b := range [][]byte{key[:], mask[:], nonce[:]} {
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
	}
	newCipher := func() *PacketCipher {
		c, err := NewPacketCipher(mcrypto.CipherAES256GCM, key, nonce, mask, masker, 1)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rx := newCipher()
	s := newSession(1, "test", false, sock, dst.LocalAddr().(*net.UDPAddr).AddrPort(), newCipher(), nil, SessionConfig{})
	t.Cleanup(func() { s.Close(); s.loopWG.Wait() })

	addr, err := protocol.ParseAddress("127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 32; i++ {
		if err := s.SendDatagram(1, addr, make([]byte, 1200)); err != nil {
			t.Fatal(err)
		}
	}
	s.enqueueRetransmitFrames([]ReliableFrame{{Kind: RFStreamData, StreamID: 1, Data: make([]byte, 1200)}})
	s.start()

	_ = dst.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [MaxPacketBufSize]byte
	n, _, err := dst.ReadFromUDP(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	plain, _, _, err := rx.OpenPacket(nil, buf[:n])
	if err != nil || len(plain) == 0 {
		t.Fatalf("解包失败: %v", err)
	}
	if plain[0] != FrameStreamData {
		t.Fatalf("可靠重传未排首包，首包帧=0x%02x", plain[0])
	}
}
