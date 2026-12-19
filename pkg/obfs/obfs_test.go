package obfs

import (
	"crypto/rand"
	"testing"
)

// TestHandshakeExemptRulesCompliance 验证所有随机生成的服务器画像与首包，
// 验证首包混淆满足全加密流量统计豁免规则 A（开头可打印 ASCII）且满足规则 B（>=24B 连续可打印）或 C（低比特率 <= 0.34）。
func TestHandshakeExemptRulesCompliance(t *testing.T) {
	for i := 0; i < 200; i++ {
		pub := make([]byte, 32)
		if _, err := rand.Read(pub); err != nil {
			t.Fatal(err)
		}
		p := DeriveProfile(pub, "")
		if p.PrefixLen < MinPrefixLen || p.PrefixLen > MaxPrefixLen {
			t.Fatalf("unexpected prefixLen: %d", p.PrefixLen)
		}

		prefix := GeneratePrintablePrefix(p.PrefixLen)
		highEntropyBody := make([]byte, 32+2+100)
		_, _ = rand.Read(highEntropyBody)

		pkt := make([]byte, 0, len(prefix)+len(highEntropyBody)+p.MaxHandshakePadLen)
		pkt = append(pkt, prefix...)
		pkt = append(pkt, highEntropyBody...)

		tail := GenerateHandshakePadding(pkt, p)
		pkt = append(pkt, tail...)

		if !IsAllPrintableASCII(pkt[:p.PrefixLen]) {
			t.Fatalf("case %d: prefix is not printable ASCII", i)
		}
		maxASCII := MaxConsecutivePrintableASCII(pkt)
		lowBit := LowBitRatio(pkt)
		if maxASCII < MinConsecutiveASCII && lowBit > 0.34 {
			t.Fatalf("case %d: failed both Rule B and Rule C: maxASCII=%d, lowBit=%.4f, useEntropy=%v",
				i, maxASCII, lowBit, p.UseEntropyPadding)
		}
	}
}

func TestDataFrameAdaptivePaddingOverhead(t *testing.T) {
	pub := make([]byte, 32)
	p := DeriveProfile(pub, "bench-seed")

	var bytesSinceSample uint64
	var totalPayload, totalPad uint64
	buf := make([]byte, 0, 128)

	// 模拟 10 MB 大流量传输（每次写 16 KB）
	const chunkSize = 16 * 1024
	const totalChunks = 640
	for idx := uint64(0); idx < totalChunks; idx++ {
		var padLen uint16
		buf, padLen = AppendDataFramePadding(buf[:0], chunkSize, idx, &bytesSinceSample, p)
		totalPayload += chunkSize
		totalPad += uint64(padLen)
	}

	ratio := float64(totalPad) / float64(totalPayload)
	t.Logf("10MB大流量自适应填充总字节=%dB, 占比=%.4f%%", totalPad, ratio*100)
	if ratio > 0.0005 {
		t.Fatalf("adaptive padding overhead too high: %.4f%% (want < 0.05%%)", ratio*100)
	}
}

func TestSteadySmallPacketZeroBlindPaddingAndZeroAlloc(t *testing.T) {
	pub := make([]byte, 32)
	p := DeriveProfile(pub, "ai-sse-seed")

	// 前 4 帧（0..3）必须保持 >=24B 连续可打印 ASCII 强混淆
	var bytesSinceSample uint64
	buf := make([]byte, 0, 128)
	for idx := uint64(0); idx < p.InitialObfsFrames; idx++ {
		buf = buf[:0]
		out, padLen := AppendDataFramePadding(buf, 128, idx, &bytesSinceSample, p)
		if int(padLen) < MinConsecutiveASCII || !IsAllPrintableASCII(out) {
			t.Fatalf("initial frame %d must have >=%dB printable ASCII padding, got len=%d", idx, MinConsecutiveASCII, padLen)
		}
	}

	// 稳态阶段（>= JitterEndFrame）模拟 AI SSE 100 轮 128B 小包流式吐字：零盲填！
	bytesSinceSample = 0
	var steadyPad uint64
	for idx := p.JitterEndFrame; idx < p.JitterEndFrame+100; idx++ {
		padLen, padKind := ComputeDataFramePadLen(128, idx, &bytesSinceSample, p)
		if padLen > 0 || padKind != 0 {
			steadyPad += uint64(padLen)
		}
	}
	if steadyPad != 0 {
		t.Fatalf("steady AI SSE small packets (12.8KB < 256KB sample interval) must have 0 blind padding, got %dB", steadyPad)
	}

	// 验证热路径 FillDataFramePadding 在容量足够时严格 0 堆分配
	prealloc := make([]byte, 0, 256)
	allocs := testing.AllocsPerRun(200, func() {
		tmp := FillDataFramePadding(prealloc[:0], 32, 1)
		_ = tmp
	})
	if allocs > 0 {
		t.Fatalf("FillDataFramePadding must be zero-alloc, got %.2f allocs/op", allocs)
	}
}
