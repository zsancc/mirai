package obfs

import (
	"math/bits"
	"math/rand/v2"
)

const (
	printableMin byte = 0x21 // '!'
	printableMax byte = 0x7E // '~'
	printableCnt      = int(printableMax - printableMin + 1)
)

// GeneratePrintablePrefix 生成指定长度的纯可打印 ASCII 前缀（用于首包开头命中豁免规则 A）。
// 使用 math/rand/v2 高速无锁随机源，无系统调用开销。
func GeneratePrintablePrefix(n int) []byte {
	b := make([]byte, n)
	fillPrintableASCII(b)
	return b
}

func fillPrintableASCII(b []byte) {
	for i := range b {
		b[i] = printableMin + byte(rand.IntN(printableCnt))
	}
}

func fillFastRandom(b []byte) {
	i := 0
	for i+8 <= len(b) {
		v := rand.Uint64()
		b[i] = byte(v)
		b[i+1] = byte(v >> 8)
		b[i+2] = byte(v >> 16)
		b[i+3] = byte(v >> 24)
		b[i+4] = byte(v >> 32)
		b[i+5] = byte(v >> 40)
		b[i+6] = byte(v >> 48)
		b[i+7] = byte(v >> 56)
		i += 8
	}
	if i < len(b) {
		v := rand.Uint64()
		for ; i < len(b); i++ {
			b[i] = byte(v)
			v >>= 8
		}
	}
}

// growSliceZeroAlloc 在 dst 剩余容量充足时原地切片扩展，彻底消除热路径堆分配。
func growSliceZeroAlloc(dst []byte, n int) ([]byte, []byte) {
	start := len(dst)
	end := start + n
	if cap(dst) >= end {
		dst = dst[:end]
	} else {
		grown := make([]byte, end)
		copy(grown, dst)
		dst = grown
	}
	return dst, dst[start:end]
}

// GenerateHandshakePadding 为握手首包生成尾部混淆填充，确保满足可打印连续段或低比特偏置特征。
// existing 为已构造的握手前缀+加密体（用于精确计算熵值拉偏所需字节数）。
func GenerateHandshakePadding(existing []byte, p Profile) []byte {
	maxLen := p.MaxHandshakePadLen
	if maxLen <= 0 {
		maxLen = DefaultMaxHandshakePadLen
	}
	asciiLen := p.ConsecutiveASCIILen
	if asciiLen < MinConsecutiveASCII {
		asciiLen = MinConsecutiveASCII
	}
	if asciiLen > maxLen {
		asciiLen = maxLen
	}

	if p.UseEntropyPadding {
		target := p.TargetBitProb
		if target <= 0 || target >= 0.45 {
			target = DefaultTargetBitProb
		}
		ones, totalBits := countBits(existing)
		zeros := totalBits - ones

		lowerIsZero := zeros <= ones
		lowerCount := zeros
		if !lowerIsZero {
			lowerCount = ones
		}

		// 求解最小填充比特数 pBits 使得 lowerCount / (totalBits + pBits) <= target
		needBits := int(float64(lowerCount)/target) - totalBits
		if needBits < 0 {
			needBits = 0
		}
		minBytes := (needBits + 7) / 8

		// 仅在 maxLen 足以达到低熵目标时采用熵拉偏策略；否则优雅降级为连续可打印 ASCII 策略。
		if minBytes <= maxLen {
			extra := 0
			if maxLen-minBytes > 0 {
				capExtra := maxLen - minBytes
				if capExtra > 48 {
					capExtra = 48
				}
				extra = rand.IntN(capExtra + 1)
			}
			padLen := minBytes + extra
			if padLen < 16 && maxLen >= 16 {
				padLen = 16
			}
			pad := make([]byte, padLen)
			fillByte := byte(0x00)
			if lowerIsZero {
				fillByte = 0xFF
			}
			for i := range pad {
				pad[i] = fillByte
			}

			// 适度随机翻转少量比特，保持低熵 <= target 且不像全 0x00/0xFF 的死板特征
			maxTotalLower := int(float64(totalBits+padLen*8) * target)
			flips := maxTotalLower - lowerCount
			if flips > padLen*8/4 {
				flips = padLen * 8 / 4
			}
			for i := 0; i < flips; i++ {
				bitIdx := rand.IntN(padLen * 8)
				if lowerIsZero {
					pad[bitIdx/8] &^= 1 << (bitIdx % 8)
				} else {
					pad[bitIdx/8] |= 1 << (bitIdx % 8)
				}
			}
			return pad
		}
	}

	// 连续可打印 ASCII 填充策略（命中豁免规则 B）
	extra := 0
	if maxLen > asciiLen {
		capExtra := maxLen - asciiLen
		if capExtra > 48 {
			capExtra = 48
		}
		extra = rand.IntN(capExtra + 1)
	}
	padLen := asciiLen + extra
	pad := make([]byte, padLen)
	fillFastRandom(pad)
	start := 0
	if extra > 0 {
		start = rand.IntN(extra + 1)
	}
	fillPrintableASCII(pad[start : start+asciiLen])
	return pad
}

// ComputeDataFramePadLen 返回当前业务帧应追加的填充长度与策略类型（先算长度再填帧头，允许直接原地追加到 wire 末尾，真 0 拷贝 0 分配）。
// padKind: 0=无填充, 1=可打印 ASCII, 2=快速随机字节
func ComputeDataFramePadLen(payloadLen int, frameIndex uint64, bytesSinceSample *uint64, p Profile) (padLen uint16, padKind uint8) {
	if payloadLen == 0 {
		return 0, 0
	}

	// 阶段 1：连接前 InitialObfsFrames 个业务帧强混淆（覆盖首阶段熵检与内层 TLS 握手包长指纹）
	if frameIndex < p.InitialObfsFrames {
		n := p.ConsecutiveASCIILen
		if n < MinConsecutiveASCII {
			n = MinConsecutiveASCII
		}
		return uint16(n), 1
	}

	// 阶段 2：长连接极低频抽样（每 256KB 插入一次 24~36B 可打印 ASCII，冗余 < 0.015%）
	if p.SampleIntervalBytes > 0 && bytesSinceSample != nil {
		*bytesSinceSample += uint64(payloadLen)
		if *bytesSinceSample >= p.SampleIntervalBytes {
			*bytesSinceSample = 0
			n := MinConsecutiveASCII + rand.IntN(13)
			return uint16(n), 1
		}
	}

	// 阶段 3：早期过渡帧（InitialObfsFrames .. JitterEndFrame-1）小包轻度抖动；
	// 稳态阶段（如 AI SSE 流式吐字 / 交互小包）彻底零盲填，将小包冗余压至理论下限！
	if frameIndex < p.JitterEndFrame && p.SmallFrameMaxPad > 0 && payloadLen < p.SmallFrameThreshold {
		n := rand.IntN(p.SmallFrameMaxPad + 1)
		if n > 0 {
			return uint16(n), 2
		}
	}

	return 0, 0
}

// FillDataFramePadding 将指定策略与长度的混淆填充零分配直接追加到 dst 末尾。
func FillDataFramePadding(dst []byte, padLen uint16, padKind uint8) []byte {
	if padLen == 0 || padKind == 0 {
		return dst
	}
	dst, tail := growSliceZeroAlloc(dst, int(padLen))
	if padKind == 1 {
		fillPrintableASCII(tail)
	} else {
		fillFastRandom(tail)
	}
	return dst
}

// AppendDataFramePadding 保留便捷兼容接口：一步计算并零分配追加填充。
func AppendDataFramePadding(dst []byte, payloadLen int, frameIndex uint64, bytesSinceSample *uint64, p Profile) ([]byte, uint16) {
	padLen, padKind := ComputeDataFramePadLen(payloadLen, frameIndex, bytesSinceSample, p)
	if padLen == 0 {
		return dst, 0
	}
	return FillDataFramePadding(dst, padLen, padKind), padLen
}

func countBits(b []byte) (ones int, total int) {
	for _, v := range b {
		ones += bits.OnesCount8(v)
	}
	return ones, len(b) * 8
}

// IsAllPrintableASCII 检查字节切片是否全部为可打印 ASCII（0x20..0x7E）。
func IsAllPrintableASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

// MaxConsecutivePrintableASCII 计算最长连续可打印 ASCII 字符长度。
func MaxConsecutivePrintableASCII(b []byte) int {
	best, cur := 0, 0
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			cur++
			if cur > best {
				best = cur
			}
		} else {
			cur = 0
		}
	}
	return best
}

// LowBitRatio 返回字节切片中 0 比特与 1 比特占比更低者的比例（范围 [0, 0.5]）。
func LowBitRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0.5
	}
	ones, total := countBits(b)
	zeros := total - ones
	low := ones
	if zeros < low {
		low = zeros
	}
	return float64(low) / float64(total)
}
