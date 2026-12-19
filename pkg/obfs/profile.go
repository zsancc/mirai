package obfs

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	MinPrefixLen = 8
	MaxPrefixLen = 12

	MinConsecutiveASCII = 24
	MaxConsecutiveASCII = 40

	DefaultTargetBitProb       = 0.325
	DefaultInitialObfsFrames   = 4   // 前 4 个业务帧强混淆（覆盖建连首阶段与内层握手包长指纹）
	DefaultJitterEndFrame      = 8   // 第 4~7 帧小包轻度抖动；第 8 帧起稳态小包（如 AI SSE 吐字）零盲填
	DefaultSmallFrameThreshold = 512
	DefaultSmallFrameMaxPad    = 16
	DefaultSampleIntervalBytes = 256 * 1024 // 长流每 256KB 极低频抽样 24~36B ASCII（<0.015% 冗余）
	DefaultMaxHandshakePadLen  = 512
)

// Profile 定义整套抗统计特征混淆策略参数。
// PrefixLen 由服务端公钥（或自定义种子）确定性派生，客户端与服务端无需额外协商即可严格一致，
// 且不同部署节点的流量形态天然差异化，防止特征库通杀。
type Profile struct {
	PrefixLen           int
	UseEntropyPadding   bool
	ConsecutiveASCIILen int
	TargetBitProb       float64

	InitialObfsFrames   uint64
	JitterEndFrame      uint64
	SmallFrameThreshold int
	SmallFrameMaxPad    int
	SampleIntervalBytes uint64
	MaxHandshakePadLen  int
}

// DeriveProfile 从服务端静态公钥和可选自定义种子确定性派生专属混淆画像。
func DeriveProfile(serverPub []byte, customSeed string) Profile {
	h := sha256.New()
	h.Write([]byte("mirai-v1-obfs-profile"))
	h.Write(serverPub)
	if customSeed != "" {
		h.Write([]byte{0x00})
		h.Write([]byte(customSeed))
	}
	sum := h.Sum(nil)

	v0 := binary.BigEndian.Uint32(sum[0:4])
	v1 := binary.BigEndian.Uint32(sum[4:8])
	v2 := binary.BigEndian.Uint32(sum[8:12])

	prefixLen := MinPrefixLen + int(v0%uint32(MaxPrefixLen-MinPrefixLen+1))
	useEntropy := (v1 & 1) == 1
	asciiLen := MinConsecutiveASCII + int(v2%uint32(MaxConsecutiveASCII-MinConsecutiveASCII+1))

	return Profile{
		PrefixLen:           prefixLen,
		UseEntropyPadding:   useEntropy,
		ConsecutiveASCIILen: asciiLen,
		TargetBitProb:       DefaultTargetBitProb,
		InitialObfsFrames:   DefaultInitialObfsFrames,
		JitterEndFrame:      DefaultJitterEndFrame,
		SmallFrameThreshold: DefaultSmallFrameThreshold,
		SmallFrameMaxPad:    DefaultSmallFrameMaxPad,
		SampleIntervalBytes: DefaultSampleIntervalBytes,
		MaxHandshakePadLen:  DefaultMaxHandshakePadLen,
	}
}
