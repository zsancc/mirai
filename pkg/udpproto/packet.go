package udpproto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
)

const (
	// DataHeaderSize = 4B salt + 8B maskedConnID + 6B maskedCtrl
	DataHeaderSize = 18
	// DataPacketOverhead = 18B header + 16B AEAD Tag = 34B（对比原版 mieru 88B 降低 61%，且仅 1 次 AEAD）
	DataPacketOverhead = DataHeaderSize + mcrypto.TagSize

	// DefaultMTU 跨国链路实测安全 UDP 载荷上限（避开 PPPoE/VPN 1400~1492 路径分片）
	DefaultMTU = 1350
	MinMTU     = 1100
	MaxMTU     = 1452

	// MaxPacketBufSize 池化 UDP 报文缓冲大小，支持批量读写与零堆分配
	MaxPacketBufSize = 1600

	// PacketFlagKeyPhase 等标志位保存在 16 位 meta 高 6 位，低 10 位为尾部明文混淆填充长度（0..1023B）
	FlagHasObfsTail uint16 = 1 << 10
	TailPadLenMask  uint16 = 0x03FF
)

var (
	ErrPacketTooShort = errors.New("mirai/udpproto: packet too short")
	ErrDecryptFailed  = errors.New("mirai/udpproto: packet authentication failed")
	ErrReplayPacket   = errors.New("mirai/udpproto: duplicate or replayed packet")
	ErrInvalidPadding = errors.New("mirai/udpproto: invalid tail padding length")
)

// packetBufPool 池化固定大小 UDP 报文缓冲，消除高速 50k~90k pps 下的每包堆分配风暴。
var packetBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, MaxPacketBufSize)
		return &b
	},
}

// AcquirePacketBuf 从池中获取一个容量为 MaxPacketBufSize 的字节切片指针。
func AcquirePacketBuf() *[]byte {
	bp := packetBufPool.Get().(*[]byte)
	*bp = (*bp)[:MaxPacketBufSize]
	return bp
}

// ReleasePacketBuf 归还 UDP 报文缓冲至池中。
func ReleasePacketBuf(bp *[]byte) {
	if bp == nil || cap(*bp) < MaxPacketBufSize {
		return
	}
	*bp = (*bp)[:MaxPacketBufSize]
	packetBufPool.Put(bp)
}

// CIDMasker 基于服务端静态公钥派生高速 AES-256 掩码器，
// 使每个 UDP 包外层前 12 字节（4B salt + 8B maskedCID）均呈随机白噪声，
// 服务端仅需 ~5ns 即可还原真实 64 位 ConnID 完成 O(1) 会话路由。
type CIDMasker struct {
	block cipher.Block
}

// NewCIDMasker 从服务端静态公钥与可选种子派生节点专属 ConnID 掩码器。
func NewCIDMasker(serverPub []byte, seed string) (*CIDMasker, error) {
	if len(serverPub) != mcrypto.KeySize {
		return nil, mcrypto.ErrInvalidKeyLength
	}
	info := "mirai-udp-v1-cid-mask"
	if seed != "" {
		info += ":" + seed
	}
	raw, err := hkdf.Key(sha256.New, serverPub, nil, info, mcrypto.KeySize)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return &CIDMasker{block: blk}, nil
}

// MaskCIDWithScratch 将真实 64 位 connID 结合 4 字节随机 salt 掩码为外层 8 字节，使用调用方复用缓冲实现 0 堆分配。
func (m *CIDMasker) MaskCIDWithScratch(salt [4]byte, connID uint64, in, stream *[aes.BlockSize]byte) [8]byte {
	*in = [aes.BlockSize]byte{}
	copy(in[:4], salt[:])
	m.block.Encrypt(stream[:], in[:])
	var cidBytes [8]byte
	binary.BigEndian.PutUint64(cidBytes[:], connID)
	var out [8]byte
	for i := 0; i < 8; i++ {
		out[i] = cidBytes[i] ^ stream[i]
	}
	return out
}

// MaskCID 将真实 64 位 connID 结合 4 字节随机 salt 掩码为外层 8 字节。
func (m *CIDMasker) MaskCID(salt [4]byte, connID uint64) [8]byte {
	var in, stream [aes.BlockSize]byte
	return m.MaskCIDWithScratch(salt, connID, &in, &stream)
}

// UnmaskCIDWithScratch 使用调用方复用缓冲从包前 12 字节 0 分配还原真实 64 位 connID。
func (m *CIDMasker) UnmaskCIDWithScratch(pktHead []byte, in, stream *[aes.BlockSize]byte) uint64 {
	*in = [aes.BlockSize]byte{}
	copy(in[:4], pktHead[:4])
	m.block.Encrypt(stream[:], in[:])
	var cidBytes [8]byte
	for i := 0; i < 8; i++ {
		cidBytes[i] = pktHead[4+i] ^ stream[i]
	}
	return binary.BigEndian.Uint64(cidBytes[:])
}

// UnmaskCID 从外层包前 12 字节还原真实 64 位 connID。
func (m *CIDMasker) UnmaskCID(pktHead []byte) uint64 {
	var in, stream [aes.BlockSize]byte
	return m.UnmaskCIDWithScratch(pktHead, &in, &stream)
}

// RandomConnID 生成非零的 64 位随机 ConnID。
func RandomConnID() (uint64, error) {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		v := binary.BigEndian.Uint64(b[:])
		if v != 0 {
			return v, nil
		}
	}
}

const (
	replayBitmapWords = 32
	replayWindowSize  = replayBitmapWords * 64 // 2048 包防重放窗口（500Mbps 下覆盖 ~45ms 公网乱序，仅占 256B）
)

// PacketCipher 管理单方向（发或收）的 UDP 报文单次 AEAD 加解密与 RFC 9001 风格密文采样头保护。
// 发送方向支持并发安全（由发送环串行或锁保护），接收方向带 2048-bit 防重放滑动窗口。
type PacketCipher struct {
	aead      cipher.AEAD
	ctrlBlock cipher.Block
	nonceBase [mcrypto.NonceSize]byte
	cidMasker *CIDMasker
	connID    uint64

	// 复用零分配 AES/Nonce/AAD 临时缓冲（受 cipherMu 保护，支持并发安全且 0 堆分配）
	cipherMu   sync.Mutex
	scratchIn  [aes.BlockSize]byte
	scratchOut [aes.BlockSize]byte
	nonceBuf   [mcrypto.NonceSize]byte
	aadBuf     [DataHeaderSize]byte

	// 仅接收方向使用：64 位包号展开与 2048-bit 抗重放滑动窗口
	replayMu   sync.Mutex
	hasLargest bool
	largestPkt uint64
	replayBits [replayBitmapWords]uint64 // 覆盖 [largestPkt-2047 .. largestPkt]
}

// NewPacketCipher 构造单方向 UDP 报文加解密器。
func NewPacketCipher(suite uint8, aeadKey [mcrypto.KeySize]byte, nonceBase [mcrypto.NonceSize]byte, maskKey [mcrypto.KeySize]byte, cidMasker *CIDMasker, connID uint64) (*PacketCipher, error) {
	aead, err := mcrypto.NewAEAD(suite, aeadKey[:])
	if err != nil {
		return nil, err
	}
	ctrlBlock, err := aes.NewCipher(maskKey[:])
	if err != nil {
		return nil, fmt.Errorf("mirai/udpproto: ctrl mask aes.NewCipher: %w", err)
	}
	return &PacketCipher{
		aead:      aead,
		ctrlBlock: ctrlBlock,
		nonceBase: nonceBase,
		cidMasker: cidMasker,
		connID:    connID,
	}, nil
}

func (c *PacketCipher) fillNonceLocked(pktNum uint64) []byte {
	c.nonceBuf = c.nonceBase
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], pktNum)
	for i := 0; i < 8; i++ {
		c.nonceBuf[4+i] ^= sb[i]
	}
	return c.nonceBuf[:]
}

// maskCtrl6WithSampleLocked 仿照 RFC 9001 §5.4 Header Protection，以密文+Tag 首 16 字节作为 AES 掩码样本，
// 彻底消除 32-bit salt 生日碰撞导致的控制头异或差分泄露，且零额外线缆开销。
func (c *PacketCipher) maskCtrl6WithSampleLocked(sample []byte, in [6]byte) [6]byte {
	c.ctrlBlock.Encrypt(c.scratchOut[:], sample[:aes.BlockSize])
	var out [6]byte
	for i := 0; i < 6; i++ {
		out[i] = in[i] ^ c.scratchOut[i]
	}
	return out
}

// SealPacket 将明文帧集合加密封装为完整 UDP 报文并追加至 dst（热路径 0 堆分配）。
// 线缆布局：[4B salt | 8B maskedCID | 6B maskedCtrl(4B pktNum32 + 2B flags&tailPadLen) | AEAD(payload, aad=unmaskedHdr[:18]) | tailPad]
// salt 由调用方提供（例如由高速 math/rand/v2 生成，避免每包走 crypto/rand 系统调用）。
func (c *PacketCipher) SealPacket(dst []byte, salt [4]byte, pktNum uint64, flags uint16, payload []byte, tailPad []byte) ([]byte, error) {
	if len(tailPad) > int(TailPadLenMask) {
		return nil, ErrInvalidPadding
	}
	meta := (flags &^ TailPadLenMask) | uint16(len(tailPad))
	if len(tailPad) > 0 {
		meta |= FlagHasObfsTail
	}

	var plainCtrl [6]byte
	binary.BigEndian.PutUint32(plainCtrl[0:4], uint32(pktNum))
	binary.BigEndian.PutUint16(plainCtrl[4:6], meta)

	c.cipherMu.Lock()
	maskedCID := c.cidMasker.MaskCIDWithScratch(salt, c.connID, &c.scratchIn, &c.scratchOut)

	start := len(dst)
	dst = append(dst, salt[:]...)
	dst = append(dst, maskedCID[:]...)
	dst = append(dst, plainCtrl[:]...)
	aad := dst[start : start+DataHeaderSize]

	nonce := c.fillNonceLocked(pktNum)
	dst = c.aead.Seal(dst, nonce, payload, aad)

	// 从已生成的密文+16B Tag 开头采样 16 字节对 6B 控制头施加 RFC 9001 风格头保护
	sample := dst[start+DataHeaderSize : start+DataHeaderSize+aes.BlockSize]
	maskedCtrl := c.maskCtrl6WithSampleLocked(sample, plainCtrl)
	copy(dst[start+12:start+18], maskedCtrl[:])
	c.cipherMu.Unlock()

	if len(tailPad) > 0 {
		dst = append(dst, tailPad...)
	}
	return dst, nil
}

// OpenPacket 验证并解密单个 UDP 报文，将明文帧追加到 dst，返回 (plaintext, pktNum64, flags, err)。
// 内置单调包号 64 位展开与 2048-bit 抗重放检查（仅在 AEAD 验签通过后提交窗口，防恶意伪包污染窗口）。
func (c *PacketCipher) OpenPacket(dst []byte, raw []byte) ([]byte, uint64, uint16, error) {
	if len(raw) < DataPacketOverhead {
		return nil, 0, 0, ErrPacketTooShort
	}
	var maskedCtrl [6]byte
	copy(maskedCtrl[:], raw[12:18])
	sample := raw[DataHeaderSize : DataHeaderSize+aes.BlockSize]

	c.cipherMu.Lock()
	plainCtrl := c.maskCtrl6WithSampleLocked(sample, maskedCtrl)

	pktNum32 := binary.BigEndian.Uint32(plainCtrl[0:4])
	meta := binary.BigEndian.Uint16(plainCtrl[4:6])
	tailPadLen := int(meta & TailPadLenMask)
	if DataPacketOverhead+tailPadLen > len(raw) {
		c.cipherMu.Unlock()
		return nil, 0, 0, ErrInvalidPadding
	}

	c.replayMu.Lock()
	largest := c.largestPkt
	hasLargest := c.hasLargest
	c.replayMu.Unlock()

	pktNum := expandPacketNumber(largest, hasLargest, pktNum32)
	if c.isReplayed(pktNum) {
		c.cipherMu.Unlock()
		return nil, 0, 0, ErrReplayPacket
	}

	copy(c.aadBuf[0:12], raw[0:12])
	copy(c.aadBuf[12:18], plainCtrl[:])
	ciphertext := raw[DataHeaderSize : len(raw)-tailPadLen]
	nonce := c.fillNonceLocked(pktNum)

	plain, err := c.aead.Open(dst, nonce, ciphertext, c.aadBuf[:])
	c.cipherMu.Unlock()
	if err != nil {
		return nil, 0, 0, ErrDecryptFailed
	}

	if !c.commitReplay(pktNum) {
		return nil, 0, 0, ErrReplayPacket
	}
	return plain, pktNum, meta &^ TailPadLenMask, nil
}

// expandPacketNumber 按 RFC 9000 附录 A 思想，基于当前最大包号将 32 位截断包号无损展开为 64 位。
func expandPacketNumber(largest uint64, hasLargest bool, truncated uint32) uint64 {
	if !hasLargest {
		return uint64(truncated)
	}
	const win = uint64(1) << 32
	const half = win >> 1
	expected := largest + 1
	candidate := (expected &^ (win - 1)) | uint64(truncated)
	if candidate+half <= expected && candidate < math.MaxUint64-win {
		candidate += win
	} else if candidate > expected+half && candidate >= win {
		candidate -= win
	}
	return candidate
}

func (c *PacketCipher) isReplayed(pktNum uint64) bool {
	c.replayMu.Lock()
	defer c.replayMu.Unlock()
	if !c.hasLargest {
		return false
	}
	if pktNum > c.largestPkt {
		return false
	}
	diff := c.largestPkt - pktNum
	if diff >= replayWindowSize {
		return true
	}
	return (c.replayBits[diff>>6] & (1 << (diff & 63))) != 0
}

func (c *PacketCipher) commitReplay(pktNum uint64) bool {
	c.replayMu.Lock()
	defer c.replayMu.Unlock()
	if !c.hasLargest {
		c.hasLargest = true
		c.largestPkt = pktNum
		c.replayBits[0] = 1
		return true
	}
	if pktNum > c.largestPkt {
		shift := pktNum - c.largestPkt
		if shift >= replayWindowSize {
			c.replayBits = [replayBitmapWords]uint64{1}
		} else {
			shiftReplayBitmap(&c.replayBits, uint(shift))
			c.replayBits[0] |= 1
		}
		c.largestPkt = pktNum
		return true
	}
	diff := c.largestPkt - pktNum
	if diff >= replayWindowSize {
		return false
	}
	word := diff >> 6
	bit := uint64(1) << (diff & 63)
	if (c.replayBits[word] & bit) != 0 {
		return false
	}
	c.replayBits[word] |= bit
	return true
}

func shiftReplayBitmap(bits *[replayBitmapWords]uint64, shift uint) {
	wordShift := shift / 64
	bitShift := shift % 64
	var next [replayBitmapWords]uint64
	for i := 0; i < replayBitmapWords; i++ {
		if bits[i] == 0 {
			continue
		}
		dst := i + int(wordShift)
		if dst < replayBitmapWords {
			next[dst] |= bits[i] << bitShift
		}
		if bitShift > 0 && dst+1 < replayBitmapWords {
			next[dst+1] |= bits[i] >> (64 - bitShift)
		}
	}
	*bits = next
}
