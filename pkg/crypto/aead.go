package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

// NewAEAD 根据加密套件构造对应的标准 AEAD 实例。
func NewAEAD(suite uint8, key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeyLength, len(key), KeySize)
	}
	switch suite {
	case CipherAES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("aes.NewCipher: %w", err)
		}
		return cipher.NewGCM(block)
	case CipherChaCha20Poly1305:
		return chacha20poly1305.New(key)
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidCipherType, suite)
	}
}

// DirectionalCipher 管理单方向（C2S 或 S2C）的帧头流掩码与载荷 AEAD 状态。
// 调用方负责保证同一方向内的顺序调用（TCP 单向流天然串行）。
type DirectionalCipher struct {
	aead        cipher.AEAD
	headerBlock cipher.Block
	nonceBase   [NonceSize]byte
	seq         uint64
}

// NewDirectionalCipher 创建单方向高性能帧加解密器。
func NewDirectionalCipher(suite uint8, aeadKey [KeySize]byte, nonceBase [NonceSize]byte, maskKey [KeySize]byte) (*DirectionalCipher, error) {
	aead, err := NewAEAD(suite, aeadKey[:])
	if err != nil {
		return nil, err
	}
	headerBlock, err := aes.NewCipher(maskKey[:])
	if err != nil {
		return nil, fmt.Errorf("header mask aes.NewCipher: %w", err)
	}
	return &DirectionalCipher{
		aead:        aead,
		headerBlock: headerBlock,
		nonceBase:   nonceBase,
		seq:         0,
	}, nil
}

// NextSeq 返回当前帧号并检查是否溢出，随后推进序列号。
func (d *DirectionalCipher) nextSeq() (uint64, error) {
	if d.seq == math.MaxUint64 {
		return 0, ErrNonceOverflow
	}
	s := d.seq
	d.seq++
	return s, nil
}

// makeNonce 用 nonceBase 与 64 位递增帧号异或构造永不重复的 12 字节 Nonce。
func (d *DirectionalCipher) makeNonce(seq uint64) [NonceSize]byte {
	var n [NonceSize]byte
	n = d.nonceBase
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := 0; i < 8; i++ {
		n[4+i] ^= seqBytes[i]
	}
	return n
}

// maskHeader6 使用单块 AES-256 计数器模式生成 6 字节一次性密钥流，对 6B 帧头做零分配异或加解密。
func (d *DirectionalCipher) maskHeader6(dst *[6]byte, src [6]byte, seq uint64) {
	var ctr [aes.BlockSize]byte
	copy(ctr[:8], d.nonceBase[:8])
	binary.BigEndian.PutUint64(ctr[8:], seq)
	var stream [aes.BlockSize]byte
	d.headerBlock.Encrypt(stream[:], ctr[:])
	for i := 0; i < 6; i++ {
		dst[i] = src[i] ^ stream[i]
	}
}

// SealFrame 将 6 字节明文帧头掩码加密，并将加密后的 6 字节帧头作为 AAD 一起对载荷执行单次 AEAD 加密。
// 输出追加到 dst：6B 加密帧头 + len(payload) 密文 + 16B Tag。
func (d *DirectionalCipher) SealFrame(dst []byte, plainHeader [6]byte, payload []byte) ([]byte, error) {
	seq, err := d.nextSeq()
	if err != nil {
		return nil, err
	}
	var maskedHeader [6]byte
	d.maskHeader6(&maskedHeader, plainHeader, seq)
	dst = append(dst, maskedHeader[:]...)
	nonce := d.makeNonce(seq)
	dst = d.aead.Seal(dst, nonce[:], payload, maskedHeader[:])
	return dst, nil
}

// UnmaskNextHeader 解密下一帧的 6 字节帧头，返回明文帧头及本帧对应的 seq（不推进 seq，直到 OpenPayload 认证通过或由调用方推进）。
func (d *DirectionalCipher) UnmaskNextHeader(maskedHeader [6]byte) (plainHeader [6]byte, seq uint64, err error) {
	if d.seq == math.MaxUint64 {
		return plainHeader, 0, ErrNonceOverflow
	}
	seq = d.seq
	d.maskHeader6(&plainHeader, maskedHeader, seq)
	return plainHeader, seq, nil
}

// OpenPayload 验证并解密当前帧载荷（将加密帧头作为 AAD 强绑定认证），成功后推进帧序列号。
func (d *DirectionalCipher) OpenPayload(dst []byte, maskedHeader [6]byte, ciphertextAndTag []byte, seq uint64) ([]byte, error) {
	nonce := d.makeNonce(seq)
	out, err := d.aead.Open(dst, nonce[:], ciphertextAndTag, maskedHeader[:])
	if err != nil {
		return nil, err
	}
	d.seq = seq + 1
	return out, nil
}
