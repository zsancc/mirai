package crypto

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	KeySize   = 32
	NonceSize = 12
	TagSize   = 16

	CipherAES256GCM        uint8 = 1
	CipherChaCha20Poly1305 uint8 = 2
)

var (
	ErrInvalidKeyLength  = errors.New("mirai/crypto: invalid key length")
	ErrInvalidCipherType = errors.New("mirai/crypto: unsupported cipher suite")
	ErrNonceOverflow     = errors.New("mirai/crypto: nonce counter overflow")
)

// GenerateKeyPair 生成一对 X25519 密钥（32 字节私钥与 32 字节公钥）。
func GenerateKeyPair() (priv []byte, pub []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate x25519 key: %w", err)
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// PublicKeyFromPrivate 从 32 字节 X25519 私钥派生对应的 32 字节公钥。
func PublicKeyFromPrivate(privBytes []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, fmt.Errorf("parse x25519 private key: %w", err)
	}
	return k.PublicKey().Bytes(), nil
}

// GeneratePSK 生成 32 字节随机预共享密钥。
func GeneratePSK() ([]byte, error) {
	b := make([]byte, KeySize)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generate psk: %w", err)
	}
	return b, nil
}

// ParseKeyHex 解析 64 位十六进制字符串为 32 字节密钥。
func ParseKeyHex(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode hex key: %w", err)
	}
	if len(b) != KeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeyLength, len(b), KeySize)
	}
	return b, nil
}

// EncodeKeyHex 将 32 字节密钥编码为十六进制字符串。
func EncodeKeyHex(k []byte) string {
	return hex.EncodeToString(k)
}

// X25519Shared 计算 X25519 ECDH 共享密钥。
func X25519Shared(privBytes, pubBytes []byte) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, fmt.Errorf("parse x25519 private key: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("parse x25519 public key: %w", err)
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}
	return shared, nil
}

// DeriveHandshakeMask 派生 34 字节掩码：前 32 字节白化 X25519 临时公钥，后 2 字节掩码长度字段。
func DeriveHandshakeMask(serverPub, prefix []byte) ([34]byte, error) {
	var out [34]byte
	raw, err := hkdf.Key(sha256.New, serverPub, prefix, "mirai-v1-handshake-mask", len(out))
	if err != nil {
		return out, err
	}
	copy(out[:], raw)
	return out, nil
}

// DeriveInitKeyNonce 派生客户端首包握手体的 AEAD 密钥与 Nonce（仅依赖服务端静态公钥与客户端临时私钥）。
func DeriveInitKeyNonce(shared, prefix []byte) (key [KeySize]byte, nonce [NonceSize]byte, err error) {
	raw, err := hkdf.Key(sha256.New, shared, prefix, "mirai-v1-c2s-init", KeySize+NonceSize)
	if err != nil {
		return key, nonce, err
	}
	copy(key[:], raw[:KeySize])
	copy(nonce[:], raw[KeySize:])
	return key, nonce, nil
}

// ComputeUserAuthTag 计算用户身份认证摘要（32 字节），绑定 UserPSK、ECDH 共享密钥与首包前缀。
func ComputeUserAuthTag(userPSK, shared, prefix []byte) [32]byte {
	mac := hmac.New(sha256.New, userPSK)
	mac.Write(shared)
	mac.Write(prefix)
	mac.Write([]byte("mirai-v1-user-auth"))
	var out [32]byte
	mac.Sum(out[:0])
	return out
}

// VerifyUserAuthTag 使用恒定时间比较验证用户认证摘要。
func VerifyUserAuthTag(userPSK, shared, prefix, gotTag []byte) bool {
	if len(gotTag) != 32 {
		return false
	}
	expected := ComputeUserAuthTag(userPSK, shared, prefix)
	return subtle.ConstantTimeCompare(expected[:], gotTag) == 1
}

// SessionKeys 包含连接建立后双向独立的前向安全会话密钥材料。
type SessionKeys struct {
	RespKey      [KeySize]byte
	RespNonce    [NonceSize]byte
	C2SKey       [KeySize]byte
	C2SNonceBase [NonceSize]byte
	C2SMaskKey   [KeySize]byte
	S2CKey       [KeySize]byte
	S2CNonceBase [NonceSize]byte
	S2CMaskKey   [KeySize]byte
}

// DeriveSessionKeys 将静态+临时双重 ECDH、UserPSK 与双端随机前缀共同派生为前向安全会话密钥。
func DeriveSessionKeys(staticShared, ephemShared, userPSK, clientPrefix, serverPrefix []byte) (SessionKeys, error) {
	var sk SessionKeys

	ikm := make([]byte, 0, len(staticShared)+len(ephemShared)+len(userPSK))
	ikm = append(ikm, staticShared...)
	ikm = append(ikm, ephemShared...)
	ikm = append(ikm, userPSK...)

	salt := make([]byte, 0, len(clientPrefix)+len(serverPrefix))
	salt = append(salt, clientPrefix...)
	salt = append(salt, serverPrefix...)

	totalLen := (KeySize + NonceSize) + 2*(KeySize+NonceSize+KeySize)
	raw, err := hkdf.Key(sha256.New, ikm, salt, "mirai-v1-session-keys", totalLen)
	if err != nil {
		return sk, err
	}

	off := 0
	copy(sk.RespKey[:], raw[off:off+KeySize])
	off += KeySize
	copy(sk.RespNonce[:], raw[off:off+NonceSize])
	off += NonceSize

	copy(sk.C2SKey[:], raw[off:off+KeySize])
	off += KeySize
	copy(sk.C2SNonceBase[:], raw[off:off+NonceSize])
	off += NonceSize
	copy(sk.C2SMaskKey[:], raw[off:off+KeySize])
	off += KeySize

	copy(sk.S2CKey[:], raw[off:off+KeySize])
	off += KeySize
	copy(sk.S2CNonceBase[:], raw[off:off+NonceSize])
	off += NonceSize
	copy(sk.S2CMaskKey[:], raw[off:off+KeySize])

	return sk, nil
}
