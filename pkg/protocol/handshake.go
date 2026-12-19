package protocol

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/obfs"
)

const (
	ProtocolVersion uint8 = 1

	ModeTCP      uint8 = 1 // 单次直通 TCP（支持 0-RTT EarlyData）
	ModeUDP      uint8 = 2 // UDP-over-TCP 隧道
	ModeReusable uint8 = 3 // 惰性短保活单工串行复用隧道（0 跨流队头阻塞、无心跳、支持 reqEpoch+Reset 真归还）

	MaxUserIDLen        = 64
	MaxEarlyDataLen     = 4096
	MaxHandshakeBodyLen = 6144
	MaxHandshakePadLen  = 512

	handshakeBufSize = 4 * 1024
)

var hsReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, handshakeBufSize)
	},
}

func acquireHSReader(r io.Reader) *bufio.Reader {
	br := hsReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func releaseHSReader(br *bufio.Reader) {
	br.Reset(nil)
	hsReaderPool.Put(br)
}

func drainHSBuffered(br *bufio.Reader) []byte {
	n := br.Buffered()
	if n <= 0 {
		return nil
	}
	b := make([]byte, n)
	_, _ = io.ReadFull(br, b)
	return b
}

// HandshakeError 区分普通网络错误与需要触发“装死反探测”的鉴权/协议/重放错误。
type HandshakeError struct {
	Cause       error
	ShouldDrain bool
}

func (e *HandshakeError) Error() string {
	if e.Cause == nil {
		return "mirai/protocol: handshake failed"
	}
	return e.Cause.Error()
}

func (e *HandshakeError) Unwrap() error { return e.Cause }

// UserAuthenticator 由服务端注入，用于在首包解密后做 O(1) 多用户鉴权。
type UserAuthenticator interface {
	Authenticate(userID string, staticShared, clientPrefix, authTag []byte) (userPSK []byte, ok bool)
}

// ClientHandshakeOptions 定义客户端建连握手参数。
type ClientHandshakeOptions struct {
	ServerPublicKey []byte
	UserID          string
	UserPSK         []byte
	CipherSuite     uint8 // 0 默认使用 AES-256-GCM
	Mode            uint8 // ModeTCP / ModeUDP / ModeReusable
	TargetAddr      Address
	EarlyData       []byte        // 可选 0-RTT 业务首包数据（上限 4096B，仅 ModeTCP / ModeReusable）
	Profile         *obfs.Profile // nil 时从 ServerPublicKey 自动派生
}

// ClientHandshakeResult 返回客户端握手结果与已就绪的加密流。
type ClientHandshakeResult struct {
	Stream *StreamConn
}

// ServerHandshakeOptions 定义服务端握手参数。
type ServerHandshakeOptions struct {
	ServerPrivateKey []byte
	ServerPublicKey  []byte
	Authenticator    UserAuthenticator
	ReplayCache      *mcrypto.ReplayCache
	Profile          *obfs.Profile // nil 时从 ServerPublicKey 自动派生
}

// HandshakeResult 返回服务端认证成功后的上下文信息。
type HandshakeResult struct {
	UserID      string
	Mode        uint8
	TargetAddr  Address
	HasTarget   bool
	EarlyData   []byte
	CipherSuite uint8
}

// pendingClientHandshake 保存已发出首包（含 0-RTT EarlyData）、等待服务端回包的客户端状态。
type pendingClientHandshake struct {
	conn         net.Conn
	serverPub    []byte
	userPSK      []byte
	suite        uint8
	mode         uint8
	hasTarget    bool
	profile      obfs.Profile
	cPrefix      []byte
	cEphemPriv   []byte
	staticShared []byte
}

// ClientSendHandshake 只发送客户端首包（可携带 0-RTT EarlyData）并立即返回，供 EarlyConn 实现真 0-RTT。
func ClientSendHandshake(conn net.Conn, opts ClientHandshakeOptions) (*pendingClientHandshake, error) {
	if len(opts.ServerPublicKey) != mcrypto.KeySize {
		return nil, errors.New("mirai/protocol: invalid server public key length")
	}
	if len(opts.UserID) == 0 || len(opts.UserID) > MaxUserIDLen {
		return nil, errors.New("mirai/protocol: invalid user_id length")
	}
	if len(opts.UserPSK) != mcrypto.KeySize {
		return nil, errors.New("mirai/protocol: invalid user_psk length")
	}
	if len(opts.EarlyData) > MaxEarlyDataLen {
		return nil, errors.New("mirai/protocol: early data exceeds max length")
	}
	suite := opts.CipherSuite
	if suite == 0 {
		suite = mcrypto.CipherAES256GCM
	}
	mode := opts.Mode
	if mode == 0 {
		mode = ModeTCP
	}

	profile := obfs.DeriveProfile(opts.ServerPublicKey, "")
	if opts.Profile != nil {
		profile = *opts.Profile
	}

	cPrefix := obfs.GeneratePrintablePrefix(profile.PrefixLen)
	cEphemPriv, cEphemPub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	staticShared, err := mcrypto.X25519Shared(cEphemPriv, opts.ServerPublicKey)
	if err != nil {
		return nil, err
	}

	mask, err := mcrypto.DeriveHandshakeMask(opts.ServerPublicKey, cPrefix)
	if err != nil {
		return nil, err
	}
	var maskedPub [32]byte
	for i := 0; i < 32; i++ {
		maskedPub[i] = cEphemPub[i] ^ mask[i]
	}

	authTag := mcrypto.ComputeUserAuthTag(opts.UserPSK, staticShared, cPrefix)
	plain := make([]byte, 0, 128+len(opts.EarlyData))
	plain = append(plain, ProtocolVersion, mode, suite, byte(len(opts.UserID)))
	plain = append(plain, opts.UserID...)
	plain = append(plain, authTag[:]...)

	hasTarget := false
	switch mode {
	case ModeTCP:
		plain, err = opts.TargetAddr.AppendTo(plain)
		if err != nil {
			return nil, fmt.Errorf("encode target address: %w", err)
		}
		plain = binary.BigEndian.AppendUint16(plain, uint16(len(opts.EarlyData)))
		plain = append(plain, opts.EarlyData...)
		hasTarget = true
	case ModeReusable:
		if opts.TargetAddr.Type != 0 {
			plain = append(plain, 1) // hasInitialTarget (隐式 epoch=1)
			plain, err = opts.TargetAddr.AppendTo(plain)
			if err != nil {
				return nil, fmt.Errorf("encode target address: %w", err)
			}
			plain = binary.BigEndian.AppendUint16(plain, uint16(len(opts.EarlyData)))
			plain = append(plain, opts.EarlyData...)
			hasTarget = true
		} else {
			plain = append(plain, 0)
		}
	case ModeUDP:
		// 无需额外目标地址
	default:
		return nil, fmt.Errorf("mirai/protocol: unsupported mode %d", mode)
	}

	padLenPos := len(plain)
	plain = append(plain, 0, 0) // 占位 2B tailPadLen

	bodyLen := len(plain) + mcrypto.TagSize
	if bodyLen > MaxHandshakeBodyLen {
		return nil, errors.New("mirai/protocol: handshake body too large")
	}
	var maskedLen [2]byte
	binary.BigEndian.PutUint16(maskedLen[:], uint16(bodyLen))
	maskedLen[0] ^= mask[32]
	maskedLen[1] ^= mask[33]

	initKey, initNonce, err := mcrypto.DeriveInitKeyNonce(staticShared, cPrefix)
	if err != nil {
		return nil, err
	}
	initAEAD, err := mcrypto.NewAEAD(mcrypto.CipherAES256GCM, initKey[:])
	if err != nil {
		return nil, err
	}

	aad := make([]byte, 0, len(cPrefix)+32+2)
	aad = append(aad, cPrefix...)
	aad = append(aad, maskedPub[:]...)
	aad = append(aad, maskedLen[:]...)

	probeCipher := initAEAD.Seal(nil, initNonce[:], plain, aad)
	probeWire := make([]byte, 0, len(aad)+len(probeCipher))
	probeWire = append(probeWire, aad...)
	probeWire = append(probeWire, probeCipher...)
	tailPad := obfs.GenerateHandshakePadding(probeWire, profile)

	binary.BigEndian.PutUint16(plain[padLenPos:], uint16(len(tailPad)))
	finalCipher := initAEAD.Seal(nil, initNonce[:], plain, aad)

	firstPacket := make([]byte, 0, len(aad)+len(finalCipher)+len(tailPad))
	firstPacket = append(firstPacket, aad...)
	firstPacket = append(firstPacket, finalCipher...)
	firstPacket = append(firstPacket, tailPad...)

	if _, err := conn.Write(firstPacket); err != nil {
		return nil, fmt.Errorf("write client handshake: %w", err)
	}

	return &pendingClientHandshake{
		conn:         conn,
		serverPub:    opts.ServerPublicKey,
		userPSK:      opts.UserPSK,
		suite:        suite,
		mode:         mode,
		hasTarget:    hasTarget,
		profile:      profile,
		cPrefix:      cPrefix,
		cEphemPriv:   cEphemPriv,
		staticShared: staticShared,
	}, nil
}

// Complete 读取并校验服务端握手回包，派生前向安全会话密钥并返回低内存加密流。
func (p *pendingClientHandshake) Complete() (ClientHandshakeResult, error) {
	var out ClientHandshakeResult
	br := acquireHSReader(p.conn)
	defer releaseHSReader(br)

	sPrefix := make([]byte, p.profile.PrefixLen)
	if _, err := io.ReadFull(br, sPrefix); err != nil {
		return out, fmt.Errorf("read server prefix: %w", err)
	}
	var sMaskedPub [32]byte
	if _, err := io.ReadFull(br, sMaskedPub[:]); err != nil {
		return out, fmt.Errorf("read server ephemeral pub: %w", err)
	}
	var sMaskedLen [2]byte
	if _, err := io.ReadFull(br, sMaskedLen[:]); err != nil {
		return out, fmt.Errorf("read server resp len: %w", err)
	}

	sMask, err := mcrypto.DeriveHandshakeMask(p.serverPub, sPrefix)
	if err != nil {
		return out, err
	}
	var sEphemPub [32]byte
	for i := 0; i < 32; i++ {
		sEphemPub[i] = sMaskedPub[i] ^ sMask[i]
	}
	var respLenBytes [2]byte
	respLenBytes[0] = sMaskedLen[0] ^ sMask[32]
	respLenBytes[1] = sMaskedLen[1] ^ sMask[33]
	respBodyLen := int(binary.BigEndian.Uint16(respLenBytes[:]))
	if respBodyLen < mcrypto.TagSize+3 || respBodyLen > MaxHandshakeBodyLen {
		return out, errors.New("mirai/protocol: invalid server handshake response length")
	}

	respCipher := make([]byte, respBodyLen)
	if _, err := io.ReadFull(br, respCipher); err != nil {
		return out, fmt.Errorf("read server resp body: %w", err)
	}

	ephemShared, err := mcrypto.X25519Shared(p.cEphemPriv, sEphemPub[:])
	if err != nil {
		return out, err
	}
	sessionKeys, err := mcrypto.DeriveSessionKeys(p.staticShared, ephemShared, p.userPSK, p.cPrefix, sPrefix)
	if err != nil {
		return out, err
	}

	respAEAD, err := mcrypto.NewAEAD(mcrypto.CipherAES256GCM, sessionKeys.RespKey[:])
	if err != nil {
		return out, err
	}
	respAAD := make([]byte, 0, len(sPrefix)+32+2)
	respAAD = append(respAAD, sPrefix...)
	respAAD = append(respAAD, sMaskedPub[:]...)
	respAAD = append(respAAD, sMaskedLen[:]...)

	respPlain, err := respAEAD.Open(nil, sessionKeys.RespNonce[:], respCipher, respAAD)
	if err != nil {
		return out, fmt.Errorf("verify server handshake: %w", err)
	}
	if len(respPlain) < 3 || respPlain[0] != 0 {
		return out, errors.New("mirai/protocol: server rejected handshake")
	}
	serverPadLen := int(binary.BigEndian.Uint16(respPlain[1:3]))
	if serverPadLen > MaxHandshakePadLen {
		return out, errors.New("mirai/protocol: invalid server tail padding length")
	}
	if serverPadLen > 0 {
		if _, err := br.Discard(serverPadLen); err != nil {
			return out, fmt.Errorf("discard server tail padding: %w", err)
		}
	}

	leftover := drainHSBuffered(br)

	enc, err := mcrypto.NewDirectionalCipher(p.suite, sessionKeys.C2SKey, sessionKeys.C2SNonceBase, sessionKeys.C2SMaskKey)
	if err != nil {
		return out, err
	}
	dec, err := mcrypto.NewDirectionalCipher(p.suite, sessionKeys.S2CKey, sessionKeys.S2CNonceBase, sessionKeys.S2CMaskKey)
	if err != nil {
		return out, err
	}
	sc := newStreamConn(p.conn, leftover, enc, dec, p.profile)
	if p.mode == ModeReusable && p.hasTarget {
		sc.SetEpoch(1)
	}
	out.Stream = sc
	return out, nil
}

// ClientHandshake 执行完整的客户端零时间依赖 X25519+UserPSK 握手并返回加密流 StreamConn。
func ClientHandshake(conn net.Conn, opts ClientHandshakeOptions) (*StreamConn, error) {
	res, err := ClientHandshakeFull(conn, opts)
	if err != nil {
		return nil, err
	}
	return res.Stream, nil
}

// ClientHandshakeFull 返回完整客户端握手结果。
func ClientHandshakeFull(conn net.Conn, opts ClientHandshakeOptions) (ClientHandshakeResult, error) {
	pending, err := ClientSendHandshake(conn, opts)
	if err != nil {
		return ClientHandshakeResult{}, err
	}
	return pending.Complete()
}

// ServerHandshake 执行服务端零时间依赖 O(1) 多用户握手；
// 凡遇到重放、解密失败、非法格式或鉴权失败均返回 ShouldDrain=true，指示调用方装死拖延对抗探测。
func ServerHandshake(conn net.Conn, opts ServerHandshakeOptions) (*StreamConn, HandshakeResult, error) {
	var res HandshakeResult
	if len(opts.ServerPrivateKey) != mcrypto.KeySize || len(opts.ServerPublicKey) != mcrypto.KeySize {
		return nil, res, errors.New("mirai/protocol: invalid server key pair")
	}
	if opts.Authenticator == nil {
		return nil, res, errors.New("mirai/protocol: authenticator is nil")
	}

	profile := obfs.DeriveProfile(opts.ServerPublicKey, "")
	if opts.Profile != nil {
		profile = *opts.Profile
	}

	br := acquireHSReader(conn)
	defer releaseHSReader(br)

	cPrefix := make([]byte, profile.PrefixLen)
	if _, err := io.ReadFull(br, cPrefix); err != nil {
		return nil, res, &HandshakeError{Cause: err, ShouldDrain: false}
	}
	var cMaskedPub [32]byte
	if _, err := io.ReadFull(br, cMaskedPub[:]); err != nil {
		return nil, res, &HandshakeError{Cause: err, ShouldDrain: false}
	}
	var cMaskedLen [2]byte
	if _, err := io.ReadFull(br, cMaskedLen[:]); err != nil {
		return nil, res, &HandshakeError{Cause: err, ShouldDrain: false}
	}

	mask, err := mcrypto.DeriveHandshakeMask(opts.ServerPublicKey, cPrefix)
	if err != nil {
		return nil, res, &HandshakeError{Cause: err, ShouldDrain: true}
	}
	var cEphemPub [32]byte
	for i := 0; i < 32; i++ {
		cEphemPub[i] = cMaskedPub[i] ^ mask[i]
	}
	var bodyLenBytes [2]byte
	bodyLenBytes[0] = cMaskedLen[0] ^ mask[32]
	bodyLenBytes[1] = cMaskedLen[1] ^ mask[33]
	bodyLen := int(binary.BigEndian.Uint16(bodyLenBytes[:]))
	if bodyLen < mcrypto.TagSize+4+32+2 || bodyLen > MaxHandshakeBodyLen {
		return nil, res, &HandshakeError{Cause: fmt.Errorf("invalid handshake body len %d", bodyLen), ShouldDrain: true}
	}

	cipherBody := make([]byte, bodyLen)
	if _, err := io.ReadFull(br, cipherBody); err != nil {
		return nil, res, &HandshakeError{Cause: err, ShouldDrain: false}
	}

	staticShared, err := mcrypto.X25519Shared(opts.ServerPrivateKey, cEphemPub[:])
	if err != nil {
		return nil, res, &HandshakeError{Cause: err, ShouldDrain: true}
	}
	initKey, initNonce, err := mcrypto.DeriveInitKeyNonce(staticShared, cPrefix)
	if err != nil {
		return nil, res, &HandshakeError{Cause: err, ShouldDrain: true}
	}
	initAEAD, err := mcrypto.NewAEAD(mcrypto.CipherAES256GCM, initKey[:])
	if err != nil {
		return nil, res, &HandshakeError{Cause: err, ShouldDrain: true}
	}

	aad := make([]byte, 0, len(cPrefix)+32+2)
	aad = append(aad, cPrefix...)
	aad = append(aad, cMaskedPub[:]...)
	aad = append(aad, cMaskedLen[:]...)

	plain, err := initAEAD.Open(nil, initNonce[:], cipherBody, aad)
	if err != nil {
		return nil, res, &HandshakeError{Cause: fmt.Errorf("decrypt handshake: %w", err), ShouldDrain: true}
	}
	if len(plain) < 4 {
		return nil, res, &HandshakeError{Cause: errors.New("truncated handshake"), ShouldDrain: true}
	}
	version := plain[0]
	mode := plain[1]
	suite := plain[2]
	uidLen := int(plain[3])
	if version != ProtocolVersion ||
		(mode != ModeTCP && mode != ModeUDP && mode != ModeReusable) ||
		(suite != mcrypto.CipherAES256GCM && suite != mcrypto.CipherChaCha20Poly1305) ||
		uidLen == 0 || uidLen > MaxUserIDLen {
		return nil, res, &HandshakeError{Cause: errors.New("invalid handshake header fields"), ShouldDrain: true}
	}
	off := 4
	if len(plain) < off+uidLen+32+2 {
		return nil, res, &HandshakeError{Cause: errors.New("truncated user auth fields"), ShouldDrain: true}
	}
	userID := string(plain[off : off+uidLen])
	off += uidLen
	authTag := plain[off : off+32]
	off += 32

	var targetAddr Address
	var hasTarget bool
	var earlyData []byte

	switch mode {
	case ModeTCP:
		addr, consumed, err := UnmarshalAddress(plain[off:])
		if err != nil {
			return nil, res, &HandshakeError{Cause: err, ShouldDrain: true}
		}
		targetAddr = addr
		hasTarget = true
		off += consumed
		if len(plain) < off+2 {
			return nil, res, &HandshakeError{Cause: errors.New("truncated early data len"), ShouldDrain: true}
		}
		earlyLen := int(binary.BigEndian.Uint16(plain[off : off+2]))
		off += 2
		if earlyLen > MaxEarlyDataLen || len(plain) < off+earlyLen+2 {
			return nil, res, &HandshakeError{Cause: errors.New("invalid early data len"), ShouldDrain: true}
		}
		if earlyLen > 0 {
			earlyData = append([]byte(nil), plain[off:off+earlyLen]...)
			off += earlyLen
		}
	case ModeReusable:
		if len(plain) < off+1+2 {
			return nil, res, &HandshakeError{Cause: errors.New("truncated reusable flag"), ShouldDrain: true}
		}
		flag := plain[off]
		off++
		if flag == 1 {
			addr, consumed, err := UnmarshalAddress(plain[off:])
			if err != nil {
				return nil, res, &HandshakeError{Cause: err, ShouldDrain: true}
			}
			targetAddr = addr
			hasTarget = true
			off += consumed
			if len(plain) < off+2 {
				return nil, res, &HandshakeError{Cause: errors.New("truncated reusable early len"), ShouldDrain: true}
			}
			earlyLen := int(binary.BigEndian.Uint16(plain[off : off+2]))
			off += 2
			if earlyLen > MaxEarlyDataLen || len(plain) < off+earlyLen+2 {
				return nil, res, &HandshakeError{Cause: errors.New("invalid reusable early len"), ShouldDrain: true}
			}
			if earlyLen > 0 {
				earlyData = append([]byte(nil), plain[off:off+earlyLen]...)
				off += earlyLen
			}
		} else if flag != 0 {
			return nil, res, &HandshakeError{Cause: errors.New("invalid reusable flag"), ShouldDrain: true}
		}
	}

	if len(plain) != off+2 {
		return nil, res, &HandshakeError{Cause: errors.New("unexpected trailing handshake bytes"), ShouldDrain: true}
	}
	clientPadLen := int(binary.BigEndian.Uint16(plain[off : off+2]))
	if clientPadLen > MaxHandshakePadLen {
		return nil, res, &HandshakeError{Cause: errors.New("client tail pad too large"), ShouldDrain: true}
	}

	userPSK, ok := opts.Authenticator.Authenticate(userID, staticShared, cPrefix, authTag)
	if !ok || len(userPSK) != mcrypto.KeySize {
		return nil, res, &HandshakeError{Cause: errors.New("user authentication failed"), ShouldDrain: true}
	}

	// 仅在解密与用户鉴权完全通过后再写入防重放缓存，防止公网随机垃圾扫描刷爆并轮转清空 ReplayCache
	if opts.ReplayCache != nil && opts.ReplayCache.CheckAndAdd(cPrefix, cMaskedPub[:]) {
		return nil, res, &HandshakeError{Cause: errors.New("replay handshake detected"), ShouldDrain: true}
	}

	if clientPadLen > 0 {
		if _, err := br.Discard(clientPadLen); err != nil {
			return nil, res, &HandshakeError{Cause: err, ShouldDrain: false}
		}
	}

	leftover := drainHSBuffered(br)

	sPrefix := obfs.GeneratePrintablePrefix(profile.PrefixLen)
	sEphemPriv, sEphemPub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		return nil, res, err
	}
	ephemShared, err := mcrypto.X25519Shared(sEphemPriv, cEphemPub[:])
	if err != nil {
		return nil, res, err
	}
	sessionKeys, err := mcrypto.DeriveSessionKeys(staticShared, ephemShared, userPSK, cPrefix, sPrefix)
	if err != nil {
		return nil, res, err
	}

	sMask, err := mcrypto.DeriveHandshakeMask(opts.ServerPublicKey, sPrefix)
	if err != nil {
		return nil, res, err
	}
	var sMaskedPub [32]byte
	for i := 0; i < 32; i++ {
		sMaskedPub[i] = sEphemPub[i] ^ sMask[i]
	}

	respPlain := make([]byte, 3)
	respPlain[0] = 0 // status OK
	respBodyLen := len(respPlain) + mcrypto.TagSize
	var sMaskedLen [2]byte
	binary.BigEndian.PutUint16(sMaskedLen[:], uint16(respBodyLen))
	sMaskedLen[0] ^= sMask[32]
	sMaskedLen[1] ^= sMask[33]

	respAEAD, err := mcrypto.NewAEAD(mcrypto.CipherAES256GCM, sessionKeys.RespKey[:])
	if err != nil {
		return nil, res, err
	}
	respAAD := make([]byte, 0, len(sPrefix)+32+2)
	respAAD = append(respAAD, sPrefix...)
	respAAD = append(respAAD, sMaskedPub[:]...)
	respAAD = append(respAAD, sMaskedLen[:]...)

	probeRespCipher := respAEAD.Seal(nil, sessionKeys.RespNonce[:], respPlain, respAAD)
	probeRespWire := make([]byte, 0, len(respAAD)+len(probeRespCipher))
	probeRespWire = append(probeRespWire, respAAD...)
	probeRespWire = append(probeRespWire, probeRespCipher...)
	sTailPad := obfs.GenerateHandshakePadding(probeRespWire, profile)

	binary.BigEndian.PutUint16(respPlain[1:3], uint16(len(sTailPad)))
	finalRespCipher := respAEAD.Seal(nil, sessionKeys.RespNonce[:], respPlain, respAAD)

	respPacket := make([]byte, 0, len(respAAD)+len(finalRespCipher)+len(sTailPad))
	respPacket = append(respPacket, respAAD...)
	respPacket = append(respPacket, finalRespCipher...)
	respPacket = append(respPacket, sTailPad...)

	if _, err := conn.Write(respPacket); err != nil {
		return nil, res, fmt.Errorf("write server handshake response: %w", err)
	}

	enc, err := mcrypto.NewDirectionalCipher(suite, sessionKeys.S2CKey, sessionKeys.S2CNonceBase, sessionKeys.S2CMaskKey)
	if err != nil {
		return nil, res, err
	}
	dec, err := mcrypto.NewDirectionalCipher(suite, sessionKeys.C2SKey, sessionKeys.C2SNonceBase, sessionKeys.C2SMaskKey)
	if err != nil {
		return nil, res, err
	}

	res = HandshakeResult{
		UserID:      userID,
		Mode:        mode,
		TargetAddr:  targetAddr,
		HasTarget:   hasTarget,
		EarlyData:   earlyData,
		CipherSuite: suite,
	}
	return newStreamConn(conn, leftover, enc, dec, profile), res, nil
}
