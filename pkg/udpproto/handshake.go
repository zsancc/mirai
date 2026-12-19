package udpproto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/obfs"
	"github.com/zsancc/mirai/pkg/protocol"
)

const (
	UDPProtocolVersion uint8 = 2

	CCModeMirai  uint8 = 0 // 默认自研统一融合流控 MiraiCC（免配带宽，兼具 BBR 零排队自适配与 Brutal 随机丢包免疫）
	CCModeBrutal uint8 = 1 // 可选显式定速强推模式（专线或基准对照用）

	MaxUDPEarlyFramesLen = 700
	MaxUDPHandshakeLen   = 1200 // 严格控制在 1200B 以内，避免跨国链路 IP 分片

	initialWindowsLen = 16 // 会话和单流初始接收额度各 8B，双向必填
)

var (
	ErrInvalidHandshake = errors.New("mirai/udpproto: invalid udp handshake")
	ErrAuthFailed       = errors.New("mirai/udpproto: authentication failed")
	ErrHandshakeReplay  = errors.New("mirai/udpproto: replayed handshake")
)

// ClientHelloOptions 定义客户端发起 UDP 会话握手的参数。
type ClientHelloOptions struct {
	ServerPublicKey  []byte
	UserID           string
	UserPSK          []byte
	CipherSuite      uint8 // 0 默认 AES-256-GCM
	CCMode           uint8 // CCModeMirai 或 CCModeBrutal
	UpMbps           uint32
	DownMbps         uint32
	MTU              uint16
	InitConnWindow   uint64 // 本端初始会话级接收窗口（0 使用默认配置）
	InitStreamWindow uint64 // 本端初始单流接收窗口（0 使用默认配置）
	ConnID           uint64
	EarlyFrames      []byte // 可选 0-RTT 内嵌业务帧（如首条流 STREAM_OPEN + 首包业务数据）
	Profile          *obfs.Profile
	ObfsSeed         string
}

// ClientHandshakeState 保存客户端发完 ClientHello 后、等待 ServerHello 的上下文。
type ClientHandshakeState struct {
	ConnID       uint64
	CipherSuite  uint8
	CCMode       uint8
	ServerPub    []byte
	UserPSK      []byte
	Profile      obfs.Profile
	ObfsSeed     string
	CPrefix      []byte
	CEphemPriv   []byte
	StaticShared []byte
	Packet       []byte // 可幂等重发的完整 ClientHello UDP 报文
}

// ServerHelloResult 保存客户端解析 ServerHello 后得到的双向加密上下文与协商参数。
type ServerHelloResult struct {
	ConnID                 uint64
	ServerSendMbps         uint32
	ServerRecvMbps         uint32
	ServerInitConnWindow   uint64 // 服务端通告的初始会话接收窗口
	ServerInitStreamWindow uint64 // 服务端通告的初始单流接收窗口
	NegotiatedMTU          uint16
	ChosenCCMode           uint8
	EarlyAckFrames         []byte
	Keys                   mcrypto.SessionKeys
	SendCipher             *PacketCipher
	RecvCipher             *PacketCipher
}

// ServerHelloContext 保存服务端解析 ClientHello 后的全部上下文（含已就绪的双向数据面加密器与 ServerHello 报文）。
type ServerHelloContext struct {
	UserID                 string
	ConnID                 uint64
	CipherSuite            uint8
	ChosenCCMode           uint8
	ClientUpMbps           uint32
	ClientDownMbps         uint32
	ClientInitConnWindow   uint64 // 客户端通告的初始会话接收窗口
	ClientInitStreamWindow uint64 // 客户端通告的初始单流接收窗口
	NegotiatedMTU          uint16
	EarlyFrames            []byte
	ClientPrefix           []byte
	Keys                   mcrypto.SessionKeys
	SendCipher             *PacketCipher
	RecvCipher             *PacketCipher
	ServerHelloPacket      []byte
}

// ServerHandshakeOptions 定义服务端处理 UDP ClientHello 的配置。
type ServerHandshakeOptions struct {
	ServerPrivateKey []byte
	ServerPublicKey  []byte
	Authenticator    protocol.UserAuthenticator
	ReplayCache      *mcrypto.ReplayCache
	Profile          *obfs.Profile
	ObfsSeed         string
	CIDMasker        *CIDMasker
	MaxSendMbps      uint32 // 服务端下行速率上限（0 表示不限）
	MaxRecvMbps      uint32 // 服务端上行速率上限（0 表示不限）
	DefaultCCMode    uint8
	ForceCCMode      bool
	DefaultMTU       uint16
	InitConnWindow   uint64 // 服务端向客户端通告的初始会话接收窗口
	InitStreamWindow uint64 // 服务端向客户端通告的初始单流接收窗口
	EarlyAckFrames   []byte
}

func deriveServerHelloMask(serverPub, sPrefix []byte) ([42]byte, error) {
	var out [42]byte // 8B connID + 32B sEphemPub + 2B bodyLen
	raw, err := hkdf.Key(sha256.New, serverPub, sPrefix, "mirai-udp-v1-shello-mask", len(out))
	if err != nil {
		return out, err
	}
	copy(out[:], raw)
	return out, nil
}

// 双端使用相同的窗口编码。仅构造本地通告时填充默认值，收包时严格校验。
func appendInitialWindows(dst []byte, conn, stream uint64) []byte {
	conn, stream = initialWindows(conn, stream)
	dst = binary.BigEndian.AppendUint64(dst, conn)
	return binary.BigEndian.AppendUint64(dst, stream)
}

func parseInitialWindows(b []byte) (uint64, uint64, error) {
	if len(b) != initialWindowsLen {
		return 0, 0, ErrInvalidHandshake
	}
	conn, stream := binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:])
	if conn == 0 || stream == 0 || stream > conn {
		return 0, 0, ErrInvalidHandshake
	}
	return conn, stream, nil
}

// BuildClientHello 构造包含初始接收额度的 UDP ClientHello。
func BuildClientHello(opts ClientHelloOptions) (*ClientHandshakeState, error) {
	if len(opts.ServerPublicKey) != mcrypto.KeySize {
		return nil, mcrypto.ErrInvalidKeyLength
	}
	if len(opts.UserID) == 0 || len(opts.UserID) > protocol.MaxUserIDLen {
		return nil, fmt.Errorf("%w: invalid user_id len %d", ErrInvalidHandshake, len(opts.UserID))
	}
	if len(opts.UserPSK) != mcrypto.KeySize {
		return nil, mcrypto.ErrInvalidKeyLength
	}
	if len(opts.EarlyFrames) > MaxUDPEarlyFramesLen {
		return nil, fmt.Errorf("%w: early frames too large (%d)", ErrInvalidHandshake, len(opts.EarlyFrames))
	}
	suite := opts.CipherSuite
	if suite == 0 {
		suite = mcrypto.CipherAES256GCM
	}
	mtu := opts.MTU
	if mtu < MinMTU || mtu > MaxMTU {
		mtu = DefaultMTU
	}
	connID := opts.ConnID
	if connID == 0 {
		var err error
		connID, err = RandomConnID()
		if err != nil {
			return nil, err
		}
	}

	profile := obfs.DeriveProfile(opts.ServerPublicKey, opts.ObfsSeed)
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

	// 明文体：[ver(1) | suite(1) | ccMode(1) | flags(1) | connID(8) | upMbps(4) | downMbps(4) | mtu(2) | uidLen(1) | uid | authTag(32) | earlyLen(2) | earlyFrames | initConnWin(8) | initStreamWin(8)]
	plain := make([]byte, 0, 80+len(opts.UserID)+len(opts.EarlyFrames))
	plain = append(plain, UDPProtocolVersion, suite, opts.CCMode, 0)
	plain = binary.BigEndian.AppendUint64(plain, connID)
	plain = binary.BigEndian.AppendUint32(plain, opts.UpMbps)
	plain = binary.BigEndian.AppendUint32(plain, opts.DownMbps)
	plain = binary.BigEndian.AppendUint16(plain, mtu)
	plain = append(plain, byte(len(opts.UserID)))
	plain = append(plain, opts.UserID...)
	plain = append(plain, authTag[:]...)
	plain = binary.BigEndian.AppendUint16(plain, uint16(len(opts.EarlyFrames)))
	plain = append(plain, opts.EarlyFrames...)
	plain = appendInitialWindows(plain, opts.InitConnWindow, opts.InitStreamWindow)

	initKey, initNonce, err := mcrypto.DeriveInitKeyNonce(staticShared, cPrefix)
	if err != nil {
		return nil, err
	}
	initAEAD, err := mcrypto.NewAEAD(mcrypto.CipherAES256GCM, initKey[:])
	if err != nil {
		return nil, err
	}

	headerLen := len(cPrefix) + 32 + 2
	bodyLen := len(plain) + mcrypto.TagSize
	if headerLen+bodyLen > MaxUDPHandshakeLen {
		return nil, fmt.Errorf("%w: client hello exceeds %d bytes", ErrInvalidHandshake, MaxUDPHandshakeLen)
	}

	var lenBytes [2]byte
	binary.BigEndian.PutUint16(lenBytes[:], uint16(bodyLen))
	lenBytes[0] ^= mask[32]
	lenBytes[1] ^= mask[33]

	pkt := make([]byte, 0, MaxUDPHandshakeLen)
	pkt = append(pkt, cPrefix...)
	pkt = append(pkt, maskedPub[:]...)
	pkt = append(pkt, lenBytes[:]...)
	pkt = initAEAD.Seal(pkt, initNonce[:], plain, pkt[:headerLen])

	// 追加尾部抗 DPI 混淆填充，严格保证整包 <= MaxUDPHandshakeLen 防 IP 分片
	padProfile := profile
	remain := MaxUDPHandshakeLen - len(pkt)
	if remain > 0 {
		if padProfile.MaxHandshakePadLen <= 0 || padProfile.MaxHandshakePadLen > remain {
			padProfile.MaxHandshakePadLen = remain
		}
		if padProfile.ConsecutiveASCIILen > remain {
			padProfile.ConsecutiveASCIILen = remain
		}
		pad := obfs.GenerateHandshakePadding(pkt, padProfile)
		if len(pad) > remain {
			pad = pad[:remain]
		}
		pkt = append(pkt, pad...)
	}

	return &ClientHandshakeState{
		ConnID:       connID,
		CipherSuite:  suite,
		CCMode:       opts.CCMode,
		ServerPub:    append([]byte(nil), opts.ServerPublicKey...),
		UserPSK:      append([]byte(nil), opts.UserPSK...),
		Profile:      profile,
		ObfsSeed:     opts.ObfsSeed,
		CPrefix:      cPrefix,
		CEphemPriv:   cEphemPriv,
		StaticShared: staticShared,
		Packet:       pkt,
	}, nil
}

// ServerParseClientHello 解析、鉴权并防重放检验单个 UDP ClientHello，同时构造前向安全数据面加密器与 ServerHello 报文。
// 若校验失败（探测/扫描/伪造/重放），返回错误，服务端必须 100% 静默丢弃且零回包。
func ServerParseClientHello(raw []byte, opts ServerHandshakeOptions) (*ServerHelloContext, error) {
	if len(opts.ServerPrivateKey) != mcrypto.KeySize || len(opts.ServerPublicKey) != mcrypto.KeySize {
		return nil, mcrypto.ErrInvalidKeyLength
	}
	if opts.Authenticator == nil || opts.CIDMasker == nil {
		return nil, ErrInvalidHandshake
	}
	profile := obfs.DeriveProfile(opts.ServerPublicKey, opts.ObfsSeed)
	if opts.Profile != nil {
		profile = *opts.Profile
	}

	headerLen := profile.PrefixLen + 32 + 2
	if len(raw) < headerLen+mcrypto.TagSize+57+initialWindowsLen || len(raw) > MaxPacketBufSize {
		return nil, ErrInvalidHandshake
	}
	cPrefix := raw[:profile.PrefixLen]
	if !obfs.IsAllPrintableASCII(cPrefix) {
		return nil, ErrInvalidHandshake
	}

	mask, err := mcrypto.DeriveHandshakeMask(opts.ServerPublicKey, cPrefix)
	if err != nil {
		return nil, err
	}
	var cEphemPub [32]byte
	for i := 0; i < 32; i++ {
		cEphemPub[i] = raw[profile.PrefixLen+i] ^ mask[i]
	}
	var lenBytes [2]byte
	lenBytes[0] = raw[profile.PrefixLen+32] ^ mask[32]
	lenBytes[1] = raw[profile.PrefixLen+33] ^ mask[33]
	bodyLen := int(binary.BigEndian.Uint16(lenBytes[:]))
	if bodyLen < mcrypto.TagSize+57+initialWindowsLen || headerLen+bodyLen > len(raw) {
		return nil, ErrInvalidHandshake
	}

	staticShared, err := mcrypto.X25519Shared(opts.ServerPrivateKey, cEphemPub[:])
	if err != nil {
		return nil, ErrInvalidHandshake
	}
	initKey, initNonce, err := mcrypto.DeriveInitKeyNonce(staticShared, cPrefix)
	if err != nil {
		return nil, err
	}
	initAEAD, err := mcrypto.NewAEAD(mcrypto.CipherAES256GCM, initKey[:])
	if err != nil {
		return nil, err
	}
	plain, err := initAEAD.Open(nil, initNonce[:], raw[headerLen:headerLen+bodyLen], raw[:headerLen])
	if err != nil {
		return nil, ErrInvalidHandshake
	}

	// 解析明文
	if len(plain) < 23+32+2+initialWindowsLen {
		return nil, ErrInvalidHandshake
	}
	if plain[0] != UDPProtocolVersion || plain[3] != 0 {
		return nil, ErrInvalidHandshake
	}
	suite := plain[1]
	if suite != mcrypto.CipherAES256GCM && suite != mcrypto.CipherChaCha20Poly1305 {
		return nil, ErrInvalidHandshake
	}
	clientCCMode := plain[2]
	connID := binary.BigEndian.Uint64(plain[4:12])
	if connID == 0 {
		return nil, ErrInvalidHandshake
	}
	clientUpMbps := binary.BigEndian.Uint32(plain[12:16])
	clientDownMbps := binary.BigEndian.Uint32(plain[16:20])
	clientMTU := binary.BigEndian.Uint16(plain[20:22])
	uidLen := int(plain[22])
	off := 23
	if uidLen == 0 || uidLen > protocol.MaxUserIDLen || off+uidLen+32+2 > len(plain) {
		return nil, ErrInvalidHandshake
	}
	userID := string(plain[off : off+uidLen])
	off += uidLen
	authTag := plain[off : off+32]
	off += 32
	earlyLen := int(binary.BigEndian.Uint16(plain[off : off+2]))
	off += 2
	if earlyLen > MaxUDPEarlyFramesLen || off+earlyLen > len(plain) {
		return nil, ErrInvalidHandshake
	}
	clientInitConnWin, clientInitStreamWin, err := parseInitialWindows(plain[off+earlyLen:])
	if err != nil {
		return nil, err
	}
	var earlyFrames []byte
	if earlyLen > 0 {
		earlyFrames = append([]byte(nil), plain[off:off+earlyLen]...)
	}
	// O(1) 多用户鉴权
	userPSK, ok := opts.Authenticator.Authenticate(userID, staticShared, cPrefix, authTag)
	if !ok {
		return nil, ErrAuthFailed
	}

	// 鉴权通过后再查重放缓存（防未认证垃圾包污染 ReplayCache）
	if opts.ReplayCache != nil {
		if opts.ReplayCache.CheckAndAdd(cPrefix, cEphemPub[:]) {
			return nil, ErrHandshakeReplay
		}
	}

	// 生成服务端临时密钥对并派生前向安全 SessionKeys
	sEphemPriv, sEphemPub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	ephemShared, err := mcrypto.X25519Shared(sEphemPriv, cEphemPub[:])
	if err != nil {
		return nil, err
	}
	sPrefix := obfs.GeneratePrintablePrefix(profile.PrefixLen)
	keys, err := mcrypto.DeriveSessionKeys(staticShared, ephemShared, userPSK, cPrefix, sPrefix)
	if err != nil {
		return nil, err
	}

	sendCipher, err := NewPacketCipher(suite, keys.S2CKey, keys.S2CNonceBase, keys.S2CMaskKey, opts.CIDMasker, connID)
	if err != nil {
		return nil, err
	}
	recvCipher, err := NewPacketCipher(suite, keys.C2SKey, keys.C2SNonceBase, keys.C2SMaskKey, opts.CIDMasker, connID)
	if err != nil {
		return nil, err
	}

	// 协商 MTU 与拥塞模式
	srvMTU := opts.DefaultMTU
	if srvMTU < MinMTU || srvMTU > MaxMTU {
		srvMTU = DefaultMTU
	}
	if clientMTU >= MinMTU && clientMTU < srvMTU {
		srvMTU = clientMTU
	}
	chosenCC := clientCCMode
	if opts.ForceCCMode {
		chosenCC = opts.DefaultCCMode
	}

	// 构造 ServerHello 报文
	// 布局：[sPrefix | 8B maskedConnID | 32B maskedSEphemPub | 2B maskedBodyLen | AEAD(respPlain) | tailPad]
	sMask, err := deriveServerHelloMask(opts.ServerPublicKey, sPrefix)
	if err != nil {
		return nil, err
	}
	var cidRaw [8]byte
	binary.BigEndian.PutUint64(cidRaw[:], connID)
	var maskedCID [8]byte
	for i := 0; i < 8; i++ {
		maskedCID[i] = cidRaw[i] ^ sMask[i]
	}
	var maskedSEphem [32]byte
	for i := 0; i < 32; i++ {
		maskedSEphem[i] = sEphemPub[i] ^ sMask[8+i]
	}

	respPlain := make([]byte, 0, 32+len(opts.EarlyAckFrames))
	respPlain = append(respPlain, 0, chosenCC) // status=0 OK, chosenCC
	respPlain = binary.BigEndian.AppendUint16(respPlain, srvMTU)
	respPlain = binary.BigEndian.AppendUint32(respPlain, opts.MaxSendMbps)
	respPlain = binary.BigEndian.AppendUint32(respPlain, opts.MaxRecvMbps)
	respPlain = binary.BigEndian.AppendUint16(respPlain, uint16(len(opts.EarlyAckFrames)))
	respPlain = append(respPlain, opts.EarlyAckFrames...)
	respPlain = appendInitialWindows(respPlain, opts.InitConnWindow, opts.InitStreamWindow)

	respAEAD, err := mcrypto.NewAEAD(mcrypto.CipherAES256GCM, keys.RespKey[:])
	if err != nil {
		return nil, err
	}
	sHdrLen := len(sPrefix) + 8 + 32 + 2
	sBodyLen := len(respPlain) + mcrypto.TagSize
	var sLenBytes [2]byte
	binary.BigEndian.PutUint16(sLenBytes[:], uint16(sBodyLen))
	sLenBytes[0] ^= sMask[40]
	sLenBytes[1] ^= sMask[41]

	sPkt := make([]byte, 0, MaxUDPHandshakeLen)
	sPkt = append(sPkt, sPrefix...)
	sPkt = append(sPkt, maskedCID[:]...)
	sPkt = append(sPkt, maskedSEphem[:]...)
	sPkt = append(sPkt, sLenBytes[:]...)
	sPkt = respAEAD.Seal(sPkt, keys.RespNonce[:], respPlain, sPkt[:sHdrLen])

	remain := MaxUDPHandshakeLen - len(sPkt)
	if remain > 0 {
		padProfile := profile
		if padProfile.MaxHandshakePadLen <= 0 || padProfile.MaxHandshakePadLen > remain {
			padProfile.MaxHandshakePadLen = remain
		}
		if padProfile.ConsecutiveASCIILen > remain {
			padProfile.ConsecutiveASCIILen = remain
		}
		pad := obfs.GenerateHandshakePadding(sPkt, padProfile)
		if len(pad) > remain {
			pad = pad[:remain]
		}
		sPkt = append(sPkt, pad...)
	}

	return &ServerHelloContext{
		UserID:                 userID,
		ConnID:                 connID,
		CipherSuite:            suite,
		ChosenCCMode:           chosenCC,
		ClientUpMbps:           clientUpMbps,
		ClientDownMbps:         clientDownMbps,
		ClientInitConnWindow:   clientInitConnWin,
		ClientInitStreamWindow: clientInitStreamWin,
		NegotiatedMTU:          srvMTU,
		EarlyFrames:            earlyFrames,
		ClientPrefix:           append([]byte(nil), cPrefix...),
		Keys:                   keys,
		SendCipher:             sendCipher,
		RecvCipher:             recvCipher,
		ServerHelloPacket:      sPkt,
	}, nil
}

// ClientParseServerHello 解析并验证服务端发回的 ServerHello，产出前向安全双向 PacketCipher。
func ClientParseServerHello(raw []byte, st *ClientHandshakeState, cidMasker *CIDMasker) (*ServerHelloResult, error) {
	pLen := st.Profile.PrefixLen
	sHdrLen := pLen + 8 + 32 + 2
	if len(raw) < sHdrLen+mcrypto.TagSize+14+initialWindowsLen {
		return nil, ErrInvalidHandshake
	}
	sPrefix := raw[:pLen]
	if !obfs.IsAllPrintableASCII(sPrefix) {
		return nil, ErrInvalidHandshake
	}
	sMask, err := deriveServerHelloMask(st.ServerPub, sPrefix)
	if err != nil {
		return nil, err
	}
	var cidRaw [8]byte
	for i := 0; i < 8; i++ {
		cidRaw[i] = raw[pLen+i] ^ sMask[i]
	}
	connID := binary.BigEndian.Uint64(cidRaw[:])
	if connID != st.ConnID {
		return nil, ErrInvalidHandshake
	}
	var sEphemPub [32]byte
	for i := 0; i < 32; i++ {
		sEphemPub[i] = raw[pLen+8+i] ^ sMask[8+i]
	}
	var sLenBytes [2]byte
	sLenBytes[0] = raw[pLen+40] ^ sMask[40]
	sLenBytes[1] = raw[pLen+41] ^ sMask[41]
	sBodyLen := int(binary.BigEndian.Uint16(sLenBytes[:]))
	if sBodyLen < mcrypto.TagSize+14+initialWindowsLen || sHdrLen+sBodyLen > len(raw) {
		return nil, ErrInvalidHandshake
	}

	ephemShared, err := mcrypto.X25519Shared(st.CEphemPriv, sEphemPub[:])
	if err != nil {
		return nil, ErrInvalidHandshake
	}
	keys, err := mcrypto.DeriveSessionKeys(st.StaticShared, ephemShared, st.UserPSK, st.CPrefix, sPrefix)
	if err != nil {
		return nil, err
	}
	respAEAD, err := mcrypto.NewAEAD(mcrypto.CipherAES256GCM, keys.RespKey[:])
	if err != nil {
		return nil, err
	}
	respPlain, err := respAEAD.Open(nil, keys.RespNonce[:], raw[sHdrLen:sHdrLen+sBodyLen], raw[:sHdrLen])
	if err != nil {
		return nil, ErrAuthFailed
	}
	if len(respPlain) < 14+initialWindowsLen || respPlain[0] != 0 {
		return nil, ErrInvalidHandshake
	}
	chosenCC := respPlain[1]
	mtu := binary.BigEndian.Uint16(respPlain[2:4])
	srvSendMbps := binary.BigEndian.Uint32(respPlain[4:8])
	srvRecvMbps := binary.BigEndian.Uint32(respPlain[8:12])
	ackLen := int(binary.BigEndian.Uint16(respPlain[12:14]))
	if 14+ackLen > len(respPlain) {
		return nil, ErrInvalidHandshake
	}
	srvInitConnWin, srvInitStreamWin, err := parseInitialWindows(respPlain[14+ackLen:])
	if err != nil {
		return nil, err
	}
	var earlyAck []byte
	if ackLen > 0 {
		earlyAck = append([]byte(nil), respPlain[14:14+ackLen]...)
	}
	sendCipher, err := NewPacketCipher(st.CipherSuite, keys.C2SKey, keys.C2SNonceBase, keys.C2SMaskKey, cidMasker, connID)
	if err != nil {
		return nil, err
	}
	recvCipher, err := NewPacketCipher(st.CipherSuite, keys.S2CKey, keys.S2CNonceBase, keys.S2CMaskKey, cidMasker, connID)
	if err != nil {
		return nil, err
	}

	return &ServerHelloResult{
		ConnID:                 connID,
		ServerSendMbps:         srvSendMbps,
		ServerRecvMbps:         srvRecvMbps,
		ServerInitConnWindow:   srvInitConnWin,
		ServerInitStreamWindow: srvInitStreamWin,
		NegotiatedMTU:          mtu,
		ChosenCCMode:           chosenCC,
		EarlyAckFrames:         earlyAck,
		Keys:                   keys,
		SendCipher:             sendCipher,
		RecvCipher:             recvCipher,
	}, nil
}
