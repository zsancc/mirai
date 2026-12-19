package udpproto

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/obfs"
	"github.com/zsancc/mirai/pkg/protocol"
	"github.com/zsancc/mirai/pkg/sysmem"
)

type testAuth map[string][]byte

func (a testAuth) Authenticate(userID string, staticShared, clientPrefix, authTag []byte) ([]byte, bool) {
	psk, ok := a[userID]
	if !ok {
		return nil, false
	}
	if !mcrypto.VerifyUserAuthTag(psk, staticShared, clientPrefix, authTag) {
		return nil, false
	}
	return psk, true
}

func TestCIDMaskerAndPacketCipherReplay(t *testing.T) {
	_, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	masker, err := NewCIDMasker(pub, "test-seed")
	if err != nil {
		t.Fatal(err)
	}

	cid := uint64(0x1122334455667788)
	var s1, s2 [4]byte
	binary.BigEndian.PutUint32(s1[:], 0xAABBCCDD)
	binary.BigEndian.PutUint32(s2[:], 0x12345678)
	m1 := masker.MaskCID(s1, cid)
	m2 := masker.MaskCID(s2, cid)
	if m1 == m2 {
		t.Fatalf("masked CIDs must differ across salts")
	}
	var head1, head2 [12]byte
	copy(head1[:4], s1[:])
	copy(head1[4:], m1[:])
	copy(head2[:4], s2[:])
	copy(head2[4:], m2[:])
	if masker.UnmaskCID(head1[:]) != cid || masker.UnmaskCID(head2[:]) != cid {
		t.Fatalf("UnmaskCID mismatch")
	}

	var key, maskKey [mcrypto.KeySize]byte
	var nonceBase [mcrypto.NonceSize]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(maskKey[:])
	_, _ = rand.Read(nonceBase[:])

	tx, err := NewPacketCipher(mcrypto.CipherAES256GCM, key, nonceBase, maskKey, masker, cid)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewPacketCipher(mcrypto.CipherAES256GCM, key, nonceBase, maskKey, masker, cid)
	if err != nil {
		t.Fatal(err)
	}

	tailASCII := []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ012345")
	wire, err := tx.SealPacket(nil, s1, 1, 0, []byte("hello-mirai-udp"), tailASCII)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(wire, tailASCII) {
		t.Fatalf("tail obfuscation padding missing")
	}
	plain, pn, _, err := rx.OpenPacket(nil, wire)
	if err != nil || pn != 1 || string(plain) != "hello-mirai-udp" {
		t.Fatalf("OpenPacket failed: plain=%q pn=%d err=%v", plain, pn, err)
	}
	// 同包重放必须被 256-bit 窗口拒绝
	if _, _, _, err := rx.OpenPacket(nil, wire); err != ErrReplayPacket {
		t.Fatalf("expected ErrReplayPacket, got %v", err)
	}

	// 验证 32 位包号跨越 2^32 回绕边界展开无损
	got := expandPacketNumber((uint64(1)<<32)-2, true, 5)
	want := (uint64(1) << 32) + 5
	if got != want {
		t.Fatalf("expandPacketNumber wrap failed: got %d want %d", got, want)
	}
}

func TestHandshake0RTTAntiDPIAndSilentDrop(t *testing.T) {
	priv, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := mcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	auth := testAuth{"dev-01": psk}

	lnConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv,
		ServerPublicKey:  pub,
		ObfsSeed:         "campus-test",
		Authenticator:    auth,
		OnSessionAccept: func(userID string, sess *Session) (SessionHooks, bool) {
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					_, _ = io.Copy(st, st)
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(lnConn) }()

	// 1. 验证非法/扫描/随机垃圾包：服务端必须 0 回包绝对静默
	probeConn, err := net.DialUDP("udp4", nil, lnConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer probeConn.Close()
	for _, junk := range [][]byte{
		[]byte("GET / HTTP/1.1\r\n\r\n"),
		bytes.Repeat([]byte{0xC0, 0x00, 0x00, 0x00, 0x01}, 40), // 伪造 QUIC Initial
		bytes.Repeat([]byte("A"), 200),                         // 可打印前缀但非合法密文
	} {
		_, _ = probeConn.Write(junk)
	}
	_ = probeConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	tmp := make([]byte, 1500)
	if n, err := probeConn.Read(tmp); err == nil {
		t.Fatalf("expected silent drop on probe packets, but received %d bytes", n)
	}

	// 2. 验证 ClientHello 抗 DPI 统计特征（规则 A 开头可打印 ASCII + 规则 B/C 连续 ASCII 或低熵）
	prof := obfs.DeriveProfile(pub, "campus-test")
	target, _ := protocol.ParseAddress("example.com:443")
	earlyOpen, _ := AppendStreamOpenFrame(nil, StreamOpenFrame{StreamID: 1, Target: target, InitWindow: 1 << 20})
	earlyOpen = AppendStreamDataFrame(earlyOpen, StreamDataFrame{StreamID: 1, Offset: 0, Data: []byte("0rtt-hello-payload")})

	hs, err := BuildClientHello(ClientHelloOptions{
		ServerPublicKey: pub,
		UserID:          "dev-01",
		UserPSK:         psk,
		Profile:         &prof,
		ObfsSeed:        "campus-test",
		EarlyFrames:     earlyOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hs.Packet) > MaxUDPHandshakeLen {
		t.Fatalf("ClientHello exceeds %dB: %d", MaxUDPHandshakeLen, len(hs.Packet))
	}
	if !obfs.IsAllPrintableASCII(hs.Packet[:prof.PrefixLen]) {
		t.Fatalf("ClientHello prefix not printable ASCII")
	}
	hasConsec := obfs.MaxConsecutivePrintableASCII(hs.Packet) >= obfs.MinConsecutiveASCII
	hasLowBit := obfs.LowBitRatio(hs.Packet) <= 0.36
	if !hasConsec && !hasLowBit {
		t.Fatalf("ClientHello failed anti-DPI rule B/C: maxASCII=%d lowBit=%.3f",
			obfs.MaxConsecutivePrintableASCII(hs.Packet), obfs.LowBitRatio(hs.Packet))
	}

	// 3. 端到端 0-RTT 建连并直接读到首包回显（不需额外 Write！）
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sess, earlySt, err := DialSession(ctx, DialOptions{
		ServerAddr:      lnConn.LocalAddr().String(),
		ServerPublicKey: pub,
		UserID:          "dev-01",
		UserPSK:         psk,
		ObfsSeed:        "campus-test",
		EarlyTarget:     &target,
		EarlyData:       []byte("0rtt-echo-check"),
	})
	if err != nil {
		t.Fatalf("DialSession 0-RTT failed: %v", err)
	}
	defer sess.Close()
	if earlySt == nil {
		t.Fatalf("expected non-nil early stream")
	}
	reply := make([]byte, len("0rtt-echo-check"))
	if _, err := io.ReadFull(earlySt, reply); err != nil {
		t.Fatalf("read 0-RTT echo failed: %v", err)
	}
	if string(reply) != "0rtt-echo-check" {
		t.Fatalf("0-RTT echo mismatch: got %q", reply)
	}
	_ = earlySt.Close()
}

func TestMultiStreamNoHOLAndDatagram(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	auth := testAuth{"user-multi": psk}

	lnConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv,
		ServerPublicKey:  pub,
		Authenticator:    auth,
		OnSessionAccept: func(userID string, sess *Session) (SessionHooks, bool) {
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					_, _ = io.Copy(st, st)
				},
				OnDatagram: func(flowID uint64, addr protocol.Address, payload []byte) {
					_ = sess.SendDatagram(flowID, addr, append([]byte("DG:"), payload...))
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(lnConn) }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, _, err := DialSession(ctx, DialOptions{
		ServerAddr:      lnConn.LocalAddr().String(),
		ServerPublicKey: pub,
		UserID:          "user-multi",
		UserPSK:         psk,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	// 1. 并发 8 条流（4 条 512KB 大流 + 4 条 4KB 小流）同时双向回显，检验字节 100% 一致
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	target, _ := protocol.ParseAddress("1.1.1.1:443")

	for i := 0; i < 8; i++ {
		wg.Add(1)
		size := 512 * 1024
		if i%2 == 1 {
			size = 4096
		}
		go func(idx, sz int) {
			defer wg.Done()
			st, err := sess.OpenStream(target)
			if err != nil {
				errCh <- err
				return
			}
			defer st.Close()
			payload := make([]byte, sz)
			_, _ = rand.Read(payload)
			wantHash := sha256.Sum256(payload)

			go func() {
				_, _ = st.Write(payload)
				_ = st.CloseWrite()
			}()
			got, err := io.ReadAll(st)
			if err != nil {
				errCh <- fmt.Errorf("stream %d read: %w", idx, err)
				return
			}
			if len(got) != sz || sha256.Sum256(got) != wantHash {
				errCh <- fmt.Errorf("stream %d hash/len mismatch: got %d want %d", idx, len(got), sz)
			}
		}(i, size)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// 2. 原生不可靠 Datagram 通道透传验证
	dg, err := sess.OpenDatagram()
	if err != nil {
		t.Fatal(err)
	}
	defer dg.Close()
	dnsAddr, _ := protocol.ParseAddress("8.8.8.8:53")
	if err := dg.WritePacket([]byte("dns-query-001"), dnsAddr); err != nil {
		t.Fatal(err)
	}
	_ = dg.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, srcAddr, err := dg.ReadPacket(buf)
	if err != nil {
		t.Fatalf("Datagram ReadPacket failed: %v", err)
	}
	if string(buf[:n]) != "DG:dns-query-001" || srcAddr.String() != "8.8.8.8:53" {
		t.Fatalf("Datagram mismatch: data=%q addr=%s", buf[:n], srcAddr)
	}
}

// lossyRelay 模拟跨国丢包 + 延迟 + 可选老端口黑洞断流的 UDP 中继（用于验证丢包重传与源端口迁移逃逸）。
type lossyRelay struct {
	front     *net.UDPConn
	back      *net.UDPConn
	srvAddr   *net.UDPAddr
	lossRate  float64
	oneWay    time.Duration
	blockPort atomic.Int32 // 若 >0，丢弃所有来自/发往该客户端源端口的包，模拟单五元组黑洞！
	clientMu  sync.RWMutex
	lastCli   *net.UDPAddr
	done      chan struct{}
}

func startLossyRelay(t *testing.T, srvAddr *net.UDPAddr, lossRate float64, oneWay time.Duration) *lossyRelay {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = front.Close()
		t.Fatal(err)
	}
	r := &lossyRelay{
		front:    front,
		back:     back,
		srvAddr:  srvAddr,
		lossRate: lossRate,
		oneWay:   oneWay,
		done:     make(chan struct{}),
	}
	// client -> server
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if int32(addr.Port) == r.blockPort.Load() {
				continue
			}
			r.clientMu.Lock()
			r.lastCli = addr
			r.clientMu.Unlock()
			if r.lossRate > 0 && mrand.Float64() < r.lossRate {
				continue
			}
			pkt := append([]byte(nil), buf[:n]...)
			if r.oneWay > 0 {
				time.AfterFunc(r.oneWay, func() {
					_, _ = back.WriteToUDP(pkt, r.srvAddr)
				})
			} else {
				_, _ = back.WriteToUDP(pkt, r.srvAddr)
			}
		}
	}()
	// server -> client
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := back.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.clientMu.RLock()
			cli := r.lastCli
			r.clientMu.RUnlock()
			if cli == nil || int32(cli.Port) == r.blockPort.Load() {
				continue
			}
			if r.lossRate > 0 && mrand.Float64() < r.lossRate {
				continue
			}
			pkt := append([]byte(nil), buf[:n]...)
			if r.oneWay > 0 {
				time.AfterFunc(r.oneWay, func() {
					_, _ = front.WriteToUDP(pkt, cli)
				})
			} else {
				_, _ = front.WriteToUDP(pkt, cli)
			}
		}
	}()
	return r
}

func (r *lossyRelay) Close() {
	close(r.done)
	_ = r.front.Close()
	_ = r.back.Close()
}

func TestLossyLinkBBRPlusAndBrutal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ccMode uint8
		mbps   uint32
	}{
		{"Mirai-BBR+_10pctLoss_40msRTT", CCModeMirai, 0},
		{"Brutal_10pctLoss_40msRTT", CCModeBrutal, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, pub, _ := mcrypto.GenerateKeyPair()
			psk, _ := mcrypto.GeneratePSK()
			auth := testAuth{"lossy": psk}

			lnConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			const totalSize = 2 * 1024 * 1024 // 2 MB 检验高丢包零差错送达
			payload := make([]byte, totalSize)
			_, _ = rand.Read(payload)
			wantHash := sha256.Sum256(payload)

			srv, err := NewUDPServer(UDPServerConfig{
				ServerPrivateKey: priv,
				ServerPublicKey:  pub,
				Authenticator:    auth,
				MaxSendMbps:      tc.mbps,
				OnSessionAccept: func(userID string, sess *Session) (SessionHooks, bool) {
					return SessionHooks{
						OnNewStream: func(st *Stream) {
							defer st.Close()
							_, _ = st.Write(payload)
							_ = st.CloseWrite()
						},
					}, true
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			go func() { _ = srv.ServeConn(lnConn) }()

			// 模拟单向 10% 丢包（双程累计约 19%）+ 40ms 往返 RTT
			relay := startLossyRelay(t, lnConn.LocalAddr().(*net.UDPAddr), 0.10, 20*time.Millisecond)
			defer relay.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			sess, _, err := DialSession(ctx, DialOptions{
				ServerAddr:      relay.front.LocalAddr().String(),
				ServerPublicKey: pub,
				UserID:          "lossy",
				UserPSK:         psk,
				CCMode:          tc.ccMode,
				DownMbps:        tc.mbps,
				UpMbps:          tc.mbps,
			})
			if err != nil {
				t.Fatalf("DialSession under 10%% loss failed: %v", err)
			}
			defer sess.Close()

			target, _ := protocol.ParseAddress("download.test:443")
			st, err := sess.OpenStream(target)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()

			t0 := time.Now()
			got, err := io.ReadAll(st)
			elapsed := time.Since(t0)
			if err != nil {
				t.Fatalf("ReadAll under 10%% loss failed: %v", err)
			}
			if len(got) != totalSize || sha256.Sum256(got) != wantHash {
				t.Fatalf("data corruption under loss: got=%d want=%d", len(got), totalSize)
			}
			mbps := float64(totalSize) * 8 / elapsed.Seconds() / 1e6
			t.Logf("[%s] 2MB 100%% lossless under 10%% one-way loss + 40ms RTT in %v (%.2f Mbps)", tc.name, elapsed, mbps)
		})
	}
}

func TestClientPortRotationAndBlackholeEscape(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	auth := testAuth{"migrate-u": psk}

	lnConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	const totalSize = 6 * 1024 * 1024 // 6 MB，配合 1.5MB 阈值应触发多次主动源端口轮转！
	payload := make([]byte, totalSize)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv,
		ServerPublicKey:  pub,
		Authenticator:    auth,
		OnSessionAccept: func(userID string, sess *Session) (SessionHooks, bool) {
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					// 分块缓慢写出以便传输中段能测试黑洞逃逸
					for off := 0; off < len(payload); off += 64 * 1024 {
						end := off + 64*1024
						if end > len(payload) {
							end = len(payload)
						}
						if _, err := st.Write(payload[off:end]); err != nil {
							return
						}
					}
					_ = st.CloseWrite()
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(lnConn) }()

	// 直连测试按流量主动源端口轮转（每 1.5MB 换一次源端口）
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sess, _, err := DialSession(ctx, DialOptions{
		ServerAddr:       lnConn.LocalAddr().String(),
		ServerPublicKey:  pub,
		UserID:           "migrate-u",
		UserPSK:          psk,
		RotateBytesMin:   1500 * 1024,
		RotateBytesMax:   1600 * 1024,
		BlackholeTimeout: 400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	initLocalAddr := sess.LocalAddr().String()
	target, _ := protocol.ParseAddress("rotate.test:443")
	st, err := sess.OpenStream(target)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll during port rotation failed: %v", err)
	}
	if len(got) != totalSize || sha256.Sum256(got) != wantHash {
		t.Fatalf("data mismatch during port rotation: got=%d want=%d", len(got), totalSize)
	}
	_, _, _, _, migs, _, _, _ := sess.Stats()
	finalLocalAddr := sess.LocalAddr().String()
	if migs == 0 || finalLocalAddr == initLocalAddr {
		t.Fatalf("expected >=1 seamless client source port rotation, got migrations=%d init=%s final=%s", migs, initLocalAddr, finalLocalAddr)
	}
	t.Logf("seamless source port rotation verified: 6MB 0-loss, migrations=%d (%s -> %s)", migs, initLocalAddr, finalLocalAddr)

	// 场景 2：模拟单五元组突然黑洞（封死当前源端口），验证客户端 400ms 自动切新源端口逃逸不断流！
	relay := startLossyRelay(t, lnConn.LocalAddr().(*net.UDPAddr), 0, 5*time.Millisecond)
	defer relay.Close()
	sess2, _, err := DialSession(ctx, DialOptions{
		ServerAddr:       relay.front.LocalAddr().String(),
		ServerPublicKey:  pub,
		UserID:           "migrate-u",
		UserPSK:          psk,
		RotateBytesMin:   100 << 20, // 关掉流量阈值，纯测黑洞自动逃逸
		RotateBytesMax:   100 << 20,
		BlackholeTimeout: 400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess2.Close()

	st2, err := sess2.OpenStream(target)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	// 先读 512KB 确保链路跑起来，然后立刻在 relay 上掐死当前源端口！
	head := make([]byte, 512*1024)
	if _, err := io.ReadFull(st2, head); err != nil {
		t.Fatalf("read head before blackhole: %v", err)
	}
	oldPort := sess2.LocalAddr().(*net.UDPAddr).Port
	relay.blockPort.Store(int32(oldPort))

	rest, err := io.ReadAll(st2)
	if err != nil {
		t.Fatalf("blackhole escape failed: %v", err)
	}
	full := append(head, rest...)
	if len(full) != totalSize || sha256.Sum256(full) != wantHash {
		t.Fatalf("blackhole escape data mismatch: got=%d want=%d", len(full), totalSize)
	}
	newPort := sess2.LocalAddr().(*net.UDPAddr).Port
	if newPort == oldPort {
		t.Fatalf("expected blackhole escape to switch port, still %d", oldPort)
	}
	t.Logf("blackhole auto-escape verified: port %d blocked -> escaped to %d, 6MB 100%% intact", oldPort, newPort)
}

func TestStreamOpenDataReorderedDeliveryAndSACKPruning(t *testing.T) {
	// 1. 验证 RecvAckTracker.PruneUpTo 彻底清除单调包号永不复用产生的“僵尸 SACK 空洞”
	recvAck := NewRecvAckTracker()
	now := time.Now().UnixNano()
	for i := uint64(1); i <= 200; i++ {
		if i%2 == 0 { // 50% 奇偶间隔制造 100 个空洞
			recvAck.OnRecv(i, true, now)
		}
	}
	if recvAck.RangeCount() < 90 {
		t.Fatalf("expected >=90 SACK ranges before prune, got %d", recvAck.RangeCount())
	}
	recvAck.PruneUpTo(190)
	if rc := recvAck.RangeCount(); rc > 10 {
		t.Fatalf("expected <=10 SACK ranges after PruneUpTo(190), got %d", rc)
	}

	// 2. 验证 SentPacketTracker 检测到 Spurious Loss（迟到乱序原包被 ACK）后自动抬高 pktLossThreshold
	stTracker := NewSentPacketTracker()
	rttStats := NewRTTStats()
	for p := uint64(1); p <= 20; p++ {
		stTracker.AllocAndTrackSent(1200, true, 0, nil, now)
	}
	// 先确认 [15..20]，触发 p=1..14 判丢（当时 pktLossThreshold=3）
	out1 := stTracker.OnAckReceived(AckFrame{LargestAcked: 20, Ranges: []AckRange{{Start: 15, End: 20}}}, rttStats, now+int64(20*time.Millisecond))
	if out1.LostBytes == 0 {
		t.Fatalf("expected initial loss detection")
	}
	// 随后 p=5 迟到到达（Spurious Loss！跨度 20-5=15），应自动抬高乱序容忍门限
	stTracker.OnAckReceived(AckFrame{LargestAcked: 20, Ranges: []AckRange{{Start: 15, End: 20}, {Start: 5, End: 5}}}, rttStats, now+int64(25*time.Millisecond))
	if stTracker.pktLossThreshold < 15 {
		t.Fatalf("expected pktLossThreshold to adapt >=15 after spurious loss, got %d", stTracker.pktLossThreshold)
	}

	// 3. 验证 StreamData + StreamFin 乱序早于 StreamOpen 到达时服务端完整缓冲不死锁
	_, pub, _ := mcrypto.GenerateKeyPair()
	masker, _ := NewCIDMasker(pub, "")
	var k1, k2, mk [mcrypto.KeySize]byte
	var nb [mcrypto.NonceSize]byte
	c1, _ := NewPacketCipher(mcrypto.CipherAES256GCM, k1, nb, mk, masker, 7)
	c2, _ := NewPacketCipher(mcrypto.CipherAES256GCM, k2, nb, mk, masker, 7)

	gotPayloadCh := make(chan string, 1)
	sess := newSession(7, "u", false, nil, netip.AddrPort{}, c1, c2, SessionConfig{
		OnNewStream: func(st *Stream) {
			defer st.Close()
			b, _ := io.ReadAll(st)
			gotPayloadCh <- string(b)
		},
	})
	defer sess.Close()

	// 先发 StreamData + FIN（此时服务端尚未收到 StreamOpen！）
	earlyDataPkt := AppendStreamDataFrame(nil, StreamDataFrame{
		StreamID: 9,
		Offset:   0,
		Fin:      true,
		Data:     []byte("arrived-before-open-must-not-drop"),
	})
	if _, err := sess.dispatchFrames(earlyDataPkt, now); err != nil {
		t.Fatalf("dispatch early data: %v", err)
	}
	// 再发迟到的 StreamOpen
	target, _ := protocol.ParseAddress("web.local:80")
	openPkt, err := AppendStreamOpenFrame(nil, StreamOpenFrame{StreamID: 9, Target: target, InitWindow: 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.dispatchFrames(openPkt, now+int64(5*time.Millisecond)); err != nil {
		t.Fatalf("dispatch delayed open: %v", err)
	}

	select {
	case got := <-gotPayloadCh:
		if got != "arrived-before-open-must-not-drop" {
			t.Fatalf("reordered stream payload mismatch: got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("stream deadlocked when StreamData arrived before StreamOpen")
	}

	// 4. 复刻 WEB 12c×2 轮（共 24 条并发短流）在 8% 丢包 + 20ms 延迟链路上必须 24/24 全通过
	priv, srvPub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv,
		ServerPublicKey:  srvPub,
		Authenticator:    testAuth{"web": psk},
		OnSessionAccept: func(userID string, s *Session) (SessionHooks, bool) {
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					req := make([]byte, 257)
					if _, err := io.ReadFull(st, req); err != nil {
						return
					}
					resp := bytes.Repeat([]byte("W"), 4096)
					_, _ = st.Write(resp)
					_ = st.CloseWrite()
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(srvSock) }()

	// 双向 8% 丢包 + 20ms 单向延迟代理
	relay := startLossyRelay(t, srvSock.LocalAddr().(*net.UDPAddr), 0.08, 20*time.Millisecond)
	defer relay.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cliSess, _, err := DialSession(ctx, DialOptions{
		ServerAddr:      relay.front.LocalAddr().String(),
		ServerPublicKey: srvPub,
		UserID:          "web",
		UserPSK:         psk,
		CCMode:          CCModeMirai,
	})
	if err != nil {
		t.Fatalf("dial over 8%% loss failed: %v", err)
	}
	defer cliSess.Close()

	runPage := func(round int) {
		var wg sync.WaitGroup
		errCh := make(chan error, 12)
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				st, err := cliSess.OpenStream(target)
				if err != nil {
					errCh <- fmt.Errorf("r%d s%d open: %w", round, idx, err)
					return
				}
				defer st.Close()
				_ = st.SetDeadline(time.Now().Add(6 * time.Second))
				req := bytes.Repeat([]byte{byte(idx)}, 257)
				if _, err := st.Write(req); err != nil {
					errCh <- fmt.Errorf("r%d s%d write: %w", round, idx, err)
					return
				}
				resp := make([]byte, 4096)
				if _, err := io.ReadFull(st, resp); err != nil {
					errCh <- fmt.Errorf("r%d s%d read: %w", round, idx, err)
					return
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			t.Fatalf("concurrent web stream failed under 8%% loss: %v", e)
		}
	}
	runPage(1)
	time.Sleep(150 * time.Millisecond)
	runPage(2)
}

func TestUDP4T160msMemoryBounded(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 64*1024)
	_, _ = rand.Read(payload)

	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey:    priv,
		ServerPublicKey:     pub,
		Authenticator:       testAuth{"m": psk},
		DefaultCCMode:       CCModeMirai,
		MaxConnRecvWindow:   16 * 1024 * 1024,
		MaxStreamRecvWindow: 12 * 1024 * 1024,
		MaxCwndBytes:        16 * 1024 * 1024,
		OnSessionAccept: func(userID string, s *Session) (SessionHooks, bool) {
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					end := time.Now().Add(4 * time.Second)
					for time.Now().Before(end) {
						if _, err := st.Write(payload); err != nil {
							return
						}
					}
					_ = st.CloseWrite()
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(srvSock) }()

	// 复刻澳大利亚公网：160ms RTT (80ms 单向) + 2% 丢包
	relay := startLossyRelay(t, srvSock.LocalAddr().(*net.UDPAddr), 0.02, 80*time.Millisecond)
	defer relay.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cliSess, _, err := DialSession(ctx, DialOptions{
		ServerAddr:          relay.front.LocalAddr().String(),
		ServerPublicKey:     pub,
		UserID:              "m",
		UserPSK:             psk,
		CCMode:              CCModeMirai,
		MaxConnRecvWindow:   16 * 1024 * 1024,
		MaxStreamRecvWindow: 12 * 1024 * 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliSess.Close()

	target, _ := protocol.ParseAddress("mem.local:443")
	var peakAlloc, peakInuse uint64
	stopMon := make(chan struct{})
	var monWG sync.WaitGroup
	monWG.Add(1)
	go func() {
		defer monWG.Done()
		tk := time.NewTicker(50 * time.Millisecond)
		defer tk.Stop()
		var ms runtime.MemStats
		for {
			select {
			case <-stopMon:
				return
			case <-tk.C:
				runtime.ReadMemStats(&ms)
				if ms.HeapAlloc > peakAlloc {
					peakAlloc = ms.HeapAlloc
				}
				if ms.HeapInuse > peakInuse {
					peakInuse = ms.HeapInuse
				}
			}
		}
	}()

	var totalBytes atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := cliSess.OpenStream(target)
			if err != nil {
				return
			}
			defer st.Close()
			n, _ := io.Copy(io.Discard, st)
			totalBytes.Add(n)
		}()
	}
	wg.Wait()
	close(stopMon)
	monWG.Wait()
	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	t.Logf("4T 160ms/2%%loss delivered=%.1fMB peakHeapAlloc=%.2fMB peakHeapInuse=%.2fMB after2GC=%.2fMB",
		float64(totalBytes.Load())/(1024*1024),
		float64(peakAlloc)/(1024*1024),
		float64(peakInuse)/(1024*1024),
		float64(after.HeapAlloc)/(1024*1024))
	if float64(after.HeapAlloc)/(1024*1024) > 35.0 {
		t.Fatalf("unexpected live heap after 2 GC cycles: %.2fMB > 35MB", float64(after.HeapAlloc)/(1024*1024))
	}
}

func TestMiraiCCUnifiedBehavior(t *testing.T) {
	// 场景 1：160ms RTT + 18% 随机丢包（无排队：srtt≈minRTT）→ 必须自动保持高抗丢包补偿，免配带宽也能远超原始交付率
	ccLoss := NewMiraiCC(DefaultMTU, 0, 16*1024*1024)
	now := int64(1_000_000_000)
	baseDeliv := 12.0 * 1024 * 1024 // ~96 Mbps 有效交付
	for i := 0; i < 40; i++ {
		now += int64(40 * time.Millisecond)
		ccLoss.OnAck(400*1024, 90*1024, baseDeliv, 162*time.Millisecond, 160*time.Millisecond, 4*time.Millisecond, 2*1024*1024, now)
	}
	if ccLoss.PacingRateBps() < baseDeliv*1.15 {
		t.Fatalf("random loss without queueing should compensate >1.15x, got pacing=%.2fMB/s vs deliv=%.2fMB/s",
			ccLoss.PacingRateBps()/1e6, baseDeliv/1e6)
	}

	// 场景 2：浅缓冲真拥塞（多发 40% 但有效交付零增长且排队 + 丢包飙升）→ 边际交付检验必须降低 compCap 并设软天花板防自爆
	ccCong := NewMiraiCC(DefaultMTU, 0, 16*1024*1024)
	now = int64(2_000_000_000)
	// 先建稳态 10MB/s 无排队窗口
	for i := 0; i < 12; i++ {
		now += int64(50 * time.Millisecond)
		ccCong.OnAck(500*1024, 0, 10*1024*1024, 160*time.Millisecond, 160*time.Millisecond, 5*time.Millisecond, 2*1024*1024, now)
	}
	initCompCap := ccCong.compCap
	// 随后盲目加发但有效交付不变，同时 srtt 膨胀到 245ms 且丢包抬升至 25%
	for i := 0; i < 16; i++ {
		now += int64(50 * time.Millisecond)
		ccCong.OnAck(500*1024, 220*1024, 10*1024*1024, 245*time.Millisecond, 160*time.Millisecond, 8*time.Millisecond, 3*1024*1024, now)
	}
	if ccCong.compCap >= initCompCap {
		t.Fatalf("shallow buffer congestion must reduce compCap, stayed at %.2f", ccCong.compCap)
	}

	// 场景 3：259ms 公网高抖动（rttvar=25ms，srtt=295ms，queueDelay=36ms < 2*rttvar=50ms）→ 不应误判排队刹车
	ccJitter := NewMiraiCC(DefaultMTU, 0, 16*1024*1024)
	now = int64(3_000_000_000)
	for i := 0; i < 20; i++ {
		now += int64(60 * time.Millisecond)
		ccJitter.OnAck(600*1024, 0, 25*1024*1024, 295*time.Millisecond, 259*time.Millisecond, 25*time.Millisecond, 4*1024*1024, now)
	}
	if ccJitter.PacingRateBps() < 24*1024*1024 {
		t.Fatalf("natural WAN jitter should not throttle pacing below 24MB/s, got %.2fMB/s", ccJitter.PacingRateBps()/1e6)
	}
}

func TestAdaptiveKeepAliveAndConfigurableParams(t *testing.T) {
	_, pub, _ := mcrypto.GenerateKeyPair()
	masker, _ := NewCIDMasker(pub, "")
	var k1, k2, mk [mcrypto.KeySize]byte
	var nb [mcrypto.NonceSize]byte
	c1, _ := NewPacketCipher(mcrypto.CipherAES256GCM, k1, nb, mk, masker, 101)
	c2, _ := NewPacketCipher(mcrypto.CipherAES256GCM, k2, nb, mk, masker, 101)

	// 1. 验证默认普适保活区间为 18s~24s（覆盖 30s 蜂窝/家宽与 60s 严格 NAT）
	sDefault := newSession(101, "u", true, nil, netip.AddrPort{}, c1, c2, SessionConfig{})
	defer sDefault.Close()
	kMin, kMax := sDefault.EffectiveKeepAlive()
	if kMin != defaultKeepAliveMin || kMax != defaultKeepAliveMax {
		t.Fatalf("default keepalive mismatch: got %v~%v want %v~%v", kMin, kMax, defaultKeepAliveMin, defaultKeepAliveMax)
	}

	// 2. 验证模拟激进 16s NAT 老化触发黑洞逃逸后，自动学习收缩保活至 <= 11s
	sDefault.adaptKeepAliveOnBlackhole(16 * time.Second)
	kMin2, kMax2 := sDefault.EffectiveKeepAlive()
	if kMax2 > 11*time.Second || kMin2 < minAdaptiveKeepAlive || kMin2 > kMax2 {
		t.Fatalf("adaptive keepalive did not shrink properly after 16s NAT blackhole: got %v~%v", kMin2, kMax2)
	}

	// 3. 验证显式自定义保活参数精确生效
	sCustom := newSession(102, "u", true, nil, netip.AddrPort{}, c1, c2, SessionConfig{
		KeepAliveMin: 35 * time.Second,
		KeepAliveMax: 45 * time.Second,
	})
	defer sCustom.Close()
	cmMin, cmMax := sCustom.EffectiveKeepAlive()
	if cmMin != 35*time.Second || cmMax != 45*time.Second {
		t.Fatalf("custom keepalive mismatch: got %v~%v", cmMin, cmMax)
	}
}

func Test128MBAdaptiveProfileAndDynamicBudget(t *testing.T) {
	mp := sysmem.ProfileForBytes(128 * 1024 * 1024)
	if mp.TierName != "tiny-128MB" {
		t.Fatalf("unexpected tier for 128MB: %s", mp.TierName)
	}

	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	srvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)

	var lastSess atomic.Pointer[Session]
	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey:    priv,
		ServerPublicKey:     pub,
		Authenticator:       testAuth{"tiny": psk},
		DefaultCCMode:       CCModeMirai,
		MaxConnRecvWindow:   mp.MaxConnWindow,
		MaxStreamRecvWindow: mp.MaxStreamWindow,
		MaxStreamSendQueue:  mp.MaxStreamSendQueue,
		MaxSentRingCap:      mp.MaxSentRingCap,
		TotalWindowBudget:   mp.TotalWindowBudget,
		MaxCwndBytes:        mp.MaxCwndBytes,
		SockBufBytes:        mp.SockBufBytes,
		OnSessionAccept: func(userID string, s *Session) (SessionHooks, bool) {
			lastSess.Store(s)
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					for i := 0; i < 64; i++ { // 2MB per stream
						if _, err := st.Write(payload); err != nil {
							return
						}
					}
					_ = st.CloseWrite()
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(srvSock) }()

	// 同时建 4 条独立 UDP 会话，验证服务端动态窗口总预算（12MB / 4 = 3MB < 单会话 6MB）真实生效！
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var clients []*Session
	for i := 0; i < 4; i++ {
		cs, _, err := DialSession(ctx, DialOptions{
			ServerAddr:          srvSock.LocalAddr().String(),
			ServerPublicKey:     pub,
			UserID:              "tiny",
			UserPSK:             psk,
			CCMode:              CCModeMirai,
			MaxConnRecvWindow:   mp.MaxConnWindow,
			MaxStreamRecvWindow: mp.MaxStreamWindow,
			MaxStreamSendQueue:  mp.MaxStreamSendQueue,
			MaxSentRingCap:      mp.MaxSentRingCap,
		})
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		clients = append(clients, cs)
	}
	defer func() {
		for _, c := range clients {
			_ = c.Close()
		}
	}()

	srvSess := lastSess.Load()
	if srvSess == nil {
		t.Fatalf("expected server session")
	}
	if srvSess.CCName() != "mirai-cc" {
		t.Fatalf("expected unified mirai-cc, got %s", srvSess.CCName())
	}
	if eff := srvSess.effectiveConnRecvWindow(); eff != 3*1024*1024 {
		t.Fatalf("expected dynamic budget 12MB/4=3MB, got %d", eff)
	}
	if srvSess.sentTracker.maxCap != 8192 {
		t.Fatalf("expected tiny-128MB sentTracker maxCap=8192, got %d", srvSess.sentTracker.maxCap)
	}

	// 4 会话并发各拉 2MB 验证零丢字节且释放后恢复单会话满窗 6MB
	target, _ := protocol.ParseAddress("tiny.local:443")
	var wg sync.WaitGroup
	for i, c := range clients {
		wg.Add(1)
		go func(idx int, cs *Session) {
			defer wg.Done()
			st, err := cs.OpenStream(target)
			if err != nil {
				t.Errorf("open %d: %v", idx, err)
				return
			}
			defer st.Close()
			n, err := io.Copy(io.Discard, st)
			if err != nil || n != 2*1024*1024 {
				t.Errorf("stream %d n=%d err=%v", idx, n, err)
			}
		}(i, c)
	}
	wg.Wait()

	// 关掉前 3 条，确认剩余 1 条自动恢复回单会话全额 6MB！
	for i := 0; i < 3; i++ {
		_ = clients[i].Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srvSess.effectiveConnRecvWindow() == 6*1024*1024 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if eff := srvSess.effectiveConnRecvWindow(); eff != 6*1024*1024 {
		t.Fatalf("expected window to rebound to 6MB when back to 1 session, got %d", eff)
	}
}

func BenchmarkUDPPacketCipher(b *testing.B) {
	_, pub, _ := mcrypto.GenerateKeyPair()
	masker, _ := NewCIDMasker(pub, "")
	var key, mk [mcrypto.KeySize]byte
	var nb [mcrypto.NonceSize]byte
	tx, _ := NewPacketCipher(mcrypto.CipherAES256GCM, key, nb, mk, masker, 42)
	rx, _ := NewPacketCipher(mcrypto.CipherAES256GCM, key, nb, mk, masker, 42)
	payload := make([]byte, 1300)
	wireBuf := make([]byte, 0, MaxPacketBufSize)
	plainBuf := make([]byte, 0, MaxPacketBufSize)
	var salt [4]byte

	b.SetBytes(1300)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		binary.BigEndian.PutUint32(salt[:], uint32(i))
		w, err := tx.SealPacket(wireBuf[:0], salt, uint64(i+1), 0, payload, nil)
		if err != nil {
			b.Fatal(err)
		}
		_, _, _, err = rx.OpenPacket(plainBuf[:0], w)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUDPLoopbackThroughput(b *testing.B) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	auth := testAuth{"bench": psk}

	lnConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	const chunkSize = 16 * 1024 * 1024 // 每次迭代 16MB
	srcData := make([]byte, 64*1024)
	_, _ = rand.Read(srcData)

	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv,
		ServerPublicKey:  pub,
		Authenticator:    auth,
		OnSessionAccept: func(userID string, sess *Session) (SessionHooks, bool) {
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					rem := chunkSize
					for rem > 0 {
						n := len(srcData)
						if n > rem {
							n = rem
						}
						if _, err := st.Write(srcData[:n]); err != nil {
							return
						}
						rem -= n
					}
					_ = st.CloseWrite()
				},
			}, true
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(lnConn) }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sess, _, err := DialSession(ctx, DialOptions{
		ServerAddr:      lnConn.LocalAddr().String(),
		ServerPublicKey: pub,
		UserID:          "bench",
		UserPSK:         psk,
		CCMode:          CCModeBrutal,
		DownMbps:        2000,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer sess.Close()

	target, _ := protocol.ParseAddress("bench.local:443")
	b.SetBytes(chunkSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st, err := sess.OpenStream(target)
		if err != nil {
			b.Fatal(err)
		}
		n, err := io.Copy(io.Discard, st)
		_ = st.Close()
		if err != nil || n != chunkSize {
			b.Fatalf("bench stream failed: n=%d err=%v", n, err)
		}
	}
}

// TestConnFlowControlNoLeakOnMidStreamAbort 验证 P0-1：
// 在小会话窗口(1MB)下反复打开大流量下载流并在中途 Close/Reset 丢弃未读数据，
// 会话级流控窗口必须按 RFC 9000 §4.1 精确守恒，绝不永久枯竭死锁！
func TestConnFlowControlNoLeakOnMidStreamAbort(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	auth := testAuth{"fc-user": psk}

	lnConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	const perStream = 512 * 1024
	payload := make([]byte, perStream)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey:    priv,
		ServerPublicKey:     pub,
		Authenticator:       auth,
		MaxConnRecvWindow:   1024 * 1024,
		MaxStreamRecvWindow: 1024 * 1024,
		OnSessionAccept: func(userID string, sess *Session) (SessionHooks, bool) {
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					_, _ = st.Write(payload)
					_ = st.CloseWrite()
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(lnConn) }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, _, err := DialSession(ctx, DialOptions{
		ServerAddr:          lnConn.LocalAddr().String(),
		ServerPublicKey:     pub,
		UserID:              "fc-user",
		UserPSK:             psk,
		MaxConnRecvWindow:   1024 * 1024, // 故意给 1MB 紧窗口，6 次中途丢弃 512KB = 3MB > 1MB
		MaxStreamRecvWindow: 1024 * 1024,
		DisablePortRotate:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	target, _ := protocol.ParseAddress("abort.test:443")
	var oneKB [1024]byte
	for i := 0; i < 6; i++ {
		st, err := sess.OpenStream(target)
		if err != nil {
			t.Fatalf("abort round %d OpenStream: %v", i, err)
		}
		if _, err := io.ReadFull(st, oneKB[:]); err != nil {
			t.Fatalf("abort round %d ReadFull(1KB): %v", i, err)
		}
		// 交替模拟浏览器中途 Close() 与强断 Reset()
		if i%2 == 0 {
			_ = st.Close()
		} else {
			_ = st.Reset(2)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 第 7 条流必须仍能完整拉取全部 512KB，证明会话级流控窗口 0 泄漏、未死锁！
	stFinal, err := sess.OpenStream(target)
	if err != nil {
		t.Fatalf("final OpenStream failed: %v", err)
	}
	defer stFinal.Close()
	_ = stFinal.SetReadDeadline(time.Now().Add(4 * time.Second))
	got, err := io.ReadAll(stFinal)
	if err != nil {
		t.Fatalf("final ReadAll deadlocked/failed (conn flow-control leaked): %v", err)
	}
	if len(got) != perStream || sha256.Sum256(got) != wantHash {
		t.Fatalf("final stream mismatch: got=%d want=%d", len(got), perStream)
	}
}

// TestNoFalseBlackholeAfterIdleQuiet 验证 P0-2：
// 静默超过 2*BlackholeTimeout 后再发起新请求，绝不能误触发黑洞逃逸换口或收缩 NAT 保活！
func TestNoFalseBlackholeAfterIdleQuiet(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	auth := testAuth{"quiet-u": psk}

	lnConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv,
		ServerPublicKey:  pub,
		Authenticator:    auth,
		OnSessionAccept: func(userID string, sess *Session) (SessionHooks, bool) {
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					buf := make([]byte, 64)
					n, err := st.Read(buf)
					if err != nil && n == 0 {
						return
					}
					_, _ = st.Write(append([]byte("OK:"), buf[:n]...))
					_ = st.CloseWrite()
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(lnConn) }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, _, err := DialSession(ctx, DialOptions{
		ServerAddr:       lnConn.LocalAddr().String(),
		ServerPublicKey:  pub,
		UserID:           "quiet-u",
		UserPSK:          psk,
		BlackholeTimeout: 250 * time.Millisecond,
		RotateBytesMin:   100 << 20,
		RotateBytesMax:   100 << 20,
		KeepAliveMin:     18 * time.Second,
		KeepAliveMax:     24 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	target, _ := protocol.ParseAddress("quiet.test:443")
	// 静默等待 650ms（远超 BlackholeTimeout=250ms）后再发起请求，模拟日常停顿后点击网页/AI
	time.Sleep(650 * time.Millisecond)

	st, err := sess.OpenStream(target)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	got, err := io.ReadAll(st)
	if err != nil || string(got) != "OK:ping" {
		t.Fatalf("post-idle request failed: err=%v got=%q", err, string(got))
	}

	_, _, _, _, migs, _, _, _ := sess.Stats()
	if migs != 0 {
		t.Fatalf("false blackhole migration triggered after idle pause: migrations=%d", migs)
	}
	kMin, kMax := sess.EffectiveKeepAlive()
	if kMin != 18*time.Second || kMax != 24*time.Second {
		t.Fatalf("keepalive falsely shrunk after idle pause: got %v~%v", kMin, kMax)
	}
}

// TestReplayWindow2048AndCiphertextSampledHeaderProtection 验证 P1-3：
// 1. 防重放窗口支持 2048 包乱序（1500 包延迟仍合法，2049 包之外才拒绝）；
// 2. 相同 4B salt 下，因采用 RFC 9001 密文首 16B 采样，控制头掩码流完全独立（消除 32-bit salt 碰撞差分泄露）。
func TestReplayWindow2048AndCiphertextSampledHeaderProtection(t *testing.T) {
	_, pub, _ := mcrypto.GenerateKeyPair()
	masker, _ := NewCIDMasker(pub, "p1-3")
	var key, maskKey [mcrypto.KeySize]byte
	var nonceBase [mcrypto.NonceSize]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(maskKey[:])
	_, _ = rand.Read(nonceBase[:])

	enc, err := NewPacketCipher(mcrypto.CipherAES256GCM, key, nonceBase, maskKey, masker, 42)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewPacketCipher(mcrypto.CipherAES256GCM, key, nonceBase, maskKey, masker, 42)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 验证相同 4B salt 加密两包：maskedCtrl1^maskedCtrl2 必须不等于 plainCtrl1^plainCtrl2（即掩码独立）
	fixedSalt := [4]byte{0xde, 0xad, 0xbe, 0xef}
	p1, err := enc.SealPacket(nil, fixedSalt, 1, 0, []byte("pkt-one"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := enc.SealPacket(nil, fixedSalt, 2, 0, []byte("pkt-two"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var xorMasked [6]byte
	for i := 0; i < 6; i++ {
		xorMasked[i] = p1[12+i] ^ p2[12+i]
	}
	// 明文差异为 pktNum 1^2 = 3 (0,0,0,3,0,0)；若仍仅用 salt 生成掩码则 xorMasked 必等于 {0,0,0,3,0,0}
	if xorMasked == ([6]byte{0, 0, 0, 3, 0, 0}) {
		t.Fatalf("header mask collided on identical 4B salt: %x", xorMasked)
	}

	// 2. 验证 2048 包防重放窗口：先收 pkt 1600，再收迟到的 pkt 100（跨度 1500 < 2048）必须通过！
	p100, _ := enc.SealPacket(nil, fixedSalt, 100, 0, []byte("late-100"), nil)
	p1600, _ := enc.SealPacket(nil, fixedSalt, 1600, 0, []byte("head-1600"), nil)
	p2200, _ := enc.SealPacket(nil, fixedSalt, 2200, 0, []byte("head-2200"), nil)
	p50, _ := enc.SealPacket(nil, fixedSalt, 50, 0, []byte("too-old-50"), nil)

	if _, pn, _, err := dec.OpenPacket(nil, p1600); err != nil || pn != 1600 {
		t.Fatalf("open 1600 failed: pn=%d err=%v", pn, err)
	}
	if plain, pn, _, err := dec.OpenPacket(nil, p100); err != nil || pn != 100 || string(plain) != "late-100" {
		t.Fatalf("1500-pkt reordered packet should be accepted in 2048 window: pn=%d err=%v", pn, err)
	}
	if _, _, _, err := dec.OpenPacket(nil, p100); !errors.Is(err, ErrReplayPacket) {
		t.Fatalf("duplicate pkt 100 must be rejected as replay, got %v", err)
	}
	if _, pn, _, err := dec.OpenPacket(nil, p2200); err != nil || pn != 2200 {
		t.Fatalf("open 2200 failed: pn=%d err=%v", pn, err)
	}
	// 2200 - 50 = 2150 >= 2048，必须作为过期重放包拒绝
	if _, _, _, err := dec.OpenPacket(nil, p50); !errors.Is(err, ErrReplayPacket) {
		t.Fatalf("pkt outside 2048 window must be rejected as replay, got %v", err)
	}
}

// TestOrphanPreCreatedStreamReaped 验证 P2-4：
// 收到早到 StreamData 但长期未收到 StreamOpen 的预建孤儿流超时后被自动回收并归还会话窗口。
func TestOrphanPreCreatedStreamReaped(t *testing.T) {
	_, pub, _ := mcrypto.GenerateKeyPair()
	masker, _ := NewCIDMasker(pub, "")
	var k1, k2, mk [mcrypto.KeySize]byte
	var nb [mcrypto.NonceSize]byte
	c1, _ := NewPacketCipher(mcrypto.CipherAES256GCM, k1, nb, mk, masker, 88)
	c2, _ := NewPacketCipher(mcrypto.CipherAES256GCM, k2, nb, mk, masker, 88)

	sess := newSession(88, "u", false, nil, netip.AddrPort{}, c1, c2, SessionConfig{})
	defer sess.Close()

	now := time.Now().UnixNano()
	orphanPkt := AppendStreamDataFrame(nil, StreamDataFrame{
		StreamID: 15,
		Offset:   0,
		Data:     bytes.Repeat([]byte("O"), 4096),
	})
	if _, err := sess.dispatchFrames(orphanPkt, now); err != nil {
		t.Fatal(err)
	}
	if sess.ActiveStreamCount() != 1 || sess.pendingOrphans.Load() != 1 {
		t.Fatalf("expected 1 orphan stream, active=%d pending=%d", sess.ActiveStreamCount(), sess.pendingOrphans.Load())
	}

	// 模拟 11 秒后巡检
	sess.reapOrphanStreams(now + int64(11*time.Second))
	if sess.ActiveStreamCount() != 0 || sess.pendingOrphans.Load() != 0 {
		t.Fatalf("orphan stream not reaped: active=%d pending=%d", sess.ActiveStreamCount(), sess.pendingOrphans.Load())
	}
	sess.connWinMu.Lock()
	consumed := sess.connDataConsumed
	sess.connWinMu.Unlock()
	if consumed != 4096 {
		t.Fatalf("orphan stream bytes not returned to connDataConsumed: got %d want 4096", consumed)
	}
}

// TestMultiPortHoppingUpdatesServerReplySocket 验证 P0-1：
// 在严格有状态防火墙（要求服务端回包源端口必须等于客户端所发的目标端口）下，
// 客户端从端口 A 跳频迁移到端口 B 时，服务端必须同步切换回包 Socket 为端口 B，传输 0 断流！
func TestMultiPortHoppingUpdatesServerReplySocket(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	auth := testAuth{"hop-u": psk}

	lnA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	lnB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}

	const totalSize = 3 * 1024 * 1024
	payload := make([]byte, totalSize)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	var srvSess atomic.Pointer[Session]
	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv,
		ServerPublicKey:  pub,
		Authenticator:    auth,
		OnSessionAccept: func(userID string, sess *Session) (SessionHooks, bool) {
			srvSess.Store(sess)
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					for off := 0; off < len(payload); off += 32 * 1024 {
						end := off + 32*1024
						if end > len(payload) {
							end = len(payload)
						}
						if _, err := st.Write(payload[off:end]); err != nil {
							return
						}
					}
					_ = st.CloseWrite()
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(lnA) }()
	go func() { _ = srv.ServeConn(lnB) }()

	// 严格有状态 NAT 模拟器：每个前端入口只允许对应的服务端端口回包，非对称端口回包一律丢弃！
	makeStrictNAT := func(srvDst *net.UDPAddr) (*net.UDPConn, func()) {
		front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		back, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var lastCli *net.UDPAddr
		go func() {
			buf := make([]byte, 2048)
			for {
				n, cli, err := front.ReadFromUDP(buf)
				if err != nil {
					return
				}
				mu.Lock()
				lastCli = cli
				mu.Unlock()
				_, _ = back.WriteToUDP(buf[:n], srvDst)
			}
		}()
		go func() {
			buf := make([]byte, 2048)
			for {
				n, fromSrv, err := back.ReadFromUDP(buf)
				if err != nil {
					return
				}
				// 严格对称校验：服务端回包源端口必须等于本 NAT 映射的目标端口，否则模拟公网防火墙直接丢弃！
				if fromSrv.Port != srvDst.Port {
					continue
				}
				mu.Lock()
				cli := lastCli
				mu.Unlock()
				if cli != nil {
					_, _ = front.WriteToUDP(buf[:n], cli)
				}
			}
		}()
		return front, func() {
			_ = front.Close()
			_ = back.Close()
		}
	}

	natA, closeA := makeStrictNAT(lnA.LocalAddr().(*net.UDPAddr))
	defer closeA()
	natB, closeB := makeStrictNAT(lnB.LocalAddr().(*net.UDPAddr))
	defer closeB()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, _, err := DialSession(ctx, DialOptions{
		ServerAddr:       natA.LocalAddr().String(),
		ServerHopAddrs:   []string{natB.LocalAddr().String()}, // 首次迁移立刻跳到端口 B！
		ServerPublicKey:  pub,
		UserID:           "hop-u",
		UserPSK:          psk,
		RotateBytesMin:   600 * 1024,
		RotateBytesMax:   600 * 1024,
		BlackholeTimeout: 400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	target, _ := protocol.ParseAddress("hop.test:443")
	st, err := sess.OpenStream(target)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("multi-port hop transfer failed under strict stateful NAT: %v", err)
	}
	if len(got) != totalSize || sha256.Sum256(got) != wantHash {
		t.Fatalf("multi-port hop payload mismatch: got=%d want=%d", len(got), totalSize)
	}
	ss := srvSess.Load()
	if ss == nil {
		t.Fatal("server session not captured")
	}
	if ss.LocalAddr().String() != lnB.LocalAddr().String() {
		t.Fatalf("server reply socket did not switch to hopped port B: got=%s want=%s", ss.LocalAddr(), lnB.LocalAddr())
	}
	t.Logf("strict-NAT port hopping verified: %s -> %s, 3MB 100%% intact", lnA.LocalAddr(), ss.LocalAddr())
}

// TestStreamCleanupAfterWriteCloseAndReadDrain 验证 P1-1：
// 1. Write 后立刻 Close（wQueuedBytes > 0）：FIN 真正由 sendLoop 发出后自动摘表，不留僵尸流；
// 2. 对端先发 FIN 且 rBuf 仍有数据：应用读空尾字节后自动摘表，ActiveStreamCount 精准归零。
func TestStreamCleanupAfterWriteCloseAndReadDrain(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	auth := testAuth{"clean-u": psk}

	lnConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	var srvSess atomic.Pointer[Session]
	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv,
		ServerPublicKey:  pub,
		Authenticator:    auth,
		OnSessionAccept: func(userID string, sess *Session) (SessionHooks, bool) {
			srvSess.Store(sess)
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					data, _ := io.ReadAll(st)
					_, _ = st.Write(data)
					_ = st.CloseWrite()
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(lnConn) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cliSess, _, err := DialSession(ctx, DialOptions{
		ServerAddr:        lnConn.LocalAddr().String(),
		ServerPublicKey:   pub,
		UserID:            "clean-u",
		UserPSK:           psk,
		DisablePortRotate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliSess.Close()

	target, _ := protocol.ParseAddress("clean.test:443")

	// 场景 A：客户端写完 64KB 立刻 CloseWrite，随后服务端先推回全部 64KB+FIN，客户端仅用 io.ReadFull 精确读完 64KB（不再多读 EOF）
	st, err := cliSess.OpenStream(target)
	if err != nil {
		t.Fatal(err)
	}
	req := bytes.Repeat([]byte("C"), 64*1024)
	if _, err := st.Write(req); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	// 稍等让服务端把 64KB+FIN 完整推到客户端 rBuf 中再读（复现“FIN 先到、rBuf 非空”场景）
	time.Sleep(50 * time.Millisecond)
	rep := make([]byte, len(req))
	if _, err := io.ReadFull(st, rep); err != nil {
		t.Fatalf("ReadFull exact 64KB failed: %v", err)
	}
	if !bytes.Equal(rep, req) {
		t.Fatal("echo payload mismatch")
	}

	// 场景 B：写完数据立刻 Close()（不读回复、wQueuedBytes > 0）
	st2, err := cliSess.OpenStream(target)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st2.Write(bytes.Repeat([]byte("D"), 32*1024))
	_ = st2.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ss := srvSess.Load()
		if cliSess.ActiveStreamCount() == 0 && ss != nil && ss.ActiveStreamCount() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	ss := srvSess.Load()
	srvCnt := -1
	if ss != nil {
		srvCnt = ss.ActiveStreamCount()
	}
	t.Fatalf("zombie streams remained after completion: clientActive=%d serverActive=%d", cliSess.ActiveStreamCount(), srvCnt)
}

// TestHeterogeneousWindowNegotiationAndBackpressure 验证 W40 #1：
// 1. 桌面大窗客户端 (24MB/18MB) 连接 128MB 小窗服务端 (6MB/4.5MB) 并延迟读取，8 MiB 上传通过流控背压 100% 无损送达；
// 2. 极小窗口 (1MB/768KB) + 0-RTT 首流 + TotalWindowBudget 动态缩窗均严格遵守协商窗口、0 丢数据；
// 3. 绕过协商直接注入超窗帧时，服务端拒收且严禁确认该 pktNum（不向 RecvAckTracker 登记）。
func TestHeterogeneousWindowNegotiationAndBackpressure(t *testing.T) {
	runPair := func(t *testing.T, cliConnWin, cliStreamWin, srvConnWin, srvStreamWin, srvBudget uint64, totalBytes int, readDelay time.Duration, use0RTT bool) {
		t.Helper()
		priv, pub, _ := mcrypto.GenerateKeyPair()
		psk, _ := mcrypto.GeneratePSK()
		auth := testAuth{"win-u": psk}

		ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}

		payload := make([]byte, totalBytes)
		_, _ = rand.Read(payload)
		wantSum := sha256.Sum256(payload)

		readResultCh := make(chan error, 1)
		srv, err := NewUDPServer(UDPServerConfig{
			ServerPrivateKey:    priv,
			ServerPublicKey:     pub,
			Authenticator:       auth,
			MaxConnRecvWindow:   srvConnWin,
			MaxStreamRecvWindow: srvStreamWin,
			TotalWindowBudget:   srvBudget,
			OnSessionAccept: func(_ string, _ *Session) (SessionHooks, bool) {
				return SessionHooks{
					OnNewStream: func(st *Stream) {
						defer st.Close()
						if readDelay > 0 {
							time.Sleep(readDelay)
						}
						_ = st.SetReadDeadline(time.Now().Add(8 * time.Second))
						got, rerr := io.ReadAll(st)
						if rerr != nil {
							readResultCh <- rerr
							return
						}
						if len(got) != totalBytes || sha256.Sum256(got) != wantSum {
							readResultCh <- io.ErrUnexpectedEOF
							return
						}
						readResultCh <- nil
					},
				}, true
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		go func() { _ = srv.ServeConn(ln) }()

		target, _ := protocol.ParseAddress("upload.test:443")
		dialOpts := DialOptions{
			ServerAddr:          ln.LocalAddr().String(),
			ServerPublicKey:     pub,
			UserID:              "win-u",
			UserPSK:             psk,
			MaxConnRecvWindow:   cliConnWin,
			MaxStreamRecvWindow: cliStreamWin,
			MaxCwndBytes:        int(cliConnWin),
			DisableKeepAlive:    true,
			DisablePortRotate:   true,
		}
		var earlyLen int
		if use0RTT {
			dialOpts.EarlyTarget = &target
			earlyLen = 256
			dialOpts.EarlyData = payload[:earlyLen]
		}
		cliSess, earlySt, err := DialSession(context.Background(), dialOpts)
		if err != nil {
			t.Fatal(err)
		}
		defer cliSess.Close()

		st := earlySt
		if st == nil {
			st, err = cliSess.OpenStream(target)
			if err != nil {
				t.Fatal(err)
			}
		}
		defer st.Close()

		_ = st.SetWriteDeadline(time.Now().Add(8 * time.Second))
		if _, err := st.Write(payload[earlyLen:]); err != nil {
			t.Fatalf("client write failed: %v", err)
		}
		if err := st.CloseWrite(); err != nil {
			t.Fatalf("client CloseWrite failed: %v", err)
		}

		select {
		case rerr := <-readResultCh:
			if rerr != nil {
				t.Fatalf("server read mismatch/error: %v", rerr)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for server to receive full heterogeneous upload")
		}
	}

	t.Run("Desktop24MB_to_Tiny128MB_8MiB", func(t *testing.T) {
		runPair(t, 24<<20, 18<<20, 6<<20, 4500<<10, 0, 8<<20, 500*time.Millisecond, false)
	})
	t.Run("Small4MB_to_1MB_0RTT_2MiB", func(t *testing.T) {
		runPair(t, 4<<20, 3<<20, 1<<20, 768<<10, 0, 2<<20, 300*time.Millisecond, true)
	})

	t.Run("OverWindowReliableFrameNeverAcked", func(t *testing.T) {
		priv, pub, _ := mcrypto.GenerateKeyPair()
		psk, _ := mcrypto.GeneratePSK()
		keys := mcrypto.SessionKeys{}
		_, _ = rand.Read(keys.C2SKey[:])
		_, _ = rand.Read(keys.C2SNonceBase[:])
		_, _ = rand.Read(keys.C2SMaskKey[:])
		_, _ = rand.Read(keys.S2CKey[:])
		_, _ = rand.Read(keys.S2CNonceBase[:])
		_, _ = rand.Read(keys.S2CMaskKey[:])
		_ = priv
		_ = psk
		masker, err := NewCIDMasker(pub, "")
		if err != nil {
			t.Fatal(err)
		}
		cliSendC, _ := NewPacketCipher(mcrypto.CipherAES256GCM, keys.C2SKey, keys.C2SNonceBase, keys.C2SMaskKey, masker, 77)
		srvRecvC, _ := NewPacketCipher(mcrypto.CipherAES256GCM, keys.C2SKey, keys.C2SNonceBase, keys.C2SMaskKey, masker, 77)
		srvSendC, _ := NewPacketCipher(mcrypto.CipherAES256GCM, keys.S2CKey, keys.S2CNonceBase, keys.S2CMaskKey, masker, 77)

		srvSess := newSession(77, "u", false, nil, netip.AddrPort{}, srvSendC, srvRecvC, SessionConfig{
			MaxConnRecvWindow:   1 << 20,
			MaxStreamRecvWindow: 512 << 10,
		})
		defer srvSess.Close()

		// 构造一个偏移远超 512KiB+64KiB 的超窗 StreamData 加密报文，发给 HandleRawPacketBatchItem
		plain := AppendStreamDataFrame(nil, StreamDataFrame{
			StreamID: 1,
			Offset:   900 << 10,
			Data:     bytes.Repeat([]byte("X"), 1024),
		})
		var salt [4]byte
		wire, err := cliSendC.SealPacket(nil, salt, 42, 0, plain, nil)
		if err != nil {
			t.Fatal(err)
		}
		var scratch [MaxPacketBufSize]byte
		var ackScratch [MaxAckRanges]AckRange
		_, err = srvSess.HandleRawPacketBatchItem(wire, netip.AddrPort{}, nil, scratch[:0], ackScratch[:0], time.Now().UnixNano())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if af, ok := srvSess.recvAck.BuildAckFrameInto(nil, MaxAckRanges, time.Now().UnixNano()); ok && af.LargestAcked == 42 {
			t.Fatalf("over-window dropped reliable packet pktNum=42 must NOT be acknowledged! got ack=%+v", af)
		}
	})
}

// TestPureDatagramFlowDoesNotExhaustCwnd 验证 W40 #2：
// 关闭保活与轮转、在 256KiB 较窄 cwnd 下连续发送 400 个 1KiB 原生 Datagram，
// Datagram 必须触发 ACK 并持续释放 inFlightBytes（同时保持 0 重传），队列与在途字节最终清零。
func TestPureDatagramFlowDoesNotExhaustCwnd(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	var received atomic.Int32
	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv,
		ServerPublicKey:  pub,
		Authenticator:    testAuth{"dg-u": psk},
		OnSessionAccept: func(_ string, _ *Session) (SessionHooks, bool) {
			return SessionHooks{
				OnDatagram: func(_ uint64, _ protocol.Address, _ []byte) {
					received.Add(1)
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(ln) }()

	cliSess, _, err := DialSession(context.Background(), DialOptions{
		ServerAddr:        ln.LocalAddr().String(),
		ServerPublicKey:   pub,
		UserID:            "dg-u",
		UserPSK:           psk,
		MaxCwndBytes:      256 << 10,
		DisableKeepAlive:  true,
		DisablePortRotate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliSess.Close()

	dg, err := cliSess.OpenDatagram()
	if err != nil {
		t.Fatal(err)
	}
	defer dg.Close()

	dst, _ := protocol.ParseAddress("127.0.0.1:53")
	pkt := make([]byte, 1024)
	for i := 0; i < 400; i++ {
		if err := dg.WritePacket(pkt, dst); err != nil {
			t.Fatal(err)
		}
		if i%16 == 0 {
			time.Sleep(time.Millisecond)
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cliSess.dgramTxLen.Load() == 0 && cliSess.sentTracker.InFlightBytes() == 0 && received.Load() >= 380 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("pure datagram flow stalled or leaked inFlight: sent=%d received=%d queue=%d inFlight=%d cwnd=%d",
		cliSess.statPktsSent.Load(), received.Load(), cliSess.dgramTxLen.Load(),
		cliSess.sentTracker.InFlightBytes(), cliSess.cc.CongestionWindow())
}

// TestStopSendingReorderedBeforeStreamOpen 验证 W40 #6：
// STOP_SENDING 因乱序早于 STREAM_OPEN 到达时由预建流保留停发状态，STREAM_OPEN 到达后立即继承写中止；
// 若 STREAM_OPEN 永不来则由孤儿流回收机制自动清理。
func TestStopSendingReorderedBeforeStreamOpen(t *testing.T) {
	sess := newSession(91, "u", false, nil, netip.AddrPort{}, nil, nil, SessionConfig{})
	defer sess.Close()

	addr, _ := protocol.ParseAddress("127.0.0.1:80")
	stop1 := AppendStreamStopSendingFrame(nil, StreamStopSendingFrame{StreamID: 1})
	open1, err := AppendStreamOpenFrame(nil, StreamOpenFrame{StreamID: 1, Target: addr, InitWindow: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixNano()
	if _, err := sess.dispatchFrames(stop1, now); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.dispatchFrames(open1, now); err != nil {
		t.Fatal(err)
	}
	st := sess.streams[1]
	if st == nil || !st.IsWriteAborted() {
		t.Fatalf("expected stream 1 to inherit write aborted state after reordered STOP_SENDING")
	}
	select {
	case <-st.WriteAborted():
	default:
		t.Fatalf("expected stream 1 WriteAborted() channel to be closed")
	}

	// 仅收到 STOP_SENDING 但永无 STREAM_OPEN 的孤儿流也必须能超时清理
	stop3 := AppendStreamStopSendingFrame(nil, StreamStopSendingFrame{StreamID: 3})
	if _, err := sess.dispatchFrames(stop3, now); err != nil {
		t.Fatal(err)
	}
	if sess.pendingOrphans.Load() != 1 {
		t.Fatalf("expected 1 pending orphan, got %d", sess.pendingOrphans.Load())
	}
	sess.reapOrphanStreams(now + int64(11*time.Second))
	if sess.pendingOrphans.Load() != 0 {
		t.Fatalf("orphan STOP_SENDING stream not reaped, pending=%d", sess.pendingOrphans.Load())
	}
}

// TestDatagramConnDynamicReadDeadline 验证 W40 #7：
// 阻塞中的 ReadFrom 必须被后续 SetReadDeadline 动态唤醒，且支持延长与清除期限后正常继续收包。
func TestDatagramConnDynamicReadDeadline(t *testing.T) {
	sess := newSession(92, "u", true, nil, netip.AddrPort{}, nil, nil, SessionConfig{})
	defer sess.Close()
	dg, err := sess.OpenDatagram()
	if err != nil {
		t.Fatal(err)
	}
	defer dg.Close()

	errCh := make(chan error, 1)
	go func() {
		_, _, rerr := dg.ReadFrom(make([]byte, 64))
		errCh <- rerr
	}()
	time.Sleep(25 * time.Millisecond)
	_ = dg.SetReadDeadline(time.Now().Add(20 * time.Millisecond))

	select {
	case rerr := <-errCh:
		var ne net.Error
		if !errors.As(rerr, &ne) || !ne.Timeout() {
			t.Fatalf("expected timeout error, got %v", rerr)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("blocked ReadFrom did not wake on dynamic SetReadDeadline")
	}

	// 清除读期限后可正常阻塞等到后续报文
	_ = dg.SetReadDeadline(time.Time{})
	go func() {
		time.Sleep(30 * time.Millisecond)
		addr, _ := protocol.ParseAddress("8.8.8.8:53")
		dg.pushRecv(addr, []byte("pong"))
	}()
	buf := make([]byte, 64)
	n, _, err := dg.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("ReadFrom after clearing deadline failed: n=%d err=%v", n, err)
	}
}

// TestDatagramExactMTUEnforcement 验证 W40 #11：
// 无论短 IP 还是长域名目标，SendDatagram 与 packDatagrams 使用同一精确帧长校验，严格不超过协商 MTU。
func TestDatagramExactMTUEnforcement(t *testing.T) {
	sess := newSession(93, "u", true, nil, netip.AddrPort{}, nil, nil, SessionConfig{MTU: DefaultMTU})
	defer sess.Close()

	for _, host := range []string{
		"this-is-a-long-subdomain.example.com:443",
		strings.Repeat("a", 200) + ".example.com:53",
		"1.1.1.1:53",
	} {
		dst, err := protocol.ParseAddress(host)
		if err != nil {
			t.Fatal(err)
		}
		headerOnly, err := DatagramFrameLen(1, dst, 0)
		if err != nil {
			t.Fatal(err)
		}
		// 试探最大合法负载长度（考虑 dataLen varint 从 1B 变 2B）
		maxPayload := DefaultMTU - DataPacketOverhead - headerOnly - 1
		for {
			fl, err := DatagramFrameLen(1, dst, maxPayload+1)
			if err == nil && fl <= DefaultMTU-DataPacketOverhead {
				maxPayload++
				continue
			}
			break
		}
		// 刚好精确等于 MTU 的负载必须允许发送且拼包后 wireSize == DefaultMTU
		if err := sess.SendDatagram(1, dst, make([]byte, maxPayload)); err != nil {
			t.Fatalf("host=%s maxPayload=%d should fit MTU %d, got err=%v", host, maxPayload, DefaultMTU, err)
		}
		packed := sess.packDatagrams(nil, DefaultMTU-DataPacketOverhead-64) // 故意给更紧的带 pad 预算，测试首包极限放行但绝不超硬 MTU
		wireSize := len(packed) + DataPacketOverhead
		if wireSize == DataPacketOverhead || wireSize > DefaultMTU {
			t.Fatalf("host=%s wireSize=%d out of bounds (MTU=%d)", host, wireSize, DefaultMTU)
		}
		// 多 1 字节必须返回 ErrDatagramTooLarge
		if err := sess.SendDatagram(1, dst, make([]byte, maxPayload+1)); !errors.Is(err, ErrDatagramTooLarge) {
			t.Fatalf("host=%s payload=%d expected ErrDatagramTooLarge, got %v", host, maxPayload+1, err)
		}
	}
}

// TestPackStreamsConcurrentWriteNoLostWakeup 验证 W40 静态风险 #2：
// 高并发交替小块 Write 与 sendLoop 摘队，确保锁内复核无丢失唤醒、全量数据完整送达。
func TestPackStreamsConcurrentWriteNoLostWakeup(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	const rounds = 400
	srvDone := make(chan int, 1)
	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv,
		ServerPublicKey:  pub,
		Authenticator:    testAuth{"wake-u": psk},
		OnSessionAccept: func(_ string, _ *Session) (SessionHooks, bool) {
			return SessionHooks{
				OnNewStream: func(st *Stream) {
					defer st.Close()
					data, _ := io.ReadAll(st)
					srvDone <- len(data)
				},
			}, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeConn(ln) }()

	cliSess, _, err := DialSession(context.Background(), DialOptions{
		ServerAddr:        ln.LocalAddr().String(),
		ServerPublicKey:   pub,
		UserID:            "wake-u",
		UserPSK:           psk,
		DisableKeepAlive:  true,
		DisablePortRotate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliSess.Close()

	target, _ := protocol.ParseAddress("wake.test:80")
	st, err := cliSess.OpenStream(target)
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte("W"), 37)
	for i := 0; i < rounds; i++ {
		if _, err := st.Write(msg); err != nil {
			t.Fatalf("round %d write failed: %v", i, err)
		}
		if i%17 == 0 {
			runtime.Gosched()
		}
	}
	_ = st.CloseWrite()

	select {
	case got := <-srvDone:
		if got != rounds*len(msg) {
			t.Fatalf("received %d bytes, want %d", got, rounds*len(msg))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lost wakeup detected: server timed out waiting for stream data")
	}
}
