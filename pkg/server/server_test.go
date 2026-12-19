package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/obfs"
	"github.com/zsancc/mirai/pkg/protocol"
)

func startEchoTCP(t *testing.T) (addr string, cleanup func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestServerMultiUserAccountingHotReloadKickAndLimits(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()
	target, _ := protocol.ParseAddress(echoAddr)

	priv, pub, _ := mcrypto.GenerateKeyPair()
	pskA, _ := mcrypto.GeneratePSK()
	pskB, _ := mcrypto.GeneratePSK()

	srv, err := New(Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		Users: []UserConfig{
			{ID: "dev-A", PSK: mcrypto.EncodeKeyHex(pskA), MaxConns: 1},
			{ID: "dev-B", PSK: mcrypto.EncodeKeyHex(pskB)},
		},
		HandshakeTimeout: 300 * time.Millisecond,
		DrainConfig: &obfs.DrainConfig{
			MinTimeout:   60 * time.Millisecond,
			MaxTimeout:   80 * time.Millisecond,
			MaxReadBytes: 128,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	dial := func(uid string, psk []byte) (*protocol.StreamConn, error) {
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		sc, err := protocol.ClientHandshake(raw, protocol.ClientHandshakeOptions{
			ServerPublicKey: pub,
			UserID:          uid,
			UserPSK:         psk,
			Mode:            protocol.ModeTCP,
			TargetAddr:      target,
		})
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		return sc, nil
	}

	connA, err := dial("dev-A", pskA)
	if err != nil {
		t.Fatalf("dev-A dial failed: %v", err)
	}
	defer connA.Close()

	connB, err := dial("dev-B", pskB)
	if err != nil {
		t.Fatalf("dev-B dial failed: %v", err)
	}
	defer connB.Close()

	connA2, err := dial("dev-A", pskA)
	if err == nil {
		_ = connA2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var b [16]byte
		if _, rerr := connA2.Read(b[:]); rerr == nil {
			t.Fatal("dev-A second concurrent conn should have been rejected by MaxConns=1")
		}
		_ = connA2.Close()
	}

	msgA := bytes.Repeat([]byte("A"), 10000)
	msgB := bytes.Repeat([]byte("B"), 20000)
	if _, err := connA.Write(msgA); err != nil {
		t.Fatal(err)
	}
	bufA := make([]byte, len(msgA))
	if _, err := io.ReadFull(connA, bufA); err != nil {
		t.Fatal(err)
	}
	if _, err := connB.Write(msgB); err != nil {
		t.Fatal(err)
	}
	bufB := make([]byte, len(msgB))
	if _, err := io.ReadFull(connB, bufB); err != nil {
		t.Fatal(err)
	}

	admin := NewAdminHandler(srv.UserManager(), "secret-token")

	recUnauth := httptest.NewRecorder()
	admin.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recUnauth.Code)
	}

	reqStats := httptest.NewRequest(http.MethodGet, "/stats?reset=1", nil)
	reqStats.Header.Set("Authorization", "Bearer secret-token")
	recStats := httptest.NewRecorder()
	admin.ServeHTTP(recStats, reqStats)
	if recStats.Code != http.StatusOK {
		t.Fatalf("stats status=%d", recStats.Code)
	}
	var statsResp struct {
		Users []UserStat `json:"users"`
	}
	if err := json.Unmarshal(recStats.Body.Bytes(), &statsResp); err != nil {
		t.Fatal(err)
	}
	if len(statsResp.Users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(statsResp.Users))
	}
	if statsResp.Users[0].ID != "dev-A" || statsResp.Users[0].UploadBytes != 10000 || statsResp.Users[0].DownloadBytes != 10000 {
		t.Fatalf("unexpected dev-A stats: %+v", statsResp.Users[0])
	}
	if statsResp.Users[1].ID != "dev-B" || statsResp.Users[1].UploadBytes != 20000 || statsResp.Users[1].DownloadBytes != 20000 {
		t.Fatalf("unexpected dev-B stats: %+v", statsResp.Users[1])
	}

	reqStats2 := httptest.NewRequest(http.MethodGet, "/stats", nil)
	reqStats2.Header.Set("Authorization", "Bearer secret-token")
	recStats2 := httptest.NewRecorder()
	admin.ServeHTTP(recStats2, reqStats2)
	var statsResp2 struct {
		Users []UserStat `json:"users"`
	}
	_ = json.Unmarshal(recStats2.Body.Bytes(), &statsResp2)
	if statsResp2.Users[0].UploadBytes != 0 || statsResp2.Users[1].DownloadBytes != 0 {
		t.Fatalf("stats should be reset to 0, got %+v", statsResp2.Users)
	}

	reqDel := httptest.NewRequest(http.MethodDelete, "/users/dev-A", nil)
	reqDel.Header.Set("Authorization", "Bearer secret-token")
	recDel := httptest.NewRecorder()
	admin.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("delete user status=%d", recDel.Code)
	}

	_ = connA.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var tmp [8]byte
	if _, err := connA.Read(tmp[:]); err == nil {
		t.Fatal("dev-A connection should be closed immediately after kick")
	}

	if _, err := connB.Write([]byte("still-alive")); err != nil {
		t.Fatalf("dev-B write after dev-A kick failed: %v", err)
	}
	alive := make([]byte, 11)
	if _, err := io.ReadFull(connB, alive); err != nil || string(alive) != "still-alive" {
		t.Fatalf("dev-B read after dev-A kick failed: %v %q", err, string(alive))
	}

	probe, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, _ = probe.Write([]byte("GET / HTTP/1.1\r\nHost: probe.example.test\r\nUser-Agent: Probe/1.0\r\nAccept: */*\r\n\r\n"))
	var pbuf [16]byte
	_, _ = probe.Read(pbuf[:])
	elapsed := time.Since(start)
	_ = probe.Close()
	if elapsed < 50*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("active probe drain duration unexpected (%v); want 60ms~300ms", elapsed)
	}
}

func TestServerUDPOverTCPForwarding(t *testing.T) {
	udpEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteTo(buf[:n], addr)
		}
	}()

	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	srv, err := New(Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		Users:         []UserConfig{{ID: "udp-user", PSK: mcrypto.EncodeKeyHex(psk)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	stream, err := protocol.ClientHandshake(raw, protocol.ClientHandshakeOptions{
		ServerPublicKey: pub,
		UserID:          "udp-user",
		UserPSK:         psk,
		Mode:            protocol.ModeUDP,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	tun := protocol.NewUDPTunnelConn(stream)
	dst, _ := protocol.ParseAddress(udpEcho.LocalAddr().String())
	payload := []byte("hello-udp-over-mirai-tcp")
	if err := tun.WritePacket(payload, dst); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 1024)
	n, _, err := tun.ReadPacket(reply)
	if err != nil {
		t.Fatal(err)
	}
	if string(reply[:n]) != string(payload) {
		t.Fatalf("udp echo mismatch: got %q", string(reply[:n]))
	}
}

func TestCongestionControlResolveAndRateLimiterFastPath(t *testing.T) {
	if got := ResolveCongestionControl("off"); got != "" {
		t.Fatalf("off mode should resolve empty, got %q", got)
	}
	if got := ResolveCongestionControl("default"); got != "" {
		t.Fatalf("default mode should resolve empty, got %q", got)
	}
	_ = ResolveCongestionControl("auto")

	// 验证不限速快路径（enabled == false）零分配零阻塞
	rl := NewRateLimiter(0)
	done := make(chan struct{})
	defer close(done)
	allocs := testing.AllocsPerRun(500, func() {
		rl.Wait(32*1024, done)
	})
	if allocs > 0 {
		t.Fatalf("unlimited RateLimiter.Wait must be zero-alloc, got %.2f", allocs)
	}

	// 动态开启限速（1 MB/s）：消费 512KB（超过 256KB 突发容量）应至少休眠 ~200ms
	rl.SetRate(1024 * 1024)
	t0 := time.Now()
	rl.Wait(512*1024, done)
	if d := time.Since(t0); d < 180*time.Millisecond {
		t.Fatalf("rate limiter should sleep ~250ms, slept only %v", d)
	}

	// 验证非阻塞 ReserveDelay 返回延迟而不阻塞调用协程
	rl2 := NewRateLimiter(1024 * 1024)
	t1 := time.Now()
	delay := rl2.ReserveDelay(512 * 1024)
	callCost := time.Since(t1)
	if callCost > 20*time.Millisecond || delay < 150*time.Millisecond {
		t.Fatalf("ReserveDelay unexpected: callCost=%v delay=%v", callCost, delay)
	}
}

// TestServerDatagramMuxFlowCapAndNonBlockingDNS 验证 P0-3：
// 1. 单会话 Datagram flow 严格限制在 maxDatagramFlowsPerSession (256) 以内防 FD 耗尽；
// 2. 域名 Datagram 走异步解析，Forward() 调用本身在毫秒内返回绝不阻塞收包主循环。
func TestServerDatagramMuxFlowCapAndNonBlockingDNS(t *testing.T) {
	mux := newServerDatagramMux(nil)
	defer mux.CloseAll()

	// 1. 连续打入 300 个不同 flowID 的 IPv4 数据报，验证 flows 被严格钳位在 <= 256
	ipDst := protocol.Address{
		Type: protocol.AddrIPv4,
		Host: "127.0.0.1",
		IP:   net.IPv4(127, 0, 0, 1).To4(),
		Port: 9,
	}
	for i := uint64(1); i <= 300; i++ {
		mux.Forward(i, ipDst, []byte("x"))
	}
	mux.mu.Lock()
	gotFlows := len(mux.flows)
	mux.mu.Unlock()
	if gotFlows > maxDatagramFlowsPerSession {
		t.Fatalf("datagram flow count exceeded cap: got=%d cap=%d", gotFlows, maxDatagramFlowsPerSession)
	}

	// 2. 向不可解析的域名目标投递 Datagram：Forward 必须立即返回（<20ms），绝不同步卡住收包循环
	domDst := protocol.Address{
		Type: protocol.AddrDomain,
		Host: "nonexistent.invalid",
		Port: 53,
	}
	t0 := time.Now()
	mux.Forward(999, domDst, []byte("dns-probe"))
	if d := time.Since(t0); d > 50*time.Millisecond {
		t.Fatalf("domain datagram Forward blocked caller for %v", d)
	}
}
