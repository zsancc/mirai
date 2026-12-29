package outbound_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	miraiserver "github.com/zsancc/mirai/pkg/server"
)

// 只中断 UDP，保留同一台服务端的 TCP，并通过真实的 Mihomo 测速接口验证恢复。
func TestMihomoMiraiDualStackEndToEndAfterUDPOutage(t *testing.T) {
	priv, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := mcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := miraiserver.New(miraiserver.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv), PublicKeyHex: mcrypto.EncodeKeyHex(pub),
		Users: []miraiserver.UserConfig{{ID: "test", PSK: mcrypto.EncodeKeyHex(psk)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() { _ = srv.Serve(tcp) }()
	udp, err := srv.ServeUDPAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	var proxies []C.Proxy
	for i, mode := range []string{"auto", "auto", "auto", "auto", "tcp"} {
		p, err := adapter.ParseProxy(map[string]any{
			"name": fmt.Sprintf("test-%d", i), "type": "mirai", "server": "127.0.0.1",
			"port": tcp.Addr().(*net.TCPAddr).Port, "udp-port": udp[0].LocalAddr().(*net.UDPAddr).Port,
			"transport": mode, "public-key": mcrypto.EncodeKeyHex(pub), "user-id": "test",
			"psk": mcrypto.EncodeKeyHex(psk),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		proxies = append(proxies, p)
	}
	check := func(phase string, expectTimeout bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		results := make(chan error, len(proxies))
		for i, p := range proxies {
			go func() {
				delay, err := p.URLTest(ctx, origin.URL, nil)
				if expectTimeout && i < 4 {
					if !errors.Is(err, context.DeadlineExceeded) {
						results <- fmt.Errorf("%s: expected timeout for %d, got %v", phase, i, err)
						return
					}
				} else if err != nil || delay == 0 {
					results <- fmt.Errorf("%s: proxy %d delay=%d err=%v", phase, i, delay, err)
					return
				}
				results <- nil
			}()
		}
		for range proxies {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
		if t.Failed() {
			t.FailNow()
		}
		t.Logf("%s: all four auto adapters and the TCP control matched expectations", phase)
	}
	check("warm", false)
	addr := udp[0].LocalAddr().String()
	if err := udp[0].Close(); err != nil {
		t.Fatal(err)
	}
	sink, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	check("UDP outage", true)
	check("TCP fallback", false)
}

func TestMihomoMiraiDualStackEndToEnd(t *testing.T) {
	// 1. 启动本地 TCP 回显靶机与 UDP 回显靶机
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEchoLn.Close()
	go func() {
		for {
			c, err := tcpEchoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(append([]byte("ECHO:"), buf[:n]...), from)
		}
	}()

	// 2. 启动真实 mirai-server 双栈（TCP + UDP 同时监听）
	priv, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := mcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := miraiserver.New(miraiserver.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		UDPCCMode:     "mirai",
		Users: []miraiserver.UserConfig{
			{ID: "mihomo-test", PSK: mcrypto.EncodeKeyHex(psk)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	tcpSrvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(tcpSrvLn) }()

	udpSrvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeUDP(udpSrvConn) }()

	tcpPort := tcpSrvLn.Addr().(*net.TCPAddr).Port
	udpPort := udpSrvConn.LocalAddr().(*net.UDPAddr).Port

	// 分配一个无监听黑洞端口模拟 UDP 被封
	blackhole, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	blackholePort := blackhole.LocalAddr().(*net.UDPAddr).Port
	_ = blackhole.Close()

	tcpTargetAP := tcpEchoLn.Addr().(*net.TCPAddr).AddrPort()
	udpTargetAP := udpEcho.LocalAddr().(*net.UDPAddr).AddrPort()

	cases := []struct {
		name      string
		transport string
		udpPort   int
	}{
		{"Auto_UDP_First", "auto", udpPort},
		{"UDP_Only", "udp", udpPort},
		{"TCP_Only", "tcp", udpPort},
		{"Auto_Fallback_TCP", "auto", blackholePort},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mapping := map[string]any{
				"name":                     "mirai-" + tc.name,
				"type":                     "mirai",
				"server":                   "127.0.0.1",
				"port":                     tcpPort,
				"udp-port":                 tc.udpPort,
				"transport":                tc.transport,
				"public-key":               mcrypto.EncodeKeyHex(pub),
				"user-id":                  "mihomo-test",
				"psk":                      mcrypto.EncodeKeyHex(psk),
				"udp":                      true,
				"udp-cc":                   "mirai",
				"udp-keepalive-min-sec":    15,
				"udp-keepalive-max-sec":    20,
				"udp-blackhole-timeout-ms": 1200,
				"handshake-timeout":        2,
			}
			proxy, err := adapter.ParseProxy(mapping)
			if err != nil {
				t.Fatalf("ParseProxy failed: %v", err)
			}
			defer proxy.Close()

			if proxy.Type() != C.Mirai || proxy.Type().String() != "Mirai" {
				t.Fatalf("unexpected proxy type: %v", proxy.Type())
			}
			if !proxy.SupportUDP() || !proxy.SupportUOT() {
				t.Fatalf("expected SupportUDP & SupportUOT = true")
			}

			// A. 端到端 TCP 代理转发
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			mdTCP := &C.Metadata{
				NetWork: C.TCP,
				DstIP:   tcpTargetAP.Addr(),
				DstPort: tcpTargetAP.Port(),
			}
			conn, err := proxy.DialContext(ctx, mdTCP)
			if err != nil {
				t.Fatalf("DialContext TCP failed: %v", err)
			}
			payload := []byte("hello-mihomo-mirai-tcp-" + tc.name)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("TCP write failed: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("TCP read failed: %v", err)
			}
			if string(got) != string(payload) {
				t.Fatalf("TCP echo mismatch: got %q want %q", got, payload)
			}
			_ = conn.Close()

			// B. 端到端 UDP 代理转发（UDP/Auto 走原生 Datagram，TCP/回落走 UDP-over-TCP）
			mdUDP := &C.Metadata{
				NetWork: C.UDP,
				DstIP:   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
				DstPort: udpTargetAP.Port(),
			}
			pc, err := proxy.ListenPacketContext(ctx, mdUDP)
			if err != nil {
				t.Fatalf("ListenPacketContext UDP failed: %v", err)
			}
			defer pc.Close()
			msg := []byte("hello-mihomo-mirai-udp-" + tc.name)
			dstAddr := net.UDPAddrFromAddrPort(udpTargetAP)
			if _, err := pc.WriteTo(msg, dstAddr); err != nil {
				t.Fatalf("UDP WriteTo failed: %v", err)
			}
			_ = pc.SetReadDeadline(time.Now().Add(4 * time.Second))
			rbuf := make([]byte, 2048)
			n, _, err := pc.ReadFrom(rbuf)
			if err != nil {
				t.Fatalf("UDP ReadFrom failed: %v", err)
			}
			wantUDP := "ECHO:" + string(msg)
			if string(rbuf[:n]) != wantUDP {
				t.Fatalf("UDP echo mismatch: got %q want %q", rbuf[:n], wantUDP)
			}
		})
	}
}
