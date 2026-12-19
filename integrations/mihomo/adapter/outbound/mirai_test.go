package outbound_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	miraiserver "github.com/zsancc/mirai/pkg/server"
)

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
