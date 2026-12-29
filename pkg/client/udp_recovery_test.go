package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/server"
)

// 模拟服务重启后同一地址不再识别旧会话。用带期限的 HTTP HEAD 检查代理能否恢复。
func TestUDPRecoveryAfterSilentPeerLoss(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		udpDown    bool
	}{
		{"restart", TransportAuto, false},
		{"udp-only", TransportUDP, false},
		{"tcp-only-path", TransportAuto, true},
		{"packet-first", TransportAuto, false},
		{"rotation-due", TransportAuto, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			priv, pub, err := mcrypto.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			psk, err := mcrypto.GeneratePSK()
			if err != nil {
				t.Fatal(err)
			}
			newServer := func() *server.Server {
				t.Helper()
				s, err := server.New(server.Config{
					PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
					PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
					Users:         []server.UserConfig{{ID: "test", PSK: mcrypto.EncodeKeyHex(psk)}},
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			}
			before := newServer()
			udp, tcp := listenSamePort(t, before)
			addr := udp[0].LocalAddr().String()
			defer tcp.Close()
			after := newServer()
			go func() { _ = after.Serve(tcp) }()
			cfg := Config{
				ServerAddr: addr, Transport: tc.mode, UserID: "test",
				ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub), UserPSKHex: mcrypto.EncodeKeyHex(psk),
				HandshakeTimeout: 400 * time.Millisecond,
			}
			if tc.name == "rotation-due" {
				// 缩小字节阈值，让主动轮转和有发无收同时满足触发条件。
				cfg.UDPRotateBytesMin, cfg.UDPRotateBytesMax = 1, 1
			}
			var received atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer origin.Close()
			newProxy := func(cb func(UDPDialEvent)) *Client {
				t.Helper()
				opts := cfg
				opts.OnUDPDial = cb
				c, err := New(opts)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				return c
			}
			probe := func(c *Client, timeout time.Duration) error {
				tr := &http.Transport{
					DisableKeepAlives: true,
					DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
						return c.DialContext(ctx, addr)
					},
				}
				h := http.Client{Transport: tr, Timeout: timeout}
				resp, err := h.Head(origin.URL)
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusNoContent {
					return errors.New("unexpected status")
				}
				return nil
			}
			var events atomic.Int32
			warm := newProxy(func(event UDPDialEvent) {
				events.Add(1)
				if !event.AfterSilence || event.Canceled || event.Fallback != tc.udpDown || event.Connected == tc.udpDown {
					t.Errorf("unexpected recovery event: %+v", event)
				}
			})
			if err := probe(warm, time.Second); err != nil {
				t.Fatal(err)
			}
			old := warm.udpMgr.currentSession()
			if old == nil {
				t.Fatal("expected a warm UDP session")
			}
			// 先关闭监听口，阻止关闭帧到达客户端。
			if err := udp[0].Close(); err != nil {
				t.Fatal(err)
			}
			if err := before.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
			if tc.udpDown {
				sink, err := net.ListenPacket("udp4", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer sink.Close()
			} else if _, err := after.ServeUDPAddr(addr); err != nil {
				t.Fatal(err)
			}
			// 失联确认并证明服务端可达后，旧会话被关闭：卡在旧会话上的请求应很快报错，而不是等到超时。
			if err := probe(warm, 4*time.Second); err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected the interrupted request to fail fast without replay, got %v", err)
			}
			_, _, _, _, migrations, _, _, _ := old.Stats()
			if migrations == 0 {
				t.Fatal("did not exercise port migration")
			}
			fresh := newProxy(nil)
			if err := probe(fresh, 2*time.Second); err != nil {
				t.Fatalf("fresh client failed: %v", err)
			}
			t.Logf("fresh request passed, old closed=%t migrations=%d", old.IsClosed(), migrations)
			if tc.name == "packet-first" {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				errs := make(chan error, 8)
				for range cap(errs) {
					go func() {
						pc, err := warm.DialPacket(ctx)
						if err == nil {
							err = pc.Close()
						}
						errs <- err
					}()
				}
				for range cap(errs) {
					if err := <-errs; err != nil {
						t.Fatal(err)
					}
				}
				if warm.udpMgr.currentSession() == old {
					t.Fatal("concurrent datagrams reused a dead session")
				}
			}
			if err := probe(warm, 2*time.Second); err != nil {
				t.Fatalf("new request through existing client failed: %v", err)
			}
			if warm.udpMgr.currentSession() == old || warm.udpMgr.isUDPBlocked() != tc.udpDown {
				t.Fatal("unexpected session reuse or fallback")
			}
			if received.Load() != 3 {
				t.Fatalf("origin received %d requests, want exactly 3", received.Load())
			}
			if events.Load() != 1 || !old.IsClosed() {
				t.Fatalf("expected one recovery that closes the dead session, got events=%d closed=%t", events.Load(), old.IsClosed())
			}
			if err := warm.Close(); err != nil {
				t.Fatalf("Close failed: %v", err)
			}
		})
	}
}

// listenSamePort 让 UDP 与 TCP 监听同一端口号。Windows 会把成段端口保留给 TCP，
// 且 UDP 临时端口按顺序分配，先取 UDP 端口可能连续落入 TCP 保留段；
// 因此先由系统分配 TCP 端口（自动避开 TCP 保留段），再在同一端口号上监听 UDP。
func listenSamePort(t *testing.T, s *server.Server) ([]*net.UDPConn, net.Listener) {
	t.Helper()
	var tried []string
	for range 50 {
		tcp, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udp, err := s.ServeUDPAddr(tcp.Addr().String())
		if err == nil {
			return udp, tcp
		}
		tried = append(tried, err.Error())
		_ = tcp.Close()
	}
	t.Fatalf("no port available for both UDP and TCP: %v", tried)
	return nil, nil
}
