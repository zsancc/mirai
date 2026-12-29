package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/server"
)

type recoveryKeys struct {
	priv, pub, psk []byte
}

func newRecoveryKeys(t *testing.T) recoveryKeys {
	t.Helper()
	priv, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := mcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	return recoveryKeys{priv, pub, psk}
}

func (k recoveryKeys) server(t *testing.T) *server.Server {
	t.Helper()
	s, err := server.New(server.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(k.priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(k.pub),
		Users:         []server.UserConfig{{ID: "test", PSK: mcrypto.EncodeKeyHex(k.psk)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func (k recoveryKeys) clientConfig(serverAddr, mode string) Config {
	return Config{
		ServerAddr: serverAddr, Transport: mode, UserID: "test",
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(k.pub), UserPSKHex: mcrypto.EncodeKeyHex(k.psk),
		HandshakeTimeout: 400 * time.Millisecond,
	}
}

func startTCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDPAddrPort(buf[:n], a)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr)
}

func echoOnce(t *testing.T, c net.Conn, msg string, timeout time.Duration) error {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte(msg)); err != nil {
		return err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if !bytes.Equal(buf, []byte(msg)) {
		return errors.New("echo mismatch")
	}
	return nil
}

func packetEcho(pc net.PacketConn, dst net.Addr, timeout time.Duration) error {
	if _, err := pc.WriteTo([]byte("ping"), dst); err != nil {
		return err
	}
	_ = pc.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 64)
	_, _, err := pc.ReadFrom(buf)
	return err
}

// 服务端丢失会话后，即使没有任何新请求，旧会话上的长连接和持续写入的数据报
// （Mihomo 每次写入都会把读期限续到 60s）也必须很快报错，让调用方重连，而不是卡到 2*IdleTimeout。
func TestUDPRecoveryReleasesStuckFlows(t *testing.T) {
	for _, mode := range []string{TransportAuto, TransportUDP} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			keys := newRecoveryKeys(t)
			before := keys.server(t)
			udp, tcp := listenSamePort(t, before)
			addr := udp[0].LocalAddr().String()
			defer tcp.Close()
			go func() { _ = keys.server(t).Serve(tcp) }()
			tcpEcho, udpEcho := startTCPEcho(t), startUDPEcho(t)

			c, err := New(keys.clientConfig(addr, mode))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stream, err := c.DialContext(ctx, tcpEcho)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			if err := echoOnce(t, stream, "warm", 2*time.Second); err != nil {
				t.Fatal(err)
			}
			pc, err := c.DialPacket(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			if err := packetEcho(pc, udpEcho, 2*time.Second); err != nil {
				t.Fatal(err)
			}
			old := c.udpMgr.currentSession()
			if old == nil {
				t.Fatal("expected a warm UDP session")
			}

			// 服务端 UDP 重启：旧会话被遗忘，新会话可建。
			for _, u := range udp {
				_ = u.Close()
			}
			_ = before.Close()
			if _, err := keys.server(t).ServeUDPAddr(addr); err != nil {
				t.Fatal(err)
			}
			faultAt := time.Now()

			// 持续数据报：每 200ms 写一次并续期读期限，读循环出错即视为已释放。
			dgramErr := make(chan time.Duration, 1)
			go func() {
				buf := make([]byte, 64)
				for {
					_ = pc.SetReadDeadline(time.Now().Add(60 * time.Second))
					if _, _, err := pc.ReadFrom(buf); err != nil {
						dgramErr <- time.Since(faultAt)
						return
					}
				}
			}()
			stopWrites := make(chan struct{})
			defer close(stopWrites)
			go func() {
				tk := time.NewTicker(200 * time.Millisecond)
				defer tk.Stop()
				for {
					select {
					case <-stopWrites:
						return
					case <-tk.C:
						if _, err := pc.WriteTo([]byte("x"), udpEcho); err != nil {
							return
						}
						_ = pc.SetReadDeadline(time.Now().Add(60 * time.Second))
					}
				}
			}()

			// 长连接上发一次请求，应在失联确认后很快报错（不能等到 10s 期限）。
			_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := stream.Write([]byte("lost")); err != nil {
				t.Fatalf("write before detection should be accepted: %v", err)
			}
			buf := make([]byte, 4)
			_, err = io.ReadFull(stream, buf)
			streamAfter := time.Since(faultAt)
			var ne net.Error
			if err == nil || (errors.As(err, &ne) && ne.Timeout()) || streamAfter > 8*time.Second {
				t.Fatalf("stuck stream not released: err=%v after=%v", err, streamAfter)
			}
			select {
			case d := <-dgramErr:
				if d > 8*time.Second {
					t.Fatalf("datagram flow released too late: %v", d)
				}
			case <-time.After(8 * time.Second):
				t.Fatal("datagram flow still bound to the dead session")
			}
			if !old.IsClosed() {
				t.Fatal("dead session should be closed once a replacement proves the server reachable")
			}

			// 调用方重连后应落到新会话。
			stream2, err := c.DialContext(ctx, tcpEcho)
			if err != nil {
				t.Fatal(err)
			}
			defer stream2.Close()
			if err := echoOnce(t, stream2, "again", 2*time.Second); err != nil {
				t.Fatal(err)
			}
			pc2, err := c.DialPacket(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer pc2.Close()
			if err := packetEcho(pc2, udpEcho, 2*time.Second); err != nil {
				t.Fatal(err)
			}
			if cur := c.udpMgr.currentSession(); cur == nil || cur == old {
				t.Fatal("expected a replacement session")
			}
			t.Logf("stream released after %v", streamAfter)
		})
	}
}

// lossyRelay 在客户端与服务端之间转发 UDP，可整体丢弃两个方向的报文。
type lossyRelay struct {
	ln   *net.UDPConn
	dst  *net.UDPAddr
	drop atomic.Bool
	mu   sync.Mutex
	ups  map[netip.AddrPort]*net.UDPConn
}

func newLossyRelay(t *testing.T, dst string) *lossyRelay {
	t.Helper()
	ua, err := net.ResolveUDPAddr("udp4", dst)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &lossyRelay{ln: ln, dst: ua, ups: map[netip.AddrPort]*net.UDPConn{}}
	t.Cleanup(func() {
		_ = ln.Close()
		r.mu.Lock()
		for _, u := range r.ups {
			_ = u.Close()
		}
		r.mu.Unlock()
	})
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := ln.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if r.drop.Load() {
				continue
			}
			r.mu.Lock()
			up := r.ups[from]
			if up == nil {
				up, err = net.DialUDP("udp4", nil, ua)
				if err != nil {
					r.mu.Unlock()
					continue
				}
				r.ups[from] = up
				go func(up *net.UDPConn, client netip.AddrPort) {
					b := make([]byte, 65535)
					for {
						n, err := up.Read(b)
						if err != nil {
							return
						}
						if !r.drop.Load() {
							_, _ = ln.WriteToUDPAddrPort(b[:n], client)
						}
					}
				}(up, from)
			}
			r.mu.Unlock()
			_, _ = up.Write(buf[:n])
		}
	}()
	return r
}

// blockingDialer 中断期间新建 TCP 连接一直等到期限（模拟 SYN 无应答）。
type blockingDialer struct{ blocked atomic.Bool }

func (d *blockingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	for d.blocked.Load() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, address)
}

// 整个网络中断（UDP 与 TCP 都不通）时拿不到服务端可达的证明，旧会话必须保留；
// 网络恢复后原有长连接应继续可用。
func TestUDPFullOutageKeepsSession(t *testing.T) {
	keys := newRecoveryKeys(t)
	srv := keys.server(t)
	udp, tcp := listenSamePort(t, srv)
	defer tcp.Close()
	go func() { _ = keys.server(t).Serve(tcp) }()
	relay := newLossyRelay(t, udp[0].LocalAddr().String())
	tcpEcho := startTCPEcho(t)

	dialer := &blockingDialer{}
	cfg := keys.clientConfig(tcp.Addr().String(), TransportAuto)
	cfg.UDPServerAddr = relay.ln.LocalAddr().String()
	cfg.Dialer = dialer
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := c.DialContext(ctx, tcpEcho)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := echoOnce(t, stream, "warm", 2*time.Second); err != nil {
		t.Fatal(err)
	}
	old := c.udpMgr.currentSession()
	if old == nil {
		t.Fatal("expected a warm UDP session")
	}

	relay.drop.Store(true)
	dialer.blocked.Store(true)
	if _, err := stream.Write([]byte("held")); err != nil {
		t.Fatal(err)
	}
	// 覆盖失联确认、后台 UDP 重建失败、TCP 探测失败与至少一次退避重试。
	time.Sleep(9 * time.Second)
	if old.IsClosed() {
		t.Fatal("session closed during a full outage without proof that the server is reachable")
	}
	relay.drop.Store(false)
	dialer.blocked.Store(false)

	_ = stream.SetReadDeadline(time.Now().Add(6 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != "held" {
		t.Fatalf("stream did not survive the outage: %q %v", buf, err)
	}
	if old.IsClosed() {
		t.Fatal("recovered session must stay open")
	}
}
