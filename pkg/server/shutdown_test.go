package server_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/zsancc/mirai/pkg/client"
	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/server"
)

func silentUpstream(t *testing.T, transport string, pool bool) (*server.Server, *client.Client, net.Conn, *net.TCPConn) {
	t.Helper()
	priv, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := mcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	key := mcrypto.EncodeKeyHex(psk)
	srv, err := server.New(server.Config{PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		UDPMaxConnWindowMB: 2, Users: []server.UserConfig{{ID: "shutdown", PSK: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	cfg := client.Config{ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub), UserID: "shutdown", UserPSKHex: key,
		Transport: transport, EnableIdlePool: pool, UDPMaxConnWindowMB: 2}
	if transport == client.TransportTCP {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		cfg.ServerAddr = ln.Addr().String()
		go srv.Serve(ln)
	} else {
		conns, err := srv.ServeUDPAddr("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cfg.UDPServerAddr = conns[0].LocalAddr().String()
	}
	cli, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := cli.DialContext(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err = c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	ln.SetDeadline(time.Now().Add(3 * time.Second))
	peer, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	return srv, cli, c, peer
}

func requireShutdown(t *testing.T, srv *server.Server) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("server did not interrupt upstream I/O")
	}
}

func TestShutdownAfterTCPHalfClose(t *testing.T) {
	for _, mode := range []string{"direct", "pooled", "direct-disconnect", "pooled-disconnect"} {
		t.Run(mode, func(t *testing.T) {
			srv, _, c, peer := silentUpstream(t, client.TransportTCP, mode == "pooled" || mode == "pooled-disconnect")
			if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("missing upstream EOF: %v", err)
			}
			// 正常半关闭仍能收回包。
			if _, err := peer.Write([]byte{42}); err != nil {
				t.Fatal(err)
			}
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			var reply [1]byte
			if _, err := io.ReadFull(c, reply[:]); err != nil || reply[0] != 42 {
				t.Fatalf("half-close lost reply: %v %v", reply, err)
			}
			if mode == "direct-disconnect" || mode == "pooled-disconnect" {
				c.Close()
				deadline := time.Now().Add(time.Second)
				for srv.UserManager().SnapshotStats(false)[0].ActiveConns != 0 {
					if time.Now().After(deadline) {
						t.Fatal("disconnected client retained a silent upstream")
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			requireShutdown(t, srv)
		})
	}
}

func TestShutdownWithBlockedUpstreamWrite(t *testing.T) {
	for _, mode := range []string{"shutdown", "kick"} {
		t.Run(mode, func(t *testing.T) {
			srv, _, c, peer := silentUpstream(t, client.TransportUDP, false)
			if err := peer.SetReadBuffer(8192); err != nil {
				t.Fatal(err)
			}
			c.SetWriteDeadline(time.Now().Add(750 * time.Millisecond))
			buf := make([]byte, 64<<10)
			var total int
			for {
				n, err := c.Write(buf)
				total += n
				if err != nil {
					var ne net.Error
					if total == 0 || !errors.As(err, &ne) || !ne.Timeout() {
						t.Fatalf("no upstream backpressure: %d %v", total, err)
					}
					break
				}
			}
			// 先发送 STOP，随后强制退出，不能只打断源站的读。
			c.Close()
			if mode == "kick" {
				if n, ok := srv.UserManager().RemoveUser("shutdown"); !ok || n != 1 {
					t.Fatalf("kick: %d %v", n, ok)
				}
			}
			requireShutdown(t, srv)
		})
	}
}

func TestPoolReuseAfterHalfClose(t *testing.T) {
	srv, cli, c, peer := silentUpstream(t, client.TransportTCP, true)
	addr := c.LocalAddr().String()
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("missing EOF: %v", err)
	}
	peer.Close()
	c.SetReadDeadline(time.Now().Add(time.Second))
	for i := 0; i < 2; i++ {
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("read %d after half-close: %v", i, err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	next, err := cli.DialContext(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if next.LocalAddr().String() != addr {
		t.Fatal("tunnel was not reused")
	}
	if _, err := next.Write([]byte("next")); err != nil {
		t.Fatal(err)
	}
	ln.SetDeadline(time.Now().Add(2 * time.Second))
	dst, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	dst.SetReadDeadline(time.Now().Add(time.Second))
	var got [4]byte
	if _, err := io.ReadFull(dst, got[:]); err != nil || string(got[:]) != "next" {
		t.Fatalf("next epoch: %q %v", got, err)
	}
	requireShutdown(t, srv)
}
