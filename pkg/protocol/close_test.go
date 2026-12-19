package protocol

import (
	"io"
	"net"
	"testing"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
)

type writeNoticeConn struct {
	net.Conn
	writing chan struct{}
}

func (c writeNoticeConn) Write(p []byte) (int, error) {
	select {
	case c.writing <- struct{}{}:
	default:
	}
	return c.Conn.Write(p)
}

// 让底层写确定地停在 net.Pipe，直到本端取消。整个测试期间对端不解除背压。
func TestPooledCloseBlockedWrites(t *testing.T) {
	for _, phase := range []string{"hello", "reset", "end", "open"} {
		t.Run(phase, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			raw := writeNoticeConn{a, make(chan struct{}, 1)}
			pool := NewIdlePool(1, time.Minute, time.Minute)
			defer pool.Close()
			target, _ := ParseAddress("example.com:80")
			var c *PooledConn
			blocked := make(chan error, 1)
			switch phase {
			case "hello":
				_, pub, err := mcrypto.GenerateKeyPair()
				if err != nil {
					t.Fatal(err)
				}
				psk, err := mcrypto.GeneratePSK()
				if err != nil {
					t.Fatal(err)
				}
				c = NewFreshPooledConn(pool, raw, ClientHandshakeOptions{ServerPublicKey: pub, UserID: "u", UserPSK: psk, TargetAddr: target})
				go func() { _, err := c.Write([]byte("hello")); blocked <- err }()
			default:
				st, peer, wire, cleanup := setupPair(t, mcrypto.CipherAES256GCM, ModeReusable, target)
				defer cleanup()
				defer wire.Conn.Close()
				if phase == "open" {
					c = NewReusedPooledConn(pool, st, target)
				} else {
					c = NewSyncFreshPooledConn(pool, st, target)
				}
				if phase == "end" {
					if err := peer.EndLogicalStream(1); err != nil {
						t.Fatal(err)
					}
					c.SetReadDeadline(time.Now().Add(time.Second))
					if _, err := c.Read(make([]byte, 1)); err != io.EOF {
						t.Fatalf("missing EOF: %v", err)
					}
				}
				wire.Conn = raw
				if phase == "open" {
					go func() { _, err := c.Read(make([]byte, 1)); blocked <- err }()
				}
			}
			if phase == "hello" || phase == "open" {
				select {
				case <-raw.writing:
				case <-time.After(time.Second):
					t.Fatal("write never started")
				}
			}
			closed := make(chan struct{})
			go func() { c.Close(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(750 * time.Millisecond):
				t.Fatal("Close blocked on socket write")
			}
			if pool.IdleCount() != 0 {
				t.Fatal("blocked connection returned to pool")
			}
			if phase == "hello" || phase == "open" {
				select {
				case err := <-blocked:
					if err == nil {
						t.Fatal("expected canceled I/O")
					}
				case <-time.After(time.Second):
					t.Fatal("I/O did not exit")
				}
			}
		})
	}
}
