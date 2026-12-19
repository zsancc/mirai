package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/server"
)

func TestEndToEndClientAndSOCKS5(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	srv, err := server.New(server.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		Users:         []server.UserConfig{{ID: "mihomo-dev", PSK: mcrypto.EncodeKeyHex(psk)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(srvLn) }()
	defer srv.Close()

	cli, err := New(Config{
		ServerAddr:         srvLn.Addr().String(),
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "mihomo-dev",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
		Cipher:             "aes-256-gcm",
	})
	if err != nil {
		t.Fatal(err)
	}

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ServeSOCKS5(ctx, socksLn, cli) }()

	sc, err := net.Dial("tcp", socksLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var mResp [2]byte
	if _, err := io.ReadFull(sc, mResp[:]); err != nil || mResp != [2]byte{0x05, 0x00} {
		t.Fatalf("socks5 method handshake failed: %v %v", err, mResp)
	}

	echoTCP := echoLn.Addr().(*net.TCPAddr)
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(req[8:10], uint16(echoTCP.Port))
	_, _ = sc.Write(req)

	var cResp [10]byte
	if _, err := io.ReadFull(sc, cResp[:]); err != nil || cResp[1] != 0x00 {
		t.Fatalf("socks5 connect failed: %v %v", err, cResp)
	}

	payload := bytes.Repeat([]byte("mirai-fast-tcp!"), 2048)
	if _, err := sc.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("end-to-end socks5 payload mismatch")
	}
}

func startTestServer(t *testing.T) (srvAddr, pubHex, pskHex string, accepted *atomic.Int64, cleanup func()) {
	t.Helper()
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	srv, err := server.New(server.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		Users:         []server.UserConfig{{ID: "dev-v3", PSK: mcrypto.EncodeKeyHex(psk)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cnt := &atomic.Int64{}
	countingLn := &countingListener{Listener: rawLn, accepted: cnt}
	go func() { _ = srv.Serve(countingLn) }()
	return rawLn.Addr().String(), mcrypto.EncodeKeyHex(pub), mcrypto.EncodeKeyHex(psk), cnt, func() {
		_ = srv.Close()
		_ = rawLn.Close()
	}
}

type countingListener struct {
	net.Listener
	accepted *atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return c, err
}

func TestV3ZeroRTTAndServerFirstBanner(t *testing.T) {
	bannerLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bannerLn.Close()
	go func() {
		for {
			c, err := bannerLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("SSH-2.0-MiraiTestBanner\r\n"))
			}(c)
		}
	}()

	srvAddr, pubHex, pskHex, _, stopSrv := startTestServer(t)
	defer stopSrv()

	cli, err := New(Config{
		ServerAddr:         srvAddr,
		ServerPublicKeyHex: pubHex,
		UserID:             "dev-v3",
		UserPSKHex:         pskHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	conn, err := cli.DialDirectContext(context.Background(), bannerLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "SSH-2.0-MiraiTestBanner\r\n" {
		t.Fatalf("unexpected banner: %q", string(got))
	}
}

// TestV3IdlePoolReuseAndClientEarlyCloseReset 验证：
// 1. 常规短请求复用（0 常驻起跑）；
// 2. 真实浏览器/HTTPS/HTTP2/AI Keep-Alive 场景下，客户端主动先 Close() 且存在阻塞读协程时，
//    借助 FrameStreamReset(epoch) 仍可 100% 干净归还热池，且后续请求零串流污染；
// 3. 大流中途强断（>=256KB）不归还，防止拖曳大量在途废弃数据。
func TestV3IdlePoolReuseAndClientEarlyCloseReset(t *testing.T) {
	// 目标服务 1：普通短请求（回显后服务端先关闭）
	shortLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer shortLn.Close()
	go func() {
		for {
			c, err := shortLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write(append([]byte("RESP:"), buf[:n]...))
			}(c)
		}
	}()

	// 目标服务 2：Keep-Alive / AI SSE 目标（回完响应后保持连接打开绝不主动发 EOF，甚至持续慢速发残留数据！）
	kaLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer kaLn.Close()
	go func() {
		for {
			c, err := kaLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write(append([]byte("KA-OK:"), buf[:n]...))
				// 模拟 Keep-Alive / SSE 保持打开，等客户端发 Reset 后服务端秒断
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	// 目标服务 3：大文件流（持续发送 1MB）
	bigLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bigLn.Close()
	go func() {
		chunk := bytes.Repeat([]byte("Z"), 32*1024)
		for {
			c, err := bigLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// 先消费客户端触发请求 "go"，防止 Linux tcp_close() 因接收缓冲残留未读数据发出 TCP RST 冲掉在途 1MB 数据
				var trigger [2]byte
				if _, err := io.ReadFull(conn, trigger[:]); err != nil {
					return
				}
				for i := 0; i < 32; i++ {
					if _, err := conn.Write(chunk); err != nil {
						return
					}
				}
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()

	srvAddr, pubHex, pskHex, accepted, stopSrv := startTestServer(t)
	defer stopSrv()

	cli, err := New(Config{
		ServerAddr:         srvAddr,
		ServerPublicKeyHex: pubHex,
		UserID:             "dev-v3",
		UserPSKHex:         pskHex,
		EnableIdlePool:     true,
		PoolMaxIdle:        4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if accepted.Load() != 0 {
		t.Fatalf("expected 0 pre-established connections, got %d", accepted.Load())
	}

	// 1. 常规短请求连续 3 次，应只建 1 条底层 TCP
	for i := 0; i < 3; i++ {
		c, err := cli.DialContext(context.Background(), shortLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("ping"))
		got, err := io.ReadAll(c)
		if err != nil || string(got) != "RESP:ping" {
			t.Fatalf("req %d failed: err=%v got=%q", i, err, string(got))
		}
		_ = c.Close()
	}
	if accepted.Load() != 1 || cli.pool.IdleCount() != 1 {
		t.Fatalf("expected 1 reused TCP conn, accepted=%d idle=%d", accepted.Load(), cli.pool.IdleCount())
	}

	// 2. 模拟真实浏览器 / AI Keep-Alive（客户端主动先 Close，且伴随并发阻塞 Read 协程）：
	//    连续执行 5 次，底层 TCP 必须始终维持为 1 条且每次返回精准无串流！
	for i := 0; i < 5; i++ {
		c, err := cli.DialContext(context.Background(), kaLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("keepalive-req")
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		want := "KA-OK:keepalive-req"
		reply := make([]byte, len(want))
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatalf("ka round %d read failed: %v", i, err)
		}
		if string(reply) != want {
			t.Fatalf("ka round %d mismatch: got %q want %q", i, string(reply), want)
		}

		// 模拟 mihomo 下行转发协程正阻塞在下一次 Read() 中，此时客户端主动 Close()！
		var rwg sync.WaitGroup
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			var extra [64]byte
			_, _ = c.Read(extra[:])
		}()
		time.Sleep(10 * time.Millisecond)

		if err := c.Close(); err != nil {
			t.Fatalf("ka round %d close failed: %v", i, err)
		}
		rwg.Wait()

		if cli.pool.IdleCount() != 1 {
			t.Fatalf("ka round %d: client-initiated close on Keep-Alive must return conn to pool via FrameStreamReset, idle=%d", i, cli.pool.IdleCount())
		}
	}
	if accepted.Load() != 1 {
		t.Fatalf("expected 1 underlying TCP conn across 3 short + 5 Keep-Alive client-close requests, got %d", accepted.Load())
	}

	// 3. 验证目标不可达（dial 失败）后隧道依然干净可复用！
	cFail, err := cli.DialContext(context.Background(), "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cFail.Write([]byte("will-fail"))
	_, _ = io.ReadAll(cFail)
	_ = cFail.Close()

	// 再发一次正常请求，应仍无缝复用同一条底层 TCP 且结果正确
	cAfter, err := cli.DialContext(context.Background(), shortLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cAfter.Write([]byte("after-fail"))
	gotAfter, err := io.ReadAll(cAfter)
	_ = cAfter.Close()
	if err != nil || string(gotAfter) != "RESP:after-fail" {
		t.Fatalf("request after target dial failure failed: err=%v got=%q", err, string(gotAfter))
	}
	if accepted.Load() != 1 {
		t.Fatalf("expected tunnel to survive target dial error without reconnect, accepted=%d", accepted.Load())
	}

	// 4. 大流下载读超 256KB 后中途强断：不归还（避免拖曳大量在途废弃字节），池应归零
	cBig, err := cli.DialContext(context.Background(), bigLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cBig.Write([]byte("go"))
	discarded := make([]byte, 300*1024)
	if _, err := io.ReadFull(cBig, discarded); err != nil {
		t.Fatal(err)
	}
	_ = cBig.Close()
	if cli.pool.IdleCount() != 0 {
		t.Fatalf("aborted >256KB bulk stream should close TCP instead of returning to pool, idle=%d", cli.pool.IdleCount())
	}
}

// TestAutoModeCanceledDialDoesNotCooldownUDP 验证 W40 #10：
// auto 模式下单次已取消的 DialContext 或 DialPacket 绝不可污染全局 60s UDP 冷却，也不得误回落 TCP。
func TestAutoModeCanceledDialDoesNotCooldownUDP(t *testing.T) {
	_, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	cli, err := New(Config{
		ServerAddr:         "127.0.0.1:10001",
		Transport:          TransportAuto,
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "u-cancel",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
		HandshakeTimeout:   200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := cli.DialContext(ctx, "127.0.0.1:80"); err == nil {
		t.Fatal("expected canceled DialContext to return error")
	}
	if cli.udpMgr.isUDPBlocked() {
		t.Fatal("canceled DialContext mistakenly triggered global UDP cooldown")
	}

	if _, err := cli.DialPacket(ctx); err == nil {
		t.Fatal("expected canceled DialPacket to return error")
	}
	if cli.udpMgr.isUDPBlocked() {
		t.Fatal("canceled DialPacket mistakenly triggered global UDP cooldown")
	}
}

// TestIdlePoolRespectsDisable0RTT 验证 W40 #12：
// 开启 TCP 热池同时设置 Disable0RTT=true 时：
// 1. 服务端未完成握手回应前，DialContext 必须同步阻塞并在握手超时时报错，绝不提前放行 0-RTT Write；
// 2. 面对真实服务端，同步握手建立的连接用完后仍可正常归还热池给后续请求复用。
func TestIdlePoolRespectsDisable0RTT(t *testing.T) {
	t.Run("SilentServerBlocksUntilHandshakeTimeout", func(t *testing.T) {
		silentLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer silentLn.Close()
		go func() {
			for {
				c, err := silentLn.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = io.Copy(io.Discard, conn)
				}(c)
			}
		}()

		_, pub, _ := mcrypto.GenerateKeyPair()
		psk, _ := mcrypto.GeneratePSK()
		cli, err := New(Config{
			ServerAddr:         silentLn.Addr().String(),
			Transport:          TransportTCP,
			EnableIdlePool:     true,
			Disable0RTT:        true,
			ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
			UserID:             "u-no0rtt",
			UserPSKHex:         mcrypto.EncodeKeyHex(psk),
			HandshakeTimeout:   150 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		conn, err := cli.DialContext(ctx, "127.0.0.1:80")
		if err == nil {
			_ = conn.Close()
			t.Fatal("expected DialContext with Disable0RTT=true to fail when server sends no handshake response")
		}
	})

	t.Run("RealServerReusesSyncHandshakedConn", func(t *testing.T) {
		echoLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer echoLn.Close()
		go func() {
			for {
				c, err := echoLn.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					var buf [64]byte
					n, err := conn.Read(buf[:])
					if err != nil {
						return
					}
					_, _ = conn.Write(append([]byte("SYNC:"), buf[:n]...))
				}(c)
			}
		}()

		srvAddr, pubHex, pskHex, accepted, stopSrv := startTestServer(t)
		defer stopSrv()

		cli, err := New(Config{
			ServerAddr:         srvAddr,
			Transport:          TransportTCP,
			EnableIdlePool:     true,
			Disable0RTT:        true,
			PoolMaxIdle:        2,
			ServerPublicKeyHex: pubHex,
			UserID:             "dev-v3",
			UserPSKHex:         pskHex,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		for i := 0; i < 3; i++ {
			c, err := cli.DialContext(context.Background(), echoLn.Addr().String())
			if err != nil {
				t.Fatalf("req %d dial failed: %v", i, err)
			}
			_, _ = c.Write([]byte("ping"))
			got, err := io.ReadAll(c)
			_ = c.Close()
			if err != nil || string(got) != "SYNC:ping" {
				t.Fatalf("req %d mismatch: got=%q err=%v", i, string(got), err)
			}
		}
		if accepted.Load() != 1 || cli.pool.IdleCount() != 1 {
			t.Fatalf("Disable0RTT+IdlePool should still reuse single TCP conn: accepted=%d idle=%d", accepted.Load(), cli.pool.IdleCount())
		}
	})
}
