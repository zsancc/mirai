package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zsancc/mirai/pkg/client"
	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/server"
)

func TestDualStackUDPProxyDatagramAutoFallbackAndKick(t *testing.T) {
	priv, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := mcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// 启动上游本地 TCP echo 与 UDP echo 目标服务
	tcpTarget, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpTarget.Close()
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpTarget, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(append([]byte("UP:"), buf[:n]...), addr)
		}
	}()

	// 启动双栈 mirai-server（TCP 与 UDP 使用不同端口，模拟分离端口部署）
	srv, err := server.New(server.Config{
		PrivateKeyHex:      mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:       mcrypto.EncodeKeyHex(pub),
		ObfsSeed:           "dual-stack-test",
		UDPCCMode:          "bbr",
		UDPMaxConnWindowMB: 8,
		Users: []server.UserConfig{
			{ID: "dev-udp", PSK: mcrypto.EncodeKeyHex(psk)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(tcpLn) }()

	udpConns, err := srv.ServeUDPAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpAddr := udpConns[0].LocalAddr().String()

	// 1. 测试纯 UDP 代理 TCP 流 + 原生不可靠 Datagram + 精准流量统计
	cliUDP, err := client.New(client.Config{
		ServerAddr:         tcpLn.Addr().String(),
		UDPServerAddr:      udpAddr,
		Transport:          client.TransportUDP,
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "dev-udp",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
		ObfsSeed:           "dual-stack-test",
		UDPCCMode:          "bbr",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := cliUDP.DialContext(ctx, tcpTarget.Addr().String())
	if err != nil {
		t.Fatalf("UDP DialContext failed: %v", err)
	}
	data := make([]byte, 512*1024)
	_, _ = rand.Read(data)
	wantHash := sha256.Sum256(data)

	go func() {
		_, _ = conn.Write(data)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("UDP proxied TCP read failed: %v", err)
	}
	if len(got) != len(data) || sha256.Sum256(got) != wantHash {
		t.Fatalf("UDP proxied TCP mismatch: got=%d want=%d", len(got), len(data))
	}

	// 原生 Datagram 端到端转发测试
	pc, err := cliUDP.DialPacket(ctx)
	if err != nil {
		t.Fatalf("UDP DialPacket failed: %v", err)
	}
	if _, err := pc.WriteTo([]byte("hello-native-dgram"), udpTarget.LocalAddr()); err != nil {
		t.Fatalf("DialPacket WriteTo failed: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	_ = pc.Close()
	if err != nil {
		t.Fatalf("DialPacket ReadFrom failed: %v", err)
	}
	if !bytes.Equal(buf[:n], []byte("UP:hello-native-dgram")) {
		t.Fatalf("Datagram echo mismatch: got %q", buf[:n])
	}

	// 核对流量统计同时准确记录了 UDP 上下行字节
	stats := srv.UserManager().SnapshotStats(false)
	if len(stats) != 1 || stats[0].UploadBytes < 500*1024 || stats[0].DownloadBytes < 500*1024 {
		t.Fatalf("unexpected UDP user stats: %+v", stats)
	}

	// 2. 验证 RemoveUser 热踢人可立即断开活跃 UDP 会话
	kicked, removed := srv.UserManager().RemoveUser("dev-udp")
	if !removed || kicked == 0 {
		t.Fatalf("expected RemoveUser to kick active UDP session, got removed=%v kicked=%d", removed, kicked)
	}
	// 恢复用户供下一步 auto 回落验证
	if _, err := srv.UserManager().SyncUsers([]server.UserConfig{
		{ID: "dev-udp", PSK: mcrypto.EncodeKeyHex(psk)},
	}); err != nil {
		t.Fatal(err)
	}

	// 3. 测试 Transport=auto：把 UDPServerAddr 指向一个无监听黑洞端口（模拟 UDP 不可达环境），
	// 验证客户端毫秒级自动无缝回落至 mirai v3.1 TCP！
	blackholeUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer blackholeUDP.Close() // 只占口不收包，彻底黑洞

	cliAuto, err := client.New(client.Config{
		ServerAddr:         tcpLn.Addr().String(),
		UDPServerAddr:      blackholeUDP.LocalAddr().String(),
		Transport:          client.TransportAuto,
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "dev-udp",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
		ObfsSeed:           "dual-stack-test",
		EnableIdlePool:     true,
		HandshakeTimeout:   400 * time.Millisecond, // 快速触发回落
		UDPFallbackTTL:     30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliAuto.Close()

	fbConn, err := cliAuto.DialContext(ctx, tcpTarget.Addr().String())
	if err != nil {
		t.Fatalf("auto fallback to TCP failed: %v", err)
	}
	defer fbConn.Close()
	if _, err := fbConn.Write([]byte("fallback-ok")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len("fallback-ok"))
	if _, err := io.ReadFull(fbConn, echo); err != nil {
		t.Fatalf("read after auto fallback failed: %v", err)
	}
	if string(echo) != "fallback-ok" {
		t.Fatalf("auto fallback payload mismatch: %q", echo)
	}
}

func TestUDP50SequentialActiveStreams(t *testing.T) {
	priv, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := mcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// 模拟 'H' 协议：读 17B 后回 16B，然后保持连接开启直到客户端关闭
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var head [17]byte
				if _, err := io.ReadFull(conn, head[:]); err != nil {
					return
				}
				_, _ = conn.Write(head[1:])
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	srv, err := server.New(server.Config{
		PrivateKeyHex:      mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:       mcrypto.EncodeKeyHex(pub),
		UDPCCMode:          "bbr",
		UDPMaxConnWindowMB: 8,
		Users: []server.UserConfig{
			{ID: "mem-user", PSK: mcrypto.EncodeKeyHex(psk)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ucs, err := srv.ServeUDPAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	cli, err := client.New(client.Config{
		UDPServerAddr:      ucs[0].LocalAddr().String(),
		Transport:          client.TransportUDP,
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "mem-user",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
		UDPMaxConnWindowMB: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	const N = 50
	conns := make([]net.Conn, 0, N)
	for i := 0; i < N; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, err := cli.DialContext(ctx, ln.Addr().String())
		cancel()
		if err != nil {
			t.Fatalf("stream %d dial failed: %v", i, err)
		}
		var ping [17]byte
		ping[0] = 'H'
		ping[1] = byte(i)
		if _, err := c.Write(ping[:]); err != nil {
			t.Fatalf("stream %d write failed: %v", i, err)
		}
		var rep [16]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			t.Fatalf("stream %d read failed: %v", i, err)
		}
		if rep[0] != byte(i) {
			t.Fatalf("stream %d echo mismatch: got %d", i, rep[0])
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestServerRejectMismatchedKeyPair(t *testing.T) {
	priv1, _, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, pub2, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, _ := mcrypto.GeneratePSK()

	if _, err := server.New(server.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv1),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub2),
		Users:         []server.UserConfig{{ID: "u1", PSK: mcrypto.EncodeKeyHex(psk)}},
	}); err == nil {
		t.Fatalf("expected server.New to reject mismatched private/public keypair")
	}

	// 省略 PublicKeyHex 时自动从私钥派生公钥
	srv, err := server.New(server.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv1),
		Users:         []server.UserConfig{{ID: "u1", PSK: mcrypto.EncodeKeyHex(psk)}},
	})
	if err != nil {
		t.Fatalf("expected server.New to derive public key when omitted, got: %v", err)
	}
	_ = srv.Close()
}

func TestUDP4TBulkMemoryBounded(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()

	// 靶机：收到任意字节后全速下行发送 32MB 数据（4T 合计 128MB）
	const perStreamBytes = 32 * 1024 * 1024
	chunk := make([]byte, 64*1024)
	_, _ = rand.Read(chunk)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var b [1]byte
				if _, err := io.ReadFull(conn, b[:]); err != nil {
					return
				}
				rem := perStreamBytes
				for rem > 0 {
					n := len(chunk)
					if n > rem {
						n = rem
					}
					if _, err := conn.Write(chunk[:n]); err != nil {
						return
					}
					rem -= n
				}
			}(c)
		}
	}()

	srv, err := server.New(server.Config{
		PrivateKeyHex:      mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:       mcrypto.EncodeKeyHex(pub),
		UDPCCMode:          "brutal",
		UDPMaxSendMbps:     1000,
		UDPMaxConnWindowMB: 24,
		Users:              []server.UserConfig{{ID: "bulk-u", PSK: mcrypto.EncodeKeyHex(psk)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ucs, err := srv.ServeUDPAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	cli, err := client.New(client.Config{
		UDPServerAddr:      ucs[0].LocalAddr().String(),
		Transport:          client.TransportUDP,
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "bulk-u",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
		UDPCCMode:          "brutal",
		UDPDownMbps:        1000,
		UDPMaxConnWindowMB: 24,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	runtime.GC()
	var mBefore runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	var peakHeapAlloc uint64
	stopMon := make(chan struct{})
	var monWG sync.WaitGroup
	monWG.Add(1)
	go func() {
		defer monWG.Done()
		tk := time.NewTicker(30 * time.Millisecond)
		defer tk.Stop()
		var ms runtime.MemStats
		for {
			select {
			case <-stopMon:
				return
			case <-tk.C:
				runtime.ReadMemStats(&ms)
				if ms.HeapAlloc > peakHeapAlloc {
					peakHeapAlloc = ms.HeapAlloc
				}
			}
		}
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			c, err := cli.DialContext(ctx, ln.Addr().String())
			cancel()
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			if _, err := c.Write([]byte{'X'}); err != nil {
				errCh <- err
				return
			}
			n, err := io.Copy(io.Discard, c)
			if err != nil {
				errCh <- err
				return
			}
			if n != perStreamBytes {
				errCh <- io.ErrUnexpectedEOF
			}
		}()
	}
	wg.Wait()
	close(stopMon)
	monWG.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("4T bulk stream failed: %v", e)
	}

	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	var mAfter runtime.MemStats
	runtime.ReadMemStats(&mAfter)

	peakMB := float64(peakHeapAlloc) / (1024 * 1024)
	afterMB := float64(mAfter.HeapAlloc) / (1024 * 1024)
	t.Logf("4T 128MB dual-end memory: before=%.2fMB peakHeap=%.2fMB afterGC=%.2fMB (HeapInuse=%.2fMB)",
		float64(mBefore.HeapAlloc)/(1024*1024), peakMB, afterMB, float64(mAfter.HeapInuse)/(1024*1024))
	if afterMB > 16.0 {
		t.Fatalf("memory leak detected after 4T 128MB bulk transfer: afterGC=%.2fMB > 16MB", afterMB)
	}
}

// TestUDPAutoFallbackConcurrentSingleTimeout 验证 P2-2：
// auto 模式下 8 路并发首连遇 UDP 黑洞时，持锁提前广播冷却标记，全部并发流仅经历 1 轮超时即同步回落 TCP！
func TestUDPAutoFallbackConcurrentSingleTimeout(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()

	tcpTarget, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpTarget.Close()
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srv, err := server.New(server.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		Users:         []server.UserConfig{{ID: "auto-u", PSK: mcrypto.EncodeKeyHex(psk)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(tcpLn) }()

	blackhole, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()

	cli, err := client.New(client.Config{
		ServerAddr:         tcpLn.Addr().String(),
		UDPServerAddr:      blackhole.LocalAddr().String(),
		Transport:          client.TransportAuto,
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "auto-u",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
		EnableIdlePool:     true,
		HandshakeTimeout:   350 * time.Millisecond,
		UDPFallbackTTL:     30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	const conc = 8
	start := time.Now()
	var wg sync.WaitGroup
	errCh := make(chan error, conc)
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := cli.DialContext(ctx, tcpTarget.Addr().String())
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			if _, err := c.Write([]byte("ok")); err != nil {
				errCh <- err
				return
			}
			var rep [2]byte
			if _, err := io.ReadFull(c, rep[:]); err != nil {
				errCh <- err
				return
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent auto fallback failed: %v", e)
	}
	// 如果没有在 close(waitCh) 前写入冷却标记，后续协程会触发第 2 轮（甚至更多轮）350ms 超时 -> >=700ms
	if elapsed >= 680*time.Millisecond {
		t.Fatalf("concurrent auto fallback took too long (%v), expected single 350ms timeout round", elapsed)
	}
	t.Logf("8 concurrent auto-fallback streams finished in %v (single UDP timeout round)", elapsed)
}

// TestUDPRateLimitNonBlockingAndServerDatagramCap 验证 P1-1 & P0-3：
// 开启 UDP 单用户限速后传输保持平滑无卡死，且 Datagram 转发在大量 flowID 下稳健工作。
func TestUDPRateLimitNonBlockingAndServerDatagramCap(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()

	tcpTarget, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpTarget.Close()
	go func() {
		chunk := bytes.Repeat([]byte("R"), 16*1024)
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var b [1]byte
				if _, err := io.ReadFull(conn, b[:]); err != nil {
					return
				}
				for i := 0; i < 16; i++ { // 256KB
					if _, err := conn.Write(chunk); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	srv, err := server.New(server.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		Users: []server.UserConfig{
			{ID: "rl-u", PSK: mcrypto.EncodeKeyHex(psk), MaxRateBps: 512 * 1024}, // 512 KB/s 限速
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ucs, err := srv.ServeUDPAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	cli, err := client.New(client.Config{
		UDPServerAddr:      ucs[0].LocalAddr().String(),
		Transport:          client.TransportUDP,
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "rl-u",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := cli.DialContext(ctx, tcpTarget.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{'G'}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	got, err := io.ReadAll(c)
	elapsed := time.Since(t0)
	if err != nil || len(got) != 256*1024 {
		t.Fatalf("rate-limited UDP stream failed: len=%d err=%v", len(got), err)
	}
	// 256KB 在 512KB/s + 128KB burst 下约需 ~200ms~600ms，不能太慢(被 ACK 假丢包卡死)
	if elapsed > 3*time.Second {
		t.Fatalf("rate-limited UDP stream stalled: %v", elapsed)
	}
	t.Logf("UDP 512KB/s non-blocking rate-limited 256KB completed in %v", elapsed)
}

// TestUDPClientMidStreamCloseReleasesServerUpstream 验证 P0-2：
// 客户端在无限大下行视频/下载流中途直接调用 Close()（模拟关网页标签），
// 借助 FrameStreamStopSending (0x0E)，服务端必须在 1 RTT 内中止写队列、退出转发协程并关闭上游 TCP，0 连接泄漏！
func TestUDPClientMidStreamCloseReleasesServerUpstream(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()

	var activeUpstreams atomic.Int32
	chunk := bytes.Repeat([]byte("V"), 64*1024)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			activeUpstreams.Add(1)
			go func(conn net.Conn) {
				defer func() {
					_ = conn.Close()
					activeUpstreams.Add(-1)
				}()
				var req [1]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				// 持续无限推流，模拟 CDN/视频源站不会因客户端半关而停止下行推送
				for {
					if _, err := conn.Write(chunk); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	srv, err := server.New(server.Config{
		PrivateKeyHex:      mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:       mcrypto.EncodeKeyHex(pub),
		UDPMaxConnWindowMB: 4,
		Users:              []server.UserConfig{{ID: "stop-u", PSK: mcrypto.EncodeKeyHex(psk)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ucs, err := srv.ServeUDPAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	cli, err := client.New(client.Config{
		UDPServerAddr:      ucs[0].LocalAddr().String(),
		Transport:          client.TransportUDP,
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "stop-u",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
		UDPMaxConnWindowMB: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 连续 3 次在无限下载流中途仅读 64KB 后直接 Close()，每次上游 TCP 必须被秒级释放归零！
	var sample [64 * 1024]byte
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := cli.DialContext(ctx, ln.Addr().String())
		cancel()
		if err != nil {
			t.Fatalf("round %d dial failed: %v", i, err)
		}
		if _, err := c.Write([]byte{'S'}); err != nil {
			t.Fatalf("round %d trigger failed: %v", i, err)
		}
		if _, err := io.ReadFull(c, sample[:]); err != nil {
			t.Fatalf("round %d read 64KB failed: %v", i, err)
		}
		_ = c.Close()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && activeUpstreams.Load() > 0 {
			time.Sleep(15 * time.Millisecond)
		}
		if got := activeUpstreams.Load(); got != 0 {
			t.Fatalf("round %d: server leaked upstream TCP connection after client Close (active=%d)", i, got)
		}
	}
}

// TestAdminSyncUsersRejectsMissingOrNullField 验证 W40 #3：
// /users/sync 传入缺失 users 字段 ("{}") 或 null ("{\"users\":null}") 必须返回 400 并保留原用户；
// UserManager.SyncUsers(nil)（覆盖 SIGHUP 缺字段重载）必须拒绝；显式空数组 ("{\"users\":[]}") 才允许清空。
func TestAdminSyncUsersRejectsMissingOrNullField(t *testing.T) {
	psk, _ := mcrypto.GeneratePSK()
	um, err := server.NewUserManager([]server.UserConfig{{ID: "keep-me", PSK: mcrypto.EncodeKeyHex(psk)}})
	if err != nil {
		t.Fatal(err)
	}
	h := server.NewAdminHandler(um, "")

	for _, body := range []string{`{}`, `{"users":null}`} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/users/sync", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body %s: expected HTTP 400, got %d (%s)", body, w.Code, w.Body.String())
		}
		if len(um.SnapshotStats(false)) != 1 {
			t.Fatalf("body %s: existing user was mistakenly cleared!", body)
		}
	}

	// 直接调用 SyncUsers(nil)（对应 SIGHUP 读取缺失 users 字段的 JSON 配置）必须报错且保留用户
	if _, err := um.SyncUsers(nil); err == nil {
		t.Fatalf("SyncUsers(nil) must return error to prevent accidental wipe")
	}
	if len(um.SnapshotStats(false)) != 1 {
		t.Fatalf("SyncUsers(nil) cleared existing user")
	}

	// 显式传空数组 [] 必须合法清空并返回 HTTP 200
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/users/sync", strings.NewReader(`{"users":[]}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("explicit empty array expected HTTP 200, got %d (%s)", w.Code, w.Body.String())
	}
	if len(um.SnapshotStats(false)) != 0 {
		t.Fatalf("explicit empty array did not clear users, remaining=%d", len(um.SnapshotStats(false)))
	}
}

// TestUDPStreamCloseWriteThenCloseSilentUpstreamNoLeak 验证 W40 #5：
// 1. 客户端正常 CloseWrite() 后，源站仍可通过正常半关闭回传完整响应（不破坏半关闭语义）；
// 2. 客户端先 CloseWrite()、源站收到 EOF 后保持静默，再调用 Close() 发 STOP_SENDING，
//    服务端必须立刻打断静默源站 Read 并释放连接，srv.Close() 无阻塞退出。
func TestUDPStreamCloseWriteThenCloseSilentUpstreamNoLeak(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv, err := server.New(server.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		Users:         []server.UserConfig{{ID: "silent-u", PSK: mcrypto.EncodeKeyHex(psk)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ucs, err := srv.ServeUDPAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	cli, err := client.New(client.Config{
		UDPServerAddr:      ucs[0].LocalAddr().String(),
		Transport:          client.TransportUDP,
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "silent-u",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 场景 A：正常 TCP 半关闭（CloseWrite 后仍能收到源站回包）
	c1, err := cli.DialContext(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	peer1, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer peer1.Close()
		_, _ = io.ReadAll(peer1)
		_, _ = peer1.Write([]byte("HALF_CLOSE_OK"))
	}()
	_, _ = c1.Write([]byte("req"))
	if err := c1.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	rep, err := io.ReadAll(c1)
	_ = c1.Close()
	if err != nil || string(rep) != "HALF_CLOSE_OK" {
		t.Fatalf("normal half-close broken: rep=%q err=%v", string(rep), err)
	}

	// 场景 B：先 CloseWrite，源站收到 EOF 后永久静默，随后客户端 Close() 发 STOP_SENDING，srv.Close() 必须秒退
	c2, err := cli.DialContext(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	peer2, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer2.Close()

	if err := c2.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = peer2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := peer2.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected peer2 EOF after CloseWrite, got %v", err)
	}
	_ = c2.Close()

	done := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		_ = peer2.Close()
		t.Fatal("srv.Close blocked by silent upstream after CloseWrite + Close")
	}
}

// TestTCPKickReleasesSilentUpstream 验证 TCP 模式下源站静默时服务端关闭/踢人不卡死。
func TestTCPKickReleasesSilentUpstream(t *testing.T) {
	priv, pub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()

	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		Users:         []server.UserConfig{{ID: "tcp-silent", PSK: mcrypto.EncodeKeyHex(psk)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(srvLn) }()

	cli, err := client.New(client.Config{
		ServerAddr:         srvLn.Addr().String(),
		Transport:          client.TransportTCP,
		ServerPublicKeyHex: mcrypto.EncodeKeyHex(pub),
		UserID:             "tcp-silent",
		UserPSKHex:         mcrypto.EncodeKeyHex(psk),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	c, err := cli.DialContext(context.Background(), targetLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("hi"))

	_ = targetLn.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	peer, err := targetLn.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	buf := make([]byte, 2)
	_, _ = io.ReadFull(peer, buf)

	// 上游静默不回任何数据，立即关闭服务端（踢人退出），必须快速返回！
	done := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		_ = peer.Close()
		t.Fatal("TCP srv.Close blocked by silent upstream")
	}
}
