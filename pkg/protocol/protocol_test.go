package protocol

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/obfs"
)

type staticAuth struct {
	users map[string][]byte
}

func (a *staticAuth) Authenticate(userID string, staticShared, clientPrefix, authTag []byte) ([]byte, bool) {
	psk, ok := a.users[userID]
	if !ok {
		return nil, false
	}
	if !mcrypto.VerifyUserAuthTag(psk, staticShared, clientPrefix, authTag) {
		return nil, false
	}
	return psk, true
}

type countingConn struct {
	net.Conn
	readBytes  atomic.Int64
	writeBytes atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.readBytes.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.writeBytes.Add(int64(n))
	return n, err
}

func setupPair(t testing.TB, suite uint8, mode uint8, target Address) (clientStream, serverStream *StreamConn, wireClient *countingConn, cleanup func()) {
	t.Helper()
	sPriv, sPub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := mcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	auth := &staticAuth{users: map[string][]byte{"dev-001": psk}}
	rc := mcrypto.NewReplayCache(10000, 5*time.Minute)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	var sConn *StreamConn
	var sErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		raw, err := ln.Accept()
		if err != nil {
			sErr = err
			return
		}
		sc, res, err := ServerHandshake(raw, ServerHandshakeOptions{
			ServerPrivateKey: sPriv,
			ServerPublicKey:  sPub,
			Authenticator:    auth,
			ReplayCache:      rc,
		})
		if err != nil {
			sErr = err
			_ = raw.Close()
			return
		}
		if res.UserID != "dev-001" {
			sErr = errors.New("unexpected user id")
			_ = sc.Close()
			return
		}
		sConn = sc
	}()

	rawC, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	wireClient = &countingConn{Conn: rawC}
	cConn, err := ClientHandshake(wireClient, ClientHandshakeOptions{
		ServerPublicKey: sPub,
		UserID:          "dev-001",
		UserPSK:         psk,
		CipherSuite:     suite,
		Mode:            mode,
		TargetAddr:      target,
	})
	if err != nil {
		_ = rawC.Close()
		_ = ln.Close()
		t.Fatal(err)
	}
	wg.Wait()
	if sErr != nil {
		_ = cConn.Close()
		_ = ln.Close()
		t.Fatal(sErr)
	}

	cleanup = func() {
		_ = cConn.Close()
		_ = sConn.Close()
		_ = ln.Close()
	}
	return cConn, sConn, wireClient, cleanup
}

func TestStreamBidirectionalAndSuites(t *testing.T) {
	target, _ := ParseAddress("example.com:443")
	for _, suite := range []uint8{mcrypto.CipherAES256GCM, mcrypto.CipherChaCha20Poly1305} {
		cConn, sConn, _, cleanup := setupPair(t, suite, ModeTCP, target)

		payload := make([]byte, 512*1024+137)
		_, _ = rand.Read(payload)

		errCh := make(chan error, 1)
		go func() {
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(sConn, got); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- errors.New("c2s payload mismatch")
				return
			}
			if _, err := sConn.Write(got); err != nil {
				errCh <- err
				return
			}
			errCh <- sConn.CloseWrite()
		}()

		if _, err := cConn.Write(payload); err != nil {
			cleanup()
			t.Fatal(err)
		}
		if err := cConn.CloseWrite(); err != nil {
			cleanup()
			t.Fatal(err)
		}
		echoed, err := io.ReadAll(cConn)
		if err != nil {
			cleanup()
			t.Fatal(err)
		}
		if err := <-errCh; err != nil {
			cleanup()
			t.Fatal(err)
		}
		if !bytes.Equal(echoed, payload) {
			cleanup()
			t.Fatalf("s2c echo mismatch (suite=%d)", suite)
		}
		cleanup()
	}
}

// TestStreamTieredReadBufferAndIdleRelease 验证低内存分级读缓冲：空闲 0 缓冲 → 小包 4KB → 大流自动升 64KB → 空闲归零。
func TestStreamTieredReadBufferAndIdleRelease(t *testing.T) {
	target, _ := ParseAddress("1.1.1.1:443")
	cConn, sConn, _, cleanup := setupPair(t, mcrypto.CipherAES256GCM, ModeTCP, target)
	defer cleanup()

	// 刚建连且无积压数据时，读缓冲应为 nil（0 字节内存占用）
	sConn.rMu.Lock()
	initNil := sConn.rBuf == nil
	sConn.rMu.Unlock()
	if !initNil {
		t.Fatal("fresh idle StreamConn should hold nil read buffer")
	}

	// 发小包：应仅使用 4KB 小缓冲
	small := bytes.Repeat([]byte("a"), 200)
	go func() {
		_, _ = cConn.Write(small)
	}()
	got := make([]byte, 200)
	if _, err := io.ReadFull(sConn, got); err != nil {
		t.Fatal(err)
	}
	sConn.rMu.Lock()
	if sConn.rBufBulk || len(sConn.rBuf) != smallReadBufSize {
		sConn.rMu.Unlock()
		t.Fatalf("small traffic should use 4KB buffer, got bulk=%v len=%d", sConn.rBufBulk, len(sConn.rBuf))
	}
	sConn.rMu.Unlock()

	// 发大流（>128KB）：应自动升级到 64KB 大缓冲
	big := make([]byte, 128*1024)
	_, _ = rand.Read(big)
	go func() {
		_, _ = cConn.Write(big)
	}()
	gotBig := make([]byte, len(big))
	if _, err := io.ReadFull(sConn, gotBig); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBig, big) {
		t.Fatal("big payload mismatch")
	}
	sConn.rMu.Lock()
	promoted := sConn.rBufBulk && len(sConn.rBuf) == bulkReadBufSize
	sConn.rMu.Unlock()
	if !promoted {
		t.Fatal("bulk traffic should auto-promote read buffer to 64KB")
	}

	// 空闲释放：立刻归还池并置空
	sConn.ReleaseIdleReadBuf()
	sConn.rMu.Lock()
	released := sConn.rBuf == nil
	sConn.rMu.Unlock()
	if !released {
		t.Fatal("ReleaseIdleReadBuf must release read buffer back to sync.Pool")
	}
}

// TestWireOverheadRatio 精确测量大流量传输时的真实线缆冗余率（目标 < 0.12%）。
func TestWireOverheadRatio(t *testing.T) {
	target, _ := ParseAddress("1.1.1.1:443")
	cConn, sConn, wireClient, cleanup := setupPair(t, mcrypto.CipherAES256GCM, ModeTCP, target)
	defer cleanup()

	const totalSize = 4 * 1024 * 1024 // 4 MB
	chunk := make([]byte, 32*1024)
	_, _ = rand.Read(chunk)

	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, sConn)
		done <- err
	}()

	for sent := 0; sent < totalSize; sent += len(chunk) {
		if _, err := cConn.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	_ = cConn.CloseWrite()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	wireBytes := wireClient.writeBytes.Load()
	overhead := float64(wireBytes-totalSize) / float64(totalSize)
	t.Logf("业务流量=%dB, 真实线缆=%dB, 冗余率=%.4f%%", totalSize, wireBytes, overhead*100)
	if overhead > 0.0015 {
		t.Fatalf("wire overhead %.4f%% exceeds 0.15%% target", overhead*100)
	}
}

func TestHandshakeReplayAndInvalidAuthTriggerDrain(t *testing.T) {
	sPriv, sPub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	wrongPSK, _ := mcrypto.GeneratePSK()
	auth := &staticAuth{users: map[string][]byte{"dev-1": psk}}
	rc := mcrypto.NewReplayCache(1000, 5*time.Minute)

	p1, p2 := net.Pipe()
	var captured []byte
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		n, _ := p2.Read(buf)
		captured = append([]byte(nil), buf[:n]...)
		_ = p2.Close()
	}()
	target, _ := ParseAddress("8.8.8.8:53")
	_, _ = ClientHandshake(p1, ClientHandshakeOptions{
		ServerPublicKey: sPub,
		UserID:          "dev-1",
		UserPSK:         psk,
		TargetAddr:      target,
	})
	_ = p1.Close()
	wg.Wait()

	if len(captured) == 0 {
		t.Fatal("failed to capture client handshake packet")
	}

	prof := obfs.DeriveProfile(sPub, "")
	if !obfs.IsAllPrintableASCII(captured[:prof.PrefixLen]) {
		t.Fatal("captured handshake prefix is not printable ASCII")
	}
	if obfs.MaxConsecutivePrintableASCII(captured) < obfs.MinConsecutiveASCII && obfs.LowBitRatio(captured) > 0.34 {
		t.Fatalf("captured handshake failed obfs check: maxASCII=%d lowBit=%.4f",
			obfs.MaxConsecutivePrintableASCII(captured), obfs.LowBitRatio(captured))
	}

	s1, s2 := net.Pipe()
	go func() {
		_, _ = s1.Write(captured)
		_, _ = io.Copy(io.Discard, s1)
	}()
	sc, _, err := ServerHandshake(s2, ServerHandshakeOptions{
		ServerPrivateKey: sPriv,
		ServerPublicKey:  sPub,
		Authenticator:    auth,
		ReplayCache:      rc,
	})
	if err != nil {
		t.Fatalf("first valid handshake should succeed, got %v", err)
	}
	_ = sc.Close()
	_ = s1.Close()

	r1, r2 := net.Pipe()
	go func() {
		_, _ = r1.Write(captured)
		_ = r1.Close()
	}()
	_, _, err = ServerHandshake(r2, ServerHandshakeOptions{
		ServerPrivateKey: sPriv,
		ServerPublicKey:  sPub,
		Authenticator:    auth,
		ReplayCache:      rc,
	})
	_ = r2.Close()
	var hErr *HandshakeError
	if !errors.As(err, &hErr) || !hErr.ShouldDrain {
		t.Fatalf("replayed handshake must return HandshakeError with ShouldDrain=true, got %v", err)
	}

	w1, w2 := net.Pipe()
	go func() {
		_, _ = ClientHandshake(w1, ClientHandshakeOptions{
			ServerPublicKey: sPub,
			UserID:          "dev-1",
			UserPSK:         wrongPSK,
			TargetAddr:      target,
		})
		_ = w1.Close()
	}()
	_, _, err = ServerHandshake(w2, ServerHandshakeOptions{
		ServerPrivateKey: sPriv,
		ServerPublicKey:  sPub,
		Authenticator:    auth,
		ReplayCache:      rc,
	})
	_ = w2.Close()
	if !errors.As(err, &hErr) || !hErr.ShouldDrain {
		t.Fatalf("wrong PSK must return HandshakeError with ShouldDrain=true, got %v", err)
	}
}

func TestUDPTunnelOverTCP(t *testing.T) {
	cConn, sConn, _, cleanup := setupPair(t, mcrypto.CipherAES256GCM, ModeUDP, Address{})
	defer cleanup()

	cUDP := NewUDPTunnelConn(cConn)
	sUDP := NewUDPTunnelConn(sConn)

	dst, _ := ParseAddress("dns.google:53")
	msg := []byte("dns-query-payload-12345")

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		n, addr, err := sUDP.ReadPacket(buf)
		if err != nil {
			errCh <- err
			return
		}
		if addr.String() != "dns.google:53" || !bytes.Equal(buf[:n], msg) {
			errCh <- errors.New("udp packet mismatch on server")
			return
		}
		errCh <- sUDP.WritePacket([]byte("dns-reply-ok"), addr)
	}()

	if err := cUDP.WritePacket(msg, dst); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2048)
	n, from, err := cUDP.ReadPacket(reply)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if from.String() != "dns.google:53" || string(reply[:n]) != "dns-reply-ok" {
		t.Fatalf("unexpected udp reply: from=%s body=%q", from, string(reply[:n]))
	}
}

func TestBulkPrefetchAndBatchWriteAndDeadline(t *testing.T) {
	target, _ := ParseAddress("127.0.0.1:443")
	cConn, sConn, _, cleanup := setupPair(t, mcrypto.CipherAES256GCM, ModeTCP, target)
	defer cleanup()

	// 发送 1.5MB（远超 8 帧 × 16KB 门槛），验证客户端按需触发异步预读且 64KB 合并写出后字节 100% 一致
	const totalSize = 1536 * 1024
	sendData := make([]byte, totalSize)
	if _, err := rand.Read(sendData); err != nil {
		t.Fatal(err)
	}

	writeDone := make(chan error, 1)
	go func() {
		// 按 64KB 写入以覆盖 WriteForEpoch 的多帧合并写出路径
		for off := 0; off < len(sendData); {
			end := off + 64*1024
			if end > len(sendData) {
				end = len(sendData)
			}
			if _, err := sConn.Write(sendData[off:end]); err != nil {
				writeDone <- err
				return
			}
			off = end
		}
		writeDone <- nil
	}()

	got := make([]byte, totalSize)
	if _, err := io.ReadFull(cConn, got); err != nil {
		t.Fatalf("ReadFull 1.5MB failed: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("server write failed: %v", err)
	}
	if !bytes.Equal(got, sendData) {
		t.Fatal("1.5MB bulk prefetch payload mismatch")
	}
	if cConn.prefetchPtr.Load() == nil {
		t.Fatal("expected bulk async prefetcher to activate after 1.5MB transfer")
	}

	// 验证激活异步预读后，并发 SetReadDeadline 能即时超时唤醒而不破坏后续读取
	readErrCh := make(chan error, 1)
	go func() {
		tmp := make([]byte, 128)
		_, err := cConn.Read(tmp)
		readErrCh <- err
	}()
	time.Sleep(15 * time.Millisecond)
	_ = cConn.SetReadDeadline(time.Now())
	select {
	case err := <-readErrCh:
		if !isTimeoutError(err) {
			t.Fatalf("expected timeout error from concurrent SetReadDeadline, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("concurrent SetReadDeadline did not unblock prefetched Read")
	}

	// 清除 deadline 后仍可正常收发下一帧并干净 EOF 退出预读协程
	_ = cConn.SetReadDeadline(time.Time{})
	tailMsg := []byte("after-deadline-ok")
	if _, err := sConn.Write(tailMsg); err != nil {
		t.Fatal(err)
	}
	_ = sConn.CloseWrite()

	tailGot := make([]byte, len(tailMsg))
	if _, err := io.ReadFull(cConn, tailGot); err != nil {
		t.Fatalf("read after deadline failed: %v", err)
	}
	if !bytes.Equal(tailGot, tailMsg) {
		t.Fatalf("tail mismatch: got %q want %q", tailGot, tailMsg)
	}
	var eofBuf [16]byte
	if n, err := cConn.Read(eofBuf[:]); err != io.EOF || n != 0 {
		t.Fatalf("expected clean io.EOF after CloseWrite, got n=%d err=%v", n, err)
	}
	if cConn.prefetchPtr.Load() != nil {
		t.Fatal("expected bulk prefetcher to detach cleanly after EOF")
	}
}

func BenchmarkThroughput(b *testing.B) {
	b.Run("SingleStream_AES256GCM", func(b *testing.B) {
		benchStreams(b, 1, mcrypto.CipherAES256GCM)
	})
	b.Run("MultiStream4_AES256GCM", func(b *testing.B) {
		benchStreams(b, 4, mcrypto.CipherAES256GCM)
	})
	b.Run("SingleStream_ChaCha20Poly1305", func(b *testing.B) {
		benchStreams(b, 1, mcrypto.CipherChaCha20Poly1305)
	})
}

func benchStreams(b *testing.B, concurrency int, suite uint8) {
	const chunkSize = 32 * 1024
	payload := make([]byte, chunkSize)
	_, _ = rand.Read(payload)
	target, _ := ParseAddress("127.0.0.1:443")

	type pair struct {
		c       *StreamConn
		s       *StreamConn
		cleanup func()
	}
	pairs := make([]pair, concurrency)
	for i := 0; i < concurrency; i++ {
		c, s, _, cleanup := setupPair(b, suite, ModeTCP, target)
		pairs[i] = pair{c: c, s: s, cleanup: cleanup}
	}
	defer func() {
		for _, p := range pairs {
			p.cleanup()
		}
	}()

	var recvWG sync.WaitGroup
	for _, p := range pairs {
		recvWG.Add(1)
		go func(sc *StreamConn) {
			defer recvWG.Done()
			buf := make([]byte, chunkSize)
			for {
				if _, err := sc.Read(buf); err != nil {
					return
				}
			}
		}(p.s)
	}

	b.SetBytes(int64(chunkSize * concurrency))
	b.ResetTimer()
	var sendWG sync.WaitGroup
	for _, p := range pairs {
		sendWG.Add(1)
		go func(cc *StreamConn) {
			defer sendWG.Done()
			for i := 0; i < b.N; i++ {
				if _, err := cc.Write(payload); err != nil {
					return
				}
			}
		}(p.c)
	}
	sendWG.Wait()
	b.StopTimer()

	for _, p := range pairs {
		_ = p.c.Close()
	}
	recvWG.Wait()
}

// TestTCPHandshakeGarbageDoesNotPolluteReplayCache 验证 P1-2：
// 公网扫描器发送大量随机垃圾首包不会写入并刷满轮转 ReplayCache，合法握手重放仍被 100% 拦截。
func TestTCPHandshakeGarbageDoesNotPolluteReplayCache(t *testing.T) {
	sPriv, sPub, _ := mcrypto.GenerateKeyPair()
	psk, _ := mcrypto.GeneratePSK()
	auth := &staticAuth{users: map[string][]byte{"dev-rc": psk}}
	// 故意使用极小容量 (cap=16)：如果未认证垃圾包提前写入，60 次扫描就会把缓存翻倍轮转两次彻底清空历史记录！
	rc := mcrypto.NewReplayCache(16, 5*time.Minute)

	// 1. 先抓取一次合法 ClientHello 并完成首次合法握手（记入 ReplayCache）
	p1, p2 := net.Pipe()
	var captured []byte
	var capWG sync.WaitGroup
	capWG.Add(1)
	go func() {
		defer capWG.Done()
		buf := make([]byte, 2048)
		n, _ := p2.Read(buf)
		captured = append([]byte(nil), buf[:n]...)
		_ = p2.Close()
	}()
	target, _ := ParseAddress("1.1.1.1:443")
	_, _ = ClientHandshake(p1, ClientHandshakeOptions{
		ServerPublicKey: sPub,
		UserID:          "dev-rc",
		UserPSK:         psk,
		TargetAddr:      target,
	})
	_ = p1.Close()
	capWG.Wait()

	s1, s2 := net.Pipe()
	go func() {
		_, _ = s1.Write(captured)
		_, _ = io.Copy(io.Discard, s1)
	}()
	sc, _, err := ServerHandshake(s2, ServerHandshakeOptions{
		ServerPrivateKey: sPriv,
		ServerPublicKey:  sPub,
		Authenticator:    auth,
		ReplayCache:      rc,
	})
	if err != nil {
		t.Fatalf("first valid handshake failed: %v", err)
	}
	_ = sc.Close()
	_ = s1.Close()

	// 2. 用 60 个随机垃圾扫描包轰炸 ServerHandshake（远超 ReplayCache cap=16）
	for i := 0; i < 60; i++ {
		garbage := make([]byte, 128)
		_, _ = rand.Read(garbage)
		g1, g2 := net.Pipe()
		go func() {
			_, _ = g1.Write(garbage)
			_ = g1.Close()
		}()
		_, _, _ = ServerHandshake(g2, ServerHandshakeOptions{
			ServerPrivateKey: sPriv,
			ServerPublicKey:  sPub,
			Authenticator:    auth,
			ReplayCache:      rc,
		})
		_ = g2.Close()
	}

	// 3. 再次重放首次合法握手：必须仍被 ReplayCache 精准拦截（证明 60 次垃圾扫描零污染！）
	r1, r2 := net.Pipe()
	go func() {
		_, _ = r1.Write(captured)
		_ = r1.Close()
	}()
	_, _, err = ServerHandshake(r2, ServerHandshakeOptions{
		ServerPrivateKey: sPriv,
		ServerPublicKey:  sPub,
		Authenticator:    auth,
		ReplayCache:      rc,
	})
	_ = r2.Close()
	var hErr *HandshakeError
	if !errors.As(err, &hErr) || !hErr.ShouldDrain {
		t.Fatalf("replay record was evicted by unauthenticated garbage! got err=%v", err)
	}
}

// TestStreamConnCloseWhileWriteBlocked 验证 W40 #4：
// 当对端停读导致 StreamConn.Write 持 wMu 阻塞在底层 TCP 写时，并发调用 Close() 必须立刻打断阻塞写并返回，绝不死锁。
func TestStreamConnCloseWhileWriteBlocked(t *testing.T) {
	addr, _ := ParseAddress("example.com:80")
	c, peer, wire, cleanup := setupPair(t, mcrypto.CipherAES256GCM, ModeTCP, addr)
	defer cleanup()

	_ = wire.Conn.(*net.TCPConn).SetWriteBuffer(8192)
	_ = peer.RawConn().(*net.TCPConn).SetReadBuffer(8192)

	writeDone := make(chan error, 1)
	go func() {
		_, werr := c.Write(make([]byte, 8<<20))
		writeDone <- werr
	}()

	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	// 等待写缓冲被塞满、Write 阻塞在底层 raw.Write
	time.Sleep(50 * time.Millisecond)

	closeDone := make(chan struct{})
	go func() {
		_ = c.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(500 * time.Millisecond):
		_ = peer.RawConn().Close()
		t.Fatal("StreamConn.Close deadlocked while Write was blocked")
	}
	select {
	case werr := <-writeDone:
		if werr == nil {
			t.Fatal("expected blocked Write to fail after Close")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("blocked Write did not unblock after StreamConn.Close")
	}
}

// TestPooledConnStaleDeadlineCannotPolluteNextBorrower 验证 W40 #8：
// 旧 PooledConn 归还热池后调用 SetDeadline/SetReadDeadline/SetWriteDeadline 必须返回 net.ErrClosed，
// 绝不可污染复用到同一底层 StreamConn 的新借用者。
func TestPooledConnStaleDeadlineCannotPolluteNextBorrower(t *testing.T) {
	addr, _ := ParseAddress("example.com:80")
	s, _, _, cleanup := setupPair(t, mcrypto.CipherAES256GCM, ModeReusable, addr)
	defer cleanup()

	p := NewIdlePool(2, 5*time.Second, 5*time.Second)
	defer p.Close()

	old := NewReusedPooledConn(p, s, addr)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	nextStream := p.Get()
	if nextStream == nil {
		t.Fatal("expected stream to be returned to idle pool")
	}
	next := NewReusedPooledConn(p, nextStream, addr)

	past := time.Now().Add(-time.Second)
	if err := old.SetDeadline(past); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("stale SetDeadline expected net.ErrClosed, got %v", err)
	}
	if err := old.SetReadDeadline(past); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("stale SetReadDeadline expected net.ErrClosed, got %v", err)
	}
	if err := old.SetWriteDeadline(past); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("stale SetWriteDeadline expected net.ErrClosed, got %v", err)
	}

	if _, err := next.Write([]byte("hello")); err != nil {
		t.Fatalf("next borrower Write was polluted by stale deadline: %v", err)
	}
}

// TestPooledConnWriteAfterCloseWriteRejected 验证 W40 #9：
// 无论复用连接还是同步新建池连接，调用 CloseWrite() 后继续 Write() 必须返回 net.ErrClosed。
func TestPooledConnWriteAfterCloseWriteRejected(t *testing.T) {
	addr, _ := ParseAddress("example.com:80")

	t.Run("ReusedPooledConn", func(t *testing.T) {
		s, _, _, cleanup := setupPair(t, mcrypto.CipherAES256GCM, ModeReusable, addr)
		defer cleanup()
		c := NewReusedPooledConn(nil, s, addr)
		if err := c.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Write([]byte("hello")); !errors.Is(err, net.ErrClosed) || n != 0 {
			t.Fatalf("Write after CloseWrite must fail with net.ErrClosed, got n=%d err=%v", n, err)
		}
	})

	t.Run("SyncFreshPooledConn", func(t *testing.T) {
		s, _, _, cleanup := setupPair(t, mcrypto.CipherAES256GCM, ModeReusable, addr)
		defer cleanup()
		c := NewSyncFreshPooledConn(nil, s, addr)
		if err := c.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Write([]byte("hello")); !errors.Is(err, net.ErrClosed) || n != 0 {
			t.Fatalf("Write after CloseWrite must fail with net.ErrClosed, got n=%d err=%v", n, err)
		}
	})
}
