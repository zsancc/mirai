package udpproto

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/protocol"
)

func TestMandatoryInitialWindows(t *testing.T) {
	for _, data := range [][]byte{nil, make([]byte, 15), make([]byte, 16), make([]byte, 17), appendInitialWindows(nil, 4<<20, 3<<20)[:8]} {
		if _, _, err := parseInitialWindows(data); !errors.Is(err, ErrInvalidHandshake) {
			t.Fatalf("accepted invalid window pair %x", data)
		}
	}
	b := appendInitialWindows(nil, 0, 0)
	if c, s, err := parseInitialWindows(b); err != nil || c != defaultMaxConnRecvWindow || s != defaultMaxStreamRecvWindow {
		t.Fatalf("invalid defaults: %d %d %v", c, s, err)
	}
	b[0], b[8] = 0, 1
	if _, _, err := parseInitialWindows(b); !errors.Is(err, ErrInvalidHandshake) {
		t.Fatal("stream window exceeds connection window")
	}
}

// 先握手，再添加会话挤占同一预算，最后在首个会话上建流。
func windowPeers(t *testing.T, count int, streamWindow uint64) (*Session, *Session) {
	t.Helper()
	priv, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := mcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan *Session, count)
	srv, err := NewUDPServer(UDPServerConfig{
		ServerPrivateKey: priv, ServerPublicKey: pub, Authenticator: testAuth{"flow": psk},
		MaxConnRecvWindow: 4 << 20, MaxStreamRecvWindow: streamWindow, TotalWindowBudget: 8 << 20,
		OnSessionAccept: func(_ string, s *Session) (SessionHooks, bool) { accepted <- s; return SessionHooks{}, true },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go srv.ServeConn(ln)
	var first, peer *Session
	for i := 0; i < count; i++ {
		c, _, err := DialSession(context.Background(), DialOptions{
			ServerAddr: ln.LocalAddr().String(), ServerPublicKey: pub, UserID: "flow", UserPSK: psk,
			DisableKeepAlive: true, DisablePortRotate: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		s := <-accepted
		if i == 0 {
			first, peer = c, s
		}
	}
	return first, peer
}

func TestReorderedDataAfterBudgetShrink(t *testing.T) {
	c, s := windowPeers(t, 4, 3<<20)
	if c.peerInitStreamWin != 3<<20 || s.effectiveStreamRecvWindow() != 1536<<10 {
		t.Fatal("budget did not shrink after handshake")
	}
	// 直接投递已加密包，精确控制乱序。包号仍由客户端分配，避免与关闭包重复。
	feed := func(frame []byte) {
		t.Helper()
		pn := c.sentTracker.AllocPktNum()
		wire, err := c.sendCipher.SealPacket(nil, [4]byte{}, pn, 0, frame, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.HandleRawPacket(wire, netip.AddrPort{}); err != nil {
			t.Fatal(err)
		}
	}
	target, _ := protocol.ParseAddress("upload.test:443")
	op, err := AppendStreamOpenFrame(nil, StreamOpenFrame{StreamID: 1, Target: target, InitWindow: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	feed(op)
	const size = 1800 << 10
	want := make([]byte, size)
	for i := 1024; i <= size; i += 1024 {
		off := i % size
		chunk := want[off : off+1024]
		chunk[0] = byte(i / 1024)
		feed(AppendStreamDataFrame(nil, StreamDataFrame{StreamID: 1, Offset: uint64(off), Data: chunk, Fin: off+1024 == size}))
	}
	ack, ok := s.recvAck.BuildAckFrameInto(nil, MaxAckRanges, time.Now().UnixNano())
	if !ok || len(ack.Ranges) != 1 || ack.Ranges[0] != (AckRange{Start: 1, End: 1801}) {
		t.Fatalf("unexpected ACK %v", ack)
	}
	st := s.getOrCreatePendingStream(1)
	st.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ACKed all data but read %d/%d: %v", len(got), size, err)
	}
}

func TestSmallWindowProgress(t *testing.T) {
	c, s := windowPeers(t, 1, 64<<10)
	addr, _ := protocol.ParseAddress("upload.test:80")
	st, err := c.OpenStream(addr)
	if err != nil {
		t.Fatal(err)
	}
	dst := s.getOrCreatePendingStream(st.ID())
	want := bytes.Repeat([]byte("data"), 128<<10)
	st.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err = st.Write(want); err != nil {
		t.Fatal(err)
	}
	if err = st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	dst.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(dst)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("64 KiB window stalled at %d: %v", len(got), err)
	}
}

func TestPureAckRingProgress(t *testing.T) {
	tr := NewSentPacketTrackerWithMaxCap(4096)
	now := time.Now().UnixNano()
	sendACKs := func() {
		for i := 0; i < 9000; i++ {
			tr.AllocAndTrackSent(48, false, uint64(i+1), nil, now)
		}
	}
	sendACKs()
	if !tr.HasRingCapacity() || tr.InFlightBytes() != 0 || len(tr.ring) != initSentRingCap {
		t.Fatal("pure ACKs occupied send ring")
	}
	n := tr.AllocAndTrackSent(128, true, 0, []ReliableFrame{{Kind: RFStreamFin, StreamID: 7}}, now)
	sendACKs()
	if tr.InFlightBytes() != 128 {
		t.Fatal("pure ACKs evicted a reliable packet")
	}
	out := tr.OnAckReceived(AckFrame{LargestAcked: n, Ranges: []AckRange{{Start: n, End: n}}}, NewRTTStats(), now+1)
	if out.AckedBytes != 128 || !tr.HasRingCapacity() {
		t.Fatalf("ring did not recover: %+v", out)
	}
}

func TestDatagramDeadlineBroadcast(t *testing.T) {
	s := newSession(9, "u", true, nil, netip.AddrPort{}, nil, nil, SessionConfig{})
	defer s.Close()
	d, err := s.OpenDatagram()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	results := make(chan error, 4)
	for i := 0; i < cap(results); i++ {
		go func() { _, _, err := d.ReadFrom(make([]byte, 8)); results <- err }()
	}
	time.Sleep(20 * time.Millisecond)
	d.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	d.SetReadDeadline(time.Time{})
	select {
	case err := <-results:
		t.Fatalf("cleared deadline fired: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	d.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	timeout := time.After(time.Second)
	for i := 0; i < cap(results); i++ {
		select {
		case err := <-results:
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				t.Fatalf("unexpected read result %v", err)
			}
		case <-timeout:
			t.Fatalf("only %d reads woke up", i)
		}
	}
}
