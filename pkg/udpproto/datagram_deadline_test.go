package udpproto

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestDatagramDeadlineRefresh(t *testing.T) {
	d := newDatagramConn(nil, 1)
	defer d.SetReadDeadline(time.Time{})
	future := time.Now().Add(time.Hour)
	if n := testing.AllocsPerRun(100, func() {
		if err := d.SetReadDeadline(future); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Fatalf("datagram deadline refresh allocated %v", n)
	}
}

func TestDatagramDeadlineReschedule(t *testing.T) {
	d := newDatagramConn(nil, 1)
	defer d.SetReadDeadline(time.Time{})
	set := func(delay time.Duration) {
		t.Helper()
		if err := d.SetReadDeadline(time.Now().Add(delay)); err != nil {
			t.Fatal(err)
		}
	}
	set(time.Hour)
	ch := d.deadlineCh
	set(2 * time.Hour)
	set(20 * time.Millisecond)
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("shortening the deadline failed to wake the original readers")
	}
	set(time.Hour)
	if d.deadlineCh == ch {
		t.Fatal("renewal reused an expired channel")
	}
	current := d.deadlineCh
	set(time.Hour)
	set(-time.Second)
	select {
	case <-current:
	default:
		t.Fatal("past deadline failed to wake renewed readers")
	}
}

func TestDatagramDeadlineConcurrentClose(t *testing.T) {
	s := newSession(1, "test", true, nil, netip.AddrPort{}, nil, nil, SessionConfig{})
	defer s.Close()
	d, err := s.OpenDatagram()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.SetReadDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var writers sync.WaitGroup
	start := make(chan struct{})
	for range 4 {
		writers.Add(1)
		go func() {
			defer writers.Done()
			<-start
			for range 100 {
				err := d.SetReadDeadline(time.Now().Add(time.Hour))
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	reader := make(chan error, 1)
	go func() {
		_, _, err := d.ReadFrom(make([]byte, 1))
		reader <- err
	}()
	close(start)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	writers.Wait()
	select {
	case err := <-reader:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("close did not wake reader")
	}
	if err := d.SetReadDeadline(time.Now().Add(time.Hour)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("refresh after close returned %v", err)
	}
}

func BenchmarkDatagramDeadlineRefresh(b *testing.B) {
	d := newDatagramConn(nil, 1)
	defer d.SetReadDeadline(time.Time{})
	if err := d.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := d.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
			b.Fatal(err)
		}
	}
}
