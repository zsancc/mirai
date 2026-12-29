package udpproto

import (
	"testing"
	"time"
)

func TestSessionReuseAfterSilence(t *testing.T) {
	now := time.Now()
	s := &Session{isClient: true, rttStats: NewRTTStats()}
	s.cfg.EnablePortRotate = true
	s.cfg.BlackholeTimeout = defaultBlackholeTimeout
	s.lastRecvAt.Store(now.Add(-time.Minute).UnixNano())
	if s.Unresponsive() {
		t.Fatal("quiet session treated as a dead path")
	}
	s.unackedOutSince.Store(now.Add(-time.Second).UnixNano())
	if s.Unresponsive() {
		t.Fatal("first request after idle must get a reply window")
	}
	s.recoveryStartedAt.Store(now.Add(-time.Second).UnixNano())
	s.unackedOutSince.Store(0)
	if s.Unresponsive() {
		t.Fatal("migration has not had a full reply window")
	}
	s.recoveryStartedAt.Store(now.Add(-3 * time.Second).UnixNano())
	if !s.Unresponsive() {
		t.Fatal("clearing the per-port timer must not clear continuous silence")
	}
	s.lastRecvAt.Store(now.UnixNano())
	if s.Unresponsive() {
		t.Fatal("authenticated reply must restore reuse")
	}
	s.cfg.EnablePortRotate = false
	s.lastRecvAt.Store(now.Add(-time.Minute).UnixNano())
	s.unackedOutSince.Store(now.Add(-2 * time.Second).UnixNano())
	if s.Unresponsive() {
		t.Fatal("disabled migration must still allow both windows")
	}
	s.unackedOutSince.Store(now.Add(-5 * time.Second).UnixNano())
	if !s.Unresponsive() {
		t.Fatal("disabled migration must not disable recovery")
	}
	s.cfg.EnablePortRotate = true
	s.rttStats.Update(time.Second, 0, now.UnixNano())
	if s.Unresponsive() {
		t.Fatal("high RTT requires at least two probe timeouts after migration")
	}
}

// 确认失联后立即通知一次，之后按 5s、10s 退避重复；收到回包后不再通知。
func TestSessionUnresponsiveNotifyBackoff(t *testing.T) {
	now := time.Now()
	fired := make(chan *Session, 8)
	s := &Session{isClient: true, rttStats: NewRTTStats()}
	s.cfg.EnablePortRotate = true
	s.cfg.BlackholeTimeout = defaultBlackholeTimeout
	s.cfg.OnUnresponsive = func(x *Session) { fired <- x }
	s.lastRecvAt.Store(now.Add(-time.Minute).UnixNano())
	start := now.Add(-3 * time.Second)
	s.recoveryStartedAt.Store(start.UnixNano())
	if !s.SilentSince().Equal(time.Unix(0, start.UnixNano())) {
		t.Fatalf("SilentSince=%v want %v", s.SilentSince(), start)
	}

	check := func(at time.Time, want bool, msg string) {
		t.Helper()
		s.notifyIfUnresponsive(at.UnixNano())
		wait := 50 * time.Millisecond
		if want {
			wait = time.Second
		}
		select {
		case got := <-fired:
			if !want {
				t.Fatalf("%s：不应通知", msg)
			}
			if got != s {
				t.Fatalf("%s：通知了错误的会话", msg)
			}
		case <-time.After(wait):
			if want {
				t.Fatalf("%s：未收到通知", msg)
			}
		}
	}
	check(now, true, "首次确认失联")
	check(now.Add(4*time.Second), false, "第一次退避 5s 内")
	check(now.Add(5*time.Second), true, "第一次退避到期")
	check(now.Add(14*time.Second), false, "第二次退避 10s 内")
	check(now.Add(15*time.Second), true, "第二次退避到期")

	s.lastRecvAt.Store(time.Now().UnixNano())
	if !s.SilentSince().IsZero() {
		t.Fatal("收到回包后不应再报告失联起点")
	}
	check(now.Add(time.Minute), false, "收到回包后")
}
