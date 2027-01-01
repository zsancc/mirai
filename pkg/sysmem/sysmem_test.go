package sysmem

import "testing"

func TestProfileTiers(t *testing.T) {
	cases := []struct {
		mb        uint64
		wantTier  string
		maxWinMB  uint64
		maxCwndMB int
		maxRing   int
		maxGC     int
	}{
		{80, "micro-<=96MB", 4, 4, 4096, 30},
		{128, "tiny-128MB", 6, 6, 8192, 40},
		{256, "small-256MB", 12, 12, 16384, 60},
		{512, "medium-512MB", 16, 16, 32768, 80},
		{1024, "standard-1GB", 20, 20, 32768, 100},
		{1537, "large-2GB+", 24, 24, 32768, 100},
		{2047, "large-2GB+", 24, 24, 32768, 100},
		{2048, "large-2GB+", 64, 24, 32768, 100},
		{4096, "large-2GB+", 64, 24, 32768, 100},
	}
	for _, tc := range cases {
		p := ProfileForBytes(tc.mb * mib)
		if p.TierName != tc.wantTier {
			t.Fatalf("%dMB: got tier %q want %q", tc.mb, p.TierName, tc.wantTier)
		}
		if p.MaxConnWindow != tc.maxWinMB*mib {
			t.Fatalf("%dMB: MaxConnWindow=%d want %dMB", tc.mb, p.MaxConnWindow, tc.maxWinMB)
		}
		if p.MaxCwndBytes != tc.maxCwndMB*mib {
			t.Fatalf("%dMB: MaxCwndBytes=%d want %dMB", tc.mb, p.MaxCwndBytes, tc.maxCwndMB)
		}
		if tc.mb >= 2048 && (p.MaxStreamWindow != 48*mib || p.TotalWindowBudget != 256*mib) {
			t.Fatalf("%dMB: unexpected receive or aggregate limits: %+v", tc.mb, p)
		}
		if p.MaxSentRingCap != tc.maxRing {
			t.Fatalf("%dMB: MaxSentRingCap=%d want %d", tc.mb, p.MaxSentRingCap, tc.maxRing)
		}
		if p.GoGCPercent != tc.maxGC {
			t.Fatalf("%dMB: GoGCPercent=%d want %d", tc.mb, p.GoGCPercent, tc.maxGC)
		}
		if p.MaxStreamWindow >= p.MaxConnWindow || p.MaxStreamWindow == 0 {
			t.Fatalf("%dMB: invalid MaxStreamWindow=%d vs MaxConnWindow=%d", tc.mb, p.MaxStreamWindow, p.MaxConnWindow)
		}
		if p.GoMemLimitBytes <= 0 || uint64(p.GoMemLimitBytes) >= tc.mb*mib {
			t.Fatalf("%dMB: invalid GoMemLimitBytes=%d", tc.mb, p.GoMemLimitBytes)
		}
	}
}
