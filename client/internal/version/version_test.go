package version

import "testing"

func TestCompareAndNormalize(t *testing.T) {
	if got := Normalize("v1.19.36-mirai-v1.0.6"); got != "1.19.36-mirai-1.0.6" {
		t.Fatalf("Normalize=%q", got)
	}
	if Compare("v1.0.6", "1.0.5") != 1 {
		t.Fatal("expected v1.0.6 > 1.0.5")
	}
	if Compare("v1.0.6", "1.0.6") != 0 {
		t.Fatal("expected v1.0.6 == 1.0.6")
	}
	if Compare("1.0.6-rc.1", "1.0.6") != -1 {
		t.Fatal("expected prerelease < release")
	}
}
