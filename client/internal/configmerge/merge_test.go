package configmerge

import (
	"strings"
	"testing"

	"github.com/zsancc/mirai/client/internal/sharelink"
)

func TestBuildLocalRuntimeAndSkipGeoFallback(t *testing.T) {
	nodes := []sharelink.NodeProfile{
		{
			Name:      "Tokyo-01",
			Server:    "node.example.com",
			Port:      2012,
			Transport: "auto",
			PublicKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			UserID:    "user1",
			PSK:       "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		},
	}

	out, err := BuildLocalRuntime(nodes, ClientOverrides{
		Mode:             "rule",
		SelectedNode:     "Tokyo-01",
		MixedPort:        17890,
		ControllerPort:   19091,
		ControllerSecret: "sec",
	})
	if err != nil {
		t.Fatalf("BuildLocalRuntime failed: %v", err)
	}
	if !strings.Contains(out, "GEOSITE,cn,DIRECT") || !strings.Contains(out, "device: Mirai") {
		t.Fatalf("unexpected runtime yaml:\n%s", out)
	}

	degraded, err := BuildLocalRuntime(nodes, ClientOverrides{
		Mode:             "rule",
		SelectedNode:     "Tokyo-01",
		MixedPort:        17890,
		ControllerPort:   19091,
		ControllerSecret: "sec",
		SkipGeoRules:     true,
	})
	if err != nil {
		t.Fatalf("BuildLocalRuntime(SkipGeoRules) failed: %v", err)
	}
	if strings.Contains(degraded, "GEOSITE,") || strings.Contains(degraded, "GEOIP,") || strings.Contains(degraded, "geosite:") {
		t.Fatalf("degraded yaml still contains geo refs:\n%s", degraded)
	}
	if !strings.Contains(degraded, "MATCH,PROXY") {
		t.Fatalf("degraded yaml missing MATCH,PROXY")
	}
}
