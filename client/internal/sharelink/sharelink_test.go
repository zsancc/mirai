package sharelink

import (
	"encoding/base64"
	"strings"
	"testing"
)

const (
	testPK  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testPSK = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func TestEncodeAndParseLinkRoundTrip(t *testing.T) {
	orig := NodeProfile{
		Name:        "日本节点-01",
		Server:      "example.com",
		Port:        2012,
		UDPPort:     55524,
		UDPPorts:    "55524-55526",
		Transport:   "auto",
		PublicKey:   testPK,
		UserID:      "alice",
		PSK:         testPSK,
		Cipher:      "chacha20-poly1305",
		ObfsSeed:    "my-seed",
		UDPCC:       "mirai",
		UDPUpMbps:   100,
		UDPDownMbps: 500,
		UDPMTU:      1320,
	}
	link, err := Encode(orig)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	if !strings.HasPrefix(link, "mirai://alice:"+testPSK+"@example.com:2012?") {
		t.Fatalf("unexpected link prefix: %s", link)
	}
	parsed, err := ParseLink(link)
	if err != nil {
		t.Fatalf("ParseLink failed: %v", err)
	}
	if parsed.Name != orig.Name || parsed.Server != orig.Server || parsed.Port != orig.Port ||
		parsed.UDPPort != orig.UDPPort || parsed.UDPPorts != orig.UDPPorts ||
		parsed.Transport != "auto" || parsed.PublicKey != testPK || parsed.UserID != "alice" ||
		parsed.PSK != testPSK || parsed.Cipher != orig.Cipher || parsed.ObfsSeed != orig.ObfsSeed ||
		parsed.UDPUpMbps != 100 || parsed.UDPDownMbps != 500 || parsed.UDPMTU != 1320 {
		t.Fatalf("roundtrip mismatch: got %+v", parsed)
	}

	m, err := parsed.ToMihomoProxyMap()
	if err != nil {
		t.Fatalf("ToMihomoProxyMap failed: %v", err)
	}
	if m["type"] != "mirai" || m["public-key"] != testPK || m["udp-ports"] != "55524-55526" {
		t.Fatalf("unexpected proxy map: %+v", m)
	}
}

func TestParseImportTextMultiAndYAML(t *testing.T) {
	l1 := "mirai://u1:" + testPSK + "@192.0.2.10:2012?pk=" + testPK + "#NodeA"
	l2 := "mirai://u2:" + testPSK + "@[2001:db8::1]:2012?pk=" + testPK + "&transport=udp#NodeB"

	nodes, err := ParseImportText(l1 + "\n\n" + l2)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("multi-line parse failed: len=%d err=%v", len(nodes), err)
	}
	if nodes[1].Server != "2001:db8::1" || nodes[1].Transport != "udp" {
		t.Fatalf("ipv6 node mismatch: %+v", nodes[1])
	}

	b64 := base64.StdEncoding.EncodeToString([]byte(l1 + "\n" + l2))
	nodesB64, err := ParseImportText(b64)
	if err != nil || len(nodesB64) != 2 {
		t.Fatalf("base64 parse failed: len=%d err=%v", len(nodesB64), err)
	}

	yamlText := `
proxies:
  - name: YAML-Mirai
    type: mirai
    server: 198.51.100.5
    port: 2012
    transport: tcp
    public-key: ` + testPK + `
    user-id: dev1
    psk: ` + testPSK + `
`
	nodesYAML, err := ParseImportText(yamlText)
	if err != nil || len(nodesYAML) != 1 || !nodesYAML[0].IsMirai() || nodesYAML[0].Transport != "tcp" {
		t.Fatalf("yaml parse failed: %+v err=%v", nodesYAML, err)
	}
}
