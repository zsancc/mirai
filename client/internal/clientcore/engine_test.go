package clientcore

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/zsancc/mirai/client/internal/sharelink"
)

const (
	testPK  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testPSK = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func TestEngineNodeCRUDAndImportExport(t *testing.T) {
	dir := t.TempDir()
	autoCheckOff := false
	eng := NewEngineWithOptions(dir, EngineOptions{
		EmbeddedCore:    true,
		DisableAutoConn: true,
	})
	defer eng.Close()

	prefs := eng.Snapshot().Prefs
	prefs.AutoCheckUpdate = &autoCheckOff
	if err := eng.SavePreferences(prefs); err != nil {
		t.Fatalf("SavePreferences failed: %v", err)
	}

	link1 := "mirai://alice:" + testPSK + "@example.com:2012?pk=" + testPK + "&transport=auto#HK-01"
	link2 := "mirai://bob:" + testPSK + "@192.0.2.10:2012?pk=" + testPK + "&transport=udp#JP-01"
	added, err := eng.ImportNodesText(link1 + "\n" + link2)
	if err != nil {
		t.Fatalf("ImportNodesText failed: %v", err)
	}
	if len(added) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(added))
	}

	snap := eng.Snapshot()
	if len(snap.Nodes) != 2 || snap.SelectedNode != "HK-01" {
		t.Fatalf("unexpected snapshot: nodes=%d sel=%q", len(snap.Nodes), snap.SelectedNode)
	}

	// 编辑节点并校验持久化重读
	n1 := added[0]
	n1.Name = "HK-01-Renamed"
	n1.Transport = "tcp"
	updated, err := eng.AddOrUpdateNode(n1)
	if err != nil {
		t.Fatalf("AddOrUpdateNode failed: %v", err)
	}
	if updated.Name != "HK-01-Renamed" || eng.Snapshot().SelectedNode != "HK-01-Renamed" {
		t.Fatalf("rename did not update selection: %+v", eng.Snapshot())
	}

	exported, err := eng.ExportNodeLink(updated.ID)
	if err != nil {
		t.Fatalf("ExportNodeLink failed: %v", err)
	}
	reparsed, err := sharelink.ParseLink(exported)
	if err != nil || reparsed.Name != "HK-01-Renamed" || reparsed.Transport != "tcp" {
		t.Fatalf("exported link invalid: %q err=%v", exported, err)
	}

	// 重新加载引擎验证持久化（含 Windows DPAPI 加解密）
	eng2 := NewEngineWithOptions(dir, EngineOptions{EmbeddedCore: true, DisableAutoConn: true})
	defer eng2.Close()
	if len(eng2.ListNodeProfiles()) != 2 {
		t.Fatalf("reloaded engine nodes=%d want 2", len(eng2.ListNodeProfiles()))
	}

	if err := eng2.DeleteNode(updated.ID); err != nil {
		t.Fatalf("DeleteNode failed: %v", err)
	}
	if got := eng2.Snapshot(); len(got.Nodes) != 1 || got.SelectedNode != "JP-01" {
		t.Fatalf("after delete snapshot mismatch: %+v", got)
	}
}

func TestParseSHA256SumsAndStagedUpdateApply(t *testing.T) {
	sample := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  mirai-desktop-windows-amd64.exe\n" +
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *mirai-android-arm64.apk\n"
	if got := parseSHA256SumsFile(sample, "mirai-desktop-windows-amd64.exe"); got != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("unexpected digest: %q", got)
	}
	if got := parseSHA256SumsFile(sample, "mirai-android-arm64.apk"); got != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("unexpected android digest: %q", got)
	}

	// 验证原地替换逻辑（伪造合法 PE/ELF 头部）
	dir := t.TempDir()
	paths := ResolvePaths(dir)
	var payload []byte
	switch ClientPlatform {
	case "windows":
		payload = append([]byte("MZ"), make([]byte, 8192)...)
	case "android":
		payload = append([]byte("PK\x03\x04"), make([]byte, 8192)...)
	default:
		payload = append([]byte("\x7fELF"), make([]byte, 8192)...)
	}
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	stagedPath := filepath.Join(paths.UpdateDir, "mirai-desktop-v1.0.9")
	if err := os.WriteFile(stagedPath, payload, 0o755); err != nil {
		t.Fatal(err)
	}
	staged := &StagedClientUpdate{
		Version:   "1.0.9",
		ExeSHA256: hexSum,
		FilePath:  stagedPath,
	}
	target := filepath.Join(dir, "mirai-desktop.exe")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := ApplyStagedClientUpdateToTarget(paths, staged, target)
	if err != nil {
		t.Fatalf("ApplyStagedClientUpdateToTarget failed: %v", err)
	}
	gotSum, err := ComputeFileSHA256(res.NewExePath)
	if err != nil || gotSum != hexSum {
		t.Fatalf("replaced binary digest mismatch: %q want %q", gotSum, hexSum)
	}
}
