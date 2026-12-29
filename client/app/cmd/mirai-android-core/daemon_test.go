package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zsancc/mirai/client/internal/clientcore"
)

func TestAndroidDaemonNodeAndPrefsRPC(t *testing.T) {
	dir := t.TempDir()
	autoCheck := false
	eng := clientcore.NewEngineWithOptions(dir, clientcore.EngineOptions{
		EmbeddedCore:    true,
		DisableAutoConn: true,
	})
	defer eng.Close()
	_ = eng.SavePreferences(clientcore.LocalPreferences{
		Mode:            "rule",
		MixedPort:       17890,
		AutoCheckUpdate: &autoCheck,
	})

	d := &androidDaemon{
		engine:         eng,
		secret:         "test-secret-token",
		shutdownSignal: make(chan struct{}),
	}
	h := d.handler()

	// 1. 无 token 请求必须被拒绝
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rec.Code)
	}

	doReq := func(method, path string, body any) map[string]any {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("Authorization", "Bearer test-secret-token")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s status=%d body=%s", method, path, w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode response failed: %v", err)
		}
		return out
	}

	// 2. 导入 mirai:// 链接
	pk := strings.Repeat("a", 64)
	psk := strings.Repeat("b", 64)
	link := "mirai://alice:" + psk + "@198.51.100.10:8443?pk=" + pk + "&transport=auto&udp_ports=40000-40100#Tokyo"
	impResp := doReq(http.MethodPost, "/api/nodes/import", map[string]any{"text": link})
	if int(impResp["importedCount"].(float64)) != 1 {
		t.Fatalf("expected importedCount=1, got %v", impResp["importedCount"])
	}

	// 3. 查询完整节点配置并导出分享链接
	listResp := doReq(http.MethodGet, "/api/nodes", nil)
	nodes := listResp["nodes"].([]any)
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	nodeObj := nodes[0].(map[string]any)
	nodeID := nodeObj["id"].(string)
	if nodeObj["name"] != "Tokyo" || nodeObj["udpPorts"] != "40000-40100" {
		t.Fatalf("unexpected node profile: %+v", nodeObj)
	}

	expResp := doReq(http.MethodGet, "/api/nodes/export?id="+nodeID, nil)
	exported := expResp["link"].(string)
	if !strings.HasPrefix(exported, "mirai://alice:") || !strings.Contains(exported, "udp_ports=40000-40100") {
		t.Fatalf("unexpected exported link: %s", exported)
	}

	// 4. 保存偏好设置并验证绕过应用列表
	prefResp := doReq(http.MethodPost, "/api/prefs", map[string]any{
		"prefs": map[string]any{
			"mode":            "rule",
			"mixedPort":       17891,
			"allowLan":        true,
			"tunMtu":          1380,
			"disableQuic":     true,
			"bypassCidrs":     []string{"203.0.113.10"},
			"bypassApps":      []string{"com.example.backup", "com.example.backup"},
			"theme":           "midnight",
			"autoCheckUpdate": false,
		},
	})
	if int(prefResp["effectiveTunMtu"].(float64)) != 1380 {
		t.Fatalf("expected effectiveTunMtu=1380, got %v", prefResp["effectiveTunMtu"])
	}
	snap := prefResp["snapshot"].(map[string]any)
	savedPrefs := snap["prefs"].(map[string]any)
	apps := savedPrefs["bypassApps"].([]any)
	if len(apps) != 1 || apps[0] != "com.example.backup" {
		t.Fatalf("unexpected cleaned bypassApps: %+v", apps)
	}

	// 5. 删除节点
	delResp := doReq(http.MethodPost, "/api/nodes/delete", map[string]any{"id": nodeID})
	afterSnap := delResp["snapshot"].(map[string]any)
	if len(afterSnap["nodes"].([]any)) != 0 {
		t.Fatalf("expected 0 nodes after delete")
	}
}
