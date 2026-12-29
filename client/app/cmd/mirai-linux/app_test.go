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

func TestLinuxAppAPIAndAuth(t *testing.T) {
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

	app := &linuxApp{
		engine: eng,
		token:  "linux-test-token",
		webURL: "http://127.0.0.1:17899/?token=linux-test-token",
		hasCap: false,
	}
	h := app.routes()

	// 1. 首页 HTML 不需要 token（由前端自带 token 或校验）
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Mirai") {
		t.Fatalf("unexpected index response: code=%d", rec.Code)
	}

	// 2. 无 token 调用 API 必须 401
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	doAPI := func(method, path string, body any) map[string]any {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("X-Mirai-Token", "linux-test-token")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s status=%d body=%s", method, path, w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode json failed: %v", err)
		}
		return out
	}

	// 3. 导入、列出、导出、删除节点
	pk := strings.Repeat("c", 64)
	psk := strings.Repeat("d", 64)
	link := "mirai://bob:" + psk + "@203.0.113.5:8443?pk=" + pk + "&transport=udp#SG-Node"
	res := doAPI(http.MethodPost, "/api/nodes/import", map[string]any{"text": link})
	if int(res["addedCount"].(float64)) != 1 {
		t.Fatalf("expected addedCount=1, got %v", res["addedCount"])
	}
	list := doAPI(http.MethodGet, "/api/nodes", nil)["profiles"].([]any)
	if len(list) != 1 {
		t.Fatalf("expected 1 node, got %d", len(list))
	}
	id := list[0].(map[string]any)["id"].(string)
	exp := doAPI(http.MethodGet, "/api/nodes/export?id="+id, nil)["link"].(string)
	if !strings.HasPrefix(exp, "mirai://bob:") {
		t.Fatalf("unexpected exported link: %s", exp)
	}
	_ = doAPI(http.MethodPost, "/api/nodes/delete", map[string]any{"id": id})
	list2 := doAPI(http.MethodGet, "/api/nodes", nil)["profiles"].([]any)
	if len(list2) != 0 {
		t.Fatalf("expected 0 nodes after delete, got %d", len(list2))
	}
}
