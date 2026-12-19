package server

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
)

// NewAdminHandler 构造暴露给本机外部控制面的极简 HTTP JSON 管理接口：
//   - GET    /stats[?reset=1]   拉取按用户的上/下行真实流量计数与活跃连接数
//   - POST   /users/sync        热更新完整用户列表，被移除或改密的用户自动踢掉存量连接
//   - DELETE /users/{id}        删除单个用户并立即踢掉其存量连接
func NewAdminHandler(users *UserManager, bearerToken string) http.Handler {
	mux := http.NewServeMux()

	checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if bearerToken == "" {
			return true
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(bearerToken)) != 1 {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		reset := r.URL.Query().Get("reset") == "1" || r.URL.Query().Get("reset") == "true"
		stats := users.SnapshotStats(reset)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"users": stats,
		})
	})

	mux.HandleFunc("/users/sync", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Users *[]UserConfig `json:"users"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024*1024)).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
			return
		}
		if req.Users == nil || *req.Users == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing or null users field"})
			return
		}
		kicked, err := users.SyncUsers(*req.Users)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"users":        len(*req.Users),
			"kicked_conns": kicked,
		})
	})

	mux.HandleFunc("/users/", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		if r.Method != http.MethodDelete {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/users/")
		if id == "" || strings.Contains(id, "/") {
			http.Error(w, `{"error":"invalid user id"}`, http.StatusBadRequest)
			return
		}
		kicked, removed := users.RemoveUser(id)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":           id,
			"removed":      removed,
			"kicked_conns": kicked,
		})
	})

	return mux
}
