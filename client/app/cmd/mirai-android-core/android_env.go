package main

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	sysDNSMu      sync.RWMutex
	sysDNSServers = []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53"}
)

// initAndroidTLSAndEnv 配置 Android 8-16 系统根证书目录（兼容 Android 14+ Conscrypt APEX 路径），确保纯静态 Go 二进制 HTTPS 校验正常。
func initAndroidTLSAndEnv() {
	if os.Getenv("SSL_CERT_DIR") == "" {
		_ = os.Setenv("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts")
	}
}

// setSystemDNSServers 更新由 Android ConnectivityManager 传入的实时物理网络 DNS 服务器列表。
func setSystemDNSServers(servers []string) {
	cleaned := make([]string, 0, len(servers)+3)
	seen := make(map[string]bool)
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		if !seen[s] {
			seen[s] = true
			cleaned = append(cleaned, s)
		}
	}
	for _, s := range servers {
		add(s)
	}
	add("223.5.5.5:53")
	add("119.29.29.29:53")
	add("1.1.1.1:53")

	sysDNSMu.Lock()
	sysDNSServers = cleaned
	sysDNSMu.Unlock()
}

// installAndroidDefaultResolver 替代不存在的 /etc/resolv.conf，使静态 Go 控制面稳定解析域名。
func installAndroidDefaultResolver() {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			sysDNSMu.RLock()
			targets := append([]string{}, sysDNSServers...)
			sysDNSMu.RUnlock()

			var lastErr error
			for _, addr := range targets {
				c, err := dialer.DialContext(ctx, network, addr)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return dialer.DialContext(ctx, network, "223.5.5.5:53")
		},
	}
}
