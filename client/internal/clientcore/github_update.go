package clientcore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zsancc/mirai/client/internal/version"
)

// GitHubReleaseInfo 描述从 GitHub Releases API 解析出的客户端更新元数据。
type GitHubReleaseInfo struct {
	Version      string
	TagName      string
	ReleaseURL   string
	Notes        string
	AssetName    string
	AssetURL     string
	AssetSHA256  string
	PublishedAt  string
}

// ExpectedReleaseAssetName 返回当前运行平台对应的 GitHub Release 客户端资产名。
func ExpectedReleaseAssetName(platform, arch string) string {
	switch platform {
	case "windows":
		if arch == "arm64" {
			return "mirai-desktop-windows-arm64.exe"
		}
		return "mirai-desktop-windows-amd64.exe"
	case "linux":
		if arch == "arm64" {
			return "mirai-desktop-linux-arm64"
		}
		return "mirai-desktop-linux-amd64"
	case "android":
		return "mirai-android-arm64.apk"
	default:
		return ""
	}
}

// newHTTPClientForProxy 构造直连或经本地混合代理端口访问的 HTTP 客户端。
func newHTTPClientForProxy(proxyPort int, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	if proxyPort > 0 {
		u, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort))
		tr.Proxy = http.ProxyURL(u)
	} else {
		tr.Proxy = nil
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

// httpClientsByPreference 返回候选网络路径列表：已连接代理时优先经本地混合代理访问 GitHub（国内直连成功率低），失败再回退直连；未连接时直连。
func httpClientsByPreference(activeProxyPort int, timeout time.Duration) []*http.Client {
	if activeProxyPort > 0 {
		return []*http.Client{
			newHTTPClientForProxy(activeProxyPort, timeout),
			newHTTPClientForProxy(0, timeout),
		}
	}
	return []*http.Client{
		newHTTPClientForProxy(0, timeout),
	}
}

// CheckLatestGitHubRelease 查询 zsancc/mirai 最新 GitHub Release，解析对应平台资产和 SHA256SUMS.txt 摘要。
func CheckLatestGitHubRelease(ctx context.Context, repo string, activeProxyPort int) (*GitHubReleaseInfo, error) {
	if strings.TrimSpace(repo) == "" {
		repo = DefaultGitHubRepo
	}
	assetName := ExpectedReleaseAssetName(ClientPlatform, ClientArch)
	if assetName == "" {
		return nil, fmt.Errorf("当前平台 (%s/%s) 暂不支持自动更新", ClientPlatform, ClientArch)
	}

	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	var lastErr error
	for _, cli := range httpClientsByPreference(activeProxyPort, 20*time.Second) {
		info, err := fetchGitHubReleaseWithClient(ctx, cli, apiURL, assetName)
		if err == nil {
			return info, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("检查 GitHub 更新失败")
	}
	return nil, lastErr
}

func fetchGitHubReleaseWithClient(ctx context.Context, cli *http.Client, apiURL, assetName string) (*GitHubReleaseInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mirai-Client/"+ClientVersion)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
	}

	var payload struct {
		TagName     string `json:"tag_name"`
		HTMLURL     string `json:"html_url"`
		Body        string `json:"body"`
		Draft       bool   `json:"draft"`
		Prerelease  bool   `json:"prerelease"`
		PublishedAt string `json:"published_at"`
		Assets      []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Digest             string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.Draft || payload.Prerelease || strings.TrimSpace(payload.TagName) == "" {
		return nil, errors.New("未找到正式发布版本")
	}

	var assetURL, assetDigest, sumsURL string
	for _, a := range payload.Assets {
		if a.Name == assetName {
			assetURL = a.BrowserDownloadURL
			if after, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(a.Digest)), "sha256:"); ok && len(after) == 64 {
				assetDigest = after
			}
		} else if a.Name == "SHA256SUMS.txt" {
			sumsURL = a.BrowserDownloadURL
		}
	}
	if assetURL == "" {
		return nil, fmt.Errorf("最新版本 %s 未包含当前平台文件 %s", payload.TagName, assetName)
	}

	// 若 GitHub API 未直接带 digest 字段，则从 SHA256SUMS.txt 解析对应文件的 SHA-256。
	if assetDigest == "" && sumsURL != "" {
		if sums, err := fetchTextWithClient(ctx, cli, sumsURL); err == nil {
			if parsed := parseSHA256SumsFile(sums, assetName); parsed != "" {
				assetDigest = parsed
			}
		}
	}

	notes := strings.TrimSpace(payload.Body)
	if len(notes) > 280 {
		notes = notes[:280] + "..."
	}

	return &GitHubReleaseInfo{
		Version:     version.Normalize(payload.TagName),
		TagName:     payload.TagName,
		ReleaseURL:  payload.HTMLURL,
		Notes:       notes,
		AssetName:   assetName,
		AssetURL:    assetURL,
		AssetSHA256: assetDigest,
		PublishedAt: payload.PublishedAt,
	}, nil
}

func fetchTextWithClient(ctx context.Context, cli *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mirai-Client/"+ClientVersion)
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// parseSHA256SumsFile 从标准 sha256sum 输出中提取指定文件名的 64 位小写 SHA-256。
func parseSHA256SumsFile(content, targetName string) string {
	for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		digest := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if len(digest) == 64 && strings.EqualFold(filepath.Base(name), targetName) {
			return digest
		}
	}
	return ""
}

// downloadURLToFile 支持进度回调、SHA-256 严格校验与多路径（代理/直连）重试下载。
func downloadURLToFile(
	ctx context.Context,
	urls []string,
	activeProxyPort int,
	destPath string,
	expectedSHA256 string,
	onProgress func(downloaded, total int64),
) (string, error) {
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	clients := httpClientsByPreference(activeProxyPort, 15*time.Minute)

	var lastErr error
	for _, rawURL := range urls {
		if strings.TrimSpace(rawURL) == "" {
			continue
		}
		for _, cli := range clients {
			gotSHA, err := downloadSingleAttempt(ctx, cli, rawURL, destPath, expectedSHA256, onProgress)
			if err == nil {
				return gotSHA, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("没有可用的下载地址")
	}
	return "", lastErr
}

func downloadSingleAttempt(
	ctx context.Context,
	cli *http.Client,
	rawURL string,
	destPath string,
	expectedSHA256 string,
	onProgress func(downloaded, total int64),
) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mirai-Client/"+ClientVersion)
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("下载失败 HTTP %d (%s)", resp.StatusCode, rawURL)
	}

	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}

	h := sha256.New()
	total := resp.ContentLength
	var downloaded int64
	buf := make([]byte, 64*1024)
	lastNotify := time.Time{}

	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := f.Write(buf[:n]); wErr != nil {
				_ = f.Close()
				_ = os.Remove(destPath)
				return "", wErr
			}
			_, _ = h.Write(buf[:n])
			downloaded += int64(n)
			if onProgress != nil && (lastNotify.IsZero() || time.Since(lastNotify) >= 120*time.Millisecond) {
				onProgress(downloaded, total)
				lastNotify = time.Now()
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = f.Close()
			_ = os.Remove(destPath)
			return "", rErr
		}
	}
	if onProgress != nil {
		onProgress(downloaded, total)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(destPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(destPath)
		return "", err
	}

	gotSHA := hex.EncodeToString(h.Sum(nil))
	if expectedSHA256 != "" && !strings.EqualFold(gotSHA, expectedSHA256) {
		_ = os.Remove(destPath)
		return "", fmt.Errorf("SHA-256 校验不一致（期望 %s，实际 %s）", expectedSHA256[:12], gotSHA[:12])
	}
	return gotSHA, nil
}
