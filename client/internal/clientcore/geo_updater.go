package clientcore

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type geoFileSpec struct {
	LocalName   string
	RemoteName  string
	ChecksumExt string
}

// officialGeoFiles 对接 Mihomo 官方规则仓库 MetaCubeX/meta-rules-dat (release 分支与 latest release)。
var officialGeoFiles = []geoFileSpec{
	{LocalName: "geosite.dat", RemoteName: "geosite.dat", ChecksumExt: ".sha256sum"},
	{LocalName: "geoip.dat", RemoteName: "geoip.dat", ChecksumExt: ".sha256sum"},
	{LocalName: "country.mmdb", RemoteName: "country.mmdb", ChecksumExt: ".sha256sum"},
}

// HasGeoFiles 检查核心目录是否已具备智能分流所需的官方 geosite.dat 与 geoip.dat。
func HasGeoFiles(coreDir string) bool {
	for _, name := range []string{"geosite.dat", "geoip.dat"} {
		st, err := os.Stat(filepath.Join(coreDir, name))
		if err != nil || st.Size() < 1024 {
			return false
		}
	}
	return true
}

// UpdateOfficialGeoFiles 从 Mihomo 官方仓库 MetaCubeX/meta-rules-dat 下载并校验 Geo 规则库。
// 自动支持代理优先、GitHub 官方源与 jsDelivr CDN 镜像回退，确保国内网络首次或连接后均可稳定更新。
func UpdateOfficialGeoFiles(
	ctx context.Context,
	coreDir string,
	activeProxyPort int,
	onStatus func(msg string),
) error {
	if err := os.MkdirAll(coreDir, 0o700); err != nil {
		return err
	}

	const ghBase = "https://github.com/" + DefaultGeoRepo + "/releases/latest/download/"
	const cdnBase = "https://cdn.jsdelivr.net/gh/" + DefaultGeoRepo + "@release/"

	clients := httpClientsByPreference(activeProxyPort, 20*time.Second)

	for i, spec := range officialGeoFiles {
		if onStatus != nil {
			onStatus(fmt.Sprintf("正在同步官方 Geo 规则 (%d/%d): %s...", i+1, len(officialGeoFiles), spec.LocalName))
		}

		// 尽力先拉官方 .sha256sum 校验和（若拉到则强制严格验算）
		expectedSHA := ""
		if spec.ChecksumExt != "" {
			for _, u := range []string{ghBase + spec.RemoteName + spec.ChecksumExt, cdnBase + spec.RemoteName + spec.ChecksumExt} {
				for _, cli := range clients {
					if txt, err := fetchTextWithClient(ctx, cli, u); err == nil {
						fields := strings.Fields(txt)
						if len(fields) > 0 && len(strings.TrimSpace(fields[0])) == 64 {
							expectedSHA = strings.ToLower(strings.TrimSpace(fields[0]))
							break
						}
					}
				}
				if expectedSHA != "" {
					break
				}
			}
		}

		targetPath := filepath.Join(coreDir, spec.LocalName)
		// 若本地已存在且与官方最新 SHA-256 一致，跳过重复下载
		if expectedSHA != "" {
			if curSHA, err := ComputeFileSHA256(targetPath); err == nil && strings.EqualFold(curSHA, expectedSHA) {
				continue
			}
		}

		tmpPath := targetPath + ".part"
		urls := []string{
			ghBase + spec.RemoteName,
			cdnBase + spec.RemoteName,
		}
		_, err := downloadURLToFile(ctx, urls, activeProxyPort, tmpPath, expectedSHA, func(dl, tot int64) {
			if onStatus != nil && tot > 0 {
				pct := int(dl * 100 / tot)
				onStatus(fmt.Sprintf("正在下载官方 %s (%d%%)...", spec.LocalName, pct))
			}
		})
		if err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("下载官方 %s 失败: %w", spec.LocalName, err)
		}

		if st, sErr := os.Stat(tmpPath); sErr != nil || st.Size() < 1024 {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("下载的 %s 文件异常", spec.LocalName)
		}
		if err := os.Rename(tmpPath, targetPath); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("保存 %s 失败: %w", spec.LocalName, err)
		}
	}
	return nil
}
