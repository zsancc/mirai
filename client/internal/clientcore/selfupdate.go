package clientcore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/zsancc/mirai/client/internal/version"
)

const minClientExeBytes = 4096

// StagedClientUpdate 表示已从 GitHub Release 下载并校验通过、等待原地替换的客户端新版本元数据。
type StagedClientUpdate struct {
	Version       string `json:"version"`
	Notes         string `json:"notes,omitempty"`
	PackageSHA256 string `json:"packageSha256,omitempty"`
	ExeSHA256     string `json:"exeSha256"`
	FilePath      string `json:"filePath"`
	StagedAt      int64  `json:"stagedAt"`
}

// ApplyUpdateResult 记录一次原地热替换更新的执行结果。
type ApplyUpdateResult struct {
	NewExePath  string
	BackupPath  string
	Relocated   bool
	PathChanged bool
	Version     string
}

var (
	selfSHAOnce sync.Once
	selfSHAVal  string
)

func CurrentExecutablePath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if realPath, err := filepath.EvalSymlinks(p); err == nil && realPath != "" {
		return realPath, nil
	}
	return p, nil
}

func CurrentExecutableSHA256() string {
	selfSHAOnce.Do(func() {
		p, err := CurrentExecutablePath()
		if err != nil {
			return
		}
		if sum, err := ComputeFileSHA256(p); err == nil {
			selfSHAVal = sum
		}
	})
	return selfSHAVal
}

func ComputeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func ValidateClientExecutableFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Size() < minClientExeBytes {
		return fmt.Errorf("更新包文件不完整 (%d 字节)", st.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return err
	}
	switch ClientPlatform {
	case "windows":
		if magic[0] != 'M' || magic[1] != 'Z' {
			return errors.New("更新文件不是合法的 Windows PE (.exe) 程序")
		}
	case "android":
		if string(magic[:]) != "PK\x03\x04" {
			return errors.New("更新文件不是合法的 Android APK 安装包")
		}
	case "linux":
		if string(magic[:]) != "\x7fELF" {
			return errors.New("更新文件不是合法的 Linux ELF 程序")
		}
	}
	return nil
}

func LoadStagedClientUpdate(paths Paths) (*StagedClientUpdate, error) {
	raw, err := os.ReadFile(paths.StagedUpdateFile)
	if err != nil {
		return nil, err
	}
	var st StagedClientUpdate
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if strings.TrimSpace(st.Version) == "" || strings.TrimSpace(st.FilePath) == "" || strings.TrimSpace(st.ExeSHA256) == "" {
		return nil, errors.New("暂存更新元数据不完整")
	}
	if err := ValidateClientExecutableFile(st.FilePath); err != nil {
		return nil, err
	}
	gotSHA, err := ComputeFileSHA256(st.FilePath)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(gotSHA, st.ExeSHA256) {
		return nil, errors.New("暂存更新文件哈希校验失败")
	}
	return &st, nil
}

func SaveStagedClientUpdate(paths Paths, st *StagedClientUpdate) error {
	if st == nil {
		return nil
	}
	if err := os.MkdirAll(paths.UpdateDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := paths.StagedUpdateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, paths.StagedUpdateFile)
}

func ClearStagedClientUpdate(paths Paths) {
	if raw, err := os.ReadFile(paths.StagedUpdateFile); err == nil {
		var st StagedClientUpdate
		if json.Unmarshal(raw, &st) == nil && st.FilePath != "" {
			_ = os.Remove(st.FilePath)
		}
	}
	_ = os.Remove(paths.StagedUpdateFile)
}

func CleanupOldExecutable() {
	exePath, err := CurrentExecutablePath()
	if err != nil || exePath == "" {
		return
	}
	cleanupOldExecutableAt(exePath)
}

func isManagedBackupFileName(baseName string) bool {
	low := strings.ToLower(strings.TrimSpace(baseName))
	if !(strings.HasSuffix(low, ".old") || strings.HasSuffix(low, ".new")) {
		return false
	}
	return strings.HasPrefix(low, "mirai-desktop") || strings.HasPrefix(low, "mirai-client")
}

func cleanupOldExecutableAt(exePath string) {
	candidates := make([]string, 0, 4)
	seen := make(map[string]bool)
	add := func(p string) {
		clean := filepath.Clean(p)
		key := clean
		if runtime.GOOS == "windows" {
			key = strings.ToLower(clean)
		}
		if seen[key] {
			return
		}
		seen[key] = true
		candidates = append(candidates, clean)
	}

	add(exePath + ".new")
	add(exePath + ".old")
	dir := filepath.Dir(exePath)
	if entries, err := os.ReadDir(dir); err == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			if isManagedBackupFileName(ent.Name()) {
				add(filepath.Join(dir, ent.Name()))
			}
		}
	}

	for _, p := range candidates {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if strings.HasSuffix(strings.ToLower(p), ".new") {
			_ = os.Remove(p)
			continue
		}
		for i := 0; i < 10; i++ {
			if err := os.Remove(p); err == nil || os.IsNotExist(err) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
}

func sanitizeVersionFileToken(ver string) string {
	v := version.Normalize(ver)
	if v == "" {
		return "latest"
	}
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, v)
}

// StageGitHubClientUpdate 从 GitHub Release 下载对应平台安装包，校验 SHA-256 与魔数后暂存就绪。
func StageGitHubClientUpdate(
	ctx context.Context,
	paths Paths,
	rel *GitHubReleaseInfo,
	activeProxyPort int,
	onProgress func(downloaded, total int64),
) (*StagedClientUpdate, error) {
	if rel == nil || strings.TrimSpace(rel.AssetURL) == "" || strings.TrimSpace(rel.Version) == "" {
		return nil, errors.New("无效的 GitHub 发布包信息")
	}

	if existing, err := LoadStagedClientUpdate(paths); err == nil {
		sameVer := version.Compare(existing.Version, rel.Version) == 0
		sameHash := rel.AssetSHA256 == "" || strings.EqualFold(existing.ExeSHA256, rel.AssetSHA256)
		if sameVer && sameHash {
			existing.Notes = rel.Notes
			_ = SaveStagedClientUpdate(paths, existing)
			return existing, nil
		}
	}

	if err := os.MkdirAll(paths.UpdateDir, 0o700); err != nil {
		return nil, err
	}

	ext := ""
	switch ClientPlatform {
	case "windows":
		ext = ".exe"
	case "android":
		ext = ".apk"
	}
	targetFile := filepath.Join(paths.UpdateDir, fmt.Sprintf("mirai-desktop-v%s%s", sanitizeVersionFileToken(rel.Version), ext))
	tmpPart := targetFile + ".part"
	defer os.Remove(tmpPart)

	gotSHA, err := downloadURLToFile(ctx, []string{rel.AssetURL}, activeProxyPort, tmpPart, rel.AssetSHA256, onProgress)
	if err != nil {
		return nil, err
	}
	if err := ValidateClientExecutableFile(tmpPart); err != nil {
		return nil, err
	}
	if ClientPlatform != "windows" && ClientPlatform != "android" {
		_ = os.Chmod(tmpPart, 0o755)
	}

	if entries, rErr := os.ReadDir(paths.UpdateDir); rErr == nil {
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasPrefix(name, "mirai-desktop-") && !strings.HasSuffix(name, ".part") {
				p := filepath.Join(paths.UpdateDir, name)
				if p != targetFile {
					_ = os.Remove(p)
				}
			}
		}
	}

	_ = os.Remove(targetFile)
	if err := os.Rename(tmpPart, targetFile); err != nil {
		return nil, err
	}

	staged := &StagedClientUpdate{
		Version:       rel.Version,
		Notes:         rel.Notes,
		PackageSHA256: gotSHA,
		ExeSHA256:     gotSHA,
		FilePath:      targetFile,
		StagedAt:      time.Now().Unix(),
	}
	if err := SaveStagedClientUpdate(paths, staged); err != nil {
		return nil, err
	}
	return staged, nil
}

func copyFileWithSHA256(src, dst string, mode os.FileMode) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, h), in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(dst)
		if copyErr != nil {
			return "", copyErr
		}
		if syncErr != nil {
			return "", syncErr
		}
		return "", closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sameExecutablePath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// ApplyStagedClientUpdateToTarget 将已校验的暂存更新包原地原子替换到 targetExePath。
func ApplyStagedClientUpdateToTarget(paths Paths, staged *StagedClientUpdate, targetExePath string) (*ApplyUpdateResult, error) {
	if staged == nil {
		return nil, errors.New("没有就绪的客户端更新包")
	}
	if err := ValidateClientExecutableFile(staged.FilePath); err != nil {
		return nil, err
	}
	gotSHA, err := ComputeFileSHA256(staged.FilePath)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(gotSHA, staged.ExeSHA256) {
		return nil, errors.New("更新包二次校验失败，已终止替换")
	}
	if strings.TrimSpace(targetExePath) == "" {
		targetExePath, err = CurrentExecutablePath()
		if err != nil {
			return nil, err
		}
	}

	res, err := replaceExecutableInPlace(staged, targetExePath, targetExePath)
	if err == nil {
		ClearStagedClientUpdate(paths)
		return res, nil
	}

	fallbackDir := filepath.Join(paths.RootDir, "app")
	fallbackPath := filepath.Join(fallbackDir, filepath.Base(targetExePath))
	if sameExecutablePath(fallbackPath, targetExePath) {
		return nil, fmt.Errorf("原地替换客户端失败: %w", err)
	}
	res2, err2 := replaceExecutableInPlace(staged, fallbackPath, fallbackPath)
	if err2 != nil {
		return nil, fmt.Errorf("原地替换失败 (%v)，回退目录安装亦失败 (%v)", err, err2)
	}
	res2.Relocated = true
	res2.PathChanged = true
	ClearStagedClientUpdate(paths)
	return res2, nil
}

func replaceExecutableInPlace(staged *StagedClientUpdate, currentExePath, destExePath string) (*ApplyUpdateResult, error) {
	newPath := destExePath + ".new"
	copiedSHA, err := copyFileWithSHA256(staged.FilePath, newPath, 0o755)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(copiedSHA, staged.ExeSHA256) {
		_ = os.Remove(newPath)
		return nil, errors.New("写入目标卷后 SHA-256 校验不一致")
	}

	oldPath := currentExePath + ".old"
	_ = os.Remove(oldPath)

	hadOriginal := false
	if _, statErr := os.Stat(currentExePath); statErr == nil {
		hadOriginal = true
		if err := os.Rename(currentExePath, oldPath); err != nil {
			_ = os.Remove(newPath)
			return nil, fmt.Errorf("重命名旧程序失败: %w", err)
		}
	}

	if err := os.Rename(newPath, destExePath); err != nil {
		_ = os.Remove(newPath)
		if hadOriginal {
			_ = os.Rename(oldPath, currentExePath)
		}
		return nil, fmt.Errorf("切换到新程序失败: %w", err)
	}

	return &ApplyUpdateResult{
		NewExePath:  destExePath,
		BackupPath:  oldPath,
		PathChanged: false,
		Version:     staged.Version,
	}, nil
}

func CheckStartupStagedUpdate(paths Paths) *StagedClientUpdate {
	staged, err := LoadStagedClientUpdate(paths)
	if err != nil {
		return nil
	}
	if version.Compare(staged.Version, ClientVersion) <= 0 {
		ClearStagedClientUpdate(paths)
		return nil
	}
	selfSHA := CurrentExecutableSHA256()
	if selfSHA != "" && strings.EqualFold(selfSHA, staged.ExeSHA256) {
		ClearStagedClientUpdate(paths)
		return nil
	}
	return staged
}
