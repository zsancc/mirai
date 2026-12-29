package clientcore

import (
	"errors"
	"io"
	"os"
	"strings"
	"time"
)

const DefaultLogTailBytes int64 = 256 * 1024

// LogSnapshot 描述经过尾读、级别与关键字筛选后的内核运行日志视图（Win11 / Linux / Android 跨平台复用）。
type LogSnapshot struct {
	Path       string
	Content    string
	TotalBytes int64
	ModTime    time.Time
	TotalLines int
	MatchLines int
	Truncated  bool
}

// DetectLogLevel 识别 Mihomo 日志行所属级别（error / warn / info / debug / other）。
func DetectLogLevel(line string) string {
	low := strings.ToLower(strings.TrimSpace(line))
	if low == "" {
		return "other"
	}
	switch {
	case strings.Contains(low, "level=fatal"),
		strings.Contains(low, "level=panic"),
		strings.Contains(low, "level=error"),
		strings.HasPrefix(low, "fata["),
		strings.HasPrefix(low, "erro["),
		strings.Contains(low, "fatal error:"),
		strings.HasPrefix(low, "panic:"):
		return "error"
	case strings.Contains(low, "level=warning"),
		strings.Contains(low, "level=warn"),
		strings.HasPrefix(low, "warn["):
		return "warn"
	case strings.Contains(low, "level=info"),
		strings.HasPrefix(low, "info["):
		return "info"
	case strings.Contains(low, "level=debug"),
		strings.HasPrefix(low, "debu["):
		return "debug"
	default:
		return "other"
	}
}

// ReadCoreLog 高效读取指定日志文件末尾（默认最多 256 KB），并按级别与关键字过滤返回。
// 使用只读共享打开，不会阻塞正在写入日志的 Mihomo 子进程。
func ReadCoreLog(logPath string, maxTailBytes int64, levelFilter string, keyword string) (LogSnapshot, error) {
	snap := LogSnapshot{Path: logPath}
	if strings.TrimSpace(logPath) == "" {
		return snap, nil
	}
	if maxTailBytes <= 0 {
		maxTailBytes = DefaultLogTailBytes
	}

	f, err := os.Open(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return snap, nil
		}
		return snap, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return snap, err
	}
	snap.TotalBytes = st.Size()
	snap.ModTime = st.ModTime()
	if snap.TotalBytes == 0 {
		return snap, nil
	}

	readSize := snap.TotalBytes
	if readSize > maxTailBytes {
		snap.Truncated = true
		readSize = maxTailBytes
		if _, err := f.Seek(snap.TotalBytes-readSize, io.SeekStart); err != nil {
			return snap, err
		}
	}

	raw := make([]byte, readSize)
	n, err := io.ReadFull(f, raw)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return snap, err
	}
	text := string(raw[:n])
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")

	// 从文件中间截断读取时丢弃第一行可能被拦腰截断的残行，确保首行完整可读
	if snap.Truncated {
		if nl := strings.IndexByte(text, '\n'); nl >= 0 && nl+1 < len(text) {
			text = text[nl+1:]
		}
	}

	lvl := strings.ToLower(strings.TrimSpace(levelFilter))
	if lvl == "all" {
		lvl = ""
	}
	terms := strings.Fields(strings.ToLower(strings.TrimSpace(keyword)))

	rawLines := strings.Split(text, "\n")
	matched := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		if line == "" {
			continue
		}
		snap.TotalLines++
		if lvl != "" && DetectLogLevel(line) != lvl {
			continue
		}
		if len(terms) > 0 {
			lowLine := strings.ToLower(line)
			ok := true
			for _, term := range terms {
				if !strings.Contains(lowLine, term) {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
		}
		matched = append(matched, line)
	}
	snap.MatchLines = len(matched)
	snap.Content = strings.Join(matched, "\n")
	return snap, nil
}

// ClearCoreLog 清空日志文件（使用截断方式，兼容 Windows 下 Mihomo 子进程持续以 O_APPEND 写入）。
func ClearCoreLog(logPath string) error {
	if strings.TrimSpace(logPath) == "" {
		return nil
	}
	f, err := os.OpenFile(logPath, os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	return f.Truncate(0)
}

// ReadCoreLog 读取当前客户端的 Mihomo 运行日志尾部快照。
func (e *Engine) ReadCoreLog(maxTailBytes int64, levelFilter, keyword string) (LogSnapshot, error) {
	return ReadCoreLog(e.paths.CoreLogFile, maxTailBytes, levelFilter, keyword)
}

// ClearCoreLog 清空当前客户端的 Mihomo 运行日志。
func (e *Engine) ClearCoreLog() error {
	return ClearCoreLog(e.paths.CoreLogFile)
}
