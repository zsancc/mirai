//go:build windows

package clientcore

import (
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// WaitForPIDExit 等待指定旧进程退出（最多等待 timeout）。
func WaitForPIDExit(pid int, timeout time.Duration) {
	if pid <= 0 {
		return
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 5000
	}
	_, _ = windows.WaitForSingleObject(h, ms)
}

// LaunchUpdatedExecutable 启动替换后的新版本客户端进程。
func LaunchUpdatedExecutable(exePath string, args ...string) error {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		cmd := exec.Command(exePath, args...)
		cmd.Dir = filepath.Dir(exePath)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: windows.CREATE_NEW_PROCESS_GROUP,
		}
		if err := cmd.Start(); err != nil {
			lastErr = err
			time.Sleep(250 * time.Millisecond)
			continue
		}
		if cmd.Process != nil {
			_ = cmd.Process.Release()
		}
		return nil
	}
	return lastErr
}
