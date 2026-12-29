//go:build windows

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"github.com/zsancc/mirai/client/internal/clientcore"
)

type launchFlags struct {
	minimized      bool
	autoResume     bool
	updatedFromPID int
}

var (
	updateApplyInFlight atomic.Bool
	updatePromptMu      sync.Mutex
	promptedUpdateVer   string
)

func parseLaunchFlags(args []string) launchFlags {
	var f launchFlags
	for _, a := range args {
		switch {
		case a == "--minimized":
			f.minimized = true
		case a == "--auto-resume":
			f.autoResume = true
		case strings.HasPrefix(a, "--updated-from-pid="):
			if pid, err := strconv.Atoi(strings.TrimPrefix(a, "--updated-from-pid=")); err == nil && pid > 0 {
				f.updatedFromPID = pid
			}
		}
	}
	return f
}

func releaseSingleInstanceMutex() {
	instanceMutexMu.Lock()
	h := instanceMutex
	instanceMutex = 0
	instanceMutexMu.Unlock()
	if h != 0 {
		_ = windows.CloseHandle(h)
	}
}

// acquireSingleInstanceMutex 获取单实例互斥锁；若由热更新刚拉起（updatedFromPID > 0），优雅等待旧进程退出再接管锁。
func acquireSingleInstanceMutex(updatedFromPID int) bool {
	if updatedFromPID > 0 {
		clientcore.WaitForPIDExit(updatedFromPID, 15*time.Second)
	}
	mutexName, _ := windows.UTF16PtrFromString("Local\\MiraiDesktopMutex")
	maxAttempts := 1
	if updatedFromPID > 0 {
		maxAttempts = 40
	}
	for i := 0; i < maxAttempts; i++ {
		hMutex, err := windows.CreateMutex(nil, false, mutexName)
		if err == nil {
			instanceMutexMu.Lock()
			instanceMutex = hMutex
			instanceMutexMu.Unlock()
			return true
		}
		if err == windows.ERROR_ALREADY_EXISTS {
			if hMutex != 0 {
				_ = windows.CloseHandle(hMutex)
			}
			if i+1 < maxAttempts {
				time.Sleep(150 * time.Millisecond)
				continue
			}
			if existing, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(utf16Ptr("MiraiMainWindow"))), 0); existing != 0 {
				procPostMessageW.Call(existing, WM_APP_ACTIVATE_MAIN, 0, 0)
			}
			return false
		}
		return true
	}
	return false
}

// tryApplyStagedUpdateAtStartup 在创建窗口与启动内核之前检查是否存在上次预下载并校验通过的新版包；
// 若存在则瞬间原地原子替换并无缝拉起新版进程，返回 true 表示当前旧进程应立即退出。
func tryApplyStagedUpdateAtStartup(flags launchFlags) bool {
	paths := clientcore.ResolvePaths("")
	staged := clientcore.CheckStartupStagedUpdate(paths)
	if staged == nil {
		return false
	}
	res, err := clientcore.ApplyStagedClientUpdateToTarget(paths, staged, "")
	if err != nil {
		return false
	}
	if res.Relocated || res.PathChanged {
		updateAutoStartPathIfEnabled(res.NewExePath)
	}
	nextArgs := []string{fmt.Sprintf("--updated-from-pid=%d", os.Getpid())}
	if flags.minimized {
		nextArgs = append(nextArgs, "--minimized")
	}
	if flags.autoResume {
		nextArgs = append(nextArgs, "--auto-resume")
	}
	releaseSingleInstanceMutex()
	if err := clientcore.LaunchUpdatedExecutable(res.NewExePath, nextArgs...); err != nil {
		return false
	}
	return true
}

// completeUpdateRelaunch 严格保证「先释放互斥锁 -> 先成功拉起新版进程 -> 再关闭旧窗口退出」的原子交接顺序，
// 彻底消除先发 WM_APP_QUIT_FOR_UPDATE 导致 main() 提前返回并瞬间杀掉后台协程、从而未拉起新版进程的竞态 Bug。
func completeUpdateRelaunch(
	newExePath string,
	nextArgs []string,
	releaseMutex func(),
	launch func(string, ...string) error,
	requestQuit func(),
	onLaunchFail func(error),
) bool {
	if releaseMutex != nil {
		releaseMutex()
	}
	if err := launch(newExePath, nextArgs...); err != nil {
		if onLaunchFail != nil {
			onLaunchFail(err)
		}
		return false
	}
	if requestQuit != nil {
		requestQuit()
	}
	return true
}

// triggerClientUpdateAndRestart 执行原地原子替换更新；
// relaunch=true 时先原子落盘并成功拉起新版本进程，再关闭旧窗口退出（若更新前正在连接或 forceResume=true 则附带 --auto-resume 自动恢复连接）；
// relaunch=false 时仅在软件退出前静默完成原地替换，下次启动即直接运行最新版本。
func triggerClientUpdateAndRestart(relaunch bool, forceResume bool) {
	if globalEngine == nil {
		return
	}
	staged := globalEngine.StagedClientUpdate()
	if staged == nil {
		return
	}
	if !updateApplyInFlight.CompareAndSwap(false, true) {
		return
	}

	globalEngine.MarkClientUpdateApplying()

	wasMinimized := false
	if mainHwnd != 0 {
		vis, _, _ := procIsWindowVisible.Call(mainHwnd)
		wasMinimized = vis == 0
	}

	wasConnected := globalEngine.PrepareForClientUpdate()
	res, err := clientcore.ApplyStagedClientUpdateToTarget(globalEngine.Paths(), staged, "")
	if err != nil {
		updateApplyInFlight.Store(false)
		globalEngine.SetClientUpdateError("原地更新失败: " + err.Error())
		if relaunch {
			msgBox(mainHwnd, "更新失败", fmt.Sprintf("替换新版本文件失败：\n%v", err), MB_ICONERROR)
		}
		return
	}
	if res.Relocated || res.PathChanged {
		updateAutoStartPathIfEnabled(res.NewExePath)
	}

	if !relaunch {
		return
	}

	nextArgs := []string{fmt.Sprintf("--updated-from-pid=%d", os.Getpid())}
	if wasConnected || forceResume {
		nextArgs = append(nextArgs, "--auto-resume")
	}
	if wasMinimized && !forceResume {
		nextArgs = append(nextArgs, "--minimized")
	}

	ok := completeUpdateRelaunch(
		res.NewExePath,
		nextArgs,
		releaseSingleInstanceMutex,
		clientcore.LaunchUpdatedExecutable,
		func() {
			quitting.Store(true)
			if hwnd := mainHwnd; hwnd != 0 {
				var sendRes uintptr
				r, _, _ := procSendMessageTimeoutW.Call(
					hwnd,
					WM_APP_QUIT_FOR_UPDATE,
					0,
					0,
					SMTO_ABORTIFHUNG,
					2000,
					uintptr(unsafe.Pointer(&sendRes)),
				)
				if r == 0 {
					procPostMessageW.Call(hwnd, WM_APP_QUIT_FOR_UPDATE, 0, 0)
				}
			}
		},
		func(launchErr error) {
			_ = acquireSingleInstanceMutex(0)
			updateApplyInFlight.Store(false)
			globalEngine.SetClientUpdateError("启动新版失败: " + launchErr.Error())
			msgBox(
				mainHwnd,
				"启动新版本失败",
				fmt.Sprintf("新版本文件已替换完成，但自动拉起失败：\n%v\n\n请手动运行：\n%s", launchErr, res.NewExePath),
				MB_ICONERROR,
			)
		},
	)
	if !ok {
		return
	}
	// 新版进程已由 CreateProcessW 成功创建并正在等待旧进程 PID 退出；短暂等待 main() 优雅收尾，超时则兜底退出防阻塞新版接管。
	time.Sleep(1500 * time.Millisecond)
	os.Exit(0)
}

// maybePromptConnectedClientUpdate 当代理正在运行且新版已下载校验就绪时，主动弹出一次醒目确认弹窗，绝不强行断开当前连接。
func maybePromptConnectedClientUpdate(snap clientcore.StatusSnapshot) {
	if snap.ClientUpdateState != "ready" || snap.ClientUpdateVer == "" || !snap.Connected {
		return
	}
	if updateApplyInFlight.Load() {
		return
	}
	updatePromptMu.Lock()
	if promptedUpdateVer == snap.ClientUpdateVer {
		updatePromptMu.Unlock()
		return
	}
	promptedUpdateVer = snap.ClientUpdateVer
	updatePromptMu.Unlock()

	ver := snap.ClientUpdateVer
	notes := strings.TrimSpace(snap.ClientUpdateNotes)
	go func() {
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("检测到新版本客户端 %s（当前 v%s），更新包已在后台下载并校验通过。\n", ver, clientcore.ClientVersion))
		if notes != "" {
			sb.WriteString(fmt.Sprintf("\n更新内容：%s\n", notes))
		}
		sb.WriteString("\n为避免打断正在进行的下载或网络任务，系统不会自动断开当前代理连接。\n")
		sb.WriteString("\n• 点击「是」：立即原地更新并自动重连恢复代理（约 2 秒）")
		sb.WriteString("\n• 点击「否」：保持当前连接，稍后在断开连接或重启软件时自动更新")

		title := fmt.Sprintf("Mirai 新版本 %s 已就绪", ver)
		ans, _, _ := procMessageBoxW.Call(
			mainHwnd,
			uintptr(unsafe.Pointer(utf16Ptr(sb.String()))),
			uintptr(unsafe.Pointer(utf16Ptr(title))),
			MB_YESNO|MB_ICONINFORMATION|MB_SETFOREGROUND|MB_TOPMOST,
		)
		if ans == IDYES {
			triggerClientUpdateAndRestart(true, true)
		}
	}()
}
