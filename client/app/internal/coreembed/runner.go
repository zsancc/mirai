package coreembed

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/log"
)

// HandleSubprocessMode 检查进程参数是否为 `--mihomo`，若是则直接进入内置 Mihomo + Mirai 内核运行循环并退出进程。
// 返回 false 表示正常继续以客户端主进程模式启动。
func HandleSubprocessMode(args []string, beforeRun func()) bool {
	if len(args) < 2 || args[1] != "--mihomo" {
		return false
	}
	fs := flag.NewFlagSet("mihomo", flag.ExitOnError)
	workDir := fs.String("d", "", "mihomo home dir")
	cfgPath := fs.String("f", "", "mihomo config file")
	_ = fs.Parse(args[2:])
	if beforeRun != nil {
		beforeRun()
	}
	os.Exit(Run(*workDir, *cfgPath))
	return true
}

// Run 以内嵌子进程模式运行完整 Mihomo Meta + Mirai 双栈内核。
func Run(workDir, configPath string) int {
	if workDir != "" {
		if abs, err := filepath.Abs(workDir); err == nil {
			workDir = abs
		}
		C.SetHomeDir(workDir)
	}
	if configPath != "" {
		if abs, err := filepath.Abs(configPath); err == nil {
			configPath = abs
		}
		C.SetConfig(configPath)
	} else {
		C.SetConfig(filepath.Join(C.Path.HomeDir(), C.Path.Config()))
	}

	if err := config.Init(C.Path.HomeDir()); err != nil {
		fmt.Fprintf(os.Stderr, "level=fatal msg=\"初始化内核工作目录失败: %v\"\n", err)
		return 1
	}
	if err := hub.Parse(nil); err != nil {
		fmt.Fprintf(os.Stderr, "level=fatal msg=\"加载运行时配置失败: %v\"\n", err)
		return 1
	}
	log.Infoln("Mirai embedded Mihomo core started successfully (%s)", C.Version)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	return 0
}
