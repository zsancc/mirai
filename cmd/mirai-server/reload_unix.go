//go:build unix

package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/zsancc/mirai/pkg/server"
)

func watchReloadSignal(cfgPath string, users *server.UserManager) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
				cfg, err := loadConfig(cfgPath)
				if err != nil {
					log.Printf("SIGHUP 热重载读取配置失败: %v", err)
					continue
				}
				kicked, err := users.SyncUsers(cfg.Users)
				if err != nil {
					log.Printf("SIGHUP 热重载更新用户表失败: %v", err)
					continue
				}
				log.Printf("SIGHUP 热重载完成：当前用户 %d 个，已断开存量连接 %d 条", len(cfg.Users), kicked)
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}
