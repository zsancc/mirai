package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/zsancc/mirai/pkg/client"
	"github.com/zsancc/mirai/pkg/sysmem"
)

var (
	version   = "dev"
	buildTime = "unknown"
)

type cliConfig struct {
	client.Config
	Socks5Listen string `json:"socks5_listen"`
}

func main() {
	showVer := flag.Bool("version", false, "输出版本号并退出")
	showVerShort := flag.Bool("v", false, "输出版本号并退出（-version 简写）")
	cfgPath := flag.String("config", "client.json", "客户端 JSON 配置文件路径")
	flag.Parse()

	if *showVer || *showVerShort {
		fmt.Printf("mirai-client %s (built %s)\n", version, buildTime)
		return
	}

	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("读取配置 %s 失败: %v", *cfgPath, err)
	}
	var cfg cliConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Fatalf("解析配置失败: %v", err)
	}
	if cfg.Socks5Listen == "" {
		cfg.Socks5Listen = "127.0.0.1:1080"
	}

	c, err := client.New(cfg.Config)
	if err != nil {
		log.Fatalf("初始化客户端失败: %v", err)
	}
	defer c.Close()
	mp := c.MemoryProfile()
	sysmem.ApplyRuntimeTuning(mp, false)

	ln, err := net.Listen("tcp", cfg.Socks5Listen)
	if err != nil {
		log.Fatalf("监听 SOCKS5 %s 失败: %v", cfg.Socks5Listen, err)
	}
	log.Printf("mirai-client %s 已启动，SOCKS5 监听 %s -> 服务端 %s", version, cfg.Socks5Listen, cfg.ServerAddr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		if err := client.ServeSOCKS5(ctx, ln, c); err != nil {
			log.Printf("SOCKS5 服务异常退出: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("收到退出信号，正在关闭...")
	cancel()
}
