package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	"github.com/zsancc/mirai/pkg/server"
	"github.com/zsancc/mirai/pkg/sysmem"
)

var (
	version   = "dev"
	buildTime = "unknown"
)

func loadConfig(path string) (server.Config, error) {
	var cfg server.Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func main() {
	showVer := flag.Bool("version", false, "输出版本号并退出")
	showVerShort := flag.Bool("v", false, "输出版本号并退出（-version 简写）")
	genKey := flag.Bool("genkey", false, "生成新的 X25519 服务端密钥对与示例用户 PSK")
	cfgPath := flag.String("config", "server.json", "服务端 JSON 配置文件路径")
	flag.Parse()

	if *showVer || *showVerShort {
		fmt.Printf("mirai-server %s (built %s)\n", version, buildTime)
		return
	}

	if *genKey {
		priv, pub, err := mcrypto.GenerateKeyPair()
		if err != nil {
			log.Fatalf("生成密钥对失败: %v", err)
		}
		psk, err := mcrypto.GeneratePSK()
		if err != nil {
			log.Fatalf("生成 PSK 失败: %v", err)
		}
		fmt.Printf("private_key : %s\n", mcrypto.EncodeKeyHex(priv))
		fmt.Printf("public_key  : %s\n", mcrypto.EncodeKeyHex(pub))
		fmt.Printf("sample_psk  : %s\n", mcrypto.EncodeKeyHex(psk))
		return
	}

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("读取配置 %s 失败: %v", *cfgPath, err)
	}
	if cfg.ListenAddr == "" && cfg.UDPListenAddr == "" {
		cfg.ListenAddr = ":2012"
	}

	srv, err := server.New(cfg)
	if err != nil {
		log.Fatalf("初始化服务端失败: %v", err)
	}
	mp := srv.MemoryProfile()
	sysmem.ApplyRuntimeTuning(mp, false)
	log.Printf("内存自适应已就绪: 探测上限=%dMB 档位=%s GoMemLimit=%dMB GOGC=%d UDP单会话窗=%dMB 总预算=%dMB Ring=%d",
		mp.DetectedBytes/(1024*1024), mp.TierName, mp.GoMemLimitBytes/(1024*1024), mp.GoGCPercent,
		mp.MaxConnWindow/(1024*1024), mp.TotalWindowBudget/(1024*1024), mp.MaxSentRingCap)

	var ln net.Listener
	if cfg.ListenAddr != "" {
		ln, err = net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			log.Fatalf("监听 TCP %s 失败: %v", cfg.ListenAddr, err)
		}
		log.Printf("mirai-server %s TCP 已启动，监听 %s（当前用户数: %d，拥塞控制: %q）", version, cfg.ListenAddr, len(cfg.Users), srv.SelectedCongestionControl())
	}

	if cfg.UDPListenAddr != "" {
		if _, err := srv.ServeUDPAddr(cfg.UDPListenAddr); err != nil {
			log.Fatalf("监听 UDP %s 失败: %v", cfg.UDPListenAddr, err)
		}
		ccName := cfg.UDPCCMode
		if ccName == "" {
			ccName = "mirai"
		}
		log.Printf("mirai-server %s UDP 已启动，监听 %s（当前用户数: %d，拥塞引擎: %s）", version, cfg.UDPListenAddr, len(cfg.Users), ccName)
	}

	var adminSrv *http.Server
	if cfg.AdminListenAddr != "" {
		adminSrv = &http.Server{
			Addr:              cfg.AdminListenAddr,
			Handler:           server.NewAdminHandler(srv.UserManager(), cfg.AdminToken),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			log.Printf("管理控制接口已启动，监听 %s", cfg.AdminListenAddr)
			if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("管理控制接口异常退出: %v", err)
			}
		}()
	}

	// 启动 SIGHUP 热重载（Unix/Linux 上有效；Windows 为空实现）
	stopReload := watchReloadSignal(*cfgPath, srv.UserManager())
	defer stopReload()

	if ln != nil {
		go func() {
			if err := srv.Serve(ln); err != nil {
				log.Printf("TCP 服务循环退出: %v", err)
			}
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("收到退出信号，正在优雅关闭...")

	if adminSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = adminSrv.Shutdown(ctx)
		cancel()
	}
	_ = srv.Close()
}
