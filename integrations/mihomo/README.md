# 将 Mirai 嵌入 mihomo（基于 v1.19.35）

本目录包含将 `mirai` TCP+UDP 双栈协议原生集成到 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 所需的全部文件与最小补丁。

## 一键集成与编译步骤

假设当前目录结构为同级的 `mirai/` 与 `mihomo/`：

```bash
# 1. 拉取 mihomo v1.19.35 源码
git clone --depth=1 --branch v1.19.35 https://github.com/MetaCubeX/mihomo.git ../mihomo

# 2. 复制 mirai 出站适配器与端到端测试
cp integrations/mihomo/adapter/outbound/mirai.go ../mihomo/adapter/outbound/
cp integrations/mihomo/adapter/outbound/mirai_test.go ../mihomo/adapter/outbound/

# 3. 应用最小补丁（仅注册 constant.Mirai、parser case "mirai" 与 go.mod）
git -C ../mihomo apply ../mirai/integrations/mihomo/mihomo-v1.19.35-mirai.patch

# 4. 运行端到端双栈集成测试（验证 auto / udp / tcp / auto 回落 TCP + UDP Datagram）
cd ../mihomo
go test -v -run TestMihomoMiraiDualStackEndToEnd ./adapter/outbound

# 5. 编译带 TUN (gVisor) 支持的 mihomo 客户端
CGO_ENABLED=0 go build -trimpath -tags with_gvisor \
  -ldflags="-s -w -X github.com/metacubex/mihomo/constant.Version=v1.19.35-mirai" \
  -o mihomo-mirai .
```

也可直接运行仓库根目录的跨平台批量构建脚本：
- Windows：`./scripts/build-release.ps1`
- Linux / macOS：`./scripts/build-release.sh`
