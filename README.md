# Mirai

轻量、抗统计特征检测（Anti-DPI）的高性能 **TCP + 自研 UDP 双栈**开源代理协议与**开箱即用跨平台客户端**（Windows / Linux / Android），内嵌 **[Mihomo](https://github.com/MetaCubeX/mihomo) v1.19.36**，支持 `mirai://` 分享链接一键导入、官方 Geo 分流规则直连更新与 GitHub Release 自动检查更新。

---

## 快速开始

### 一、下载并使用客户端（Windows / Linux / Android）

所有官方客户端均**内置 Mihomo v1.19.36 + Mirai 双栈核心**，纯本地自管理（零云控、零账号绑定），下载即用，国内无代理环境下亦可直接启动并导入节点：

| 平台 | Release 产物 | 特性说明 |
| --- | --- | --- |
| **Windows 11 / 10** | `mirai-desktop-windows-amd64.exe` / `arm64.exe` | 原生 Win32 轻量桌面客户端，5 套皮肤主题、系统托盘、自启、TUN 透明代理、日志查看与 GitHub 更新 |
| **Linux 桌面 / 终端** | `mirai-desktop-linux-amd64` / `arm64` | 零 CGO 纯静态单二进制，内置 5 套主题 Web 控制台 + `--headless` / `--connect` / `--import` CLI，自动检测 `CAP_NET_ADMIN` |
| **Android 8 ~ 16** | `mirai-android-arm64.apk` | Jetpack Compose 原生界面，5 套主题、系统 VpnService TUN、下拉快捷磁贴、分应用绕过 VPN、自定义绕过网段 |
| **Mihomo 独立核心** | `mihomo-mirai-{windows,linux,darwin}-{amd64,arm64}` | 供 Clash Verge Rev / Mihomo Party 等第三方 GUI 替换内核或命令行运行 |
| **极简 SOCKS5 CLI** | `mirai-client-{windows,linux,darwin}-{amd64,arm64}` | 无分流规则的超轻量独立 SOCKS5 代理 |

前往 **[GitHub Releases](https://github.com/zsancc/mirai/releases/latest)** 下载对应平台文件：

1. 打开 Mirai 客户端（Windows 首次开启 TUN 会请求管理员权限；Linux 若启用 TUN 可运行 `sudo setcap cap_net_admin,cap_net_bind_service=+ep ./mirai-desktop-linux-amd64` 或加 `--no-tun` 仅用本地混合端口）。
2. 点击 **「添加 / 导入节点」**，粘贴服务端生成的 **`mirai://`** 链接（也支持多行链接、Base64 订阅、标准 Mihomo YAML 或手动填写节点参数）。
3. 点击主界面大按钮一键连接即可。
   - **官方 Geo 规则**：直连官方 [`MetaCubeX/meta-rules-dat`](https://github.com/MetaCubeX/meta-rules-dat)（含 SHA-256 校验与 jsDelivr / 本地代理兜底）；首次无 Geo 时会自动先连通代理并在后台补拉完成后热切换智能分流。
   - **开源客户端更新**：直连 `github.com/zsancc/mirai` Releases 并校验 `SHA256SUMS.txt`。

---

### 二、服务端一键部署与 `mirai` 管理工具（Linux）

`mirai-server` 采用纯 Go 静态构建（`CGO_ENABLED=0`，零 libc 依赖），原生兼容 Debian、Ubuntu、CentOS、Rocky、Fedora、Arch、Alpine、Docker 与 LXC，内置 `Mirai-CC` UDP 拥塞控制与 64MB~64GB 全自动内存自适应。

#### 1. 一键安装

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/zsancc/mirai/main/scripts/install.sh)
```

脚本会自动完成以下工作：
- 识别 CPU 架构（`amd64` / `arm64` / `armv7` / `386`），从 GitHub Release 下载 `mirai-server` 并核对 `SHA256SUMS.txt`；
- 自动调用 `mirai-server -genkey` 生成 X25519 密钥对、随机用户 PSK 与本机管理令牌，写入 `/etc/mirai/server.json`；
- 自动注册并启动 `systemd`（或 Alpine `OpenRC`）守护服务；
- 立即打印可直接复制到客户端的 **`mirai://` 分享链接**与 Mihomo YAML 配置片段；
- 安装交互式管理工具 `/usr/local/bin/mirai`。

#### 2. 日常管理命令

安装完成后，在服务器终端输入 `mirai` 即可打开中文交互菜单，也可直接使用子命令：

```bash
mirai                          # 打开交互式管理菜单
mirai status                   # 查看服务状态与实时用户上下行流量统计
mirai link [user_id]           # 输出 mirai:// 分享链接与 Mihomo YAML
mirai user list                # 列出所有用户
mirai user add alice           # 新增用户、自动 SIGHUP 热重载并打印链接
mirai user add bob 100 32      # 新增用户（限速 100 Mbps、最大并发 32）
mirai user del alice           # 删除用户并立即踢下在线会话
mirai user reset bob           # 重置用户密钥并热重载
mirai config                   # 修改端口、UDP 多口跳跃、拥塞引擎与混淆种子
mirai update                   # 升级至最新 Release（保留现有配置与密钥）
mirai restart | stop | logs    # 启停服务与查看实时日志
mirai uninstall                # 完全卸载服务端与配置
```

---

### 三、`mirai://` 分享链接规范

所有官方客户端（Windows / Linux / Android）与服务端脚本统一支持标准 `mirai://` URI：

```text
mirai://<user_id>:<psk>@<host>:<port>?pk=<server_public_key>&transport=auto&udp_ports=<range>&cipher=aes-256-gcm&cc=mirai&seed=<obfs_seed>#<节点名称>
```

| 参数 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `<user_id>` / `<psk>` | 是 | — | 用户 ID 与 64 位十六进制 PSK |
| `<host>:<port>` | 是 | — | 服务器域名或 IP（IPv6 需用 `[]` 包裹）及主端口 |
| `pk` | 是 | — | 服务端 64 位十六进制 X25519 公钥 |
| `transport` | 否 | `auto` | `auto`（UDP 优先自动回落 TCP）、`udp` 或 `tcp` |
| `udp_port` / `udp_ports` | 否 | 空 | 独立 UDP 端口或逗号/区间多口跳跃（如 `40000-40005`） |
| `cipher` | 否 | `aes-256-gcm` | `aes-256-gcm` 或 `chacha20-poly1305` |
| `cc` | 否 | `mirai` | `mirai`（默认自研统一融合流控）或 `brutal` |
| `seed` | 否 | 空 | 自定义混淆种子（须与服务端 `obfs_seed` 一致） |
| `up` / `down` / `mtu` | 否 | `0` / `0` / `1350` | 可选上行/下行软上限 Mbps 与安全 MTU |
| `#<节点名称>` | 否 | `host:port` | URL 编码后的客户端显示名称 |

---

## 核心特性

- **零时间依赖前向安全握手 + 真 0-RTT**：基于 X25519 静态+临时密钥协商与用户 PSK 双向鉴权（无需双端时钟同步），支持 TCP 与 UDP 真 0-RTT 首包捎带与 O(1) 多用户鉴权，非法探测与重放包严格静默处理。
- **非 TLS / 非 QUIC / 非 DTLS 抗 DPI 混淆**：可打印 ASCII 前缀、低比特偏置/连续可打印尾部填充、UDP 每包动态随机化 `CIDMasker`，规避常规全加密流量与 TLS/QUIC 指纹特征。
- **TCP + UDP 双栈互补（`transport: auto | udp | tcp`）**：
  - **UDP 栈（`mirai-udp`）**：34B 极简线开销、多路复用无跨流队头阻塞（HOL）、原生不可靠 `Datagram`（DNS/游戏/QUIC 零 ARQ 转发）、64 位 Linux 纯 Go 零拷贝 UDP GSO（`UDP_SEGMENT`）与 `sendmmsg`/`recvmmsg`、客户端无感源端口轮转与多端口跳跃、黑洞自动逃逸、UDP 失联后台探测重建与自适应 NAT 保活学习。
  - **TCP 栈（`mirai-tcp`）**：22B 精简帧头、可归还惰性热连接池（平时 0 常驻无心跳）、大流按需异步预读、0-RTT 首包直达、支持 UDP-over-TCP 兜底。
- **自研统一融合 UDP 拥塞控制 `Mirai-CC`（默认唯一推荐引擎）**：融合队列延迟抗抖动感知、无排队连续探顶、2-RTT 窗口级边际交付收益检验与最高 `3.5×` 随机丢包免疫补偿；无需手填死带宽，自动区分“窄口/浅缓冲真拥塞”与“跨国随机丢包”。
- **64MB ~ 64GB 全自动内存自适应（`pkg/sysmem`）**：Linux 启动时自动读取 `cgroup v2 memory.max`、`cgroup v1 memory.limit_in_bytes` 与 `/proc/meminfo` 的最小真实物理上限，自动推导 `GOMEMLIMIT`、`GOGC`、会话/单流窗口、写队列、环形槽与多会话共享总内存预算。128MB/256MB 小内存容器零手工调参即可稳定运行不 OOM。

---

## 协议版本兼容性

- 从 **v1.0.3** 起，UDP 握手使用版本 2（双方通告会话与单流接收窗口），无法与 v1.0.2 及更早版本的 UDP 握手互通；**v1.0.3 ~ v1.0.6 之间完全互通**。TCP 协议格式保持不变。
- UDP 流控（`Mirai-CC` / `Brutal`）已直接编译内置在 `mirai-server` 中，无需内核权限；TCP 会自动探测宿主可用算法（`mirai > bbr > 系统默认`）。

---

## 手动部署与进阶配置

### 1. 手动配置 `mirai-server`

如果不使用一键脚本，可下载 `mirai-server-linux-<arch>` 后手动生成密钥并创建 `server.json`（完整模板见 [examples/server.json](examples/server.json)）：

```bash
chmod +x mirai-server
./mirai-server -genkey
./mirai-server -config server.json
```

<details>
<summary>完整 server.json 示例与字段说明</summary>

```json
{
  "listen": ":8443",
  "udp_listen": ":8443",
  "udp_cc": "mirai",
  "memory_limit_mb": 0,
  "udp_max_conn_window_mb": 0,
  "private_key": "替换为 genkey 生成的 private_key",
  "public_key": "替换为 genkey 生成的 public_key",
  "admin_listen": "127.0.0.1:19090",
  "admin_token": "替换为随机管理令牌",
  "congestion_control": "auto",
  "users": [
    {
      "id": "device-001",
      "psk": "替换为 genkey 生成的 sample_psk",
      "max_rate_bps": 0,
      "max_conns": 0
    }
  ]
}
```

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `""` | TCP 监听地址（如 `":8443"`）；留空不开启 TCP |
| `udp_listen` | `""` | UDP 监听地址（支持逗号分隔多口如 `":40000,:40001"`）；留空不开启 UDP |
| `private_key` / `public_key` | 必填 | X25519 密钥对（64 位十六进制，`public_key` 留空可自动派生） |
| `users` | 必填 | 用户列表：`id`、`psk`、可选 `max_rate_bps`（字节/秒）、`max_conns` |
| `udp_cc` / `udp_force_cc` | `"mirai"` / `false` | UDP 拥塞控制：`mirai` 或 `brutal` |
| `udp_max_send_mbps` / `udp_max_recv_mbps` | `0` | 服务端下行/上行软目标或上限 Mbps（`0` 全自动） |
| `udp_mtu` | `1350` | UDP 安全 MTU（1100~1460） |
| `memory_limit_mb` | `0` | 内存档位覆盖 MB（`0` 自动探测 cgroup + `/proc/meminfo`） |
| `udp_max_conn_window_mb` / `udp_max_stream_window_mb` | `0` | 会话 / 单流窗口 MB（`0` 自动分级） |
| `udp_sock_buf_kb` | `0` | 内核 UDP 收发缓冲 KB（`0` 自动分级） |
| `udp_idle_timeout_sec` / `tcp_idle_timeout_sec` | `120` / `90` | 会话空闲超时秒数 |
| `congestion_control` | `"auto"` | TCP 拥塞控制：`auto`（`mirai > bbr > 默认`）、`mirai`、`bbr`、`off` |
| `obfs_seed` | `""` | 可选自定义混淆种子（须与客户端一致） |
| `admin_listen` / `admin_token` | `""` | 本机 HTTP 管理接口地址（建议仅绑定 `127.0.0.1`）与 Bearer Token |

</details>

### 2. 在第三方 Mihomo / Clash 客户端中使用 `type: mirai`

将内核替换为 Release 中的 `mihomo-mirai-*` 后，即可在配置文件中直接使用 `type: mirai` 出站（完整模板见 [examples/mihomo.yaml](examples/mihomo.yaml)）：

```yaml
proxies:
  - name: "Mirai-Auto"
    type: mirai
    server: example.com
    port: 8443
    # udp-ports: "40000-40005" # 可选：UDP 多端口跳跃
    transport: auto            # auto (推荐) | udp | tcp
    public-key: "服务端 64 位十六进制 public_key"
    user-id: "device-001"
    psk: "该用户的 64 位十六进制 psk"
    cipher: aes-256-gcm
    udp: true
    udp-cc: mirai
```

<details>
<summary>客户端全部高级字段（Mihomo YAML / client.json）</summary>

| `mihomo` YAML 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `server` / `port` | 必填 | 服务端地址与主端口 |
| `udp-port` / `udp-ports` | 空 | 可选独立 UDP 端口 / 多端口跳跃 |
| `transport` | `"auto"` | `auto`（UDP 优先 + 自动回落 TCP）、`udp`、`tcp` |
| `public-key` / `user-id` / `psk` | 必填 | 服务端公钥、用户 ID、用户 PSK |
| `cipher` | `"aes-256-gcm"` | `aes-256-gcm` 或 `chacha20-poly1305` |
| `udp` | `true` | 是否代理 UDP |
| `enable-idle-pool` / `disable-0rtt` | `true` / `false` | TCP 惰性热连接池与 0-RTT 首包捎带 |
| `udp-cc` | `"mirai"` | `mirai` 或 `brutal` |
| `udp-up-mbps` / `udp-down-mbps` | `0` | 上行/下行软目标或上限 Mbps（`0` 全自动） |
| `udp-mtu` | `1350` | UDP 安全 MTU |
| `udp-max-conn-window-mb` / `udp-max-stream-window-mb` | `0` | 接收窗口（`0` 自动推导） |
| `udp-keepalive-min-sec` / `udp-keepalive-max-sec` | `18` / `24` | 随机抖动保活区间秒数（自动学习短 NAT）；`udp-disable-keepalive: true` 可关闭 |
| `udp-disable-rotate` / `udp-rotate-min-mb` / `udp-rotate-max-mb` | `false` / `1536` / `2560` | 客户端无感源端口轮转开关与触发流量范围（MB） |
| `udp-blackhole-timeout-ms` | `1500` | 黑洞逃逸换口判定阈值（毫秒） |
| `udp-fallback-ttl-sec` | `60` | `auto` 模式 UDP 回落 TCP 后的冷却重试秒数 |
| `memory-limit-mb` | `0` | 显式内存档位限制 MB（`0` 自动） |

</details>

### 3. 服务端管理接口与热重载

- **SIGHUP 热重载用户**：修改 `server.json` 中的 `users` 后执行 `kill -HUP <pid>`（或 `mirai reload`），自动新增用户、更新限速并即时踢下已删除用户，存量合法用户不断线。
- **本机 HTTP JSON 管理接口**（携带 `Authorization: Bearer <admin_token>`）：
  - `GET /stats?reset=1`：获取各用户原子上下行字节计数与活跃连接数；
  - `POST /users/sync`：热同步内存用户列表（`{"users": [...]}`）；
  - `DELETE /users/{id}`：删除指定用户并立即踢下其全部 TCP/UDP 连接。

---

## 可选：安装 `tcp_mirai` 内核模块（仅独立 KVM/物理机）

`mirai-server` 的 UDP 流控已内置，普通 Docker/LXC/Alpine 无需任何内核操作。仅当你在**拥有 root 权限的独立 KVM / 物理机**上希望 TCP 在高丢包环境下获得更高吞吐时，可编译加载 `kernel/tcp_mirai`：

```bash
apt-get update && apt-get install -y build-essential linux-headers-$(uname -r)
cd kernel/tcp_mirai && make && insmod tcp_mirai.ko
sysctl net.ipv4.tcp_available_congestion_control
sysctl -w net.ipv4.tcp_allowed_congestion_control="$(sysctl -n net.ipv4.tcp_allowed_congestion_control) mirai"
```

---

## 从源码构建

需要 **Go 1.24+**（构建 Android APK 另需 JDK 17/21、Gradle 8.11+ 与 Android SDK Platform 36）。

### 1. 仅编译服务端与独立 SOCKS5 客户端

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mirai-server ./cmd/mirai-server
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o mirai-client ./cmd/mirai-client
```

### 2. 全平台构建（含内置 Mihomo v1.19.36 桌面端、核心与服务端）

将上游 `MetaCubeX/mihomo` (`v1.19.36`) 克隆到同级目录 `../mihomo` 并应用 [integrations/mihomo/mihomo-v1.19.36-mirai.patch](integrations/mihomo/mihomo-v1.19.36-mirai.patch)（详见 [integrations/mihomo/README.md](integrations/mihomo/README.md)），然后运行：

- Linux / macOS：`./scripts/build-release.sh`
- Windows PowerShell：`./scripts/build-release.ps1`

### 3. 构建 Android 客户端（`mirai-android-arm64.apk`）

```bash
cd client/app
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags "with_gvisor,timetzdata" \
  -ldflags="-s -w" -o ../android/app/src/main/jniLibs/arm64-v8a/libmiraicore.so ./cmd/mirai-android-core
cd ../android
gradle :app:testDebugUnitTest :app:assembleRelease --no-daemon
```

---

## 目录结构

- `pkg/crypto/`、`pkg/obfs/`、`pkg/protocol/`、`pkg/udpproto/`、`pkg/sysmem/`：Mirai 协议双栈与自适应内存核心
- `pkg/server/`、`pkg/client/`、`cmd/mirai-server/`、`cmd/mirai-client/`：服务端与轻量客户端库
- `client/`：开源跨平台客户端模块（`sharelink` 链接解析、`configmerge` 规则生成、`clientcore` 引擎 + GitHub 更新 + MetaCubeX Geo 更新）
- `client/app/`：内嵌 Mihomo v1.19.36 的客户端入口（`cmd/mirai-desktop` Windows 11 原生客户端、`cmd/mirai-linux` Linux Web+CLI 客户端、`cmd/mirai-android-core` Android 守护核心）
- `client/android/`：Android Jetpack Compose + VpnService 工程
- `scripts/install.sh`：服务端一键部署与 `mirai` 管理工具
- `integrations/mihomo/`：`mihomo` 原生 `type: mirai` 出站集成代码与补丁
- `kernel/tcp_mirai/`：可选 Linux 内核 TCP 拥塞控制模块

---

## License

[MIT](LICENSE)
