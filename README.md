# Mirai

轻量、抗统计特征检测（Anti-DPI）的高性能 **TCP + 自研 UDP 双栈**代理协议实现，纯 Go 编写（零 CGO 依赖，静态二进制原生兼容 Alpine / Debian / Ubuntu / Docker / LXC / OpenWrt / Windows / macOS），并提供原生 **[mihomo](https://github.com/MetaCubeX/mihomo)** 嵌入式客户端集成。

---

## 核心特性

- **零时间依赖前向安全握手 + 真 0-RTT**：基于 X25519 静态+临时密钥协商与用户 PSK 双向鉴权（无需双端时钟同步），支持 TCP 与 UDP 真 0-RTT 首包捎带与 O(1) 多用户鉴权，非法探测与重放包严格静默处理。
- **非 TLS / 非 QUIC / 非 DTLS 抗 DPI 混淆**：可打印 ASCII 前缀、低比特偏置/连续可打印尾部填充、UDP 每包动态随机化 `CIDMasker`，规避常规全加密流量与 TLS/QUIC 指纹特征。
- **TCP + UDP 双栈互补（`transport: auto | udp | tcp`）**：
  - **UDP 栈（`mirai-udp`）**：34B 极简线开销、多路复用无跨流队头阻塞（HOL）、原生不可靠 `Datagram`（DNS/游戏/QUIC 零 ARQ 转发）、64 位 Linux 纯 Go 零拷贝 UDP GSO（`UDP_SEGMENT`）与 `sendmmsg`/`recvmmsg`、客户端无感源端口轮转与多端口跳跃、黑洞自动逃逸与自适应 NAT 保活学习。
  - **TCP 栈（`mirai-tcp`）**：22B 精简帧头、可归还惰性热连接池（平时 0 常驻无心跳）、大流按需异步预读、0-RTT 首包直达、支持 UDP-over-TCP 兜底。
- **自研统一融合 UDP 拥塞控制 `Mirai-CC`（默认唯一推荐引擎）**：融合队列延迟抗抖动感知、无排队连续探顶、2-RTT 窗口级边际交付收益检验与最高 `3.5×` 随机丢包免疫补偿；无需手填死带宽，自动区分“窄口/浅缓冲真拥塞”与“跨国随机丢包”。
- **64MB ~ 64GB 全自动内存自适应（`pkg/sysmem`）**：Linux 启动时自动读取 `cgroup v2 memory.max`、`cgroup v1 memory.limit_in_bytes` 与 `/proc/meminfo` 的最小真实物理上限，自动推导 `GOMEMLIMIT`、`GOGC`、会话/单流窗口、写队列、环形槽与多会话共享总内存预算。128MB/256MB 小内存容器零手工调参即可稳定运行不 OOM。
- **极简多用户运维**：单二进制静态部署，支持 `SIGHUP` 热重载用户列表与 `127.0.0.1` HTTP JSON 管理接口（实时上下行流量统计、在线踢人、动态增删用户、单用户限速与并发限制）。

---

## 流控是否内置？需要单独部署吗？

**开箱即用，默认无需单独部署任何流控组件**：

1. **UDP 流控（`Mirai-CC` / `Brutal`）**：已**直接编译内置在 `mirai-server` 单二进制中**，完全在用户态运行，无需 root、无需内核权限，Alpine / Docker / LXC / OpenWrt / 任意 Linux 放上去即可满血运行。
2. **TCP 流控**：
   - **普通环境（Docker / LXC / Alpine / 无内核编译权限）**：**零额外部署**。`mirai-server` 启动时会自动读取 `/proc/sys/net/ipv4/tcp_allowed_congestion_control`，按 `mirai > bbr > 系统默认` 自动选择宿主机可用算法（如 BBR / BBRv3），不会报错。
   - **可选 KVM 独立宿主机进阶加速（`kernel/tcp_mirai`）**：如果你使用拥有 root 权限的独立 KVM / 物理机，且希望 TCP 在高丢包晚高峰下获得更高吞吐，可以**可选**单独编译加载附带的 Linux 内核模块 `tcp_mirai.ko`（见下文 [可选：安装 `tcp_mirai` 内核模块](#可选安装-tcp_mirai-内核模块仅独立-kvm物理机)）。加载后无需改配置，`mirai-server` 重启即自动识别启用。

---

## 快速开始

v1.0.5 修复客户端 UDP 会话失联后长时间卡住超时的问题（服务端重启、客户端休眠唤醒或 `auto` 模式仅 UDP 受阻时，后台确认服务端可达后自动重建会话或切回 TCP；整网中断时保留原会话待恢复）。配置、握手格式、拥塞控制与内存档位沿用 v1.0.4，可与 v1.0.3 / v1.0.4 互通。

从 v1.0.3 起，UDP 握手使用版本 2，握手双方都要通告会话和单流接收窗口。请同步升级客户端与服务端。v1.0.2 及更早版本的 UDP 握手不再支持，TCP 协议格式不变。

### 第一步：部署服务端（Linux / Alpine / Docker / LXC）

服务端静态二进制采用 `CGO_ENABLED=0` 构建，**不依赖 glibc 也不依赖 musl**，直接兼容 Debian、Ubuntu、CentOS、Alpine、OpenWrt 等全部 Linux 发行版。

1. **下载对应架构的 `mirai-server` 并赋予执行权限**（或参考下文自行编译）：

```bash
chmod +x mirai-server
```

2. **一键生成服务端密钥对与示例用户 PSK**：

```bash
./mirai-server -genkey
```

输出示例：

```text
private_key : <64位十六进制私钥，仅放服务端>
public_key  : <64位十六进制公钥，服务端与客户端均填写>
sample_psk  : <64位十六进制用户PSK，每个设备/用户可独立生成>
```

3. **创建 `server.json`**（完整模板见 [examples/server.json](examples/server.json)）：

```json
{
  "listen": ":2012",
  "udp_listen": ":2012",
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

> 提示：
> - TCP 与 UDP 可以共用同一端口（如都写 `":2012"`），也可以分开指定（例如 `"listen": ":55990"`, `"udp_listen": ":55891"`）；
> - `udp_listen` 支持逗号分隔多端口（如 `":55524,:55525,:55526"`）以配合客户端多端口跳跃；
> - `memory_limit_mb` 和 `udp_max_conn_window_mb` 留 `0` 即可全自动识别 128MB/256MB/512MB/2GB+ 容器与宿主机内存；
> - Linux 防火墙请放行对应 TCP 和 UDP 端口。

4. **运行服务端**：

```bash
./mirai-server -config server.json
```

启动日志会清晰打印探测到的真实容器内存档位与生效参数，例如：

```text
内存自适应已就绪: 探测上限=128MB 档位=tiny-128MB GoMemLimit=87MB GOGC=40 UDP单会话窗=6MB 总预算=12MB Ring=8192
mirai-server TCP 已启动，监听 :2012（当前用户数: 1，拥塞控制: "bbr"）
mirai-server UDP 已启动，监听 :2012（当前用户数: 1，拥塞引擎: mirai）
```

<details>
<summary>systemd 服务配置示例（Debian / Ubuntu）</summary>

```ini
# /etc/systemd/system/mirai-server.service
[Unit]
Description=Mirai Dual-Stack Proxy Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/etc/mirai
ExecStart=/usr/local/bin/mirai-server -config /etc/mirai/server.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload
systemctl enable --now mirai-server
```

</details>

<details>
<summary>Alpine Linux (OpenRC) 服务配置示例</summary>

```sh
# /etc/init.d/mirai-server
#!/sbin/openrc-run
name="mirai-server"
command="/usr/local/bin/mirai-server"
command_args="-config /etc/mirai/server.json"
command_background="yes"
pidfile="/run/${RC_SVCNAME}.pid"

depend() {
    need net
}

reload() {
    ebegin "Reloading ${name}"
    start-stop-daemon --signal HUP --pidfile "${pidfile}"
    eend $?
}
```

```sh
chmod +x /etc/init.d/mirai-server
rc-update add mirai-server default
rc-service mirai-server start
```

</details>

---

### 第二步：客户端使用方式

#### 方式一（推荐）：使用内嵌 `mirai` 的 `mihomo` 客户端

本项目的 `mihomo` 集成版已原生支持 `type: mirai` 出站，完整兼容 **Windows / macOS / Linux**，支持 **TUN 全局模式（自动防路由与 DNS 回环）**、**规则分流**、**原生 UDP Datagram** 与 **UDP-over-TCP**。

1. **配置示例**（完整配置见 [examples/mihomo.yaml](examples/mihomo.yaml)）：

```yaml
proxies:
  # 日常主用节点：UDP 优先（网页秒开、AI 对话丝滑、晚高峰抗丢包），若网络封死 UDP 自动回落 TCP
  - name: "Mirai-Auto"
    type: mirai
    server: your.server.domain
    port: 2012
    # udp-port: 55891          # 若服务端 TCP/UDP 端口分离，在此指定 UDP 端口
    # udp-ports: "55524-55526" # 可选：服务端多端口跳跃（也支持逗号分隔）
    transport: auto            # auto (推荐默认) | udp | tcp
    public-key: "服务端 64 位十六进制 public_key"
    user-id: "device-001"
    psk: "该用户的 64 位十六进制 psk"
    cipher: aes-256-gcm        # aes-256-gcm (默认) | chacha20-poly1305
    obfs-seed: ""              # 可选混淆种子，须与服务端一致
    udp: true                  # 默认 true
    udp-cc: mirai              # 默认自研统一融合流控，免填带宽

  # 极速大文件下载备用节点（可选，复用同一服务端与密钥）
  - name: "Mirai-TCP"
    type: mirai
    server: your.server.domain
    port: 2012
    transport: tcp
    public-key: "服务端 64 位十六进制 public_key"
    user-id: "device-001"
    psk: "该用户的 64 位十六进制 psk"
    cipher: aes-256-gcm
    udp: true
    enable-idle-pool: true
```

2. **直接启动或替换 Clash GUI 内核**：
   - 命令行直接运行：`./mihomo -f config.yaml`
   - 也可以在 Clash Verge Rev / Mihomo Party 等图形客户端中将内核替换为本项目的 `mihomo` 二进制，直接使用上述 YAML 节点配置。

#### 方式二：使用独立轻量 `mirai-client`（本地 SOCKS5 代理）

若只需要本地 SOCKS5 代理而不使用 `mihomo`，可直接运行 `mirai-client`（配置模板见 [examples/client.json](examples/client.json)）：

```bash
./mirai-client -config client.json
```

---

## 全量配置参数说明

### 1. 服务端 `server.json`

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `""` | TCP 监听地址（如 `":2012"`）；留空则不开启 TCP |
| `udp_listen` | `""` | UDP 监听地址（支持多口如 `":55524,:55525"`）；留空则不开启 UDP |
| `private_key` / `public_key` | 必填 | X25519 密钥对（64 位十六进制，启动时强校验匹配；`public_key` 留空会自动从私钥派生） |
| `users` | 必填 | 用户列表，每项含 `id`、`psk`、可选 `max_rate_bps`（字节/秒，0 不限）、`max_conns`（0 不限） |
| `udp_cc` | `"mirai"` | UDP 拥塞控制：`mirai`（默认自研统一融合流控）或 `brutal`（定速强推） |
| `udp_force_cc` | `false` | 是否强制覆盖客户端请求的拥塞模式 |
| `udp_max_send_mbps` / `udp_max_recv_mbps` | `0` | 服务端下行/上行软目标或上限 Mbps（`0` 表示全自动探测） |
| `udp_mtu` | `1350` | UDP 安全 MTU（范围 1100~1460） |
| `memory_limit_mb` | `0` | 内存档位覆盖（MB）；`0` 自动探测 Linux cgroup v1/v2 与 `/proc/meminfo` |
| `udp_max_conn_window_mb` / `udp_max_stream_window_mb` | `0` | 会话总窗口 / 单流窗口（MB）；`0` 按真实内存自动分级 |
| `udp_sock_buf_kb` | `0` | 内核 UDP 收发缓冲（KB）；`0` 按内存档位自动设置 |
| `udp_idle_timeout_sec` / `tcp_idle_timeout_sec` | `120` / `90` | UDP 会话 / TCP 热池空闲超时秒数 |
| `congestion_control` | `"auto"` | TCP 单连接拥塞控制：`auto`（`mirai > bbr > 默认`）、`mirai`、`bbr`、`off` |
| `obfs_seed` | `""` | 可选自定义混淆种子（客户端与服务端必须一致） |
| `admin_listen` / `admin_token` | `""` | 本机 HTTP 管理接口地址（强烈建议仅绑定 `127.0.0.1:xxxx`）与 Bearer Token |

### 2. 客户端配置（`mihomo` YAML 使用短横线 `kebab-case`，`client.json` 使用下划线 `snake_case`）

| `mihomo` YAML 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `server` / `port` | 必填 | 服务端地址与主端口 |
| `udp-port` / `udp-ports` | 空 | 可选独立 UDP 端口 / 多端口跳跃（如 `"55524-55526"` 或 `"55524,55525"`） |
| `transport` | `"auto"` | `auto`（UDP 优先 + 不通自动回落 TCP）、`udp`、`tcp` |
| `public-key` / `user-id` / `psk` | 必填 | 服务端公钥、用户 ID、用户 PSK |
| `cipher` | `"aes-256-gcm"` | `aes-256-gcm` 或 `chacha20-poly1305` |
| `udp` | `true` | 是否允许代理 UDP（TUN DNS/游戏） |
| `enable-idle-pool` / `disable-0rtt` | `true` / `false` | TCP 惰性热连接池与 0-RTT 首包捎带 |
| `udp-cc` | `"mirai"` | `mirai`（默认自研统一融合流控）或 `brutal` |
| `udp-up-mbps` / `udp-down-mbps` | `0` | 可选上行/下行软目标或上限 Mbps（`0` 全自动） |
| `udp-mtu` | `1350` | UDP 安全 MTU |
| `udp-max-conn-window-mb` / `udp-max-stream-window-mb` | `0` | 接收窗口（`0` 按本机内存自动推导） |
| `udp-keepalive-min-sec` / `udp-keepalive-max-sec` | `18` / `24` | 随机抖动保活区间秒数（覆盖 30s~60s NAT；若遇更短 NAT 黑洞会自动学习收缩）；`udp-disable-keepalive: true` 可关闭 |
| `udp-disable-rotate` / `udp-rotate-min-mb` / `udp-rotate-max-mb` | `false` / `1536` / `2560` | 客户端无感源端口轮转开关与触发流量随机范围（MB） |
| `udp-blackhole-timeout-ms` | `1500` | 活跃流单向/双向黑洞逃逸换口判定阈值（毫秒） |
| `udp-fallback-ttl-sec` | `60` | `auto` 模式 UDP 不可达回落 TCP 后的冷却重试秒数 |
| `memory-limit-mb` | `0` | 显式内存档位限制（MB，`0` 为自动） |

---

## 服务端管理接口与热重载

- **SIGHUP 热重载用户**（Linux/Unix）：修改 `server.json` 中的 `users` 后执行 `kill -HUP <pid>`，自动新增用户、更新限速并立即踢下已删除的用户，存量合法用户不断线。
- **本机 HTTP JSON 管理接口**（当配置 `admin_listen` 如 `127.0.0.1:19090` 时开启，携带头 `Authorization: Bearer <admin_token>`）：
  - `GET /stats?reset=1`：获取各用户原子上下行字节计数与活跃连接数（`reset=1` 同时清零增量供外部面板周期拉取）；
  - `POST /users/sync`（或 `PUT /users/sync`，请求体 `{"users": [...]}`）：全量热同步内存用户列表，自动更新限速并即时踢下已移除或改密用户的存量 TCP/UDP 连接；
  - `DELETE /users/{id}`：删除指定用户并立即踢下其全部活跃 TCP/UDP 连接；
  - 注：HTTP 管理接口仅热更新运行期内存状态，**不会自动回写 `server.json`**；如需重启持久化生效，请由外部控制面先更新配置文件再发 `SIGHUP` 或调用 `/users/sync`。

---

## 可选：安装 `tcp_mirai` 内核模块（仅独立 KVM/物理机）

`mirai-server` 的 UDP 流控已内置，普通 Docker/LXC/Alpine 无需任何内核操作。仅当你在**拥有 root 权限的独立 KVM / 物理机**上希望 TCP 在高丢包环境下获得更高吞吐时，可按以下步骤安装 `kernel/tcp_mirai`：

```bash
# 1. 安装当前内核对应的编译头文件（Debian/Ubuntu 示例）
apt-get update && apt-get install -y build-essential linux-headers-$(uname -r)

# 2. 编译并加载 tcp_mirai.ko
cd kernel/tcp_mirai
make
insmod tcp_mirai.ko

# 3. 验证已注册进内核（应能看到 mirai）
sysctl net.ipv4.tcp_available_congestion_control

# 4. 允许普通进程通过 setsockopt 选择 mirai（mirai-server 会自动优先探测启用）
sysctl -w net.ipv4.tcp_allowed_congestion_control="$(sysctl -n net.ipv4.tcp_allowed_congestion_control) mirai"
```

---

## 从源码构建（服务端 + 独立客户端 + 内嵌 `mirai` 的 `mihomo`）

需要 **Go 1.24+**。

### 1. 仅编译 `mirai-server` 与 `mirai-client`

```bash
# 静态编译 Linux amd64 服务端（兼容 Alpine / Debian / Ubuntu / Docker）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mirai-server ./cmd/mirai-server

# 编译本机独立 SOCKS5 客户端
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o mirai-client ./cmd/mirai-client
```

### 2. 将 `mirai` 嵌入最新 `mihomo` 并编译

详见 [integrations/mihomo/README.md](integrations/mihomo/README.md)，或直接使用附带的一键跨平台构建脚本：

- Windows PowerShell：`./scripts/build-release.ps1`
- Linux / macOS：`./scripts/build-release.sh`

脚本会将全平台服务端（Linux `amd64`/`arm64`/`armv7`/`386`，兼容 Alpine）、独立客户端与内嵌 `mirai` 的全平台 `mihomo` 客户端（Windows / Linux / macOS）全部输出至 `dist/` 并生成 `SHA256SUMS.txt`。

---

## 协议架构与目录结构

- `pkg/crypto/`：X25519 密钥交换、HKDF 密钥派生、AES-256-GCM / ChaCha20-Poly1305 AEAD、防重放缓存
- `pkg/obfs/`：可打印 ASCII 前缀、尾部低熵/可打印填充与 TCP 错误引流（Drain）
- `pkg/protocol/`：TCP 0-RTT 握手、22B 帧协议、可归还惰性热连接池、UDP-over-TCP 通道
- `pkg/udpproto/`：自研抗 DPI UDP 传输层（0-RTT 握手、多流无 HOL、`Mirai-CC` 统一拥塞控制、Linux UDP GSO + `sendmmsg`/`recvmmsg`、原生 Datagram、源端口轮转与黑洞逃逸）
- `pkg/sysmem/`：Linux cgroup v1/v2 + `/proc/meminfo` 真实内存探测与六档全自动资源自适应
- `pkg/server/` / `pkg/client/`：多用户双栈服务端与轻量客户端库
- `cmd/mirai-server/` / `cmd/mirai-client/`：服务端与独立 SOCKS5 客户端入口
- `kernel/tcp_mirai/`：可选 Linux 内核 TCP 拥塞控制模块
- `integrations/mihomo/`：`mihomo` 原生 `type: mirai` 出站集成代码与补丁

---

## License

[MIT](LICENSE)
