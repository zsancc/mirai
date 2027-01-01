#!/usr/bin/env bash
set -euo pipefail

# Mirai 服务端一键部署与管理工具安装脚本
# 项目地址：https://github.com/zsancc/mirai

REPO="zsancc/mirai"
BIN_PATH="/usr/local/bin/mirai-server"
CLI_PATH="/usr/local/bin/mirai"
CONF_DIR="/etc/mirai"
CONF_FILE="${CONF_DIR}/server.json"
META_FILE="${CONF_DIR}/meta.env"
SERVICE_NAME="mirai"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()  { echo -e "${CYAN}[Mirai]${NC} $*"; }
ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()   { echo -e "${RED}[ERR]${NC} $*" >&2; }
die()   { err "$*"; exit 1; }

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    die "请使用 root 权限运行本脚本（例如 sudo bash <(curl -fsSL https://raw.githubusercontent.com/${REPO}/main/scripts/install.sh)）"
  fi
}

has_cmd() { command -v "$1" >/dev/null 2>&1; }

http_get() {
  local url="$1"
  if has_cmd curl; then
    curl -fsSL --connect-timeout 15 --max-time 120 "$url"
  elif has_cmd wget; then
    wget -qO- --timeout=20 "$url"
  else
    die "未找到 curl 或 wget，请先安装其中之一"
  fi
}

http_download() {
  local url="$1" dst="$2"
  if has_cmd curl; then
    curl -fL --progress-bar --connect-timeout 15 --max-time 300 -o "$dst" "$url"
  elif has_cmd wget; then
    wget -q --show-progress --timeout=30 -O "$dst" "$url"
  else
    die "未找到 curl 或 wget，请先安装其中之一"
  fi
}

detect_arch() {
  local m
  m="$(uname -m)"
  case "$m" in
    x86_64|amd64)   echo "amd64" ;;
    aarch64|arm64)  echo "arm64" ;;
    armv7l|armv7)   echo "armv7" ;;
    i386|i686)      echo "386" ;;
    *)              die "暂不支持的 CPU 架构: $m" ;;
  esac
}

detect_init() {
  if has_cmd systemctl && [ -d /run/systemd/system ]; then
    echo "systemd"
  elif has_cmd rc-service && [ -d /etc/init.d ]; then
    echo "openrc"
  else
    echo "none"
  fi
}

sha256_file() {
  local f="$1"
  if has_cmd sha256sum; then
    sha256sum "$f" | awk '{print tolower($1)}'
  elif has_cmd shasum; then
    shasum -a 256 "$f" | awk '{print tolower($1)}'
  else
    die "未找到 sha256sum 或 shasum，无法校验下载文件完整性"
  fi
}

fetch_latest_tag() {
  if [ -n "${MIRAI_VERSION:-}" ]; then
    local v="${MIRAI_VERSION#v}"
    echo "v${v}"
    return
  fi
  local api="https://api.github.com/repos/${REPO}/releases/latest"
  local tag
  tag="$(http_get "$api" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  if [ -z "$tag" ]; then
    die "获取 GitHub 最新版本失败，请检查服务器网络或通过 MIRAI_VERSION=v1.0.7 手动指定版本"
  fi
  echo "$tag"
}

detect_public_ip() {
  local ip=""
  for url in "https://api4.ipify.org" "https://ifconfig.me/ip" "https://ipv4.icanhazip.com" "https://api64.ipify.org"; do
    ip="$(http_get "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    if [ -n "$ip" ] && [ "${#ip}" -le 64 ]; then
      echo "$ip"
      return
    fi
  done
  echo ""
}

random_hex() {
  local bytes="${1:-16}"
  if [ -r /dev/urandom ]; then
    od -An -tx1 -N "$bytes" /dev/urandom | tr -d ' \n'
  else
    date +%s%N | sha256sum | cut -c1-$((bytes*2))
  fi
}

expand_udp_listen() {
  local base_port="$1"
  local spec="$2"
  if [ -z "$spec" ]; then
    echo ":${base_port}"
    return
  fi
  local out="" count=0 token start end p
  IFS=',' read -ra tokens <<< "$spec"
  for token in "${tokens[@]}"; do
    token="$(echo "$token" | tr -d '[:space:]')"
    [ -z "$token" ] && continue
    if [[ "$token" =~ ^([0-9]+)-([0-9]+)$ ]]; then
      start="${BASH_REMATCH[1]}"
      end="${BASH_REMATCH[2]}"
      if [ "$start" -lt 1 ] || [ "$end" -gt 65535 ] || [ "$start" -gt "$end" ]; then
        die "无效的 UDP 端口范围: $token"
      fi
      for ((p=start; p<=end; p++)); do
        count=$((count + 1))
        if [ "$count" -gt 16 ]; then
          die "直接多口监听最多支持 16 个端口（大范围跳跃建议使用 iptables/nftables REDIRECT）"
        fi
        out="${out:+${out},}:${p}"
      done
    elif [[ "$token" =~ ^[0-9]+$ ]] && [ "$token" -ge 1 ] && [ "$token" -le 65535 ]; then
      count=$((count + 1))
      if [ "$count" -gt 16 ]; then
        die "直接多口监听最多支持 16 个端口"
      fi
      out="${out:+${out},}:${token}"
    else
      die "无效的 UDP 端口项: $token"
    fi
  done
  if [ -z "$out" ]; then
    echo ":${base_port}"
  else
    echo "$out"
  fi
}

download_server_binary() {
  local tag="$1" arch="$2"
  local asset="mirai-server-linux-${arch}"
  local base_url="https://github.com/${REPO}/releases/download/${tag}"
  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' RETURN

  info "正在下载 ${asset} (${tag}) ..."
  http_download "${base_url}/${asset}" "${tmpdir}/${asset}"
  info "正在下载 SHA256SUMS.txt 并校验完整性..."
  http_download "${base_url}/SHA256SUMS.txt" "${tmpdir}/SHA256SUMS.txt"

  local expected actual
  expected="$(awk -v name="$asset" '$2 == name || $2 == ("*" name) {print tolower($1); exit}' "${tmpdir}/SHA256SUMS.txt")"
  [ -n "$expected" ] || die "SHA256SUMS.txt 中未找到 ${asset} 校验记录"
  actual="$(sha256_file "${tmpdir}/${asset}")"
  if [ "$expected" != "$actual" ]; then
    die "SHA-256 校验失败！预期=${expected} 实际=${actual}"
  fi
  ok "SHA-256 完整性校验通过 (${actual:0:16}...)"

  install -m 0755 "${tmpdir}/${asset}" "$BIN_PATH"
  ok "已安装服务端二进制至 ${BIN_PATH}"
}

install_service() {
  local init_sys="$1"
  if [ "$init_sys" = "systemd" ]; then
    cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=Mirai Dual-Stack Proxy Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${CONF_DIR}
ExecStart=${BIN_PATH} -config ${CONF_FILE}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1 || true
    systemctl restart "${SERVICE_NAME}"
    ok "已配置并启动 systemd 服务 (${SERVICE_NAME}.service)"
  elif [ "$init_sys" = "openrc" ]; then
    cat > "/etc/init.d/${SERVICE_NAME}" <<EOF
#!/sbin/openrc-run
name="mirai"
description="Mirai Dual-Stack Proxy Server"
command="${BIN_PATH}"
command_args="-config ${CONF_FILE}"
command_background="yes"
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="/var/log/mirai.log"
error_log="/var/log/mirai.log"

depend() {
    need net
}

reload() {
    ebegin "Reloading \${name}"
    start-stop-daemon --signal HUP --pidfile "\${pidfile}"
    eend \$?
}
EOF
    chmod 0755 "/etc/init.d/${SERVICE_NAME}"
    rc-update add "${SERVICE_NAME}" default >/dev/null 2>&1 || true
    rc-service "${SERVICE_NAME}" restart
    ok "已配置并启动 OpenRC 服务 (${SERVICE_NAME})"
  else
    warn "未检测到 systemd 或 OpenRC，可手动执行: ${BIN_PATH} -config ${CONF_FILE}"
  fi
}

install_management_cli() {
  cat > "$CLI_PATH" <<'MIRAI_CLI_EOF'
#!/usr/bin/env bash
set -euo pipefail

REPO="zsancc/mirai"
BIN_PATH="/usr/local/bin/mirai-server"
CONF_DIR="/etc/mirai"
CONF_FILE="${CONF_DIR}/server.json"
META_FILE="${CONF_DIR}/meta.env"
SERVICE_NAME="mirai"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info() { echo -e "${CYAN}[Mirai]${NC} $*"; }
ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()  { echo -e "${RED}[ERR]${NC} $*" >&2; }
die()  { err "$*"; exit 1; }

has_cmd() { command -v "$1" >/dev/null 2>&1; }

detect_init() {
  if has_cmd systemctl && [ -d /run/systemd/system ]; then
    echo "systemd"
  elif has_cmd rc-service && [ -d /etc/init.d ]; then
    echo "openrc"
  else
    echo "none"
  fi
}

load_meta() {
  MIRAI_HOST=""
  MIRAI_UDP_PORTS=""
  MIRAI_NODE_NAME=""
  if [ -f "$META_FILE" ]; then
    # shellcheck disable=SC1090
    source "$META_FILE"
  fi
}

save_meta() {
  cat > "$META_FILE" <<EOF
MIRAI_HOST="${MIRAI_HOST}"
MIRAI_UDP_PORTS="${MIRAI_UDP_PORTS}"
MIRAI_NODE_NAME="${MIRAI_NODE_NAME}"
EOF
  chmod 0600 "$META_FILE"
}

svc_action() {
  local act="$1"
  local init_sys
  init_sys="$(detect_init)"
  case "$init_sys" in
    systemd)
      case "$act" in
        reload) systemctl reload "$SERVICE_NAME" 2>/dev/null || systemctl kill -s HUP "$SERVICE_NAME" ;;
        logs)   journalctl -u "$SERVICE_NAME" -n 80 --no-pager -f ;;
        status) systemctl --no-pager status "$SERVICE_NAME" || true ;;
        *)      systemctl "$act" "$SERVICE_NAME" ;;
      esac
      ;;
    openrc)
      case "$act" in
        logs) tail -n 80 -f /var/log/mirai.log ;;
        *)    rc-service "$SERVICE_NAME" "$act" ;;
      esac
      ;;
    *)
      warn "未检测到 systemd/OpenRC，请手动管理进程 (${BIN_PATH})"
      ;;
  esac
}

require_py() {
  has_cmd python3 || die "本操作需要 python3（如 Debian/Ubuntu: apt install -y python3；Alpine: apk add python3）"
}

cmd_link() {
  [ -f "$CONF_FILE" ] || die "未找到配置文件 ${CONF_FILE}"
  load_meta
  require_py
  local target_user="${1:-}"
  python3 - "$CONF_FILE" "$MIRAI_HOST" "$MIRAI_UDP_PORTS" "$MIRAI_NODE_NAME" "$target_user" <<'PY'
import json, sys, urllib.parse

conf_path, host, udp_ports, node_prefix, filter_user = sys.argv[1:6]
with open(conf_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

listen = str(cfg.get("listen") or "").strip()
udp_listen = str(cfg.get("udp_listen") or "").strip()

def extract_port(addr):
    if not addr:
        return 0
    first = addr.split(",")[0].strip()
    if ":" in first:
        p = first.rsplit(":", 1)[1]
        return int(p) if p.isdigit() else 0
    return 0

tcp_port = extract_port(listen)
udp_port = extract_port(udp_listen)
main_port = tcp_port or udp_port
if not main_port:
    sys.exit("配置中未找到有效监听端口")

transport = "auto"
if tcp_port and not udp_port:
    transport = "tcp"
elif udp_port and not tcp_port:
    transport = "udp"

host_disp = host.strip() or "<YOUR_SERVER_IP>"
host_uri = f"[{host_disp}]" if ":" in host_disp and not host_disp.startswith("[") else host_disp
pk = str(cfg.get("public_key") or "").strip().lower()
seed = str(cfg.get("obfs_seed") or "").strip()
cc = str(cfg.get("udp_cc") or "mirai").strip().lower() or "mirai"
users = cfg.get("users") or []

matched = [u for u in users if not filter_user or u.get("id") == filter_user]
if not matched:
    sys.exit(f"未找到用户: {filter_user}" if filter_user else "配置中暂无用户")

for u in matched:
    uid = str(u.get("id") or "")
    psk = str(u.get("psk") or "").strip().lower()
    label = f"{node_prefix}-{uid}" if node_prefix else f"Mirai-{uid}"
    params = [("pk", pk), ("transport", transport)]
    if udp_ports.strip():
        params.append(("udp_ports", udp_ports.strip()))
    elif udp_port and tcp_port and udp_port != tcp_port:
        params.append(("udp_port", str(udp_port)))
    params.append(("cipher", "aes-256-gcm"))
    if cc != "mirai":
        params.append(("cc", cc))
    if seed:
        params.append(("seed", seed))

    q = urllib.parse.urlencode(params)
    frag = urllib.parse.quote(label, safe="")
    userinfo = f"{urllib.parse.quote(uid, safe='')}:{urllib.parse.quote(psk, safe='')}"
    link = f"mirai://{userinfo}@{host_uri}:{main_port}?{q}#{frag}"

    print("============================================================")
    print(f"用户 ID   : {uid}")
    print(f"分享链接  : {link}")
    print("------------------------------------------------------------")
    print("Mihomo YAML 节点片段：")
    print(f"  - name: \"{label}\"")
    print("    type: mirai")
    print(f"    server: {host_disp}")
    print(f"    port: {main_port}")
    if udp_ports.strip():
        print(f"    udp-ports: \"{udp_ports.strip()}\"")
    elif udp_port and tcp_port and udp_port != tcp_port:
        print(f"    udp-port: {udp_port}")
    print(f"    transport: {transport}")
    print(f"    public-key: \"{pk}\"")
    print(f"    user-id: \"{uid}\"")
    print(f"    psk: \"{psk}\"")
    print("    cipher: aes-256-gcm")
    if seed:
        print(f"    obfs-seed: \"{seed}\"")
    print("    udp: true")
    print(f"    udp-cc: {cc}")
print("============================================================")
PY
}

cmd_status() {
  echo -e "${BOLD}=== Mirai 服务状态 ===${NC}"
  if [ -x "$BIN_PATH" ]; then
    echo -n "版本: "
    "$BIN_PATH" -version 2>/dev/null || echo "unknown"
  fi
  svc_action status
  if [ -f "$CONF_FILE" ] && has_cmd python3 && has_cmd curl; then
    local admin_info
    admin_info="$(python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print((c.get("admin_listen") or "") + "|" + (c.get("admin_token") or ""))' "$CONF_FILE" 2>/dev/null || true)"
    local addr="${admin_info%%|*}"
    local tok="${admin_info#*|}"
    if [ -n "$addr" ]; then
      echo -e "\n${BOLD}=== 实时用户流量统计 ===${NC}"
      local raw
      raw="$(curl -fsS --max-time 3 -H "Authorization: Bearer ${tok}" "http://${addr}/stats" 2>/dev/null || true)"
      if [ -n "$raw" ]; then
        python3 - "$raw" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
def fmt(b):
    b = float(b or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024 or u == "TB":
            return f"{b:.1f} {u}" if u != "B" else f"{int(b)} B"
        b /= 1024.0
users = data.get("users") or []
if not users:
    print("暂无活跃统计")
else:
    print(f"{'用户ID':<18} {'活跃连接':>8} {'上传':>12} {'下载':>12}")
    for u in users:
        uid = str(u.get("id") or u.get("ID") or "")
        conns = u.get("active_conns", u.get("ActiveConns", 0))
        up = u.get("upload_bytes", u.get("UploadBytes", 0))
        down = u.get("download_bytes", u.get("DownloadBytes", 0))
        print(f"{uid:<18} {conns:>8} {fmt(up):>12} {fmt(down):>12}")
PY
      else
        warn "无法连接管理接口 http://${addr}/stats（服务可能未运行）"
      fi
    fi
  fi
}

cmd_user() {
  local sub="${1:-list}"
  shift || true
  [ -f "$CONF_FILE" ] || die "未找到配置文件 ${CONF_FILE}"
  require_py

  case "$sub" in
    list)
      python3 - "$CONF_FILE" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
users = cfg.get("users") or []
print(f"共 {len(users)} 个用户：")
for i, u in enumerate(users, 1):
    rate = u.get("max_rate_bps") or 0
    conns = u.get("max_conns") or 0
    psk = str(u.get("psk") or "")
    print(f"  {i}. id={u.get('id')}  psk={psk[:10]}...{psk[-6:]}  限速={rate} B/s  最大连接={conns}")
PY
      ;;
    add)
      local uid="${1:-}"
      local rate_mbps="${2:-0}"
      local max_conns="${3:-0}"
      if [ -z "$uid" ]; then
        read -rp "请输入新用户 ID（如 alice / phone-01）: " uid
      fi
      [ -n "$uid" ] || die "用户 ID 不能为空"
      local psk
      psk="$("$BIN_PATH" -genkey | awk '/sample_psk/{print $3}')"
      [ -n "$psk" ] || die "生成 PSK 失败"
      python3 - "$CONF_FILE" "$uid" "$psk" "$rate_mbps" "$max_conns" <<'PY'
import json, sys
path, uid, psk, rate_mbps, max_conns = sys.argv[1:6]
with open(path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
users = cfg.setdefault("users", [])
if any(u.get("id") == uid for u in users):
    sys.exit(f"用户 {uid} 已存在")
bps = int(float(rate_mbps) * 1024 * 1024 / 8) if float(rate_mbps or 0) > 0 else 0
users.append({
    "id": uid,
    "psk": psk,
    "max_rate_bps": bps,
    "max_conns": int(max_conns or 0),
})
with open(path + ".tmp", "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
import os
os.chmod(path + ".tmp", 0o600)
os.replace(path + ".tmp", path)
PY
      svc_action reload || true
      ok "已添加用户 ${uid} 并触发 SIGHUP 无损热重载"
      cmd_link "$uid"
      ;;
    del|rm|remove)
      local uid="${1:-}"
      if [ -z "$uid" ]; then
        read -rp "请输入要删除的用户 ID: " uid
      fi
      [ -n "$uid" ] || die "用户 ID 不能为空"
      python3 - "$CONF_FILE" "$uid" <<'PY'
import json, os, sys
path, uid = sys.argv[1:3]
with open(path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
users = cfg.get("users") or []
new_users = [u for u in users if u.get("id") != uid]
if len(new_users) == len(users):
    sys.exit(f"未找到用户 {uid}")
if not new_users:
    sys.exit("至少需要保留一个用户")
cfg["users"] = new_users
with open(path + ".tmp", "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
os.chmod(path + ".tmp", 0o600)
os.replace(path + ".tmp", path)
PY
      svc_action reload || true
      ok "已删除用户 ${uid}，热重载后已即时踢下该用户在线连接"
      ;;
    reset)
      local uid="${1:-}"
      if [ -z "$uid" ]; then
        read -rp "请输入要重置 PSK 的用户 ID: " uid
      fi
      [ -n "$uid" ] || die "用户 ID 不能为空"
      local psk
      psk="$("$BIN_PATH" -genkey | awk '/sample_psk/{print $3}')"
      python3 - "$CONF_FILE" "$uid" "$psk" <<'PY'
import json, os, sys
path, uid, psk = sys.argv[1:4]
with open(path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
found = False
for u in cfg.get("users") or []:
    if u.get("id") == uid:
        u["psk"] = psk
        found = True
        break
if not found:
    sys.exit(f"未找到用户 {uid}")
with open(path + ".tmp", "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
os.chmod(path + ".tmp", 0o600)
os.replace(path + ".tmp", path)
PY
      svc_action reload || true
      ok "已重置用户 ${uid} 的密钥并热重载"
      cmd_link "$uid"
      ;;
    *)
      die "用法: mirai user [list | add <id> [限速Mbps] [最大连接数] | del <id> | reset <id>]"
      ;;
  esac
}

cmd_config() {
  [ -f "$CONF_FILE" ] || die "未找到配置文件 ${CONF_FILE}"
  load_meta
  require_py
  echo -e "${BOLD}=== 修改服务端配置（直接回车保留当前值）===${NC}"
  read -rp "公网域名或 IP [${MIRAI_HOST}]: " new_host
  [ -n "$new_host" ] && MIRAI_HOST="$new_host"
  read -rp "节点名称前缀 [${MIRAI_NODE_NAME:-Mirai}]: " new_name
  [ -n "$new_name" ] && MIRAI_NODE_NAME="$new_name"

  local cur_port cur_cc cur_seed cur_mem
  cur_port="$(python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print((c.get("listen") or ":8443").rsplit(":",1)[-1])' "$CONF_FILE")"
  cur_cc="$(python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c.get("udp_cc") or "mirai")' "$CONF_FILE")"
  cur_seed="$(python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c.get("obfs_seed") or "")' "$CONF_FILE")"
  cur_mem="$(python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c.get("memory_limit_mb") or 0)' "$CONF_FILE")"

  read -rp "主监听端口 (TCP+UDP) [${cur_port}]: " new_port
  new_port="${new_port:-$cur_port}"
  read -rp "UDP 多口跳跃列表（留空则单端口，如 40000,40001,40002 或 40000-40005）[${MIRAI_UDP_PORTS}]: " new_udp_ports
  if [ "$new_udp_ports" = "-" ]; then
    MIRAI_UDP_PORTS=""
  elif [ -n "$new_udp_ports" ]; then
    MIRAI_UDP_PORTS="$new_udp_ports"
  fi
  read -rp "UDP 拥塞引擎 (mirai / brutal) [${cur_cc}]: " new_cc
  new_cc="${new_cc:-$cur_cc}"
  read -rp "自定义混淆种子（输入 - 清空）[当前: ${cur_seed:-默认}]: " new_seed
  if [ "$new_seed" = "-" ]; then
    new_seed=""
  elif [ -z "$new_seed" ]; then
    new_seed="$cur_seed"
  fi
  read -rp "显式内存档位限制 MB (0=全自动探测) [${cur_mem}]: " new_mem
  new_mem="${new_mem:-$cur_mem}"

  python3 - "$CONF_FILE" "$new_port" "$MIRAI_UDP_PORTS" "$new_cc" "$new_seed" "$new_mem" <<'PY'
import json, os, sys
path, port_s, udp_ports, cc, seed, mem_s = sys.argv[1:7]
port = int(port_s)
if not (1 <= port <= 65535):
    sys.exit("端口必须在 1~65535 之间")
udp_addrs = []
if udp_ports.strip():
    for tok in udp_ports.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if "-" in tok:
            a, b = tok.split("-", 1)
            for p in range(int(a), int(b) + 1):
                udp_addrs.append(f":{p}")
        else:
            udp_addrs.append(f":{int(tok)}")
    if len(udp_addrs) > 16:
        sys.exit("直接多口监听最多支持 16 个端口")
else:
    udp_addrs = [f":{port}"]

with open(path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
cfg["listen"] = f":{port}"
cfg["udp_listen"] = ",".join(udp_addrs)
cfg["udp_cc"] = cc.strip() or "mirai"
cfg["obfs_seed"] = seed.strip()
cfg["memory_limit_mb"] = int(mem_s or 0)
with open(path + ".tmp", "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
os.chmod(path + ".tmp", 0o600)
os.replace(path + ".tmp", path)
PY
  save_meta
  svc_action restart || true
  ok "配置已更新并重启服务"
  cmd_link
}

cmd_update() {
  local arch tag asset base_url tmpdir expected actual
  case "$(uname -m)" in
    x86_64|amd64)   arch="amd64" ;;
    aarch64|arm64)  arch="arm64" ;;
    armv7l|armv7)   arch="armv7" ;;
    i386|i686)      arch="386" ;;
    *)              die "不支持的架构: $(uname -m)" ;;
  esac
  tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  [ -n "$tag" ] || die "获取最新版本失败"
  info "最新 Release: ${tag}，当前已安装: $("$BIN_PATH" -version 2>/dev/null || echo unknown)"
  asset="mirai-server-linux-${arch}"
  base_url="https://github.com/${REPO}/releases/download/${tag}"
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' RETURN
  curl -fL --progress-bar -o "${tmpdir}/${asset}" "${base_url}/${asset}"
  curl -fsSL -o "${tmpdir}/SHA256SUMS.txt" "${base_url}/SHA256SUMS.txt"
  expected="$(awk -v name="$asset" '$2 == name || $2 == ("*" name) {print tolower($1); exit}' "${tmpdir}/SHA256SUMS.txt")"
  actual="$(sha256sum "${tmpdir}/${asset}" | awk '{print tolower($1)}')"
  [ "$expected" = "$actual" ] || die "SHA-256 校验失败！"
  install -m 0755 "${tmpdir}/${asset}" "${BIN_PATH}.new"
  mv -f "${BIN_PATH}.new" "$BIN_PATH"
  svc_action restart || true
  ok "已升级至 ${tag} 并重启服务（现有配置与密钥已保留）"
}

cmd_uninstall() {
  read -rp "确认卸载 Mirai 服务端并删除配置与服务？[y/N]: " ans
  case "$ans" in
    y|Y|yes|YES)
      local init_sys
      init_sys="$(detect_init)"
      if [ "$init_sys" = "systemd" ]; then
        systemctl stop "$SERVICE_NAME" 2>/dev/null || true
        systemctl disable "$SERVICE_NAME" 2>/dev/null || true
        rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
        systemctl daemon-reload 2>/dev/null || true
      elif [ "$init_sys" = "openrc" ]; then
        rc-service "$SERVICE_NAME" stop 2>/dev/null || true
        rc-update del "$SERVICE_NAME" default 2>/dev/null || true
        rm -f "/etc/init.d/${SERVICE_NAME}"
      fi
      rm -rf "$CONF_DIR" "$BIN_PATH" "/usr/local/bin/mirai"
      ok "Mirai 已完全卸载"
      ;;
    *)
      info "已取消卸载"
      ;;
  esac
}

show_menu() {
  while true; do
    echo ""
    echo -e "${BOLD}${CYAN}================ Mirai 服务端管理面板 ================${NC}"
    echo "  1. 查看运行状态与用户实时流量 (status)"
    echo "  2. 查看节点分享链接 mirai:// 与 Mihomo 配置 (link)"
    echo "  3. 添加新用户并热重载 (user add)"
    echo "  4. 查看所有用户 (user list)"
    echo "  5. 删除用户并踢下线 (user del)"
    echo "  6. 重置用户密钥 (user reset)"
    echo "  7. 修改端口 / 多口跳跃 / 混淆配置 (config)"
    echo "  8. 检查并升级 mirai-server (update)"
    echo "  9. 重启服务 (restart)"
    echo " 10. 查看实时日志 (logs)"
    echo " 11. 停止服务 (stop) / 12. 启动服务 (start)"
    echo " 99. 卸载 Mirai (uninstall)"
    echo "  0. 退出"
    echo -e "${CYAN}======================================================${NC}"
    read -rp "请选择操作编号 [0-99]: " choice
    case "$choice" in
      1)  cmd_status ;;
      2)  cmd_link ;;
      3)  cmd_user add ;;
      4)  cmd_user list ;;
      5)  cmd_user del ;;
      6)  cmd_user reset ;;
      7)  cmd_config ;;
      8)  cmd_update ;;
      9)  svc_action restart && ok "服务已重启" ;;
      10) svc_action logs ;;
      11) svc_action stop && ok "服务已停止" ;;
      12) svc_action start && ok "服务已启动" ;;
      99) cmd_uninstall; exit 0 ;;
      0)  exit 0 ;;
      *)  warn "无效选项" ;;
    esac
  done
}

case "${1:-}" in
  "")          show_menu ;;
  status)      cmd_status ;;
  link)        shift; cmd_link "$@" ;;
  user)        shift; cmd_user "$@" ;;
  config)      cmd_config ;;
  update)      cmd_update ;;
  start)       svc_action start && ok "服务已启动" ;;
  stop)        svc_action stop && ok "服务已停止" ;;
  restart)     svc_action restart && ok "服务已重启" ;;
  reload)      svc_action reload && ok "已发送热重载信号" ;;
  logs)        svc_action logs ;;
  uninstall)   cmd_uninstall ;;
  -h|--help|help)
    cat <<EOF
Mirai 服务端管理工具

用法:
  mirai                                  打开交互式管理菜单
  mirai status                           查看服务状态与用户实时流量
  mirai link [user_id]                   输出 mirai:// 分享链接与 Mihomo YAML
  mirai user list                        列出所有用户
  mirai user add <id> [Mbps] [max_conns] 新增用户并 SIGHUP 热重载
  mirai user del <id>                    删除用户并踢下在线会话
  mirai user reset <id>                  重置用户 PSK 并热重载
  mirai config                           交互修改端口、多口跳跃与混淆参数
  mirai update                           升级到最新 GitHub Release（保留配置）
  mirai start|stop|restart|reload|logs   控制服务与查看实时日志
  mirai uninstall                        完全卸载 Mirai
EOF
    ;;
  *)
    die "未知子命令: $1（执行 mirai --help 查看帮助）"
    ;;
esac
MIRAI_CLI_EOF
  chmod 0755 "$CLI_PATH"
  ok "已安装管理命令 ${CLI_PATH}（随时输入 mirai 打开菜单）"
}

main() {
  require_root
  local arch init_sys tag
  arch="$(detect_arch)"
  init_sys="$(detect_init)"
  tag="$(fetch_latest_tag)"

  echo -e "${BOLD}${CYAN}==> 开始安装 Mirai 服务端 (${tag}, linux/${arch}, init=${init_sys})${NC}"
  download_server_binary "$tag" "$arch"
  install_management_cli

  mkdir -p "$CONF_DIR"
  chmod 0700 "$CONF_DIR"

  if [ -f "$CONF_FILE" ] && [ "${MIRAI_RECONFIGURE:-0}" != "1" ]; then
    ok "检测到已有配置 ${CONF_FILE}，保留原密钥与用户并重启服务"
    install_service "$init_sys"
    echo ""
    "$CLI_PATH" link || true
    ok "安装/升级完成！输入 mirai 可随时管理用户、链接与配置。"
    return
  fi

  local default_ip default_port default_user default_udp_ports default_seed
  default_ip="$(detect_public_ip)"
  default_port="${MIRAI_PORT:-8443}"
  default_user="${MIRAI_USER:-default}"
  default_udp_ports="${MIRAI_UDP_PORTS:-}"
  default_seed="${MIRAI_OBFS_SEED:-}"

  local pub_host port udp_ports user_id obfs_seed node_name
  if [ "${MIRAI_NONINTERACTIVE:-0}" = "1" ]; then
    pub_host="${MIRAI_HOST:-$default_ip}"
    port="$default_port"
    udp_ports="$default_udp_ports"
    user_id="$default_user"
    obfs_seed="$default_seed"
    node_name="${MIRAI_NODE_NAME:-Mirai}"
  else
    read -rp "请输入服务器公网域名或 IP [${default_ip:-example.com}]: " pub_host
    pub_host="${pub_host:-${default_ip:-example.com}}"
    read -rp "请输入主监听端口（TCP+UDP 共用）[${default_port}]: " port
    port="${port:-$default_port}"
    read -rp "可选：UDP 多口跳跃列表（留空则单端口，如 40000-40005）: " udp_ports
    read -rp "请输入首个用户 ID [${default_user}]: " user_id
    user_id="${user_id:-$default_user}"
    read -rp "可选：节点备注前缀 [Mirai]: " node_name
    node_name="${node_name:-Mirai}"
    read -rp "可选：自定义混淆种子（默认留空即可）: " obfs_seed
  fi

  if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    die "无效端口号: $port"
  fi
  local udp_listen
  udp_listen="$(expand_udp_listen "$port" "$udp_ports")"

  local gen_out priv_key pub_key sample_psk admin_token
  gen_out="$("$BIN_PATH" -genkey)"
  priv_key="$(echo "$gen_out" | awk '/private_key/{print $3}')"
  pub_key="$(echo "$gen_out" | awk '/public_key/{print $3}')"
  sample_psk="$(echo "$gen_out" | awk '/sample_psk/{print $3}')"
  admin_token="$(random_hex 20)"

  [ -n "$priv_key" ] && [ -n "$pub_key" ] && [ -n "$sample_psk" ] || die "生成密钥失败"

  cat > "$CONF_FILE" <<EOF
{
  "listen": ":${port}",
  "udp_listen": "${udp_listen}",
  "udp_cc": "mirai",
  "memory_limit_mb": 0,
  "udp_max_conn_window_mb": 0,
  "private_key": "${priv_key}",
  "public_key": "${pub_key}",
  "obfs_seed": "${obfs_seed}",
  "admin_listen": "127.0.0.1:19090",
  "admin_token": "${admin_token}",
  "congestion_control": "auto",
  "users": [
    {
      "id": "${user_id}",
      "psk": "${sample_psk}",
      "max_rate_bps": 0,
      "max_conns": 0
    }
  ]
}
EOF
  chmod 0600 "$CONF_FILE"

  cat > "$META_FILE" <<EOF
MIRAI_HOST="${pub_host}"
MIRAI_UDP_PORTS="${udp_ports}"
MIRAI_NODE_NAME="${node_name}"
EOF
  chmod 0600 "$META_FILE"

  install_service "$init_sys"

  echo ""
  ok "Mirai 服务端部署完成！请确认云服务器防火墙已放行 TCP ${port} 与 UDP ${udp_listen//:/}。"
  echo ""
  if has_cmd python3; then
    "$CLI_PATH" link "$user_id"
  else
    local host_uri="$pub_host"
    [[ "$host_uri" == *:* ]] && host_uri="[${host_uri}]"
    local q="pk=${pub_key}&transport=auto"
    [ -n "$udp_ports" ] && q="${q}&udp_ports=${udp_ports}"
    q="${q}&cipher=aes-256-gcm"
    [ -n "$obfs_seed" ] && q="${q}&seed=${obfs_seed}"
    echo "============================================================"
    echo "分享链接: mirai://${user_id}:${sample_psk}@${host_uri}:${port}?${q}#${node_name}-${user_id}"
    echo "============================================================"
  fi
  echo ""
  info "常用管理命令：输入 ${BOLD}mirai${NC} 打开交互菜单，或直接运行 mirai status / mirai link / mirai user add <id> / mirai update"
}

main "$@"
