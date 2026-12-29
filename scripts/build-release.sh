#!/usr/bin/env bash
set -euo pipefail

MIRAI_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MIHOMO_DIR="${MIHOMO_DIR:-$(cd "$MIRAI_ROOT/.." && pwd)/mihomo}"
OUT_DIR="${OUT_DIR:-$MIRAI_ROOT/dist}"
mkdir -p "$OUT_DIR"

BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
MIRAI_VER="${MIRAI_VERSION:-$(git -C "$MIRAI_ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}"
CLIENT_VER="${MIRAI_VER#v}"
MIHOMO_TAG="${MIHOMO_TAG:-v1.19.36}"
MIRAI_LD="-s -w -X main.version=$MIRAI_VER -X main.buildTime=$BUILD_TIME"

build_bin() {
  local workdir="$1" pkg="$2" goos="$3" goarch="$4" goarm="$5" outname="$6" extra_tags="${7:-}" ldflags="${8:--s -w}"
  echo "Building $outname ($goos/$goarch${goarm:+/v$goarm}) ..."
  (
    cd "$workdir"
    if [ -n "$extra_tags" ]; then
      CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOARM="$goarm" \
        go build -trimpath -ldflags="$ldflags" -tags "$extra_tags" -o "$OUT_DIR/$outname" "$pkg"
    else
      CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOARM="$goarm" \
        go build -trimpath -ldflags="$ldflags" -o "$OUT_DIR/$outname" "$pkg"
    fi
  )
}

# 1. 服务端（Linux 纯静态，兼容 Alpine / Debian / Ubuntu / OpenWrt）
build_bin "$MIRAI_ROOT" ./cmd/mirai-server linux amd64 "" mirai-server-linux-amd64 "" "$MIRAI_LD"
build_bin "$MIRAI_ROOT" ./cmd/mirai-server linux arm64 "" mirai-server-linux-arm64 "" "$MIRAI_LD"
build_bin "$MIRAI_ROOT" ./cmd/mirai-server linux arm   7  mirai-server-linux-armv7 "" "$MIRAI_LD"
build_bin "$MIRAI_ROOT" ./cmd/mirai-server linux 386   "" mirai-server-linux-386   "" "$MIRAI_LD"

# 2. 独立轻量 SOCKS5 客户端（全平台）
build_bin "$MIRAI_ROOT" ./cmd/mirai-client windows amd64 "" mirai-client-windows-amd64.exe "" "$MIRAI_LD"
build_bin "$MIRAI_ROOT" ./cmd/mirai-client windows arm64 "" mirai-client-windows-arm64.exe "" "$MIRAI_LD"
build_bin "$MIRAI_ROOT" ./cmd/mirai-client linux   amd64 "" mirai-client-linux-amd64       "" "$MIRAI_LD"
build_bin "$MIRAI_ROOT" ./cmd/mirai-client linux   arm64 "" mirai-client-linux-arm64       "" "$MIRAI_LD"
build_bin "$MIRAI_ROOT" ./cmd/mirai-client darwin  amd64 "" mirai-client-darwin-amd64      "" "$MIRAI_LD"
build_bin "$MIRAI_ROOT" ./cmd/mirai-client darwin  arm64 "" mirai-client-darwin-arm64      "" "$MIRAI_LD"

# 3. 嵌入 mirai 的 mihomo 核心 + 桌面端（Windows 11 原生客户端 & Linux 客户端）
if [ -f "$MIHOMO_DIR/go.mod" ]; then
  MIHOMO_VER="${MIHOMO_TAG}-mirai-${MIRAI_VER}"
  MIHOMO_LD="-s -w -X github.com/metacubex/mihomo/constant.Version=$MIHOMO_VER -X github.com/metacubex/mihomo/constant.BuildTime=$BUILD_TIME"
  build_bin "$MIHOMO_DIR" . windows amd64 "" mihomo-mirai-windows-amd64.exe with_gvisor "$MIHOMO_LD"
  build_bin "$MIHOMO_DIR" . windows arm64 "" mihomo-mirai-windows-arm64.exe with_gvisor "$MIHOMO_LD"
  build_bin "$MIHOMO_DIR" . linux   amd64 "" mihomo-mirai-linux-amd64       with_gvisor "$MIHOMO_LD"
  build_bin "$MIHOMO_DIR" . linux   arm64 "" mihomo-mirai-linux-arm64       with_gvisor "$MIHOMO_LD"
  build_bin "$MIHOMO_DIR" . darwin  amd64 "" mihomo-mirai-darwin-amd64      with_gvisor "$MIHOMO_LD"
  build_bin "$MIHOMO_DIR" . darwin  arm64 "" mihomo-mirai-darwin-arm64      with_gvisor "$MIHOMO_LD"

  if [ -f "$MIRAI_ROOT/client/app/go.mod" ]; then
    echo "Generating Windows desktop icon resources (.syso) ..."
    (cd "$MIRAI_ROOT/client" && go run ./scripts/gen-win-rsrc.go -out ./app/cmd/mirai-desktop)

    APP_LD="-s -w -X github.com/zsancc/mirai/client/internal/clientcore.ClientVersion=$CLIENT_VER -X github.com/metacubex/mihomo/constant.Version=$MIHOMO_VER -X github.com/metacubex/mihomo/constant.BuildTime=$BUILD_TIME"
    build_bin "$MIRAI_ROOT/client/app" ./cmd/mirai-desktop windows amd64 "" mirai-desktop-windows-amd64.exe with_gvisor "-H windowsgui $APP_LD"
    build_bin "$MIRAI_ROOT/client/app" ./cmd/mirai-desktop windows arm64 "" mirai-desktop-windows-arm64.exe with_gvisor "-H windowsgui $APP_LD"
    build_bin "$MIRAI_ROOT/client/app" ./cmd/mirai-linux   linux   amd64 "" mirai-desktop-linux-amd64       with_gvisor "$APP_LD"
    build_bin "$MIRAI_ROOT/client/app" ./cmd/mirai-linux   linux   arm64 "" mirai-desktop-linux-arm64       with_gvisor "$APP_LD"
  fi
else
  echo "WARN: MIHOMO_DIR ($MIHOMO_DIR) not found, skipped mihomo & desktop builds."
fi

(
  cd "$OUT_DIR"
  rm -f SHA256SUMS.txt
  shopt -s nullglob
  files=(mirai-* mihomo-*)
  if [ "${#files[@]}" -gt 0 ]; then
    sha256sum "${files[@]}" 2>/dev/null > SHA256SUMS.txt || shasum -a 256 "${files[@]}" > SHA256SUMS.txt
  fi
)
ls -lh "$OUT_DIR"
