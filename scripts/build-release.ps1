param(
    [string]$MihomoDir = (Join-Path (Split-Path $PSScriptRoot -Parent | Split-Path -Parent) "mihomo"),
    [string]$OutDir = (Join-Path (Split-Path $PSScriptRoot -Parent) "dist"),
    [string]$Version = "",
    [string]$MihomoTag = "v1.19.36"
)

$ErrorActionPreference = "Stop"
$MiraiRoot = Split-Path $PSScriptRoot -Parent

if (-not $Version) {
    $gitVer = (git -C $MiraiRoot describe --tags --always --dirty 2>$null)
    if ($LASTEXITCODE -eq 0 -and $gitVer) { $Version = $gitVer.Trim() } else { $Version = "dev" }
}
$ClientVer = $Version.TrimStart("v", "V")
$BuildTime = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$LdFlags = "-s -w -X main.version=$Version -X main.buildTime=$BuildTime"

function Build-GoBin($WorkDir, $Pkg, $GoOS, $GoArch, $GoArm, $OutName, $ExtraArgs, $CustomLdFlags) {
    $env:CGO_ENABLED = "0"
    $env:GOOS = $GoOS
    $env:GOARCH = $GoArch
    if ($GoArm) { $env:GOARM = $GoArm } else { Remove-Item Env:GOARM -ErrorAction SilentlyContinue }
    $outPath = Join-Path $OutDir $OutName
    $lf = if ($CustomLdFlags) { $CustomLdFlags } else { $LdFlags }
    Write-Host "Building $OutName ($GoOS/$GoArch$(if($GoArm){"/v$GoArm"})) ..."
    Push-Location $WorkDir
    try {
        $argsList = @("build", "-trimpath", "-ldflags=$lf") + $ExtraArgs + @("-o", $outPath, $Pkg)
        & go @argsList
        if ($LASTEXITCODE -ne 0) { throw "go build failed for $OutName" }
    } finally {
        Pop-Location
    }
}

# 1. 服务端全平台（Linux 纯静态，兼容 Alpine / Debian / Ubuntu / OpenWrt）
$serverTargets = @(
    @{ os="linux"; arch="amd64"; arm="";  name="mirai-server-linux-amd64" },
    @{ os="linux"; arch="arm64"; arm="";  name="mirai-server-linux-arm64" },
    @{ os="linux"; arch="arm";   arm="7"; name="mirai-server-linux-armv7" },
    @{ os="linux"; arch="386";   arm="";  name="mirai-server-linux-386" }
)
foreach ($t in $serverTargets) {
    Build-GoBin $MiraiRoot "./cmd/mirai-server" $t.os $t.arch $t.arm $t.name @() ""
}

# 2. 独立轻量 SOCKS5 客户端全平台（Windows / Linux / macOS）
$clientTargets = @(
    @{ os="windows"; arch="amd64"; arm="";  name="mirai-client-windows-amd64.exe" },
    @{ os="windows"; arch="arm64"; arm="";  name="mirai-client-windows-arm64.exe" },
    @{ os="linux";   arch="amd64"; arm="";  name="mirai-client-linux-amd64" },
    @{ os="linux";   arch="arm64"; arm="";  name="mirai-client-linux-arm64" },
    @{ os="darwin";  arch="amd64"; arm="";  name="mirai-client-darwin-amd64" },
    @{ os="darwin";  arch="arm64"; arm="";  name="mirai-client-darwin-arm64" }
)
foreach ($t in $clientTargets) {
    Build-GoBin $MiraiRoot "./cmd/mirai-client" $t.os $t.arch $t.arm $t.name @() ""
}

# 3. 嵌入 mirai 的 mihomo 核心与桌面端（Windows / Linux）
if (Test-Path (Join-Path $MihomoDir "go.mod")) {
    $mihomoVer = "$MihomoTag-mirai-$Version"
    $mihomoLd = "-s -w -X github.com/metacubex/mihomo/constant.Version=$mihomoVer -X github.com/metacubex/mihomo/constant.BuildTime=$BuildTime"
    $mihomoTargets = @(
        @{ os="windows"; arch="amd64"; arm=""; name="mihomo-mirai-windows-amd64.exe" },
        @{ os="windows"; arch="arm64"; arm=""; name="mihomo-mirai-windows-arm64.exe" },
        @{ os="linux";   arch="amd64"; arm=""; name="mihomo-mirai-linux-amd64" },
        @{ os="linux";   arch="arm64"; arm=""; name="mihomo-mirai-linux-arm64" },
        @{ os="darwin";  arch="amd64"; arm=""; name="mihomo-mirai-darwin-amd64" },
        @{ os="darwin";  arch="arm64"; arm=""; name="mihomo-mirai-darwin-arm64" }
    )
    foreach ($t in $mihomoTargets) {
        Build-GoBin $MihomoDir "." $t.os $t.arch $t.arm $t.name @("-tags", "with_gvisor") $mihomoLd
    }

    $appDir = Join-Path $MiraiRoot "client\app"
    if (Test-Path (Join-Path $appDir "go.mod")) {
        Push-Location (Join-Path $MiraiRoot "client")
        try {
            Remove-Item Env:GOOS -ErrorAction SilentlyContinue
            Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
            & go run ./scripts/gen-win-rsrc.go -out ./app/cmd/mirai-desktop
            if ($LASTEXITCODE -ne 0) { throw "gen-win-rsrc.go failed" }
        } finally {
            Pop-Location
        }
        $appLd = "-s -w -X github.com/zsancc/mirai/client/internal/clientcore.ClientVersion=$ClientVer -X github.com/metacubex/mihomo/constant.Version=$mihomoVer -X github.com/metacubex/mihomo/constant.BuildTime=$BuildTime"
        Build-GoBin $appDir "./cmd/mirai-desktop" "windows" "amd64" "" "mirai-desktop-windows-amd64.exe" @("-tags", "with_gvisor") "-H windowsgui $appLd"
        Build-GoBin $appDir "./cmd/mirai-desktop" "windows" "arm64" "" "mirai-desktop-windows-arm64.exe" @("-tags", "with_gvisor") "-H windowsgui $appLd"
        Build-GoBin $appDir "./cmd/mirai-linux"   "linux"   "amd64" "" "mirai-desktop-linux-amd64"       @("-tags", "with_gvisor") $appLd
        Build-GoBin $appDir "./cmd/mirai-linux"   "linux"   "arm64" "" "mirai-desktop-linux-arm64"       @("-tags", "with_gvisor") $appLd
    }
} else {
    Write-Warning "Mihomo directory not found at $MihomoDir, skipped mihomo & desktop builds."
}

# 4. 生成 SHA256SUMS.txt
$sumFile = Join-Path $OutDir "SHA256SUMS.txt"
$lines = Get-ChildItem -Path $OutDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | Sort-Object Name | ForEach-Object {
    $h = (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash.ToLower()
    "$h  $($_.Name)"
}
Set-Content -Path $sumFile -Value $lines -Encoding ascii
Write-Host "`nAll artifacts built successfully into $OutDir"
Get-ChildItem -Path $OutDir | Format-Table Name, Length
