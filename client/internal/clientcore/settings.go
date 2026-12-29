package clientcore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/zsancc/mirai/client/internal/configmerge"
	"github.com/zsancc/mirai/client/internal/sharelink"
)

const (
	// DefaultMixedPort 客户端默认本地 HTTP/SOCKS5 混合代理端口。
	DefaultMixedPort = configmerge.DefaultMixedPort

	// DefaultGitHubRepo 是客户端检测更新的默认 GitHub 仓库。
	DefaultGitHubRepo = "zsancc/mirai"

	// DefaultGeoRepo 是官方 Geo 规则库所在的 GitHub 仓库。
	DefaultGeoRepo = "MetaCubeX/meta-rules-dat"
)

// ClientVersion / ClientPlatform / ClientArch 在构建时可通过 -ldflags 注入。
var (
	ClientVersion  = "1.0.6"
	ClientPlatform = runtime.GOOS
	ClientArch     = runtime.GOARCH
)

// LocalPreferences 用户在客户端本地配置的偏好设置。
type LocalPreferences struct {
	Mode               string   `json:"mode"`                        // "rule" (绕过大陆) | "global" (全局代理)
	SelectedNode       string   `json:"selectedNode"`                // 上次选中的节点名
	MixedPort          int      `json:"mixedPort"`                   // 本地 HTTP/SOCKS 混合端口
	AllowLan           bool     `json:"allowLan"`                    // 局域网共享开关
	TunEnable          *bool    `json:"tunEnable,omitempty"`         // nil=默认 true（Linux 非 root 可设为 false 仅用混合端口）
	TunStack           string   `json:"tunStack"`                    // "" (默认 mixed) | "mixed" | "system" | "gvisor"
	TunMTU             int      `json:"tunMtu"`                      // 0 (默认 1360) | 1280..1500
	DNSMode            string   `json:"dnsMode"`                     // "" (默认 fake-ip) | "fake-ip" | "redir-host"
	DisableQUIC        bool     `json:"disableQuic"`                 // 屏蔽代理 UDP 443
	ProxyDomains       []string `json:"proxyDomains"`                // 本地强制走代理域名
	DirectDomains      []string `json:"directDomains"`               // 本地强制直连域名
	RealIPDomains      []string `json:"realIpDomains"`               // 本地追加 Fake-IP 排除域名
	BypassCIDRs        []string `json:"bypassCidrs,omitempty"`       // 本地绕过 TUN 的 IP/CIDR
	DirectProcesses    []string `json:"directProcesses,omitempty"`   // 本地最高优先级直连进程名
	BypassApps         []string `json:"bypassApps,omitempty"`        // Android 端绕过 VPN 的应用包名列表
	CustomYAMLOverride string   `json:"customYamlOverride"`          // 本地自定义 Mihomo YAML 覆盖片段
	AutoConnect        bool     `json:"autoConnect"`                 // 启动时自动恢复上次连接
	AutoCheckUpdate    *bool    `json:"autoCheckUpdate,omitempty"`   // nil=默认 true（从 GitHub Release 检查更新）
	Theme              string   `json:"theme,omitempty"`             // 界面主题：emerald | ocean | violet | coral | obsidian
}

// LocalState 客户端持久化本地状态（不再包含任何云控账号、授权码或计费字段）。
type LocalState struct {
	Nodes          []sharelink.NodeProfile `json:"-"`                        // 内存中的明文节点列表
	NodesEncrypted string                  `json:"nodesEncrypted,omitempty"` // Windows 下经 DPAPI 加密保护的节点 JSON
	NodesPlain     []sharelink.NodeProfile `json:"nodes,omitempty"`          // 非 Windows 平台 0600 权限本地节点列表
	GeoUpdatedAt   int64                   `json:"geoUpdatedAt,omitempty"`   // 最近一次官方 Geo 规则更新时间戳
	GeoSource      string                  `json:"geoSource,omitempty"`      // 最近一次更新来源说明
	Prefs          LocalPreferences        `json:"prefs"`
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func DefaultDataDir() string {
	if custom := strings.TrimSpace(os.Getenv("MIRAI_CLIENT_HOME")); custom != "" {
		return custom
	}
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("LOCALAPPDATA"); appData != "" {
			return filepath.Join(appData, "mirai")
		}
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "mirai")
		}
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		return ".mirai-client"
	}
	return filepath.Join(cfgDir, "mirai")
}

type Paths struct {
	RootDir          string
	CoreDir          string
	CacheDir         string
	LogDir           string
	UpdateDir        string
	StateFile        string
	RuntimeYAML      string
	CoreLogFile      string
	CorePIDFile      string
	UsageTotalsFile  string
	StagedUpdateFile string
}

func ResolvePaths(root string) Paths {
	if root == "" {
		root = DefaultDataDir()
	}
	coreDir := filepath.Join(root, "core")
	cacheDir := filepath.Join(root, "cache")
	logDir := filepath.Join(root, "logs")
	updateDir := filepath.Join(root, "updates")
	for _, d := range []string{root, coreDir, cacheDir, logDir, updateDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	return Paths{
		RootDir:          root,
		CoreDir:          coreDir,
		CacheDir:         cacheDir,
		LogDir:           logDir,
		UpdateDir:        updateDir,
		StateFile:        filepath.Join(root, "state.json"),
		RuntimeYAML:      filepath.Join(coreDir, "config.yaml"),
		CoreLogFile:      filepath.Join(logDir, "mihomo.log"),
		CorePIDFile:      filepath.Join(coreDir, "core.pid"),
		UsageTotalsFile:  filepath.Join(cacheDir, "usage-totals.json"),
		StagedUpdateFile: filepath.Join(updateDir, "staged-update.json"),
	}
}

func (p Paths) CoreExecutable() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(p.CoreDir, "mihomo.exe")
	}
	return filepath.Join(p.CoreDir, "mihomo")
}

func LoadState(paths Paths) *LocalState {
	st := &LocalState{
		Prefs: LocalPreferences{
			Mode:      "rule",
			MixedPort: DefaultMixedPort,
		},
	}
	raw, err := os.ReadFile(paths.StateFile)
	if err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, st)
	}
	if st.Prefs.Mode != "global" {
		st.Prefs.Mode = "rule"
	}
	if st.Prefs.MixedPort <= 0 || st.Prefs.MixedPort > 65535 {
		st.Prefs.MixedPort = DefaultMixedPort
	}
	if st.NodesEncrypted != "" {
		if plain, err := unprotectBytes([]byte(st.NodesEncrypted)); err == nil && len(plain) > 0 {
			var list []sharelink.NodeProfile
			if json.Unmarshal(plain, &list) == nil {
				st.Nodes = list
			}
		}
	}
	if len(st.Nodes) == 0 && len(st.NodesPlain) > 0 {
		st.Nodes = st.NodesPlain
	}
	// 规整已加载节点并确保 ID 非空
	cleaned := make([]sharelink.NodeProfile, 0, len(st.Nodes))
	for _, n := range st.Nodes {
		if n.ID == "" {
			n.ID = sharelink.NewNodeID()
		}
		if n.Normalize() == nil {
			cleaned = append(cleaned, n)
		}
	}
	st.Nodes = cleaned
	return st
}

func SaveState(paths Paths, st *LocalState) error {
	disk := *st
	disk.NodesPlain = nil
	disk.NodesEncrypted = ""
	if runtime.GOOS == "windows" {
		if len(st.Nodes) > 0 {
			rawNodes, err := json.Marshal(st.Nodes)
			if err != nil {
				return err
			}
			enc, err := protectBytes(rawNodes)
			if err != nil {
				return err
			}
			disk.NodesEncrypted = string(enc)
		}
	} else {
		disk.NodesPlain = st.Nodes
	}
	data, err := json.MarshalIndent(&disk, "", "  ")
	if err != nil {
		return err
	}
	tmp := paths.StateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, paths.StateFile)
}
