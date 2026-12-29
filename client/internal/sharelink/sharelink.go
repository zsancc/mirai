package sharelink

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Scheme 是 Mirai 官方标准分享链接协议头。
// 格式：
//
//	mirai://<user_id>:<psk>@<host>:<port>?pk=<public_key>&transport=auto&udp_port=<p>&udp_ports=<range>&cipher=aes-256-gcm&cc=mirai&seed=<obfs_seed>&up=<mbps>&down=<mbps>&mtu=1350#<节点备注>
const Scheme = "mirai"

// NodeProfile 表示客户端本地保存的一条代理节点配置。
// 原生支持 Mirai 全部双栈参数；同时也支持通过 RawProxyYAML 导入任意标准 Mihomo 出站节点。
type NodeProfile struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type,omitempty"` // "mirai"（默认）或自定义 Mihomo 出站类型（如 "vless"、"hysteria2"）
	Server        string `json:"server"`
	Port          int    `json:"port"`
	UDPPort       int    `json:"udpPort,omitempty"`
	UDPPorts      string `json:"udpPorts,omitempty"`
	Transport     string `json:"transport,omitempty"` // "auto" | "udp" | "tcp"
	PublicKey     string `json:"publicKey,omitempty"`
	UserID        string `json:"userId,omitempty"`
	PSK           string `json:"psk,omitempty"`
	Cipher        string `json:"cipher,omitempty"`   // "aes-256-gcm" | "chacha20-poly1305"
	ObfsSeed      string `json:"obfsSeed,omitempty"` // 可选混淆种子
	UDP           *bool  `json:"udp,omitempty"`      // nil=默认 true
	UDPCC         string `json:"udpCc,omitempty"`    // "mirai" | "brutal"
	UDPUpMbps     uint32 `json:"udpUpMbps,omitempty"`
	UDPDownMbps   uint32 `json:"udpDownMbps,omitempty"`
	UDPMTU        int    `json:"udpMtu,omitempty"`
	Disable0RTT   bool   `json:"disable0Rtt,omitempty"`
	RawProxyYAML  string `json:"rawProxyYaml,omitempty"` // 非 mirai 自定义 Mihomo 节点原始 YAML
	CreatedAtUnix int64  `json:"createdAtUnix,omitempty"`
}

// NewNodeID 生成 16 位十六进制随机节点 ID。
func NewNodeID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "node000000000001"
	}
	return hex.EncodeToString(b[:])
}

// NormalizedType 返回小写协议类型，空值默认为 "mirai"。
func (n NodeProfile) NormalizedType() string {
	t := strings.ToLower(strings.TrimSpace(n.Type))
	if t == "" {
		return "mirai"
	}
	return t
}

// IsMirai 报告该节点是否为原生 Mirai 节点。
func (n NodeProfile) IsMirai() bool {
	return n.NormalizedType() == "mirai" && strings.TrimSpace(n.RawProxyYAML) == ""
}

// Normalize 规整字段并校验合法性。
func (n *NodeProfile) Normalize() error {
	if n == nil {
		return errors.New("节点配置不能为空")
	}
	n.ID = strings.TrimSpace(n.ID)
	if n.ID == "" {
		n.ID = NewNodeID()
	}
	n.Name = strings.TrimSpace(n.Name)
	n.Server = strings.TrimSpace(n.Server)
	n.UDPPorts = strings.TrimSpace(n.UDPPorts)
	n.PublicKey = strings.ToLower(strings.TrimSpace(n.PublicKey))
	n.UserID = strings.TrimSpace(n.UserID)
	n.PSK = strings.ToLower(strings.TrimSpace(n.PSK))
	n.ObfsSeed = strings.TrimSpace(n.ObfsSeed)

	if !n.IsMirai() {
		raw := strings.TrimSpace(n.RawProxyYAML)
		if raw == "" {
			return errors.New("自定义节点缺少原始 YAML 定义")
		}
		var m map[string]any
		if err := yaml.Unmarshal([]byte(raw), &m); err != nil || m == nil {
			return fmt.Errorf("自定义节点 YAML 解析失败: %w", err)
		}
		if n.Name == "" {
			n.Name = strings.TrimSpace(fmt.Sprint(m["name"]))
		}
		if n.Name == "" || n.Name == "<nil>" {
			return errors.New("节点名称不能为空")
		}
		n.Type = strings.ToLower(strings.TrimSpace(fmt.Sprint(m["type"])))
		if n.Type == "" || n.Type == "<nil>" {
			return errors.New("自定义节点缺少 type 字段")
		}
		if srv := strings.TrimSpace(fmt.Sprint(m["server"])); srv != "" && srv != "<nil>" {
			n.Server = srv
		}
		if p, ok := toInt(m["port"]); ok && p > 0 {
			n.Port = p
		}
		return nil
	}

	n.Type = "mirai"
	if n.Server == "" {
		return errors.New("服务器地址不能为空")
	}
	if (n.Port <= 0 || n.Port > 65535) && (n.UDPPort <= 0 || n.UDPPort > 65535) {
		return errors.New("端口必须在 1~65535 之间")
	}
	if n.Port <= 0 && n.UDPPort > 0 {
		n.Port = n.UDPPort
	}
	if n.UDPPort < 0 || n.UDPPort > 65535 {
		return errors.New("独立 UDP 端口必须在 1~65535 之间")
	}
	if n.UDPPorts != "" {
		if err := validatePortSpec(n.UDPPorts); err != nil {
			return err
		}
	}
	if !isHex64(n.PublicKey) {
		return errors.New("服务端公钥 (public-key) 必须是 64 位十六进制字符串")
	}
	if n.UserID == "" {
		return errors.New("用户 ID (user-id) 不能为空")
	}
	if !isHex64(n.PSK) {
		return errors.New("用户密钥 (psk) 必须是 64 位十六进制字符串")
	}

	tr := strings.ToLower(strings.TrimSpace(n.Transport))
	switch tr {
	case "", "auto", "dual":
		n.Transport = "auto"
	case "udp", "tcp":
		n.Transport = tr
	default:
		return fmt.Errorf("不支持的传输模式 %q（可选 auto / udp / tcp）", n.Transport)
	}

	ciph := strings.ToLower(strings.TrimSpace(n.Cipher))
	switch ciph {
	case "", "aes-256-gcm", "aes256gcm", "aes":
		n.Cipher = "aes-256-gcm"
	case "chacha20-poly1305", "chacha20", "chacha":
		n.Cipher = "chacha20-poly1305"
	default:
		return fmt.Errorf("不支持的加密套件 %q（可选 aes-256-gcm / chacha20-poly1305）", n.Cipher)
	}

	cc := strings.ToLower(strings.TrimSpace(n.UDPCC))
	switch cc {
	case "", "mirai", "auto", "bbr":
		n.UDPCC = "mirai"
	case "brutal":
		n.UDPCC = "brutal"
	default:
		return fmt.Errorf("不支持的 UDP 流控引擎 %q（可选 mirai / brutal）", n.UDPCC)
	}

	if n.UDPMTU < 0 || (n.UDPMTU > 0 && (n.UDPMTU < 512 || n.UDPMTU > 1500)) {
		return errors.New("UDP MTU 须为 0（默认 1350）或 512~1500")
	}

	if n.Name == "" {
		n.Name = fmt.Sprintf("mirai-%s:%d", n.Server, n.Port)
	}
	return nil
}

// Encode 将 Mirai 节点编码为标准 mirai:// 分享链接。
func Encode(n NodeProfile) (string, error) {
	if !n.IsMirai() {
		return "", errors.New("仅 Mirai 协议节点支持导出 mirai:// 链接")
	}
	if err := n.Normalize(); err != nil {
		return "", err
	}

	q := url.Values{}
	q.Set("pk", n.PublicKey)
	if n.Transport != "" && n.Transport != "auto" {
		q.Set("transport", n.Transport)
	}
	if n.UDPPort > 0 && n.UDPPort != n.Port {
		q.Set("udp_port", strconv.Itoa(n.UDPPort))
	}
	if n.UDPPorts != "" {
		q.Set("udp_ports", n.UDPPorts)
	}
	if n.Cipher != "" && n.Cipher != "aes-256-gcm" {
		q.Set("cipher", n.Cipher)
	}
	if n.UDPCC != "" && n.UDPCC != "mirai" {
		q.Set("cc", n.UDPCC)
	}
	if n.ObfsSeed != "" {
		q.Set("seed", n.ObfsSeed)
	}
	if n.UDPUpMbps > 0 {
		q.Set("up", strconv.FormatUint(uint64(n.UDPUpMbps), 10))
	}
	if n.UDPDownMbps > 0 {
		q.Set("down", strconv.FormatUint(uint64(n.UDPDownMbps), 10))
	}
	if n.UDPMTU > 0 && n.UDPMTU != 1350 {
		q.Set("mtu", strconv.Itoa(n.UDPMTU))
	}
	if n.UDP != nil && !*n.UDP {
		q.Set("udp", "0")
	}
	if n.Disable0RTT {
		q.Set("disable_0rtt", "1")
	}

	u := &url.URL{
		Scheme:   Scheme,
		User:     url.UserPassword(n.UserID, n.PSK),
		Host:     net.JoinHostPort(n.Server, strconv.Itoa(n.Port)),
		RawQuery: q.Encode(),
		Fragment: n.Name,
	}
	return u.String(), nil
}

// ParseLink 解析单条 mirai:// 分享链接为 NodeProfile。
func ParseLink(raw string) (NodeProfile, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return NodeProfile{}, errors.New("分享链接为空")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return NodeProfile{}, fmt.Errorf("解析链接失败: %w", err)
	}
	if !strings.EqualFold(u.Scheme, Scheme) {
		return NodeProfile{}, fmt.Errorf("不支持的链接协议 %q（仅支持 mirai://）", u.Scheme)
	}
	if u.User == nil {
		return NodeProfile{}, errors.New("链接缺少 user_id:psk 认证信息")
	}
	userID := strings.TrimSpace(u.User.Username())
	psk, hasPSK := u.User.Password()
	if !hasPSK || strings.TrimSpace(psk) == "" {
		return NodeProfile{}, errors.New("链接缺少 PSK（应为 mirai://user_id:psk@host:port?pk=...）")
	}
	host := strings.TrimSpace(u.Hostname())
	portStr := strings.TrimSpace(u.Port())
	if host == "" || portStr == "" {
		return NodeProfile{}, errors.New("链接缺少服务器地址或端口")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return NodeProfile{}, fmt.Errorf("无效端口号 %q", portStr)
	}

	q := u.Query()
	firstQuery := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(q.Get(k)); v != "" {
				return v
			}
		}
		return ""
	}

	node := NodeProfile{
		ID:        NewNodeID(),
		Name:      strings.TrimSpace(u.Fragment),
		Type:      "mirai",
		Server:    host,
		Port:      port,
		Transport: firstQuery("transport", "mode"),
		PublicKey: firstQuery("pk", "public-key", "public_key", "pubkey"),
		UserID:    userID,
		PSK:       strings.TrimSpace(psk),
		Cipher:    firstQuery("cipher"),
		ObfsSeed:  firstQuery("seed", "obfs-seed", "obfs_seed"),
		UDPPorts:  firstQuery("udp_ports", "udp-ports", "ports"),
		UDPCC:     firstQuery("cc", "udp_cc", "udp-cc"),
	}

	if v := firstQuery("udp_port", "udp-port"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p <= 0 || p > 65535 {
			return NodeProfile{}, fmt.Errorf("无效 udp_port 参数 %q", v)
		}
		node.UDPPort = p
	}
	if v := firstQuery("up", "udp_up_mbps", "udp-up-mbps"); v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return NodeProfile{}, fmt.Errorf("无效 up 参数 %q", v)
		}
		node.UDPUpMbps = uint32(n)
	}
	if v := firstQuery("down", "udp_down_mbps", "udp-down-mbps"); v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return NodeProfile{}, fmt.Errorf("无效 down 参数 %q", v)
		}
		node.UDPDownMbps = uint32(n)
	}
	if v := firstQuery("mtu", "udp_mtu", "udp-mtu"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return NodeProfile{}, fmt.Errorf("无效 mtu 参数 %q", v)
		}
		node.UDPMTU = n
	}
	if v := firstQuery("udp"); v != "" {
		b := !(v == "0" || strings.EqualFold(v, "false") || strings.EqualFold(v, "no"))
		node.UDP = &b
	}
	if v := firstQuery("disable_0rtt", "disable-0rtt"); v != "" {
		node.Disable0RTT = v == "1" || strings.EqualFold(v, "true")
	}

	if err := node.Normalize(); err != nil {
		return NodeProfile{}, err
	}
	return node, nil
}

// ParseImportText 智能解析用户粘贴的导入内容，支持：
//  1. 单条或多行 mirai:// 分享链接；
//  2. Base64 编码的多行 mirai:// 订阅文本；
//  3. 标准 Mihomo YAML（支持完整配置文件中的 proxies: 列表、YAML 代理数组，或单个 proxy 对象）。
func ParseImportText(raw string) ([]NodeProfile, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("导入内容不能为空")
	}

	// 1. 先检查是否为 mirai:// 链接（单行或多行）
	if nodes, ok, err := tryParseMiraiLines(trimmed); ok {
		return nodes, err
	}

	// 2. 尝试作为 Base64 编码的 mirai:// 列表解码
	if !strings.Contains(trimmed, ":") && !strings.Contains(trimmed, " ") {
		if decoded, err := decodeBase64Flexible(trimmed); err == nil {
			if nodes, ok, err2 := tryParseMiraiLines(strings.TrimSpace(string(decoded))); ok {
				return nodes, err2
			}
		}
	}

	// 3. 尝试作为 Mihomo YAML 解析（完整配置、proxies 列表或单节点对象）
	if nodes, err := parseMihomoYAMLNodes(trimmed); err == nil && len(nodes) > 0 {
		return nodes, nil
	} else if strings.Contains(trimmed, "type:") || strings.Contains(trimmed, "proxies:") {
		return nil, err
	}

	return nil, errors.New("未能识别导入格式：请粘贴 mirai:// 分享链接（支持多行）或标准 Mihomo 节点 YAML")
}

func tryParseMiraiLines(text string) ([]NodeProfile, bool, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var miraiLines []string
	for _, line := range lines {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(s), Scheme+"://") {
			miraiLines = append(miraiLines, s)
		} else if len(miraiLines) > 0 {
			// 混合无效行则报错
			return nil, true, fmt.Errorf("无法识别链接行: %s", s)
		} else {
			return nil, false, nil
		}
	}
	if len(miraiLines) == 0 {
		return nil, false, nil
	}
	out := make([]NodeProfile, 0, len(miraiLines))
	for i, line := range miraiLines {
		n, err := ParseLink(line)
		if err != nil {
			return nil, true, fmt.Errorf("第 %d 条链接无效: %w", i+1, err)
		}
		out = append(out, n)
	}
	return out, true, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(compact); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}

func parseMihomoYAMLNodes(raw string) ([]NodeProfile, error) {
	var anyDoc any
	if err := yaml.Unmarshal([]byte(raw), &anyDoc); err != nil {
		return nil, fmt.Errorf("YAML 语法错误: %w", err)
	}
	var items []map[string]any
	switch doc := anyDoc.(type) {
	case map[string]any:
		if rawProxies, ok := doc["proxies"]; ok {
			seq, ok := rawProxies.([]any)
			if !ok {
				return nil, errors.New("YAML 中 proxies 必须是数组")
			}
			for _, it := range seq {
				if m, ok := it.(map[string]any); ok {
					items = append(items, m)
				}
			}
		} else if _, hasType := doc["type"]; hasType {
			items = append(items, doc)
		}
	case []any:
		for _, it := range doc {
			if m, ok := it.(map[string]any); ok {
				items = append(items, m)
			}
		}
	}
	if len(items) == 0 {
		return nil, errors.New("YAML 中未找到有效代理节点")
	}

	out := make([]NodeProfile, 0, len(items))
	for i, m := range items {
		node, err := nodeFromProxyMap(m)
		if err != nil {
			return nil, fmt.Errorf("第 %d 个 YAML 节点无效: %w", i+1, err)
		}
		out = append(out, node)
	}
	return out, nil
}

func nodeFromProxyMap(m map[string]any) (NodeProfile, error) {
	typ := strings.ToLower(strings.TrimSpace(fmt.Sprint(m["type"])))
	if typ == "" || typ == "<nil>" {
		return NodeProfile{}, errors.New("缺少 type 字段")
	}
	name := strings.TrimSpace(fmt.Sprint(m["name"]))
	if name == "<nil>" {
		name = ""
	}
	if typ == "mirai" {
		strField := func(k string) string {
			v, ok := m[k]
			if !ok || v == nil {
				return ""
			}
			return strings.TrimSpace(fmt.Sprint(v))
		}
		node := NodeProfile{
			ID:        NewNodeID(),
			Name:      name,
			Type:      "mirai",
			Server:    strField("server"),
			UDPPorts:  strField("udp-ports"),
			Transport: strField("transport"),
			PublicKey: strField("public-key"),
			UserID:    strField("user-id"),
			PSK:       strField("psk"),
			Cipher:    strField("cipher"),
			ObfsSeed:  strField("obfs-seed"),
			UDPCC:     strField("udp-cc"),
		}
		if p, ok := toInt(m["port"]); ok {
			node.Port = p
		}
		if p, ok := toInt(m["udp-port"]); ok {
			node.UDPPort = p
		}
		if p, ok := toInt(m["udp-up-mbps"]); ok && p > 0 {
			node.UDPUpMbps = uint32(p)
		}
		if p, ok := toInt(m["udp-down-mbps"]); ok && p > 0 {
			node.UDPDownMbps = uint32(p)
		}
		if p, ok := toInt(m["udp-mtu"]); ok && p > 0 {
			node.UDPMTU = p
		}
		if b, ok := m["udp"].(bool); ok {
			node.UDP = &b
		}
		if b, ok := m["disable-0rtt"].(bool); ok {
			node.Disable0RTT = b
		}
		if err := node.Normalize(); err != nil {
			return NodeProfile{}, err
		}
		return node, nil
	}

	// 其他标准 Mihomo 协议节点原样保存 YAML
	rawBytes, err := yaml.Marshal(m)
	if err != nil {
		return NodeProfile{}, err
	}
	node := NodeProfile{
		ID:           NewNodeID(),
		Name:         name,
		Type:         typ,
		RawProxyYAML: strings.TrimSpace(string(rawBytes)),
	}
	if err := node.Normalize(); err != nil {
		return NodeProfile{}, err
	}
	return node, nil
}

// ToMihomoProxyMap 将本地节点转换为 Mihomo proxies 数组元素。
func (n NodeProfile) ToMihomoProxyMap() (map[string]any, error) {
	if !n.IsMirai() {
		var m map[string]any
		if err := yaml.Unmarshal([]byte(n.RawProxyYAML), &m); err != nil || m == nil {
			return nil, fmt.Errorf("解析自定义节点 %q 失败: %w", n.Name, err)
		}
		m["name"] = n.Name
		return m, nil
	}
	if err := n.Normalize(); err != nil {
		return nil, err
	}
	udpOn := true
	if n.UDP != nil {
		udpOn = *n.UDP
	}
	m := map[string]any{
		"name":       n.Name,
		"type":       "mirai",
		"server":     n.Server,
		"port":       n.Port,
		"transport":  n.Transport,
		"public-key": n.PublicKey,
		"user-id":    n.UserID,
		"psk":        n.PSK,
		"udp":        udpOn,
	}
	if n.UDPPort > 0 && n.UDPPort != n.Port {
		m["udp-port"] = n.UDPPort
	}
	if n.UDPPorts != "" {
		m["udp-ports"] = n.UDPPorts
	}
	if n.Cipher != "" && n.Cipher != "aes-256-gcm" {
		m["cipher"] = n.Cipher
	}
	if n.ObfsSeed != "" {
		m["obfs-seed"] = n.ObfsSeed
	}
	if n.UDPCC != "" && n.UDPCC != "mirai" {
		m["udp-cc"] = n.UDPCC
	}
	if n.UDPUpMbps > 0 {
		m["udp-up-mbps"] = n.UDPUpMbps
	}
	if n.UDPDownMbps > 0 {
		m["udp-down-mbps"] = n.UDPDownMbps
	}
	if n.UDPMTU > 0 && n.UDPMTU != 1350 {
		m["udp-mtu"] = n.UDPMTU
	}
	if n.Disable0RTT {
		m["disable-0rtt"] = true
	}
	return m, nil
}

// EndpointSummary 返回节点列表副标题展示用的简短连接摘要（如 "auto · example.com:2012"）。
func (n NodeProfile) EndpointSummary() string {
	if n.IsMirai() {
		tr := strings.ToUpper(n.Transport)
		if tr == "" {
			tr = "AUTO"
		}
		return fmt.Sprintf("Mirai %s · %s:%d", tr, n.Server, n.Port)
	}
	if n.Server != "" && n.Port > 0 {
		return fmt.Sprintf("%s · %s:%d", strings.ToUpper(n.NormalizedType()), n.Server, n.Port)
	}
	return strings.ToUpper(n.NormalizedType())
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func validatePortSpec(spec string) error {
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			s, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			e, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || s < 1 || e > 65535 || s > e || e-s > 1024 {
				return fmt.Errorf("无效的多端口范围 %q", part)
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("无效的端口号 %q", part)
			}
		}
	}
	return nil
}

func toInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case uint64:
		return int(x), true
	case float64:
		return int(x), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	default:
		return 0, false
	}
}
