package configmerge

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/zsancc/mirai/client/internal/sharelink"
	"gopkg.in/yaml.v3"
)

const ProxyGroupName = "PROXY"

// DomainRule 结构化的精确/后缀域名分流规则。
type DomainRule struct {
	Domain string `json:"domain" yaml:"domain"`
	Match  string `json:"match" yaml:"match"`   // "exact" | "suffix"
	Action string `json:"action" yaml:"action"` // "PROXY" | "DIRECT" | "REJECT"
}

// ClientOverrides 定义客户端本地运行时配置覆盖。
type ClientOverrides struct {
	Mode               string   `json:"mode"`                        // "rule" (绕过大陆) | "global" (全局代理)
	SelectedNode       string   `json:"selectedNode"`                // 当前选中的节点名称
	MixedPort          int      `json:"mixedPort"`                   // 本地混合代理端口，默认 17890
	AllowLan           bool     `json:"allowLan"`                    // 是否允许局域网连接
	ControllerPort     int      `json:"controllerPort"`              // Mihomo 控制接口端口
	ControllerSecret   string   `json:"controllerSecret"`            // Mihomo 控制接口密钥
	DNSListenPort      int      `json:"dnsListenPort"`               // 本地 DNS 监听端口
	TunEnable          *bool    `json:"tunEnable"`                   // nil=默认 true
	TunStack           string   `json:"tunStack"`                    // "" (默认 mixed) | "mixed" | "system" | "gvisor"
	TunMTU             int      `json:"tunMtu"`                      // 0 (默认 1360) | 1280..1500
	StrictRoute        *bool    `json:"strictRoute"`                 // nil=默认 false
	DNSMode            string   `json:"dnsMode"`                     // "" (默认 fake-ip) | "fake-ip" | "redir-host"
	DisableQUIC        bool     `json:"disableQuic"`                 // 屏蔽代理流量 UDP 443
	RealIPDomains      []string `json:"realIpDomains"`               // 本地追加的 Fake-IP 排除域名
	ProxyDomains       []string `json:"proxyDomains"`                // 本地最高优先级强制代理域名
	DirectDomains      []string `json:"directDomains"`               // 本地最高优先级强制直连域名
	BypassCIDRs        []string `json:"bypassCidrs,omitempty"`       // 本地绕过 TUN 内核路由的 IP/CIDR 网段
	DirectProcesses    []string `json:"directProcesses,omitempty"`   // 本地全模式最高优先级直连进程名
	OutboundInterface  string   `json:"outboundInterface,omitempty"` // 显式绑定的真实物理出口网卡名
	TunFileDescriptor  int      `json:"tunFileDescriptor,omitempty"` // Android VpnService 传入的外部 TUN fd
	SkipGeoRules       bool     `json:"skipGeoRules,omitempty"`      // 本地尚无 geosite.dat/geoip.dat 时自动剥离 GEOSITE/GEOIP 依赖，防止首次启动失败
	CustomYAMLOverride string   `json:"customYamlOverride"`          // 高级本地 YAML 键值覆盖
}

// BuildLocalRuntime 根据本地节点列表与客户端偏好合成可直接交给 Mihomo 启动的完整 YAML。
func BuildLocalRuntime(nodes []sharelink.NodeProfile, ov ClientOverrides) (string, error) {
	if len(nodes) == 0 {
		return "", errors.New("尚未添加任何代理节点，请先点击「添加/导入节点」")
	}

	var root map[string]any
	if err := yaml.Unmarshal([]byte(DefaultBaseYAML), &root); err != nil || root == nil {
		return "", fmt.Errorf("解析内置基础配置失败: %w", err)
	}

	// 组装 proxies 与 PROXY 选择组，自动确保节点名唯一。
	proxySeq := make([]any, 0, len(nodes))
	proxyNames := make([]string, 0, len(nodes))
	usedNames := make(map[string]int, len(nodes))
	for _, n := range nodes {
		pm, err := n.ToMihomoProxyMap()
		if err != nil {
			return "", err
		}
		name := strings.TrimSpace(fmt.Sprint(pm["name"]))
		if name == "" || name == "<nil>" {
			name = fmt.Sprintf("node-%d", len(proxyNames)+1)
		}
		if cnt := usedNames[name]; cnt > 0 {
			name = fmt.Sprintf("%s (%d)", name, cnt+1)
		}
		usedNames[name]++
		pm["name"] = name
		proxySeq = append(proxySeq, pm)
		proxyNames = append(proxyNames, name)
	}

	root["proxies"] = proxySeq
	root["proxy-groups"] = []any{
		map[string]any{
			"name":    ProxyGroupName,
			"type":    "select",
			"proxies": proxyNames,
		},
	}

	// 1. 合并用户高级 YAML 覆盖（保留 proxies / proxy-groups 与核心保护字段不被误清空）
	var customRules []string
	var customRouteExcludes []string
	var customFakeIPFilters []string
	baseFakeIPFilters := extractSubStringSlice(root, "dns", "fake-ip-filter")
	if strings.TrimSpace(ov.CustomYAMLOverride) != "" {
		var customMap map[string]any
		if err := yaml.Unmarshal([]byte(ov.CustomYAMLOverride), &customMap); err != nil {
			return "", fmt.Errorf("本地自定义 YAML 覆盖语法错误: %w", err)
		}
		delete(customMap, "proxies")
		delete(customMap, "proxy-groups")
		if rawRules, ok := customMap["rules"]; ok {
			customRules = toStringSlice(rawRules)
			delete(customMap, "rules")
		}
		if cTun, ok := toStringKeyMap(customMap["tun"]); ok {
			if rawEx, hasEx := cTun["route-exclude-address"]; hasEx {
				customRouteExcludes = toStringSlice(rawEx)
				delete(cTun, "route-exclude-address")
				customMap["tun"] = cTun
			}
		}
		if cDNS, ok := toStringKeyMap(customMap["dns"]); ok {
			if rawFF, hasFF := cDNS["fake-ip-filter"]; hasFF {
				customFakeIPFilters = toStringSlice(rawFF)
				delete(cDNS, "fake-ip-filter")
				customMap["dns"] = cDNS
			}
		}
		deepMerge(root, customMap)
	}

	// 2. 选中节点置顶
	if err := preferSelectedNode(root, ov.SelectedNode); err != nil {
		return "", err
	}

	// 3. 端口与控制接口
	mixedPort := ov.MixedPort
	if mixedPort <= 0 || mixedPort > 65535 {
		mixedPort = DefaultMixedPort
	}
	root["mixed-port"] = mixedPort
	root["allow-lan"] = ov.AllowLan
	if ov.AllowLan {
		root["bind-address"] = "*"
	} else {
		root["bind-address"] = "127.0.0.1"
	}
	root["mode"] = "rule"
	root["geo-auto-update"] = false
	root["geodata-mode"] = true
	if ov.ControllerPort > 0 {
		root["external-controller"] = fmt.Sprintf("127.0.0.1:%d", ov.ControllerPort)
	}
	if ov.ControllerSecret != "" {
		root["secret"] = ov.ControllerSecret
	}

	profile := ensureSubMap(root, "profile")
	profile["store-fake-ip"] = true
	profile["store-selected"] = false

	// 4. TUN 模式设置
	tunMap := ensureSubMap(root, "tun")
	tunEnabled := true
	if v, ok := tunMap["enable"].(bool); ok {
		tunEnabled = v
	}
	if ov.TunEnable != nil {
		tunEnabled = *ov.TunEnable
	}
	tunMap["enable"] = tunEnabled
	if devName, ok := tunMap["device"].(string); !ok || strings.TrimSpace(devName) == "" {
		tunMap["device"] = DefaultTunDevice
	}
	if _, exists := tunMap["stack"]; !exists {
		tunMap["stack"] = "mixed"
	}
	if ov.TunStack == "mixed" || ov.TunStack == "system" || ov.TunStack == "gvisor" {
		tunMap["stack"] = ov.TunStack
	}
	if _, exists := tunMap["mtu"]; !exists {
		tunMap["mtu"] = 1360
	}
	if ov.TunMTU >= 1280 && ov.TunMTU <= 1500 {
		tunMap["mtu"] = ov.TunMTU
	}
	if _, exists := tunMap["auto-route"]; !exists {
		tunMap["auto-route"] = true
	}
	if _, exists := tunMap["auto-detect-interface"]; !exists {
		tunMap["auto-detect-interface"] = true
	}
	if ov.StrictRoute != nil {
		tunMap["strict-route"] = *ov.StrictRoute
	} else if _, exists := tunMap["strict-route"]; !exists {
		tunMap["strict-route"] = false
	}
	tunMap["dns-hijack"] = []string{"any:53", "tcp://any:53"}

	clientBypassCIDRs := sanitizeBypassCIDRs(ov.BypassCIDRs)
	customBypassCIDRs := sanitizeBypassCIDRs(customRouteExcludes)
	allExtraBypassCIDRs := mergeUniqueStrings(customBypassCIDRs, clientBypassCIDRs)

	if ov.TunFileDescriptor > 0 {
		tunMap["file-descriptor"] = ov.TunFileDescriptor
		tunMap["auto-route"] = false
		tunMap["auto-detect-interface"] = false
		tunMap["auto-redirect"] = false
		tunMap["strict-route"] = false
		tunMap["stack"] = "gvisor"
		tunMap["inet4-address"] = []string{"172.19.0.1/30"}
		tunMap["inet6-address"] = []string{"fdfe:dcba:9876::1/126"}
		delete(tunMap, "route-exclude-address")
	} else {
		ensurePrivateRouteExclusions(tunMap)
		appendRouteExclusions(tunMap, customBypassCIDRs)
		appendRouteExclusions(tunMap, clientBypassCIDRs)
	}

	outIface := strings.TrimSpace(ov.OutboundInterface)
	if outIface != "" {
		root["interface-name"] = outIface
		tunMap["auto-detect-interface"] = false
		bindProxiesToInterface(root, outIface)
	}

	// 5. DNS 设置与防环引导保护
	dnsMap := ensureSubMap(root, "dns")
	dnsMap["enable"] = true
	if _, exists := dnsMap["enhanced-mode"]; !exists {
		dnsMap["enhanced-mode"] = "fake-ip"
	}
	if ov.DNSMode == "fake-ip" || ov.DNSMode == "redir-host" {
		dnsMap["enhanced-mode"] = ov.DNSMode
	}
	if ov.DNSListenPort > 0 {
		dnsMap["listen"] = fmt.Sprintf("127.0.0.1:%d", ov.DNSListenPort)
	}
	if len(customFakeIPFilters) > 0 {
		dnsMap["fake-ip-filter"] = mergeUniqueStrings(baseFakeIPFilters, toStringSlice(dnsMap["fake-ip-filter"]), customFakeIPFilters)
	}
	ensureDefaultFakeIPFilters(dnsMap)

	proxyHosts := extractProxyServerHosts(root)
	cleanedDirectDomains := cleanDomainList(ov.DirectDomains)
	cleanedProxyDomains := cleanDomainList(ov.ProxyDomains)

	var localRules []DomainRule
	for _, d := range cleanedProxyDomains {
		localRules = append(localRules, DomainRule{Domain: d.domain, Match: d.match, Action: ProxyGroupName})
	}
	for _, d := range cleanedDirectDomains {
		localRules = append(localRules, DomainRule{Domain: d.domain, Match: d.match, Action: "DIRECT"})
	}
	sortDomainRules(localRules)

	bootstrapHosts := append([]string{}, DefaultSTUNDNSBypassPatterns...)
	bootstrapHosts = append(bootstrapHosts, proxyHosts...)
	bootstrapHosts = append(bootstrapHosts, directDomainNameserverPatterns(localRules)...)

	realIPMerged := append([]string{}, ov.RealIPDomains...)
	for _, h := range proxyHosts {
		realIPMerged = append(realIPMerged, "="+h)
	}
	applyFakeIPExclusions(dnsMap, realIPMerged)
	sanitizeBootstrapNameservers(dnsMap)
	applyDirectNameserverPolicy(dnsMap, bootstrapHosts)

	// 若尚未下载本地 Geo 规则库，则移除 DNS 对 geosite/geoip 的引用，确保首次直接连通并后台拉取规则
	if ov.SkipGeoRules {
		if pol, ok := toStringKeyMap(dnsMap["nameserver-policy"]); ok {
			for k := range pol {
				low := strings.ToLower(strings.TrimSpace(k))
				if strings.HasPrefix(low, "geosite:") || strings.HasPrefix(low, "geoip:") {
					delete(pol, k)
				}
			}
			dnsMap["nameserver-policy"] = pol
		}
		if fb, ok := toStringKeyMap(dnsMap["fallback-filter"]); ok {
			fb["geoip"] = false
			dnsMap["fallback-filter"] = fb
		}
	}

	if outIface != "" {
		pinDNSResolversToInterface(dnsMap, outIface)
	}
	orderNameserverPolicy(dnsMap)

	// 6. 路由规则合成
	baseRules := toStringSlice(root["rules"])
	directProcesses := CleanProcessNames(ov.DirectProcesses)

	compiled := make([]string, 0, len(PrivateBypassRules)+len(allExtraBypassCIDRs)+len(directProcesses)+len(customRules)+len(localRules)+len(baseRules)+16)
	seenRule := make(map[string]bool)
	appendUniqueRule := func(r string) {
		r = strings.TrimSpace(r)
		if r != "" && !seenRule[r] {
			seenRule[r] = true
			compiled = append(compiled, r)
		}
	}

	for _, pr := range PrivateBypassRules {
		appendUniqueRule(pr)
	}
	for _, cidr := range allExtraBypassCIDRs {
		appendUniqueRule(formatBypassCIDRRule(cidr))
	}
	for _, proc := range directProcesses {
		appendUniqueRule(fmt.Sprintf("PROCESS-NAME,%s,DIRECT", proc))
	}
	for _, cr := range customRules {
		trimmed := strings.TrimSpace(cr)
		if trimmed == "" || strings.HasPrefix(strings.ToUpper(trimmed), "MATCH,") {
			continue
		}
		if ov.SkipGeoRules && isGeoRule(trimmed) {
			continue
		}
		appendRuleWithOptionalQUIC(trimmed, ov.DisableQUIC, appendUniqueRule)
	}
	for _, lr := range localRules {
		prefix := "DOMAIN-SUFFIX"
		if lr.Match == "exact" {
			prefix = "DOMAIN"
		}
		appendRuleWithOptionalQUIC(fmt.Sprintf("%s,%s,%s", prefix, lr.Domain, lr.Action), ov.DisableQUIC, appendUniqueRule)
	}

	if strings.EqualFold(ov.Mode, "global") || ov.SkipGeoRules {
		appendRuleWithOptionalQUIC("MATCH,"+ProxyGroupName, ov.DisableQUIC, appendUniqueRule)
	} else {
		for _, br := range baseRules {
			appendRuleWithOptionalQUIC(br, ov.DisableQUIC, appendUniqueRule)
		}
		if !hasMatchRule(compiled) {
			appendRuleWithOptionalQUIC("MATCH,"+ProxyGroupName, ov.DisableQUIC, appendUniqueRule)
		}
	}
	root["rules"] = compiled

	out, err := yaml.Marshal(root)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func isGeoRule(r string) bool {
	up := strings.ToUpper(strings.TrimSpace(r))
	return strings.HasPrefix(up, "GEOSITE,") || strings.HasPrefix(up, "GEOIP,")
}

// ExtractEffectiveBypassCIDRs 汇总本地生效的全部内核路由级 TUN 绕过网段。
func ExtractEffectiveBypassCIDRs(ov ClientOverrides) []string {
	var customExcludes []string
	if strings.TrimSpace(ov.CustomYAMLOverride) != "" {
		var customMap map[string]any
		if yaml.Unmarshal([]byte(ov.CustomYAMLOverride), &customMap) == nil && customMap != nil {
			customExcludes = extractSubStringSlice(customMap, "tun", "route-exclude-address")
		}
	}
	return mergeUniqueStrings(
		PrivateRouteExcludeCIDRs,
		sanitizeBypassCIDRs(customExcludes),
		sanitizeBypassCIDRs(ov.BypassCIDRs),
	)
}

// InspectRuntimeTunConfig 从合成后的运行时 YAML 中读取实际生效的 tun.enable 与 tun.device。
func InspectRuntimeTunConfig(yamlText string) (enabled bool, device string) {
	var root map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &root); err != nil || root == nil {
		return false, ""
	}
	tunMap, ok := toStringKeyMap(root["tun"])
	if !ok {
		return false, ""
	}
	if b, ok := tunMap["enable"].(bool); ok && !b {
		return false, ""
	}
	dev := strings.TrimSpace(fmt.Sprint(tunMap["device"]))
	if dev == "" || dev == "<nil>" {
		dev = DefaultTunDevice
	}
	return true, dev
}

func preferSelectedNode(root map[string]any, wanted string) error {
	groups, ok := root["proxy-groups"].([]any)
	if !ok || len(groups) == 0 {
		return errors.New("配置缺少 proxy-groups")
	}
	for i, g := range groups {
		gm, ok := toStringKeyMap(g)
		if !ok || fmt.Sprint(gm["name"]) != ProxyGroupName {
			continue
		}
		names := toStringSlice(gm["proxies"])
		if len(names) == 0 {
			return errors.New("PROXY 选择组内没有可用节点")
		}
		if wanted != "" {
			for idx, n := range names {
				if n == wanted && idx > 0 {
					names = append([]string{wanted}, append(names[:idx], names[idx+1:]...)...)
					break
				}
			}
		}
		gm["proxies"] = names
		groups[i] = gm
		root["proxy-groups"] = groups
		return nil
	}
	return errors.New("配置缺少 PROXY 选择组")
}

type parsedDomain struct {
	domain string
	match  string
}

func cleanDomainList(items []string) []parsedDomain {
	seen := make(map[string]bool)
	var out []parsedDomain
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		match := "suffix"
		if after, ok := strings.CutPrefix(s, "="); ok {
			match = "exact"
			s = after
		} else if after, ok := strings.CutPrefix(s, "DOMAIN,"); ok {
			match = "exact"
			s = after
		} else if after, ok := strings.CutPrefix(s, "DOMAIN-SUFFIX,"); ok {
			s = after
		}
		s = strings.TrimPrefix(s, "+.")
		s = strings.TrimPrefix(s, "*.")
		s = strings.Trim(s, ".")
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || strings.ContainsAny(s, ", \t\r\n") {
			continue
		}
		key := match + ":" + s
		if !seen[key] {
			seen[key] = true
			out = append(out, parsedDomain{domain: s, match: match})
		}
	}
	return out
}

func applyFakeIPExclusions(dnsMap map[string]any, domains []string) {
	cleaned := cleanDomainList(domains)
	if len(cleaned) == 0 {
		return
	}
	mode := strings.ToLower(fmt.Sprint(dnsMap["fake-ip-filter-mode"]))
	if mode == "whitelist" {
		return
	}
	existing := toStringSlice(dnsMap["fake-ip-filter"])
	seen := make(map[string]bool, len(existing))
	for _, item := range existing {
		seen[item] = true
	}
	var prepended []string
	for _, d := range cleaned {
		var formatted string
		if mode == "rule" {
			if d.match == "exact" {
				formatted = fmt.Sprintf("DOMAIN,%s,real-ip", d.domain)
			} else {
				formatted = fmt.Sprintf("DOMAIN-SUFFIX,%s,real-ip", d.domain)
			}
			if !seen[formatted] {
				seen[formatted] = true
				prepended = append(prepended, formatted)
			}
		} else {
			if d.match == "exact" {
				formatted = d.domain
			} else {
				formatted = "+." + d.domain
			}
			if !seen[formatted] {
				seen[formatted] = true
				existing = append(existing, formatted)
			}
		}
	}
	if mode == "rule" {
		dnsMap["fake-ip-filter"] = append(prepended, existing...)
	} else {
		dnsMap["fake-ip-filter"] = existing
	}
}

func sortDomainRules(rules []DomainRule) {
	sort.Slice(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
		aLabels := strings.Count(a.Domain, ".") + 1
		bLabels := strings.Count(b.Domain, ".") + 1
		if aLabels != bLabels {
			return aLabels > bLabels
		}
		if len(a.Domain) != len(b.Domain) {
			return len(a.Domain) > len(b.Domain)
		}
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		if a.Match != b.Match {
			return a.Match == "exact"
		}
		return false
	})
}

func hasMatchRule(rules []string) bool {
	for _, r := range rules {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(r)), "MATCH,") {
			return true
		}
	}
	return false
}

func ensureSubMap(parent map[string]any, key string) map[string]any {
	if existing, ok := toStringKeyMap(parent[key]); ok {
		parent[key] = existing
		return existing
	}
	m := make(map[string]any)
	parent[key] = m
	return m
}

func deepMerge(dst, src map[string]any) {
	for k, v := range src {
		if srcMap, ok := toStringKeyMap(v); ok {
			if dstMap, ok := toStringKeyMap(dst[k]); ok {
				deepMerge(dstMap, srcMap)
				dst[k] = dstMap
				continue
			}
		}
		dst[k] = v
	}
}

func toStringKeyMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case orderedYAMLMap:
		out := make(map[string]any, len(m.values))
		for k, val := range m.values {
			out[k] = val
		}
		return out, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[fmt.Sprint(k)] = val
		}
		return out, true
	default:
		return nil, false
	}
}

func toStringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return append([]string{}, s...)
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			out = append(out, fmt.Sprint(item))
		}
		return out
	default:
		return nil
	}
}

func applyDirectNameserverPolicy(dnsMap map[string]any, hosts []string) {
	if len(hosts) == 0 {
		return
	}
	directNS := toStringSlice(dnsMap["direct-nameserver"])
	if len(directNS) == 0 {
		directNS = toStringSlice(dnsMap["default-nameserver"])
	}
	if len(directNS) == 0 {
		directNS = []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}
	}
	policy := ensureSubMap(dnsMap, "nameserver-policy")
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, exists := policy[h]; !exists {
			policy[h] = directNS
		}
	}
}

func ensurePrivateRouteExclusions(tunMap map[string]any) {
	existing := toStringSlice(tunMap["route-exclude-address"])
	seen := make(map[string]bool, len(existing)+len(PrivateRouteExcludeCIDRs))
	out := make([]string, 0, len(existing)+len(PrivateRouteExcludeCIDRs))
	for _, cidr := range PrivateRouteExcludeCIDRs {
		if !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	for _, raw := range existing {
		c := strings.TrimSpace(raw)
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	tunMap["route-exclude-address"] = out
}

func ensureDefaultFakeIPFilters(dnsMap map[string]any) {
	mode := strings.ToLower(strings.TrimSpace(fmt.Sprint(dnsMap["fake-ip-filter-mode"])))
	if mode == "whitelist" || mode == "rule" {
		return
	}
	existing := toStringSlice(dnsMap["fake-ip-filter"])
	seen := make(map[string]bool, len(existing)+len(DefaultFakeIPFilters))
	for _, item := range existing {
		seen[strings.TrimSpace(item)] = true
	}
	for _, def := range DefaultFakeIPFilters {
		if !seen[def] {
			seen[def] = true
			existing = append(existing, def)
		}
	}
	dnsMap["fake-ip-filter"] = existing
}

func sanitizeBootstrapNameservers(dnsMap map[string]any) {
	for _, key := range []string{"proxy-server-nameserver", "direct-nameserver"} {
		list := toStringSlice(dnsMap[key])
		if len(list) == 0 {
			continue
		}
		cleaned := make([]string, 0, len(list))
		for _, item := range list {
			base, frag, hasFrag := strings.Cut(strings.TrimSpace(item), "#")
			if !hasFrag {
				cleaned = append(cleaned, base)
				continue
			}
			firstOpt, rest, hasAmp := strings.Cut(frag, "&")
			if strings.EqualFold(firstOpt, "PROXY") || strings.EqualFold(firstOpt, "GLOBAL") {
				if hasAmp && rest != "" {
					cleaned = append(cleaned, base+"#"+rest)
				} else {
					cleaned = append(cleaned, base)
				}
			} else {
				cleaned = append(cleaned, item)
			}
		}
		dnsMap[key] = cleaned
	}
}

func extractProxyServerHosts(root map[string]any) []string {
	proxies, ok := root["proxies"].([]any)
	if !ok {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, p := range proxies {
		pm, ok := toStringKeyMap(p)
		if !ok {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(fmt.Sprint(pm["server"])))
		if host == "" || host == "<nil>" || net.ParseIP(host) != nil {
			continue
		}
		if !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	return out
}

func bindProxiesToInterface(root map[string]any, iface string) {
	proxies, ok := root["proxies"].([]any)
	if !ok {
		return
	}
	for i, p := range proxies {
		pm, ok := toStringKeyMap(p)
		if !ok {
			continue
		}
		pm["interface-name"] = iface
		delete(pm, "routing-mark")
		proxies[i] = pm
	}
	root["proxies"] = proxies
}

func pinDNSResolversToInterface(dnsMap map[string]any, iface string) {
	escapedIface := url.PathEscape(iface)
	for _, key := range []string{
		"default-nameserver",
		"proxy-server-nameserver",
		"direct-nameserver",
		"nameserver",
		"fallback",
	} {
		if val, exists := dnsMap[key]; exists && val != nil {
			dnsMap[key] = pinDNSValue(val, escapedIface)
		}
	}
	for _, key := range []string{"nameserver-policy", "proxy-server-nameserver-policy"} {
		if policyMap, ok := toStringKeyMap(dnsMap[key]); ok {
			for k, v := range policyMap {
				policyMap[k] = pinDNSValue(v, escapedIface)
			}
			dnsMap[key] = policyMap
		}
	}
}

func pinDNSValue(v any, escapedIface string) any {
	switch val := v.(type) {
	case string:
		return pinSingleDNSServer(val, escapedIface)
	case []string:
		out := make([]string, len(val))
		for i, s := range val {
			out[i] = pinSingleDNSServer(s, escapedIface)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = pinDNSValue(item, escapedIface)
		}
		return out
	default:
		return v
	}
}

func pinSingleDNSServer(raw string, escapedIface string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "system") || strings.HasPrefix(strings.ToLower(s), "dhcp://") {
		return s
	}
	base, frag, hasFrag := strings.Cut(s, "#")
	firstOpt := ""
	restOpts := ""
	if hasFrag {
		firstOpt, restOpts, _ = strings.Cut(frag, "&")
		up := strings.ToUpper(strings.TrimSpace(firstOpt))
		if up == "PROXY" || up == "DIRECT" || up == "GLOBAL" {
			return s
		}
	}
	options := ""
	if hasFrag {
		if strings.Contains(firstOpt, "=") {
			options = "&" + frag
		} else if restOpts != "" {
			options = "&" + restOpts
		}
	}
	source := base
	if !strings.Contains(source, "://") {
		source = "udp://" + source
	}
	return source + "#" + escapedIface + options
}

var fakeIPv4ReservedPrefix = netip.MustParsePrefix("198.18.0.0/15")

// ValidateBypassCIDRs 校验并规范化 TUN 路由排除 IP/CIDR 列表。
func ValidateBypassCIDRs(lines []string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for idx, raw := range lines {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if after, ok := strings.CutPrefix(s, "- "); ok {
			s = strings.TrimSpace(after)
		}
		if hashIdx := strings.Index(s, "#"); hashIdx >= 0 {
			s = strings.TrimSpace(s[:hashIdx])
		}
		if s == "" {
			continue
		}
		var pfx netip.Prefix
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("第 %d 行绕过 TUN 网段 %q 格式无效（示例：203.0.113.10 或 198.51.100.0/24）", idx+1, s)
			}
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				pfx = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
			} else {
				pfx = p.Masked()
			}
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("第 %d 行绕过 TUN 地址 %q 格式无效（仅支持 IP 或 CIDR 网段）", idx+1, s)
			}
			addr = addr.Unmap()
			if addr.Is4() {
				pfx = netip.PrefixFrom(addr, 32)
			} else {
				pfx = netip.PrefixFrom(addr, 128)
			}
		}
		if pfx.Bits() == 0 {
			return nil, fmt.Errorf("第 %d 行不允许排除全网路由 %s", idx+1, pfx.String())
		}
		if pfx.Addr().Is4() && pfx.Overlaps(fakeIPv4ReservedPrefix) {
			return nil, fmt.Errorf("第 %d 行 %s 与 Mihomo Fake-IP 段 (198.18.0.0/15) 冲突", idx+1, pfx.String())
		}
		norm := pfx.String()
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func sanitizeBypassCIDRs(lines []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range lines {
		one, err := ValidateBypassCIDRs([]string{raw})
		if err != nil || len(one) == 0 {
			continue
		}
		if !seen[one[0]] {
			seen[one[0]] = true
			out = append(out, one[0])
		}
	}
	return out
}

// CleanProcessNames 清洗直连进程名列表。
func CleanProcessNames(lines []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range lines {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if after, ok := strings.CutPrefix(s, "- "); ok {
			s = strings.TrimSpace(after)
		}
		if hashIdx := strings.Index(s, "#"); hashIdx >= 0 {
			s = strings.TrimSpace(s[:hashIdx])
		}
		if strings.HasPrefix(strings.ToUpper(s), "PROCESS-NAME,") {
			parts := strings.Split(s, ",")
			if len(parts) >= 2 {
				s = strings.TrimSpace(parts[1])
			}
		}
		if s == "" || strings.ContainsAny(s, ",\r\n") {
			continue
		}
		key := strings.ToLower(s)
		if !seen[key] {
			seen[key] = true
			out = append(out, s)
		}
	}
	return out
}

func formatBypassCIDRRule(cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err == nil && p.Addr().Is6() {
		return fmt.Sprintf("IP-CIDR6,%s,DIRECT,no-resolve", p.Masked().String())
	}
	return fmt.Sprintf("IP-CIDR,%s,DIRECT,no-resolve", cidr)
}

func appendRouteExclusions(tunMap map[string]any, cidrs []string) {
	if len(cidrs) == 0 {
		return
	}
	tunMap["route-exclude-address"] = mergeUniqueStrings(toStringSlice(tunMap["route-exclude-address"]), cidrs)
}

func extractSubStringSlice(root map[string]any, section, key string) []string {
	sub, ok := toStringKeyMap(root[section])
	if !ok {
		return nil
	}
	return toStringSlice(sub[key])
}

func mergeUniqueStrings(lists ...[]string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, list := range lists {
		for _, item := range list {
			s := strings.TrimSpace(item)
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func directDomainNameserverPatterns(rules []DomainRule) []string {
	var proxyDomains []string
	for _, r := range rules {
		if strings.EqualFold(r.Action, ProxyGroupName) {
			proxyDomains = append(proxyDomains, strings.ToLower(r.Domain))
		}
	}
	var out []string
	for _, r := range rules {
		if !strings.EqualFold(r.Action, "DIRECT") {
			continue
		}
		dom := strings.ToLower(strings.TrimSpace(r.Domain))
		if dom == "" {
			continue
		}
		if r.Match == "exact" {
			out = append(out, dom)
			continue
		}
		hasMoreSpecificProxy := false
		for _, pd := range proxyDomains {
			if pd == dom || strings.HasSuffix(pd, "."+dom) {
				hasMoreSpecificProxy = true
				break
			}
		}
		if !hasMoreSpecificProxy {
			out = append(out, "+."+dom)
		}
	}
	return out
}

type orderedYAMLMap struct {
	keys   []string
	values map[string]any
}

func (m orderedYAMLMap) MarshalYAML() (any, error) {
	node := &yaml.Node{Kind: yaml.MappingNode}
	for _, k := range m.keys {
		var keyNode yaml.Node
		if err := keyNode.Encode(k); err != nil {
			return nil, err
		}
		var valNode yaml.Node
		if err := valNode.Encode(m.values[k]); err != nil {
			return nil, err
		}
		node.Content = append(node.Content, &keyNode, &valNode)
	}
	return node, nil
}

func nameserverPolicyTier(key string) int {
	low := strings.ToLower(strings.TrimSpace(key))
	if low == "geosite:geolocation-!cn" {
		return 2
	}
	if strings.HasPrefix(low, "geosite:") || strings.HasPrefix(low, "rule-set:") {
		return 1
	}
	return 0
}

func orderNameserverPolicy(dnsMap map[string]any) {
	pol, ok := toStringKeyMap(dnsMap["nameserver-policy"])
	if !ok || len(pol) == 0 {
		return
	}
	keys := make([]string, 0, len(pol))
	for k := range pol {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		ti, tj := nameserverPolicyTier(keys[i]), nameserverPolicyTier(keys[j])
		if ti != tj {
			return ti < tj
		}
		return keys[i] < keys[j]
	})
	dnsMap["nameserver-policy"] = orderedYAMLMap{keys: keys, values: pol}
}

func appendRuleWithOptionalQUIC(rule string, disableQUIC bool, appendFn func(string)) {
	if disableQUIC {
		if qRule := quicRejectRuleForProxyRule(rule); qRule != "" {
			appendFn(qRule)
		}
	}
	appendFn(rule)
}

func quicRejectRuleForProxyRule(rule string) string {
	trimmed := strings.TrimSpace(rule)
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, ",")
	tp := strings.ToUpper(strings.TrimSpace(parts[0]))
	if tp == "MATCH" {
		if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[1]), ProxyGroupName) {
			return "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
		}
		return ""
	}
	switch tp {
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "GEOSITE", "GEOIP", "IP-CIDR", "IP-CIDR6":
		if len(parts) < 3 || !strings.EqualFold(strings.TrimSpace(parts[2]), ProxyGroupName) {
			return ""
		}
		payload := strings.TrimSpace(parts[1])
		if payload == "" {
			return ""
		}
		subParts := []string{tp, payload}
		for _, extra := range parts[3:] {
			if e := strings.TrimSpace(extra); e != "" {
				subParts = append(subParts, e)
			}
		}
		return fmt.Sprintf("AND,((NETWORK,UDP),(DST-PORT,443),(%s)),REJECT", strings.Join(subParts, ","))
	default:
		return ""
	}
}
