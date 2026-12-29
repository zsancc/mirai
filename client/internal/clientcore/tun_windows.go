//go:build windows

package clientcore

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIPHelper                      = windows.NewLazySystemDLL("iphlpapi.dll")
	modDNSAPI                        = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache        = modDNSAPI.NewProc("DnsFlushResolverCache")
	procGetIpForwardTable            = modIPHelper.NewProc("GetIpForwardTable")
	procInitializeIpInterfaceEntry   = modIPHelper.NewProc("InitializeIpInterfaceEntry")
	procGetIpInterfaceEntry          = modIPHelper.NewProc("GetIpInterfaceEntry")
	procSetIpInterfaceEntry          = modIPHelper.NewProc("SetIpInterfaceEntry")
	procConvertInterfaceLuidToGuid   = modIPHelper.NewProc("ConvertInterfaceLuidToGuid")
	procConvertInterfaceGuidToLuid   = modIPHelper.NewProc("ConvertInterfaceGuidToLuid")
	procConvertInterfaceLuidToAlias  = modIPHelper.NewProc("ConvertInterfaceLuidToAlias")
	procConvertInterfaceIndexToLuid  = modIPHelper.NewProc("ConvertInterfaceIndexToLuid")
)

const (
	ifTypeEthernetCsmacd = 6
	ifTypeSoftwareLoop   = 24
	ifTypePropVirtual    = 53
	ifTypeIEEE80211      = 71
	ifTypeTunnel         = 131
)

// mibIPInterfaceRow 精确对应 Windows SDK netioapi.h 中的 MIB_IPINTERFACE_ROW (168 字节)。
type mibIPInterfaceRow struct {
	Family                               uint16
	_pad0                                [6]byte
	InterfaceLuid                        uint64
	InterfaceIndex                       uint32
	MaxReassemblySize                    uint32
	InterfaceIdentifier                  uint64
	MinRouterAdvertisementInterval       uint32
	MaxRouterAdvertisementInterval       uint32
	AdvertisingEnabled                   uint8
	ForwardingEnabled                    uint8
	WeakHostSend                         uint8
	WeakHostReceive                      uint8
	UseAutomaticMetric                   uint8
	UseNeighborUnreachabilityDetection   uint8
	ManagedAddressConfigurationSupported uint8
	OtherStatefulConfigurationSupported  uint8
	AdvertiseDefaultRoute                uint8
	_pad1                                [3]byte
	RouterDiscoveryBehavior              int32
	DadTransmits                         uint32
	BaseReachableTime                    uint32
	RetransmitTime                       uint32
	PathMtuDiscoveryTimeout              uint32
	LinkLocalAddressBehavior             int32
	LinkLocalAddressTimeout              uint32
	ZoneIndices                          [16]uint32
	SitePrefixLength                     uint32
	Metric                               uint32
	NlMtu                                uint32
	Connected                            uint8
	SupportsWakeUpPatterns               uint8
	SupportsNeighborDiscovery            uint8
	SupportsRouterDiscovery              uint8
	ReachableTime                        uint32
	TransmitOffload                      uint8
	ReceiveOffload                       uint8
	DisableDefaultRoutes                 uint8
	_pad2                                [1]byte
}

// mibIPForwardRow 精确对应 Windows SDK ipmib.h 中的 MIB_IPFORWARDROW (56 字节)。
type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

type nativeWindowsForwardingBackend struct{}

func (nativeWindowsForwardingBackend) ReadAdapter(id [16]byte) (*ForwardingAdapter, error) {
	g := bytesToGUID(id)
	var luid uint64
	r0, _, _ := procConvertInterfaceGuidToLuid.Call(
		uintptr(unsafe.Pointer(&g)),
		uintptr(unsafe.Pointer(&luid)),
	)
	if r0 == uintptr(windows.ERROR_NOT_FOUND) || r0 == uintptr(windows.ERROR_FILE_NOT_FOUND) || r0 == uintptr(windows.ERROR_INVALID_PARAMETER) {
		return nil, nil
	}
	if r0 != 0 {
		return nil, fmt.Errorf("ConvertInterfaceGuidToLuid 失败: %w", windows.Errno(r0))
	}
	return readAdapterByLuid(luid)
}

func (nativeWindowsForwardingBackend) SetForwarding(id [16]byte, enabled bool) error {
	g := bytesToGUID(id)
	var luid uint64
	r0, _, _ := procConvertInterfaceGuidToLuid.Call(
		uintptr(unsafe.Pointer(&g)),
		uintptr(unsafe.Pointer(&luid)),
	)
	if r0 != 0 {
		return fmt.Errorf("定位网卡 LUID 失败: %w", windows.Errno(r0))
	}
	row, err := getIPv4InterfaceRow(luid)
	if err != nil {
		return err
	}
	if enabled {
		row.ForwardingEnabled = 1
	} else {
		row.ForwardingEnabled = 0
	}
	// Windows SetIpInterfaceEntry 对 IPv4 要求 SitePrefixLength 必须置 0
	row.SitePrefixLength = 0
	r1, _, _ := procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return fmt.Errorf("无法调整物理出口网卡的 IPv4 转发状态（请以管理员权限运行客户端）: %w", windows.Errno(r1))
	}
	return nil
}

func getIPv4InterfaceRow(luid uint64) (mibIPInterfaceRow, error) {
	var row mibIPInterfaceRow
	procInitializeIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.Family = windows.AF_INET
	row.InterfaceLuid = luid
	r0, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r0 != 0 {
		return row, fmt.Errorf("GetIpInterfaceEntry 失败: %w", windows.Errno(r0))
	}
	return row, nil
}

func readAdapterByLuid(luid uint64) (*ForwardingAdapter, error) {
	row, err := getIPv4InterfaceRow(luid)
	if err != nil {
		return nil, err
	}
	var g windows.GUID
	r0, _, _ := procConvertInterfaceLuidToGuid.Call(
		uintptr(unsafe.Pointer(&luid)),
		uintptr(unsafe.Pointer(&g)),
	)
	if r0 != 0 {
		return nil, fmt.Errorf("ConvertInterfaceLuidToGuid 失败: %w", windows.Errno(r0))
	}
	var aliasBuf [512]uint16
	r1, _, _ := procConvertInterfaceLuidToAlias.Call(
		uintptr(unsafe.Pointer(&luid)),
		uintptr(unsafe.Pointer(&aliasBuf[0])),
		uintptr(len(aliasBuf)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("ConvertInterfaceLuidToAlias 失败: %w", windows.Errno(r1))
	}
	return &ForwardingAdapter{
		ID:         guidToBytes(g),
		Name:       windows.UTF16ToString(aliasBuf[:]),
		Forwarding: row.ForwardingEnabled != 0,
	}, nil
}

func guidToBytes(g windows.GUID) [16]byte {
	var b [16]byte
	binary.LittleEndian.PutUint32(b[0:4], g.Data1)
	binary.LittleEndian.PutUint16(b[4:6], g.Data2)
	binary.LittleEndian.PutUint16(b[6:8], g.Data3)
	copy(b[8:16], g.Data4[:])
	return b
}

func bytesToGUID(b [16]byte) windows.GUID {
	var g windows.GUID
	g.Data1 = binary.LittleEndian.Uint32(b[0:4])
	g.Data2 = binary.LittleEndian.Uint16(b[4:6])
	g.Data3 = binary.LittleEndian.Uint16(b[6:8])
	copy(g.Data4[:], b[8:16])
	return g
}

// KillStaleCoreByPath 仅清理可执行文件完整路径与本客户端 core/mihomo.exe 完全一致的残留孤儿进程，
// 绝不触碰用户机器上的其他代理软件或系统进程。
func KillStaleCoreByPath(exePath string) int {
	targetClean := strings.TrimSpace(exePath)
	if targetClean == "" {
		return 0
	}
	if abs, err := filepath.Abs(targetClean); err == nil {
		targetClean = abs
	}
	targetClean = filepath.Clean(targetClean)
	targetBase := strings.ToLower(filepath.Base(targetClean))

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)

	selfPID := uint32(os.Getpid())
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return 0
	}

	var killedHandles []windows.Handle
	for {
		pid := entry.ProcessID
		exeName := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
		if pid != 0 && pid != selfPID && exeName == targetBase {
			h, openErr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
			if openErr == nil {
				var buf [1024]uint16
				sz := uint32(len(buf))
				if qErr := windows.QueryFullProcessImageName(h, 0, &buf[0], &sz); qErr == nil && sz > 0 {
					procPath := filepath.Clean(windows.UTF16ToString(buf[:sz]))
					if strings.EqualFold(procPath, targetClean) {
						if windows.TerminateProcess(h, 1) == nil {
							killedHandles = append(killedHandles, h)
							goto nextProc
						}
					}
				}
				_ = windows.CloseHandle(h)
			}
		}
	nextProc:
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	for _, h := range killedHandles {
		_, _ = windows.WaitForSingleObject(h, 1500)
		_ = windows.CloseHandle(h)
	}
	return len(killedHandles)
}

func getIPv4ForwardRows() ([]mibIPForwardRow, error) {
	var size uint32 = 16 * 1024
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		r0, _, _ := procGetIpForwardTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if r0 == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			size += 16 * 1024
			continue
		}
		if r0 == uintptr(windows.ERROR_NO_DATA) {
			return nil, nil
		}
		if r0 != 0 {
			return nil, fmt.Errorf("GetIpForwardTable 失败: %w", windows.Errno(r0))
		}
		if len(buf) < 4 {
			return nil, nil
		}
		count := binary.LittleEndian.Uint32(buf[:4])
		rowSize := int(unsafe.Sizeof(mibIPForwardRow{}))
		// MIB_IPFORWARDTABLE: DWORD dwNumEntries + MIB_IPFORWARDROW table[ANY_SIZE] (全 4 字节对齐，无额外填充)
		const headerOffset = 4
		maxRows := (len(buf) - headerOffset) / rowSize
		if int(count) > maxRows {
			count = uint32(maxRows)
		}
		rows := unsafe.Slice((*mibIPForwardRow)(unsafe.Pointer(&buf[headerOffset])), int(count))
		out := make([]mibIPForwardRow, len(rows))
		copy(out, rows)
		return out, nil
	}
	return nil, errors.New("读取系统 IPv4 路由表超出缓冲区上限")
}

type winAdapterSummary struct {
	IfIndex      uint32
	Luid         uint64
	Name         string
	Description  string
	IfType       uint32
	OperStatus   uint32
	HasIPv4Addr  bool
	HasIPv4Gw    bool
	Ipv4Metric   uint32
}

func listWinIPv4Adapters() ([]winAdapterSummary, error) {
	var size uint32 = 32 * 1024
	var buf []byte
	for attempt := 0; attempt < 4; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(
			windows.AF_INET,
			windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_INCLUDE_PREFIX,
			0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])),
			&size,
		)
		if err == nil {
			break
		}
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			size += 16 * 1024
			continue
		}
		return nil, fmt.Errorf("GetAdaptersAddresses 失败: %w", err)
	}

	var out []winAdapterSummary
	for cur := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); cur != nil; cur = cur.Next {
		hasV4 := false
		for ua := cur.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if ua.Address.IP() != nil && ua.Address.IP().To4() != nil {
				hasV4 = true
				break
			}
		}
		hasGw := cur.FirstGatewayAddress != nil
		out = append(out, winAdapterSummary{
			IfIndex:     cur.IfIndex,
			Luid:        cur.Luid,
			Name:        windows.UTF16PtrToString(cur.FriendlyName),
			Description: windows.UTF16PtrToString(cur.Description),
			IfType:      cur.IfType,
			OperStatus:  cur.OperStatus,
			HasIPv4Addr: hasV4,
			HasIPv4Gw:   hasGw,
			Ipv4Metric:  cur.Ipv4Metric,
		})
	}
	return out, nil
}

func isVirtualOrTunnelAdapter(a winAdapterSummary, ownTunName string) bool {
	if strings.EqualFold(strings.TrimSpace(a.Name), strings.TrimSpace(ownTunName)) {
		return true
	}
	if a.IfType == ifTypeSoftwareLoop || a.IfType == ifTypePropVirtual || a.IfType == ifTypeTunnel {
		return true
	}
	combined := strings.ToLower(a.Name + " " + a.Description)
	for _, kw := range []string{
		"wintun",
		"meta tunnel",
		"mihomo",
		"clash",
		"sing-box",
		"singbox",
		"tailscale",
		"easytier",
		"wireguard",
		"zerotier",
		"tap-windows",
		"openvpn",
		"vmware",
		"virtualbox",
		"hyper-v",
		"vethernet",
		"vswitch",
		"wan miniport",
		"loopback",
		"npcap",
	} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func isVPNTunnelCandidate(a winAdapterSummary) bool {
	if a.IfType == ifTypePropVirtual || a.IfType == ifTypeTunnel {
		return true
	}
	combined := strings.ToLower(a.Name + " " + a.Description)
	for _, kw := range []string{
		"wintun",
		"meta tunnel",
		"mihomo",
		"clash",
		"sing-box",
		"singbox",
		"wireguard",
		"tap-windows",
		"openvpn",
	} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func routeRowMatchesIP(r mibIPForwardRow, ip netip.Addr) bool {
	b := ip.As4()
	ipU32 := binary.BigEndian.Uint32(b[:])
	var destBytes, maskBytes [4]byte
	binary.LittleEndian.PutUint32(destBytes[:], r.ForwardDest)
	binary.LittleEndian.PutUint32(maskBytes[:], r.ForwardMask)
	destU32 := binary.BigEndian.Uint32(destBytes[:])
	maskU32 := binary.BigEndian.Uint32(maskBytes[:])
	return (ipU32 & maskU32) == (destU32 & maskU32)
}

func interfaceOwnsGlobalPublicRoutes(routes []mibIPForwardRow, ifIndex uint32) bool {
	probeLow := netip.MustParseAddr("1.1.1.1")
	probeHigh := netip.MustParseAddr("139.1.1.1")
	coversLow := false
	coversHigh := false
	for _, r := range routes {
		if r.ForwardIfIndex != ifIndex {
			continue
		}
		if !coversLow && routeRowMatchesIP(r, probeLow) {
			coversLow = true
		}
		if !coversHigh && routeRowMatchesIP(r, probeHigh) {
			coversHigh = true
		}
		if coversLow && coversHigh {
			return true
		}
	}
	return false
}

// DetectPhysicalUplinkAndConflicts 扫描当前机器真实物理 IPv4 默认出口网卡，并检测是否存在其他正在劫持全局路由的外部 TUN 虚拟网卡。
// 规则：
//   - Tailscale (100.64.0.0/10)、VMware、Hyper-V/WSL 等不接管全局公网路由的虚拟网卡不会误报冲突，也不会被误选为物理出口；
//   - 若存在其他代理软件正在激活全局 TUN（如 Mihomo / Clash / Sing-Box 接管公网路由），返回 foreignTun 名称以便连接前安全拦截，绝不触发双 TUN 回环死锁。
func DetectPhysicalUplinkAndConflicts(ownTunName string) (uplink ForwardingAdapter, foreignTun string, err error) {
	adapters, err := listWinIPv4Adapters()
	if err != nil {
		return ForwardingAdapter{}, "", err
	}
	routes, err := getIPv4ForwardRows()
	if err != nil {
		return ForwardingAdapter{}, "", err
	}

	byIndex := make(map[uint32]winAdapterSummary, len(adapters))
	for _, a := range adapters {
		byIndex[a.IfIndex] = a
		if a.OperStatus != windows.IfOperStatusUp || !a.HasIPv4Addr {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(a.Name), strings.TrimSpace(ownTunName)) {
			continue
		}
		if isVPNTunnelCandidate(a) && interfaceOwnsGlobalPublicRoutes(routes, a.IfIndex) {
			foreignTun = a.Name
		}
	}

	type uplinkCandidate struct {
		totalMetric uint64
		ifIndex     uint32
		adapter     ForwardingAdapter
	}
	var candidates []uplinkCandidate
	for _, r := range routes {
		// 仅筛选 0.0.0.0/0 默认网关路由
		if r.ForwardDest != 0 || r.ForwardMask != 0 {
			continue
		}
		a, ok := byIndex[r.ForwardIfIndex]
		if !ok || a.OperStatus != windows.IfOperStatusUp || !a.HasIPv4Addr {
			continue
		}
		if isVirtualOrTunnelAdapter(a, ownTunName) {
			continue
		}
		ipRow, rowErr := getIPv4InterfaceRow(a.Luid)
		if rowErr != nil || ipRow.Connected == 0 {
			continue
		}
		fa, faErr := readAdapterByLuid(a.Luid)
		if faErr != nil || fa == nil {
			continue
		}
		candidates = append(candidates, uplinkCandidate{
			totalMetric: uint64(r.ForwardMetric1) + uint64(ipRow.Metric),
			ifIndex:     r.ForwardIfIndex,
			adapter:     *fa,
		})
	}

	if len(candidates) == 0 {
		return ForwardingAdapter{}, foreignTun, errors.New("未检测到已连接互联网的物理 IPv4 默认出口网卡，请检查网线或 Wi-Fi 连接")
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].totalMetric != candidates[j].totalMetric {
			return candidates[i].totalMetric < candidates[j].totalMetric
		}
		return candidates[i].ifIndex < candidates[j].ifIndex
	})
	return candidates[0].adapter, foreignTun, nil
}

// RecoverStaleTunPlatformState 在客户端初始化或连接前清理本程序残留 mihomo 进程并恢复上次遗留的网卡转发记录。
func killProcessByPIDFile(pidPath string) {
	raw, err := os.ReadFile(pidPath)
	if err != nil {
		return
	}
	defer os.Remove(pidPath)
	var pid int
	for _, ch := range strings.TrimSpace(string(raw)) {
		if ch < '0' || ch > '9' {
			return
		}
		pid = pid*10 + int(ch-'0')
	}
	if pid <= 0 || pid == os.Getpid() {
		return
	}
	if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(pid)); err == nil {
		_ = windows.TerminateProcess(h, 1)
		_, _ = windows.WaitForSingleObject(h, 2000)
		_ = windows.CloseHandle(h)
	}
}

func RecoverStaleTunPlatformState(paths Paths) {
	killProcessByPIDFile(paths.CorePIDFile)
	KillStaleCoreByPath(paths.CoreExecutable())
	_ = RecoverForwardingLease(nativeWindowsForwardingBackend{}, forwardingJournalPath(paths))
}

func forwardingJournalPath(paths Paths) string {
	return filepath.Join(paths.RootDir, "windows-tun-forwarding.json")
}

func isCurrentProcessElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return true
	}
	defer token.Close()
	return token.IsElevated()
}

// PrepareTunUplinkSession 执行 Windows TUN 启动前全套防环准备：
//  1. 校验管理员提权（Wintun 创建虚拟网卡与路由表写入刚需）；
//  2. 清理本程序残留孤儿 mihomo.exe，确保旧 Mirai Wintun 释放；
//  3. 恢复上次异常退出遗留的网卡 IPv4 转发状态；
//  4. 检测其他正在接管全局路由的外部 TUN 网卡并安全拦截防双 TUN 死锁；
//  5. 选定真实物理出口网卡，并对其按需申请 IPv4 Forwarding 临时关闭租约（杜绝开启转发时 DIRECT 包重入 TUN）。
func PrepareTunUplinkSession(paths Paths, ownTunName string) (*ForwardingLease, string, error) {
	if !isCurrentProcessElevated() {
		return nil, "", errors.New("开启 TUN 虚拟网卡需要管理员权限，请右键以管理员身份运行 Mirai 客户端")
	}
	killProcessByPIDFile(paths.CorePIDFile)
	KillStaleCoreByPath(paths.CoreExecutable())
	jPath := forwardingJournalPath(paths)
	if err := RecoverForwardingLease(nativeWindowsForwardingBackend{}, jPath); err != nil {
		return nil, "", err
	}
	uplink, foreignTun, err := DetectPhysicalUplinkAndConflicts(ownTunName)
	if foreignTun != "" {
		return nil, "", fmt.Errorf("检测到系统已有另一个 TUN 虚拟网卡 (%s) 正在接管全局路由，同时开启两个 TUN 会导致路由回环与远程断连，请先断开或退出原代理软件后再连接", foreignTun)
	}
	if err != nil {
		return nil, "", err
	}
	lease, err := AcquireForwardingLease(nativeWindowsForwardingBackend{}, jPath, []ForwardingAdapter{uplink})
	if err != nil {
		return nil, "", err
	}
	return lease, uplink.Name, nil
}

// SwitchTunUplinkIfNeeded 检测当前物理默认出口网卡是否已发生变化（如笔记本插拔网线、切换 Wi-Fi/手机热点或休眠唤醒）。
// 若检测到新的健康物理出口且无外部冲突 TUN，则安全释放旧网卡转发租约、对新网卡申请租约并挂载到运行中的内核进程。
func SwitchTunUplinkIfNeeded(paths Paths, ownTunName, currentUplink string, proc *CoreProcess) (string, bool, error) {
	if proc == nil || !proc.Alive() {
		return "", false, nil
	}
	uplink, foreignTun, err := DetectPhysicalUplinkAndConflicts(ownTunName)
	if err != nil || foreignTun != "" || strings.TrimSpace(uplink.Name) == "" {
		return "", false, nil
	}
	if strings.EqualFold(strings.TrimSpace(uplink.Name), strings.TrimSpace(currentUplink)) {
		return "", false, nil
	}
	// 先释放旧出口的网卡转发租约并清理恢复日志，避免与新租约争用同一份 journal 文件
	if err := proc.SwapForwardingLease(nil); err != nil {
		return "", false, err
	}
	newLease, err := AcquireForwardingLease(nativeWindowsForwardingBackend{}, forwardingJournalPath(paths), []ForwardingAdapter{uplink})
	if err != nil {
		return "", false, err
	}
	proc.AttachForwardingLease(newLease)
	return uplink.Name, true, nil
}

// WaitTunInterfaceReady 使用 Windows IP Helper 原生 API 轮询确认 Mirai 虚拟网卡已真正 Up、分配 IPv4 地址且挂载公网路由。
func WaitTunInterfaceReady(tunName string, timeout time.Duration, exited <-chan struct{}) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return errors.New("Mihomo 内核在创建 TUN 网卡期间退出")
		default:
		}
		if isTunInterfaceReadyOnce(tunName) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("TUN 虚拟网卡 (%s)、IPv4 地址或路由未在 %s 内就绪（请确认以管理员权限运行客户端并检查 core/wintun.dll 与 logs/mihomo.log）", tunName, timeout)
}

func isTunInterfaceReadyOnce(tunName string) bool {
	adapters, err := listWinIPv4Adapters()
	if err != nil {
		return false
	}
	var target *winAdapterSummary
	for i := range adapters {
		if strings.EqualFold(strings.TrimSpace(adapters[i].Name), strings.TrimSpace(tunName)) {
			target = &adapters[i]
			break
		}
	}
	if target == nil || target.OperStatus != windows.IfOperStatusUp || !target.HasIPv4Addr {
		return false
	}
	routes, err := getIPv4ForwardRows()
	if err != nil {
		return false
	}
	return interfaceOwnsGlobalPublicRoutes(routes, target.IfIndex)
}

// EnsureLanFirewallRule 在用户开启「允许局域网共享」时静默放行本程序 mihomo.exe 入站规则（无黑框闪烁）。
func EnsureLanFirewallRule(exePath string) error {
	cleanExe := filepath.Clean(exePath)
	const ruleName = "Mirai Core LAN"
	delCmd := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName)
	hideSubprocessWindow(delCmd)
	_ = delCmd.Run()

	addCmd := exec.Command(
		"netsh", "advfirewall", "firewall", "add", "rule",
		"name="+ruleName,
		"dir=in",
		"action=allow",
		"program="+cleanExe,
		"enable=yes",
		"profile=private,domain,public",
	)
	hideSubprocessWindow(addCmd)
	if out, err := addCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("配置局域网共享防火墙规则失败: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// FlushSystemDNSCache 调用 Windows 原生 dnsapi.dll!DnsFlushResolverCache 清空系统 DNS 解析器缓存，
// 在启动 TUN 时即时清掉开代理前残留的 GFW 污染假 IP/IPv6，在断开 TUN 时即时清掉残留 Fake-IP。
func FlushSystemDNSCache() {
	if procDnsFlushResolverCache.Find() == nil {
		_, _, _ = procDnsFlushResolverCache.Call()
	}
}
