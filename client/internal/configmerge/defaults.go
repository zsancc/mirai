package configmerge

// DefaultMixedPort 是 Mirai 客户端默认的本地 HTTP/SOCKS5 混合代理端口。
const DefaultMixedPort = 17890

// DefaultTunDevice 是默认的虚拟 TUN 网卡名称。
const DefaultTunDevice = "Mirai"

// DefaultBaseYAML 是开箱即用的本地 Mihomo 基础配置。
// 已内置关键网络保护：
//  1. tun.mtu = 1360 + stack = mixed + strict-route = false（避免分片黑洞与 Windows WFP 11s DNS 冻结）
//  2. tun.route-exclude-address 操作系统内核路由级局域网/回环/CGNAT 排除
//  3. sniffer.enable = true 且 override-destination = true（规避本地 DNS 缓存污染）
//  4. 国内优先 DoH + 海外 #PROXY fallback + geoip-code:CN + GEOSITE/GEOIP 智能分流
const DefaultBaseYAML = `mixed-port: 17890
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: info
ipv6: false
unified-delay: true
tcp-concurrent: true
geo-auto-update: false
geodata-mode: true

profile:
  store-selected: false
  store-fake-ip: true

sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - Mijia Cloud
    - "+.push.apple.com"
  skip-dst-address:
    - 127.0.0.0/8
    - 10.0.0.0/8
    - 172.16.0.0/12
    - 192.168.0.0/16
    - 169.254.0.0/16
    - 100.64.0.0/10

dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:11053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter-mode: blacklist
  fake-ip-filter:
    - "*"
    - "*.lan"
    - "*.local"
    - "*.internal"
    - "*.home.arpa"
    - "*.localdomain"
    - "localhost.ptlogin2.qq.com"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
    - "time.*.com"
    - "ntp.*.org"
    - "+.pool.ntp.org"
    - "+.stun.*.*"
    - "+.stun.*.*.*"
    - "+.stun.*.*.*.*"
    - "+.stun.*.*.*.*.*"
    - "stun1.*.*.*"
    - "stun2.*.*.*"
    - "stun3.*.*.*"
    - "stun4.*.*.*"
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  direct-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  fallback:
    - https://cloudflare-dns.com/dns-query#PROXY
    - https://dns.google/dns-query#PROXY
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 240.0.0.0/4
      - 0.0.0.0/32
  nameserver-policy:
    "geosite:cn,private":
      - https://223.5.5.5/dns-query
      - https://1.12.12.12/dns-query
    "geosite:geolocation-!cn":
      - https://cloudflare-dns.com/dns-query#PROXY
      - https://dns.google/dns-query#PROXY

tun:
  enable: true
  device: Mirai
  stack: mixed
  mtu: 1360
  auto-route: true
  strict-route: false
  auto-detect-interface: true
  dns-hijack:
    - any:53
    - tcp://any:53
  route-exclude-address:
    - 127.0.0.0/8
    - 10.0.0.0/8
    - 172.16.0.0/12
    - 192.168.0.0/16
    - 169.254.0.0/16
    - 100.64.0.0/10
    - 224.0.0.0/4
    - 255.255.255.255/32
    - ::1/128
    - fc00::/7
    - fe80::/10
    - ff00::/8

rules:
  - DOMAIN,localhost,DIRECT
  - DOMAIN-SUFFIX,localhost,DIRECT
  - DOMAIN-SUFFIX,local,DIRECT
  - DOMAIN-SUFFIX,lan,DIRECT
  - DOMAIN-SUFFIX,internal,DIRECT
  - DOMAIN-SUFFIX,home.arpa,DIRECT
  - DOMAIN-SUFFIX,localdomain,DIRECT
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve
  - IP-CIDR,255.255.255.255/32,DIRECT,no-resolve
  - IP-CIDR6,::1/128,DIRECT,no-resolve
  - IP-CIDR6,fc00::/7,DIRECT,no-resolve
  - IP-CIDR6,fe80::/10,DIRECT,no-resolve
  - GEOSITE,cn,DIRECT
  - GEOSITE,geolocation-!cn,PROXY
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
`

// PrivateRouteExcludeCIDRs 在内核路由表层排除全部局域网/回环/CGNAT/组播网段。
var PrivateRouteExcludeCIDRs = []string{
	"127.0.0.0/8",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"100.64.0.0/10",
	"224.0.0.0/4",
	"255.255.255.255/32",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
}

// DefaultFakeIPFilters 防止无点短主机名、内网后缀及 STUN 探测域名进入 Fake-IP。
var DefaultFakeIPFilters = []string{
	"*",
	"*.lan",
	"*.local",
	"*.internal",
	"*.home.arpa",
	"*.localdomain",
	"localhost.ptlogin2.qq.com",
	"+.msftconnecttest.com",
	"+.msftncsi.com",
	"time.*.com",
	"ntp.*.org",
	"+.pool.ntp.org",
	"+.stun.*.*",
	"+.stun.*.*.*",
	"+.stun.*.*.*.*",
	"+.stun.*.*.*.*.*",
	"stun1.*.*.*",
	"stun2.*.*.*",
	"stun3.*.*.*",
	"stun4.*.*.*",
}

// DefaultSTUNDNSBypassPatterns 默认将 STUN 域名绑定国内直连 DNS 解析。
var DefaultSTUNDNSBypassPatterns = []string{
	"+.stun.*.*",
	"+.stun.*.*.*",
	"+.stun.*.*.*.*",
	"+.stun.*.*.*.*.*",
	"stun1.*.*.*",
	"stun2.*.*.*",
	"stun3.*.*.*",
	"stun4.*.*.*",
}

// PrivateBypassRules 在任何模式下都排在规则链最顶端，确保局域网与回环始终直连。
var PrivateBypassRules = []string{
	"DOMAIN,localhost,DIRECT",
	"DOMAIN-SUFFIX,localhost,DIRECT",
	"DOMAIN-SUFFIX,local,DIRECT",
	"DOMAIN-SUFFIX,lan,DIRECT",
	"DOMAIN-SUFFIX,internal,DIRECT",
	"DOMAIN-SUFFIX,home.arpa,DIRECT",
	"DOMAIN-SUFFIX,localdomain,DIRECT",
	"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
	"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
	"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
	"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
	"IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
	"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
	"IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
	"IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
	"IP-CIDR6,::1/128,DIRECT,no-resolve",
	"IP-CIDR6,fc00::/7,DIRECT,no-resolve",
	"IP-CIDR6,fe80::/10,DIRECT,no-resolve",
}
