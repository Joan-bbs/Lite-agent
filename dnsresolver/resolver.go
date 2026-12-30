package dnsresolver

import (
	"context"
	"crypto/tls"
	"fmt"
	"sync/atomic"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	pkg_flags "github.com/Joan-bbs/lite-agent/cmd/flags"
)

var flags = pkg_flags.GlobalConfig
var (
	DNSServers []string

	// CustomDNSServer 自定义DNS服务器，可以通过命令行参数设置
	CustomDNSServer string

	preferV4Once sync.Once
	hasIPv4      bool
	httpClientMu sync.Mutex
	httpClients  = make(map[httpClientKey]*http.Client)
)

type httpClientKey struct {
	timeout          time.Duration
	ignoreUnsafeCert bool
	preferIPVersion  string
}

// SetCustomDNSServer 设置自定义DNS服务器
func SetCustomDNSServer(dnsServer string) {
	if dnsServer == "" {
		return
	}
	CustomDNSServer = normalizeDNSServer(dnsServer)
}

// normalizeDNSServer 将输入的 DNS 服务器字符串规范化为 host:port 形式：
// - IPv6 地址自动加方括号并补全端口 :53（若未提供）
// - IPv4/域名未提供端口时补全 :53
func normalizeDNSServer(s string) string {
	s = strings.TrimSpace(s)
	// 已是 [ipv6]:port 或 host:port 形式
	if (strings.HasPrefix(s, "[") && strings.Contains(s, "]:")) || (strings.Count(s, ":") == 1 && !strings.Contains(s, "]")) {
		return s
	}
	// 纯 IPv6（未加端口/括号）
	if strings.Count(s, ":") >= 2 && !strings.Contains(s, "]") {
		return "[" + s + "]:53"
	}
	// 其它情况：若未包含端口则补 53
	if !strings.Contains(s, ":") {
		return s + ":53"
	}
	return s
}

// getCurrentDNSServer 获取当前要使用的DNS服务器
func getCurrentDNSServer() string {
	if CustomDNSServer != "" {
		return CustomDNSServer
	}
	// 如果没有设置自定义DNS，返回空字符串，表示应使用系统默认解析器
	return ""
}

// SetFallbackServers runs at startup before creating resolvers.
func SetFallbackServers(raw string) {
	DNSServers = nil
	for _, s := range strings.Split(raw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			DNSServers = append(DNSServers, normalizeDNSServer(s))
		}
	}
}

// A UDP dial alone cannot detect a DNS timeout. Advance on failed reads too.
type trackedDNSConn struct {
	*net.UDPConn
	index uint32
	next *atomic.Uint32
}

func (c *trackedDNSConn) Read(b []byte) (int, error) {
	n, err := c.UDPConn.Read(b)
	if err != nil {
		c.next.CompareAndSwap(c.index, c.index+1)
	} else {
		c.next.Store(0)
	}
	return n, err
}

func GetCustomResolver() *net.Resolver {
	if getCurrentDNSServer() == "" {
		return net.DefaultResolver
	}
	servers := append([]string{getCurrentDNSServer()}, DNSServers...)
	var next atomic.Uint32
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 10 * time.Second}
			for range servers {
				i := next.Load()
				conn, err := d.DialContext(ctx, network, servers[i%uint32(len(servers))])
				if err == nil {
					// Keep net.PacketConn visible so Go uses UDP DNS framing.
					if udp, ok := conn.(*net.UDPConn); ok {
						return &trackedDNSConn{udp, i, &next}, nil
					}
					return conn, nil
				}
				next.CompareAndSwap(i, i+1)
			}
			return nil, fmt.Errorf("no available DNS server")
		},
	}
}

// buildTransport 构建带有自定义解析/拨号策略的 HTTP 传输层，可注入 TLS 配置
func buildTransport(timeout time.Duration, tlsConfig *tls.Config) *http.Transport {
	return buildTransportWithPreference(timeout, tlsConfig, "")
}

func buildTransportWithPreference(timeout time.Duration, tlsConfig *tls.Config, preferIPVersion string) *http.Transport {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	customResolver := GetCustomResolver()
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := customResolver.LookupHost(ctx, host)
			if err != nil {
				return nil, err
			}
			sortIPsByPreference(ips, preferIPVersion)
			for _, ip := range ips {
				dialer := &net.Dialer{
					Timeout:   timeout,
					KeepAlive: 30 * time.Second,
					DualStack: true,
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if err == nil {
					return conn, nil
				}
			}
			return nil, fmt.Errorf("failed to dial to any of the resolved IPs")
		},
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   4,
		MaxConnsPerHost:       8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     true,
	}
}

func GetHTTPClient(timeout time.Duration) *http.Client {
	return getHTTPClient(timeout, "")
}

// GetHTTPClientWithPreference 返回一个使用自定义解析器并按指定 IP 版本排序的 HTTP 客户端。
// preferIPVersion 为 "4" 或 "6" 时固定优先对应地址；为空时保留自动选择逻辑。
func GetHTTPClientWithPreference(timeout time.Duration, preferIPVersion string) *http.Client {
	return getHTTPClient(timeout, normalizeIPVersionPreference(preferIPVersion))
}

func getHTTPClient(timeout time.Duration, preferIPVersion string) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	key := httpClientKey{timeout: timeout, ignoreUnsafeCert: flags.IgnoreUnsafeCert, preferIPVersion: preferIPVersion}
	httpClientMu.Lock()
	defer httpClientMu.Unlock()
	if client := httpClients[key]; client != nil {
		return client
	}
	client := &http.Client{
		Transport: buildTransportWithPreference(timeout, &tls.Config{
			InsecureSkipVerify: flags.IgnoreUnsafeCert,
		}, preferIPVersion),
		Timeout: timeout,
	}
	httpClients[key] = client
	return client
}

// GetNetDialer 返回一个使用自定义DNS解析器的网络拨号器
func GetNetDialer(timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Resolver:  GetCustomResolver(),
	}
}

// GetDialContext 返回一个自定义 DialContext：
// - 使用自定义解析器解析主机名
// - 根据本机网络自动选择 IPv4 或 IPv6 优先
// - 逐个 IP 进行连接尝试，直到成功或全部失败
func GetDialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return GetDialContextWithPreference(timeout, "")
}

// GetDialContextWithPreference 返回一个可显式指定 IPv4/IPv6 优先级的 DialContext。
// preferIPVersion 为 "4" 或 "6" 时固定优先对应地址；为空时保留自动选择逻辑。
func GetDialContextWithPreference(timeout time.Duration, preferIPVersion string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	resolver := GetCustomResolver()
	preferIPVersion = normalizeIPVersionPreference(preferIPVersion)

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}

		// 为解析设置一个带超时的子 context，避免整体拨号过快超时
		lookupCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		ips, err := resolver.LookupHost(lookupCtx, host)
		if err != nil {
			return nil, err
		}

		sortIPsByPreference(ips, preferIPVersion)

		// 逐个 IP 尝试连接
		for _, ip := range ips {
			d := &net.Dialer{
				Timeout:   timeout,
				KeepAlive: 30 * time.Second,
				DualStack: true,
			}
			c, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
			if err == nil {
				return c, nil
			}
		}
		return nil, fmt.Errorf("failed to dial to any of the resolved IPs")
	}
}

func normalizeIPVersionPreference(preferIPVersion string) string {
	if preferIPVersion == "4" || preferIPVersion == "6" {
		return preferIPVersion
	}
	return ""
}

func sortIPsByPreference(ips []string, preferIPVersion string) {
	preferIPVersion = normalizeIPVersionPreference(preferIPVersion)
	if preferIPVersion == "" {
		// 根据本机是否具备 IPv4 动态排序
		if preferIPv4First() {
			preferIPVersion = "4"
		} else {
			preferIPVersion = "6"
		}
	}

	preferred := make([]string, 0, len(ips))
	others := make([]string, 0, len(ips))
	for _, ip := range ips {
		parsedIP := net.ParseIP(ip)
		isIPv4 := parsedIP != nil && parsedIP.To4() != nil
		isIPv6 := parsedIP != nil && parsedIP.To4() == nil
		if (preferIPVersion == "4" && isIPv4) || (preferIPVersion == "6" && isIPv6) {
			preferred = append(preferred, ip)
		} else {
			others = append(others, ip)
		}
	}
	n := copy(ips, preferred)
	copy(ips[n:], others)
}

// preferIPv4First 检测本机是否存在可用的 IPv4 地址，若没有则在连接尝试中优先 IPv6
func preferIPv4First() bool {
	preferV4Once.Do(func() {
		ifaces, _ := net.Interfaces()
		for _, iface := range ifaces {
			if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				if ip.To4() != nil {
					hasIPv4 = true
					return
				}
			}
		}
		hasIPv4 = false
	})
	return hasIPv4
}
