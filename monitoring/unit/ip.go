package monitoring

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"fmt"
	"time"

	"github.com/Joan-bbs/lite-agent/dnsresolver"
)

var (
	// 创建适用于IPv4和IPv6的HTTP客户端
	ipv4HTTPClient = &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialer := dnsresolver.GetNetDialer(15 * time.Second)
				return dialer.DialContext(ctx, "tcp4", addr) // 锁v4防止出现问题
			},
			DisableKeepAlives:     true,
			MaxIdleConns:          1,
			IdleConnTimeout:       5 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ipv6HTTPClient = &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialer := dnsresolver.GetNetDialer(15 * time.Second)
				return dialer.DialContext(ctx, "tcp6", addr) // 锁v6防止出现问题
			},
			DisableKeepAlives:     true,
			MaxIdleConns:          1,
			IdleConnTimeout:       5 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
)

// Ask only the configured panel. Never send credentials, follow redirects or scrape HTML.
func panelAddress(client *http.Client, endpoint string, ipv4 bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("invalid panel endpoint")
	}
	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	case "http", "https":
	default:
		return "", fmt.Errorf("unsupported panel scheme")
	}
	// A literal address cannot resolve to the other address family.
	if host := net.ParseIP(u.Hostname()); host != nil && (host.To4() != nil) != ipv4 {
		return "", nil
	}
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawPath = "", false, "", ""
	u.Path = strings.TrimRight(u.Path, "/") + "/api/public/client-ip"
	resp, err := client.Get(u.String())
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("panel IP status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(strings.TrimSpace(string(raw)))
	if ip == nil || (ip.To4() != nil) != ipv4 || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "", nil
	}
	return ip.String(), nil
}

func GetIPv4Address() (string, error) {
	return panelAddress(ipv4HTTPClient, flags.Endpoint, true)
}

func GetIPv6Address() (string, error) {
	return panelAddress(ipv6HTTPClient, flags.Endpoint, false)
}

type publicIPPair struct {
	v4 string
	v6 string
}

var (
	publicIPCache ttlCache[publicIPPair]
	nicIPCache    ttlCache[publicIPPair]
)

func GetIPAddress() (ipv4, ipv6 string, err error) {
	if flags.GetIpAddrFromNic {
		pair := nicIPCache.get(nicIPCacheTTL, lookupNICIP)
		if pair.v4 != "" || pair.v6 != "" {
			ipv4, ipv6 = clipToLocalStacks(pair.v4, pair.v6)
			return ipv4, ipv6, nil
		}
	}

	if flags.CustomIpv4 != "" {
		ipv4 = flags.CustomIpv4
	}
	if flags.CustomIpv6 != "" {
		ipv6 = flags.CustomIpv6
	}
	if ipv4 != "" && ipv6 != "" {
		return ipv4, ipv6, nil
	}

	cached := lookupPublicIPCached()
	if ipv4 == "" {
		ipv4 = cached.v4
	}
	if ipv6 == "" {
		ipv6 = cached.v6
	}
	ipv4, ipv6 = clipToLocalStacks(ipv4, ipv6)
	return ipv4, ipv6, nil
}

func publicIPCacheDuration(pair publicIPPair) time.Duration {
	if pair.v4 == "" || pair.v6 == "" {
		return incompletePublicIPTTL
	}
	return completePublicIPTTL
}

func mergePublicIP(prev, next publicIPPair) publicIPPair {
	if next.v4 != "" {
		prev.v4 = next.v4
	}
	if next.v6 != "" {
		prev.v6 = next.v6
	}
	return prev
}

func clipToLocalStacks(ipv4, ipv6 string) (string, string) {
	have4, have6, ok := inspectLocalStacks()
	if !ok {
		return ipv4, ipv6
	}
	if !have4 && flags.CustomIpv4 == "" {
		ipv4 = ""
	}
	if !have6 && flags.CustomIpv6 == "" {
		ipv6 = ""
	}
	return ipv4, ipv6
}

func inspectLocalStacks() (v4, v6, ok bool) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, false, false
	}
	v4, v6 = stacksFromLocalAddrs(addrs)
	return v4, v6, true
}

func stacksFromLocalAddrs(addrs []net.Addr) (v4, v6 bool) {
	for _, addr := range addrs {
		var ip net.IP
		switch typed := addr.(type) {
		case *net.IPNet:
			ip = typed.IP
		case *net.IPAddr:
			ip = typed.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			continue
		}
		if ip.To4() != nil {
			v4 = true
			continue
		}
		v6 = true
	}
	return v4, v6
}

func lookupNICIP() publicIPPair {
	allowNics, err := InterfaceList()
	if err != nil {
		log.Printf("Get Interface List Error: %v", err)
		return publicIPPair{}
	}
	v4, v6 := getIPFromInterfaces(allowNics)
	if v4 != "" || v6 != "" {
		log.Printf("Get IP from NIC - IPv4: %s, IPv6: %s", v4, v6)
	}
	return publicIPPair{v4: v4, v6: v6}
}

func lookupPublicIPCached() publicIPPair {
	publicIPCache.mu.Lock()
	cached := publicIPCache.ok
	prev := publicIPCache.val
	at := publicIPCache.at
	publicIPCache.mu.Unlock()
	if cached && (prev.v4 != "" || prev.v6 != "") && time.Since(at) < livePublicIPCacheDuration(prev) {
		return prev
	}

	pair := lookupPublicIP()
	merged := mergePublicIP(prev, pair)
	if pair.v4 == "" && pair.v6 == "" {
		return merged
	}
	publicIPCache.mu.Lock()
	publicIPCache.val = merged
	publicIPCache.at = time.Now()
	publicIPCache.ok = true
	publicIPCache.mu.Unlock()
	return merged
}

func lookupPublicIP() publicIPPair {
	have4, have6, ok := inspectLocalStacks()
	if !ok {
		have4, have6 = true, true
	}
	var pair publicIPPair
	var err error
	if flags.CustomIpv4 == "" && have4 {
		pair.v4, err = GetIPv4Address()
		if err != nil {
			log.Printf("Get IPV4 Error: %v", err)
			pair.v4 = ""
		}
	}
	if flags.CustomIpv6 == "" && have6 {
		pair.v6, err = GetIPv6Address()
		if err != nil {
			log.Printf("Get IPV6 Error: %v", err)
			pair.v6 = ""
		}
	}
	return pair
}

func livePublicIPCacheDuration(pair publicIPPair) time.Duration {
	have4, have6, ok := inspectLocalStacks()
	if !ok {
		return publicIPCacheDuration(pair)
	}
	return publicIPCacheDurationForStacks(pair, have4, have6)
}

func publicIPCacheDurationForStacks(pair publicIPPair, have4, have6 bool) time.Duration {
	if (have4 && pair.v4 == "") || (have6 && pair.v6 == "") {
		return incompletePublicIPTTL
	}
	return completePublicIPTTL
}

// getIPFromInterfaces 从指定的网卡接口获取 IPv4 和 IPv6 地址
func getIPFromInterfaces(nicNames []string) (ipv4, ipv6 string) {
	interfaces, err := net.Interfaces()
	if err != nil {
		log.Printf("Failed to get network interfaces: %v", err)
		return "", ""
	}
	for _, iface := range interfaces {
		// 检查接口是否在允许列表中
		if !func(slice []string, item string) bool {
			for _, s := range slice {
				if s == item {
					return true
				}
			}
			return false
		}(nicNames, iface.Name) {
			continue
		}

		// 跳过未启动的接口
		if iface.Flags&net.FlagUp == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}

			if ip == nil || ip.IsLoopback() {
				continue
			}

			// 获取 IPv4 地址
			if ipv4 == "" && ip.To4() != nil {
				ipv4 = ip.String()
			}

			// 获取 IPv6 地址（排除链路本地地址）
			if ipv6 == "" && ip.To4() == nil && !ip.IsLinkLocalUnicast() {
				ipv6 = ip.String()
			}

			// 如果已经找到 IPv4 和 IPv6,提前返回
			if ipv4 != "" && ipv6 != "" {
				return ipv4, ipv6
			}
		}
	}

	return ipv4, ipv6
}
