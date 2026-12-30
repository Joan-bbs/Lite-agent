package dnsresolver

import (
	"context"
	"net"
	"testing"
)

func TestPanelAddressDNSFallback(t *testing.T) {
	oldDNS, oldList := CustomDNSServer, DNSServers
	defer func() { CustomDNSServer, DNSServers = oldDNS, oldList }()
	CustomDNSServer = ""
	SetFallbackServers("")
	if len(DNSServers) != 0 || GetCustomResolver() != net.DefaultResolver {
		t.Fatal("unexpected default resolver")
	}
	SetCustomDNSServer("127.0.0.1:5353")
	SetFallbackServers("127.0.0.2,2001:db8::1")
	if len(DNSServers) != 2 || DNSServers[1] != "[2001:db8::1]:53" {
		t.Fatal(DNSServers)
	}
	conn, err := GetCustomResolver().Dial(context.Background(), "udp", "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := conn.(net.PacketConn); !ok {
		t.Fatal("UDP resolver must not use TCP wire framing")
	}
}
