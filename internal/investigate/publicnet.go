package investigate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

// ErrNotPublic is returned when a connection would reach a private, loopback,
// link-local or otherwise non-public address.
var ErrNotPublic = errors.New("refusing to connect to a private or internal address")

// proxyAddrs are the egress proxies from the environment. Connections to them
// are allowed; the destination behind them is checked by CheckPublicHost.
func proxyAddrs() map[string]bool {
	out := map[string]bool{}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := os.Getenv(k); v != "" {
			if u, err := url.Parse(v); err == nil && u.Host != "" {
				port := u.Port()
				if port == "" {
					port = map[string]string{"https": "443"}[u.Scheme]
					if port == "" {
						port = "80"
					}
				}
				out[net.JoinHostPort(u.Hostname(), port)] = true
			}
		}
	}
	return out
}

// PublicOnlyTransport is an HTTP transport that will only talk to public
// addresses. The check runs on the address actually connected to, so DNS
// tricks can't route a request to an internal service.
func PublicOnlyTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	proxies := proxyAddrs()
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := d.DialContext(ctx, network, addr)
		if err != nil || proxies[addr] {
			return conn, err
		}
		if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			if ip, ok := netip.AddrFromSlice(tcp.IP); !ok || !IsPublic(ip.Unmap()) {
				conn.Close()
				return nil, ErrNotPublic
			}
		}
		return conn, nil
	}
	return t
}

// CheckPublicHost resolves a host name and fails unless every address is
// public. Used before requests that may go through a proxy, where the
// transport can't see the final address.
func CheckPublicHost(ctx context.Context, host string) error {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") {
		return ErrNotPublic
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !IsPublic(ip.Unmap()) {
			return ErrNotPublic
		}
		return nil
	}
	if !strings.Contains(host, ".") {
		return ErrNotPublic
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		if len(proxyAddrs()) > 0 {
			// Names are resolved by the egress proxy, which only reaches the internet.
			return nil
		}
		return fmt.Errorf("could not resolve %s", host)
	}
	for _, a := range addrs {
		if !IsPublic(a.Unmap()) {
			return ErrNotPublic
		}
	}
	return nil
}
