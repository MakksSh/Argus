package core

import (
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Only a single HTTPS origin, never a path, wildcard or address range.
func ProxySettings(origin string, peers []string) (string, []string, error) {
	if origin == "" && len(peers) == 0 {
		return "", nil, nil
	}
	bad := errors.New("expected https://domain[:port] and one or more exact private or loopback proxy IPs")
	authority, ok := strings.CutPrefix(strings.TrimSuffix(origin, "/"), "https://")
	host, port, explicit := strings.Cut(authority, ":")
	if !ok || len(host) > 253 || !strings.Contains(host, ".") || len(peers) == 0 || len(peers) > 32 {
		return "", nil, bad
	}
	host = strings.ToLower(host)
	for _, label := range strings.Split(host, ".") {
		if !dnsLabel.MatchString(label) {
			return "", nil, bad
		}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", nil, bad
	}
	if explicit {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", nil, bad
		}
		if n != 443 {
			host += ":" + strconv.Itoa(int(n))
		}
	}
	ips := make([]string, 0, len(peers))
	for _, raw := range peers {
		ip, e := netip.ParseAddr(raw)
		if e != nil || ip.Zone() != "" || !(ip.IsPrivate() || ip.IsLoopback()) {
			return "", nil, bad
		}
		ips = append(ips, ip.Unmap().String())
	}
	return "https://" + host, ips, nil
}

func (r *Repository) SetWebProxy(origin string, peers []string) error {
	url, ips, e := ProxySettings(origin, peers)
	if e != nil {
		return e
	}
	cfg, e := r.Settings()
	if e != nil {
		return e
	}
	cfg.PublicURL, cfg.TrustedProxies = url, ips
	cfg.Revision++
	return r.write(map[string][]byte{}, map[string]any{settingsPath: cfg})
}
