// Package core owns desired connections, catalog updates and working revisions.
// A caller must hold the exclusive workspace lock throughout each operation.
package core

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/MakksSh/Argus/internal/subscription"
)

const Default = "default"
const Loopback = "127.0.0.1"

type Connection struct {
	Name   string `json:"name"`
	Node   string `json:"node"`
	Listen string `json:"listen"`
	Port   int    `json:"port"`
	Relay  string `json:"relay"`
}

type Settings struct {
	Revision       uint64       `json:"revision"`
	WebListen      string       `json:"web_listen"`
	PublicURL      string       `json:"public_url,omitempty"`
	TrustedProxies []string     `json:"trusted_proxies,omitempty"`
	CheckURL       string       `json:"check_url,omitempty"`
	CheckDNS       string       `json:"check_dns,omitempty"`
	Subscriptions  []string     `json:"subscriptions"`
	Connections    []Connection `json:"connections"`
}

type Secrets struct {
	URLs         map[string]string `json:"urls"`
	PasswordHash string            `json:"password_hash,omitempty"`
	UserAgents   map[string]string `json:"user_agents,omitempty"`
}

type Source struct {
	IDs     []string `json:"ids"`
	Updated string   `json:"updated"`
	Summary Summary  `json:"summary"`
}

type Catalog struct {
	Sources      map[string]Source   `json:"sources,omitempty"`
	Subscription string              `json:"subscription"`
	Nodes        []subscription.Node `json:"nodes"`
	Missing      []subscription.Node `json:"missing,omitempty"`
}

type Summary struct {
	Accepted int    `json:"accepted"`
	Rejected int    `json:"rejected"`
	Skipped  int    `json:"skipped"`
	Result   string `json:"result"`
}

type Revision struct {
	Connections []Connection `json:"connections,omitempty"`
	Node        string       `json:"node"`
	Port        int          `json:"port"`
	Relay       string       `json:"relay"`
	Config      []byte       `json:"config"`
}

type Launch struct {
	Token string `json:"token"`
	PID   int    `json:"pid"` // Zero: the process may exist but its PID was not published.
}

type Pending struct {
	Restore bool `json:"restore"` // The confirmed snapshot had been running.
}

type State struct {
	Generation uint64    `json:"generation"`
	LastImport Summary   `json:"last_import"`
	LastChange string    `json:"last_change,omitempty"`
	Current    *Revision `json:"current,omitempty"`
	Previous   *Revision `json:"previous,omitempty"`
	Process    *Launch   `json:"process,omitempty"`
	Pending    *Pending  `json:"pending,omitempty"`
}

func (r *Revision) Routes() []Connection {
	if r == nil {
		return nil
	}
	if len(r.Connections) > 0 {
		return slices.Clone(r.Connections)
	}
	return []Connection{{Default, r.Node, Bind(r.Relay), r.Port, r.Relay}}
}

func Bind(relay string) string {
	ip, _ := netip.ParseAddr(relay)
	if ip.Is4() && ip.IsPrivate() {
		return relay
	}
	return Loopback
}

var validName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)

func validID(s string, n int) bool {
	_, e := hex.DecodeString(s)
	return e == nil && len(s) == n && strings.ToLower(s) == s
}

func WebAddress(raw string) (netip.AddrPort, error) {
	ap, e := netip.ParseAddrPort(raw)
	ip := ap.Addr().Unmap()
	if e != nil || ap.Port() == 0 || ap.Addr().Zone() != "" || !(ip.IsLoopback() || ip.IsPrivate()) {
		return netip.AddrPort{}, errors.New("web requires a numeric loopback or private IP and a nonzero port")
	}
	return netip.AddrPortFrom(ip, ap.Port()), nil
}

func validRoutes(routes []Connection) bool {
	names := map[string]bool{}
	ports := map[netip.AddrPort]bool{}
	for _, c := range routes {
		ip, e := netip.ParseAddr(c.Relay)
		if e != nil || !ip.Is4() || (!ip.IsLoopback() && !ip.IsPrivate()) || Bind(c.Relay) != c.Listen || !validID(c.Node, 24) || !validName.MatchString(c.Name) || c.Port < 1 || c.Port > 65535 {
			return false
		}
		addr := netip.AddrPortFrom(netip.MustParseAddr(c.Listen), uint16(c.Port))
		if names[c.Name] || ports[addr] {
			return false
		}
		names[c.Name] = true
		ports[addr] = true
	}
	return true
}

func tags(name string) (string, string) {
	if name == Default {
		return "argus-socks-in", "argus-selected"
	}
	return "in-" + name, "out-" + name
}

func ValidRevision(r *Revision) bool {
	if r == nil {
		return true
	}
	routes := r.Routes()
	var cfg subscription.Config
	if !validRoutes(routes) || routes[0].Node != r.Node || routes[0].Relay != r.Relay || routes[0].Port != r.Port || json.Unmarshal(r.Config, &cfg) != nil || len(cfg.Inbounds) != len(routes) || len(cfg.Outbounds) != len(routes) || len(cfg.Routing.Rules) != len(routes) {
		return false
	}
	// Accept only a deterministic projection of the permitted routes, including
	// exact rule tags and no additional top-level Xray facilities.
	var cat Catalog
	for i, c := range routes {
		cat.Nodes = append(cat.Nodes, subscription.Node{ID: c.Node, Outbound: cfg.Outbounds[i]})
	}
	expected, e := Build(routes, cat)
	return e == nil && bytes.Equal(expected.Config, r.Config)
}

func (s State) valid() bool {
	if !ValidRevision(s.Current) || !ValidRevision(s.Previous) {
		return false
	}
	if s.Current == nil && (s.Previous != nil || s.Pending == nil && s.Process != nil || s.Pending != nil && s.Pending.Restore) {
		return false
	}
	p := s.Process
	if p == nil {
		return true
	}
	return validID(p.Token, 32) && (p.PID > 1 || p.PID == 0 && s.Pending != nil)
}

// Build resolves only available nodes. A missing choice never falls back to another server.
func Build(routes []Connection, cat Catalog) (*Revision, error) {
	if len(routes) == 0 || !validRoutes(routes) {
		return nil, errors.New("invalid connections or conflicting sockets")
	}
	nodes := map[string]subscription.Node{}
	for _, n := range cat.Nodes {
		nodes[n.ID] = n
	}
	var cfg subscription.Config
	for i, c := range routes {
		n, ok := nodes[c.Node]
		if !ok {
			return nil, errors.New("selected node unavailable; choose an available node")
		}
		part, e := subscription.GenerateConfig(n, c.Listen, c.Port, c.Relay)
		if e != nil {
			return nil, e
		}
		in, out := tags(c.Name)
		part.Inbounds[0].Tag = in
		part.Routing.Rules[0].InboundTag = []string{in}
		part.Routing.Rules[0].OutboundTag = out
		var ob map[string]json.RawMessage
		if e = json.Unmarshal(part.Outbounds[0], &ob); e != nil {
			return nil, e
		}
		ob["tag"], _ = json.Marshal(out)
		part.Outbounds[0], e = json.Marshal(ob)
		if e != nil {
			return nil, e
		}
		if i == 0 {
			cfg = part
			continue
		}
		cfg.Inbounds = append(cfg.Inbounds, part.Inbounds...)
		cfg.Outbounds = append(cfg.Outbounds, part.Outbounds...)
		cfg.Routing.Rules = append(cfg.Routing.Rules, part.Routing.Rules...)
	}
	b, e := cfg.JSON()
	if e != nil {
		return nil, e
	}
	first := routes[0]
	return &Revision{Connections: slices.Clone(routes), Node: first.Node, Port: first.Port, Relay: first.Relay, Config: b}, nil
}
