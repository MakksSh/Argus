package subscription

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

const inboundTag = "argus-socks-in"
const nodeTag = "argus-selected"

type Inbound struct {
	Tag      string         `json:"tag"`
	Listen   string         `json:"listen"`
	Port     int            `json:"port"`
	Protocol string         `json:"protocol"`
	Settings InboundSetting `json:"settings"`
}

type InboundSetting struct {
	Auth string `json:"auth"`
	UDP  bool   `json:"udp"`
	IP   string `json:"ip,omitempty"`
}

type RouteRule struct {
	Type        string   `json:"type"`
	InboundTag  []string `json:"inboundTag"`
	OutboundTag string   `json:"outboundTag"`
}

type Config struct {
	Log       map[string]string `json:"log"`
	Inbounds  []Inbound         `json:"inbounds"`
	Outbounds []json.RawMessage `json:"outbounds"`
	Routing   struct {
		DomainStrategy string      `json:"domainStrategy"`
		Rules          []RouteRule `json:"rules"`
	} `json:"routing"`
}

func GenerateConfig(node Node, listen string, port int, udpAddress string) (Config, error) {
	if node.ID == "" || len(node.Outbound) == 0 {
		return Config{}, errors.New("selected node is incomplete")
	}
	ip, _ := netip.ParseAddr(listen)
	lan := ip.Is4() && ip.IsPrivate() && listen == udpAddress
	if !lan && (!net.ParseIP(listen).IsLoopback() || !net.ParseIP(udpAddress).IsLoopback()) {
		return Config{}, errors.New("listen and UDP relay addresses must be loopback or matching private IPv4 literals")
	}
	if port < 1 || port > 65535 {
		return Config{}, fmt.Errorf("invalid SOCKS port %d", port)
	}
	var outbound map[string]json.RawMessage
	if err := json.Unmarshal(node.Outbound, &outbound); err != nil {
		return Config{}, errors.New("selected outbound is invalid JSON")
	}
	var protocol string
	if err := json.Unmarshal(outbound["protocol"], &protocol); err != nil || !supportedOutboundProtocol(protocol) {
		return Config{}, errors.New("selected outbound has no supported proxy protocol")
	}
	if node.Protocol != "" && node.Protocol != protocol {
		return Config{}, errors.New("selected node and outbound protocols differ")
	}
	for key := range outbound {
		switch key {
		case "protocol", "settings", "streamSettings", "tag":
		default:
			return Config{}, errors.New("selected outbound contains unsupported fields")
		}
	}
	tag, _ := json.Marshal(nodeTag)
	outbound["tag"] = tag
	rawOutbound, err := json.Marshal(outbound)
	if err != nil {
		return Config{}, errors.New("could not encode selected outbound")
	}
	config := Config{
		Log: map[string]string{"loglevel": "warning"},
		Inbounds: []Inbound{{
			Tag: inboundTag, Listen: listen, Port: port, Protocol: "socks",
			Settings: InboundSetting{Auth: "noauth", UDP: true, IP: udpAddress},
		}},
		Outbounds: []json.RawMessage{rawOutbound},
	}
	config.Routing.DomainStrategy = "AsIs"
	config.Routing.Rules = []RouteRule{{Type: "field", InboundTag: []string{inboundTag}, OutboundTag: nodeTag}}
	return config, nil
}

func supportedOutboundProtocol(protocol string) bool {
	switch protocol {
	case "vless", "vmess", "trojan", "socks", "shadowsocks", "hysteria":
		return true
	default:
		return false
	}
}

func (c Config) JSON() ([]byte, error) {
	return json.MarshalIndent(c, "", "  ")
}

func ParsePort(value string) (int, error) {
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("port must be an integer from 1 to 65535")
	}
	return port, nil
}
