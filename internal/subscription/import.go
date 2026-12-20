package subscription

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"

	"github.com/xtls/libxray/share"
)

type Node struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Protocol string          `json:"protocol"`
	Network  string          `json:"network"`
	Security string          `json:"security"`
	Address  string          `json:"address,omitempty"`
	Port     int             `json:"port,omitempty"`
	Outbound json.RawMessage `json:"outbound"`
}

type ImportResult struct {
	Nodes    []Node  `json:"nodes"`
	Accepted int     `json:"accepted"`
	Rejected int     `json:"rejected"`
	Skipped  int     `json:"skipped"`
	Issues   []Issue `json:"issues"`
}

// Issue records a rejection by its 1-based line number in the decoded text.
// Reason is a fixed diagnostic, never raw input or a converter error.
type Issue struct {
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

func (r *ImportResult) reject(line int, reason string) {
	r.Rejected++
	r.Issues = append(r.Issues, Issue{Line: line, Reason: reason})
}

func ImportText(input string) (ImportResult, error) {
	text := strings.TrimPrefix(input, "\ufeff")
	if strings.TrimSpace(text) == "" {
		return ImportResult{}, errors.New("subscription is empty")
	}
	if decoded, ok := decodeSubscription(strings.TrimSpace(text)); ok {
		text = strings.TrimPrefix(decoded, "\ufeff")
	}
	if isJSON(text) {
		return ImportResult{}, errors.New("JSON subscriptions are not supported")
	}

	result := ImportResult{Nodes: []Node{}, Issues: []Issue{}}
	seen := make(map[string]struct{})
	for index, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if isJSON(line) {
			result.reject(index+1, "JSON entries are not supported")
			continue
		}
		scheme, _, _ := strings.Cut(line, "://")
		protocol := protocolForScheme(scheme)
		if protocol == "" {
			result.reject(index+1, "expected a supported share link")
			continue
		}
		link, err := checkShareLink(line, protocol)
		if err != nil {
			result.reject(index+1, err.Error()) // checkShareLink returns only fixed diagnostics.
			continue
		}
		converted, err := share.ConvertShareLinksToXrayJson(link.text, "")
		if err != nil {
			result.reject(index+1, "invalid or unsupported share link")
			continue
		}
		var document struct {
			Outbounds []json.RawMessage `json:"outbounds"`
		}
		if err := json.Unmarshal(converted, &document); err != nil || len(document.Outbounds) != 1 {
			result.reject(index+1, "share link did not produce one outbound")
			continue
		}
		node, err := nodeFromOutbound(protocol, document.Outbounds[0])
		if err != nil {
			result.reject(index+1, "invalid converted outbound")
			continue
		}
		if !link.matchesOutbound(node) {
			result.reject(index+1, "conversion changed a connection parameter")
			continue
		}
		if _, exists := seen[node.ID]; exists {
			result.Skipped++
			continue
		}
		seen[node.ID] = struct{}{}
		result.Nodes = append(result.Nodes, node)
		result.Accepted++
	}
	if len(result.Nodes) == 0 {
		return result, errors.New("subscription contains no supported nodes")
	}
	return result, nil
}

func protocolForScheme(scheme string) string {
	switch scheme {
	case "vless", "vmess", "trojan", "socks":
		return scheme
	case "ss":
		return "shadowsocks"
	case "hysteria2", "hy2":
		return "hysteria"
	default:
		return ""
	}
}

func isJSON(text string) bool {
	text = strings.TrimSpace(text)
	return strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") || json.Valid([]byte(text))
}

func decodeSubscription(text string) (string, bool) {
	if strings.Contains(text, "://") {
		return text, false
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		decoded, err := encoding.DecodeString(text)
		if err == nil && utf8.Valid(decoded) {
			decodedText := strings.TrimPrefix(string(decoded), "\ufeff")
			if strings.Contains(decodedText, "://") || isJSON(decodedText) {
				return string(decoded), true
			}
		}
	}
	return text, false
}

func nodeFromOutbound(protocol string, raw json.RawMessage) (Node, error) {
	var fields struct {
		Tag      string `json:"tag"`
		Protocol string `json:"protocol"`
		Settings struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
			Servers []struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
			} `json:"servers"`
			VNext []struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
			} `json:"vnext"`
		} `json:"settings"`
		Stream struct {
			Network  string `json:"network"`
			Security string `json:"security"`
		} `json:"streamSettings"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil || fields.Protocol != protocol {
		return Node{}, errors.New("invalid converted outbound")
	}
	address, port := fields.Settings.Address, fields.Settings.Port
	if len(fields.Settings.Servers) > 0 {
		address, port = fields.Settings.Servers[0].Address, fields.Settings.Servers[0].Port
	} else if len(fields.Settings.VNext) > 0 {
		address, port = fields.Settings.VNext[0].Address, fields.Settings.VNext[0].Port
	}
	if address == "" || port < 1 || port > 65535 {
		return Node{}, errors.New("invalid converted endpoint")
	}
	name := fields.Tag // libXray has already decoded the URI fragment.
	if name == "" {
		name = net.JoinHostPort(address, fmt.Sprint(port))
	}
	network, security := fields.Stream.Network, fields.Stream.Security
	if network == "" {
		network = "raw"
	}
	if security == "" {
		security = "none"
	}
	id, err := outboundID(raw, network, security)
	if err != nil {
		return Node{}, err
	}
	return Node{
		ID:       id,
		Name:     name,
		Protocol: fields.Protocol,
		Network:  network,
		Security: security,
		Address:  address,
		Port:     port,
		Outbound: append(json.RawMessage(nil), raw...),
	}, nil
}

// libXray projects the link into a canonical JSON object. The display tag is
// not part of the connection; omitted stream defaults are equivalent to explicit ones.
func outboundID(raw json.RawMessage, network, security string) (string, error) {
	var outbound map[string]json.RawMessage
	if err := json.Unmarshal(raw, &outbound); err != nil {
		return "", err
	}
	delete(outbound, "tag")
	// In the pinned VMess converter a missing cipher means AUTO. Preserve
	// the old implicit ID and migrate explicit AUTO aliases on upgrade.
	if string(outbound["protocol"]) == `"vmess"` {
		var settings map[string]json.RawMessage
		if err := json.Unmarshal(outbound["settings"], &settings); err != nil {
			return "", err
		}
		if string(settings["security"]) == `"auto"` {
			delete(settings, "security")
			outbound["settings"], _ = json.Marshal(settings)
		}
	}
	stream := make(map[string]json.RawMessage)
	if settings := outbound["streamSettings"]; settings != nil {
		if err := json.Unmarshal(settings, &stream); err != nil {
			return "", err
		}
	}
	stream["network"], _ = json.Marshal(network)
	stream["security"], _ = json.Marshal(security)
	outbound["streamSettings"], _ = json.Marshal(stream)
	canonical, err := json.Marshal(outbound)
	if err != nil {
		return "", err
	}
	id := sha256.Sum256(canonical)
	return hex.EncodeToString(id[:12]), nil
}

// CanonicalID re-evaluates an existing VMess identity during v0 adoption.
func CanonicalID(n Node) (string, error) {
	if n.Protocol != "vmess" {
		return n.ID, nil
	}
	return outboundID(n.Outbound, n.Network, n.Security)
}

// SnapshotVMessID derives identity from a confirmed outbound, even if a
// later catalog no longer includes its old explicit AUTO variant.
func SnapshotVMessID(raw json.RawMessage) (string, error) {
	n, e := nodeFromOutbound("vmess", raw)
	return n.ID, e
}
