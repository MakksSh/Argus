package subscription

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	errMalformedLink     = errors.New("malformed share link")
	errUnsupportedOption = errors.New("unsupported or inapplicable share option")
	errAmbiguousOption   = errors.New("duplicate share option")
)

type shareLink struct {
	text, network, security, mask string
	port                          int // 0 lets libXray resolve Hysteria's default and port lists.
	credentialKey, credential     string
}

// Check the options consumed by the pinned libXray share parser before calling
// it. It intentionally ignores many unrecognized/inapplicable options, and some
// Xray builders silently fall back to another setting instead of failing.
func checkShareLink(text, protocol string) (shareLink, error) {
	link := shareLink{text: text, network: "raw", security: "none"}
	if !utf8.ValidString(text) {
		return link, errMalformedLink
	}
	var rawQuery string
	var uri *url.URL
	if protocol == "hysteria" {
		// Hysteria2 permits comma-separated ports and ranges in the authority;
		// the pinned converter validates them, but net/url rejects them.
		beforeFragment, _, _ := strings.Cut(text, "#")
		_, rawQuery, _ = strings.Cut(beforeFragment, "?")
		link.network, link.security = "hysteria", "tls"
	} else {
		var err error
		uri, err = url.Parse(text)
		if err != nil || !validLinkHost(uri) || (uri.Path != "" && uri.Path != "/") || (uri.User == nil && protocol != "socks") {
			return link, errMalformedLink
		}
		port, err := strconv.ParseUint(uri.Port(), 10, 16)
		if err != nil || port == 0 {
			return link, errMalformedLink
		}
		link.port = int(port)
		rawQuery = uri.RawQuery
		switch protocol {
		case "vless", "vmess":
			if _, present := uri.User.Password(); present {
				return link, errMalformedLink
			}
			link.credentialKey, link.credential = "id", uri.User.Username()
		case "trojan":
			link.security = "tls"
			link.credentialKey, link.credential = "password", uri.User.Username()
			if password, present := uri.User.Password(); present {
				link.credential += ":" + password
			}
		}
		if link.credentialKey != "" && (link.credential == "" || !utf8.ValidString(link.credential)) {
			return link, errMalformedLink
		}
	}

	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return link, errMalformedLink
	}
	for _, values := range query {
		if len(values) != 1 {
			return link, errAmbiguousOption
		}
		if !utf8.ValidString(values[0]) {
			return link, errMalformedLink
		}
	}
	if protocol != "hysteria" {
		switch query.Get("type") {
		case "", "raw", "tcp":
		case "kcp", "mkcp":
			link.network = "kcp"
		case "ws", "websocket":
			link.network = "ws"
		case "grpc", "httpupgrade":
			link.network = query.Get("type")
		case "xhttp", "splithttp":
			link.network = "xhttp"
		default:
			return link, errUnsupportedOption
		}
	}
	if security := query.Get("security"); security != "" {
		if (protocol == "hysteria" && security != "tls") || (protocol == "trojan" && security == "none") {
			return link, errUnsupportedOption
		}
		switch security {
		case "none", "tls", "reality":
			link.security = security
		default:
			return link, errUnsupportedOption
		}
	}
	if mask := query.Get("fm"); mask != "" {
		link.mask = mask
	}
	for key, values := range query {
		if key == "fm" {
			if protocol == "hysteria" || !validFragmentMask(values[0]) {
				return link, errors.New("unsupported finalmask settings")
			}
			continue
		}
		if key == "extra" {
			if fields, ok := uniqueJSONObject([]byte(values[0])); ok && fields["scMaxConcurrentPosts"] != nil {
				return link, errors.New("unsupported legacy XHTTP scMaxConcurrentPosts")
			}
		}
		if !supportedShareOption(protocol, link, query, key, values[0]) {
			return link, errUnsupportedOption
		}
	}
	if protocol == "trojan" && query.Get("security") == "" {
		// libXray's empty-query fast path omits stream settings, even for
		// Trojan. Apply its TLS default explicitly for all Trojan URIs.
		query.Set("security", "tls")
		uri.RawQuery = query.Encode()
		link.text = uri.String()
	}
	return link, nil
}

func validLinkHost(uri *url.URL) bool {
	host := uri.Hostname()
	if strings.HasPrefix(uri.Host, "[") {
		return net.ParseIP(host) != nil // Xray does not parse scope zones as part of IP addresses.
	}
	// net/url permits colons in non-HTTP hostnames; Xray would expand
	// a hostname such as env:VAR using its local environment during Build.
	return host != "" && utf8.ValidString(host) && !strings.ContainsAny(host, ":%")
}

func supportedShareOption(protocol string, link shareLink, query url.Values, key, value string) bool {
	switch key {
	case "type":
		return protocol != "hysteria"
	case "security":
		return true // checked before this pass
	case "flow":
		return protocol == "vless"
	case "encryption":
		return protocol == "vless" || (protocol == "vmess" && oneOf(value, "", "auto", "aes-128-gcm", "chacha20-poly1305"))
	case "sni", "fp":
		return oneOf(link.security, "tls", "reality")
	case "ech":
		return link.security == "tls"
	case "alpn", "pcs", "vcn":
		if value != "" {
			for part := range strings.SplitSeq(value, ",") {
				if strings.TrimSpace(part) == "" {
					return false
				}
			}
		}
		return link.security == "tls"
	case "pbk", "sid", "spx", "pqv":
		return link.security == "reality"
	case "allowInsecure", "insecure":
		insecure, err := strconv.ParseBool(value)
		return link.security == "tls" && err == nil && !insecure
	case "path", "host":
		return oneOf(link.network, "ws", "xhttp", "httpupgrade") || (link.network == "raw" && query.Get("headerType") == "http")
	case "headerType":
		return link.network == "raw" && oneOf(value, "", "none", "http")
	case "mode":
		return oneOf(link.network, "xhttp", "grpc") // libXray/Core validate the enum.
	case "serviceName", "authority":
		return link.network == "grpc"
	case "mtu", "tti":
		return link.network == "kcp"
	case "extra":
		return link.network == "xhttp" && validXHTTPExtra(value)
	case "ports", "mport", "hop-interval", "obfs", "obfs-password", "up", "down":
		return protocol == "hysteria" // libXray validates and projects these dedicated options.
	default:
		// In particular, do not accept provider-supplied raw FinalMask
		// JSON: building it can change process state or take socket options.
		return false
	}
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}

// Core applies extra only after copying the outer host/path/mode on top. Do
// not accept those shadowed fields, a second dialer (downloadSettings), raw
// h2Params, or unknown keys that Core would silently ignore.
func validXHTTPExtra(value string) bool {
	extra, ok := uniqueJSONObject([]byte(value))
	if !ok {
		return false
	}
	for key, raw := range extra {
		switch key {
		case "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod",
			"uplinkHTTPMethod", "sessionIDPlacement", "sessionIDKey", "sessionIDTable", "sessionIDLength", "seqPlacement", "seqKey",
			"uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize", "noGRPCHeader", "noSSEHeader", "scMaxEachPostBytes",
			"scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes":
			// Values are type-checked by the pinned Core builder.
		case "headers":
			if _, ok := uniqueJSONObject(raw); !ok {
				return false
			}
		case "xmux":
			xmux, ok := uniqueJSONObject(raw)
			if !ok {
				return false
			}
			for key := range xmux {
				if !oneOf(key, "maxConcurrency", "maxConnections", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs", "hKeepAlivePeriod") {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// Go's JSON map decoder silently keeps only the last value for a duplicate key.
func uniqueJSONObject(raw []byte) (map[string]json.RawMessage, bool) {
	if !json.Valid(raw) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok || fields[key] != nil {
			return nil, false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		fields[key] = value
	}
	return fields, true
}

func (link shareLink) matchesOutbound(node Node) bool {
	if link.mask != "" {
		var expected any
		var out struct{ StreamSettings struct{ FinalMask any } }
		if json.Unmarshal([]byte(link.mask), &expected) != nil || json.Unmarshal(node.Outbound, &out) != nil || !reflect.DeepEqual(expected, out.StreamSettings.FinalMask) {
			return false
		}
	}
	if node.Network != link.network || node.Security != link.security || (link.port != 0 && node.Port != link.port) {
		return false
	}
	if link.credentialKey != "" {
		var outbound struct {
			Settings map[string]json.RawMessage `json:"settings"`
		}
		var credential string
		if err := json.Unmarshal(node.Outbound, &outbound); err != nil {
			return false
		}
		// libXray's QueryUnescape on userinfo can turn '+' into a space.
		return json.Unmarshal(outbound.Settings[link.credentialKey], &credential) == nil && credential == link.credential
	}
	return true
}

// Only accept typed TCP fragment settings. Generic masks can affect the host.
func validFragmentMask(s string) bool {
	root, ok := uniqueJSONObject([]byte(s))
	if !ok || len(root) != 1 {
		return false
	}
	var masks []json.RawMessage
	if json.Unmarshal(root["tcp"], &masks) != nil || len(masks) == 0 || len(masks) > 8 {
		return false
	}
	for _, raw := range masks {
		item, ok := uniqueJSONObject(raw)
		if !ok || len(item) != 2 || string(item["type"]) != `"fragment"` {
			return false
		}
		settings, ok := uniqueJSONObject(item["settings"])
		if !ok {
			return false
		}
		for k := range settings {
			if !oneOf(k, "packets", "delay", "delays", "length", "lengths", "maxSplit") {
				return false
			}
		}
		if (settings["delay"] == nil) == (settings["delays"] == nil) || (settings["length"] == nil) == (settings["lengths"] == nil) {
			return false
		}
	}
	return true
}
