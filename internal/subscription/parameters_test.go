package subscription

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
)

func TestSupportedParametersSurviveGeneratedConfig(t *testing.T) {
	publicKey := base64.RawURLEncoding.EncodeToString(make([]byte, 32)) // synthetic config only
	reality := "security=reality&sni=front.example.invalid&fp=chrome&pbk=" + publicKey + "&sid=abcd&spx=%2Fcover%3Fa%3Dx%2By"
	const id = "11111111-1111-4111-8111-111111111111"
	const extra = `{"headers":{"X-Example":"a + b"},"xPaddingBytes":"100-200","xmux":{"maxConcurrency":"4-8"},"noGRPCHeader":true}`
	cases := []struct {
		name, link, protocol, network, security string
		want                                    map[string]any
	}{
		{"REALITY raw", vlessEdge + "?type=tcp&flow=xtls-rprx-vision&" + reality, "vless", "raw", "reality", map[string]any{
			"settings.flow": "xtls-rprx-vision", "settings.encryption": "none",
		}},
		{"REALITY XHTTP", vlessEdge + "?type=xhttp&mode=stream-up&host=xhttp.example.invalid&path=%2Fa%2Bb&extra=" + url.QueryEscape(extra) + "&" + reality, "vless", "xhttp", "reality", map[string]any{
			"streamSettings.xhttpSettings.host": "xhttp.example.invalid", "streamSettings.xhttpSettings.path": "/a+b",
			"streamSettings.xhttpSettings.mode": "stream-up", "streamSettings.xhttpSettings.extra.xPaddingBytes": "100-200",
			"streamSettings.xhttpSettings.extra.headers.X-Example": "a + b", "streamSettings.xhttpSettings.extra.xmux.maxConcurrency": "4-8",
			"streamSettings.xhttpSettings.extra.noGRPCHeader": true,
		}},
		{"REALITY gRPC", vlessEdge + "?type=grpc&mode=multi&serviceName=relay%2Fv1&authority=grpc.example.invalid&" + reality, "vless", "grpc", "reality", map[string]any{
			"streamSettings.grpcSettings.authority": "grpc.example.invalid", "streamSettings.grpcSettings.serviceName": "relay/v1", "streamSettings.grpcSettings.multiMode": true,
		}},
		{"VLESS WS TLS IPv6", "vless://" + id + "@[2001:db8::1]:443?type=websocket&security=tls&sni=front.example.invalid&fp=firefox&alpn=h2%2Chttp%2F1.1&host=ws.example.invalid&path=%2Fchat%3Fed%3D1024", "vless", "ws", "tls", map[string]any{
			"streamSettings.wsSettings.host": "ws.example.invalid", "streamSettings.wsSettings.path": "/chat?ed=1024", "streamSettings.tlsSettings.serverName": "front.example.invalid",
			"streamSettings.tlsSettings.fingerprint": "firefox", "streamSettings.tlsSettings.alpn": []any{"h2", "http/1.1"},
		}},
		{"Trojan TLS", "trojan://synthetic%40pw%3Aword@edge.example.invalid:8443?sni=front.example.invalid&fp=chrome&alpn=http%2F1.1", "trojan", "raw", "tls", map[string]any{
			"settings.password": "synthetic@pw:word", "streamSettings.tlsSettings.serverName": "front.example.invalid", "streamSettings.tlsSettings.fingerprint": "chrome",
			"streamSettings.tlsSettings.alpn": []any{"http/1.1"},
		}},
		{"Trojan default TLS", "trojan://synthetic-pw@edge.example.invalid:443#Named", "trojan", "raw", "tls", nil},
		{"VMess AEAD", "vmess://" + id + "@edge.example.invalid:443?encryption=chacha20-poly1305&type=ws&host=vm.example.invalid&path=%2Fvm&security=tls&sni=front.example.invalid", "vmess", "ws", "tls", map[string]any{
			"settings.id": id, "settings.security": "chacha20-poly1305", "streamSettings.wsSettings.path": "/vm", "streamSettings.wsSettings.host": "vm.example.invalid",
			"streamSettings.tlsSettings.serverName": "front.example.invalid",
		}},
		{"Shadowsocks", "ss://aes-128-gcm:synthetic-pw@edge.example.invalid:8388", "shadowsocks", "raw", "none", map[string]any{
			"settings.method": "aes-128-gcm", "settings.password": "synthetic-pw",
		}},
		{"SOCKS", "socks://" + base64.RawStdEncoding.EncodeToString([]byte("synthetic:pw")) + "@edge.example.invalid:1080", "socks", "raw", "none", map[string]any{
			"settings.user": "synthetic", "settings.pass": "pw",
		}},
		{"Hysteria2 ports and obfuscation", "hy2://synthetic%3Aauth@edge.example.invalid:443,8443-8444?sni=front.example.invalid&obfs=salamander&obfs-password=synthetic-obfs&hop-interval=20", "hysteria", "hysteria", "tls", map[string]any{
			"settings.version": float64(2), "settings.port": float64(443), "streamSettings.hysteriaSettings.auth": "synthetic:auth", "streamSettings.tlsSettings.serverName": "front.example.invalid",
			"streamSettings.finalmask.udp": []any{
				map[string]any{"type": "salamander", "settings": map[string]any{"password": "synthetic-obfs", "packetSize": "0"}},
				map[string]any{"type": "udphop", "settings": map[string]any{"mode": "intervalLocal,intervalRemote", "remotePorts": "443,8443-8444", "interval": "20", "remoteIPs": nil}},
			},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := ImportText(tc.link)
			if err != nil || len(result.Nodes) != 1 {
				t.Fatalf("import failed: %v; issues=%+v", err, result.Issues)
			}
			node := result.Nodes[0]
			if node.Protocol != tc.protocol || node.Network != tc.network || node.Security != tc.security {
				t.Errorf("metadata: got %s/%s/%s; want %s/%s/%s", node.Protocol, node.Network, node.Security, tc.protocol, tc.network, tc.security)
			}
			config, err := GenerateConfig(node, "127.0.0.1", 2081, "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			var outbound map[string]any
			if err := json.Unmarshal(config.Outbounds[0], &outbound); err != nil {
				t.Fatal(err)
			}
			for path, want := range tc.want {
				assertOutboundField(t, outbound, path, want)
			}
			if tc.security != "none" {
				assertOutboundField(t, outbound, "streamSettings.security", tc.security)
			}
			if tc.security == "reality" {
				for name, value := range map[string]string{
					"fingerprint": "chrome", "password": publicKey, "shortId": "abcd", "serverName": "front.example.invalid", "spiderX": "/cover?a=x+y",
				} {
					assertOutboundField(t, outbound, "streamSettings.realitySettings."+name, value)
				}
			}
			raw, err := config.JSON()
			if err != nil {
				t.Fatal(err)
			}
			var coreConfig conf.Config
			if err := json.Unmarshal(raw, &coreConfig); err != nil {
				t.Fatal("generated JSON was rejected by the pinned Xray config parser")
			}
			if _, err := coreConfig.Build(); err != nil {
				t.Fatal("generated config was rejected by the pinned Xray config builder")
			}
		})
	}
}

func assertOutboundField(t *testing.T, outbound map[string]any, path string, want any) {
	t.Helper()
	var got any = outbound
	for _, part := range strings.Split(path, ".") {
		object, _ := got.(map[string]any)
		got = object[part]
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("synthetic outbound %s = %#v; want %#v", path, got, want)
	}
}

func TestImportRejectsCriticalParameterLoss(t *testing.T) {
	t.Setenv("ARGUS_TEST_SYNTHETIC_ADDRESS", "edge.example.invalid")
	const trojan = "trojan://synthetic%2Bpw@edge.example.invalid:443"
	const ss = "ss://aes-128-gcm:synthetic@edge.example.invalid:443"
	const hy2 = "hy2://synthetic@edge.example.invalid:443"
	const vmess = "vmess://11111111-1111-4111-8111-111111111111@edge.example.invalid:443"
	for name, bad := range map[string]string{
		"TLS verification bypass":    vlessEdge + "?security=tls&allowInsecure=true",
		"duplicate security":         vlessEdge + "?security=tls&security=none",
		"malformed query":            vlessEdge + "?security=tls&path=%GG",
		"mode for wrong transport":   vlessEdge + "?type=ws&mode=multi",
		"unsupported header":         vlessEdge + "?type=raw&headerType=srtp",
		"TLS parameters without TLS": vlessEdge + "?sni=private.example.invalid",
		"ALPN in REALITY":            vlessEdge + "?security=reality&fp=chrome&sni=front.example.invalid&pbk=" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + "&alpn=h2",
		"unsafe port wraparound":     strings.TrimSuffix(vlessEdge, ":443") + ":65537",
		"local address expansion":    strings.Replace(vlessEdge, "edge.example.invalid", "env:ARGUS_TEST_SYNTHETIC_ADDRESS", 1),
		"empty TLS pin list":         vlessEdge + "?security=tls&pcs=%2C%2C",
		"UDP packet encoding":        vlessEdge + "?packetEncoding=xudp",
		"Shadowsocks plugin":         ss + "?plugin=v2ray-plugin",
		"Trojan without TLS":         "trojan://synthetic@edge.example.invalid:443?security=none",
		"Trojan password changed":    trojan,
		"unknown VMess cipher":       vmess + "?encryption=synthetic-unsupported",
		"legacy VMess payload":       "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"synthetic","id":"test","add":"edge.example.invalid","port":"443","aid":"64"}`)),
		"Hysteria2 TLS bypass":       hy2 + "?insecure=1",
		"Hysteria2 unknown field":    hy2 + "?plugin=synthetic",
		"nested XHTTP parameter":     vlessEdge + "?type=xhttp&extra=" + url.QueryEscape(`{"xmux":{"maxConnnections":"4-8"}}`),
		"duplicate XHTTP key":        vlessEdge + "?type=xhttp&extra=" + url.QueryEscape(`{"xmux":{"maxConcurrency":"4-8","maxConcurrency":"8-12"}}`),
		"conflicting XHTTP path":     vlessEdge + "?type=xhttp&path=%2Fok&extra=" + url.QueryEscape(`{"path":"/secret-override"}`),
		"process-wide final mask":    vlessEdge + "?fm=" + url.QueryEscape(`{"quicParams":{"debug":true}}`),
	} {
		t.Run(name, func(t *testing.T) {
			result, err := ImportText(vlessEdge + "\n" + bad)
			if err != nil || result.Accepted != 1 || result.Rejected != 1 || result.Skipped != 0 || len(result.Issues) != 1 || result.Issues[0].Line != 2 {
				t.Fatalf("accepted=%d rejected=%d skipped=%d issues=%+v err=%v", result.Accepted, result.Rejected, result.Skipped, result.Issues, err)
			}
			if reason := result.Issues[0].Reason; reason == "" || strings.Contains(reason, "synthetic") || strings.Contains(reason, ".example.invalid") || strings.Contains(reason, "secret-override") {
				t.Error("issue lacks a fixed safe reason")
			}
		})
	}
}
