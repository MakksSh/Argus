package subscription

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

const vlessEdge = "vless://11111111-1111-4111-8111-111111111111@edge.example.invalid:443"

func TestImportStableIdentityAndSafeLineAccounting(t *testing.T) {
	first := vlessEdge + "?security=tls&sni=front.example.invalid#%D0%A3%D0%B7%D0%B5%D0%BB+%2520"
	renamed := vlessEdge + "?sni=front.example.invalid&security=tls&type=tcp#Renamed"
	other := vlessEdge + "?security=tls&sni=other.example.invalid#Renamed"
	bad := "madeup://do-not-report-token@bad.example.invalid:443#hidden-name"
	input := "\ufeff\r\n# comment\r\n\r\n" + first + "\r\n" + bad + "\r\n" + renamed + "\r\n" + other
	for name, text := range map[string]string{
		"plain": input, "encoded": base64.RawURLEncoding.EncodeToString([]byte(input)),
	} {
		t.Run(name, func(t *testing.T) {
			result, err := ImportText(text)
			if err != nil {
				t.Fatal(err)
			}
			if result.Accepted != 2 || result.Rejected != 1 || len(result.Nodes) != 2 {
				t.Fatalf("accepted=%d rejected=%d nodes=%d; want 2, 1, 2", result.Accepted, result.Rejected, len(result.Nodes))
			}
			if got := result.Nodes[0].Name; got != "Узел+%20" {
				t.Errorf("name = %q; URI fragment should be decoded once", got)
			}
			reordered, err := ImportText(other + "\n" + renamed)
			if err != nil || len(reordered.Nodes) != 2 {
				t.Fatalf("renamed/reordered import failed: %v", err)
			}
			if result.Nodes[0].ID != reordered.Nodes[1].ID || result.Nodes[1].ID != reordered.Nodes[0].ID || result.Nodes[0].ID == result.Nodes[1].ID {
				t.Error("IDs changed on rename/reorder or ignored a connection change")
			}
			// Check the public wire contract without depending on new Go fields.
			raw, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			var report struct {
				Skipped int
				Issues  []struct {
					Line   int
					Reason string
				}
			}
			if err := json.Unmarshal(raw, &report); err != nil {
				t.Fatal(err)
			}
			if report.Skipped != 1 || len(report.Issues) != 1 || report.Issues[0].Line != 5 || report.Issues[0].Reason == "" {
				t.Fatalf("wrong skipped count or issue location: %+v", report)
			}
			for _, secret := range []string{"do-not-report-token", "hidden-name", "bad.example.invalid", "madeup"} {
				if strings.Contains(report.Issues[0].Reason, secret) {
					t.Error("issue reason includes untrusted input")
				}
			}
		})
	}
}

func TestImportRejectsJSONInEveryForm(t *testing.T) {
	const outbound = `{"protocol":"vless","settings":{"address":"edge.example.invalid","port":443,"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}}`
	for name, input := range map[string]string{
		"object":    `{"outbounds":[` + outbound + `]}`,
		"array":     `[` + outbound + `]`,
		"multiline": "\ufeff{\n\"outbounds\": [" + outbound + "]\n}",
	} {
		t.Run(name, func(t *testing.T) {
			for _, text := range []string{input, base64.StdEncoding.EncodeToString([]byte(input))} {
				result, err := ImportText(text)
				if err == nil || !strings.Contains(err.Error(), "JSON") || result.Accepted != 0 {
					t.Errorf("JSON accepted or not classified: accepted=%d error=%v", result.Accepted, err)
				}
			}
		})
	}
	// An embedded JSON object must not sneak into an otherwise usable list.
	result, err := ImportText(vlessEdge + "\n" + `{"outbounds":[` + outbound + `]}`)
	if err != nil || result.Accepted != 1 || result.Rejected != 1 {
		t.Errorf("accepted=%d rejected=%d error=%v; want 1, 1, nil", result.Accepted, result.Rejected, err)
	}
}

func TestImportLinksKeepsSupportedNodesAndCountsRejectedLines(t *testing.T) {
	input := strings.Join([]string{
		"vless://11111111-1111-4111-8111-111111111111@edge-a.example:443?encryption=none&security=tls&sni=edge-a.example#Alpha",
		"not-a-node",
		"trojan://synthetic-password@edge-b.example:8443?sni=edge-b.example#Beta",
	}, "\n")

	result, err := ImportText(input)
	if err != nil {
		t.Fatalf("ImportText() error = %v", err)
	}
	if got, want := len(result.Nodes), 2; got != want {
		t.Fatalf("accepted nodes = %d, want %d", got, want)
	}
	if got, want := result.Rejected, 1; got != want {
		t.Fatalf("rejected entries = %d, want %d", got, want)
	}
	if result.Nodes[0].ID == "" || result.Nodes[0].Name != "Alpha" || result.Nodes[0].Address != "edge-a.example" || result.Nodes[0].Port != 443 {
		t.Fatalf("unexpected safe node metadata: %#v", result.Nodes[0])
	}
	if strings.Contains(result.Nodes[0].Name, "11111111") {
		t.Fatal("public node name unexpectedly includes the node credential")
	}
}

func TestImportBase64WithoutPadding(t *testing.T) {
	const encoded = "dmxlc3M6Ly8xMTExMTExMS0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTFAZWRnZS5leGFtcGxlOjQ0Mz9lbmNyeXB0aW9uPW5vbmUjcGxhaW4="
	result, err := ImportText(strings.TrimRight(encoded, "="))
	if err != nil {
		t.Fatalf("ImportText() error = %v", err)
	}
	if len(result.Nodes) != 1 {
		t.Fatalf("accepted nodes = %d, want 1", len(result.Nodes))
	}
}

func TestMixedFixtureBase64MatchesPlain(t *testing.T) {
	const dir = "../../testdata/subscriptions/"
	plain, err := os.ReadFile(dir + "mixed.txt")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(dir + "mixed.b64")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil || string(decoded) != string(plain) {
		t.Fatal("mixed.b64 must encode exactly mixed.txt")
	}
	want, err := ImportText(string(plain))
	if err != nil || want.Accepted != 2 || want.Rejected != 1 || want.Skipped != 0 || len(want.Issues) != 1 || want.Issues[0].Line != 4 {
		t.Fatalf("plain fixture did not produce the expected result: %v", err)
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		got, err := ImportText(encoding.EncodeToString(plain))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("encoded fixture import differs from plaintext: %v", err)
		}
	}
	got, err := ImportText(string(encoded))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("wrapped fixture import differs from plaintext: %v", err)
	}
}

func TestGenerateRoutesSocksInboundToSelectedOutbound(t *testing.T) {
	result, err := ImportText(vlessEdge + "#Provider+Tag")
	if err != nil {
		t.Fatal(err)
	}
	config, err := GenerateConfig(result.Nodes[0], "127.0.0.1", 2081, "127.0.0.2")
	if err != nil {
		t.Fatalf("GenerateConfig() error = %v", err)
	}
	if len(config.Inbounds) != 1 || config.Inbounds[0].Tag != inboundTag || !config.Inbounds[0].Settings.UDP || config.Inbounds[0].Settings.IP != "127.0.0.2" || config.Inbounds[0].Listen != "127.0.0.1" {
		t.Fatalf("unexpected SOCKS inbound: %#v", config.Inbounds[0])
	}
	if len(config.Routing.Rules) != 1 || len(config.Routing.Rules[0].InboundTag) != 1 || config.Routing.Rules[0].InboundTag[0] != inboundTag || config.Routing.Rules[0].OutboundTag != nodeTag {
		t.Fatalf("routing is not explicitly pinned: %#v", config.Routing.Rules)
	}
	var selected struct{ Protocol, Tag string }
	if len(config.Outbounds) != 1 || json.Unmarshal(config.Outbounds[0], &selected) != nil || selected.Protocol != "vless" || selected.Tag != nodeTag {
		t.Fatal("expected exactly one selected proxy outbound with a local tag")
	}
}

func TestGenerateRejectsDirectOutboundsAndNonLoopback(t *testing.T) {
	result, err := ImportText(vlessEdge)
	if err != nil {
		t.Fatal(err)
	}
	node := result.Nodes[0]
	for _, outbound := range []string{
		`{"protocol":"freedom","settings":{}}`,
		`{"protocol":"direct","settings":{}}`,
		`{"protocol":null,"settings":{}}`,
		`{"protocol":"vless","Protocol":"freedom","settings":{}}`,
		`{"protocol":"vless","settings":{},"proxySettings":{"tag":"elsewhere"}}`,
	} {
		forged := node
		forged.Outbound = json.RawMessage(outbound)
		if _, err := GenerateConfig(forged, "127.0.0.1", 2081, "127.0.0.1"); err == nil {
			t.Errorf("accepted prohibited outbound %s", outbound)
		}
	}
	for _, address := range []string{"localhost", "0.0.0.0", "::", "192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"} {
		if _, err := GenerateConfig(node, address, 2081, "127.0.0.1"); err == nil {
			t.Errorf("accepted non-loopback listen address %s", address)
		}
		if _, err := GenerateConfig(node, "127.0.0.1", 2081, address); err == nil {
			t.Errorf("accepted non-loopback relay address %s", address)
		}
	}
	if _, err := GenerateConfig(node, "::1", 2081, "::1"); err != nil {
		t.Errorf("IPv6 loopback rejected: %v", err)
	}
}
