package engine

import (
	"encoding/json"
	"testing"

	"github.com/MakksSh/Argus/internal/subscription"
)

func TestExplicitLAN(t *testing.T) {
	dir, port := runtimeFixture(t)
	for _, tc := range []struct {
		listen, relay string
		ok            bool
	}{{"192.168.10.1", "192.168.10.1", true}, {"192.168.10.1", "127.0.0.1", false}, {"0.0.0.0", "0.0.0.0", false}, {"8.8.8.8", "8.8.8.8", false}, {"192.168.10.1", "192.168.10.2", false}} {
		rev, e := runtimeCandidate(dir, append(runtimeApplyArgs(runtimeNodeA, port)[1:], "--listen", tc.listen, "--udp-address", tc.relay))
		if (e == nil) != tc.ok {
			t.Fatalf("%s: %v", tc.listen, e)
		}
		if tc.ok {
			var cfg subscription.Config
			if !runtimeValidRevision(rev) || json.Unmarshal(rev.Config, &cfg) != nil || cfg.Inbounds[0].Listen != tc.listen || cfg.Inbounds[0].Settings.IP != tc.relay {
				t.Fatal("wrong LAN revision")
			}
		}
	}
}
