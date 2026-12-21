package subscription

import "testing"

func TestVMessDefaultIdentity(t *testing.T) {
	const link = "vmess://11111111-1111-4111-8111-111111111111@edge.example.invalid:443?type=tcp"
	r, e := ImportText(link + "#first\n" + link + "&encryption=auto#second\n" + link + "&encryption=chacha20-poly1305#third")
	if e != nil || r.Accepted != 2 || r.Skipped != 1 || r.Rejected != 0 || r.Nodes[0].Name != "first" {
		t.Fatalf("accepted=%d skipped=%d rejected=%d", r.Accepted, r.Skipped, r.Rejected)
	}
}
