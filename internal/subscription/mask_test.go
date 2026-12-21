package subscription

import (
	"bytes"
	"net/url"
	"testing"
)

func TestFragmentProjection(t *testing.T) {
	for _, tc := range []struct {
		fm string
		ok bool
	}{
		{`{"tcp":[{"type":"fragment","settings":{"packets":"1-3","length":"10-20","delay":"1-2"}}]}`, true},
		{`{"tcp":[{"type":"fragment","settings":{"packets":"1-3","length":"10-20","delay":"1-2","unknown":true}}]}`, false},
		{`{"tcp":[{"type":"fragment","settings":{}}],"quicParams":{"debug":true}}`, false},
	} {
		res, err := ImportText(vlessEdge + "?encryption=none&fm=" + url.QueryEscape(tc.fm))
		if (err == nil) != tc.ok {
			t.Fatalf("projection mismatch %v", res.Issues)
		}
		if tc.ok && !bytes.Contains(res.Nodes[0].Outbound, []byte(`"fragment"`)) {
			t.Fatal("lost fragment")
		}
	}
}
