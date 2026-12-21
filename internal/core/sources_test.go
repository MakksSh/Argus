package core

import "testing"

func TestSourceOwnership(t *testing.T) {
	d := folder(t)
	r := open(t, d)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	url := "https://example.invalid/subscription"
	first, e := r.Import(a, url)
	must(e)
	_, e = r.Import(a, "")
	must(e)
	sec, e := r.Secrets()
	must(e)
	if sec.URLs[Default] != url {
		t.Error("CLI import dropped URL")
	}
	must(r.Select(Connection{"west", first.Nodes[0].ID, Loopback, 2081, Loopback}, nil))
	rev, e := r.Plan(nil)
	must(e)
	state, e := r.State()
	must(e)
	state.Current = rev
	_, e = r.Save(state, nil)
	must(e)
	_, e = r.Import(b, "")
	must(e)
	_, e = r.UpdateSource("other", b, "", "", false)
	must(e)
	if _, e = r.UpdateSource("other", "", "", "", true); e != nil {
		t.Error("unrelated source blocked", e)
	}
	if e = r.RemoveRoute("west", false); e == nil {
		t.Error("accepted impossible empty apply")
	}
}
