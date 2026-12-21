package main

import (
	"github.com/MakksSh/Argus/internal/core"
	"testing"
)

func TestMappedListen(t *testing.T) {
	ap, e := core.WebAddress("[::ffff:127.0.0.1]:8090")
	if e != nil || ap.String() != "127.0.0.1:8090" {
		t.Fatal(ap, e)
	}
	if _, e = core.WebAddress("[::ffff:8.8.8.8]:8090"); e == nil {
		t.Fatal("public address accepted")
	}
}

func TestWebListen(t *testing.T) {
	root := sourceWorkspace(t)
	for _, a := range []string{"192.168.10.1:8081", "[fd00::1]:9090", "127.0.0.1:8090"} {
		if err := route(root, []string{"web-listen", a}); err != nil {
			t.Fatal(err)
		}
		cfg, err := sourceRepo(t, root).Settings()
		if err != nil || cfg.WebListen != a {
			t.Fatal(cfg.WebListen, err)
		}
	}
	for _, a := range []string{"0.0.0.0:8090", "[::]:8080", "8.8.8.8:8080", "localhost:80", "10.0.0.1:0", "10.0.0.1:65536", "[fd00::1%eth0]:80"} {
		if route(root, []string{"web-listen", a}) == nil {
			t.Fatal(a)
		}
	}
}
func TestRecreateStopped(t *testing.T) {
	root := sourceWorkspace(t)
	r := sourceRepo(t, root)
	p := sourcePanel(root)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	src, e := r.Import(sourceLink, "")
	must(e)
	node := src.Nodes[0].ID
	must(r.Select(core.Connection{Name: "west", Node: node, Listen: core.Loopback, Port: 2081, Relay: core.Loopback}, nil))
	rev, e := r.Plan(nil)
	must(e)
	s, e := r.State()
	must(e)
	s.Current = rev
	_, e = r.Save(s, nil)
	must(e)
	if res := sourceRequest(t, p, "DELETE", "routes/west", nil); res.Code != 200 {
		t.Fatal(res.Code, res.Body.String())
	}
	r = sourceRepo(t, root)
	c, e := r.Settings()
	must(e)
	s, e = r.State()
	must(e)
	if len(c.Connections) != 0 || len(s.Current.Routes()) != 1 {
		t.Fatal("wrong deletion scope")
	}
	if res := sourceRequest(t, p, "PUT", "routes/west", map[string]any{"name": "west", "node": node, "listen": core.Loopback, "relay": core.Loopback, "port": 2082}); res.Code != 200 {
		t.Fatal(res.Code, res.Body.String())
	}
	c, e = r.Settings()
	must(e)
	if len(c.Connections) != 1 || c.Connections[0].Port != 2082 {
		t.Fatal("not recreated")
	}
}
