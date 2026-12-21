package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestProxyConfig(t *testing.T) {
	root := sourceWorkspace(t)
	if e := route(root, []string{"web-proxy", "https://panel.example:8443", "192.168.10.2", "fd00::1"}); e != nil {
		t.Fatal(e)
	}
	before, err := sourceRepo(t, root).Settings()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range [][]string{{"https://panel.example"}, {"http://panel.example", "10.0.0.1"}, {"https://panel.example/path", "10.0.0.1"}, {"https://*.example", "10.0.0.1"}, {"https://u@panel.example", "10.0.0.1"}, {"https://panel.example", "0.0.0.0"}, {"https://panel.example", "10.0.0.0/8"}, {"https://panel.example", "10.0.0.1", "bad"}} {
		if route(root, append([]string{"web-proxy"}, a...)) == nil {
			t.Fatal(a)
		}
	}
	after, err := sourceRepo(t, root).Settings()
	if err != nil || after.Revision != before.Revision || after.PublicURL != before.PublicURL || len(after.TrustedProxies) != 2 {
		t.Fatal("bad input modified proxy settings")
	}
	if e := route(root, []string{"web-proxy", "off"}); e != nil {
		t.Fatal(e)
	}
	after, err = sourceRepo(t, root).Settings()
	if err != nil || after.PublicURL != "" || len(after.TrustedProxies) != 0 || after.WebListen != before.WebListen {
		t.Fatal("disable failed")
	}
}

func TestProxyDefaultPort(t *testing.T) {
	p := new(panel)
	p.publicURL = "https://panel.example"
	p.trustedProxies = []string{"127.0.0.1"}
	for host, want := range map[string]string{"panel.example": p.publicURL, "panel.example:443": p.publicURL, "panel.example:444": "", "panel.example:443:443": ""} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = host
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-Forwarded-Proto", "https")
		if got := p.requestOrigin(r); got != want {
			t.Errorf("host %s got %q want %q", host, got, want)
		}
	}
}

func TestProxyLogin(t *testing.T) {
	root := sourceWorkspace(t)
	p := sourcePanel(root)
	hash, e := bcrypt.GenerateFromPassword([]byte("temporary-test"), bcrypt.MinCost)
	if e != nil {
		t.Fatal(e)
	}
	p.hash = string(hash)
	request := func(peer, host, origin string, code int, proto ...string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/v1/login", strings.NewReader(`{"password":"temporary-test"}`))
		r.RemoteAddr = peer
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Forwarded-For", "192.168.10.2")
		for _, v := range proto {
			r.Header.Add("X-Forwarded-Proto", v)
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %s: got %d want %d", peer, host, w.Code, code)
		}
		if code == 200 && w.Result().Cookies()[0].Secure != (host != p.host) {
			t.Fatal("wrong cookie mode")
		}
	}
	const peer = "192.168.10.2:54111"
	const host = "panel.example:8443"
	const origin = "https://" + host
	request(peer, host, origin, 403, "https")
	if e := route(root, []string{"web-proxy", origin, "192.168.10.2", "fd00::1"}); e != nil {
		t.Fatal(e)
	}
	cfg, err := sourceRepo(t, root).Settings()
	if err != nil {
		t.Fatal(err)
	}
	if err = p.configureProxy(cfg); err != nil {
		t.Fatal(err)
	}
	request(peer, host, origin, 200, "https")
	request("[fd00::1]:4444", host, origin, 200, "https")
	request("192.168.10.3:1234", host, origin, 403, "https")
	request(peer, host, origin, 403)
	request(peer, host, origin, 403, "http")
	request(peer, host, origin, 403, "https", "http")
	request(peer, host, "https://wrong.example", 403, "https")
	request(peer, "wrong.example", origin, 403, "https")
	request("192.168.10.3:1234", p.host, "http://"+p.host, 200, "https")
}
