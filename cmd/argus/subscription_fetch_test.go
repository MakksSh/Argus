package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type subscriptionHit struct{ path, ua string }

func localSubscriptionProvider(t *testing.T) (subscriptionFetcher, <-chan subscriptionHit) {
	t.Helper()
	hits := make(chan subscriptionHit, 32)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- subscriptionHit{r.URL.RequestURI(), r.UserAgent()}
		if r.URL.Path == "/unavailable" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, sourceLink)
	}))
	t.Cleanup(srv.Close)
	return func(rawURL, ua string) ([]byte, error) {
		u, err := url.Parse(rawURL)
		if err != nil {
			return nil, err
		}
		// Use a loopback destination and the production request and response path.
		return downloadSubscription(srv.Client(), srv.URL+u.RequestURI(), ua)
	}, hits
}

func assertSubscriptionHit(t *testing.T, hits <-chan subscriptionHit, path, ua string) {
	t.Helper()
	select {
	case hit := <-hits:
		if want := (subscriptionHit{path, ua}); hit != want {
			t.Fatalf("provider saw %+v; want %+v", hit, want)
		}
	default:
		t.Fatal("no request reached the TLS provider")
	}
}

func TestSubscriptionUserAgentHTTPSFetch(t *testing.T) {
	root := sourceWorkspace(t)
	fetch, hits := localSubscriptionProvider(t)
	p := sourcePanel(root)
	p.fetch = fetch
	put := func(id string, input map[string]any, want int) {
		t.Helper()
		if res := sourceRequest(t, p, http.MethodPut, "subscriptions/"+id, input); res.Code != want {
			t.Fatalf("PUT %s returned HTTP %d: %s", id, res.Code, res.Body)
		}
	}
	refresh := func(id string) {
		t.Helper()
		if res := sourceRequest(t, p, http.MethodPost, "subscriptions/"+id+"/refresh", nil); res.Code != http.StatusOK {
			t.Fatalf("refresh %s returned HTTP %d: %s", id, res.Code, res.Body)
		}
	}
	put("plain", map[string]any{"url": "https://provider.example.invalid/plain"}, http.StatusOK)
	assertSubscriptionHit(t, hits, "/plain", "Argus/XrayManager/github.com/MakksSh/Argus")
	const path = "/private?token=subscription-secret"
	const custom = "Fixture/1.2 (Exact Client)"
	put("custom", map[string]any{"url": sourceURL, "userAgent": custom}, http.StatusOK)
	assertSubscriptionHit(t, hits, path, custom)
	p = sourcePanel(root)
	p.fetch = fetch
	refresh("custom")
	assertSubscriptionHit(t, hits, path, custom)
	put("custom", map[string]any{"url": sourceURL}, http.StatusOK)
	assertSubscriptionHit(t, hits, path, custom)
	refresh("plain")
	assertSubscriptionHit(t, hits, "/plain", "Argus/XrayManager/github.com/MakksSh/Argus")
	put("custom", map[string]any{"url": "https://provider.example.invalid/unavailable", "userAgent": "Rejected/1"}, http.StatusBadGateway)
	assertSubscriptionHit(t, hits, "/unavailable", "Rejected/1")
	refresh("custom")
	assertSubscriptionHit(t, hits, path, custom)
	limit := strings.Repeat("a", 256)
	put("custom", map[string]any{"userAgent": limit}, http.StatusOK)
	if len(hits) != 0 {
		t.Fatal("editing only User-Agent made a network request")
	}
	refresh("custom")
	assertSubscriptionHit(t, hits, path, limit)
	put("custom", map[string]any{"text": sourceLink}, http.StatusOK)
	put("custom", map[string]any{"userAgent": "NoRemote/1"}, http.StatusConflict)
	put("custom", map[string]any{"url": sourceURL}, http.StatusOK)
	assertSubscriptionHit(t, hits, path, "Argus/XrayManager/github.com/MakksSh/Argus")
	put("custom", map[string]any{"userAgent": custom}, http.StatusOK)
	if res := sourceRequest(t, p, http.MethodDelete, "subscriptions/custom", nil); res.Code != http.StatusOK {
		t.Fatalf("delete returned HTTP %d: %s", res.Code, res.Body)
	}
	secrets, err := sourceRepo(t, root).Secrets()
	if err != nil || secrets.URLs["custom"] != "" || secrets.UserAgents["custom"] != "" {
		t.Fatal("deleting the source left provider credentials or User-Agent behind")
	}
	put("custom", map[string]any{"url": sourceURL}, http.StatusOK)
	assertSubscriptionHit(t, hits, path, "Argus/XrayManager/github.com/MakksSh/Argus")
}

func TestSubscriptionUserAgentLegacyCLIFetch(t *testing.T) {
	root := sourceWorkspace(t)
	repo := sourceRepo(t, root)
	if _, err := repo.Import(sourceLink, sourceURL); err != nil {
		t.Fatal(err)
	}
	fetch, hits := localSubscriptionProvider(t)
	cliFetch := func(rawURL string) {
		t.Helper()
		req := request{Args: []string{"subscription", "fetch"}, URL: rawURL}
		if err := importSubscription(root, req, io.Discard, io.Discard, fetch); err != nil {
			t.Fatal(err)
		}
	}
	const path = "/private?token=subscription-secret"
	cliFetch(sourceURL)
	assertSubscriptionHit(t, hits, path, "Argus/XrayManager/github.com/MakksSh/Argus")
	const custom = "Legacy Test/3"
	p := sourcePanel(root)
	if res := sourceRequest(t, p, http.MethodPut, "subscriptions/default", map[string]any{"userAgent": custom}); res.Code != http.StatusOK {
		t.Fatalf("setting legacy User-Agent returned HTTP %d: %s", res.Code, res.Body)
	}
	cliFetch(sourceURL)
	assertSubscriptionHit(t, hits, path, custom)
	if err := importSubscription(root, request{Args: []string{"subscription", "import"}, Data: []byte(sourceLink)}, io.Discard, io.Discard, fetch); err != nil {
		t.Fatal(err)
	}
	cliFetch(sourceURL)
	assertSubscriptionHit(t, hits, path, custom)
	cliFetch("https://provider.example.invalid/new")
	assertSubscriptionHit(t, hits, "/new", "Argus/XrayManager/github.com/MakksSh/Argus")
}
