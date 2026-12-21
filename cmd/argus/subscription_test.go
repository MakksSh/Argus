package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/MakksSh/Argus/internal/core"
)

const sourceLink = "vless://11111111-1111-4111-8111-111111111111@node.example.invalid:443?encryption=none#test"
const sourceURL = "https://provider.example.invalid/private?token=subscription-secret"

func sourcePanel(root string) *panel {
	return &panel{root: root, host: "127.0.0.1:8090", sessions: map[string]session{
		"test-session": {csrf: "test-csrf", expires: time.Now().Add(time.Hour)},
	}}
}

func sourceRepo(t *testing.T, root string) *core.Repository {
	t.Helper()
	repo, err := core.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

func sourceRequest(t *testing.T, p *panel, method, path string, input map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	var body []byte
	if method != http.MethodGet {
		repo := sourceRepo(t, p.root)
		cfg, err := repo.Settings()
		if err != nil {
			t.Fatal(err)
		}
		state, err := repo.State()
		if err != nil {
			t.Fatal(err)
		}
		if input == nil {
			input = map[string]any{}
		}
		input["revision"], input["generation"] = cfg.Revision, state.Generation
		body, err = json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
	}
	origin := "http://" + p.host
	req := httptest.NewRequest(method, origin+"/api/v1/"+path, bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "argus_session", Value: "test-session"})
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", "test-csrf")
	res := httptest.NewRecorder()
	p.ServeHTTP(res, req)
	if strings.Contains(res.Body.String(), "subscription-secret") || strings.Contains(res.Body.String(), "provider.example.invalid") {
		t.Fatalf("%s %s exposed saved URL", method, path)
	}
	return res
}

func sourceWorkspace(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestSubscriptionUserAgentEditAndPersistence(t *testing.T) {
	root := sourceWorkspace(t)
	repo := sourceRepo(t, root)
	// The legacy import produces a version-1 secrets document with no User-Agent.
	if _, err := repo.Import(sourceLink, sourceURL); err != nil {
		t.Fatal(err)
	}
	p := sourcePanel(root)
	oldCatalog, err := repo.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	oldState, err := repo.State()
	if err != nil {
		t.Fatal(err)
	}
	assertUserAgent := func(p *panel, want string) {
		t.Helper()
		res := sourceRequest(t, p, http.MethodGet, "subscriptions", nil)
		var items []struct {
			ID, UserAgent string
			Remote        bool
		}
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &items) != nil || len(items) != 1 ||
			items[0].ID != core.Default || !items[0].Remote || items[0].UserAgent != want {
			t.Fatalf("want remote subscription with User-Agent %q, got HTTP %d: %s", want, res.Code, res.Body)
		}
	}
	assertUserAgent(p, "Argus/XrayManager/github.com/MakksSh/Argus")
	const custom = "Test Client/4.2 (Argus fixture)"
	res := sourceRequest(t, p, http.MethodPut, "subscriptions/default", map[string]any{"userAgent": custom})
	if res.Code != http.StatusOK {
		t.Fatalf("UA-only edit returned HTTP %d: %s", res.Code, res.Body)
	}
	assertUserAgent(p, custom)
	p = sourcePanel(root)
	assertUserAgent(p, custom)
	secrets, err := sourceRepo(t, root).Secrets()
	if err != nil || secrets.URLs[core.Default] != sourceURL {
		t.Fatal("UA-only edit did not retain the stored URL")
	}
	catalog, err := repo.Catalog()
	if err != nil || !reflect.DeepEqual(catalog, oldCatalog) {
		t.Fatal("UA-only edit changed the catalog")
	}
	state, err := repo.State()
	if err != nil || state.Generation != oldState.Generation+1 || state.LastImport != oldState.LastImport {
		t.Fatalf("UA-only edit did not advance the guard without reimporting: %+v, %v", state, err)
	}
	res = sourceRequest(t, p, http.MethodPut, "subscriptions/default", map[string]any{"userAgent": ""})
	if res.Code != http.StatusOK {
		t.Fatalf("UA reset returned HTTP %d: %s", res.Code, res.Body)
	}
	assertUserAgent(sourcePanel(root), "Argus/XrayManager/github.com/MakksSh/Argus")
}

func TestSubscriptionUserAgentRejectsInvalidInput(t *testing.T) {
	root := sourceWorkspace(t)
	repo := sourceRepo(t, root)
	if _, err := repo.Import(sourceLink, sourceURL); err != nil {
		t.Fatal(err)
	}
	p := sourcePanel(root)
	res := sourceRequest(t, p, http.MethodPut, "subscriptions/default", map[string]any{"userAgent": "WorkingClient/1"})
	if res.Code != http.StatusOK {
		t.Fatalf("valid setup edit returned HTTP %d: %s", res.Code, res.Body)
	}
	state, err := repo.State()
	if err != nil {
		t.Fatal(err)
	}
	before := sourceRequest(t, p, http.MethodGet, "subscriptions", nil).Body.String()
	for name, ua := range map[string]string{
		"newline": "Injected\r\nX-Header: value", "trailing control": "Client/1	", "NUL": "a\x00b",
		"DEL": "a\x7fb", "non-ASCII": "Client\u0085", "oversize": strings.Repeat("a", 257),
	} {
		t.Run(name, func(t *testing.T) {
			// A loopback URL is guaranteed not to cause an external request. It would
			// instead produce 502 if an invalid User-Agent got as far as fetching.
			res := sourceRequest(t, p, http.MethodPut, "subscriptions/default", map[string]any{"url": "https://127.0.0.1/unused", "userAgent": ua})
			if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "User-Agent") {
				t.Fatalf("invalid UA returned HTTP %d: %s", res.Code, res.Body)
			}
			got, err := repo.State()
			if err != nil || !reflect.DeepEqual(got, state) || sourceRequest(t, p, http.MethodGet, "subscriptions", nil).Body.String() != before {
				t.Fatal("invalid UA changed the saved subscription or state")
			}
		})
	}
}
