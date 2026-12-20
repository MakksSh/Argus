package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const a = "vless://11111111-1111-4111-8111-111111111111@one.example.invalid:443?encryption=none#A"
const b = "vless://22222222-2222-4222-8222-222222222222@two.example.invalid:443?encryption=none#B"

func folder(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	return d
}

func open(t *testing.T, d string) *Repository {
	t.Helper()
	r, e := Open(d)
	if e != nil {
		t.Fatal(e)
	}
	return r
}

func read(t *testing.T, d, path string) []byte {
	t.Helper()
	v, e := os.ReadFile(filepath.Join(d, path))
	if e != nil {
		t.Fatal(e)
	}
	return v
}

func write(t *testing.T, d, path string, v []byte) {
	t.Helper()
	if e := os.WriteFile(filepath.Join(d, path), v, 0600); e != nil {
		t.Fatal(e)
	}
}

func TestSelectionsAndMissing(t *testing.T) {
	d := folder(t)
	r := open(t, d)
	const secret = "https://provider.example.invalid/private-source"
	result, e := r.Import(a+"\n"+b, secret)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Contains(read(t, d, secretsPath), []byte(secret)) {
		t.Fatal("missing secret")
	}
	for _, p := range []string{catalogPath, statePath, settingsPath} {
		if bytes.Contains(read(t, d, p), []byte(secret)) {
			t.Fatal("leak", p)
		}
	}
	first := Connection{"west", result.Nodes[0].ID, Loopback, 2081, Loopback}
	second := Connection{"east", result.Nodes[1].ID, Loopback, 2082, Loopback}
	var zero uint64
	if e = r.Select(first, &zero); e != nil {
		t.Fatal(e)
	}
	old := read(t, d, settingsPath)
	if e = r.Select(second, &zero); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	bad := second
	bad.Port = first.Port
	if e = r.Select(bad, nil); e == nil {
		t.Fatal("duplicate port")
	}
	if !bytes.Equal(old, read(t, d, settingsPath)) {
		t.Fatal("changed settings")
	}
	if e = r.Select(second, nil); e != nil {
		t.Fatal(e)
	}
	v, e := r.Plan(nil)
	if e != nil || !ValidRevision(v) || len(v.Routes()) != 2 {
		t.Fatal(e)
	}
	v.Config[0] = '!'
	r = open(t, d)
	v, e = r.Plan(nil)
	if e != nil || !ValidRevision(v) {
		t.Fatal("detached read")
	}
	if _, e = r.Import(b+"\nbroken", ""); e != nil {
		t.Fatal(e)
	}
	cat, e := r.Catalog()
	if e != nil || len(cat.Missing) != 1 || cat.Missing[0].ID != first.Node {
		t.Fatal("lost missing node")
	}
	if _, e = r.Plan(nil); e == nil {
		t.Fatal("missing route silently changed")
	}
	if _, e = r.Import(b+"\n"+a, ""); e != nil {
		t.Fatal(e)
	}
	again, e := r.Plan(nil)
	if e != nil || !bytes.Equal(again.Config, v.Config) {
		t.Fatal("not stable after reorder")
	}
}

func TestAdoptRepairAndRefuseCorruption(t *testing.T) {
	source := open(t, folder(t))
	res, e := source.Import(a+"\n"+b, "")
	if e != nil {
		t.Fatal(e)
	}
	c := Connection{Default, res.Nodes[0].ID, Loopback, 2081, Loopback}
	if e = source.Select(c, nil); e != nil {
		t.Fatal(e)
	}
	old, e := source.Plan(nil)
	if e != nil {
		t.Fatal(e)
	}
	old.Connections = nil
	d := folder(t)
	cat, _ := json.Marshal(map[string]any{"nodes": res.Nodes})
	runtime, _ := json.Marshal(map[string]any{"current": old, "pending": map[string]bool{"restore": true}})
	write(t, d, "catalog.json", cat)
	write(t, d, "runtime.json", runtime)
	for range 2 {
		r := open(t, d)
		s, e := r.State()
		if e != nil || s.Pending == nil || !s.Pending.Restore || !bytes.Equal(read(t, d, activePath), old.Config) || !bytes.Equal(read(t, d, "backup/runtime.json"), runtime) {
			t.Fatal("migration loss")
		}
	}
	write(t, d, activePath, []byte("broken"))
	write(t, d, catalogPath, []byte("broken"))
	r := open(t, d)
	if !bytes.Equal(read(t, d, activePath), old.Config) {
		t.Fatal("projection not repaired")
	}
	if _, e = r.Import(b, ""); e == nil {
		t.Fatal("overwrote damaged catalog")
	}
	for _, damage := range [][]byte{[]byte(`{"version":2}`), []byte("broken")} {
		write(t, d, statePath, damage)
		if _, e = Open(d); e == nil || !bytes.Equal(read(t, d, statePath), damage) || !bytes.Equal(read(t, d, activePath), old.Config) {
			t.Fatal("state damage not isolated")
		}
	}
	if e = os.Remove(filepath.Join(d, statePath)); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(d); e == nil {
		t.Fatal("old files replayed")
	}
}

func TestMigrationRejectsPartialOrUnknown(t *testing.T) {
	for _, raw := range []string{`{"version":3}`, `{"current":{}}`, `null`, `{"current":null,"previous":null}`, `{"process":{"token":"oops"}}`} {
		d := folder(t)
		write(t, d, "runtime.json", []byte(raw))
		if _, e := Open(d); e == nil {
			t.Errorf("adopted %s", raw)
		}
		if _, e := os.Stat(filepath.Join(d, statePath)); !os.IsNotExist(e) {
			t.Error("created state")
		}
	}
}

func TestRejectUnexpectedRuntimeSections(t *testing.T) {
	r := open(t, folder(t))
	res, e := r.Import(a, "")
	if e != nil {
		t.Fatal(e)
	}
	if e = r.Select(Connection{Default, res.Nodes[0].ID, Loopback, 2081, Loopback}, nil); e != nil {
		t.Fatal(e)
	}
	rev, e := r.Plan(nil)
	if e != nil {
		t.Fatal(e)
	}
	rev.Config = bytes.Replace(rev.Config, []byte(`"log":`), []byte(`"dns":{},"log":`), 1)
	if ValidRevision(rev) {
		t.Fatal("unexpected runtime section accepted")
	}
}

func TestLegacyVMessNoLongerInCatalog(t *testing.T) {
	const link = "vmess://11111111-1111-4111-8111-111111111111@example.com:443?type=tcp"
	source := open(t, folder(t))
	res, e := source.Import(link+"&encryption=auto#two", "")
	if e != nil {
		t.Fatal(e)
	}
	if e = source.Select(Connection{Default, res.Nodes[0].ID, Loopback, 2081, Loopback}, nil); e != nil {
		t.Fatal(e)
	}
	rev, e := source.Plan(nil)
	if e != nil {
		t.Fatal(e)
	}
	rev.Connections = nil
	rev.Node = "2a74dfc2c60148b2d059b349" // 369f4d1 explicit auto ID
	newer, e := source.Import(link+"#one", "")
	if e != nil {
		t.Fatal(e)
	}
	d := folder(t)
	data, _ := json.Marshal(map[string]any{"nodes": newer.Nodes})
	write(t, d, "catalog.json", data)
	data, _ = json.Marshal(map[string]any{"current": rev, "previous": rev})
	write(t, d, "runtime.json", data)
	r := open(t, d)
	s, e := r.State()
	if e != nil {
		t.Fatal(e)
	}
	p, e := r.Plan(nil)
	if e != nil || p.Node != newer.Nodes[0].ID || s.Current.Node != p.Node || s.Previous.Node != p.Node {
		t.Fatalf("lost VMess mapping: %v", e)
	}
}
