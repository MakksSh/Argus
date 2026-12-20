package engine

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPersistentRevisions(t *testing.T) {
	dir, port := runtimeFixture(t)
	read := func(path string) []byte {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(dir, path))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	apply := func(node string, check func(int, string) error) error {
		return runtimeDispatch(dir, runtimeApplyArgs(node, port), runtimeAcceptConfig, check)
	}
	if e := apply(runtimeNodeA, runtimeNoTraffic); e != nil {
		t.Fatal(e)
	}
	old := read("runtime/active.json")
	if !bytes.Equal(read("backup/catalog.json"), read("catalog.json")) {
		t.Fatal("wrong migration backup")
	}
	if e := apply(runtimeNodeB, func(int, string) error {
		if bytes.Contains(read("runtime/pending.json"), []byte("10002")) {
			if !bytes.Equal(old, read("runtime/active.json")) {
				t.Fatal("early promotion")
			}
			return errors.New("reject")
		}
		return nil
	}); e == nil {
		t.Fatal("failed check accepted")
	}
	if !bytes.Equal(old, read("runtime/active.json")) || !bytes.Contains(read("config/argus.json"), []byte(runtimeNodeB)) {
		t.Fatal("desired and confirmed states conflated")
	}
	if _, e := os.Stat(filepath.Join(dir, "runtime/pending.json")); !os.IsNotExist(e) {
		t.Fatal("stale candidate")
	}
	if e := apply(runtimeNodeB, runtimeNoTraffic); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(old, read("runtime/previous.json")) {
		t.Fatal("previous lost")
	}
}

func TestApplyRecoversBeforePlanningMissingSelection(t *testing.T) {
	d, p := runtimeFixture(t)
	if e := runtimeDispatch(d, runtimeApplyArgs(runtimeNodeA, p), runtimeAcceptConfig, runtimeNoTraffic); e != nil {
		t.Fatal(e)
	}
	r := runtimeController{dir: d, validate: runtimeAcceptConfig, check: runtimeNoTraffic}
	if e := r.load(); e != nil {
		t.Fatal(e)
	}
	bad, e := runtimeCandidate(d, runtimeApplyArgs(runtimeNodeB, p)[1:])
	if e != nil {
		t.Fatal(e)
	}
	s := r.state
	s.Pending = &runtimePending{Restore: true}
	r.candidate = bad.Config
	if e = r.save(s); e != nil {
		t.Fatal(e)
	}
	if e = r.discard(); e != nil {
		t.Fatal(e)
	}
	if e = r.launch(os.Getenv("ARGUS_XRAY"), bad); e != nil {
		t.Fatal(e)
	}
	if marker, _ := runtimeReadMarker(p); marker != "fake-b" {
		t.Fatal(marker)
	}
	if _, e = r.repo.Import("vless://11111111-1111-4111-8111-111111111111@example.invalid:443?encryption=none", ""); e != nil {
		t.Fatal(e)
	}
	if e = runtimeDispatch(d, []string{"apply"}, runtimeAcceptConfig, runtimeNoTraffic); e == nil {
		t.Fatal("missing candidate accepted")
	}
	if marker, _ := runtimeReadMarker(p); marker != "fake-a" {
		t.Fatal("unconfirmed process still serving", marker)
	}
}
