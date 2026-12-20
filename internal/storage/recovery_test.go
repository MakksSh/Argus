package storage

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const (
	configPath  = "config/argus.json"
	catalogPath = "data/catalog.json"
	activePath  = "runtime/active.json"
	pendingPath = "runtime/pending.json"
	backupPath  = "backup/runtime.json"
)

func TestInterruptedCommit(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		firstWrite                        bool
		preConfig, preCatalog, prePending string
	}{
		{"journal-staged", true, "", "", ""},
		{"journal-published", true, "", "", ""},
		{"target-staged", true, "", "", ""},
		{"first-target-applied", false, `{"new":true}`, `[]`, `true`},
		{"all-targets-applied", false, `{"new":true}`, `[1]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := testRoot(t)
			if !tc.firstWrite {
				s := openTest(t, root)
				must(t, s.Commit(map[string][]byte{configPath: []byte(`{}`), catalogPath: []byte(`[]`), pendingPath: []byte(`true`), backupPath: []byte(`"untouched"`)}))
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestCrashHelper$")
			cmd.Env = append(os.Environ(), "ARGUS_STORAGE_TEST_ROOT="+root, "ARGUS_STORAGE_TEST_PHASE="+tc.name)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 73 {
				t.Fatalf("child did not reach checkpoint: %v\n%s", err, out)
			}
			assertDisk(t, root, configPath, tc.preConfig)
			assertDisk(t, root, catalogPath, tc.preCatalog)
			assertDisk(t, root, pendingPath, tc.prePending)
			j, err := os.ReadFile(filepath.Join(root, "backup", journalName))
			if tc.name == "journal-staged" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("journal prematurely published: %v", err)
				}
				// Simulate failure during the earlier write, not just after fsync.
				writeFixture(t, root, "backup/"+scratchName, []byte("partial"))
			} else if err != nil || len(j) == 0 {
				t.Fatalf("crash missed published journal: %v", err)
			}
			if tc.name == "target-staged" {
				assertDisk(t, root, "config/"+scratchName, `{"new":true}`)
			}

			s := openTest(t, root)
			if tc.name == "journal-staged" {
				assertRead(t, s, configPath, "")
				assertRead(t, s, catalogPath, "")
			} else {
				assertRead(t, s, configPath, `{"new":true}`)
				assertRead(t, s, catalogPath, `[1]`)
				assertRead(t, s, activePath, " null\n")
			}
			assertRead(t, s, pendingPath, "")
			if !tc.firstWrite {
				assertRead(t, s, backupPath, `"untouched"`)
			}
			assertClean(t, root)
			openTest(t, root)
		})
	}
}

func TestCrashHelper(t *testing.T) {
	root := os.Getenv("ARGUS_STORAGE_TEST_ROOT")
	if root == "" {
		return
	}
	s := openTest(t, root)
	step := 0
	must(t, s.commit(map[string][]byte{
		configPath: []byte(`{"new":true}`), catalogPath: []byte(`[1]`), activePath: []byte(" null\n"), pendingPath: nil,
	}, func(p phase) {
		if p == targetApplied {
			step++
		}
		when := os.Getenv("ARGUS_STORAGE_TEST_PHASE")
		if (p == journalStaged && when == "journal-staged") ||
			(p == journalPublished && when == "journal-published") ||
			(p == targetStaged && when == "target-staged") ||
			(p == targetApplied && step == 1 && when == "first-target-applied") ||
			(p == targetApplied && step == 4 && when == "all-targets-applied") {
			os.Exit(73)
		}
	}))
	t.Fatal("requested crash checkpoint was not reached")
}

func TestMalformedJournalLeavesStateUntouched(t *testing.T) {
	first := change{id: 0, data: []byte(`{"new":true}`)}
	valid := encodeJournal([]change{first, {id: 2, data: []byte(`[1]`)}})
	badChecksum := bytes.Clone(valid)
	badChecksum[len(badChecksum)-1] ^= 1
	badVersion := bytes.Clone(valid)
	badVersion[len(journalMagic)-1]++
	for _, tc := range []struct {
		name  string
		bytes []byte
	}{
		{"checksum", badChecksum}, {"unknown-version", badVersion}, {"truncated", valid[:len(valid)-1]},
		{"duplicate", encodeJournal([]change{first, first})},
		{"forbidden-path-id", encodeJournal([]change{first, {id: 255, data: []byte(`null`)}})},
		{"invalid-json", encodeJournal([]change{first, {id: 2, data: []byte(`{`)}})},
		{"empty", encodeJournal(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := testRoot(t)
			s := openTest(t, root)
			must(t, s.Commit(map[string][]byte{configPath: []byte(`{}`), catalogPath: []byte(`[]`)}))
			writeFixture(t, root, "backup/"+journalName, tc.bytes)
			writeFixture(t, root, "config/"+scratchName, []byte("interrupted"))
			if _, err := Open(root); err == nil {
				t.Fatal("accepted malformed journal")
			}
			assertDisk(t, root, configPath, `{}`)
			assertDisk(t, root, catalogPath, `[]`)
			assertDisk(t, root, "config/"+scratchName, "interrupted")
			assertDisk(t, root, "backup/"+journalName, string(tc.bytes))
		})
	}
}

func TestCommitIOErrorRequiresRecovery(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("after-publication=%t", late), func(t *testing.T) {
			root := testRoot(t)
			s := openTest(t, root)
			other := openTest(t, root)
			stale := []byte("abandoned staging bytes")
			if !late {
				writeFixture(t, root, "backup/"+scratchName, stale)
			}
			err := s.commit(map[string][]byte{configPath: []byte(`1`), catalogPath: []byte(`2`)}, func(p phase) {
				if late && p == journalPublished {
					writeFixture(t, root, "data/"+scratchName, stale)
				}
			})
			if !errors.Is(err, os.ErrExist) {
				t.Fatalf("Commit error = %v; want staging collision", err)
			}
			if _, err := s.Read(configPath); !errors.Is(err, errReopen) {
				t.Fatalf("original store Read error = %v; want reopen", err)
			}
			assertDisk(t, root, catalogPath, "")
			if late {
				assertDisk(t, root, configPath, `1`)
				if _, err := other.Read(configPath); !errors.Is(err, errReopen) {
					t.Fatalf("second store Read error = %v; want reopen", err)
				}
				s = openTest(t, root)
				assertRead(t, s, configPath, `1`)
				assertRead(t, s, catalogPath, `2`)
			} else {
				s = openTest(t, root)
				assertRead(t, s, configPath, "")
				assertRead(t, s, catalogPath, "")
			}
			assertClean(t, root)
		})
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func writeFixture(t *testing.T, root, name string, b []byte) {
	t.Helper()
	must(t, os.WriteFile(filepath.Join(root, name), b, 0o600))
}

func assertDisk(t *testing.T, root, name, want string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(root, name))
	if want == "" {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("disk %s: %v; want not exist", name, err)
		}
	} else if err != nil || string(got) != want {
		t.Fatalf("disk %s: %q, %v; want %q", name, got, err, want)
	}
}

func assertClean(t *testing.T, root string) {
	t.Helper()
	assertDisk(t, root, "backup/"+journalName, "")
	for _, d := range []string{"config", "data", "runtime", "backup"} {
		assertDisk(t, root, d+"/"+scratchName, "")
	}
}
