package engine

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/MakksSh/Argus/internal/supervisor"
)

func TestManagedRecovery(t *testing.T) {
	for _, scenario := range []string{"replay", "cancel", "resume"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d, p := runtimeFixture(t)
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			must(Enable(d))
			must(ReconcileBoot(d))
			done := make(chan error, 1)
			go func() { done <- supervisor.Serve(ctx, d, os.Getenv("ARGUS_XRAY")) }()
			defer func() { cancel(); must(<-done); must(os.Remove(d + "/" + serviceMarker)) }()
			dial := func() *supervisor.Session {
				for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
					c, e := supervisor.Dial(d)
					if e == nil {
						return c
					}
					time.Sleep(10 * time.Millisecond)
				}
				t.Fatal("no service")
				return nil
			}
			dial().Close()
			do := func(args ...string) {
				t.Helper()
				must(runtimeDispatch(d, args, runtimeAcceptConfig, runtimeNoTraffic))
			}
			do(runtimeApplyArgs(runtimeNodeA, p)...)
			b, e := runtimeCandidate(d, runtimeApplyArgs(runtimeNodeB, p)[1:])
			must(e)
			r := runtimeController{dir: d}
			must(r.load())
			s := r.state
			if scenario == "replay" {
				// Post-redo state: active B was verified and committed, but A was
				// restored in the window between journal publication and replay.
				s.Previous, s.Current = s.Current, b
				must(r.save(s))
				path := d + "/runtime/xray.sock"
				must(os.Rename(path, path+".away"))
				bootErr := ReconcileBoot(d)
				must(os.Rename(path+".away", path))
				if bootErr == nil {
					t.Fatal("accepted unreachable live supervisor")
				}
				must(ReconcileBoot(d))
			} else {
				s.Pending = &runtimePending{Restore: true}
				r.candidate = b.Config
				must(r.save(s))
				c := dial()
				defer c.Close()
				if scenario == "cancel" {
					r.session = c
					c.Close()
					if r.stop() == nil {
						t.Fatal("expected transport failure")
					}
					must(r.load())
					if r.state.Pending != nil && r.state.Pending.Restore {
						t.Fatal("restore intent survived attempted stop")
					}
					return
				}
				_, _, e = c.Do("stop")
				must(e)
				c.Close()
				do("apply")
			}
			marker, e := runtimeReadMarker(p)
			must(e)
			if marker != "fake-b" {
				t.Fatal(marker)
			}
		})
	}
}
