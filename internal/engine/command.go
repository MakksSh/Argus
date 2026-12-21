package engine

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"

	"github.com/MakksSh/Argus/internal/core"
	"github.com/MakksSh/Argus/internal/subscription"
)

const runtimeListen = core.Loopback

// The caller must hold the exclusive workdir lock for the entire command.
func Command(workdir string, args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "select" {
		_, e := planCommand(workdir, args[1:], true)
		return e
	}
	return dispatch(workdir, args, Validate, func(port int, relay string) error { return probe(out, port, relay) }, out)
}

func runtimeDispatch(workdir string, args []string, validate func(string, string) error, check func(int, string) error) error {
	return dispatch(workdir, args, validate, check, os.Stdout)
}

func dispatch(workdir string, args []string, validate func(string, string) error, check func(int, string) error, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: argus apply|start|stop|restart|rollback|status|test")
	}
	switch args[0] {
	case "apply": // Planning follows recovery, even when the desired node disappeared.
	case "start", "stop", "restart", "rollback", "status", "test":
		if len(args) != 1 {
			return fmt.Errorf("usage: argus %s", args[0])
		}
	default:
		return errors.New("usage: argus apply|start|stop|restart|rollback|status|test")
	}

	return execute(workdir, args[0], args[1:], validate, check, out)
}

func runtimeCandidate(workdir string, args []string) (*runtimeRevision, error) {
	return planCommand(workdir, args, false)
}

func planCommand(workdir string, args []string, selectOnly bool) (*runtimeRevision, error) {
	flags := flag.NewFlagSet("apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // flag errors may repeat secret input.
	name := flags.String("name", core.Default, "")
	expected := flags.String("revision", "", "")
	nodeID := flags.String("node", "", "")
	portText := flags.String("port", "2081", "")
	listen := flags.String("listen", runtimeListen, "")
	udp := flags.String("udp-address", runtimeListen, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return nil, errors.New("usage: argus apply --node FULLID [--port PORT] [--listen 127.0.0.1] [--udp-address IP]")
	}
	repo, err := core.Open(workdir)
	if err != nil {
		return nil, err
	}
	var revision *uint64
	if *expected != "" {
		v, e := strconv.ParseUint(*expected, 10, 64)
		if e != nil {
			return nil, errors.New("invalid revision")
		}
		revision = &v
	}
	if !selectOnly && (len(args) == 0 || *expected != "" && flags.NFlag() == 1) {
		return repo.Plan(revision)
	}
	if !runtimeHex(*nodeID, 24) {
		return nil, errors.New("apply requires a full node ID")
	}
	relay, err := netip.ParseAddr(*udp)
	if err != nil || !runtimeUsableRelay(relay) || *listen != runtimeBind(*udp) {
		return nil, errors.New("use 127.0.0.1 with loopback relay or matching private IPv4 --listen and --udp-address")
	}
	port, err := subscription.ParsePort(*portText)
	if err != nil {
		return nil, err
	}
	err = repo.Select(core.Connection{Name: *name, Node: *nodeID, Listen: *listen, Port: port, Relay: relay.String()}, revision)
	if err != nil || selectOnly {
		return nil, err
	}
	return repo.Plan(nil)
}

func runtimeHex(s string, size int) bool {
	if len(s) != size {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func runtimeUsableRelay(ip netip.Addr) bool {
	return ip.Is4() && (ip.IsLoopback() || ip.IsPrivate())
}
