package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MakksSh/Argus/internal/core"
	"github.com/MakksSh/Argus/internal/engine"
	"github.com/MakksSh/Argus/internal/storage"
	"github.com/MakksSh/Argus/internal/subscription"
)

type catalog = core.Catalog

var buildVersion = "local"
var buildChannel = "local"
var buildCommit = "unknown"

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Printf("Argus %s channel=%s commit=%s\n", buildVersion, buildChannel, buildCommit)
		return
	}
	syscall.Umask(0077)
	subscription.SilenceCoreLogs()
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "help") {
		fmt.Println(`argus web-listen IP:PORT (manager stopped)
argus web-proxy https://domain[:port] IP [IP ...] | off (manager stopped)
argus web-password < PRIVATE_FILE  (manager stopped; 12-72 UTF-8 bytes)
argus service-init | xray-service | daemon [--supervised]
argus [--offline] COMMAND  (auto-connect to private argus.sock; config commands offline)
argus subscription import --file PATH | subscription fetch --url-file PRIVATE_FILE
argus nodes list                         ID protocol network security name
argus config generate --node ID --out NEW_FILE [--listen 127.0.0.1 --port 2081 --udp-address 127.0.0.1]
argus config validate --file FILE [--xray PATH]
argus connections | select --name NAME --node ID [--port PORT] [--revision N]
argus apply [--name NAME --node ID] [--revision N] [--listen 127.0.0.1 --port 2081 --udp-address 127.0.0.1]
argus status | test | rollback | start | restart | stop
apply runs HTTPS (api.ipify.org) and UDP DNS (1.1.1.1) via the selected node.
LAN: explicitly set --listen and --udp-address to the same private IPv4. No authentication!
Linux only. State: ARGUS_WORKDIR. Core: sibling xray or ARGUS_XRAY.`)
		return
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "argus:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: argus subscription import|fetch, nodes list, config generate|validate, apply --node ID, start|stop|restart|rollback|status|test")
	}
	workdir := os.Getenv("ARGUS_WORKDIR")
	if workdir == "" {
		home, e := os.UserHomeDir()
		if e != nil {
			return e
		}
		workdir = filepath.Join(home, ".local", "state", "argus")
	}
	return route(workdir, args)
}

func dispatch(workdir string, req request, out, diag io.Writer) error {
	args := req.Args
	if len(args) == 0 {
		return errors.New("empty command")
	}
	switch args[0] {
	case "connections":
		if len(args) != 1 {
			return errors.New("usage: argus connections")
		}
		return connections(workdir, out)
	case "apply", "select", "start", "stop", "restart", "rollback", "status", "test":
		return engine.Command(workdir, args, out)
	case "subscription":
		if len(args) != 2 {
			return errors.New("invalid subscription request")
		}
		return importSubscription(workdir, req, out, diag, fetchSubscription)
	case "nodes":
		if len(args) != 2 || args[1] != "list" {
			return errors.New("usage: argus nodes list")
		}
		return listNodes(workdir, out)
	default:
		return errors.New("usage: argus subscription import|fetch, nodes list, config generate|validate, apply --node ID, start|stop|restart|rollback|status|test")
	}
}

func prepare(args []string) (request, error) {
	if len(args) == 0 || args[0] != "subscription" {
		return request{Args: args}, nil
	}
	if len(args) != 4 || args[1] != "import" && args[1] != "fetch" || args[1] == "fetch" && args[2] != "--url-file" {
		return request{}, errors.New("usage: subscription import --file PATH | subscription fetch --url-file PRIVATE_FILE")
	}
	action := args[:2]
	args = args[2:]
	flags := flag.NewFlagSet("subscription import", flag.ContinueOnError)
	filePath := flags.String("file", "", "local subscription text or base64 file")
	urlFile := flags.String("url-file", "", "0600 file containing an HTTPS subscription URL")
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return request{}, errors.New("invalid arguments; see argus --help")
	}
	if (*filePath == "") == (*urlFile == "") {
		return request{}, errors.New("provide exactly one of --file and --url-file")
	}
	var input []byte
	var providerURL string
	var err error
	if *filePath != "" {
		f, e := os.Open(*filePath)
		if e != nil {
			return request{}, errors.New("cannot open subscription")
		}
		defer f.Close()
		input, err = io.ReadAll(io.LimitReader(f, (4<<20)+1))
		if len(input) > 4<<20 {
			return request{}, errors.New("subscription exceeds 4 MiB")
		}
	} else {
		fd, e := syscall.Open(*urlFile, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if e != nil {
			return request{}, errors.New("cannot open URL file")
		}
		f := os.NewFile(uintptr(fd), "subscription URL")
		defer f.Close()
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return request{}, errors.New("URL source must be your private regular file (0600)")
		}
		rawURL, e := io.ReadAll(io.LimitReader(f, 8193))
		if e != nil || len(rawURL) > 8192 {
			return request{}, errors.New("invalid URL file")
		}
		providerURL = strings.TrimSpace(string(rawURL))
		if providerURL == "" {
			return request{}, errors.New("invalid URL file")
		}
		action = []string{"subscription", "fetch"}
	}
	if err != nil {
		return request{}, errors.New("subscription read failed")
	}
	return request{Args: action, Data: input, URL: providerURL}, nil
}

type subscriptionFetcher func(rawURL, userAgent string) ([]byte, error)

func importSubscription(workdir string, req request, out, diag io.Writer, fetch subscriptionFetcher) error {
	input, providerURL := req.Data, req.URL
	switch req.Args[1] {
	case "fetch":
		if len(input) != 0 || providerURL == "" || len(providerURL) > 8192 {
			return errors.New("invalid fetch input")
		}

	case "import":
		if providerURL != "" || len(input) > 4<<20 {
			return errors.New("invalid subscription payload")
		}
	default:
		return errors.New("unknown subscription operation")
	}
	repo, e := core.Open(workdir)
	if e != nil {
		return e
	}
	if req.Args[1] == "fetch" {
		secrets, err := repo.Secrets()
		if err != nil {
			return err
		}
		input, err = fetch(providerURL, secrets.UserAgentForURL(core.Default, providerURL))
		if err != nil {
			return fmt.Errorf("read subscription source: %w", err)
		}
	}
	result, err := repo.Import(string(input), providerURL)
	for _, issue := range result.Issues {
		fmt.Fprintf(diag, "line %d: %s\n", issue.Line, issue.Reason)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "accepted=%d rejected=%d skipped=%d\n", result.Accepted, result.Rejected, result.Skipped)
	return nil
}

func fetchSubscription(rawURL, userAgent string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		return nil, errors.New("subscription URL must be HTTPS with a valid host and no userinfo")
	}
	if err := rejectPrivateTarget(parsed.Hostname()); err != nil {
		return nil, errors.New("subscription host is not a permitted public address")
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || host != parsed.Hostname() || port != "443" {
				return nil, errors.New("unexpected subscription connection target")
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, errors.New("subscription host lookup failed")
			}
			for _, ip := range ips {
				if !isPublicAddress(ip) {
					return nil, errors.New("subscription host resolved to a non-public address")
				}
			}
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
	}
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return downloadSubscription(client, parsed.String(), userAgent)
}

func downloadSubscription(client *http.Client, rawURL, userAgent string) ([]byte, error) {
	userAgent, err := subscription.NormalizeUserAgent(userAgent)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, errors.New("invalid subscription request")
	}
	request.Header.Set("User-Agent", userAgent)
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("subscription request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("subscription returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20+1))
	if err != nil {
		return nil, errors.New("subscription response could not be read")
	}
	if len(body) > 4<<20 {
		return nil, errors.New("subscription response exceeds 4 MiB")
	}
	return body, nil
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func isPublicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func rejectPrivateTarget(host string) error {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !isPublicAddress(ip) {
			return errors.New("private address")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return errors.New("host lookup failed")
	}
	for _, ip := range ips {
		if !isPublicAddress(ip) {
			return errors.New("private address")
		}
	}
	return nil
}

func listNodes(workdir string, out io.Writer) error {
	items, err := readCatalog(workdir)
	if err != nil {
		return err
	}
	for _, node := range items.Nodes {
		fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%q\n", node.ID, node.Protocol, node.Network, node.Security, node.Name)
	}
	return nil
}

func generateConfig(workdir string, args []string) error {
	flags := flag.NewFlagSet("config generate", flag.ContinueOnError)
	nodeID := flags.String("node", "", "explicit node ID")
	outPath := flags.String("out", "", "candidate JSON path")
	listen := flags.String("listen", "127.0.0.1", "SOCKS5 TCP bind address")
	udpAddress := flags.String("udp-address", "127.0.0.1", "SOCKS5 UDP relay address returned to clients")
	portText := flags.String("port", "2081", "SOCKS5 TCP port")
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("invalid arguments; see argus --help")
	}
	if *nodeID == "" || *outPath == "" {
		return errors.New("config generate requires --node and --out")
	}
	port, err := subscription.ParsePort(*portText)
	if err != nil {
		return err
	}
	items, err := readCatalog(workdir)
	if err != nil {
		return err
	}
	var selected *subscription.Node
	for i := range items.Nodes {
		if items.Nodes[i].ID == *nodeID {
			selected = &items.Nodes[i]
			break
		}
	}
	if selected == nil {
		return errors.New("requested node ID does not exist")
	}
	config, err := subscription.GenerateConfig(*selected, *listen, port, *udpAddress)
	if err != nil {
		return err
	}
	encoded, err := config.JSON()
	if err != nil {
		return err
	}
	if err := guardExport(workdir, *outPath); err != nil {
		return err
	}
	if _, err := os.Lstat(*outPath); !os.IsNotExist(err) {
		return errors.New("use a new output path")
	}
	if err := storage.PublishPrivate(*outPath, encoded, false); err != nil {
		return err
	}
	sum := sha256.Sum256(encoded)
	fmt.Println(hex.EncodeToString(sum[:]))
	return nil
}

func validateConfig(args []string) error {
	flags := flag.NewFlagSet("config validate", flag.ContinueOnError)
	configPath := flags.String("file", "", "candidate JSON path")
	xrayPath := flags.String("xray", "", "path to pinned Xray executable")
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("invalid arguments; see argus --help")
	}
	if *configPath == "" {
		return errors.New("--file required")
	}
	if *xrayPath == "" {
		p, e := engine.Binary()
		if e != nil {
			return e
		}
		*xrayPath = p
	}
	if err := engine.Validate(*xrayPath, *configPath); err != nil {
		return err
	}
	fmt.Println("configuration valid")
	return nil
}

func readCatalog(workdir string) (catalog, error) {
	repo, e := core.Open(workdir)
	if e != nil {
		return catalog{}, e
	}
	return repo.Catalog()
}

func connections(dir string, out io.Writer) error {
	repo, e := core.Open(dir)
	if e != nil {
		return e
	}
	cfg, e := repo.Settings()
	if e != nil {
		return e
	}
	s, e := repo.State()
	if e != nil {
		return e
	}
	fmt.Fprintf(out, "revision=%d generation=%d last_change=%s\n", cfg.Revision, s.Generation, s.LastChange)
	for _, c := range cfg.Connections {
		fmt.Fprintf(out, "desired\t%s\t%s\t%s:%d\t%s\n", c.Name, c.Node, c.Listen, c.Port, c.Relay)
	}
	for _, c := range s.Current.Routes() {
		fmt.Fprintf(out, "confirmed\t%s\t%s\t%s:%d\t%s\n", c.Name, c.Node, c.Listen, c.Port, c.Relay)
	}
	return nil
}

// A preview must not become a managed or launch file, even via a parent alias.
func guardExport(root, out string) error {
	parent, e := os.Stat(filepath.Dir(out))
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return errors.New("cannot inspect export directory")
	}
	for _, dir := range []string{"config", "data", "runtime", "backup", "."} {
		info, e := os.Stat(filepath.Join(root, dir))
		if e != nil {
			return errors.New("cannot verify managed paths")
		}
		if !os.SameFile(parent, info) {
			continue
		}
		name := filepath.Base(out)
		if dir != "." || strings.HasPrefix(name, "runtime-") || name == "runtime.json" || name == "catalog.json" {
			return errors.New("reserved Argus output path")
		}
	}
	return nil
}
