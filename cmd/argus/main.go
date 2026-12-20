package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MakksSh/Argus/internal/subscription"
)

type catalog struct {
	Nodes []subscription.Node `json:"nodes"`
}

func main() {
	subscription.SilenceCoreLogs()
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "help") {
		fmt.Println(`argus subscription import --file PATH | subscription fetch --url-file PRIVATE_FILE
argus nodes list                         ID protocol network security name
argus config generate --node ID --out NEW_FILE [--listen 127.0.0.1 --port 2081 --udp-address 127.0.0.1]
argus config validate --file FILE [--xray PATH]
argus apply --node ID [--listen 127.0.0.1 --port 2081 --udp-address 127.0.0.1]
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
	if err := os.MkdirAll(workdir, 0700); err != nil {
		return fmt.Errorf("create private work directory: %w", err)
	}
	dir, e := os.Open(workdir)
	if e != nil {
		return errors.New("cannot open state directory")
	}
	defer dir.Close()
	st, e := dir.Stat()
	l, le := os.Lstat(workdir)
	if e != nil || le != nil || !st.IsDir() || !os.SameFile(st, l) || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("ARGUS_WORKDIR must be a private directory owned by you (0700)")
	}
	if syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("state busy or locking unavailable")
	}
	switch args[0] {
	case "apply", "start", "stop", "restart", "rollback", "status", "test":
		return runtimeCommand(workdir, args)
	case "subscription":
		if len(args) < 2 || (args[1] != "import" && args[1] != "fetch") {
			return errors.New("usage: argus subscription import --file PATH | --url-file PATH")
		}
		if args[1] == "fetch" && (len(args) != 4 || args[2] != "--url-file") {
			return errors.New("fetch requires --url-file PATH")
		}
		return importSubscription(workdir, args[2:])
	case "nodes":
		if len(args) != 2 || args[1] != "list" {
			return errors.New("usage: argus nodes list")
		}
		return listNodes(workdir)
	case "config":
		if len(args) < 2 {
			return errors.New("usage: argus config generate|validate")
		}
		if args[1] == "generate" {
			return generateConfig(workdir, args[2:])
		}
		if args[1] == "validate" {
			return validateConfig(args[2:])
		}
		return errors.New("usage: argus config generate|validate")
	default:
		return errors.New("usage: argus subscription import|fetch, nodes list, config generate|validate, apply --node ID, start|stop|restart|rollback|status|test")
	}
}

func importSubscription(workdir string, args []string) error {
	flags := flag.NewFlagSet("subscription import", flag.ContinueOnError)
	filePath := flags.String("file", "", "local subscription text or base64 file")
	urlFile := flags.String("url-file", "", "0600 file containing an HTTPS subscription URL")
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("invalid arguments; see argus --help")
	}
	if (*filePath == "") == (*urlFile == "") {
		return errors.New("provide exactly one of --file and --url-file")
	}
	var input []byte
	var err error
	if *filePath != "" {
		f, e := os.Open(*filePath)
		if e != nil {
			return errors.New("cannot open subscription")
		}
		defer f.Close()
		input, err = io.ReadAll(io.LimitReader(f, (4<<20)+1))
		if len(input) > 4<<20 {
			return errors.New("subscription exceeds 4 MiB")
		}
	} else {
		fd, e := syscall.Open(*urlFile, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if e != nil {
			return errors.New("cannot open URL file")
		}
		f := os.NewFile(uintptr(fd), "subscription URL")
		defer f.Close()
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errors.New("URL source must be your private regular file (0600)")
		}
		rawURL, e := io.ReadAll(io.LimitReader(f, 8193))
		if e != nil || len(rawURL) > 8192 {
			return errors.New("invalid URL file")
		}
		input, err = fetchSubscription(strings.TrimSpace(string(rawURL)))
	}
	if err != nil {
		return fmt.Errorf("read subscription source: %w", err)
	}
	result, err := subscription.ImportText(string(input))
	for _, issue := range result.Issues {
		fmt.Fprintf(os.Stderr, "line %d: %s\n", issue.Line, issue.Reason)
	}
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(catalog{Nodes: result.Nodes})
	if err != nil {
		return err
	}
	path := filepath.Join(workdir, "catalog.json")
	if err := atomicPrivateWrite(path, encoded); err != nil {
		return err
	}
	fmt.Printf("accepted=%d rejected=%d skipped=%d\n", result.Accepted, result.Rejected, result.Skipped)
	return nil
}

func fetchSubscription(rawURL string) ([]byte, error) {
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
	request, err := http.NewRequest(http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, errors.New("invalid subscription request")
	}
	request.Header.Set("User-Agent", "Argus")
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

func listNodes(workdir string) error {
	items, err := readCatalog(workdir)
	if err != nil {
		return err
	}
	for _, node := range items.Nodes {
		fmt.Printf("%s\t%s\t%s\t%s\t%q\n", node.ID, node.Protocol, node.Network, node.Security, node.Name)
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
	if _, err := os.Lstat(*outPath); !os.IsNotExist(err) {
		return errors.New("use a new output path")
	}
	if err := publishPrivate(*outPath, encoded, false); err != nil {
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
		p, e := runtimeBinary()
		if e != nil {
			return e
		}
		*xrayPath = p
	}
	if err := validateXray(*xrayPath, *configPath); err != nil {
		return err
	}
	fmt.Println("configuration valid")
	return nil
}
func validateXray(binary, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "-test", "-config", path)
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		return errors.New("Xray validation failed or timed out")
	}
	return nil
}

func readCatalog(workdir string) (catalog, error) {
	data, err := os.ReadFile(filepath.Join(workdir, "catalog.json"))
	if err != nil {
		return catalog{}, errors.New("catalog unavailable; import a subscription first")
	}
	var result catalog
	if err := json.Unmarshal(data, &result); err != nil {
		return catalog{}, errors.New("catalog is corrupt; previous file was preserved")
	}
	return result, nil
}

func atomicPrivateWrite(path string, data []byte) error { return publishPrivate(path, data, true) }
func publishPrivate(path string, data []byte, replace bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return errors.New("could not create private output directory")
	}
	temp, err := os.CreateTemp(dir, ".argus-*.tmp")
	if err != nil {
		return errors.New("could not create private temporary file")
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return errors.New("could not restrict temporary file permissions")
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return errors.New("could not write private output")
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return errors.New("could not sync private output")
	}
	if err := temp.Close(); err != nil {
		return errors.New("could not close private output")
	}
	// Publish exports without replacing another writer's output, even across workdirs.
	install := os.Rename
	if !replace {
		install = os.Link
	}
	if err := install(tempPath, path); err != nil {
		return errors.New("could not atomically install private output")
	}
	return nil
}
