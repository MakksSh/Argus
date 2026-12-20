package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	probeTimeout   = 15 * time.Second
	probeIPURL     = "https://api.ipify.org"
	probeDNSServer = "1.1.1.1:53"
	probeDNSName   = "\x07example\x03com\x00"
	probeDNSQType  = 1   // A
	probeDNSQClass = 1   // IN
	probeDNSMax    = 512 // No EDNS in the query.
)

type probeFailure struct {
	stage string
	cause error
}

func (e *probeFailure) Error() string           { return e.cause.Error() }
func (e *probeFailure) Unwrap() error           { return e.cause }
func checkTraffic(port int, relay string) error { return probe(os.Stdout, port, relay) }
func probe(out io.Writer, port int, relay string) error {
	start := time.Now()
	ctx, cancel := context.WithDeadline(context.Background(), start.Add(probeTimeout))
	defer cancel()
	if port < 1 || port > 65535 {
		return errors.New("invalid SOCKS5 port")
	}
	relayIP, err := netip.ParseAddr(relay)
	if err != nil || !probeUsableIPv4(relayIP) {
		return errors.New("expected UDP relay must be a usable IPv4 address")
	}
	dns := os.Getenv("ARGUS_CHECK_DNS")
	if dns == "" {
		dns = probeDNSServer
	}
	dnsAddr, err := netip.ParseAddrPort(dns)
	if err != nil || dnsAddr.Port() == 0 || !probeUsableIPv4(dnsAddr.Addr()) {
		return errors.New("ARGUS_CHECK_DNS must be a usable IPv4 address and port")
	}
	proxy := net.JoinHostPort(runtimeBind(relay), strconv.Itoa(port))
	ip, err := probeHTTPS(ctx, proxy)
	if err != nil {
		return &probeFailure{"HTTPS", err}
	}
	bound, err := probeUDP(ctx, proxy, relayIP, dnsAddr)
	if err != nil {
		return &probeFailure{"UDP/DNS", err}
	}
	fmt.Fprintf(out, "ip=%s latency=%s tcp/https=ok udp=ok relay=%s relay_status=ok\n", ip, time.Since(start).Round(time.Millisecond), bound)
	return nil
}

func probeUsableIPv4(ip netip.Addr) bool {
	return ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() && ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func probeHTTPS(ctx context.Context, proxy string) (netip.Addr, error) {
	target := os.Getenv("ARGUS_CHECK_URL")
	defaultTarget := target == ""
	if defaultTarget {
		target = probeIPURL
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return netip.Addr{}, errors.New("ARGUS_CHECK_URL must be an HTTPS URL without userinfo or a fragment")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return netip.Addr{}, errors.New("could not create HTTPS probe request")
	}
	tlsConfig, err := probeTLSConfig(ctx, os.Getenv("ARGUS_CHECK_CA"))
	if err != nil {
		return netip.Addr{}, err
	}
	transport := &http.Transport{
		Proxy:                  http.ProxyURL(&url.URL{Scheme: "socks5h", Host: proxy}),
		TLSClientConfig:        tlsConfig,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			// Transport may detach the dial context's deadline; retain the shared
			// deadline on the socket for SOCKS negotiation and TLS as well.
			return probeDial(ctx, dialCtx, addr)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return netip.Addr{}, errors.New("TCP/HTTPS: TLS certificate verification failed")
		}
		return netip.Addr{}, probeIOError(ctx, "TCP/HTTPS request through SOCKS5", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("TCP/HTTPS: probe endpoint returned HTTP %d", resp.StatusCode)
	}
	const bodyLimit = 256
	body, err := io.ReadAll(io.LimitReader(resp.Body, bodyLimit+1))
	if err != nil {
		return netip.Addr{}, probeIOError(ctx, "TCP/HTTPS response read", err)
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if len(body) > bodyLimit || err != nil || ip.Zone() != "" {
		return netip.Addr{}, errors.New("TCP/HTTPS: expected a plain IP address")
	}
	ip = ip.Unmap()
	if defaultTarget && (!ip.IsGlobalUnicast() || ip.IsPrivate()) {
		return netip.Addr{}, errors.New("TCP/HTTPS: expected a public IP address")
	}
	return ip, nil
}

func probeTLSConfig(ctx context.Context, ca string) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca == "" {
		return config, nil // Use system roots.
	}
	const maxPEM = 1 << 20
	pem := []byte(ca)
	if !strings.Contains(ca, "-----BEGIN CERTIFICATE-----") {
		// A filesystem stall must not extend the network probe's total budget.
		result := make(chan []byte, 1)
		go func() {
			var data []byte
			if info, err := os.Stat(ca); err == nil && info.Mode().IsRegular() && info.Size() <= maxPEM {
				if file, err := os.Open(ca); err == nil {
					defer file.Close()
					data, err = io.ReadAll(io.LimitReader(file, maxPEM+1))
					if err != nil {
						data = nil
					}
				}
			}
			result <- data
		}()
		select {
		case <-ctx.Done():
			return nil, errors.New("ARGUS_CHECK_CA: timed out")
		case pem = <-result:
		}
	}
	config.RootCAs = x509.NewCertPool()
	if len(pem) > maxPEM || !config.RootCAs.AppendCertsFromPEM(pem) {
		return nil, errors.New("ARGUS_CHECK_CA must provide readable PEM certificates")
	}
	return config, nil
}

func probeDial(budget, dialCtx context.Context, addr string) (net.Conn, error) {
	deadline, _ := budget.Deadline()
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.DialContext(dialCtx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func probeIOError(ctx context.Context, stage string, err error) error {
	var netErr net.Error
	if ctx.Err() == context.DeadlineExceeded || errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return fmt.Errorf("%s: timed out", stage)
	}
	// Do not return library errors that can embed configured URLs, addresses, or paths.
	return fmt.Errorf("%s: failed", stage)
}

func probeUDP(ctx context.Context, proxy string, relay netip.Addr, dns netip.AddrPort) (netip.AddrPort, error) {
	var none netip.AddrPort
	// The relay can be on a different interface than the loopback TCP point.
	// An untransmitted UDP dial discovers the route's source IP so the SOCKS
	// request can advertise the actual client socket instead of the TCP peer.
	route, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(relay, 9)))
	if err != nil {
		return none, probeIOError(ctx, "UDP relay route", err)
	}
	localIP := route.LocalAddr().(*net.UDPAddr).IP
	route.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP})
	if err != nil {
		return none, probeIOError(ctx, "UDP client bind", err)
	}
	defer udp.Close()
	deadline, _ := ctx.Deadline()
	if err := udp.SetDeadline(deadline); err != nil {
		return none, probeIOError(ctx, "UDP client deadline", err)
	}

	control, err := probeDial(ctx, ctx, proxy)
	if err != nil {
		return none, probeIOError(ctx, "UDP ASSOCIATE SOCKS5 connection", err)
	}
	defer control.Close() // The relay needs the TCP association while the datagram is in flight.
	bound, err := probeAssociate(ctx, control, udp.LocalAddr().(*net.UDPAddr).AddrPort(), relay)
	if err != nil {
		return none, err
	}

	query := make([]byte, 12, 12+len(probeDNSName)+4)
	rand.Read(query[:2])
	query[2], query[5] = 1, 1 // RD, QDCOUNT=1.
	query = append(query, probeDNSName...)
	query = binary.BigEndian.AppendUint16(query, probeDNSQType)
	query = binary.BigEndian.AppendUint16(query, probeDNSQClass)
	var header [10]byte
	probePutIPv4(header[3:], dns)
	if _, err := udp.WriteToUDPAddrPort(append(header[:], query...), bound); err != nil {
		return none, probeIOError(ctx, "UDP DNS send through relay", err)
	}
	var packet [len(header) + probeDNSMax + 1]byte // One extra byte detects oversize datagrams.
	for {
		n, from, err := udp.ReadFromUDPAddrPort(packet[:])
		if err != nil {
			return none, probeIOError(ctx, "UDP DNS reply through relay", err)
		}
		if from != bound {
			continue
		}
		if n < len(header) || !bytes.Equal(packet[:len(header)], header[:]) {
			return none, errors.New("UDP DNS: invalid SOCKS5 reply header or unexpected DNS source")
		}
		if err := probeValidateDNS(packet[len(header):n], binary.BigEndian.Uint16(query)); err != nil {
			return none, err
		}
		return bound, nil
	}
}

func probePutIPv4(dst []byte, addr netip.AddrPort) {
	dst[0] = 1 // ATYP=IPv4.
	ip := addr.Addr().As4()
	copy(dst[1:5], ip[:])
	binary.BigEndian.PutUint16(dst[5:7], addr.Port())
}

func probeAssociate(ctx context.Context, control net.Conn, client netip.AddrPort, relay netip.Addr) (netip.AddrPort, error) {
	var none netip.AddrPort
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		return none, probeIOError(ctx, "UDP ASSOCIATE SOCKS5 greeting", err)
	}
	var method [2]byte
	if _, err := io.ReadFull(control, method[:]); err != nil {
		return none, probeIOError(ctx, "UDP ASSOCIATE SOCKS5 method read", err)
	}
	if method != [2]byte{5, 0} {
		return none, errors.New("UDP ASSOCIATE: SOCKS5 no-auth method not accepted")
	}
	request := [10]byte{5, 3, 0}
	probePutIPv4(request[3:], client)
	if _, err := control.Write(request[:]); err != nil {
		return none, probeIOError(ctx, "UDP ASSOCIATE request", err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(control, reply[:4]); err != nil {
		return none, probeIOError(ctx, "UDP ASSOCIATE reply", err)
	}
	if reply[0] != 5 || reply[2] != 0 {
		return none, errors.New("UDP ASSOCIATE: invalid SOCKS5 reply")
	}
	if reply[1] != 0 {
		return none, fmt.Errorf("UDP ASSOCIATE: SOCKS5 rejected the request (status %d)", reply[1])
	}
	if reply[3] != 1 {
		return none, errors.New("UDP ASSOCIATE: expected an IPv4 relay reply")
	}
	if _, err := io.ReadFull(control, reply[4:]); err != nil {
		return none, probeIOError(ctx, "UDP ASSOCIATE relay address read", err)
	}
	if netip.AddrFrom4([4]byte(reply[4:8])) != relay {
		return none, errors.New("UDP ASSOCIATE: returned relay IPv4 does not match the configured relay")
	}
	port := binary.BigEndian.Uint16(reply[8:])
	if port == 0 {
		return none, errors.New("UDP ASSOCIATE: returned relay port is zero")
	}
	return netip.AddrPortFrom(relay, port), nil
}

func probeValidateDNS(msg []byte, id uint16) error {
	if len(msg) < 12 || len(msg) > probeDNSMax {
		return errors.New("UDP DNS: invalid reply size")
	}
	if binary.BigEndian.Uint16(msg) != id {
		return errors.New("UDP DNS transaction ID does not match the query")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 || flags&(0x7800|0x0200|0x0040|0x000f) != 0 { // QR, opcode, TC, reserved Z, RCODE.
		return errors.New("UDP DNS: expected a complete successful query reply")
	}
	if binary.BigEndian.Uint16(msg[4:]) != 1 {
		return errors.New("UDP DNS: expected one echoed question")
	}
	name, off := probeReadDNSName(msg, 12)
	if name != probeDNSName || off+4 > len(msg) || binary.BigEndian.Uint16(msg[off:]) != probeDNSQType || binary.BigEndian.Uint16(msg[off+2:]) != probeDNSQClass {
		return errors.New("UDP DNS: question does not match example.com IN A")
	}
	off += 4
	answers := int(binary.BigEndian.Uint16(msg[6:]))
	records := answers + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	found := false
	malformed := errors.New("UDP DNS: malformed resource record")
	for i := 0; i < records; i++ {
		owner, next := probeReadDNSName(msg, off)
		if owner == "" || next+10 > len(msg) {
			return malformed
		}
		rdataLen := int(binary.BigEndian.Uint16(msg[next+8:]))
		off = next + 10 + rdataLen
		if off > len(msg) {
			return malformed
		}
		if i < answers && owner == probeDNSName && binary.BigEndian.Uint16(msg[next:]) == probeDNSQType && binary.BigEndian.Uint16(msg[next+2:]) == probeDNSQClass {
			if rdataLen != 4 {
				return malformed
			}
			found = true
		}
	}
	if off != len(msg) {
		return malformed
	}
	if !found {
		return errors.New("UDP DNS: missing example.com IN A answer")
	}
	return nil
}

// probeReadDNSName returns a canonical ASCII-case-folded wire name and the
// offset past its encoded form. An empty string denotes an invalid name.
func probeReadDNSName(msg []byte, pos int) (string, int) {
	var name [255]byte
	length, next, limit := 0, 0, len(msg)
	for pos < limit {
		n := int(msg[pos])
		switch {
		case n == 0:
			if next == 0 {
				next = pos + 1
			}
			return string(name[:length+1]), next
		case n&0xc0 == 0xc0:
			if pos+1 >= limit {
				return "", 0
			}
			pointer := ((n & 0x3f) << 8) | int(msg[pos+1])
			if pointer < 12 || pointer >= pos {
				return "", 0
			}
			if next == 0 {
				next = pos + 2
			}
			pos, limit = pointer, pos // Pointers may only refer to prior names.
		case n <= 63 && pos+1+n <= limit && length+1+n < len(name):
			name[length] = byte(n)
			length++
			for _, c := range msg[pos+1 : pos+1+n] {
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				name[length] = c
				length++
			}
			pos += 1 + n
		default:
			return "", 0
		}
	}
	return "", 0
}
