package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const probeFixtureQuestion = "\x07example\x03com\x00\x00\x01\x00\x01"
const probeFixtureA = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x02"

func TestCheckTraffic(t *testing.T) {
	for _, tc := range []struct {
		name, host, relay, body, want string
		badDNS, inlineCA, untrusted   bool
	}{
		{name: "verified HTTPS and UDP"},
		{name: "TLS name mismatch", host: "probe.invalid", want: "certificate"},
		{name: "TLS untrusted", untrusted: true, want: "certificate"},
		{name: "invalid IP body", body: "secret-not-an-IP", want: "IP address"},
		{name: "wrong relay", relay: "127.0.0.1", want: "relay IPv4"},
		{name: "wrong DNS transaction", badDNS: true, inlineCA: true, want: "DNS transaction"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := tc.host
			if host == "" {
				host = "probe.example.com"
			}
			relay := tc.relay
			if relay == "" {
				relay = "127.0.0.2"
			}
			body := tc.body
			if body == "" {
				body = "192.0.2.1\n"
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/secret-probe-path" || r.TLS.ServerName != host {
					t.Error("HTTPS request did not reach the synthetic TLS target with expected SNI and path")
				}
				fmt.Fprint(w, body)
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.StartTLS()
			defer server.Close()
			cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			caPath := filepath.Join(t.TempDir(), "probe-ca.pem")
			if err := os.WriteFile(caPath, cert, 0600); err != nil {
				t.Fatal(err)
			}
			target := server.Listener.Addr().String()
			_, port, err := net.SplitHostPort(target)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("ARGUS_CHECK_URL", "https://"+net.JoinHostPort(host, port)+"/secret-probe-path?token=secret-token")
			switch {
			case tc.inlineCA:
				t.Setenv("ARGUS_CHECK_CA", string(cert))
			case tc.untrusted:
				t.Setenv("ARGUS_CHECK_CA", "")
			default:
				t.Setenv("ARGUS_CHECK_CA", caPath)
			}
			// Environment proxies must never take precedence over the requested SOCKS endpoint.
			t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
			t.Setenv("NO_PROXY", "*")

			dns := probeTestListenUDP(t, "127.0.0.1")
			udpRelay := probeTestListenUDP(t, "127.0.0.2")
			dnsAddr := dns.LocalAddr().(*net.UDPAddr).AddrPort()
			relayAddr := udpRelay.LocalAddr().(*net.UDPAddr).AddrPort()
			t.Setenv("ARGUS_CHECK_DNS", dnsAddr.String())
			clientAddr := make(chan netip.AddrPort, 1)
			if tc.want == "" || tc.badDNS {
				probeTestUDPWorkers(t, dns, udpRelay, clientAddr, tc.badDNS)
			}
			proxyPort := probeTestSOCKS(t, host, target, relayAddr, clientAddr, tc.want == "" || tc.badDNS || tc.relay != "")
			err = checkTraffic(proxyPort, relay)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("checkTraffic error = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), host) {
				t.Fatalf("checkTraffic exposed private endpoint or payload: %v", err)
			}
		})
	}
}

func probeTestListenUDP(t *testing.T, ip string) *net.UDPConn {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func probeTestUDPWorkers(t *testing.T, dns, relay *net.UDPConn, clientAddr <-chan netip.AddrPort, badDNS bool) {
	t.Helper()
	probeTestWorker(t, func() error {
		var packet [512]byte
		n, from, err := dns.ReadFromUDPAddrPort(packet[:])
		if err != nil {
			return err
		}
		if n != 12+len(probeFixtureQuestion) || !bytes.Equal(packet[2:12], []byte{1, 0, 0, 1, 0, 0, 0, 0, 0, 0}) || string(packet[12:n]) != probeFixtureQuestion {
			return fmt.Errorf("unexpected DNS query: %x", packet[:n])
		}
		packet[2], packet[3], packet[7] = 0x81, 0x80, 1 // QR, RD, RA, one answer.
		if badDNS {
			packet[0] ^= 0x01
		}
		_, err = dns.WriteToUDPAddrPort(append(packet[:n], probeFixtureA...), from)
		return err
	})
	probeTestWorker(t, func() error {
		var packet [512]byte
		n, from, err := relay.ReadFromUDPAddrPort(packet[:])
		if err != nil {
			return err
		}
		select {
		case advertised := <-clientAddr:
			if from != advertised {
				return fmt.Errorf("client sent UDP from %s but advertised %s", from, advertised)
			}
		default:
			return errors.New("UDP packet arrived without an association")
		}
		dnsAddr := dns.LocalAddr().(*net.UDPAddr)
		header := append([]byte{0, 0, 0, 1}, dnsAddr.IP.To4()...)
		header = binary.BigEndian.AppendUint16(header, uint16(dnsAddr.Port))
		if n <= len(header) || !bytes.Equal(packet[:len(header)], header) {
			return fmt.Errorf("unexpected SOCKS5 UDP header: %x", packet[:n])
		}
		upstream, err := net.DialUDP("udp4", nil, dnsAddr)
		if err != nil {
			return err
		}
		defer upstream.Close()
		if err := upstream.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
		if _, err := upstream.Write(packet[len(header):n]); err != nil {
			return err
		}
		n, err = upstream.Read(packet[len(header):])
		if err != nil {
			return err
		}
		_, err = relay.WriteToUDPAddrPort(packet[:len(header)+n], from)
		return err
	})
	t.Cleanup(func() { dns.Close(); relay.Close() })
}

func probeTestSOCKS(t *testing.T, host, target string, relay netip.AddrPort, clientAddr chan<- netip.AddrPort, expectUDP bool) int {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	probeTestWorker(t, func() error {
		tcp, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		err = probeTestTunnel(tcp, host, target)
		tcp.Close()
		if err != nil || !expectUDP {
			return err
		}
		control, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		defer control.Close()
		if err := probeTestNegotiate(control); err != nil {
			return err
		}
		var request [10]byte
		if _, err := io.ReadFull(control, request[:]); err != nil {
			return err
		}
		if !bytes.Equal(request[:4], []byte{5, 3, 0, 1}) {
			return fmt.Errorf("expected IPv4 UDP ASSOCIATE, got %x", request)
		}
		clientAddr <- netip.AddrPortFrom(netip.AddrFrom4([4]byte(request[4:8])), binary.BigEndian.Uint16(request[8:]))
		ip := relay.Addr().As4()
		reply := append([]byte{5, 0, 0, 1}, ip[:]...)
		reply = binary.BigEndian.AppendUint16(reply, relay.Port())
		if _, err := control.Write(reply); err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, control) // Keep the association live until the client closes it.
		return err
	})
	t.Cleanup(func() { listener.Close() })
	return listener.Addr().(*net.TCPAddr).Port
}

func probeTestTunnel(conn *net.TCPConn, host, target string) error {
	if err := probeTestNegotiate(conn); err != nil {
		return err
	}
	var head [5]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return err
	}
	if !bytes.Equal(head[:], []byte{5, 1, 0, 3, byte(len(host))}) {
		return fmt.Errorf("expected SOCKS5 hostname CONNECT, got %x", head)
	}
	body := make([]byte, len(host)+2)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	upstream, err := net.DialTimeout("tcp4", target, 2*time.Second)
	if err != nil {
		return err
	}
	defer upstream.Close()
	defer conn.Close()
	if string(body[:len(host)]) != host || binary.BigEndian.Uint16(body[len(host):]) != uint16(upstream.RemoteAddr().(*net.TCPAddr).Port) {
		return errors.New("incorrect SOCKS5 CONNECT destination")
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return err
	}
	if err := upstream.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		io.Copy(upstream, conn)
		upstream.(*net.TCPConn).CloseWrite()
	}()
	io.Copy(conn, upstream)
	conn.Close()
	<-copied
	return nil
}

func probeTestNegotiate(conn net.Conn) error {
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	var greeting [3]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		return err
	}
	if greeting != [3]byte{5, 1, 0} {
		return fmt.Errorf("unexpected SOCKS5 greeting %x", greeting)
	}
	_, err := conn.Write([]byte{5, 0})
	return err
}

func probeTestWorker(t *testing.T, work func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- work() }()
	t.Cleanup(func() {
		if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
}

func TestProbeValidateDNS(t *testing.T) {
	const id = 0x1234
	valid := append([]byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, probeFixtureQuestion...)
	valid = append(valid, probeFixtureA...)
	answer := 12 + len(probeFixtureQuestion)
	for _, tc := range []struct {
		name, want string
		mutate     func([]byte) []byte
	}{
		{"valid", "", func(msg []byte) []byte { return msg }},
		{"case insensitive", "", func(msg []byte) []byte { msg[13] = 'E'; return msg }},
		{"echo is not a reply", "successful query reply", func(msg []byte) []byte { msg[2] &^= 0x80; return msg }},
		{"truncated flag", "complete", func(msg []byte) []byte { msg[2] |= 2; return msg }},
		{"NXDOMAIN", "successful", func(msg []byte) []byte { msg[3] |= 3; return msg }},
		{"wrong name", "question", func(msg []byte) []byte { msg[13] = 'x'; return msg }},
		{"wrong type", "question", func(msg []byte) []byte { msg[answer-3] = 28; return msg }},
		{"no answer", "missing", func(msg []byte) []byte { msg[7] = 0; return msg[:answer] }},
		{"unrelated A answer", "missing", func(msg []byte) []byte { msg[answer+1] = 20; return msg }},
		{"additional is not an answer", "missing", func(msg []byte) []byte { msg[7], msg[11] = 0, 1; return msg }},
		{"compression cycle", "malformed", func(msg []byte) []byte { msg[answer+1] = byte(answer); return msg }},
		{"bad A length", "malformed", func(msg []byte) []byte { msg[answer+11] = 3; return msg[:len(msg)-1] }},
		{"truncated record", "malformed", func(msg []byte) []byte { return msg[:len(msg)-1] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := probeValidateDNS(tc.mutate(bytes.Clone(valid)), id)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("DNS validation error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestProbeHTTPSHandshakeDeadline(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	probeTestWorker(t, func() error {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, conn) // Never respond to the SOCKS5 greeting.
		return err
	})
	t.Cleanup(func() { listener.Close() })
	t.Setenv("ARGUS_CHECK_URL", "https://probe.example.com")
	t.Setenv("ARGUS_CHECK_CA", "")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = probeHTTPS(ctx, listener.Addr().String())
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("stalled SOCKS5 handshake: %v", err)
	}
}
