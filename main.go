// zond-probe: one-shot reachability check for a single domain.
//
// Steps: DNS (local resolver vs control resolver) -> TCP -> TLS with real SNI
// -> if TLS fails, TLS to the same IP with a neutral SNI -> HTTP GET.
// Prints one JSON object with timings, errors and a verdict.
//
// Usage:
//   go run . -target meduza.io
//   sudo go run . -target meduza.io -iface wwan0 -dns 10.0.0.1   (bind to a modem)
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
)

type Step struct {
	OK      bool    `json:"ok"`
	Ms      float64 `json:"ms"`
	Error   string  `json:"error,omitempty"`
	ErrKind string  `json:"err_kind,omitempty"` // timeout | reset | refused | eof | tls | dns | other
}

type Result struct {
	Target     string   `json:"target"`
	Iface      string   `json:"iface,omitempty"`
	CheckedAt  string   `json:"checked_at"`
	LocalDNS   string   `json:"local_dns"`
	LocalIPs   []string `json:"local_ips"`
	ControlIPs []string `json:"control_ips"`
	DNSDiffers bool     `json:"dns_differs"`
	DNS        Step     `json:"dns"`
	IP         string   `json:"ip,omitempty"`
	TCP        *Step    `json:"tcp,omitempty"`
	TLS        *Step    `json:"tls,omitempty"`
	TLSControl *Step    `json:"tls_control,omitempty"`
	HTTP       *Step    `json:"http,omitempty"`
	HTTPStatus int      `json:"http_status,omitempty"`
	HTTPBytes  int      `json:"http_bytes,omitempty"`
	HTTPTitle  string   `json:"http_title,omitempty"`
	Verdict    string   `json:"verdict"`
}

var (
	target     = flag.String("target", "", "domain to check, e.g. meduza.io")
	port       = flag.Int("port", 443, "TCP port")
	iface      = flag.String("iface", "", "network interface to bind to (needs root), e.g. wwan0")
	localDNS   = flag.String("dns", "", "local resolver IP (default: first nameserver in /etc/resolv.conf)")
	controlDNS = flag.String("control-dns", "1.1.1.1", "control resolver IP")
	controlSNI = flag.String("control-sni", "example.com", "neutral SNI for the control TLS test")
	timeout    = flag.Duration("timeout", 10*time.Second, "timeout per step")
	maxBody    = flag.Int64("max-body", 32*1024, "max bytes of the HTTP body to read")
)

func main() {
	flag.Parse()
	if *target == "" {
		fmt.Fprintln(os.Stderr, "usage: zond-probe -target example.com [-iface wwan0] [-dns 10.0.0.1]")
		os.Exit(2)
	}
	if *localDNS == "" {
		*localDNS = systemNameserver()
	}

	r := Result{
		Target:    *target,
		Iface:     *iface,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		LocalDNS:  *localDNS,
	}

	dialer := newDialer()

	// 1. DNS: local (operator) resolver vs control resolver.
	start := time.Now()
	localIPs, err := resolve(dialer, *localDNS, *target)
	r.DNS = step(start, err)
	r.LocalIPs = localIPs
	r.ControlIPs, _ = resolve(dialer, *controlDNS, *target)
	r.DNSDiffers = !sameSet(r.LocalIPs, r.ControlIPs)

	if err != nil || len(localIPs) == 0 {
		r.Verdict = "DNS_FAIL"
		print(r)
		return
	}
	r.IP = localIPs[0]
	addr := net.JoinHostPort(r.IP, fmt.Sprint(*port))

	// 2. TCP connect.
	start = time.Now()
	conn, err := dialer.Dial("tcp", addr)
	tcpStep := step(start, err)
	r.TCP = &tcpStep
	if err != nil {
		r.Verdict = "TCP_" + strings.ToUpper(tcpStep.ErrKind) // e.g. TCP_TIMEOUT: often an IP block
		print(r)
		return
	}

	// 3. TLS with the real SNI.
	start = time.Now()
	tlsConn := tls.Client(conn, &tls.Config{ServerName: *target, NextProtos: []string{"http/1.1"}})
	_ = tlsConn.SetDeadline(time.Now().Add(*timeout))
	err = tlsConn.Handshake()
	s := step(start, err)
	r.TLS = &s

	if err != nil {
		tlsConn.Close()
		// 4. Control: same IP, neutral SNI. If this works, the filter looks at the name.
		start = time.Now()
		cconn, cerr := dialer.Dial("tcp", addr)
		if cerr == nil {
			ctls := tls.Client(cconn, &tls.Config{ServerName: *controlSNI, InsecureSkipVerify: true})
			_ = ctls.SetDeadline(time.Now().Add(*timeout))
			cerr = ctls.Handshake()
			ctls.Close()
		}
		cs := step(start, cerr)
		r.TLSControl = &cs

		switch {
		case cs.OK && s.ErrKind == "timeout":
			r.Verdict = "SNI_DPI_DROP" // real SNI hangs, neutral SNI passes
		case cs.OK && (s.ErrKind == "reset" || s.ErrKind == "eof"):
			r.Verdict = "SNI_DPI_RESET"
		case cs.OK && s.ErrKind == "tls":
			r.Verdict = "TLS_CERT_PROBLEM" // possible MITM / stub with wrong cert
		default:
			r.Verdict = "TLS_FAIL_IP_OR_SERVER" // both fail: IP block or server problem
		}
		print(r)
		return
	}

	// 5. HTTP GET over the established TLS connection.
	start = time.Now()
	status, n, title, err := httpGet(tlsConn, *target)
	tlsConn.Close()
	hs := step(start, err)
	r.HTTP = &hs
	r.HTTPStatus, r.HTTPBytes, r.HTTPTitle = status, n, title

	// TLS succeeded with full certificate verification for the real name, so the
	// local DNS answer points to a server that legitimately holds this domain.
	// A different answer from the control resolver is just CDN / geo-DNS, not spoofing.
	switch {
	case err != nil:
		r.Verdict = "HTTP_" + strings.ToUpper(hs.ErrKind)
	default:
		r.Verdict = "OK"
	}
	print(r)
}

func newDialer() *net.Dialer {
	d := &net.Dialer{Timeout: *timeout}
	if *iface != "" {
		name := *iface
		d.Control = func(network, address string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, name)
			})
			if err != nil {
				return err
			}
			return serr
		}
	}
	return d
}

func resolve(d *net.Dialer, server, host string) ([]string, error) {
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	ips, err := res.LookupIP(ctx, "ip4", host)
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out, err
}

func httpGet(conn *tls.Conn, host string) (int, int, string, error) {
	_ = conn.SetDeadline(time.Now().Add(*timeout))
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nConnection: close\r\n\r\n", host)
	if _, err := io.WriteString(conn, req); err != nil {
		return 0, 0, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, 0, "", err
	}
	defer resp.Body.Close()
	// Read only the beginning of the page: enough for <title> and stub detection,
	// and it keeps mobile traffic per check small.
	body, err := io.ReadAll(io.LimitReader(resp.Body, *maxBody))
	return resp.StatusCode, len(body), extractTitle(string(body)), err
}

func extractTitle(html string) string {
	lower := strings.ToLower(html)
	i := strings.Index(lower, "<title")
	if i < 0 {
		return ""
	}
	j := strings.Index(lower[i:], ">")
	k := strings.Index(lower[i:], "</title>")
	if j < 0 || k < 0 || k <= j {
		return ""
	}
	t := strings.TrimSpace(html[i+j+1 : i+k])
	if len(t) > 120 {
		t = t[:120]
	}
	return t
}

func step(start time.Time, err error) Step {
	s := Step{OK: err == nil, Ms: float64(time.Since(start).Microseconds()) / 1000}
	if err != nil {
		s.Error = err.Error()
		s.ErrKind = classify(err)
	}
	return s
}

func classify(err error) string {
	var ne net.Error
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	switch {
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &certErr):
		return "tls"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case strings.Contains(err.Error(), "tls:"):
		return "tls"
	}
	return "other"
}

func systemNameserver() string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return "127.0.0.53"
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			return fields[1]
		}
	}
	return "127.0.0.53"
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func print(r Result) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(r)
}
