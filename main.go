// zond-probe: reachability check for domains from the current network.
//
// Per domain: DNS (local vs control resolver) -> TCP -> TLS with a neutral SNI
// (control, done first so a DPI trigger cannot spoil it) -> TLS with the real
// SNI -> HTTP GET. Checks that hit the same IP are serialized and spaced out,
// because a DPI trigger can briefly block the whole IP for this client.
//
// Output: one JSON batch document (the same payload the agent will POST to the
// backend). Progress goes to stderr, payload to stdout / -out / -post.
//
// Usage:
//
//	./zond-probe > batch.json                 built-in list
//	./zond-probe -list domains.txt -out batch.json
//	./zond-probe -target meduza.io            one domain, same batch format
//	./zond-probe -post https://host/api/nodes/results -token XXX
//	sudo ./zond-probe -iface wwan0 -dns 10.0.0.1 ...
//	./zond-probe -version
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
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
	"sync"
	"syscall"
	"time"
)

// Set at build time: go build -ldflags "-X main.version=v0.3.1"
var version = "dev"

const schemaVersion = 1

type Step struct {
	OK      bool    `json:"ok"`
	Ms      float64 `json:"ms"`
	Error   string  `json:"error,omitempty"`
	ErrKind string  `json:"err_kind,omitempty"` // timeout | reset | refused | eof | tls | dns | other
}

type Result struct {
	Target       string   `json:"target"`
	StartedAt    string   `json:"started_at"`
	LocalIPs     []string `json:"local_ips"`
	ControlIPs   []string `json:"control_ips"`
	DNSDiffers   bool     `json:"dns_differs"`
	DNS          Step     `json:"dns"`
	IP           string   `json:"ip,omitempty"`
	IPWaitMs     float64  `json:"ip_wait_ms,omitempty"` // time spent waiting for the same-IP gap
	TCP          *Step    `json:"tcp,omitempty"`
	TLSControl   *Step    `json:"tls_control,omitempty"`
	TLS          *Step    `json:"tls,omitempty"`
	HTTP         *Step    `json:"http,omitempty"`
	HTTPStatus   int      `json:"http_status,omitempty"`
	HTTPLocation string   `json:"http_location,omitempty"`
	HTTPBytes    int      `json:"http_bytes,omitempty"`
	HTTPTitle    string   `json:"http_title,omitempty"`
	Verdict      string   `json:"verdict"`
}

type Network struct {
	IP      string `json:"ip,omitempty"`
	Org     string `json:"org,omitempty"`
	City    string `json:"city,omitempty"`
	Region  string `json:"region,omitempty"`
	Country string `json:"country,omitempty"`
	Error   string `json:"error,omitempty"`
}

type Batch struct {
	Schema       int      `json:"schema"`
	BatchID      string   `json:"batch_id"`
	ProbeID      string   `json:"probe_id,omitempty"`
	ProbeVersion string   `json:"probe_version"`
	Iface        string   `json:"iface,omitempty"`
	LocalDNS     string   `json:"local_dns"`
	ControlDNS   string   `json:"control_dns"`
	ControlSNI   string   `json:"control_sni"`
	Network      Network  `json:"network"`
	StartedAt    string   `json:"started_at"`
	FinishedAt   string   `json:"finished_at"`
	Results      []Result `json:"results"`
}

// Built-in list used when neither -target nor -list is given.
var defaultTargets = []string{
	"ya.ru", "vk.com", "gosuslugi.ru", "google.com",
	"linkedin.com", "rutracker.org",
	"meduza.io", "instagram.com", "facebook.com", "x.com", "discord.com",
	"signal.org", "torproject.org", "youtube.com",
	"bbc.com", "dw.com", "publico.pt",
	"1xbet.com", "pokerstars.com", "pornhub.com",
}

var (
	target      = flag.String("target", "", "check one domain")
	listFile    = flag.String("list", "", "file with one domain per line")
	outFile     = flag.String("out", "", "write batch JSON to this file (default: stdout)")
	postURL     = flag.String("post", "", "POST batch JSON to this URL")
	token       = flag.String("token", "", "bearer token for -post")
	probeID     = flag.String("probe-id", "", "probe identifier to put into the batch")
	parallel    = flag.Int("parallel", 4, "checks in parallel (different IPs only)")
	ipGap       = flag.Duration("ip-gap", 15*time.Second, "min pause between checks hitting the same IP")
	port        = flag.Int("port", 443, "TCP port")
	iface       = flag.String("iface", "", "network interface to bind to (needs root), e.g. wwan0")
	localDNS    = flag.String("dns", "", "local resolver IP (default: first nameserver in /etc/resolv.conf)")
	controlDNS  = flag.String("control-dns", "1.1.1.1", "control resolver IP")
	controlSNI  = flag.String("control-sni", "example.com", "neutral SNI for the control TLS test")
	timeout     = flag.Duration("timeout", 10*time.Second, "timeout per step")
	maxBody     = flag.Int64("max-body", 32*1024, "max bytes of the HTTP body to read")
	quiet       = flag.Bool("q", false, "no progress output on stderr")
	showVersion = flag.Bool("version", false, "print version and exit")
)

func main() {
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *localDNS == "" {
		*localDNS = systemNameserver()
	}

	targets := defaultTargets
	switch {
	case *target != "":
		targets = []string{*target}
	case *listFile != "":
		var err error
		if targets, err = readList(*listFile); err != nil {
			fatal("read list: %v", err)
		}
	}

	batch := Batch{
		Schema:       schemaVersion,
		BatchID:      newID(),
		ProbeID:      *probeID,
		ProbeVersion: version,
		Iface:        *iface,
		LocalDNS:     *localDNS,
		ControlDNS:   *controlDNS,
		ControlSNI:   *controlSNI,
		StartedAt:    now(),
	}
	batch.Network = lookupNetwork()
	logf("network: %s %s %s %s", batch.Network.IP, batch.Network.Org, batch.Network.City, batch.Network.Country)

	batch.Results = runAll(targets)
	batch.FinishedAt = now()

	payload, err := json.Marshal(batch)
	if err != nil {
		fatal("encode: %v", err)
	}

	if *postURL != "" {
		if err := post(payload); err != nil {
			fatal("post: %v", err)
		}
		logf("posted %d results to %s", len(batch.Results), *postURL)
	}

	switch {
	case *outFile != "":
		if err := os.WriteFile(*outFile, append(payload, '\n'), 0o644); err != nil {
			fatal("write: %v", err)
		}
		logf("saved to %s", *outFile)
	case *postURL == "":
		os.Stdout.Write(append(payload, '\n'))
	}
}

// runAll checks targets in parallel, but never two checks on the same IP at
// once, and with at least -ip-gap between checks on the same IP.
func runAll(targets []string) []Result {
	results := make([]Result, len(targets))
	gate := newIPGate(*ipGap)
	sem := make(chan struct{}, max(1, *parallel))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = check(t, gate)
			logf("%-20s %s", t, results[i].Verdict)
		}(i, t)
	}
	wg.Wait()
	return results
}

func check(host string, gate *ipGate) Result {
	r := Result{Target: host, StartedAt: now()}
	dialer := newDialer()

	// 1. DNS.
	start := time.Now()
	localIPs, err := resolve(dialer, *localDNS, host)
	r.DNS = step(start, err)
	r.LocalIPs = localIPs
	r.ControlIPs, _ = resolve(dialer, *controlDNS, host)
	r.DNSDiffers = !sameSet(r.LocalIPs, r.ControlIPs)
	if err != nil || len(localIPs) == 0 {
		r.Verdict = "DNS_FAIL"
		return r
	}
	r.IP = localIPs[0]
	addr := net.JoinHostPort(r.IP, fmt.Sprint(*port))

	// Everything below talks to r.IP: take the per-IP gate.
	waited := gate.acquire(r.IP)
	defer gate.release(r.IP)
	r.IPWaitMs = float64(waited.Microseconds()) / 1000

	// 2. TCP.
	start = time.Now()
	conn, err := dialer.Dial("tcp", addr)
	tcpStep := step(start, err)
	r.TCP = &tcpStep
	if err != nil {
		r.Verdict = "TCP_" + strings.ToUpper(tcpStep.ErrKind)
		return r
	}

	// 3. Control TLS first, on the connection we already have: neutral SNI.
	// Any answer from the server (even a TLS alert) proves the path to the IP is open.
	start = time.Now()
	ctl := tls.Client(conn, &tls.Config{ServerName: *controlSNI, InsecureSkipVerify: true})
	_ = ctl.SetDeadline(time.Now().Add(*timeout))
	err = ctl.Handshake()
	ctl.Close()
	ctlStep := step(start, err)
	r.TLSControl = &ctlStep
	pathOpen := ctlStep.OK || ctlStep.ErrKind == "tls"

	// 4. TLS with the real SNI on a fresh connection, full certificate verification.
	start = time.Now()
	conn2, err := dialer.Dial("tcp", addr)
	var tconn *tls.Conn
	if err == nil {
		tconn = tls.Client(conn2, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
		_ = tconn.SetDeadline(time.Now().Add(*timeout))
		err = tconn.Handshake()
	}
	tlsStep := step(start, err)
	r.TLS = &tlsStep

	if err != nil {
		if tconn != nil {
			tconn.Close()
		}
		switch {
		case !pathOpen:
			r.Verdict = "IP_FILTER_OR_DOWN"
		case tlsStep.ErrKind == "timeout":
			r.Verdict = "SNI_DPI_DROP"
		case tlsStep.ErrKind == "reset" || tlsStep.ErrKind == "eof":
			r.Verdict = "SNI_DPI_RESET"
		case tlsStep.ErrKind == "tls":
			r.Verdict = "TLS_CERT_PROBLEM"
		default:
			r.Verdict = "TLS_OTHER"
		}
		return r
	}

	// 5. HTTP GET.
	start = time.Now()
	resp, err := httpGet(tconn, host)
	tconn.Close()
	httpStep := step(start, err)
	r.HTTP = &httpStep
	r.HTTPStatus = resp.status
	r.HTTPLocation = resp.location
	r.HTTPBytes = resp.bytes
	r.HTTPTitle = resp.title

	if err != nil {
		r.Verdict = "HTTP_" + strings.ToUpper(httpStep.ErrKind)
	} else {
		r.Verdict = "OK"
	}
	return r
}

// ipGate serializes checks per IP and keeps a minimum gap between them.
type ipGate struct {
	gap   time.Duration
	mu    sync.Mutex
	locks map[string]*sync.Mutex
	last  map[string]time.Time
}

func newIPGate(gap time.Duration) *ipGate {
	return &ipGate{gap: gap, locks: map[string]*sync.Mutex{}, last: map[string]time.Time{}}
}

func (g *ipGate) acquire(ip string) time.Duration {
	start := time.Now()
	g.mu.Lock()
	l, ok := g.locks[ip]
	if !ok {
		l = &sync.Mutex{}
		g.locks[ip] = l
	}
	g.mu.Unlock()

	l.Lock()
	g.mu.Lock()
	last := g.last[ip]
	g.mu.Unlock()
	if !last.IsZero() {
		if wait := g.gap - time.Since(last); wait > 0 {
			time.Sleep(wait)
		}
	}
	return time.Since(start)
}

func (g *ipGate) release(ip string) {
	g.mu.Lock()
	g.last[ip] = time.Now()
	l := g.locks[ip]
	g.mu.Unlock()
	l.Unlock()
}

type httpResult struct {
	status   int
	location string
	bytes    int
	title    string
}

func httpGet(conn *tls.Conn, host string) (httpResult, error) {
	var res httpResult
	_ = conn.SetDeadline(time.Now().Add(*timeout))
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\nAccept: text/html\r\nConnection: close\r\n\r\n", host)
	if _, err := io.WriteString(conn, req); err != nil {
		return res, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	res.status = resp.StatusCode
	res.location = resp.Header.Get("Location")
	body, err := io.ReadAll(io.LimitReader(resp.Body, *maxBody))
	res.bytes = len(body)
	res.title = extractTitle(string(body))
	return res, err
}

func post(payload []byte) error {
	req, err := http.NewRequest(http.MethodPost, *postURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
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

func lookupNetwork() Network {
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get("https://ipinfo.io/json")
	if err != nil {
		return Network{Error: err.Error()}
	}
	defer resp.Body.Close()
	var n Network
	if err := json.NewDecoder(resp.Body).Decode(&n); err != nil {
		return Network{Error: err.Error()}
	}
	return n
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
	var alert tls.AlertError
	switch {
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &certErr), errors.As(err, &alert):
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

func readList(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out, sc.Err()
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

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func logf(format string, args ...any) {
	if !*quiet {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "zond-probe: "+format+"\n", args...)
	os.Exit(1)
}
