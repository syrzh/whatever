// zond-probe: reachability check for domains from the current network.
//
// Per domain: DNS (local resolver vs DNS-over-HTTPS) -> TCP -> TLS with a neutral
// SNI (control, done first so a DPI trigger cannot spoil it) -> TLS with the real
// SNI -> HTTP GET. If the local path fails and local DNS disagrees with DoH, the
// same is repeated against the DoH address to separate DNS spoofing from DPI.
// Checks that hit the same IP are serialized and spaced out, because a DPI
// trigger can briefly block the whole IP for this client.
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

// Set at build time: go build -ldflags "-X main.version=v0.3.2"
var version = "dev"

const schemaVersion = 2

type Step struct {
	OK      bool    `json:"ok"`
	Ms      float64 `json:"ms"`
	Error   string  `json:"error,omitempty"`
	ErrKind string  `json:"err_kind,omitempty"` // timeout | reset | refused | eof | tls | dns | other
}

// PathCheck is everything we do against one IP address.
type PathCheck struct {
	IP         string  `json:"ip"`
	IPWaitMs   float64 `json:"ip_wait_ms,omitempty"` // waited for the same-IP gap
	TCP        *Step   `json:"tcp,omitempty"`
	TLSControl *Step   `json:"tls_control,omitempty"`
	TLS        *Step   `json:"tls,omitempty"`
	Verdict    string  `json:"verdict"`

	conn *tls.Conn // open connection after a successful real-SNI handshake
}

type Result struct {
	Target       string     `json:"target"`
	Attempt      int        `json:"attempt"`
	StartedAt    string     `json:"started_at"`
	DNS          Step       `json:"dns"`
	LocalIPs     []string   `json:"local_ips"`
	DoHIPs       []string   `json:"doh_ips"`
	DoHProvider  string     `json:"doh_provider,omitempty"`
	DoHError     string     `json:"doh_error,omitempty"`
	DNSDisjoint  bool       `json:"dns_disjoint"` // local and DoH answers share no IP
	DNSSpoof     bool       `json:"dns_spoof"`    // local DNS answer judged fake
	Local        *PathCheck `json:"local,omitempty"`
	Alt          *PathCheck `json:"alt,omitempty"` // same checks against the DoH address
	HTTP         *Step      `json:"http,omitempty"`
	HTTPStatus   int        `json:"http_status,omitempty"`
	HTTPLocation string     `json:"http_location,omitempty"`
	HTTPBytes    int        `json:"http_bytes,omitempty"`
	HTTPTitle    string     `json:"http_title,omitempty"`
	Verdict      string     `json:"verdict"`
}

type Summary struct {
	Target  string         `json:"target"`
	Verdict string         `json:"verdict"` // most frequent verdict
	Stable  bool           `json:"stable"`  // all attempts agree
	Counts  map[string]int `json:"counts"`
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
	Schema       int       `json:"schema"`
	BatchID      string    `json:"batch_id"`
	ProbeID      string    `json:"probe_id,omitempty"`
	ProbeVersion string    `json:"probe_version"`
	Iface        string    `json:"iface,omitempty"`
	LocalDNS     string    `json:"local_dns"`
	DoH          []string  `json:"doh"`
	ControlSNI   string    `json:"control_sni"`
	Repeat       int       `json:"repeat"`
	Network      Network   `json:"network"`
	StartedAt    string    `json:"started_at"`
	FinishedAt   string    `json:"finished_at"`
	StubIPs      []string  `json:"stub_ips,omitempty"` // local DNS answers shared by several spoofed domains
	Summary      []Summary `json:"summary"`
	Results      []Result  `json:"results"`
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
	dohList     = flag.String("doh", "https://1.1.1.1/dns-query,https://8.8.8.8/resolve,https://dns.quad9.net:5053/dns-query", "DoH JSON endpoints, tried in order")
	repeat      = flag.Int("repeat", 1, "attempts per domain")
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
		DoH:          dohEndpoints(),
		ControlSNI:   *controlSNI,
		Repeat:       max(1, *repeat),
		StartedAt:    now(),
	}
	batch.Network = lookupNetwork()
	logf("network: %s %s %s %s", batch.Network.IP, batch.Network.Org, batch.Network.City, batch.Network.Country)

	batch.Results = runAll(targets)
	batch.StubIPs = markStubs(batch.Results)
	batch.Summary = summarize(targets, batch.Results)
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
// once, and with at least -ip-gap between checks on the same IP. With -repeat N
// every target is checked N times (the IP gate spaces the attempts out).
func runAll(targets []string) []Result {
	type job struct {
		target  string
		attempt int
	}
	var jobs []job
	for a := 1; a <= max(1, *repeat); a++ {
		for _, t := range targets {
			jobs = append(jobs, job{t, a})
		}
	}
	results := make([]Result, len(jobs))
	gate := newIPGate(*ipGap)
	sem := make(chan struct{}, max(1, *parallel))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := check(j.target, gate)
			r.Attempt = j.attempt
			results[i] = r
			logf("%-20s #%d %s", j.target, j.attempt, r.Verdict)
		}(i, j)
	}
	wg.Wait()
	return results
}

func check(host string, gate *ipGate) Result {
	r := Result{Target: host, StartedAt: now()}
	dialer := newDialer()

	// 1. DNS: local resolver (what the subscriber gets) vs DoH (cannot be spoofed in transit).
	start := time.Now()
	localIPs, err := resolve(dialer, *localDNS, host)
	r.DNS = step(start, err)
	r.LocalIPs = localIPs
	r.DoHIPs, r.DoHProvider, r.DoHError = resolveDoH(dialer, host)
	r.DNSDisjoint = len(r.LocalIPs) > 0 && len(r.DoHIPs) > 0 && disjoint(r.LocalIPs, r.DoHIPs)

	if err != nil || len(localIPs) == 0 {
		if len(r.DoHIPs) == 0 {
			r.Verdict = "DNS_FAIL"
			return r
		}
		// Local DNS refuses to answer but DoH knows the name: DNS-level block,
		// then see what the network does with the real address.
		r.DNSSpoof = true
		r.Alt = probePath(dialer, gate, r.DoHIPs[0], host)
		r.Verdict = dnsVerdict(r.Alt.Verdict)
		r.finishHTTP(r.Alt, host)
		return r
	}

	// 2. Path to the address local DNS gave us.
	r.Local = probePath(dialer, gate, localIPs[0], host)
	if r.Local.Verdict == "OK" {
		r.Verdict = "OK"
		r.finishHTTP(r.Local, host)
		return r
	}

	// 3. Local path failed. If local DNS disagrees with DoH, try the DoH address:
	// if it works there, the block is DNS only.
	if r.DNSDisjoint {
		r.Alt = probePath(dialer, gate, r.DoHIPs[0], host)
		if r.Alt.Verdict == "OK" {
			r.DNSSpoof = true
			r.Verdict = "DNS_SPOOF"
			r.finishHTTP(r.Alt, host)
			return r
		}
		// Blocked on both addresses: report what the network does to the real server.
		r.Verdict = r.Alt.Verdict
		return r
	}
	r.Verdict = r.Local.Verdict
	return r
}

func dnsVerdict(pathVerdict string) string {
	if pathVerdict == "OK" {
		return "DNS_SPOOF"
	}
	return pathVerdict
}

// probePath: TCP -> control TLS (neutral SNI) -> real TLS on a fresh connection.
// On success the real-SNI connection is left open in pc.conn for the HTTP step.
func probePath(dialer *net.Dialer, gate *ipGate, ip, host string) *PathCheck {
	pc := &PathCheck{IP: ip}
	addr := net.JoinHostPort(ip, fmt.Sprint(*port))

	waited := gate.acquire(ip)
	defer gate.release(ip)
	pc.IPWaitMs = float64(waited.Microseconds()) / 1000

	start := time.Now()
	conn, err := dialer.Dial("tcp", addr)
	tcpStep := step(start, err)
	pc.TCP = &tcpStep
	if err != nil {
		pc.Verdict = "TCP_" + strings.ToUpper(tcpStep.ErrKind)
		return pc
	}

	// Control first: any answer (even a TLS alert) proves the path to the IP is open.
	start = time.Now()
	ctl := tls.Client(conn, &tls.Config{ServerName: *controlSNI, InsecureSkipVerify: true})
	_ = ctl.SetDeadline(time.Now().Add(*timeout))
	err = ctl.Handshake()
	ctl.Close()
	ctlStep := step(start, err)
	pc.TLSControl = &ctlStep
	pathOpen := ctlStep.OK || ctlStep.ErrKind == "tls"

	start = time.Now()
	conn2, err := dialer.Dial("tcp", addr)
	var tconn *tls.Conn
	if err == nil {
		tconn = tls.Client(conn2, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
		_ = tconn.SetDeadline(time.Now().Add(*timeout))
		err = tconn.Handshake()
	}
	tlsStep := step(start, err)
	pc.TLS = &tlsStep

	if err != nil {
		if tconn != nil {
			tconn.Close()
		}
		switch {
		case !pathOpen:
			pc.Verdict = "IP_FILTER_OR_DOWN"
		case tlsStep.ErrKind == "timeout":
			pc.Verdict = "SNI_DPI_DROP"
		case tlsStep.ErrKind == "reset" || tlsStep.ErrKind == "eof":
			pc.Verdict = "SNI_DPI_RESET"
		case tlsStep.ErrKind == "tls":
			pc.Verdict = "TLS_CERT_PROBLEM"
		default:
			pc.Verdict = "TLS_OTHER"
		}
		return pc
	}
	pc.conn = tconn
	pc.Verdict = "OK"
	return pc
}

// finishHTTP does the HTTP GET over an open real-SNI connection.
func (r *Result) finishHTTP(pc *PathCheck, host string) {
	if pc == nil || pc.conn == nil {
		return
	}
	start := time.Now()
	resp, err := httpGet(pc.conn, host)
	pc.conn.Close()
	pc.conn = nil
	httpStep := step(start, err)
	r.HTTP = &httpStep
	r.HTTPStatus = resp.status
	r.HTTPLocation = resp.location
	r.HTTPBytes = resp.bytes
	r.HTTPTitle = resp.title
	if err != nil && (r.Verdict == "OK" || r.Verdict == "DNS_SPOOF") {
		r.Verdict = "HTTP_" + strings.ToUpper(httpStep.ErrKind)
	}
}

// markStubs: an address that local DNS returns for two or more different
// domains, while DoH gives each of them something else, is a provider stub.
func markStubs(results []Result) []string {
	domains := map[string]map[string]bool{}
	for _, r := range results {
		if r.DNSDisjoint && len(r.LocalIPs) > 0 {
			ip := r.LocalIPs[0]
			if domains[ip] == nil {
				domains[ip] = map[string]bool{}
			}
			domains[ip][r.Target] = true
		}
	}
	var stubs []string
	for ip, ds := range domains {
		if len(ds) >= 2 {
			stubs = append(stubs, ip)
		}
	}
	sort.Strings(stubs)
	isStub := map[string]bool{}
	for _, ip := range stubs {
		isStub[ip] = true
	}
	for i := range results {
		r := &results[i]
		if r.DNSDisjoint && len(r.LocalIPs) > 0 && isStub[r.LocalIPs[0]] {
			r.DNSSpoof = true
		}
	}
	return stubs
}

func summarize(targets []string, results []Result) []Summary {
	var out []Summary
	for _, t := range targets {
		counts := map[string]int{}
		for _, r := range results {
			if r.Target == t {
				counts[r.Verdict]++
			}
		}
		best, bestN := "", -1
		for v, n := range counts {
			if n > bestN || (n == bestN && v < best) {
				best, bestN = v, n
			}
		}
		out = append(out, Summary{Target: t, Verdict: best, Stable: len(counts) == 1, Counts: counts})
	}
	return out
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

func dohEndpoints() []string {
	var out []string
	for _, s := range strings.Split(*dohList, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// resolveDoH asks DNS-over-HTTPS JSON endpoints in order; the first that answers wins.
// Traffic goes through the same dialer, so -iface binding applies here too.
func resolveDoH(d *net.Dialer, host string) ([]string, string, string) {
	client := &http.Client{
		Timeout:   *timeout,
		Transport: &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: *timeout},
	}
	var errs []string
	for _, ep := range dohEndpoints() {
		req, err := http.NewRequest(http.MethodGet, ep+"?name="+host+"&type=A", nil)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := client.Do(req)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		var body struct {
			Status int
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			}
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&body)
		resp.Body.Close()
		if err != nil {
			errs = append(errs, ep+": "+err.Error())
			continue
		}
		ips := []string{}
		for _, a := range body.Answer {
			if a.Type == 1 { // A record
				ips = append(ips, a.Data)
			}
		}
		sort.Strings(ips)
		return ips, ep, ""
	}
	return []string{}, "", strings.Join(errs, "; ")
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

// extractTitle returns the text of the first real <title> tag
// (not a "<title" substring inside a script).
func extractTitle(html string) string {
	lower := strings.ToLower(html)
	for off := 0; ; {
		i := strings.Index(lower[off:], "<title")
		if i < 0 {
			return ""
		}
		i += off
		next := i + len("<title")
		if next < len(lower) && (lower[next] == '>' || lower[next] == ' ') {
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
		off = next
	}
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

func disjoint(a, b []string) bool {
	set := map[string]bool{}
	for _, x := range a {
		set[x] = true
	}
	for _, y := range b {
		if set[y] {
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
