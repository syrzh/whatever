// zond: raw reachability measurements from the current network.
//
// The probe only measures and reports facts; all interpretation (verdicts,
// stub detection, comparison with reference nodes, stability over time) is the
// backend's job. The probe does take care of measurement hygiene:
//   - control TLS (neutral SNI) runs before the real-SNI handshake, so a DPI
//     trigger cannot spoil it;
//   - checks of the same IP never overlap and are spaced by -ip-gap;
//   - when DoH gives an address that local DNS did not, that address is
//     measured too (after -path-gap), because only the probe can do it from
//     this network at this moment.
//
// Per target: DNS (local resolver + DoH) -> for each address: TCP -> TLS with
// neutral SNI -> TLS with real SNI -> HTTP GET (only if TLS succeeded).
//
// Output: one JSON report, saved with -out and/or posted to the backend (-api).
// A one-line summary per target goes to stderr for humans.
//
// Usage:
//
//	ZOND_API=https://zond.one ZOND_TOKEN=xxx ./zond -out report.json
//	    targets come from the backend, the report is posted back to it
//	./zond -target meduza.io                 one domain, print JSON, no backend
//	./zond -list domains.txt -out report.json  own list, no backend unless -api is set
//	sudo ./zond -iface wwan0 -dns 10.0.0.1 ...
//	./zond -version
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
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Set at build time: go build -ldflags "-X main.version=v0.6.0"
var version = "dev"

const schemaVersion = 4

type Step struct {
	OK      bool    `json:"ok"`
	Ms      float64 `json:"ms"`
	Error   string  `json:"error,omitempty"`
	ErrKind string  `json:"err_kind,omitempty"` // timeout | reset | refused | eof | tls | dns | other
}

// Path is every measurement made against one IP address.
type Path struct {
	Role         string  `json:"role"` // "local" (from local DNS) | "doh" (only DoH returned it)
	IP           string  `json:"ip"`
	IPWaitMs     float64 `json:"ip_wait_ms,omitempty"`
	TCP          Step    `json:"tcp"`
	TLSControl   *Step   `json:"tls_control,omitempty"`
	TLS          *Step   `json:"tls,omitempty"`
	HTTP         *Step   `json:"http,omitempty"`
	HTTPStatus   int     `json:"http_status,omitempty"`
	HTTPLocation string  `json:"http_location,omitempty"`
	HTTPBytes    int     `json:"http_bytes,omitempty"`
	HTTPTitle    string  `json:"http_title,omitempty"`
}

type Result struct {
	Target      string   `json:"target"`
	StartedAt   string   `json:"started_at"`
	DNS         Step     `json:"dns"`
	LocalIPs    []string `json:"local_ips"`
	DoHIPs      []string `json:"doh_ips"`
	DoHProvider string   `json:"doh_provider,omitempty"`
	DoHError    string   `json:"doh_error,omitempty"`
	Paths       []Path   `json:"paths"`
}

type Network struct {
	IP      string `json:"ip,omitempty"`
	Org     string `json:"org,omitempty"`
	City    string `json:"city,omitempty"`
	Region  string `json:"region,omitempty"`
	Country string `json:"country,omitempty"`
	Error   string `json:"error,omitempty"`
}

type Report struct {
	Schema       int      `json:"schema"`
	ReportID     string   `json:"report_id"`
	ProbeID      string   `json:"probe_id,omitempty"`
	ProbeVersion string   `json:"probe_version"`
	Iface        string   `json:"iface,omitempty"`
	LocalDNS     string   `json:"local_dns"`
	DoH          []string `json:"doh"`
	ControlSNI   string   `json:"control_sni"`
	Network      Network  `json:"network"`
	StartedAt    string   `json:"started_at"`
	FinishedAt   string   `json:"finished_at"`
	Results      []Result `json:"results"`
}

var (
	target      = flag.String("target", "", "check one domain")
	listFile    = flag.String("list", "", "file with one domain per line")
	outFile     = flag.String("out", "", "write report JSON to this file (default: stdout when not posting)")
	apiBase     = flag.String("api", os.Getenv("ZOND_API"), "backend base URL: targets are fetched from it and the report is posted to it (env ZOND_API)")
	token       = flag.String("token", os.Getenv("ZOND_TOKEN"), "node token for the backend (env ZOND_TOKEN)")
	targetsFile = flag.String("targets-cache", "targets.json", "last target list received from the backend, used if it is unreachable")
	probeID     = flag.String("probe-id", "", "probe identifier to put into the report")
	parallel    = flag.Int("parallel", 4, "targets checked in parallel")
	ipGap       = flag.Duration("ip-gap", 15*time.Second, "min pause between checks of the same IP")
	pathGap     = flag.Duration("path-gap", 15*time.Second, "pause between the two addresses of one target")
	port        = flag.Int("port", 443, "TCP port")
	iface       = flag.String("iface", "", "network interface to bind to (needs root), e.g. wwan0")
	localDNS    = flag.String("dns", "", "local resolver IP (default: first nameserver in /etc/resolv.conf)")
	dohList     = flag.String("doh", "https://1.1.1.1/dns-query,https://8.8.8.8/resolve,https://dns.quad9.net:5053/dns-query", "DoH JSON endpoints, tried in order")
	controlSNI  = flag.String("control-sni", "example.com", "neutral SNI for the control TLS handshake")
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

	var targets []string
	switch {
	case *target != "":
		targets = []string{*target}
	case *listFile != "":
		var err error
		if targets, err = readList(*listFile); err != nil {
			fatal("read list: %v", err)
		}
	case *apiBase != "":
		targets = fetchTargets()
	default:
		fatal("no targets: use -target, -list, or -api (ZOND_API) to get them from the backend")
	}
	if len(targets) == 0 {
		fatal("target list is empty")
	}

	report := Report{
		Schema:       schemaVersion,
		ReportID:     newID(),
		ProbeID:      *probeID,
		ProbeVersion: version,
		Iface:        *iface,
		LocalDNS:     *localDNS,
		DoH:          dohEndpoints(),
		ControlSNI:   *controlSNI,
		StartedAt:    now(),
	}
	report.Network = lookupNetwork()
	logf("network: %s %s %s %s", report.Network.IP, report.Network.Org, report.Network.City, report.Network.Country)

	report.Results = runAll(targets)
	report.FinishedAt = now()

	payload, err := json.Marshal(report)
	if err != nil {
		fatal("encode: %v", err)
	}
	payload = append(payload, '\n')

	// Save locally first, so a failed upload never loses the report.
	if *outFile != "" {
		if err := os.WriteFile(*outFile, payload, 0o644); err != nil {
			fatal("write: %v", err)
		}
		logf("saved to %s", *outFile)
	} else if *apiBase == "" {
		os.Stdout.Write(payload)
	}

	if *apiBase != "" {
		if err := post(payload); err != nil {
			fatal("post: %v", err)
		}
		logf("posted %d results to %s", len(report.Results), *apiBase)
	}
}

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
			logf("%-20s %s", t, describe(results[i]))
		}(i, t)
	}
	wg.Wait()
	return results
}

func check(host string, gate *ipGate) Result {
	r := Result{Target: host, StartedAt: now(), Paths: []Path{}}
	dialer := newDialer()

	start := time.Now()
	localIPs, err := resolve(dialer, *localDNS, host)
	r.DNS = step(start, err)
	r.LocalIPs = localIPs
	r.DoHIPs, r.DoHProvider, r.DoHError = resolveDoH(dialer, host)

	// Addresses to measure: the first local answer, plus the first DoH answer
	// if local DNS did not return it. No decisions based on outcomes.
	var addrs []Path
	if len(r.LocalIPs) > 0 {
		addrs = append(addrs, Path{Role: "local", IP: r.LocalIPs[0]})
	}
	if len(r.DoHIPs) > 0 && !contains(r.LocalIPs, r.DoHIPs[0]) {
		addrs = append(addrs, Path{Role: "doh", IP: r.DoHIPs[0]})
	}
	for i, p := range addrs {
		if i > 0 {
			time.Sleep(*pathGap)
		}
		r.Paths = append(r.Paths, measure(dialer, gate, p, host))
	}
	return r
}

// measure: TCP -> control TLS (neutral SNI) -> real TLS on a fresh connection
// -> HTTP GET if the real handshake succeeded.
func measure(dialer *net.Dialer, gate *ipGate, p Path, host string) Path {
	addr := net.JoinHostPort(p.IP, fmt.Sprint(*port))

	waited := gate.acquire(p.IP)
	defer gate.release(p.IP)
	p.IPWaitMs = float64(waited.Microseconds()) / 1000

	start := time.Now()
	conn, err := dialer.Dial("tcp", addr)
	p.TCP = step(start, err)
	if err != nil {
		return p
	}

	start = time.Now()
	ctl := tls.Client(conn, &tls.Config{ServerName: *controlSNI, InsecureSkipVerify: true})
	_ = ctl.SetDeadline(time.Now().Add(*timeout))
	err = ctl.Handshake()
	ctl.Close()
	ctlStep := step(start, err)
	p.TLSControl = &ctlStep

	start = time.Now()
	conn2, err := dialer.Dial("tcp", addr)
	var tconn *tls.Conn
	if err == nil {
		tconn = tls.Client(conn2, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
		_ = tconn.SetDeadline(time.Now().Add(*timeout))
		err = tconn.Handshake()
	}
	tlsStep := step(start, err)
	p.TLS = &tlsStep
	if err != nil {
		if tconn != nil {
			tconn.Close()
		}
		return p
	}

	start = time.Now()
	resp, err := httpGet(tconn, host)
	tconn.Close()
	httpStep := step(start, err)
	p.HTTP = &httpStep
	p.HTTPStatus = resp.status
	p.HTTPLocation = resp.location
	p.HTTPBytes = resp.bytes
	p.HTTPTitle = resp.title
	return p
}

// describe gives a compact human line for stderr, e.g.
// "local 8.47.69.0 tcp:ok ctl:ok tls:reset | doh 1.2.3.4 tcp:timeout".
func describe(r Result) string {
	if len(r.Paths) == 0 {
		return "dns:" + kind(r.DNS)
	}
	var parts []string
	for _, p := range r.Paths {
		s := fmt.Sprintf("%s %s tcp:%s", p.Role, p.IP, kind(p.TCP))
		if p.TLSControl != nil {
			s += " ctl:" + kind(*p.TLSControl)
		}
		if p.TLS != nil {
			s += " tls:" + kind(*p.TLS)
		}
		if p.HTTP != nil {
			if p.HTTP.OK {
				s += fmt.Sprintf(" http:%d", p.HTTPStatus)
			} else {
				s += " http:" + kind(*p.HTTP)
			}
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " | ")
}

func kind(s Step) string {
	if s.OK {
		return "ok"
	}
	return s.ErrKind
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
	if isCP1251(resp.Header.Get("Content-Type"), body) {
		body = []byte(decodeCP1251(body))
	}
	res.title = extractTitle(string(body))
	return res, err
}

var charsetRe = regexp.MustCompile(`(?i)charset\s*=\s*["']?([a-z0-9_-]+)`)

// isCP1251 checks the Content-Type header, then <meta charset> in the page head.
func isCP1251(contentType string, body []byte) bool {
	cs := ""
	if m := charsetRe.FindStringSubmatch(contentType); m != nil {
		cs = m[1]
	} else {
		head := body
		if len(head) > 4096 {
			head = head[:4096]
		}
		if m := charsetRe.FindSubmatch(head); m != nil {
			cs = string(m[1])
		}
	}
	switch strings.ToLower(cs) {
	case "windows-1251", "cp1251", "win-1251", "x-cp1251":
		return true
	}
	return false
}

// Upper half (0x80-0xFF) of windows-1251; 0x98 is undefined.
var cp1251High = []rune("ЂЃ‚ѓ„…†‡€‰Љ‹ЊЌЋЏђ‘’“”•–—\ufffd™љ›њќћџ\u00a0ЎўЈ¤Ґ¦§Ё©Є«¬\u00ad®Ї°±Ііґµ¶·ё№є»јЅѕї" +
	"АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюя")

func decodeCP1251(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b) * 2)
	for _, c := range b {
		if c < 0x80 {
			sb.WriteByte(c)
		} else {
			sb.WriteRune(cp1251High[c-0x80])
		}
	}
	return sb.String()
}

var (
	scriptRe = regexp.MustCompile(`(?is)<script\b.*?</script>`)
	titleRe  = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	spaceRe  = regexp.MustCompile(`\s+`)
)

// extractTitle returns the text of the first <title> outside <script> blocks.
func extractTitle(html string) string {
	html = scriptRe.ReplaceAllString(html, "")
	m := titleRe.FindStringSubmatch(html)
	if m == nil {
		return ""
	}
	t := strings.TrimSpace(spaceRe.ReplaceAllString(m[1], " "))
	if len(t) > 120 {
		t = t[:120]
	}
	return t
}

func apiURL(path string) string { return strings.TrimRight(*apiBase, "/") + path }

func apiRequest(method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequest(method, apiURL(path), body)
	if err != nil {
		return nil, err
	}
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	req.Header.Set("X-Zond-Version", version)
	return req, nil
}

func post(payload []byte) error {
	req, err := apiRequest(http.MethodPost, "/api/nodes/reports", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return statusError(resp)
	}
	return nil
}

// statusError keeps error messages short: one line, no HTML pages in the journal.
func statusError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	msg := strings.Join(strings.Fields(string(body)), " ")
	if strings.Contains(resp.Header.Get("Content-Type"), "html") || strings.HasPrefix(msg, "<") {
		msg = ""
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	if msg == "" {
		return fmt.Errorf("status %d (%s)", resp.StatusCode, resp.Request.URL.Path)
	}
	return fmt.Errorf("status %d (%s): %s", resp.StatusCode, resp.Request.URL.Path, msg)
}

// fetchTargets gets this node's target list from the backend. On success the list is
// cached to -targets-cache; if the backend is unreachable, the cached list is used, so a
// node keeps measuring (and saving reports) while the backend is down or blocked.
func fetchTargets() []string {
	list, err := fetchTargetsRemote()
	if err == nil {
		if data, jerr := json.Marshal(list); jerr == nil {
			if werr := os.WriteFile(*targetsFile, data, 0o644); werr != nil {
				logf("targets: cannot write cache: %v", werr)
			}
		}
		logf("targets: %d from backend", len(list))
		return list
	}
	logf("targets: backend unavailable (%v), using cache %s", err, *targetsFile)
	data, rerr := os.ReadFile(*targetsFile)
	if rerr != nil {
		fatal("targets: no backend and no cache: %v", err)
	}
	var cached []string
	if jerr := json.Unmarshal(data, &cached); jerr != nil {
		fatal("targets: broken cache %s: %v", *targetsFile, jerr)
	}
	return cached
}

func fetchTargetsRemote() ([]string, error) {
	req, err := apiRequest(http.MethodGet, "/api/nodes/targets", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, statusError(resp)
	}
	var body struct {
		Targets []string `json:"targets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return nil, err
	}
	return body.Targets, nil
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

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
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
	fmt.Fprintf(os.Stderr, "zond: "+format+"\n", args...)
	os.Exit(1)
}
