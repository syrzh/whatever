// zond-probe: reachability check for domains from the current network.
//
// For each domain: DNS (local resolver vs control resolver) -> TCP -> TLS with
// the real SNI -> if TLS fails, TLS to the same IP with a neutral SNI -> HTTP GET.
// Result: JSON with timings, error kinds and a verdict.
//
// Usage:
//
//	./zond-probe                          check the built-in list, save results to a file
//	./zond-probe -list domains.txt        check domains from a file
//	./zond-probe -target meduza.io        check one domain, print full JSON
//	sudo ./zond-probe -iface wwan0 -dns 10.0.0.1 ...   bind to a specific modem
//	./zond-probe -version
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

// Set at build time: go build -ldflags "-X main.version=v0.3"
var version = "dev"

type Step struct {
	OK      bool    `json:"ok"`
	Ms      float64 `json:"ms"`
	Error   string  `json:"error,omitempty"`
	ErrKind string  `json:"err_kind,omitempty"` // timeout | reset | refused | eof | tls | dns | other
}

type Result struct {
	Target       string   `json:"target"`
	Iface        string   `json:"iface,omitempty"`
	CheckedAt    string   `json:"checked_at"`
	LocalDNS     string   `json:"local_dns"`
	LocalIPs     []string `json:"local_ips"`
	ControlIPs   []string `json:"control_ips"`
	DNSDiffers   bool     `json:"dns_differs"`
	DNS          Step     `json:"dns"`
	IP           string   `json:"ip,omitempty"`
	TCP          *Step    `json:"tcp,omitempty"`
	TLS          *Step    `json:"tls,omitempty"`
	TLSControl   *Step    `json:"tls_control,omitempty"`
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

// Verdicts and their human-readable meaning.
var verdictText = map[string]string{
	"OK":                "открывается",
	"DNS_FAIL":          "DNS не отвечает или имени нет",
	"TCP_TIMEOUT":       "соединение не устанавливается — похоже на блокировку по IP",
	"TCP_RESET":         "соединение сброшено сразу — похоже на блокировку по IP",
	"TCP_REFUSED":       "порт закрыт на сервере",
	"SNI_DPI_DROP":      "DPI по имени: пакеты глотаются (таймаут)",
	"SNI_DPI_RESET":     "DPI по имени: соединение сбрасывается",
	"TLS_CERT_PROBLEM":  "чужой сертификат — подмена или заглушка",
	"IP_FILTER_OR_DOWN": "TLS не проходит ни с каким именем: фильтр по IP или сервер лежит (нужна контрольная точка снаружи)",
	"HTTP_TIMEOUT":      "TLS прошёл, но HTTP не отвечает — возможно замедление",
	"HTTP_RESET":        "TLS прошёл, но HTTP сброшен",
	"HTTP_EOF":          "TLS прошёл, но соединение закрылось без ответа",
	"HTTP_OTHER":        "ошибка на уровне HTTP",
}

// Built-in list used when started without -target/-list.
var defaultTargets = []string{
	// controls: should always open in Russia
	"ya.ru", "vk.com", "gosuslugi.ru", "google.com",
	// long-standing registry blocks
	"linkedin.com", "rutracker.org",
	// TSPU-era blocks
	"meduza.io", "instagram.com", "facebook.com", "x.com", "discord.com",
	"signal.org", "torproject.org", "youtube.com",
	// foreign media
	"bbc.com", "dw.com", "publico.pt",
	// gambling / adult
	"1xbet.com", "pokerstars.com", "pornhub.com",
}

var (
	target      = flag.String("target", "", "check one domain and print full JSON")
	listFile    = flag.String("list", "", "file with one domain per line")
	outFile     = flag.String("out", "", "results file (default zond-results-<time>.jsonl)")
	parallel    = flag.Int("parallel", 4, "checks in parallel")
	port        = flag.Int("port", 443, "TCP port")
	iface       = flag.String("iface", "", "network interface to bind to (needs root), e.g. wwan0")
	localDNS    = flag.String("dns", "", "local resolver IP (default: first nameserver in /etc/resolv.conf)")
	controlDNS  = flag.String("control-dns", "1.1.1.1", "control resolver IP")
	controlSNI  = flag.String("control-sni", "example.com", "neutral SNI for the control TLS test")
	timeout     = flag.Duration("timeout", 10*time.Second, "timeout per step")
	maxBody     = flag.Int64("max-body", 32*1024, "max bytes of the HTTP body to read")
	showVersion = flag.Bool("version", false, "print version and exit")
)

func main() {
	flag.Parse()
	if *showVersion {
		fmt.Println("zond-probe", version)
		return
	}
	if *localDNS == "" {
		*localDNS = systemNameserver()
	}

	if *target != "" {
		printJSON(check(*target))
		return
	}

	targets := defaultTargets
	if *listFile != "" {
		var err error
		if targets, err = readList(*listFile); err != nil {
			fmt.Fprintln(os.Stderr, "не могу прочитать список:", err)
			os.Exit(1)
		}
	}
	if *outFile == "" {
		*outFile = "zond-results-" + time.Now().Format("20060102-150405") + ".jsonl"
	}

	fmt.Printf("zond-probe %s\n", version)
	netInfo := lookupNetwork()
	if netInfo.Error != "" {
		fmt.Println("Сеть: не удалось определить (проверка продолжится)")
	} else {
		fmt.Printf("Сеть: %s  %s  %s, %s %s\n", netInfo.IP, netInfo.Org, netInfo.City, netInfo.Region, netInfo.Country)
	}
	fmt.Printf("Проверяю %d сайтов...\n\n", len(targets))

	results := make([]Result, len(targets))
	sem := make(chan struct{}, max(1, *parallel))
	done := make(chan int)
	for i, t := range targets {
		go func(i int, t string) {
			sem <- struct{}{}
			results[i] = check(t)
			<-sem
			done <- i
		}(i, t)
	}
	for range targets {
		r := results[<-done]
		fmt.Printf("  %-18s %-18s %s\n", r.Target, r.Verdict, verdictText[r.Verdict])
	}

	f, err := os.Create(*outFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "не могу записать результаты:", err)
		os.Exit(1)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	_ = enc.Encode(map[string]any{
		"probe_version": version,
		"network":       netInfo,
		"checked_at":    time.Now().UTC().Format(time.RFC3339),
	})
	for _, r := range results {
		_ = enc.Encode(r)
	}
	fmt.Printf("\nГотово. Результаты: %s\n", *outFile)
}

func check(host string) Result {
	r := Result{
		Target:    host,
		Iface:     *iface,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		LocalDNS:  *localDNS,
	}
	dialer := newDialer()

	// 1. DNS: local (operator) resolver vs control resolver.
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

	// 2. TCP connect.
	start = time.Now()
	conn, err := dialer.Dial("tcp", addr)
	tcpStep := step(start, err)
	r.TCP = &tcpStep
	if err != nil {
		r.Verdict = "TCP_" + strings.ToUpper(tcpStep.ErrKind)
		return r
	}

	// 3. TLS with the real SNI (full certificate verification).
	start = time.Now()
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
	_ = tlsConn.SetDeadline(time.Now().Add(*timeout))
	err = tlsConn.Handshake()
	tlsStep := step(start, err)
	r.TLS = &tlsStep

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
		ctlStep := step(start, cerr)
		r.TLSControl = &ctlStep

		switch {
		case ctlStep.OK && tlsStep.ErrKind == "timeout":
			r.Verdict = "SNI_DPI_DROP"
		case ctlStep.OK && (tlsStep.ErrKind == "reset" || tlsStep.ErrKind == "eof"):
			r.Verdict = "SNI_DPI_RESET"
		case ctlStep.OK && tlsStep.ErrKind == "tls":
			r.Verdict = "TLS_CERT_PROBLEM"
		default:
			// Neither the real nor the neutral name gets through to this IP:
			// filtering by address, or the server itself is down. Only a vantage
			// point outside the country can tell these apart.
			r.Verdict = "IP_FILTER_OR_DOWN"
		}
		return r
	}

	// 5. HTTP GET over the established TLS connection.
	start = time.Now()
	resp, err := httpGet(tlsConn, host)
	tlsConn.Close()
	httpStep := step(start, err)
	r.HTTP = &httpStep
	r.HTTPStatus = resp.status
	r.HTTPLocation = resp.location
	r.HTTPBytes = resp.bytes
	r.HTTPTitle = resp.title

	// TLS passed with full verification for the real name, so the server is
	// legitimate even if the control resolver returned other IPs (CDN / geo-DNS).
	if err != nil {
		r.Verdict = "HTTP_" + strings.ToUpper(httpStep.ErrKind)
	} else {
		r.Verdict = "OK"
	}
	return r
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
	// Only the beginning of the page: enough for <title> and stub detection,
	// and it keeps mobile traffic per check small.
	body, err := io.ReadAll(io.LimitReader(resp.Body, *maxBody))
	res.bytes = len(body)
	res.title = extractTitle(string(body))
	return res, err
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

// lookupNetwork asks ipinfo.io who we are: public IP, operator (ASN), city.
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

func printJSON(r Result) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(r)
}
