// Package audit menyediakan engine Web Security Testing
// (OWASP Security Headers Validator & Concurrent Directory Fuzzer).
package audit

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type HeaderCheck struct {
	Name           string `json:"name"`
	Present        bool   `json:"present"`
	Value          string `json:"value"`
	Recommendation string `json:"recommendation"`
	Severity       string `json:"severity"`
}

type FuzzFinding struct {
	Path       string `json:"path"`
	StatusCode int    `json:"status_code"`
	Length     int64  `json:"length"`
	Severity   string `json:"severity"`
}

type WebScanSummary struct {
	Target        string        `json:"target"`
	HeaderChecks  []HeaderCheck `json:"header_checks"`
	FuzzFindings  []FuzzFinding `json:"fuzz_findings"`
	TotalRequests int           `json:"total_requests"`
	TotalDuration time.Duration `json:"total_duration_ns"`
}

type WebScanConfig struct {
	Target      string
	Wordlist    string
	Concurrency int
	Timeout     time.Duration
}

var securityHeaders = []struct {
	Name           string
	Recommendation string
	Severity       string
}{
	{"Strict-Transport-Security", "Tambahkan HSTS: 'max-age=31536000; includeSubDomains; preload'.", "HIGH"},
	{"X-Frame-Options", "Set 'DENY' atau 'SAMEORIGIN' untuk mencegah Clickjacking.", "MEDIUM"},
	{"X-Content-Type-Options", "Set 'nosniff' untuk mencegah MIME-sniffing.", "MEDIUM"},
	{"Content-Security-Policy", "Definisikan CSP ketat, minimal 'default-src 'self''.", "HIGH"},
	{"Referrer-Policy", "Set 'strict-origin-when-cross-origin' atau 'no-referrer'.", "LOW"},
}

var defaultFuzzPaths = []string{
	".env", ".git/HEAD", "config.php", "backup.sql", "admin/",
	".htaccess", "web.config", "phpinfo.php", "server-status",
	"robots.txt", "sitemap.xml", ".DS_Store", "wp-config.php",
}

func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func RunWebScan(cfg WebScanConfig) WebScanSummary {
	startTime := time.Now()

	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 20
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}

	client := newHTTPClient(cfg.Timeout)
	summary := WebScanSummary{Target: cfg.Target}

	headerChecks, totalReq := validateHeaders(client, cfg.Target)
	summary.HeaderChecks = headerChecks
	summary.TotalRequests += totalReq

	paths := loadWordlist(cfg.Wordlist)
	findings, fuzzReq := runFuzzer(client, cfg.Target, paths, cfg.Concurrency)
	summary.FuzzFindings = findings
	summary.TotalRequests += fuzzReq

	summary.TotalDuration = time.Since(startTime)
	return summary
}

func validateHeaders(client *http.Client, target string) ([]HeaderCheck, int) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, 0
	}
	req.Header.Set("User-Agent", "GoSec-WebScan/1.0 (+GDGoC Cyber Security)")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 1
	}
	defer resp.Body.Close()

	var checks []HeaderCheck
	for _, h := range securityHeaders {
		val := resp.Header.Get(h.Name)
		checks = append(checks, HeaderCheck{
			Name:           h.Name,
			Present:        val != "",
			Value:          val,
			Recommendation: h.Recommendation,
			Severity:       h.Severity,
		})
	}
	return checks, 1
}

func loadWordlist(path string) []string {
	if path == "" {
		return defaultFuzzPaths
	}

	file, err := os.Open(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Wordlist '%s' tidak dapat dibuka: %v. Menggunakan daftar bawaan.\n", path, err)
		return defaultFuzzPaths
	}
	defer file.Close()

	var paths []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		paths = append(paths, line)
	}

	if len(paths) == 0 {
		return defaultFuzzPaths
	}
	return paths
}

func runFuzzer(client *http.Client, baseURL string, paths []string, concurrency int) ([]FuzzFinding, int) {
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}

	jobs := make(chan string, len(paths))
	results := make(chan FuzzFinding, len(paths))

	var wg sync.WaitGroup
	numWorkers := concurrency
	if numWorkers > len(paths) {
		numWorkers = len(paths)
	}

	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				finding, ok := fuzzSinglePath(client, baseURL, path)
				if ok {
					results <- finding
				}
			}
		}()
	}

	for _, p := range paths {
		jobs <- p
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(results)
	}()

	var findings []FuzzFinding
	for f := range results {
		findings = append(findings, f)
	}

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Path < findings[j].Path
	})

	return findings, len(paths)
}

func fuzzSinglePath(client *http.Client, baseURL, path string) (FuzzFinding, bool) {
	url := baseURL + strings.TrimPrefix(path, "/")
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return FuzzFinding{}, false
	}
	req.Header.Set("User-Agent", "GoSec-WebScan/1.0 (+GDGoC Cyber Security)")

	resp, err := client.Do(req)
	if err != nil {
		return FuzzFinding{}, false
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK ||
		resp.StatusCode == http.StatusMovedPermanently ||
		resp.StatusCode == http.StatusFound ||
		resp.StatusCode == http.StatusUnauthorized ||
		resp.StatusCode == http.StatusForbidden {

		severity := "LOW"
		switch resp.StatusCode {
		case http.StatusOK:
			severity = "HIGH"
		case http.StatusUnauthorized, http.StatusForbidden:
			severity = "MEDIUM"
		}

		sensitive := []string{".env", ".git", "backup.sql", "config.php", "wp-config.php"}
		for _, s := range sensitive {
			if strings.Contains(path, s) && resp.StatusCode == http.StatusOK {
				severity = "CRITICAL"
				break
			}
		}

		return FuzzFinding{
			Path:       path,
			StatusCode: resp.StatusCode,
			Length:     resp.ContentLength,
			Severity:   severity,
		}, true
	}

	return FuzzFinding{}, false
}