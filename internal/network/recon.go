// Package network menyediakan engine Reconnaissance paralel
// berbasis Worker Pool Pattern untuk modul [recon].
package network

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

type ReconConfig struct {
	Target      string
	Ports       []int
	Concurrency int
	Timeout     time.Duration
}

type ReconPortResult struct {
	Port         int           `json:"port"`
	IsOpen       bool          `json:"is_open"`
	Latency      time.Duration `json:"latency_ns"`
	HTTPStatus   string        `json:"http_status"`
	StatusCode   int           `json:"status_code"`
	ServerBanner string        `json:"server_banner"`
}

type ReconSummary struct {
	Target        string            `json:"target"`
	TotalPorts    int               `json:"total_ports"`
	OpenPorts     []ReconPortResult `json:"open_ports"`
	TotalDuration time.Duration     `json:"total_duration_ns"`
}

func RunReconScanner(cfg ReconConfig, onOpenFound func(ReconPortResult)) ReconSummary {
	startTime := time.Now()

	numWorkers := cfg.Concurrency
	if numWorkers <= 0 {
		numWorkers = 50
	}
	if numWorkers > len(cfg.Ports) && len(cfg.Ports) > 0 {
		numWorkers = len(cfg.Ports)
	}

	jobs := make(chan int, len(cfg.Ports))
	results := make(chan ReconPortResult, len(cfg.Ports))

	var wg sync.WaitGroup

	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				res := scanSinglePort(cfg.Target, port, cfg.Timeout)
				results <- res
			}
		}()
	}

	for _, port := range cfg.Ports {
		jobs <- port
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(results)
	}()

	var openPorts []ReconPortResult
	for res := range results {
		if res.IsOpen {
			openPorts = append(openPorts, res)
			if onOpenFound != nil {
				onOpenFound(res)
			}
		}
	}

	sort.Slice(openPorts, func(i, j int) bool {
		return openPorts[i].Port < openPorts[j].Port
	})

	return ReconSummary{
		Target:        cfg.Target,
		TotalPorts:    len(cfg.Ports),
		OpenPorts:     openPorts,
		TotalDuration: time.Since(startTime),
	}
}

func scanSinglePort(target string, port int, timeout time.Duration) ReconPortResult {
	address := net.JoinHostPort(target, fmt.Sprintf("%d", port))
	res := ReconPortResult{Port: port}

	start := time.Now()
	conn, err := net.DialTimeout("tcp", address, timeout)
	res.Latency = time.Since(start)

	if err != nil {
		return res
	}
	_ = conn.Close()
	res.IsOpen = true

	status, statusCode, banner := probeHTTP(target, port, timeout)
	res.HTTPStatus = status
	res.StatusCode = statusCode
	res.ServerBanner = banner

	return res
}

func probeHTTP(target string, port int, timeout time.Duration) (string, int, string) {
	schemes := []string{"http", "https"}
	if port == 443 || port == 8443 {
		schemes = []string{"https", "http"}
	}

	probeTimeout := timeout
	if probeTimeout > 2*time.Second {
		probeTimeout = 2 * time.Second
	}

	client := &http.Client{
		Timeout: probeTimeout,
		Transport: &http.Transport{
			DialContext:     (&net.Dialer{Timeout: probeTimeout}).DialContext,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, scheme := range schemes {
		url := fmt.Sprintf("%s://%s:%d", scheme, target, port)
		req, err := http.NewRequest(http.MethodHead, url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "GoSec-Recon/1.0 (+GDGoC Cyber Security)")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()

		serverBanner := resp.Header.Get("Server")
		if serverBanner == "" {
			serverBanner = "N/A (Header Server tidak dikirimkan)"
		}
		return resp.Status, resp.StatusCode, serverBanner
	}

	return "Non-HTTP / Service Unknown", 0, "-"
}