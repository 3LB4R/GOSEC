// Package network menyediakan engine Layer 4 TCP Socket Dialer
// dan Layer 7 HTTP Banner Probe untuk modul [probe].
package network

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"
)

type Result struct {
	Target       string        `json:"target"`
	Port         int           `json:"port"`
	IsOpen       bool          `json:"is_open"`
	Latency      time.Duration `json:"latency_ns"`
	HTTPStatus   string        `json:"http_status"`
	StatusCode   int           `json:"status_code"`
	ServerBanner string        `json:"server_banner"`
	Error        string        `json:"error,omitempty"`
}

type Config struct {
	Target  string
	Port    int
	Timeout time.Duration
}

func ExecuteProbe(cfg Config) Result {
	address := net.JoinHostPort(cfg.Target, fmt.Sprintf("%d", cfg.Port))
	result := Result{Target: cfg.Target, Port: cfg.Port}

	start := time.Now()
	conn, err := net.DialTimeout("tcp", address, cfg.Timeout)
	result.Latency = time.Since(start)

	if err != nil {
		result.IsOpen = false
		result.Error = err.Error()
		return result
	}
	_ = conn.Close()
	result.IsOpen = true

	status, statusCode, server := probeHTTPBanner(cfg.Target, cfg.Port, cfg.Timeout)
	result.HTTPStatus = status
	result.StatusCode = statusCode
	result.ServerBanner = server

	return result
}

func probeHTTPBanner(target string, port int, timeout time.Duration) (string, int, string) {
	schemes := []string{"http", "https"}
	if port == 443 || port == 8443 {
		schemes = []string{"https", "http"}
	}

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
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
		req.Header.Set("User-Agent", "GoSec-Probe/1.0 (+GDGoC Cyber Security)")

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

	return "Non-HTTP / Layanan Tidak Merespons HTTP", 0, "Unknown"
}