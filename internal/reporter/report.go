// Package reporter menyediakan eksportir laporan terpadu
// ke format JSON dan Markdown untuk modul [report].
package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"gosec/internal/audit"
	"gosec/internal/network"
)

// AuditReportData adalah struct terpadu yang menggabungkan
// seluruh temuan dari modul probe, recon, dan webscan.
type AuditReportData struct {
	Metadata ReportMetadata        `json:"metadata"`
	Probe    *network.Result       `json:"probe,omitempty"`
	Recon    *network.ReconSummary `json:"recon,omitempty"`
	WebScan  *audit.WebScanSummary `json:"webscan,omitempty"`
}

// ReportMetadata menyimpan informasi konteks laporan.
type ReportMetadata struct {
	Tool        string    `json:"tool"`
	Version     string    `json:"version"`
	GeneratedAt time.Time `json:"generated_at"`
	Operator    string    `json:"operator,omitempty"`
}

// NewReportData membuat instance AuditReportData dengan metadata default.
func NewReportData() *AuditReportData {
	return &AuditReportData{
		Metadata: ReportMetadata{
			Tool:        "GoSec Security Engine",
			Version:     "v1.0",
			GeneratedAt: time.Now(),
			Operator:    "GDGoC UIN Alauddin — Cyber Security Division",
		},
	}
}

// ExportJSON menulis laporan ke file JSON dengan indentasi rapi.
func ExportJSON(report *AuditReportData, outputPath string) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("gagal melakukan marshal JSON: %w", err)
	}

	if err := os.WriteFile(outputPath, data, 0o644); err != nil {
		return fmt.Errorf("gagal menulis file JSON '%s': %w", outputPath, err)
	}
	return nil
}

// ExportMarkdown menulis laporan ke file Markdown dengan struktur tabel temuan.
func ExportMarkdown(report *AuditReportData, outputPath string) error {
	var sb strings.Builder

	// --- Header Laporan ---
	sb.WriteString("# 🛡️ GoSec Security Engine — Unified Audit Report\n\n")
	sb.WriteString(fmt.Sprintf("**Tool:** %s `%s`  \n", report.Metadata.Tool, report.Metadata.Version))
	sb.WriteString(fmt.Sprintf("**Generated:** %s  \n", report.Metadata.GeneratedAt.Format("2006-01-02 15:04:05 MST")))
	sb.WriteString(fmt.Sprintf("**Operator:** %s  \n\n", report.Metadata.Operator))
	sb.WriteString("---\n\n")

	// --- Bagian Probe ---
	if report.Probe != nil {
		sb.WriteString("## 🔍 [probe] Host Discovery & TCP Port Scanner\n\n")
		sb.WriteString("| Field | Value |\n")
		sb.WriteString("|:------|:------|\n")
		sb.WriteString(fmt.Sprintf("| Target | `%s` |\n", report.Probe.Target))
		sb.WriteString(fmt.Sprintf("| Port | `%d/tcp` |\n", report.Probe.Port))
		if report.Probe.IsOpen {
			sb.WriteString("| State | ✅ **OPEN** |\n")
			sb.WriteString(fmt.Sprintf("| Latency (RTT) | `%v` |\n", report.Probe.Latency.Round(time.Microsecond)))
			sb.WriteString(fmt.Sprintf("| HTTP Status | `%s` |\n", report.Probe.HTTPStatus))
			sb.WriteString(fmt.Sprintf("| Server Banner | `%s` |\n", report.Probe.ServerBanner))
		} else {
			sb.WriteString("| State | ❌ **CLOSED / FILTERED** |\n")
			// FIX: Error bertipe string, bukan error interface
			if report.Probe.Error != "" {
				sb.WriteString(fmt.Sprintf("| Error | `%s` |\n", report.Probe.Error))
			}
		}
		sb.WriteString("\n")
	}

	// --- Bagian Recon ---
	if report.Recon != nil {
		sb.WriteString("## 📡 [recon] Reconnaissance Automation & Concurrency\n\n")
		sb.WriteString(fmt.Sprintf("**Target:** `%s`  \n", report.Recon.Target))
		sb.WriteString(fmt.Sprintf("**Total Ports Scanned:** `%d`  \n", report.Recon.TotalPorts))
		sb.WriteString(fmt.Sprintf("**Open Ports Found:** `%d`  \n", len(report.Recon.OpenPorts)))
		sb.WriteString(fmt.Sprintf("**Total Duration:** `%v`  \n\n", report.Recon.TotalDuration.Round(time.Millisecond)))

		if len(report.Recon.OpenPorts) > 0 {
			sb.WriteString("### Open Ports Detail\n\n")
			sb.WriteString("| Port | State | Latency | HTTP Status | Server Banner |\n")
			sb.WriteString("|:-----|:------|:--------|:------------|:--------------|\n")
			for _, p := range report.Recon.OpenPorts {
				server := p.ServerBanner
				if server == "" {
					server = "-"
				}
				httpStatus := p.HTTPStatus
				if httpStatus == "" {
					httpStatus = "-"
				}
				sb.WriteString(fmt.Sprintf("| `%d/tcp` | ✅ OPEN | `%v` | `%s` | `%s` |\n",
					p.Port, p.Latency.Round(time.Microsecond), httpStatus, server))
			}
			sb.WriteString("\n")
		}
	}

	// --- Bagian WebScan: Security Headers ---
	if report.WebScan != nil {
		sb.WriteString("## 🌐 [webscan] Web Security Testing & Misconfiguration Audit\n\n")
		sb.WriteString(fmt.Sprintf("**Target:** `%s`  \n", report.WebScan.Target))
		sb.WriteString(fmt.Sprintf("**Total Requests:** `%d`  \n", report.WebScan.TotalRequests))
		sb.WriteString(fmt.Sprintf("**Total Duration:** `%v`  \n\n", report.WebScan.TotalDuration.Round(time.Millisecond)))

		sb.WriteString("### OWASP Security Headers Validation\n\n")
		sb.WriteString("| Header | Status | Value | Severity | Recommendation |\n")
		sb.WriteString("|:-------|:-------|:------|:---------|:---------------|\n")
		for _, h := range report.WebScan.HeaderChecks {
			status := "❌ **MISSING**"
			value := "-"
			if h.Present {
				status = "✅ **PRESENT**"
				value = h.Value
				if len(value) > 40 {
					value = value[:37] + "..."
				}
			}
			sb.WriteString(fmt.Sprintf("| `%s` | %s | `%s` | `%s` | %s |\n",
				h.Name, status, value, h.Severity, h.Recommendation))
		}
		sb.WriteString("\n")

		// --- Bagian WebScan: Fuzzing Findings ---
		if len(report.WebScan.FuzzFindings) > 0 {
			sb.WriteString("### Directory & File Fuzzing Findings\n\n")
			sb.WriteString("| Path | Status Code | Severity |\n")
			sb.WriteString("|:-----|:------------|:---------|\n")
			for _, f := range report.WebScan.FuzzFindings {
				sb.WriteString(fmt.Sprintf("| `%s` | `%d` | `%s` |\n", f.Path, f.StatusCode, f.Severity))
			}
			sb.WriteString("\n")
		} else {
			sb.WriteString("### Directory & File Fuzzing Findings\n\n")
			sb.WriteString("_Tidak ada kebocoran file/direktori sensitif yang terdeteksi._\n\n")
		}
	}

	sb.WriteString("---\n\n")
	sb.WriteString("_Laporan ini dihasilkan secara otomatis oleh GoSec Security Engine v1.0._\n")
	sb.WriteString("_GDGoC UIN Alauddin Makassar — Cyber Security Division._\n")

	if err := os.WriteFile(outputPath, []byte(sb.String()), 0o644); err != nil {
		return fmt.Errorf("gagal menulis file Markdown '%s': %w", outputPath, err)
	}
	return nil
}