// Package reporter menyediakan HTML Report Generator dengan
// desain dashboard profesional (dark cyber theme, self-contained).
package reporter

import (
	"fmt"
	"html/template"
	"os"
	"strings"
	"time"
)

// htmlTemplate adalah template HTML self-contained (tanpa CDN eksternal)
// yang menghasilkan dashboard laporan keamanan profesional.
const htmlTemplate = `<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>GoSec Security Report — {{.Metadata.GeneratedAt.Format "2006-01-02 15:04"}}</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  :root {
    --bg-0: #0a0e1a;
    --bg-1: #111827;
    --bg-2: #1a2234;
    --bg-3: #232d42;
    --border: #2a3654;
    --text: #e4e9f2;
    --text-dim: #8892a6;
    --blue: #4285F4;
    --red: #EA4335;
    --yellow: #FBBC05;
    --green: #34A853;
    --cyan: #00d9ff;
    --critical: #ff2d55;
    --high: #ff6b35;
    --medium: #fbbf24;
    --low: #60a5fa;
    --ok: #10b981;
  }
  body {
    font-family: 'SF Mono', 'Consolas', 'Monaco', monospace;
    background: var(--bg-0);
    color: var(--text);
    line-height: 1.6;
    padding: 24px;
    min-height: 100vh;
    background-image:
      radial-gradient(circle at 20% 10%, rgba(66,133,244,0.08) 0%, transparent 40%),
      radial-gradient(circle at 80% 80%, rgba(234,67,53,0.06) 0%, transparent 40%);
  }
  .container { max-width: 1280px; margin: 0 auto; }

  /* Header */
  .header {
    background: linear-gradient(135deg, var(--bg-2) 0%, var(--bg-1) 100%);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 32px;
    margin-bottom: 24px;
    position: relative;
    overflow: hidden;
  }
  .header::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0; height: 3px;
    background: linear-gradient(90deg, var(--blue), var(--red), var(--yellow), var(--green));
  }
  .header-top { display: flex; align-items: center; gap: 16px; margin-bottom: 16px; }
  .logo-badge {
    width: 56px; height: 56px;
    background: linear-gradient(135deg, var(--blue), var(--cyan));
    border-radius: 12px;
    display: flex; align-items: center; justify-content: center;
    font-size: 28px; font-weight: bold;
    box-shadow: 0 0 24px rgba(66,133,244,0.4);
  }
  .header h1 {
    font-size: 26px;
    font-weight: 700;
    letter-spacing: -0.5px;
    background: linear-gradient(90deg, #fff, var(--cyan));
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
  }
  .header .subtitle { color: var(--text-dim); font-size: 13px; margin-top: 2px; }
  .meta-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px;
    margin-top: 20px;
  }
  .meta-item {
    background: var(--bg-3);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 16px;
  }
  .meta-label { color: var(--text-dim); font-size: 11px; text-transform: uppercase; letter-spacing: 1px; }
  .meta-value { color: var(--text); font-size: 14px; font-weight: 600; margin-top: 4px; word-break: break-all; }

  /* Stats */
  .stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
  }
  .stat-card {
    background: var(--bg-1);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
    position: relative;
    overflow: hidden;
    transition: transform 0.2s, border-color 0.2s;
  }
  .stat-card:hover { transform: translateY(-2px); border-color: var(--blue); }
  .stat-card .stat-icon {
    position: absolute; top: 16px; right: 16px;
    font-size: 24px; opacity: 0.5;
  }
  .stat-card .stat-value {
    font-size: 32px; font-weight: 700; line-height: 1;
    margin-bottom: 6px;
  }
  .stat-card .stat-label {
    color: var(--text-dim); font-size: 12px;
    text-transform: uppercase; letter-spacing: 1px;
  }
  .stat-card.blue .stat-value { color: var(--blue); }
  .stat-card.green .stat-value { color: var(--ok); }
  .stat-card.yellow .stat-value { color: var(--yellow); }
  .stat-card.red .stat-value { color: var(--critical); }
  .stat-card.cyan .stat-value { color: var(--cyan); }

  /* Section */
  .section {
    background: var(--bg-1);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 24px;
    margin-bottom: 24px;
  }
  .section-header {
    display: flex; align-items: center; gap: 12px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 20px;
  }
  .section-badge {
    padding: 4px 10px; border-radius: 6px;
    font-size: 11px; font-weight: 700;
    text-transform: uppercase; letter-spacing: 1px;
  }
  .badge-probe { background: rgba(66,133,244,0.15); color: var(--blue); border: 1px solid var(--blue); }
  .badge-recon { background: rgba(251,188,5,0.15); color: var(--yellow); border: 1px solid var(--yellow); }
  .badge-webscan { background: rgba(234,67,53,0.15); color: var(--red); border: 1px solid var(--red); }
  .section-header h2 {
    font-size: 18px; font-weight: 600;
    color: #fff; flex: 1;
  }

  /* Table */
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  thead th {
    text-align: left;
    padding: 10px 12px;
    background: var(--bg-3);
    color: var(--text-dim);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 1px;
    font-weight: 600;
    border-bottom: 1px solid var(--border);
  }
  tbody td {
    padding: 10px 12px;
    border-bottom: 1px solid var(--bg-3);
    color: var(--text);
  }
  tbody tr:hover { background: var(--bg-2); }
  tbody tr:last-child td { border-bottom: none; }
  code {
    background: var(--bg-3);
    padding: 2px 6px;
    border-radius: 4px;
    font-size: 12px;
    color: var(--cyan);
  }

  /* Pill / Badge */
  .pill {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 20px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }
  .pill-ok { background: rgba(16,185,129,0.15); color: var(--ok); border: 1px solid var(--ok); }
  .pill-missing { background: rgba(255,45,85,0.15); color: var(--critical); border: 1px solid var(--critical); }
  .pill-critical { background: rgba(255,45,85,0.2); color: var(--critical); border: 1px solid var(--critical); }
  .pill-high { background: rgba(255,107,53,0.2); color: var(--high); border: 1px solid var(--high); }
  .pill-medium { background: rgba(251,191,36,0.2); color: var(--medium); border: 1px solid var(--medium); }
  .pill-low { background: rgba(96,165,250,0.2); color: var(--low); border: 1px solid var(--low); }
  .pill-open { background: rgba(16,185,129,0.15); color: var(--ok); border: 1px solid var(--ok); }
  .pill-closed { background: rgba(255,45,85,0.15); color: var(--critical); border: 1px solid var(--critical); }

  /* Empty state */
  .empty {
    text-align: center;
    padding: 32px;
    color: var(--text-dim);
    font-style: italic;
  }

  /* Footer */
  .footer {
    text-align: center;
    padding: 24px;
    color: var(--text-dim);
    font-size: 12px;
    border-top: 1px solid var(--border);
    margin-top: 32px;
  }
  .footer strong { color: var(--cyan); }

  /* Responsive */
  @media (max-width: 640px) {
    body { padding: 12px; }
    .header { padding: 20px; }
    .header h1 { font-size: 20px; }
    .stat-card .stat-value { font-size: 24px; }
    table { font-size: 12px; }
    thead th, tbody td { padding: 8px; }
  }
</style>
</head>
<body>
<div class="container">

  <!-- Header -->
  <div class="header">
    <div class="header-top">
      <div class="logo-badge">🛡️</div>
      <div>
        <h1>GoSec Security Audit Report</h1>
        <div class="subtitle">Unified Security Engine v1.0 — GDGoC UIN Alauddin Cyber Security Division</div>
      </div>
    </div>
    <div class="meta-grid">
      <div class="meta-item">
        <div class="meta-label">Generated At</div>
        <div class="meta-value">{{.Metadata.GeneratedAt.Format "2006-01-02 15:04:05 MST"}}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Tool Version</div>
        <div class="meta-value">{{.Metadata.Tool}} {{.Metadata.Version}}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Operator</div>
        <div class="meta-value">{{.Metadata.Operator}}</div>
      </div>
    </div>
  </div>

  <!-- Stats Overview -->
  <div class="stats">
    {{if .Probe}}
    <div class="stat-card blue">
      <div class="stat-icon">🔍</div>
      <div class="stat-value">{{if .Probe.IsOpen}}OPEN{{else}}CLOSED{{end}}</div>
      <div class="stat-label">Probe Port {{.Probe.Port}}</div>
    </div>
    {{end}}
    {{if .Recon}}
    <div class="stat-card green">
      <div class="stat-icon">📡</div>
      <div class="stat-value">{{len .Recon.OpenPorts}}</div>
      <div class="stat-label">Open Ports Found</div>
    </div>
    <div class="stat-card cyan">
      <div class="stat-icon">⚡</div>
      <div class="stat-value">{{.Recon.TotalDuration.Milliseconds}}ms</div>
      <div class="stat-label">Recon Duration</div>
    </div>
    {{end}}
    {{if .WebScan}}
    <div class="stat-card red">
      <div class="stat-icon">🌐</div>
      <div class="stat-value">{{.WebScan.TotalRequests}}</div>
      <div class="stat-label">HTTP Requests</div>
    </div>
    {{end}}
  </div>

  <!-- Probe Section -->
  {{if .Probe}}
  <div class="section">
    <div class="section-header">
      <span class="section-badge badge-probe">probe</span>
      <h2>Host Discovery & TCP Port Inspection</h2>
    </div>
    <table>
      <thead><tr><th>Field</th><th>Value</th></tr></thead>
      <tbody>
        <tr><td>Target</td><td><code>{{.Probe.Target}}</code></td></tr>
        <tr><td>Port</td><td><code>{{.Probe.Port}}/tcp</code></td></tr>
        <tr><td>State</td><td>
          {{if .Probe.IsOpen}}<span class="pill pill-open">OPEN</span>{{else}}<span class="pill pill-closed">CLOSED</span>{{end}}
        </td></tr>
        {{if .Probe.IsOpen}}
        <tr><td>Latency (RTT)</td><td><code>{{.Probe.Latency}}</code></td></tr>
        <tr><td>HTTP Status</td><td><code>{{.Probe.HTTPStatus}}</code></td></tr>
        <tr><td>Server Banner</td><td><code>{{.Probe.ServerBanner}}</code></td></tr>
        {{else}}
        <tr><td>Error</td><td><code>{{.Probe.Error}}</code></td></tr>
        {{end}}
      </tbody>
    </table>
  </div>
  {{end}}

  <!-- Recon Section -->
  {{if .Recon}}
  <div class="section">
    <div class="section-header">
      <span class="section-badge badge-recon">recon</span>
      <h2>Reconnaissance Automation & Concurrency</h2>
    </div>
    <table>
      <thead><tr><th>Field</th><th>Value</th></tr></thead>
      <tbody>
        <tr><td>Target</td><td><code>{{.Recon.Target}}</code></td></tr>
        <tr><td>Total Ports Scanned</td><td><code>{{.Recon.TotalPorts}}</code></td></tr>
        <tr><td>Open Ports Found</td><td><code>{{len .Recon.OpenPorts}}</code></td></tr>
        <tr><td>Total Duration</td><td><code>{{.Recon.TotalDuration}}</code></td></tr>
      </tbody>
    </table>

    {{if .Recon.OpenPorts}}
    <h3 style="margin: 20px 0 12px; font-size: 14px; color: var(--cyan);">Open Ports Detail</h3>
    <table>
      <thead>
        <tr><th>Port</th><th>State</th><th>Latency</th><th>HTTP Status</th><th>Server Banner</th></tr>
      </thead>
      <tbody>
        {{range .Recon.OpenPorts}}
        <tr>
          <td><code>{{.Port}}/tcp</code></td>
          <td><span class="pill pill-open">OPEN</span></td>
          <td><code>{{.Latency}}</code></td>
          <td><code>{{if .HTTPStatus}}{{.HTTPStatus}}{{else}}-{{end}}</code></td>
          <td><code>{{if .ServerBanner}}{{.ServerBanner}}{{else}}-{{end}}</code></td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{end}}
  </div>
  {{end}}

  <!-- WebScan Section -->
  {{if .WebScan}}
  <div class="section">
    <div class="section-header">
      <span class="section-badge badge-webscan">webscan</span>
      <h2>OWASP Security Headers & Fuzzing Audit</h2>
    </div>
    <table>
      <thead><tr><th>Field</th><th>Value</th></tr></thead>
      <tbody>
        <tr><td>Target</td><td><code>{{.WebScan.Target}}</code></td></tr>
        <tr><td>Total Requests</td><td><code>{{.WebScan.TotalRequests}}</code></td></tr>
        <tr><td>Total Duration</td><td><code>{{.WebScan.TotalDuration}}</code></td></tr>
      </tbody>
    </table>

    <h3 style="margin: 20px 0 12px; font-size: 14px; color: var(--cyan);">Security Headers Validation</h3>
    <table>
      <thead>
        <tr><th>Header</th><th>Status</th><th>Severity</th><th>Recommendation</th></tr>
      </thead>
      <tbody>
        {{range .WebScan.HeaderChecks}}
        <tr>
          <td><code>{{.Name}}</code></td>
          <td>
            {{if .Present}}<span class="pill pill-ok">PRESENT</span>
            {{else}}<span class="pill pill-missing">MISSING</span>{{end}}
          </td>
          <td>
            {{if eq .Severity "CRITICAL"}}<span class="pill pill-critical">{{.Severity}}</span>
            {{else if eq .Severity "HIGH"}}<span class="pill pill-high">{{.Severity}}</span>
            {{else if eq .Severity "MEDIUM"}}<span class="pill pill-medium">{{.Severity}}</span>
            {{else}}<span class="pill pill-low">{{.Severity}}</span>{{end}}
          </td>
          <td style="font-size: 12px;">{{.Recommendation}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>

    {{if .WebScan.FuzzFindings}}
    <h3 style="margin: 20px 0 12px; font-size: 14px; color: var(--cyan);">Directory & File Fuzzing Findings</h3>
    <table>
      <thead>
        <tr><th>Path</th><th>Status Code</th><th>Severity</th><th>Length</th></tr>
      </thead>
      <tbody>
        {{range .WebScan.FuzzFindings}}
        <tr>
          <td><code>{{.Path}}</code></td>
          <td><code>{{.StatusCode}}</code></td>
          <td>
            {{if eq .Severity "CRITICAL"}}<span class="pill pill-critical">{{.Severity}}</span>
            {{else if eq .Severity "HIGH"}}<span class="pill pill-high">{{.Severity}}</span>
            {{else if eq .Severity "MEDIUM"}}<span class="pill pill-medium">{{.Severity}}</span>
            {{else}}<span class="pill pill-low">{{.Severity}}</span>{{end}}
          </td>
          <td><code>{{.Length}}</code></td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{else}}
    <h3 style="margin: 20px 0 12px; font-size: 14px; color: var(--cyan);">Directory & File Fuzzing Findings</h3>
    <div class="empty">✅ Tidak ada kebocoran file/direktori sensitif yang terdeteksi.</div>
    {{end}}
  </div>
  {{end}}

  <!-- Footer -->
  <div class="footer">
    <p>Laporan ini dihasilkan secara otomatis oleh <strong>GoSec Security Engine v1.0</strong></p>
    <p>GDGoC UIN Alauddin Makassar — Cyber Security Division</p>
  </div>

</div>
</body>
</html>`

// ExportHTML menghasilkan laporan HTML self-contained
// dengan dashboard profesional bertema dark cyber.
func ExportHTML(report *AuditReportData, outputPath string) error {
	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"now": time.Now,
	}).Parse(htmlTemplate)
	if err != nil {
		return fmt.Errorf("gagal parse template HTML: %w", err)
	}

	file, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("gagal membuat file HTML '%s': %w", outputPath, err)
	}
	defer file.Close()

	if err := tmpl.Execute(file, report); err != nil {
		return fmt.Errorf("gagal render template HTML: %w", err)
	}

	return nil
}

// Helper untuk mengecek apakah string ada di slice (dipakai opsional).
func contains(s []string, v string) bool {
	for _, item := range s {
		if strings.EqualFold(item, v) {
			return true
		}
	}
	return false
}