<div align="center">

# GoSec v1.0

**Modular Interactive CLI Security Scanner Engine**

_Dikembangkan untuk Divisi Cyber Security — Google Developer Groups on Campus (GDGoC) UIN Alauddin Makassar_

![Go](https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white)
![Zero Dependency](https://img.shields.io/badge/Dependencies-Zero-4285F4?style=for-the-badge)
![Version](https://img.shields.io/badge/Version-v1.0-34A853?style=for-the-badge)
![GDGoC](https://img.shields.io/badge/GDGoC-Cyber%20Security-EA4335?style=for-the-badge)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-FBBC05?style=for-the-badge)

</div>

---

## Preview

<p align="center">
  <img src="assets/preview.png.png" alt="GoSec v1.0 Interactive Mode" width="680"/>
</p>

> _Simpan screenshot terminal GoSec di folder `assets/preview.png` agar tampilan di atas langsung muncul di GitHub._

---

## Tentang GoSec

**GoSec** adalah _command-line security scanner_ modular berbasis **Go (Golang)** dengan arsitektur ringan dan **minim/tanpa dependensi eksternal** (memanfaatkan _standard library_ Go). Tool ini dirancang dengan antarmuka **mode interaktif** yang ramah untuk kebutuhan edukasi, _study jam_, dan pengujian keamanan jaringan maupun aplikasi web secara terkontrol.

---

## Fitur Utama

Mode interaktif GoSec menyediakan 4 modul inti yang dapat langsung dipilih dari menu terminal:

| Menu  | Modul         | Deskripsi                                                                                                                                                        |
| :---: | :------------ | :--------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `[1]` | **`probe`**   | **Single TCP Port + HTTP Banner Probe** — Memeriksa status port TCP tunggal dan mengambil _banner_ / informasi dasar dari layanan HTTP.                          |
| `[2]` | **`recon`**   | **Multi-Port Scanner (Worker Pool)** — Pemindaian banyak port secara konkuren menggunakan pola _worker pool_ untuk kecepatan dan efisiensi.                      |
| `[3]` | **`webscan`** | **OWASP Headers + Directory Fuzzing** — Melakukan audit _HTTP security headers_ mengacu pada standar OWASP serta _directory fuzzing_ menggunakan `wordlist.txt`. |
| `[4]` | **`report`**  | **Unified Report (JSON / MD / HTML)** — Menghasilkan laporan hasil pemindaian yang terstruktur dalam format JSON, Markdown, dan HTML.                            |
| `[0]` | **`keluar`**  | Menghentikan sesi dan keluar dari program.                                                                                                                       |

---

## Struktur Project

Project ini mengikuti _Standard Go Project Layout_ yang bersih dan modular:

```text
GOSEC/
├── cmd/
│   └── gosec/
│       ├── main.go          # Entry point & menu interaktif CLI
│       └── wordlist.txt     # Wordlist default untuk directory fuzzing
├── internal/
│   ├── audit/
│   │   └── webscan.go       # Modul audit OWASP headers & directory fuzzing
│   ├── network/
│   │   ├── probe.go         # Modul single TCP port & HTTP banner probe
│   │   └── recon.go         # Modul multi-port scanner (worker pool)
│   └── reporter/
│       ├── html.go          # Generator laporan format HTML
│       └── report.go        # Generator laporan terpadu (JSON & Markdown)
├── go.mod
├── .gitignore
└── README.md
Instalasi & Build
Pastikan Go sudah terinstal di perangkatmu.

Clone repositori:

Bash
git clone [https://github.com/3LB4R/GOSEC.git](https://github.com/3LB4R/GOSEC.git)
cd GOSEC
Build binary:

Bash
# Linux / macOS
go build -o gosec ./cmd/gosec

# Windows
go build -o gosec.exe ./cmd/gosec
Atau jalankan langsung tanpa build:

Bash
go run ./cmd/gosec
Cara Penggunaan
Jalankan binary hasil build untuk masuk ke Mode Interaktif:

Bash
# Linux / macOS
./gosec

# Windows
.\gosec.exe
Setelah menu muncul, masukkan angka modul [0-4] pada prompt:

Plaintext
[?] Pilih modul [0-4]:
Ikuti instruksi input yang ditampilkan oleh masing-masing modul (misalnya host/target, port, atau lokasi output laporan).

Output Laporan
Modul report mendukung ekspor hasil pemindaian dalam tiga format:

JSON (*.json) — Mudah diolah ulang oleh script atau integrasi pipeline.

Markdown (*.md) — Siap dibaca langsung di repositori atau dokumentasi.

HTML (*.html) — Tampilan laporan visual yang rapi untuk dibuka di browser.

Catatan keamanan: Jangan mengunggah file hasil scan (hasil.json, report.*, LAPORAN.md) ke repositori publik jika berisi alamat IP, domain, atau data sensitif milik target.

Disclaimer
PERINGATAN: GoSec dibuat khusus untuk keperluan edukasi, riset keamanan, dan pengujian yang memiliki izin tertulis (seperti lab lokal, lingkungan sandbox, atau study jam). Penggunaan terhadap sistem atau jaringan tanpa otorisasi pemilik merupakan tindakan ilegal dan sepenuhnya menjadi tanggung jawab pengguna.

Author
Thoriq Albar Romanov (@3LB4R / thorranov)

Cyber Security Mentor — Google Developer Groups on Campus (GDGoC) UIN Alauddin Makassar

GitHub: github.com/3LB4R
```
