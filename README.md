# AsyncPortScan

Port scanner sederhana berbasis Python `asyncio` untuk belajar konsep dasar network reconnaissance dan security assessment.

> **Authorized use only.** Gunakan tool ini hanya pada localhost, lab, CTF, jaringan milik sendiri, atau target yang secara eksplisit memberi izin pengujian.

## Tujuan Project

Project ini dibuat sebagai portfolio cybersecurity pemula untuk menunjukkan pemahaman terhadap:

- TCP connection scanning
- asynchronous I/O dengan `asyncio`
- concurrency control menggunakan `asyncio.Semaphore`
- timeout handling
- parsing target IP/CIDR
- parsing port tunggal dan port range
- basic service identification melalui port mapping dan banner grabbing
- output tabel dan JSON

## Struktur

```text
.
├── scanner.py
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.10+
- Tidak membutuhkan third-party package.

## Instalasi

```bash
git clone https://github.com/antgns24/asynchronousportscan.git
cd asynchronousportscan
python3 scanner.py --help
```

## Penggunaan Aman

### Scan localhost

```bash
python3 scanner.py 127.0.0.1 -p 1-1024
```

### Scan beberapa port tertentu

```bash
python3 scanner.py 127.0.0.1 -p 22,80,443,8080
```

### Scan CIDR pada lab sendiri

```bash
python3 scanner.py 192.168.56.0/30 -p 22,80,443
```

### Mengatur timeout dan concurrency

```bash
python3 scanner.py 127.0.0.1 -p 1-1024 -t 0.5 -c 100
```

### Output JSON

```bash
python3 scanner.py 127.0.0.1 -p 22,80,443 --json
```

### Menampilkan port closed

```bash
python3 scanner.py 127.0.0.1 -p 20-25 --show-closed
```

## Contoh Output

```text
HOST                 PORT    STATUS   SERVICE      BANNER
--------------------------------------------------------------------------
127.0.0.1            22      open     ssh          SSH-2.0-OpenSSH_...
127.0.0.1            80      open     http         HTTP/1.0 200 OK ...
```

## Cara Kerja

Secara sederhana, scanner melakukan proses berikut:

```text
Target
  │
  ├── Parse host / CIDR
  │
  ├── Parse daftar port
  │
  ├── Buat task asynchronous
  │
  ├── asyncio.open_connection()
  │       │
  │       ├── berhasil → OPEN
  │       │                  │
  │       │                  └── banner/probe → service identification
  │       │
  │       └── gagal/timeout → CLOSED/filtered-like result
  │
  └── Render table / JSON
```

Scanner menggunakan koneksi TCP sebagai mekanisme dasar. Jika koneksi ke port berhasil dibuat, port ditandai `open`. Jika koneksi gagal atau timeout, hasilnya ditandai `closed` oleh tool ini.

Perlu dicatat bahwa implementasi sederhana ini tidak melakukan SYN scan seperti Nmap dan tidak dapat membedakan secara akurat antara `closed` dan semua kondisi `filtered` pada setiap sistem jaringan.

## Penjelasan Komponen

### `parse_ports()`

Mengubah input seperti `22,80,443,8000-8100` menjadi daftar integer port yang unik dan tervalidasi pada rentang 1-65535.

### `normalize_hosts()`

Menerima hostname/IP maupun CIDR. Contoh `192.168.56.0/30` akan diekspansi menjadi host address yang dapat dipindai.

### `scan_port()`

Membuka TCP connection menggunakan `asyncio.open_connection()`. Timeout digunakan agar task tidak menunggu terlalu lama.

### `asyncio.Semaphore`

Membatasi jumlah koneksi yang aktif secara bersamaan. Ini penting agar scanner tidak membuat task dalam jumlah tak terkendali.

### `detect_banner()`

Mencoba membaca banner yang dikirim service dan, untuk beberapa port, mengirim probe sederhana. Hasilnya dipotong agar output tetap ringkas.

### `classify_service()`

Menggabungkan informasi banner dengan port yang umum digunakan untuk menghasilkan identifikasi service sederhana seperti SSH, HTTP, SMTP, MySQL, PostgreSQL, dan Redis.

## Keterbatasan

Project ini sengaja dibuat sederhana. Ia belum dimaksudkan sebagai pengganti Nmap atau scanner production-grade.

Belum tersedia:

- SYN/UDP scanning
- OS fingerprinting
- TLS certificate inspection
- robust protocol detection
- rate limiting berbasis jaringan
- persistence/database
- plugin architecture
- vulnerability detection

## Roadmap Portfolio

Versi berikutnya dapat dikembangkan menjadi:

1. TCP connect scanner yang lebih robust
2. service/version detection yang lebih akurat
3. TLS certificate enumeration
4. structured JSON report
5. rate limiting
6. unit test
7. Docker lab untuk pengujian lokal
8. CI sederhana dengan GitHub Actions

## Disclaimer

Project ini dibuat untuk tujuan edukasi dan authorized security assessment. Jangan melakukan scanning terhadap sistem pihak lain tanpa izin.
