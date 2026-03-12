# asynchronousportscan

Asynchronous Port Scanner berbasis `asyncio` untuk kebutuhan security assessment internal.

## Fitur
- Pemindaian banyak host/port secara paralel (high concurrency).
- Dukungan target host tunggal atau CIDR.
- Deteksi service berbasis **banner grabbing** + probe sederhana per-port.
- Output tabel atau JSON.

## Menjalankan
```bash
python3 scanner.py 127.0.0.1 -p 1-1024
```

Contoh beberapa host + rentang port khusus:
```bash
python3 scanner.py 127.0.0.1 192.168.1.0/30 -p 22,80,443,8000-8100 -t 1.5 -c 800
```

Output JSON:
```bash
python3 scanner.py 10.10.10.5 -p 21-25 --json
```

## Opsi utama
- `hosts`: satu atau banyak host/IP/CIDR.
- `-p, --ports`: daftar port (`22,80,443` atau `1-1024`).
- `-t, --timeout`: timeout per koneksi (detik).
- `-c, --concurrency`: jumlah koneksi paralel.
- `--show-closed`: ikut menampilkan port yang closed.
- `--json`: keluaran JSON.

## Catatan
Gunakan hanya pada sistem yang Anda miliki izin untuk diuji.
