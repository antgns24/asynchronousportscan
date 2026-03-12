#!/usr/bin/env python3
"""Asynchronous port scanner with basic service banner detection."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
from dataclasses import asdict, dataclass
from typing import Iterable

DEFAULT_TIMEOUT = 1.0
DEFAULT_CONCURRENCY = 500

PROBES_BY_PORT: dict[int, bytes] = {
    21: b"\r\n",  # FTP usually greets first
    22: b"\r\n",  # SSH usually greets first
    25: b"EHLO scanner.local\r\n",
    80: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
    110: b"QUIT\r\n",
    143: b"a1 CAPABILITY\r\n",
    443: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
    587: b"EHLO scanner.local\r\n",
    993: b"a1 CAPABILITY\r\n",
    995: b"QUIT\r\n",
    3306: b"\r\n",
    5432: b"\x00\x00\x00\x08\x04\xd2\x16\x2f",  # SSLRequest-like probe
    6379: b"PING\r\n",
    8080: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
}


@dataclass
class ScanResult:
    host: str
    port: int
    status: str
    service: str = "unknown"
    banner: str = ""


def parse_ports(raw: str) -> list[int]:
    ports: set[int] = set()
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start_str, end_str = token.split("-", maxsplit=1)
            start, end = int(start_str), int(end_str)
            if start > end:
                raise ValueError(f"Rentang port tidak valid: {token}")
            for p in range(start, end + 1):
                if not (1 <= p <= 65535):
                    raise ValueError(f"Port di luar batas: {p}")
                ports.add(p)
        else:
            p = int(token)
            if not (1 <= p <= 65535):
                raise ValueError(f"Port di luar batas: {p}")
            ports.add(p)
    if not ports:
        raise ValueError("Daftar port kosong")
    return sorted(ports)


def normalize_hosts(raw_hosts: Iterable[str]) -> list[str]:
    hosts: list[str] = []
    for item in raw_hosts:
        item = item.strip()
        if not item:
            continue
        if "/" in item:
            network = ipaddress.ip_network(item, strict=False)
            hosts.extend(str(ip) for ip in network.hosts())
        else:
            hosts.append(item)
    if not hosts:
        raise ValueError("Daftar host kosong")
    return hosts


def classify_service(port: int, banner: str) -> str:
    lowered = banner.lower()
    if "ssh" in lowered:
        return "ssh"
    if "smtp" in lowered:
        return "smtp"
    if "http" in lowered or "server:" in lowered:
        return "http"
    if "imap" in lowered:
        return "imap"
    if "pop" in lowered:
        return "pop3"
    if "redis" in lowered or lowered.startswith("+pong"):
        return "redis"
    if "mysql" in lowered:
        return "mysql"
    if "postgres" in lowered:
        return "postgres"

    common_ports = {
        21: "ftp",
        22: "ssh",
        25: "smtp",
        53: "dns",
        80: "http",
        110: "pop3",
        143: "imap",
        443: "https",
        3306: "mysql",
        5432: "postgres",
        6379: "redis",
        8080: "http-proxy",
    }
    return common_ports.get(port, "unknown")


async def detect_banner(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int, timeout: float) -> str:
    chunks: list[bytes] = []

    # Beberapa layanan mengirim banner segera setelah koneksi dibuka.
    try:
        immediate = await asyncio.wait_for(reader.read(512), timeout=timeout / 2)
        if immediate:
            chunks.append(immediate)
    except asyncio.TimeoutError:
        pass

    # Jika belum ada banner, kirim probe sederhana.
    probe = PROBES_BY_PORT.get(port)
    if probe and not chunks:
        writer.write(probe)
        await writer.drain()
        try:
            response = await asyncio.wait_for(reader.read(1024), timeout=timeout)
            if response:
                chunks.append(response)
        except asyncio.TimeoutError:
            pass

    raw = b"".join(chunks)
    if not raw:
        return ""
    decoded = raw.decode("utf-8", errors="replace").strip()
    return " ".join(decoded.splitlines())[:240]


async def scan_port(host: str, port: int, timeout: float, sem: asyncio.Semaphore) -> ScanResult:
    async with sem:
        try:
            connect_task = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(connect_task, timeout=timeout)
        except (OSError, asyncio.TimeoutError):
            return ScanResult(host=host, port=port, status="closed")

        banner = ""
        service = "unknown"
        try:
            banner = await detect_banner(reader, writer, port, timeout)
            service = classify_service(port, banner)
        finally:
            writer.close()
            await writer.wait_closed()

        return ScanResult(host=host, port=port, status="open", service=service, banner=banner)


async def run_scan(hosts: list[str], ports: list[int], timeout: float, concurrency: int) -> list[ScanResult]:
    sem = asyncio.Semaphore(concurrency)
    tasks = [scan_port(host, port, timeout, sem) for host in hosts for port in ports]
    results = await asyncio.gather(*tasks)
    return sorted(results, key=lambda r: (r.host, r.port))


def render_table(results: list[ScanResult], show_closed: bool) -> str:
    rows = [r for r in results if show_closed or r.status == "open"]
    if not rows:
        return "Tidak ada port open yang ditemukan."

    header = f"{'HOST':<20} {'PORT':<7} {'STATUS':<8} {'SERVICE':<12} BANNER"
    sep = "-" * len(header)
    lines = [header, sep]
    for r in rows:
        lines.append(f"{r.host:<20} {r.port:<7} {r.status:<8} {r.service:<12} {r.banner}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Asynchronous Port Scanner dengan deteksi service banner.",
    )
    parser.add_argument("hosts", nargs="+", help="Host/IP atau CIDR, contoh: 127.0.0.1 192.168.1.0/24")
    parser.add_argument("-p", "--ports", default="1-1024", help="Daftar port, contoh: 22,80,443,8000-8100")
    parser.add_argument("-t", "--timeout", type=float, default=DEFAULT_TIMEOUT, help="Timeout koneksi per port (detik)")
    parser.add_argument("-c", "--concurrency", type=int, default=DEFAULT_CONCURRENCY, help="Jumlah koneksi paralel")
    parser.add_argument("--show-closed", action="store_true", help="Tampilkan juga port closed")
    parser.add_argument("--json", action="store_true", help="Output format JSON")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        hosts = normalize_hosts(args.hosts)
        ports = parse_ports(args.ports)
    except ValueError as err:
        parser.error(str(err))

    results = asyncio.run(run_scan(hosts, ports, args.timeout, args.concurrency))

    if args.json:
        output = [asdict(r) for r in results if args.show_closed or r.status == "open"]
        print(json.dumps(output, indent=2))
        return

    print(render_table(results, args.show_closed))


if __name__ == "__main__":
    main()
