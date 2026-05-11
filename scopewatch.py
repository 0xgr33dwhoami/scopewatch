#!/usr/bin/env python3
"""
ScopeWatch: authorized attack-surface mapping with an HTML dashboard.

Use only against domains and hosts you own or have explicit permission to test.
"""

from __future__ import annotations

import argparse
import csv
import html
import http.client
import json
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse


DEFAULT_SUBDOMAINS = [
    "www",
    "api",
    "app",
    "admin",
    "portal",
    "dev",
    "test",
    "staging",
    "beta",
    "docs",
    "mail",
    "vpn",
    "cdn",
    "assets",
]

DEFAULT_PORTS = "80,443,8080,8443,3000,5000,8000,9000"
MAX_PORTS_WITHOUT_CONFIRM = 1000
HTTP_PORTS = {80, 8080, 8000, 3000, 5000, 9000}
HTTPS_PORTS = {443, 8443}


@dataclass(frozen=True)
class HostRecord:
    host: str
    addresses: list[str]


@dataclass(frozen=True)
class PortRecord:
    host: str
    port: int
    open: bool


@dataclass(frozen=True)
class HttpRecord:
    host: str
    port: int
    scheme: str
    url: str
    status: int | None
    title: str | None
    server: str | None
    powered_by: str | None
    location: str | None
    error: str | None = None


@dataclass(frozen=True)
class Finding:
    level: str
    target: str
    title: str
    detail: str


def parse_ports(value: str) -> list[int]:
    ports: set[int] = set()
    for raw_part in value.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start = parse_port(start_text)
            end = parse_port(end_text)
            if start > end:
                raise argparse.ArgumentTypeError(f"invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(parse_port(part))
    if not ports:
        raise argparse.ArgumentTypeError("at least one port is required")
    return sorted(ports)


def parse_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid port: {value}") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port out of range: {value}")
    return port


def normalize_domain(value: str) -> str:
    parsed = urlparse(value if "://" in value else f"https://{value}")
    domain = (parsed.hostname or value).lower().strip().strip(".")
    if not domain or "." not in domain:
        raise SystemExit("domain should look like example.com")
    return domain


def load_words(path: str | None, inline: str | None) -> list[str]:
    words: list[str] = []
    if path:
        wordlist = Path(path)
        if not wordlist.exists():
            raise SystemExit(f"wordlist not found: {wordlist}")
        words.extend(
            line.strip()
            for line in wordlist.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
    if inline:
        words.extend(word.strip() for word in inline.split(",") if word.strip())
    if not words:
        words.extend(DEFAULT_SUBDOMAINS)
    return sorted({word.lower().strip().strip(".") for word in words if word.strip(".")})


def resolve_host(host: str, timeout: float) -> HostRecord | None:
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return None
    finally:
        socket.setdefaulttimeout(old_timeout)
    addresses = sorted({info[4][0] for info in infos})
    return HostRecord(host=host, addresses=addresses)


def enumerate_hosts(domain: str, words: Iterable[str], include_root: bool, timeout: float, workers: int) -> list[HostRecord]:
    candidates = [f"{word}.{domain}" for word in words]
    if include_root:
        candidates.insert(0, domain)

    found: list[HostRecord] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(resolve_host, host, timeout) for host in candidates]
        for future in as_completed(futures):
            result = future.result()
            if result:
                found.append(result)
    return sorted(found, key=lambda item: item.host)


def scan_port(host: str, port: int, timeout: float, delay: float) -> PortRecord:
    if delay > 0:
        time.sleep(delay)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return PortRecord(host=host, port=port, open=True)
    except OSError:
        return PortRecord(host=host, port=port, open=False)


def scan_ports(hosts: list[str], ports: list[int], timeout: float, workers: int, delay: float) -> list[PortRecord]:
    results: list[PortRecord] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(scan_port, host, port, timeout, delay)
            for host in hosts
            for port in ports
        ]
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda item: (item.host, item.port))


def probe_http(host: str, port: int, timeout: float) -> HttpRecord:
    scheme = "https" if port in HTTPS_PORTS else "http"
    netloc = host if port in {80, 443} else f"{host}:{port}"
    url = f"{scheme}://{netloc}/"
    connection_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection

    try:
        connection = connection_cls(host, port, timeout=timeout)
        connection.request("GET", "/", headers={"User-Agent": "ScopeWatch/1.0"})
        response = connection.getresponse()
        body = response.read(4096).decode("utf-8", errors="ignore")
        title = extract_title(body)
        return HttpRecord(
            host=host,
            port=port,
            scheme=scheme,
            url=url,
            status=response.status,
            title=title,
            server=response.getheader("Server"),
            powered_by=response.getheader("X-Powered-By"),
            location=response.getheader("Location"),
        )
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        return HttpRecord(
            host=host,
            port=port,
            scheme=scheme,
            url=url,
            status=None,
            title=None,
            server=None,
            powered_by=None,
            location=None,
            error=exc.__class__.__name__,
        )
    finally:
        try:
            connection.close()
        except UnboundLocalError:
            pass


def probe_http_services(open_ports: list[PortRecord], timeout: float, workers: int) -> list[HttpRecord]:
    targets = [item for item in open_ports if item.port in HTTP_PORTS or item.port in HTTPS_PORTS]
    results: list[HttpRecord] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(probe_http, item.host, item.port, timeout) for item in targets]
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda item: (item.host, item.port))


def extract_title(body: str) -> str | None:
    lower = body.lower()
    start = lower.find("<title")
    if start == -1:
        return None
    start = lower.find(">", start)
    end = lower.find("</title>", start)
    if start == -1 or end == -1:
        return None
    title = html.unescape(body[start + 1 : end]).strip()
    return " ".join(title.split())[:120] or None


def build_findings(open_ports: list[PortRecord], http_records: list[HttpRecord]) -> list[Finding]:
    findings: list[Finding] = []
    sensitive_ports = {
        21: "FTP exposed",
        22: "SSH exposed",
        3306: "MySQL exposed",
        5432: "PostgreSQL exposed",
        6379: "Redis exposed",
        3389: "RDP exposed",
        9200: "Elasticsearch exposed",
    }
    admin_words = ("admin", "portal", "dashboard", "login", "cpanel")

    for item in open_ports:
        if item.port in sensitive_ports:
            findings.append(
                Finding(
                    level="MEDIUM",
                    target=f"{item.host}:{item.port}",
                    title=sensitive_ports[item.port],
                    detail="Confirm this service is intentionally internet-facing and protected.",
                )
            )

    for record in http_records:
        if record.server:
            findings.append(
                Finding(
                    level="LOW",
                    target=record.url,
                    title="Server banner visible",
                    detail=f"Server header reports: {record.server}",
                )
            )
        if record.powered_by:
            findings.append(
                Finding(
                    level="LOW",
                    target=record.url,
                    title="Technology header visible",
                    detail=f"X-Powered-By reports: {record.powered_by}",
                )
            )
        haystack = " ".join(part for part in [record.host, record.title or "", record.location or ""] if part).lower()
        if any(word in haystack for word in admin_words):
            findings.append(
                Finding(
                    level="INFO",
                    target=record.url,
                    title="Admin-like surface found",
                    detail="Host, title, or redirect contains an admin/login style keyword.",
                )
            )

    return findings


def write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_csv(path: Path, http_records: list[HttpRecord]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["host", "port", "scheme", "url", "status", "title", "server", "powered_by", "location", "error"],
        )
        writer.writeheader()
        for record in http_records:
            writer.writerow(asdict(record))


def write_report(path: Path, payload: dict) -> None:
    report_json = json.dumps(payload)
    path.write_text(REPORT_TEMPLATE.replace("__SCOPEWATCH_DATA__", report_json), encoding="utf-8")


def make_payload(domain: str, hosts: list[HostRecord], ports: list[PortRecord], http_records: list[HttpRecord]) -> dict:
    open_ports = [item for item in ports if item.open]
    findings = build_findings(open_ports, http_records)
    web_live = [item for item in http_records if item.status is not None]
    return {
        "tool": "ScopeWatch",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "domain": domain,
        "summary": {
            "resolved_hosts": len(hosts),
            "open_ports": len(open_ports),
            "web_services": len(web_live),
            "findings": len(findings),
        },
        "hosts": [asdict(item) for item in hosts],
        "open_ports": [asdict(item) for item in open_ports],
        "http": [asdict(item) for item in http_records],
        "findings": [asdict(item) for item in findings],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Authorized attack-surface mapper with JSON, CSV, and HTML dashboard output.",
        epilog="Use only against systems you own or have explicit permission to test.",
    )
    parser.add_argument("domain", help="Domain to map, such as example.com")
    parser.add_argument("--wordlist", help="Subdomain wordlist, one label per line")
    parser.add_argument("--subdomains", help="Comma-separated subdomain labels")
    parser.add_argument("--ports", default=DEFAULT_PORTS, help=f"Ports/ranges to scan. Default: {DEFAULT_PORTS}")
    parser.add_argument("--no-root", action="store_true", help="Do not include the root domain")
    parser.add_argument("--timeout", type=float, default=1.5, help="Socket timeout in seconds")
    parser.add_argument("--workers", type=int, default=30, help="Concurrent workers, max 100")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay before each port check")
    parser.add_argument("--allow-large-scan", action="store_true", help="Allow scanning more than 1000 ports")
    parser.add_argument("--out", default="reports", help="Output directory")
    parser.add_argument("--json-only", action="store_true", help="Skip HTML/CSV and only print JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    domain = normalize_domain(args.domain)
    ports = parse_ports(args.ports)
    if len(ports) > MAX_PORTS_WITHOUT_CONFIRM and not args.allow_large_scan:
        raise SystemExit(f"refusing to scan {len(ports)} ports without --allow-large-scan")
    if not 1 <= args.workers <= 100:
        raise SystemExit("--workers must be between 1 and 100")
    if args.timeout <= 0:
        raise SystemExit("--timeout must be greater than zero")
    if args.delay < 0:
        raise SystemExit("--delay cannot be negative")

    print("Use only against systems you own or have explicit authorization to test.", file=sys.stderr)
    words = load_words(args.wordlist, args.subdomains)
    hosts = enumerate_hosts(domain, words, not args.no_root, args.timeout, args.workers)
    hostnames = [item.host for item in hosts]
    ports_scanned = scan_ports(hostnames, ports, args.timeout, args.workers, args.delay) if hostnames else []
    open_ports = [item for item in ports_scanned if item.open]
    http_records = probe_http_services(open_ports, args.timeout, args.workers)
    payload = make_payload(domain, hosts, ports_scanned, http_records)

    if args.json_only:
        print(json.dumps(payload, indent=2))
        return 0

    out_dir = Path(args.out) / domain
    out_dir.mkdir(parents=True, exist_ok=True)
    write_json(out_dir / "scopewatch.json", payload)
    write_csv(out_dir / "web_services.csv", http_records)
    write_report(out_dir / "index.html", payload)

    print(f"Report written: {out_dir / 'index.html'}")
    print(f"JSON written:   {out_dir / 'scopewatch.json'}")
    print(f"CSV written:    {out_dir / 'web_services.csv'}")
    return 0


REPORT_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ScopeWatch Report</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0f14;
      --panel: #111821;
      --panel-2: #172232;
      --line: #243244;
      --text: #e8edf3;
      --muted: #96a3b3;
      --accent: #4bd4a2;
      --accent-2: #6aa7ff;
      --warn: #ffcc66;
      --bad: #ff6b6b;
      --info: #8db7ff;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, Segoe UI, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      letter-spacing: 0;
    }
    header {
      border-bottom: 1px solid var(--line);
      background: #0d131b;
      padding: 24px;
    }
    .wrap { max-width: 1180px; margin: 0 auto; }
    .topline {
      display: flex;
      justify-content: space-between;
      gap: 16px;
      align-items: flex-end;
      flex-wrap: wrap;
    }
    h1 { margin: 0; font-size: 32px; line-height: 1.1; }
    .sub { color: var(--muted); margin-top: 8px; }
    .grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin: 22px 0;
    }
    .metric, .section {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
    }
    .metric { padding: 16px; }
    .metric b { display: block; font-size: 28px; margin-bottom: 4px; }
    .metric span { color: var(--muted); font-size: 13px; }
    main { padding: 0 24px 32px; }
    .section { margin-top: 16px; overflow: hidden; }
    .section h2 {
      margin: 0;
      padding: 14px 16px;
      font-size: 16px;
      border-bottom: 1px solid var(--line);
      background: #101722;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 14px;
    }
    th, td {
      text-align: left;
      padding: 11px 12px;
      border-bottom: 1px solid var(--line);
      vertical-align: top;
    }
    th { color: var(--muted); font-weight: 600; background: #0f1620; }
    tr:last-child td { border-bottom: 0; }
    .pill {
      display: inline-flex;
      align-items: center;
      border: 1px solid var(--line);
      background: var(--panel-2);
      border-radius: 999px;
      padding: 3px 8px;
      font-size: 12px;
      margin: 2px;
      white-space: nowrap;
    }
    .ok { color: var(--accent); }
    .low { color: var(--warn); }
    .medium, .high { color: var(--bad); }
    .info { color: var(--info); }
    .map {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
      gap: 12px;
      padding: 16px;
    }
    .node {
      min-height: 118px;
      border: 1px solid var(--line);
      background: linear-gradient(180deg, #162031, #101822);
      border-radius: 8px;
      padding: 14px;
    }
    .node strong { display: block; word-break: break-word; }
    .ports { margin-top: 10px; }
    .empty { padding: 16px; color: var(--muted); }
    a { color: var(--accent-2); text-decoration: none; }
    .toolbar {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-top: 18px;
    }
    input {
      width: min(360px, 100%);
      border: 1px solid var(--line);
      background: #0f1620;
      color: var(--text);
      border-radius: 6px;
      padding: 10px 12px;
      font: inherit;
    }
    @media (max-width: 760px) {
      .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      table { font-size: 13px; }
      th, td { padding: 9px 8px; }
    }
  </style>
</head>
<body>
  <header>
    <div class="wrap topline">
      <div>
        <h1>ScopeWatch</h1>
        <div class="sub" id="subtitle"></div>
      </div>
      <div class="sub" id="generated"></div>
    </div>
  </header>
  <main class="wrap">
    <div class="grid" id="metrics"></div>
    <div class="toolbar">
      <input id="filter" placeholder="Filter hosts, titles, ports...">
    </div>
    <section class="section">
      <h2>Surface Map</h2>
      <div class="map" id="surfaceMap"></div>
    </section>
    <section class="section">
      <h2>Web Services</h2>
      <div id="webTable"></div>
    </section>
    <section class="section">
      <h2>Findings</h2>
      <div id="findingsTable"></div>
    </section>
  </main>
  <script>
    const data = __SCOPEWATCH_DATA__;
    const $ = (id) => document.getElementById(id);
    const esc = (value) => String(value ?? "").replace(/[&<>"']/g, ch => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[ch]));

    $("subtitle").textContent = `${data.domain} attack-surface report`;
    $("generated").textContent = new Date(data.generated_at).toLocaleString();

    const metrics = [
      ["Resolved Hosts", data.summary.resolved_hosts],
      ["Open Ports", data.summary.open_ports],
      ["Web Services", data.summary.web_services],
      ["Findings", data.summary.findings],
    ];
    $("metrics").innerHTML = metrics.map(([label, value]) =>
      `<div class="metric"><b>${esc(value)}</b><span>${esc(label)}</span></div>`
    ).join("");

    function render() {
      const query = $("filter").value.trim().toLowerCase();
      const matches = (text) => !query || String(text).toLowerCase().includes(query);

      const portsByHost = new Map();
      for (const item of data.open_ports) {
        if (!portsByHost.has(item.host)) portsByHost.set(item.host, []);
        portsByHost.get(item.host).push(item.port);
      }

      const hosts = data.hosts.filter(host => {
        const ports = (portsByHost.get(host.host) || []).join(",");
        return matches(`${host.host} ${host.addresses.join(" ")} ${ports}`);
      });
      $("surfaceMap").innerHTML = hosts.length ? hosts.map(host => {
        const ports = portsByHost.get(host.host) || [];
        return `<div class="node">
          <strong>${esc(host.host)}</strong>
          <div class="sub">${esc(host.addresses.join(", "))}</div>
          <div class="ports">${ports.length ? ports.map(port => `<span class="pill">${port}</span>`).join("") : `<span class="pill">no open ports</span>`}</div>
        </div>`;
      }).join("") : `<div class="empty">No hosts match the filter.</div>`;

      const web = data.http.filter(item => matches(`${item.host} ${item.port} ${item.url} ${item.status} ${item.title} ${item.server}`));
      $("webTable").innerHTML = web.length ? `<table>
        <thead><tr><th>URL</th><th>Status</th><th>Title</th><th>Server</th></tr></thead>
        <tbody>${web.map(item => `<tr>
          <td><a href="${esc(item.url)}">${esc(item.url)}</a></td>
          <td>${item.status ? `<span class="ok">${esc(item.status)}</span>` : esc(item.error || "n/a")}</td>
          <td>${esc(item.title || "")}</td>
          <td>${esc(item.server || "")}</td>
        </tr>`).join("")}</tbody>
      </table>` : `<div class="empty">No web services match the filter.</div>`;

      const findings = data.findings.filter(item => matches(`${item.level} ${item.target} ${item.title} ${item.detail}`));
      $("findingsTable").innerHTML = findings.length ? `<table>
        <thead><tr><th>Level</th><th>Target</th><th>Finding</th><th>Detail</th></tr></thead>
        <tbody>${findings.map(item => `<tr>
          <td class="${esc(item.level.toLowerCase())}">${esc(item.level)}</td>
          <td>${esc(item.target)}</td>
          <td>${esc(item.title)}</td>
          <td>${esc(item.detail)}</td>
        </tr>`).join("")}</tbody>
      </table>` : `<div class="empty">No findings match the filter.</div>`;
    }

    $("filter").addEventListener("input", render);
    render();
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    raise SystemExit(main())
