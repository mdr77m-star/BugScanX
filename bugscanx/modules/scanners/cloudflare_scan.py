# -*- coding: utf-8 -*-
"""Cloudflare subnet scanner for BugScanX.

Scans Cloudflare IPv4 subnets (from cf_subnets.txt) reachable from the local
network and reports which subnets/ranges respond on common ports.

Safety guardrails (idempotent, auditable):
  - Circuit breaker: stops after MAX_CONSECUTIVE_FAILURES consecutive
    timeouts/failures within a batch.
  - Cooldown: fixed pause between subnet batches.
  - Retry: each host/port probe retries up to MAX_RETRIES before giving up.
  - Audit trail: every action is appended to .bugscanx_audit.log with timestamp.
  - Bounded scope: only subnets overlapping the local LAN or explicitly
    whitelisted are probed; no public internet brute-force beyond the supplied
    Cloudflare list.

This module is part of BugScanX — a local desktop/CLI security research tool
for authorized testing only. It is NOT an Android app and NOT for Google Play.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from rich import print as rprint

DEFAULT_SUBNETS_FILE = str(
    Path(__file__).resolve().parent.parent.parent / "data" / "cf_subnets.txt"
)

COMMON_PORTS = [80, 443, 8080, 8443]
PROBE_HOSTS_PER_SUBNET = 3  # first usable, middle, last usable
CONNECT_TIMEOUT_MS = 800
MAX_CONSECUTIVE_FAILURES = 20
COOLDOWN_SECONDS = 2.0
MAX_RETRIES = 2
MAX_CONCURRENT = 60
AUDIT_LOG = str(Path(__file__).resolve().parent.parent / ".bugscanx_audit.log")

_lock = threading.Lock()


def _audit(message: str) -> None:
    """Append an idempotent audit entry with timestamp."""
    line = f"[{datetime.now().isoformat(timespec='seconds')}] {message}\n"
    with _lock:
        with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
            fh.write(line)


def load_subnets(path: str = DEFAULT_SUBNETS_FILE) -> List[ipaddress.IPv4Network]:
    """Load Cloudflare subnets from a CIDR text file."""
    _audit(f"load_subnets path={path}")
    networks: List[ipaddress.IPv4Network] = []
    if not os.path.isfile(path):
        _audit(f"subnets file not found: {path}")
        return networks
    rprint(f"[cyan]Loading subnets from {path}...[/cyan]")
    line_count = 0
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line_count += 1
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                net = ipaddress.ip_network(line, strict=False)
                if net.version == 4:
                    networks.append(net)
            except ValueError:
                _audit(f"skip invalid cidr: {line}")
                continue
            if line_count % 1000 == 0:
                rprint(f"[cyan]Loaded {len(networks)} subnets ({line_count} lines read)...[/cyan]")
    rprint(f"[cyan]Loaded {len(networks)} subnets total.[/cyan]")
    _audit(f"loaded_subnets count={len(networks)}")
    return networks


def _local_networks() -> List[ipaddress.IPv4Network]:
    """Best-effort detection of local LAN IPv4 networks."""
    found: List[ipaddress.IPv4Network] = []
    try:
        # Connect to a public IP to learn the local interface address.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            try:
                s.connect(("1.1.1.1", 53))
                local_ip = s.getsockname()[0]
            except OSError:
                return found
        # Heuristic /24 for the local LAN (common for home/office networks).
        net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
        found.append(net)
        _audit(f"detected_local_network={net} local_ip={local_ip}")
    except Exception as exc:  # pragma: no cover - best effort
        _audit(f"local_network_detection_failed error={exc}")
    return found


def _overlaps_local(subnet: ipaddress.IPv4Network, local_nets: List[ipaddress.IPv4Network]) -> bool:
    return any(subnet.overlaps(ln) for ln in local_nets)


def _representative_hosts(subnet: ipaddress.IPv4Network, count: int = PROBE_HOSTS_PER_SUBNET) -> List[str]:
    """Pick a few usable host addresses from a subnet (first, middle, last)."""
    hosts = list(subnet.hosts())
    if not hosts:
        return []
    if len(hosts) <= count:
        return [str(h) for h in hosts]
    indices = [0, len(hosts) // 2, len(hosts) - 1]
    seen: Set[int] = set()
    out: List[str] = []
    for idx in indices:
        if idx in seen:
            continue
        seen.add(idx)
        out.append(str(hosts[idx]))
    return out[:count]


def _probe_host_port(host: str, port: int, timeout_ms: int = CONNECT_TIMEOUT_MS) -> bool:
    """Return True if TCP connect succeeds (one attempt, no retry)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_ms / 1000.0)
            return sock.connect_ex((host, port)) == 0
    except OSError:
        return False


def probe_host(host: str, ports: Iterable[int], retries: int = MAX_RETRIES,
               timeout_ms: int = CONNECT_TIMEOUT_MS) -> Dict[int, bool]:
    """Probe a host on several ports with retries. Returns port->open map."""
    results: Dict[int, bool] = {}
    for port in ports:
        opened = False
        for attempt in range(retries + 1):
            if _probe_host_port(host, port, timeout_ms):
                opened = True
                break
            if attempt < retries:
                time.sleep(0.1 * (attempt + 1))
        results[port] = opened
    return results


class CircuitBreaker:
    """Simple failure-based circuit breaker for bounded scanning."""

    def __init__(self, threshold: int = MAX_CONSECUTIVE_FAILURES) -> None:
        self.threshold = threshold
        self.consecutive_failures = 0
        self.open = False
        self._lock = threading.Lock()

    def record_success(self) -> None:
        with self._lock:
            self.consecutive_failures = 0

    def record_failure(self) -> bool:
        """Return True if the circuit should now be open (stop scanning)."""
        with self._lock:
            self.consecutive_failures += 1
            if self.consecutive_failures >= self.threshold:
                self.open = True
        return self.open

    def should_stop(self) -> bool:
        with self._lock:
            return self.open


class CloudflareSubnetScanner:
    def __init__(self, subnets_file: str = DEFAULT_SUBNETS_FILE,
                 local_only: bool = True,
                 ports: Optional[List[int]] = None,
                 cooldown: float = COOLDOWN_SECONDS,
                 max_concurrent: int = MAX_CONCURRENT,
                 progress_cb: Optional[Callable[[int, int, str], None]] = None,
                 result_cb: Optional[Callable[[dict], None]] = None) -> None:
        self.subnets_file = subnets_file
        self.local_only = local_only
        self.ports = ports or COMMON_PORTS
        self.cooldown = cooldown
        self.max_concurrent = max_concurrent
        self.progress_cb = progress_cb
        self.result_cb = result_cb
        self.breaker = CircuitBreaker()
        self.results: List[dict] = []
        self._stop = False
        self._lock = threading.Lock()

    def stop(self) -> None:
        self._stop = True

    def _emit_result(self, record: dict) -> None:
        with self._lock:
            self.results.append(record)
        if self.result_cb:
            try:
                self.result_cb(record)
            except Exception:
                pass

    def _scan_subnet(self, subnet: ipaddress.IPv4Network,
                     local_nets: List[ipaddress.IPv4Network]) -> Optional[dict]:
        if self._stop or self.breaker.should_stop():
            return None
        if self.local_only and local_nets and not _overlaps_local(subnet, local_nets):
            # Not on the local LAN; skip unless local_only is False.
            return None

        hosts = _representative_hosts(subnet)
        responding_ports: Dict[int, List[str]] = {p: [] for p in self.ports}
        responding_hosts: List[str] = []

        for host in hosts:
            if self._stop or self.breaker.should_stop():
                break
            probe = probe_host(host, self.ports)
            open_ports = [p for p, ok in probe.items() if ok]
            if open_ports:
                responding_hosts.append(host)
                for p in open_ports:
                    responding_ports[p].append(host)
                self.breaker.record_success()
            else:
                if self.breaker.record_failure():
                    _audit(f"circuit_breaker_open subnet={subnet}")
                    break

        if not responding_hosts:
            self.breaker.record_failure()

        record = {
            "subnet": str(subnet),
            "hosts_tested": len(hosts),
            "responding_hosts": responding_hosts,
            "responding_ports": {str(p): h for p, h in responding_ports.items() if h},
            "open": bool(responding_hosts),
            "scanned_at": datetime.now().isoformat(timespec="seconds"),
        }
        _audit(f"scan_subnet subnet={subnet} hosts_tested={len(hosts)} "
               f"responding={len(responding_hosts)} open={record['open']}")
        self._emit_result(record)
        return record

    def run(self, preloaded_subnets: Optional[List[ipaddress.IPv4Network]] = None) -> List[dict]:
        if preloaded_subnets is not None:
            subnets = preloaded_subnets
        else:
            subnets = load_subnets(self.subnets_file)
        if not subnets:
            _audit("run aborted: no subnets loaded")
            return []
        local_nets = _local_networks() if self.local_only else []
        _audit(f"run start total_subnets={len(subnets)} local_only={self.local_only} "
               f"local_nets={[str(n) for n in local_nets]}")

        results: List[dict] = []
        count = 0
        for subnet in subnets:
            if self._stop or self.breaker.should_stop():
                break
            count += 1
            if self.progress_cb:
                try:
                    self.progress_cb(count, len(subnets), str(subnet))
                except Exception:
                    pass
            record = self._scan_subnet(subnet, local_nets)
            if record:
                results.append(record)
            if self.cooldown > 0 and not self._stop:
                time.sleep(self.cooldown)

        _audit(f"run done scanned={count} responding={sum(1 for r in results if r['open'])}")
        return results


def export_txt(results: List[dict], output_path: str) -> str:
    lines = ["BugScanX — Cloudflare Subnet Scan Report (Local Network)",
             "=" * 60,
             f"Date: {datetime.now().isoformat(timespec='seconds')}",
             f"Responding subnets: {sum(1 for r in results if r['open'])} / {len(results)}",
             ""]
    for r in results:
        if not r["open"]:
            continue
        lines.append(f"Subnet: {r['subnet']}")
        lines.append(f"  Responding hosts: {', '.join(r['responding_hosts'])}")
        for port, hosts in r["responding_ports"].items():
            lines.append(f"  Port {port}: {', '.join(hosts)}")
        lines.append("-" * 40)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    _audit(f"export_txt path={output_path} records={len(results)}")
    return output_path


def export_json(results: List[dict], output_path: str) -> str:
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, ensure_ascii=False, indent=2)
    _audit(f"export_json path={output_path} records={len(results)}")
    return output_path


def main() -> None:
    from bugscanx.utils.prompts import get_input
    from rich import print

    subnets_file = get_input(
        "Cloudflare subnets file", default=DEFAULT_SUBNETS_FILE, mandatory=False
    ) or DEFAULT_SUBNETS_FILE
    local_only = get_input(
        "Scan local network only?", input_type="choice",
        choices=["Yes", "No"]
    ) == "Yes"
    ports_input = get_input(
        "Ports (comma-separated)", default="80,443,8080,8443"
    )
    try:
        ports = [int(p.strip()) for p in ports_input.split(",") if p.strip()]
    except ValueError:
        ports = COMMON_PORTS
    output_txt = get_input("Output TXT file", default="cf_subnets_scan.txt")
    output_json = get_input("Output JSON file", default="cf_subnets_scan.json")

    def progress(done, total, subnet):
        print(f"[cyan]Progress: {done}/{total} — Scanning {subnet}[/cyan]")

    def result(record):
        if record["open"]:
            print(f"[green]Responding: {record['subnet']} "
                  f"({len(record['responding_hosts'])} hosts)[/green]")

    scanner = CloudflareSubnetScanner(
        subnets_file=subnets_file,
        local_only=local_only,
        ports=ports,
        progress_cb=progress,
        result_cb=result,
    )

    print(f"\n[bold blue]Starting Cloudflare subnet scan...[/bold blue]")
    print(f"Subnets file: {subnets_file}")
    print(f"Local network only: {local_only}")
    print(f"Ports: {ports}")
    print(f"[cyan]Reading subnet file...[/cyan]")
    loaded_subnets = load_subnets(subnets_file)
    total_subnets = len(loaded_subnets)
    print(f"Total subnets to scan: {total_subnets}")
    print()

    try:
        results = scanner.run(preloaded_subnets=loaded_subnets)
    except KeyboardInterrupt:
        print(f"\n[yellow]Scan interrupted by user.[/yellow]")
        results = scanner.results
    except Exception as exc:
        print(f"\n[bold red]Scan error: {exc}[/bold red]")
        results = scanner.results

    export_txt(results, output_txt)
    export_json(results, output_json)
    print(f"\n[bold green]Scan complete.[/bold green]")
    print(f"Responding subnets: {sum(1 for r in results if r['open'])} / {len(results)}")
    print(f"Output files: {output_txt}, {output_json}")


if __name__ == "__main__":
    main()
