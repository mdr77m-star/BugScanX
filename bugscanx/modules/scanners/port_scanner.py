import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    TextColumn,
    TimeRemainingColumn,
)
from bugscanx.utils.prompts import get_input

console = Console()

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
    443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    8443, 8888
]

# Port → service name mapping for common ports
SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MS-RPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt",
}


def grab_banner(ip, port, timeout=2):
    """Attempt to grab a service banner from an open port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) != 0:
                return None
            # Send a benign probe to elicit a banner
            probes = [
                b"\r\n",
                b"GET / HTTP/1.1\r\nHost: %b\r\n\r\n" % ip.encode(),
                b"HELP\r\n",
            ]
            for probe in probes:
                try:
                    sock.sendall(probe)
                    data = sock.recv(1024)
                    if data:
                        text = data.decode("utf-8", errors="replace").strip()
                        # Take first line only, sanitize
                        first_line = text.split("\n")[0][:200]
                        return first_line
                except Exception:
                    continue
            return "open"
    except Exception:
        return None


def scan_port(ip, port, timeout=2, grab=False):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            if result != 0:
                return None
            banner = grab_banner(ip, port, timeout) if grab else None
            return {"port": port, "service": SERVICE_MAP.get(port, "unknown"), "banner": banner}
    except Exception:
        return None


def main():    
    target = get_input("Enter target", validators="required")
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        console.print(
            "\n[bold red]Failed to resolve hostname",
            "\n[bold red] Please check your target and try again.",
        )
        return

    scan_type = get_input(
        "Select scan type",
        input_type="choice",
        choices=["Common ports", "All ports (1-65535)", "Custom range"]
    )
    if scan_type == "Common ports":
        ports = COMMON_PORTS
    elif scan_type == "All ports (1-65535)":
        ports = range(1, 65536)
    else:
        custom = get_input("Enter port range (e.g. 1-1000)", validators="required")
        try:
            start, end = custom.split("-")
            ports = range(int(start.strip()), int(end.strip()) + 1)
        except Exception:
            console.print("[bold red]Invalid port range[/bold red]")
            return

    grab = get_input("Enable banner grabbing?", input_type="choice", choices=["Yes", "No"]) == "Yes"

    console.print(
        f"\n[bold green] Target info:[/]\n"
        f" • Host: {target}\n"
        f" • IP: {ip}\n"
    )
    console.print(f"[bold blue]Starting scan...[/]\n")

    open_ports = []
    with Progress(
        TextColumn("[bold blue]│[/] {task.description}"),
        BarColumn(complete_style="green"),
        TextColumn("{task.percentage:>3.0f}%"),
        TimeRemainingColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Scanning ports", total=len(ports))
        with ThreadPoolExecutor(max_workers=200 if scan_type != "All ports (1-65535)" else 300) as executor:
            futures = [executor.submit(scan_port, ip, port, 1, grab) for port in ports]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)
                    svc = result["service"]
                    banner = result["banner"]
                    banner_str = f" | {banner}" if banner else ""
                    progress.console.print(
                        f" [green]✓[/] Port {result['port']} open ({svc}){banner_str}"
                    )
                progress.advance(task)

    if not open_ports:
        console.print("\n[yellow]No open ports found.[/]\n")
    else:
        console.print(f"\n[bold green]Found {len(open_ports)} open port(s).[/bold green]")
        for p in sorted(open_ports, key=lambda x: x["port"]):
            console.print(f"  • Port {p['port']} — {p['service']}{' — ' + p['banner'] if p['banner'] else ''}")