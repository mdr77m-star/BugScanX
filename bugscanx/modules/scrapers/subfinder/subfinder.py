import os
import json
import socket
import dns.resolver
import dns.exception
from concurrent.futures import ThreadPoolExecutor, as_completed
from bugscanx.utils.prompts import get_input
from .logger import SubFinderConsole
from .sources import get_sources, SUBDOMAIN_WORDLIST
from .utils import DomainValidator, CursorManager


class SubFinder:
    def __init__(self):
        self.console = SubFinderConsole()
        self.completed = 0
        self.cursor_manager = CursorManager()
        self.state_file = ".bugscanx_subfinder_state.json"

    def _fetch_from_source(self, source, domain):
        try:
            found = source.fetch(domain)
            return DomainValidator.filter_valid_subdomains(found, domain)
        except Exception:
            return set()

    @staticmethod
    def _load_wordlist(path):
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    return [w.strip() for w in f if w.strip()]
            except Exception:
                pass
        return SUBDOMAIN_WORDLIST

    def _brute_force(self, domain, wordlist, threads=20):
        """Active subdomain brute-forcing via DNS resolution."""
        found = set()
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2
        resolver.lifetime = 4

        def check(word):
            host = f"{word}.{domain}"
            try:
                answers = resolver.resolve(host, "A")
                if answers:
                    return host
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                    dns.resolver.NoNameservers, dns.exception.Timeout,
                    dns.resolver.LifetimeTimeout):
                return None
            return None

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(check, w): w for w in wordlist}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found.add(result)
        return found

    def _check_axfr(self, domain):
        """Attempt DNS zone transfer (AXFR) on authoritative nameservers."""
        found = set()
        try:
            ns_answers = dns.resolver.resolve(domain, "NS")
            for ns in ns_answers:
                ns_host = str(ns.target).rstrip(".")
                try:
                    zone = dns.zone.from_xfr(dns.query.xfr(ns_host, domain, timeout=5))
                    for name, node in zone.nodes.items():
                        host = f"{name}.{domain}".rstrip(".")
                        if host.endswith("." + domain) or host == domain:
                            found.add(host)
                except Exception:
                    continue
        except Exception:
            pass
        return found

    def _resolve_subdomains(self, subdomains, threads=30):
        """Resolve discovered subdomains to IP addresses."""
        resolved = {}
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2
        resolver.lifetime = 4

        def resolve(sub):
            try:
                answers = resolver.resolve(sub, "A")
                ips = [str(r) for r in answers]
                return sub, ips
            except Exception:
                return sub, []

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(resolve, s): s for s in subdomains}
            for future in as_completed(futures):
                sub, ips = future.result()
                resolved[sub] = ips
        return resolved

    def _http_probe(self, subdomains, threads=20):
        """Probe HTTP/S on discovered subdomains to check liveness."""
        import requests
        from requests.adapters import HTTPAdapter
        from urllib3.util.retry import Retry

        session = requests.Session()
        session.verify = False
        retry = Retry(total=1, backoff_factor=0.1)
        session.mount("https://", HTTPAdapter(max_retries=retry))
        session.mount("http://", HTTPAdapter(max_retries=retry))

        results = {}

        def probe(sub):
            entry = {"alive": False, "status": None, "scheme": None, "title": None}
            for scheme in ("https", "http"):
                url = f"{scheme}://{sub}"
                try:
                    resp = session.get(url, timeout=5, allow_redirects=True)
                    entry["alive"] = True
                    entry["status"] = resp.status_code
                    entry["scheme"] = scheme
                    try:
                        title_match = re.search(
                            r"<title[^>]*>(.*?)</title>", resp.text, re.I | re.S
                        )
                        entry["title"] = title_match.group(1).strip() if title_match else None
                    except Exception:
                        pass
                    return entry
                except Exception:
                    continue
            return entry

        import re
        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(probe, s): s for s in subdomains}
            for future in as_completed(futures):
                sub = futures[future]
                try:
                    results[sub] = future.result()
                except Exception:
                    results[sub] = {"alive": False, "status": None, "scheme": None, "title": None}
        return results

    @staticmethod
    def _save_state(state_file, data):
        try:
            with open(state_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    @staticmethod
    def _load_state(state_file):
        if os.path.isfile(state_file):
            try:
                with open(state_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return None

    @staticmethod
    def save_subdomains(subdomains, output_file, resolved=None, http_results=None):
        if subdomains:
            with open(output_file, "w", encoding="utf-8") as f:
                for sub in sorted(subdomains):
                    f.write(sub + "\n")

    @staticmethod
    def export_json(report, output_file):
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

    @staticmethod
    def export_html(report, output_file):
        rows = ""
        for sub in sorted(report["subdomains"]):
            ips = report.get("resolved", {}).get(sub, [])
            http = report.get("http", {}).get(sub, {})
            status = http.get("status", "—")
            scheme = http.get("scheme", "—")
            alive = "✓" if http.get("alive") else "✗"
            title = http.get("title") or "—"
            ip_list = ", ".join(ips) if ips else "—"
            rows += (
                f"<tr><td>{sub}</td><td>{ip_list}</td>"
                f"<td>{alive}</td><td>{scheme}</td><td>{status}</td>"
                f"<td>{title}</td></tr>"
            )

        sub_count = len(report["subdomains"])
        alive_count = sum(1 for v in report.get("http", {}).values() if v.get("alive"))
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>BugScanX — Subdomain Discovery Report</title>
<style>
body{{font-family:'Segoe UI',Tahoma,Geneva,sans-serif;background:#0b1120;color:#e8f0fa;padding:2rem;}}
table{{border-collapse:collapse;width:100%;background:#121d33;margin-top:1rem;}}
th,td{{border:1px solid #243b55;padding:0.6rem;text-align:left;}}
th{{background:#1e2d44;color:#2de2c5;}}
tr:nth-child(even){{background:#16243a;}}
h1{{color:#2de2c5;}}
.summary{{margin-bottom:1rem;color:#91a4ba;}}
.badge-alive{{color:#2de2c5;font-weight:bold;}}
.badge-dead{{color:#ff6b78;font-weight:bold;}}
</style>
</head>
<body>
<h1>🔍 BugScanX — Subdomain Discovery Report</h1>
<div class="summary">
{sub_count}: subdomains discovered | {alive_count}: live hosts
</div>
<table>
<thead><tr><th>Subdomain</th><th>IP Addresses</th><th>Alive</th><th>Protocol</th><th>Status</th><th>Title</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
</body>
</html>"""
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(html)

    def process_domain(self, domain, output_file, sources, total,
                       use_brute=False, wordlist_path=None,
                       use_axfr=False, use_http=False, use_resolve=False):
        if not DomainValidator.is_valid_domain(domain):
            self.completed += 1
            return set()

        self.console.print_domain_start(domain)
        self.console.print_progress(self.completed, total)

        subdomains = set()

        # Passive discovery from all sources
        with ThreadPoolExecutor(max_workers=6) as executor:
            futures = [
                executor.submit(self._fetch_from_source, source, domain)
                for source in sources
            ]
            results = [f.result() for f in as_completed(futures)]
        subdomains = set().union(*results) if results else set()

        # Active brute-forcing
        if use_brute:
            wordlist = self._load_wordlist(wordlist_path)
            self.console.print(f"[cyan]Brute-force: {len(wordlist)} candidates[/cyan]")
            brute_found = self._brute_force(domain, wordlist)
            subdomains.update(brute_found)
            self.console.print(f"[green]Found {len(brute_found)} additional subdomains via brute-force[/green]")

        # DNS zone transfer (AXFR)
        if use_axfr:
            axfr_found = self._check_axfr(domain)
            subdomains.update(axfr_found)
            self.console.print(f"[green]Found {len(axfr_found)} subdomains via AXFR[/green]")

        # Resolve to IPs
        resolved = {}
        if use_resolve and subdomains:
            self.console.print("[cyan]Resolving IP addresses for discovered subdomains...[/cyan]")
            resolved = self._resolve_subdomains(subdomains)

        # HTTP probing
        http_results = {}
        if use_http and subdomains:
            self.console.print("[cyan]Checking HTTP/S liveness for discovered subdomains...[/cyan]")
            http_results = self._http_probe(subdomains)

        self.console.update_domain_stats(domain, len(subdomains))
        self.console.print_domain_complete(domain, len(subdomains))

        # Build report
        report = {
            "domain": domain,
            "subdomains": sorted(subdomains),
            "count": len(subdomains),
            "resolved": resolved,
            "http": http_results,
        }

        # Save outputs
        self.save_subdomains(subdomains, output_file, resolved, http_results)
        self.export_json(report, output_file.replace(".txt", ".json") if output_file.endswith(".txt") else output_file + ".json")
        self.export_html(report, output_file.replace(".txt", ".html") if output_file.endswith(".txt") else output_file + ".html")

        # Save state for resume
        self._save_state(self.state_file, {
            "domain": domain,
            "subdomains": sorted(subdomains),
            "resolved": resolved,
            "http": http_results,
        })

        self.completed += 1
        self.console.print_progress(self.completed, total)
        return subdomains

    def run(self, domains, output_file, sources,
            use_brute=False, wordlist_path=None,
            use_axfr=False, use_http=False, use_resolve=False):
        if not domains:
            self.console.print_error("No valid domains provided")
            return

        os.makedirs(os.path.dirname(output_file) or '.', exist_ok=True)
        self.completed = 0
        all_subdomains = set()
        total = len(domains)

        with self.cursor_manager:
            with ThreadPoolExecutor(max_workers=3) as executor:
                futures = [
                    executor.submit(
                        self.process_domain, domain, output_file, sources, total,
                        use_brute, wordlist_path, use_axfr, use_http, use_resolve
                    )
                    for domain in domains
                ]
                for future in as_completed(futures):
                    try:
                        result = future.result()
                        all_subdomains.update(result)
                    except Exception as e:
                        self.console.print(f"Error processing domain: {str(e)}")

        self.console.print_final_summary(output_file)
        return all_subdomains


def main():
    import os as _os
    domains = []
    sources = get_sources()
    state = SubFinder._load_state(".bugscanx_state.json")

    # Show resume state if available
    if state:
        print(f"[cyan]Previous scan state found for domain: {state.get('domain', 'unknown')}[/cyan]")
        print(f"[cyan]Saved subdomains: {len(state.get('subdomains', []))}[/cyan]")
        resume = get_input("Resume previous scan?", input_type="choice", choices=["Yes", "No"]) == "Yes"
        if resume:
            subfinder = SubFinder()
            saved = state.get("subdomains", [])
            output_file = get_input("Output filename", default="resumed_subdomains.txt", validators="required")
            subfinder.save_subdomains(set(saved), output_file,
                                      resolved=state.get("resolved", {}),
                                      http_results=state.get("http", {}))
            subfinder.export_json(state, output_file.replace(".txt", ".json") if output_file.endswith(".txt") else output_file + ".json")
            subfinder.export_html(state, output_file.replace(".txt", ".html") if output_file.endswith(".txt") else output_file + ".html")
            print(f"[green]Results restored to: {output_file}[/green]")
            return

    input_type = get_input("Select input mode", input_type="choice", choices=["Manual", "File"])
    if input_type == "Manual":
        domain_input = get_input("Enter domain(s)", validators="required")
        domains = [d.strip() for d in domain_input.split(',') if DomainValidator.is_valid_domain(d.strip())]
        default_output = f"{domains[0]}_subdomains.txt" if domains else "subdomains.txt"
    else:
        file_path = get_input("Enter filename", input_type="file", validators="file")
        with open(file_path, 'r') as f:
            domains = [d.strip() for d in f if DomainValidator.is_valid_domain(d.strip())]
        default_output = f"{file_path.rsplit('.', 1)[0]}_subdomains.txt"

    output_file = get_input("Output filename", default=default_output, validators="required")

    use_brute = get_input("Enable brute-force?", input_type="choice", choices=["Yes", "No"]) == "Yes"
    wordlist_path = None
    if use_brute:
        wordlist_path = get_input("Custom wordlist file (leave blank for default)", mandatory=False)

    use_axfr = get_input("Enable AXFR zone transfer?", input_type="choice", choices=["Yes", "No"]) == "Yes"
    use_http = get_input("Enable HTTP/S liveness check?", input_type="choice", choices=["Yes", "No"]) == "Yes"
    use_resolve = get_input("Enable DNS resolution for discovered subdomains?", input_type="choice", choices=["Yes", "No"]) == "Yes"

    print()
    subfinder = SubFinder()
    subfinder.run(domains, output_file, sources,
                  use_brute=use_brute, wordlist_path=wordlist_path,
                  use_axfr=use_axfr, use_http=use_http, use_resolve=use_resolve)