import datetime
import re
from abc import ABC, abstractmethod
from bs4 import BeautifulSoup
from .utils import RequestHandler


class SubdomainSource(RequestHandler, ABC):
    def __init__(self, name):
        super().__init__()
        self.name = name

    @abstractmethod
    def fetch(self, domain):
        pass


class CrtshSource(SubdomainSource):
    def __init__(self):
        super().__init__("Crt.sh")

    def fetch(self, domain):
        subdomains = set()
        response = self.get(f"https://crt.sh/?q=%25.{domain}&output=json")
        if response and response.headers.get('Content-Type') == 'application/json':
            for entry in response.json():
                subdomains.update(entry['name_value'].splitlines())
        return subdomains


class HackertargetSource(SubdomainSource):
    def __init__(self):
        super().__init__("Hackertarget")

    def fetch(self, domain):
        subdomains = set()
        response = self.get(f"https://api.hackertarget.com/hostsearch/?q={domain}")
        if response and 'text' in response.headers.get('Content-Type', ''):
            subdomains.update(
                [line.split(",")[0] for line in response.text.splitlines()]
            )
        return subdomains


class RapidDnsSource(SubdomainSource):
    def __init__(self):
        super().__init__("RapidDNS")

    def fetch(self, domain):
        subdomains = set()
        response = self.get(f"https://rapiddns.io/subdomain/{domain}?full=1")
        if response:
            soup = BeautifulSoup(response.text, 'html.parser')
            for link in soup.find_all('td'):
                text = link.get_text(strip=True)
                if text.endswith(f".{domain}"):
                    subdomains.add(text)
        return subdomains


class AnubisDbSource(SubdomainSource):
    def __init__(self):
        super().__init__("AnubisDB")

    def fetch(self, domain):
        subdomains = set()
        response = self.get(f"https://jldc.me/anubis/subdomains/{domain}")
        if response:
            subdomains.update(response.json())
        return subdomains


class AlienVaultSource(SubdomainSource):
    def __init__(self):
        super().__init__("AlienVault")

    def fetch(self, domain):
        subdomains = set()
        response = self.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns")
        if response:
            for entry in response.json().get("passive_dns", []):
                hostname = entry.get("hostname")
                if hostname:
                    subdomains.add(hostname)
        return subdomains


class CertSpotterSource(SubdomainSource):
    def __init__(self):
        super().__init__("CertSpotter")

    def fetch(self, domain):
        subdomains = set()
        response = self.get(f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names")
        if response:
            for cert in response.json():
                subdomains.update(cert.get('dns_names', []))
        return subdomains


class VirusTotalSource(SubdomainSource):
    def __init__(self):
        super().__init__("VirusTotal")

    def fetch(self, domain):
        subdomains = set()
        response = self.get(f"https://www.virustotal.com/vtapi/v2/domain/{domain}/subdomains")
        if response:
            try:
                for item in response.json().get("subdomains", []):
                    subdomains.add(f"{item}.{domain}")
            except ValueError:
                pass
        return subdomains


class DnsDumpsterSource(SubdomainSource):
    def __init__(self):
        super().__init__("DNSDumpster")

    def fetch(self, domain):
        subdomains = set()
        # DNSDumpster requires a CSRF token from the homepage first
        home = self.get("https://dnsdumpster.com/")
        if not home:
            return subdomains
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(home.text, 'html.parser')
            csrf = soup.find('input', {'name': 'csrfmiddlewaretoken'})
            token = csrf.get('value') if csrf else ''
        except Exception:
            token = ''

        session = self.session
        try:
            response = session.post(
                "https://dnsdumpster.com/",
                data={
                    'csrfmiddlewaretoken': token,
                    'targetip': domain,
                },
                headers={
                    'Referer': 'https://dnsdumpster.com/',
                    'User-Agent': self._get_headers()['user-agent'],
                },
                timeout=15,
            )
            if response:
                soup = BeautifulSoup(response.text, 'html.parser')
                for td in soup.find_all('td'):
                    text = td.get_text(strip=True)
                    if text.endswith(f".{domain}") and '.' in text:
                        subdomains.add(text)
        except Exception:
            pass
        return subdomains


class C99Source(SubdomainSource):
    def __init__(self):
        super().__init__("C99")

    def fetch(self, domain):
        subdomains = set()
        dates = [(datetime.datetime.now() - datetime.timedelta(days=i)).strftime('%Y-%m-%d')
                 for i in range(7)]

        for date in dates:
            url = f"https://subdomainfinder.c99.nl/scans/{date}/{domain}"
            response = self.get(url)
            if response:
                soup = BeautifulSoup(response.text, 'html.parser')
                for link in soup.select('td a.link.sd'):
                    text = link.get_text(strip=True)
                    if text.endswith(f".{domain}"):
                        subdomains.add(text)
                if subdomains:
                    break
        return subdomains


def get_sources():
    return [
        CrtshSource(),
        HackertargetSource(),
        RapidDnsSource(),
        AnubisDbSource(),
        AlienVaultSource(),
        CertSpotterSource(),
        VirusTotalSource(),
        DnsDumpsterSource(),
        C99Source(),
    ]


# Subdomain wordlist for active brute-forcing
SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "api", "dev", "test", "staging", "prod", "beta",
    "admin", "app", "mobile", "m", "web", "shop", "store", "blog", "news",
    "vpn", "remote", "access", "portal", "dashboard", "panel", "cpanel",
    "webmail", "ns1", "ns2", "dns", "mx", "smtp", "imap", "pop", "autodiscover",
    "git", "svn", "jenkins", "ci", "cd", "build", "deploy", "repo",
    "monitor", "stats", "analytics", "status", "health", "uptime",
    "cdn", "static", "assets", "img", "images", "media", "files", "download",
    "upload", "storage", "backup", "old", "legacy", "archive", "internal",
    "intranet", "corp", "corporate", "private", "console", "control",
    "server", "host", "cloud", "region", "us", "eu", "uk", "de", "fr",
    "api-v1", "api-v2", "api-dev", "api-staging", "api-prod",
    "app-dev", "app-staging", "app-prod", "dev1", "dev2", "stage",
    "preprod", "uat", "qa", "demo", "sandbox", "lab", "labs",
    "edge", "origin", "gateway", "proxy", "secure", "ssl", "tls",
    "waf", "lb", "loadbalancer", "elasticsearch", "kibana", "grafana",
    "prometheus", "rabbitmq", "redis", "mysql", "postgres", "mongodb",
    "elasticsearch", "logstash", "filebeat", "metricbeat", "journal",
    "vpn1", "vpn2", "ssh", "telnet", "adminer", "phpmyadmin",
    "wp", "wordpress", "joomla", "drupal", "magento", "shopify",
    "api-gateway", "graphql", "ws", "wss", "socket", "rtmp",
    "dashboard-dev", "dashboard-staging", "dashboard-prod",
    "portal-dev", "portal-staging", "portal-prod",
    "test1", "test2", "dev-test", "stage-test", "uat-test",
    "new", "next", "v2", "v3", "v1", "old", "backup", "bak",
    "tmp", "temp", "staging2", "dev3", "test3",
]