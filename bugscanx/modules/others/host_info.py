import ssl
import socket
import re
import json
import http.client
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
from rich import print
from bugscanx.utils.prompts import get_input


class HostScanner:
    CDN_PROVIDERS = {
        "Cloudflare": {
            "headers": ["cf-ray", "cf-cache-status", "cf-request-id", "cf-visitor", "cf-connecting-ip", "cf-ipcountry", "cf-railgun", "cf-polished", "cf-apo-via"],
            "cname": ["cloudflare.net", "cloudflare.com", "cloudflare-dns.com"]
        },
        "Amazon CloudFront": {
            "headers": ["x-amz-cf-id", "x-amz-cf-pop", "x-amz-request-id"],
            "cname": ["cloudfront.net", "amazonaws.com"]
        },
        "Google": {
            "headers": ["x-goog-cache-status", "x-goog-generation", "x-goog-metageneration", "x-guploader-uploadid"],
            "cname": ["googleusercontent.com", "googlevideo.com", "google.com", "gstatic.com", "googleapis.com"]
        },
        "Akamai": {
            "headers": ["x-akamai-transformed", "akamai-cache-status", "akamai-origin-hop", "x-akamai-request-id", "x-akamai-ssl-client-sid", "akamai-grn", "x-akamai-config-log-detail"],
            "cname": ["akamai.net", "edgekey.net", "edgesuite.net", "akamaized.net", "akamaiedge.net", "akamaitechnologies.com", "akamaihd.net"]
        },
        "Fastly": {
            "headers": ["fastly-debug", "x-served-by", "x-cache-hits", "x-timer", "fastly-ff", "x-fastly-request-id"],
            "cname": ["fastly.net", "fastlylb.net"]
        },
        "Microsoft Azure": {
            "headers": ["x-azure-ref", "x-azure-requestid", "x-msedge-ref", "x-ec-custom-error", "x-azure-fdid"],
            "cname": ["azureedge.net", "msedge.net", "azure-edge.net", "trafficmanager.net", "azurefd.net"]
        },
        "BunnyCDN": {
            "headers": ["cdn-pullzone", "cdn-uid", "cdn-requestid", "cdn-cache", "cdn-zone", "bunnycdn-cache-tag"],
            "cname": ["b-cdn.net"]
        },
        "Sucuri": {
            "headers": ["x-sucuri-id", "x-sucuri-cache", "x-sucuri-block", "server-sucuri"],
            "cname": ["sucuri.net"]
        },
        "Imperva": {
            "headers": ["x-iinfo", "incap-ses", "visid-incap"],
            "cname": ["incapdns.net", "imperva.com", "impervadns.net"]
        },
        "Cachefly": {
            "headers": ["x-cf-", "server-cachefly"],
            "cname": ["cachefly.net"]
        },
        "Alibaba": {
            "headers": ["ali-cdn-", "x-oss-", "server-tengine"],
            "cname": ["alikunlun.com", "alicdn.com"]
        },
        "Tencent": {
            "headers": ["x-nws-", "x-daa-tunnel"],
            "cname": ["qcloudcdn.com", "myqcloud.com"]
        }
    }

    # Technology fingerprints: header patterns and HTML patterns
    TECH_FINGERPRINTS = {
        "Nginx": [("header", "server", "nginx")],
        "Apache": [("header", "server", "apache")],
        "IIS": [("header", "server", "microsoft-iis")],
        "Cloudflare": [("header", "server", "cloudflare")],
        "PHP": [("header", "x-powered-by", "php")],
        "Node.js": [("header", "x-powered-by", "express")],
        "Express": [("header", "x-powered-by", "express")],
        "WordPress": [("html", "wp-content"), ("html", "wp-includes")],
        "Joomla": [("html", "joomla")],
        "Drupal": [("html", "drupal")],
        "Shopify": [("header", "x-shopify", ""), ("html", "myshopify.com")],
        "React": [("html", "react")],
        "Vue.js": [("html", "vue")],
        "Angular": [("html", "ng-version")],
        "jQuery": [("html", "jquery")],
        "Bootstrap": [("html", "bootstrap")],
    }

    def __init__(self, host, protocol="https", method_list=None):
        self.host = host
        self.protocol = protocol
        self.url = f"{protocol}://{host}"
        self.method_list = method_list or ["GET"]
        self.http_headers = {}
        self.http_body = ""
        self.technologies = set()
        self.ssl_info = {}

    def get_ips(self):
        try:
            ips = socket.getaddrinfo(self.host, None)
            unique_ips = []
            seen = set()
            for ip in ips:
                addr = ip[4][0]
                if addr not in seen:
                    seen.add(addr)
                    unique_ips.append(addr)
            print("[bold white]\nعناوين IP:[/bold white]")
            for ip in unique_ips:
                print(f"  • {ip}")
            return unique_ips
        except socket.gaierror as e:
            print(f"[bold red] خطأ في استضافة الاسم: {e}[/bold red]")
            return []

    def get_cname_records(self):
        try:
            result = []
            answers = socket.getaddrinfo(self.host, None)
            for answer in answers:
                try:
                    cname = socket.gethostbyaddr(answer[4][0])[0]
                    result.append(cname.lower())
                except (socket.herror, socket.gaierror):
                    continue
            return result
        except (socket.herror, socket.gaierror):
            return []

    def _detect_cdn(self, headers, cnames):
        detected = set()
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
        for provider, indicators in self.CDN_PROVIDERS.items():
            if any(h.lower() in headers_lower for h in indicators['headers']):
                detected.add(provider)
                continue
            if any(p in c for c in cnames for p in indicators['cname']):
                detected.add(provider)
        return detected

    def _detect_technologies(self, headers, body):
        technologies = set()
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
        body_lower = body.lower()

        for tech, patterns in self.TECH_FINGERPRINTS.items():
            for kind, key, value in patterns:
                if kind == "header":
                    if key in headers_lower and (not value or value in headers_lower[key]):
                        technologies.add(tech)
                        break
                elif kind == "html":
                    if value and value in body_lower:
                        technologies.add(tech)
                        break
        return technologies

    def get_http_info(self):
        """Probe HTTP/S with multiple methods, detect technologies and CDN."""
        def check_method(method):
            try:
                response = requests.request(method, self.url, timeout=8, verify=False)
                return method, response.status_code, dict(response.headers), response.text
            except requests.exceptions.RequestException as e:
                return method, 0, {'error': str(e)}, ""

        with ThreadPoolExecutor(max_workers=len(self.method_list)) as executor:
            futures = {
                executor.submit(check_method, method): method
                for method in self.method_list
            }

            for future in as_completed(futures):
                method, status_code, headers, body = future.result()

                if method == "GET" and status_code > 0 and 'error' not in headers:
                    self.http_headers = headers
                    self.http_body = body

                # Technology detection on GET response
                if method == "GET" and status_code > 0:
                    cnames = self.get_cname_records()
                    cdns = self._detect_cdn(headers, cnames)
                    if cdns:
                        print(f"[bold white]CDNs:[/bold white] {', '.join(sorted(cdns))}")
                    techs = self._detect_technologies(headers, body)
                    if techs:
                        self.technologies = techs
                        print(f"[bold white]التقنيات المكتشفة:[/bold white] {', '.join(sorted(techs))}")

                status_desc = http.client.responses.get(status_code, 'Unknown Status Code')
                print(f"\n[bold yellow]الطريقة: {method}[/bold yellow] | [bold magenta]الحالة: {status_code} {status_desc}[/bold magenta]")

                if 'error' in headers:
                    print(f"  [bold red]خطأ: {headers['error']}[/bold red]")
                else:
                    if headers:
                        print("  [bold white]الرؤوس:[/bold white]")
                        for header_name, header_value in headers.items():
                            print(f"    {header_name}: {header_value}")

                if body and method == "GET":
                    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                    if title_match:
                        print(f"  [bold white]عنوان الصفحة:[/bold white] {title_match.group(1).strip()[:100]}")

    def get_sni_info(self):
        if self.protocol != "https":
            return

        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.host, 443)) as sock:
                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert()

                    self.ssl_info = {
                        'version': ssock.version(),
                        'cipher': ssock.cipher()[0] if ssock.cipher() else '—',
                        'cipher_bits': ssock.cipher()[1] if ssock.cipher() else 0,
                        'subject': self._parse_cert_field(cert.get('subject', [])),
                        'issuer': self._parse_cert_field(cert.get('issuer', [])),
                        'serial': cert.get('serialNumber', 'N/A'),
                        'not_before': cert.get('notBefore', '—'),
                        'not_after': cert.get('notAfter', '—'),
                        'san': cert.get('subjectAltName', []),
                    }

                    print(f"[bold white]إصدار SSL:[/bold white] {self.ssl_info['version']}")
                    print(f"[bold white]حزمة التشفير:[/bold white] {self.ssl_info['cipher']}")
                    print(f"[bold white]حجم التشفير:[/bold white] {self.ssl_info['cipher_bits']} بت")
                    print(f"[bold white]الموضوع:[/bold white] {self.ssl_info['subject']}")
                    print(f"[bold white]الجهة المصدرة:[/bold white] {self.ssl_info['issuer']}")
                    print(f"[bold white]الرقم التسلسلي:[/bold white] {self.ssl_info['serial']}")
                    print(f"[bold white]صالح من:[/bold white] {self.ssl_info['not_before']}")
                    print(f"[bold white]صالح حتى:[/bold white] {self.ssl_info['not_after']}")

                    san_list = [name for _, name in self.ssl_info['san']]
                    if san_list:
                        print(f"[bold white]أسماء بديلة (SAN):[/bold white] {', '.join(san_list)}")

        except Exception as e:
            print(f"[bold red] خطأ في الحصول على معلومات SSL: {e}[/bold red]")

    @staticmethod
    def _parse_cert_field(field):
        return {item[0]: item[1] if len(item) > 1 else '' for item in field}

    def to_dict(self):
        """Export scan result as a dictionary for JSON/HTML reporting."""
        return {
            "host": self.host,
            "protocol": self.protocol,
            "url": self.url,
            "ips": self.get_ips() if hasattr(self, '_ips_cache') else [],
            "cdn": sorted(self._detect_cdn(self.http_headers, self.get_cname_records())) if self.http_headers else [],
            "technologies": sorted(self.technologies),
            "ssl": self.ssl_info,
            "http_headers": self.http_headers,
        }

    def scan(self):
        ips = self.get_ips()
        if not ips:
            return
        self._ips_cache = ips
        self.get_http_info()
        cnames = self.get_cname_records()
        cdns = self._detect_cdn(self.http_headers, cnames)
        if cdns:
            print(f"[bold white]CDNs:[/bold white] {', '.join(sorted(cdns))}")
        self.get_sni_info()


def main():
    host = get_input("أدخل المضيف", validators="required")
    protocol = get_input("اختر البروتوكول", input_type="choice", choices=["http", "https"])
    available_methods = ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "TRACE", "PATCH"]
    method_list = get_input(
        "اختر طرق HTTP",
        input_type="choice",
        multiselect=True,
        choices=available_methods,
        transformer=lambda result: ', '.join(result) if isinstance(result, list) else result
    )

    export = get_input("تصدير النتيجة إلى JSON؟", input_type="choice", choices=["نعم", "لا"]) == "نعم"

    scanner = HostScanner(host, protocol, method_list)
    scanner.scan()

    if export:
        output_file = f"bugscanx_host_{host}.json"
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(scanner.to_dict(), f, ensure_ascii=False, indent=2)
        print(f"\n[green]تم تصدير النتيجة إلى: {output_file}[/green]")