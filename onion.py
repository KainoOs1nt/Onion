from colorama import init, Fore, Style
import requests
from urllib.parse import urljoin, urlparse
import ipaddress
from netaddr import IPNetwork
import json
import socket
from ipwhois import IPWhois
import time
import re
import ssl
import datetime
import dns.resolver
import dns.reversename
import dns.dnssec
import dns.exception
from tabulate import tabulate
from bs4 import BeautifulSoup
from langdetect import detect
import os
try:
    import nmap
except ImportError:
    print(f"{Fore.RED}❌ Install python-nmap: pip install python-nmap{Style.RESET_ALL}")
    print("Run: pip install python-nmap")
    exit(1)

init()

VT_API_KEY = "de3cf466ed9d66580ed5c9c45a1a3e4eda19194673d908afdb3c9910afc30a6b"
SHODAN_API_KEY = "iLelfMwE5cKYQ5BAjmMd6qHiwRa4cK4J"

XSS_PAYLOADS = ["<script>alert('XSS')</script>", "<img src=x onerror=alert('XSS')>"]
SQL_PAYLOADS = ["'", "'; DROP TABLE users; --", "' OR 1=1 --"]
LFI_PAYLOADS = ["../../../etc/passwd", "..\\..\\windows\\system32\\drivers\\etc\\hosts"]
COMMON_PATHS = [
    "admin/", "login/", "config.php", "wp-config.php", "phpinfo.php", "robots.txt",
    ".git/config", ".env", "backup/", "logs/", "api/", "debug/", "test.php"
]
API_ENDPOINTS = [
    "/api/users", "/api/v1/users", "/api/v2/users", "/api/data", "/api/json",
    "/api/list", "/api/search", "/api/upload", "/api/download", "/api/admin"
]

def validate_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def get_asn_info(ip):
    try:
        response = requests.get(f"https://ipinfo.io/{ip}/json", timeout=5)
        data = response.json()
        return data.get("org", "N/A")
    except Exception:
        return "N/A"

def get_geo_info(ip):
    try:
        response = requests.get(f"https://ipinfo.io/{ip}/json", timeout=5)
        data = response.json()
        return {
            "country": data.get("country"),
            "region": data.get("region"),
            "city": data.get("city"),
            "org": data.get("org"),
            "loc": data.get("loc")
        }
    except Exception:
        return {}

def check_virustotal(ip):
    if not VT_API_KEY:
        return {"warning": "VirusTotal API key not set"}

    try:
        url = f"https://www.virustotal.com/vtapi/v2/ip-address/report"
        params = {'apikey': VT_API_KEY, 'ip': ip}
        response = requests.get(url, params=params, timeout=10)
        result = response.json()
        if response.status_code == 200:
            return {
                "resolutions": len(result.get("resolutions", [])),
                "detected_urls": result.get("detected_urls", []),
                "malicious": len(result.get("detected_communicating_samples", []))
            }
        else:
            return {"error": "Error querying VirusTotal"}
    except Exception as e:
        return {"error": str(e)}

def check_shodan(ip):
    if not SHODAN_API_KEY:
        return {"warning": "Shodan API key not set"}

    try:
        url = f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_API_KEY}"
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            data = response.json()
            return {
                "ports": data.get("ports", []),
                "hostnames": data.get("hostnames", []),
                "data": len(data.get("data", []))
            }
        else:
            return {"error": "IP not found in Shodan"}
    except Exception as e:
        return {"error": str(e)}

def check_whois(ip):
    try:
        obj = IPWhois(ip)
        results = obj.lookup_whois()
        return {
            "asn": results.get("asn"),
            "asn_description": results.get("asn_description"),
            "nets": [
                {
                    "name": net.get("name"),
                    "description": net.get("description"),
                    "country": net.get("country"),
                    "address": net.get("address")
                }
                for net in results.get("nets", [])
            ]
        }
    except Exception:
        return {"error": "WHOIS unavailable"}

def is_tor_exit_node(ip):
    try:
        response = requests.get("https://check.torproject.org/torbulkexitlist", timeout=5)
        if ip in response.text:
            return True
    except Exception:
        pass
    return False

def is_cloud_provider(ip):
    cloud_ranges = {
        "AWS": "https://ip-ranges.amazonaws.com/ip-ranges.json",
        "GCP": "https://www.gstatic.com/ipranges/cloud.json",
        "Azure": "https://www.microsoft.com/en-us/download/confirmation.aspx?id=56519"
    }
    for provider, url in list(cloud_ranges.items())[:2]:
        try:
            r = requests.get(url, timeout=10)
            data = r.json()
            for prefix in data.get("prefixes", []):
                net = ipaddress.IPv4Network(prefix["ipv4Prefix"], strict=False)
                if ipaddress.IPv4Address(ip) in net:
                    return provider
        except Exception:
            continue
    return "N/A"

def check_ip_reputation(ip):
    bad_lists = [
        "https://www.spamhaus.org/drop/drop.txt",
        "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
    ]
    for url in bad_lists:
        try:
            response = requests.get(url, timeout=10)
            if ip in response.text:
                return True
        except Exception:
            continue
    return False

def reverse_dns(ip):
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except Exception:
        return "Not found"

def analyze_ip(ip):
    print(f"\n{Fore.CYAN}🔍 Analyzing IP: {ip}{Style.RESET_ALL}")
    if not validate_ip(ip):
        print(f"{Fore.RED}❌ Invalid IP{Style.RESET_ALL}")
        return None

    result = {
        "ip": ip,
        "asn_org": get_asn_info(ip),
        "geo": get_geo_info(ip),
        "tor_exit": is_tor_exit_node(ip),
        "cloud_provider": is_cloud_provider(ip),
        "reputation_bad": check_ip_reputation(ip),
        "reverse_dns": reverse_dns(ip),
        "whois": check_whois(ip)
    }

    if VT_API_KEY:
        result["virustotal"] = check_virustotal(ip)
    if SHODAN_API_KEY:
        result["shodan"] = check_shodan(ip)

    return result

def scan_subnet(cidr):
    network = IPNetwork(cidr)
    print(f"{Fore.CYAN}🌐 Scanning subnet: {cidr}{Style.RESET_ALL}")
    results = []
    for ip in network:
        ip_str = str(ip)
        print(f"Checking {ip_str}...")
        result = analyze_ip(ip_str)
        if result:
            results.append(result)
        time.sleep(0.2)
    return results

class VulnerabilityScanner:
    def __init__(self, url):
        self.url = url
        self.results = {
            'url': url,
            'timestamp': str(datetime.datetime.now()),
            'vulnerabilities': [],
            'security_headers': {},
            'open_ports': [],
            'subdomains': [],
            'rate_limit_status': 'Not Tested',
            'json_leaks': [],
            'api_endpoints': [],
            'nmap_results': {}
        }

    def normalize_url(self, u):
        if not u.startswith(("http://", "https://")):
            u = "http://" + u
        return u.rstrip('/')

    def check_security_headers(self):
        try:
            response = requests.get(self.url)
            headers = response.headers

            security_headers = {
                'Strict-Transport-Security': headers.get('Strict-Transport-Security'),
                'X-Content-Type-Options': headers.get('X-Content-Type-Options'),
                'X-Frame-Options': headers.get('X-Frame-Options'),
                'X-XSS-Protection': headers.get('X-XSS-Protection'),
                'Content-Security-Policy': headers.get('Content-Security-Policy'),
            }

            print(f"\n{Fore.CYAN}[+] Checking security headers:{Style.RESET_ALL}")
            for header, value in security_headers.items():
                if value:
                    print(f"{Fore.GREEN}  [✓] {header}: {value}{Style.RESET_ALL}")
                else:
                    print(f"{Fore.RED}  [✗] {header}: Missing{Style.RESET_ALL}")
                    self.results['vulnerabilities'].append(f"Missing Security Header: {header}")

            self.results['security_headers'] = security_headers
        except Exception as e:
            print(f"{Fore.RED}Error checking headers: {e}{Style.RESET_ALL}")

    def check_xss(self):
        print(f"\n{Fore.CYAN}[+] Checking for XSS...{Style.RESET_ALL}")
        for payload in XSS_PAYLOADS:
            test_url = f"{self.url}?input={payload}"
            try:
                resp = requests.get(test_url)
                if payload in resp.text:
                    print(f"{Fore.RED}  [!] XSS vulnerability found: {test_url}{Style.RESET_ALL}")
                    self.results['vulnerabilities'].append(f"XSS Vulnerability: {test_url}")
            except Exception:
                pass
        print(f"{Fore.GREEN}  [✓] XSS: Not found{Style.RESET_ALL}")

    def check_sql_injection(self):
        print(f"\n{Fore.CYAN}[+] Checking for SQL injections...{Style.RESET_ALL}")
        for payload in SQL_PAYLOADS:
            test_url = f"{self.url}?id={payload}"
            try:
                response = requests.get(test_url)
                if re.search(r"SQL syntax|mysql|syntax|ORA-", response.text, re.IGNORECASE):
                    print(f"{Fore.RED}  [!] SQL injection found: {test_url}{Style.RESET_ALL}")
                    self.results['vulnerabilities'].append(f"SQL Injection: {test_url}")
            except Exception:
                pass
        print(f"{Fore.GREEN}  [✓] SQL injections: Not found{Style.RESET_ALL}")

    def check_lfi(self):
        print(f"\n{Fore.CYAN}[+] Checking for LFI...{Style.RESET_ALL}")
        for payload in LFI_PAYLOADS:
            test_url = f"{self.url}?file={payload}"
            try:
                response = requests.get(test_url)
                if "root:" in response.text or "localhost" in response.text:
                    print(f"{Fore.RED}  [!] LFI vulnerability found: {test_url}{Style.RESET_ALL}")
                    self.results['vulnerabilities'].append(f"LFI Vulnerability: {test_url}")
            except Exception:
                pass
        print(f"{Fore.GREEN}  [✓] LFI: Not found{Style.RESET_ALL}")

    def check_common_paths(self):
        print(f"\n{Fore.CYAN}[+] Checking common paths...{Style.RESET_ALL}")
        for path in COMMON_PATHS:
            full_url = urljoin(self.url, path)
            try:
                resp = requests.get(full_url, timeout=5)
                if resp.status_code == 200:
                    print(f"{Fore.RED}  [!] Exposed path: {full_url}{Style.RESET_ALL}")
                    self.results['vulnerabilities'].append(f"Exposed Path: {full_url}")
            except Exception:
                pass
        print(f"{Fore.GREEN}  [✓] Common paths: Secure{Style.RESET_ALL}")

    def check_ssl_cert(self):
        print(f"\n{Fore.CYAN}[+] Checking SSL certificate...{Style.RESET_ALL}")
        parsed = urlparse(self.url)
        host = parsed.netloc
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    if datetime.datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z") < datetime.datetime.now():
                        print(f"{Fore.RED}  [!] SSL Certificate Expired{Style.RESET_ALL}")
                        self.results['vulnerabilities'].append("SSL Certificate Expired")
                    else:
                        print(f"{Fore.GREEN}  [✓] SSL Certificate is Valid{Style.RESET_ALL}")
        except Exception:
            print(f"{Fore.RED}  [!] SSL Certificate check failed{Style.RESET_ALL}")

    def check_open_ports_nmap(self):
        print(f"\n{Fore.CYAN}[+] Checking open ports with nmap...{Style.RESET_ALL}")
        host = urlparse(self.url).netloc
        try:
            nm = nmap.PortScanner()
            nm.scan(host, arguments='-sV --open')
            results = {}
            for host_ip in nm.all_hosts():
                results[host_ip] = {}
                for proto in nm[host_ip].all_protocols():
                    results[host_ip][proto] = []
                    for port in nm[host_ip][proto].keys():
                        port_info = nm[host_ip][proto][port]
                        results[host_ip][proto].append({
                            'port': port,
                            'state': port_info['state'],
                            'name': port_info.get('name', ''),
                            'product': port_info.get('product', ''),
                            'version': port_info.get('version', '')
                        })
                        if port_info['state'] == 'open':
                            self.results['open_ports'].append(port)
                            print(f"{Fore.RED}  [!] Open port: {port}, service: {port_info.get('name', 'N/A')}{Style.RESET_ALL}")
            self.results['nmap_results'] = results
        except Exception as e:
            print(f"{Fore.RED}  [!] Error during nmap scan: {e}{Style.RESET_ALL}")
            self.results['nmap_results'] = {"error": str(e)}

    def check_subdomains(self, subdomains=['www', 'mail', 'ftp', 'admin', 'dev', 'test', 'api']):
        print(f"\n{Fore.CYAN}[+] Checking subdomains...{Style.RESET_ALL}")
        base = urlparse(self.url).netloc
        found = []
        for sub in subdomains:
            domain = f"{sub}.{base}"
            try:
                socket.gethostbyname(domain)
                found.append(domain)
                print(f"{Fore.RED}  [!] Subdomain found: {domain}{Style.RESET_ALL}")
            except socket.gaierror:
                pass
        self.results['subdomains'] = found
        if not found:
            print(f"{Fore.GREEN}  [✓] Subdomains: Not found{Style.RESET_ALL}")

    def check_csrf_token(self):
        print(f"\n{Fore.CYAN}[+] Checking CSRF tokens in forms...{Style.RESET_ALL}")
        try:
            response = requests.get(self.url)
            forms = re.findall(r'<form.*?</form>', response.text, re.DOTALL | re.IGNORECASE)
            if not forms:
                print(f"{Fore.GREEN}  [✓] Forms: Not found{Style.RESET_ALL}")
                return

            csrf_found = False
            for form in forms:
                if re.search(r'csrf|token|_token', form, re.IGNORECASE):
                    csrf_found = True
                    print(f"{Fore.GREEN}  [✓] CSRF token found in form{Style.RESET_ALL}")
                    break

            if not csrf_found:
                print(f"{Fore.RED}  [!] CSRF token not found in forms{Style.RESET_ALL}")
                self.results['vulnerabilities'].append("CSRF Token Missing in Form")
        except Exception as e:
            print(f"{Fore.RED}  [!] Error checking CSRF: {e}{Style.RESET_ALL}")

    def check_rate_limiting(self):
        print(f"\n{Fore.CYAN}[+] Checking Rate Limiting...{Style.RESET_ALL}")
        start = time.time()
        success_count = 0
        for _ in range(10):
            try:
                resp = requests.get(self.url, timeout=5)
                if resp.status_code == 200:
                    success_count += 1
            except:
                pass
        end = time.time()
        elapsed = end - start

        if elapsed < 2 and success_count == 10:
            self.results['rate_limit_status'] = "Rate Limiting Not Enforced"
            print(f"{Fore.RED}  [!] Rate Limiting Not Enforced{Style.RESET_ALL}")
            self.results['vulnerabilities'].append("Rate Limiting Not Enforced")
        else:
            self.results['rate_limit_status'] = "Rate Limiting Appears Enforced"
            print(f"{Fore.GREEN}  [✓] Rate Limiting Appears Enforced{Style.RESET_ALL}")

    def check_json_leaks(self):
        print(f"\n{Fore.CYAN}[+] Checking for JSON leaks...{Style.RESET_ALL}")
        try:
            response = requests.get(self.url)
            if 'application/json' in response.headers.get('content-type', ''):
                try:
                    json_data = response.json()
                    if isinstance(json_data, dict) and ('password' in json_data or 'token' in json_data):
                        print(f"{Fore.RED}  [!] Potential JSON leak: {json_data}{Style.RESET_ALL}")
                        self.results['json_leaks'].append(f"Potential JSON leak: {json_data}")
                        self.results['vulnerabilities'].append("Sensitive data in JSON response")
                    else:
                        print(f"{Fore.GREEN}  [✓] JSON: No leaks{Style.RESET_ALL}")
                except ValueError:
                    print(f"{Fore.GREEN}  [✓] JSON: Not found or invalid{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}  [✓] JSON: Not found{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}  [!] Error checking JSON: {e}{Style.RESET_ALL}")

    def scan_api_endpoints(self):
        print(f"\n{Fore.CYAN}[+] Checking API endpoints...{Style.RESET_ALL}")
        for endpoint in API_ENDPOINTS:
            full_url = urljoin(self.url, endpoint)
            try:
                resp = requests.get(full_url, timeout=5)
                if resp.status_code in [200, 405, 500]:
                    self.results['api_endpoints'].append({
                        'url': full_url,
                        'status': resp.status_code,
                        'response_size': len(resp.text)
                    })
                    print(f"{Fore.RED}  [!] API endpoint found: {full_url} (Status: {resp.status_code}){Style.RESET_ALL}")
                    if resp.status_code == 200 and len(resp.text) > 1000:
                        self.results['vulnerabilities'].append(f"Large API response at {full_url}")
            except Exception:
                pass
        print(f"{Fore.GREEN}  [✓] API endpoints check completed{Style.RESET_ALL}")

    def run_all_checks(self):
        self.url = self.normalize_url(self.url)
        os.system('cls' if os.name == 'nt' else 'clear')
        print(f"\n{Fore.YELLOW}[+] Starting website scan: {self.url}{Style.RESET_ALL}\n")
        self.check_security_headers()
        self.check_xss()
        self.check_sql_injection()
        self.check_lfi()
        self.check_common_paths()
        self.check_ssl_cert()
        self.check_open_ports_nmap()
        self.check_subdomains()
        self.check_csrf_token()
        self.check_rate_limiting()
        self.check_json_leaks()
        self.scan_api_endpoints()
        print(f"\n{Fore.YELLOW}[+] Scan completed.{Style.RESET_ALL}\n")
        input("Press Enter to return to menu...")

    def save_results(self, filename="full_scan_results.json"):
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=4, ensure_ascii=False)
        print(f"{Fore.GREEN}[+] Results saved to {filename}{Style.RESET_ALL}")

class DNSAnalyzer:
    def __init__(self, domain, nameservers=None):
        self.domain = domain
        self.resolver = dns.resolver.Resolver()
        if nameservers:
            self.resolver.nameservers = nameservers

    def get_dns_records(self, record_types=None):
        if record_types is None:
            record_types = ['A', 'AAAA', 'MX', 'CNAME', 'NS', 'TXT', 'SOA', 'PTR', 'SRV', 'CAA', 'DNSKEY']

        results = {}

        for record_type in record_types:
            try:
                answers = self.resolver.resolve(self.domain, record_type)
                results[record_type] = [str(rdata) for rdata in answers]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                results[record_type] = f"No {record_type} records"
            except (dns.resolver.NoNameservers, dns.exception.Timeout):
                results[record_type] = f"Timeout/error for {record_type}"
            except Exception as e:
                results[record_type] = f"Error: {e}"

        return results

    def check_dns_response_time(self, nameservers):
        times = {}
        for ns in nameservers:
            try:
                ip = socket.gethostbyname(ns)
            except socket.gaierror:
                times[ns] = "NS resolve error"
                continue

            resolver = dns.resolver.Resolver()
            resolver.nameservers = [ip]

            start = time.time()
            try:
                resolver.resolve(self.domain, 'A')
                elapsed = time.time() - start
                times[ns] = f"{elapsed:.3f} sec (IP: {ip})"
            except Exception:
                times[ns] = f"error (IP: {ip})"
        return times

    def scan_subdomains(self, subdomain_list):
        found = []
        for sub in subdomain_list:
            subdomain = f"{sub}.{self.domain}"
            try:
                socket.gethostbyname(subdomain)
                found.append(subdomain)
            except socket.gaierror:
                pass
        return found

    def check_email_security(self):
        txt_records = self.resolver.resolve(self.domain, 'TXT')
        spf, dmarc, dkim = None, None, None

        for record in txt_records:
            s = str(record)
            if s.startswith('"v=spf'):
                spf = s
            elif s.startswith('"v=DMARC'):
                dmarc = s
            elif '_domainkey' in s and 'v=DKIM' in s:
                dkim = s

        return {
            "SPF": spf,
            "DMARC": dmarc,
            "DKIM": dkim
        }

    def reverse_dns(self, ip):
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except Exception:
            return "Not found"

    def check_dnssec(self):
        try:
            answer = self.resolver.resolve(self.domain, 'DNSKEY')
            return "DNSSEC: Enabled"
        except Exception:
            return "DNSSEC: Not enabled"

    def check_dmarc_policy(self):
        try:
            txt = self.resolver.resolve(f"_dmarc.{self.domain}", 'TXT')
            for t in txt:
                if 'v=DMARC1' in str(t):
                    return str(t)
            return "DMARC: Not found"
        except Exception:
            return "DMARC: Not found"

    def analyze_all(self, subdomain_list=None):
        if subdomain_list is None:
            subdomain_list = ["www", "mail", "ftp", "admin", "test", "api", "dev", "shop", "blog", "ns1", "ns2"]

        os.system('cls' if os.name == 'nt' else 'clear')
        print(Fore.CYAN + f"\n🔍 DNS Analysis for: {self.domain}" + Style.RESET_ALL)

        records = self.get_dns_records()
        print(f"\n{Fore.CYAN}[1] DNS Records:{Style.RESET_ALL}")
        for rtype, data in records.items():
            print(f"  {rtype}: {data}")

        ns_list = records.get('NS', [])
        if isinstance(ns_list, list):
            print(f"\n{Fore.CYAN}[2] Nameserver Response Times:{Style.RESET_ALL}")
            response_times = self.check_dns_response_time(ns_list)
            for ns, t in response_times.items():
                print(f"  {ns}: {t}")

        print(f"\n{Fore.CYAN}[3] Scanning Subdomains...{Style.RESET_ALL}")
        found_subs = self.scan_subdomains(subdomain_list)
        if found_subs:
            print(f"{Fore.RED}  Found Subdomains:{Style.RESET_ALL}")
            for sub in found_subs:
                print(f"    - {sub}")
        else:
            print(f"{Fore.GREEN}  Subdomains: Not found{Style.RESET_ALL}")

        print(f"\n{Fore.CYAN}[4] Email Policies:{Style.RESET_ALL}")
        email_policies = self.check_email_security()
        for key, value in email_policies.items():
            print(f"  {key}: {value}")

        print(f"\n{Fore.CYAN}[5] DMARC Record: {self.check_dmarc_policy()}{Style.RESET_ALL}")

        print(f"\n{Fore.CYAN}[6] DNSSEC: {self.check_dnssec()}{Style.RESET_ALL}")

        a_record = records.get('A')
        if a_record and isinstance(a_record, list) and a_record:
            ip = a_record[0]
            rev_dns = self.reverse_dns(ip)
            print(f"\n{Fore.CYAN}[7] Reverse DNS for {ip}: {rev_dns}{Style.RESET_ALL}")

        print(f"\n{Fore.YELLOW}[+] DNS Analysis completed.{Style.RESET_ALL}\n")
        input("Press Enter to return to menu...")

    def save_to_json(self, filename="dns_results.json"):
        data = {
            "domain": self.domain,
            "records": self.get_dns_records(),
            "email_security": self.check_email_security(),
            "dmarc": self.check_dmarc_policy(),
            "dnssec": self.check_dnssec()
        }
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
        print(f"\n{Fore.GREEN}💾 Results saved to {filename}{Style.RESET_ALL}")

def scan_subdomains(domain, wordlist=None):
    if not wordlist:
        wordlist = ['www', 'mail', 'ftp', 'blog', 'shop', 'api', 'admin', 'dev', 'test']
    found = []
    print(f"\n{Fore.CYAN}[+] Scanning subdomains for {domain}...{Style.RESET_ALL}")
    for sub in wordlist:
        url = f"http://{sub}.{domain}"
        try:
            response = requests.get(url, timeout=5)
            if response.status_code < 400:
                found.append(url)
                print(f"{Fore.RED}  [!] Subdomain found: {url}{Style.RESET_ALL}")
        except:
            pass
    if not found:
        print(f"{Fore.GREEN}  [✓] Subdomains: Not found{Style.RESET_ALL}")
    return found

def check_ssl(url):
    print(f"\n{Fore.CYAN}[+] Checking SSL for {url}...{Style.RESET_ALL}")
    if url.startswith("https"):
        try:
            requests.get(url, timeout=5)
            print(f"{Fore.GREEN}  [✓] SSL enabled{Style.RESET_ALL}")
            return True
        except:
            print(f"{Fore.RED}  [!] SSL not working{Style.RESET_ALL}")
            return False
    print(f"{Fore.RED}  [!] URL does not use HTTPS{Style.RESET_ALL}")
    return False

def save_report_to_html(data, filename="report.html"):
    html_template = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Website Analysis: {data['url']}</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 20px; }}
            h2 {{ color: #2c3e50; }}
            .section {{ margin-bottom: 30px; }}
            .error {{ color: red; }}
            .success {{ color: green; }}
            pre {{ background-color: #f4f4f4; padding: 10px; overflow-x: auto; }}
        </style>
    </head>
    <body>
        <h1>Website Analysis Report: {data['url']}</h1>
        <div class="section">
            <h2>Status and Title</h2>
            <p><strong>Status:</strong> {data['status']}</p>
            <p><strong>Load Time:</strong> {data['load_time']:.2f} sec</p>
            <p><strong>Page Size:</strong> {data['page_size_kb']:.2f} KB</p>
            <p><strong>SSL:</strong> {'Yes' if data['ssl'] else 'No'}</p>
            <p><strong>Title:</strong> {data['title']}</p>
        </div>
        <div class="section">
            <h2>SEO and Meta Tags</h2>
            <p><strong>Description:</strong> {data['description']}</p>
            <p><strong>Keywords:</strong> {data['keywords']}</p>
        </div>
        <div class="section">
            <h2>Headers</h2>
            <p><strong>H1 Count:</strong> {data['h1_count']}</p>
            <pre>{'\n'.join(data['headers'])}</pre>
        </div>
        <div class="section">
            <h2>Links</h2>
            <p><strong>Total:</strong> {data['total_links']}</p>
            <p><strong>Internal:</strong> {data['internal_links']}</p>
            <p><strong>External:</strong> {data['external_links']}</p>
        </div>
        <div class="section">
            <h2>Images</h2>
            <p><strong>Total:</strong> {data['images']}</p>
            <p><strong>Without Alt:</strong> {data['images_missing_alt']}</p>
        </div>
        <div class="section">
            <h2>Subdomains</h2>
            <pre>{'\n'.join(data['subdomains'])}</pre>
        </div>
        <div class="section">
            <h2>Miscellaneous</h2>
            <p><strong>Language:</strong> {data['language']}</p>
            <p><strong>Word Count:</strong> {data['word_count']}</p>
        </div>
        <p><small>Report generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</small></p>
    </body>
    </html>
    """
    with open(filename, "w", encoding="utf-8") as f:
        f.write(html_template)
    print(f"{Fore.GREEN}💾 Report saved to {filename}{Style.RESET_ALL}")

def analyze_website_extended(url):
    os.system('cls' if os.name == 'nt' else 'clear')
    print(f"\n{Fore.YELLOW}[+] Starting website analysis: {url}{Style.RESET_ALL}")
    if not url.startswith("http"):
        url = "https://" + url

    start_time = time.time()

    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()

        load_time = time.time() - start_time
        page_size_kb = len(response.content) / 1024

        soup = BeautifulSoup(response.text, 'html.parser')

        data = {
            'url': url,
            'status': response.status_code,
            'load_time': load_time,
            'page_size_kb': page_size_kb,
            'ssl': check_ssl(url),
            'title': soup.title.string if soup.title else 'No title',
            'description': '',
            'keywords': '',
            'h1_count': len(soup.find_all('h1')),
            'headers': [f"{h.name}: {h.get_text(strip=True)}" for h in soup.find_all(['h1', 'h2', 'h3', 'h4', 'h5', 'h6'])],
            'total_links': len(soup.find_all('a', href=True)),
            'internal_links': 0,
            'external_links': 0,
            'images': len(soup.find_all('img')),
            'images_missing_alt': 0,
            'subdomains': [],
            'language': 'Not detected',
            'word_count': 0
        }

        meta_desc = soup.find("meta", attrs={"name": "description"})
        meta_keywords = soup.find("meta", attrs={"name": "keywords"})
        data['description'] = meta_desc.get('content', 'None') if meta_desc else 'None'
        data['keywords'] = meta_keywords.get('content', 'None') if meta_keywords else 'None'

        links = soup.find_all('a', href=True)
        internal_links = []
        external_links = []

        for link in links:
            full_url = urljoin(url, link['href'])
            if urlparse(full_url).netloc == urlparse(url).netloc:
                internal_links.append(full_url)
            else:
                external_links.append(full_url)

        data['internal_links'] = len(internal_links)
        data['external_links'] = len(external_links)

        images = soup.find_all('img')
        missing_alt = [img.get('src', '') for img in images if not img.get('alt')]
        data['images_missing_alt'] = len(missing_alt)

        try:
            text = soup.get_text()
            data['language'] = detect(text)
        except:
            pass

        words = re.findall(r'\w+', text)
        data['word_count'] = len(words)

        domain = urlparse(url).netloc
        subdomains = scan_subdomains(domain)
        data['subdomains'] = subdomains

        filename = f"website_analysis_report_{domain}.html"
        save_report_to_html(data, filename)
        print(f"\n{Fore.YELLOW}[+] Website analysis completed.{Style.RESET_ALL}\n")
        input("Press Enter to return to menu...")

    except requests.exceptions.RequestException as e:
        print(f"{Fore.RED}❌ Request error: {e}{Style.RESET_ALL}")
        input("Press Enter to return to menu...")

def show_banner():
    print(Fore.RED + Style.BRIGHT)
    print(r"""
░█████╗░███╗░░██╗██╗░█████╗░███╗░░██╗
██╔══██╗████╗░██║██║██╔══██╗████╗░██║
██║░░██║██╔██╗██║██║██║░░██║██╔██╗██║
██║░░██║██║╚████║██║██║░░██║██║╚████║
╚█████╔╝██║░╚███║██║╚█████╔╝██║░╚███║
░╚════╝░╚═╝░░╚══╝╚═╝░╚════╝░╚═╝░░╚══╝
   Version - 1.0 Coder - By @userkaino
          """)
    print(Style.RESET_ALL)

def show_menu():
    os.system('cls' if os.name == 'nt' else 'clear')
    show_banner()
    print(Fore.RED + "[1] IP Analysis")
    print("[2] Website Vulnerability Scan")
    print("[3] DNS Analysis")
    print("[4] Website Analysis")
    print("[5] Exit" + Style.RESET_ALL)
    choice = input(Fore.RED + "Select an option: " + Style.RESET_ALL)
    return choice

def main():
    try:
        while True:
            choice = show_menu()
            if choice == '1':
                target = input(f"{Fore.CYAN}Enter IP or subnet (e.g., 192.168.1.0/24): {Style.RESET_ALL}").strip()
                os.system('cls' if os.name == 'nt' else 'clear')
                if "/" in target:
                    results = scan_subnet(target)
                else:
                    results = [analyze_ip(target)]
                
                print("\n" + "="*60)
                print(f"{Fore.YELLOW}📊 Analysis Results:{Style.RESET_ALL}")
                print(json.dumps(results, indent=2, ensure_ascii=False))

                filename = f"ip_analysis_{target.replace('/', '_')}.json"
                with open(filename, "w", encoding="utf-8") as f:
                    json.dump(results, f, indent=2, ensure_ascii=False)
                print(f"\n{Fore.GREEN}💾 Results saved to '{filename}'{Style.RESET_ALL}")
                print(f"\n{Fore.YELLOW}[+] IP Analysis completed.{Style.RESET_ALL}\n")
                input("Press Enter to return to menu...")

            elif choice == '2':
                target = input(f"{Fore.CYAN}Enter URL for scanning: {Style.RESET_ALL}").strip()
                scanner = VulnerabilityScanner(target)
                scanner.run_all_checks()
                filename = f"vuln_scan_results_{urlparse(target).netloc}.json"
                scanner.save_results(filename)

            elif choice == '3':
                domain = input(f"{Fore.CYAN}Enter domain for analysis: {Style.RESET_ALL}").strip()
                use_custom_ns = input(f"{Fore.CYAN}Use custom DNS servers? (y/n): {Style.RESET_ALL}").strip().lower()
                nameservers = []
                if use_custom_ns == 'y':
                    ns_input = input(f"{Fore.CYAN}Enter DNS servers (space-separated, e.g., 8.8.8.8 1.1.1.1): {Style.RESET_ALL}").strip()
                    nameservers = ns_input.split()

                save_results = input(f"{Fore.CYAN}Save results to JSON? (y/n): {Style.RESET_ALL}").strip().lower()
                save_file = None
                if save_results == 'y':
                    save_file = input(f"{Fore.CYAN}Enter filename (default: dns_results.json): {Style.RESET_ALL}").strip()
                    if not save_file:
                        save_file = f"dns_results_{domain}.json"

                analyzer = DNSAnalyzer(domain, nameservers)
                analyzer.analyze_all()
                if save_file:
                    analyzer.save_to_json(save_file)

            elif choice == '4':
                url = input(f"{Fore.CYAN}Enter website URL for analysis: {Style.RESET_ALL}").strip()
                analyze_website_extended(url)

            elif choice == '5':
                os.system('cls' if os.name == 'nt' else 'clear')
                print(Fore.RED + "Exiting program..." + Style.RESET_ALL)
                break
            else:
                os.system('cls' if os.name == 'nt' else 'clear')
                print(Fore.RED + "Invalid choice, try again." + Style.RESET_ALL)
                input("Press Enter to return to menu...")
    except Exception as e:
        os.system('cls' if os.name == 'nt' else 'clear')
        print(f"{Fore.RED}❌ Startup error: {str(e)}{Style.RESET_ALL}")
        print("Please check dependencies and Python version.")
        print("Install dependencies: pip install colorama requests netaddr ipwhois python-nmap dnspython tabulate beautifulsoup4 langdetect")
        print("Ensure Nmap is installed: https://nmap.org/download.html")
        input("Press Enter to exit...")

if __name__ == "__main__":
    main()