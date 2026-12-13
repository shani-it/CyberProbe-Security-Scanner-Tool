from flask import Flask, render_template, request
import nmap
import requests
from bs4 import BeautifulSoup
import dns.resolver
import re
import hashlib
import urllib3
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# 1. NMAP PORT SCANNER MODULE
def run_nmap_scan(target):
    nm = nmap.PortScanner()
    results = []
    host_info = {"target": target, "state": "Down / Unreachable", "hostname": "N/A"}

    try:
        nm.scan(target, arguments='-F -sV')
        for host in nm.all_hosts():
            host_info["target"] = host
            host_info["state"] = nm[host].state().upper()
            host_info["hostname"] = nm[host].hostname() or "N/A"

            for proto in nm[host].all_protocols():
                ports = sorted(nm[host][proto].keys())
                for port in ports:
                    service = nm[host][proto][port]['name']
                    state = nm[host][proto][port]['state'].upper()
                    version = nm[host][proto][port]['version']
                    product = nm[host][proto][port]['product']
                    
                    risk = "LOW"
                    if port in [21, 23, 445, 3389]:
                        risk = "HIGH"
                    elif port in [22, 80, 3306, 8080]:
                        risk = "MEDIUM"

                    results.append({
                        "port": f"{port}/{proto}",
                        "service": service,
                        "state": state,
                        "version": f"{product} {version}".strip() or "Unknown",
                        "risk": risk
                    })
    except Exception as e:
        host_info["error"] = str(e)

    return host_info, results

# 2. WEB SECURITY & HEADER AUDITOR MODULE
def run_web_audit(raw_target):
    audit = {
        "url": "",
        "status_code": "N/A",
        "server": "Hidden",
        "https": False,
        "headers": [],
        "exposed_emails": [],
        "error": None
    }

    url = raw_target if raw_target.startswith(('http://', 'https://')) else f"http://{raw_target}"
    audit["url"] = url
    audit["https"] = url.startswith("https://")

    security_headers = {
        "Strict-Transport-Security": ("HIGH", "Protects against protocol downgrade & cookie hijacking"),
        "Content-Security-Policy": ("HIGH", "Prevents Cross-Site Scripting (XSS) & data injection"),
        "X-Frame-Options": ("MEDIUM", "Protects against Clickjacking attacks"),
        "X-Content-Type-Options": ("LOW", "Prevents MIME-sniffing vulnerabilities"),
        "Referrer-Policy": ("LOW", "Controls how much referrer info is shared")
    }

    try:
        resp = requests.get(url, timeout=8, verify=False, headers={"User-Agent": "CyberProbe-Scanner/1.0"})
        audit["status_code"] = resp.status_code
        audit["server"] = resp.headers.get("Server", "Not Disclosed")
        audit["https"] = resp.url.startswith("https://")

        for h_name, (risk, desc) in security_headers.items():
            if h_name in resp.headers:
                audit["headers"].append({"name": h_name, "status": "PRESENT", "risk": "SAFE", "desc": resp.headers[h_name][:55]})
            else:
                audit["headers"].append({"name": h_name, "status": "MISSING", "risk": risk, "desc": desc})

        soup = BeautifulSoup(resp.text, 'html.parser')
        text_content = soup.get_text() + " " + resp.text
        emails = set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text_content))
        clean_emails = [e for e in emails if not e.lower().endswith(('.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp'))]
        audit["exposed_emails"] = sorted(clean_emails)[:15]

    except Exception as e:
        audit["error"] = f"Web service unreachable ({str(e)[:60]})"

    return audit

# 3. EMAIL FOOTPRINT, BREACH & DOMAIN OSINT MODULE
def run_email_osint(raw_input):
    is_email = '@' in raw_input
    osint = {
        "is_email": is_email,
        "query": raw_input,
        "domain": "",
        "mx_records": [],
        "spf_record": "Missing (Spoofing Risk!)",
        "dmarc_record": "Missing (Spoofing Risk!)",
        "gravatar": {"found": False, "name": "Not Found", "avatar": "", "url": ""},
        "github": {"found": False, "username": "Not Linked", "url": ""},
        "breaches": {"status": "Safe / No Public Breaches Found", "count": 0, "list": [], "risk": "SAFE"}
    }

    domain = raw_input.split('@')[-1] if is_email else raw_input
    domain = domain.replace('http://', '').replace('https://', '').split('/')[0].split(':')[0]
    osint["domain"] = domain

    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain):
        osint["mx_records"] = ["N/A (Target is an IP Address)"]
        osint["spf_record"] = "N/A"
        osint["dmarc_record"] = "N/A"
        return osint

    try:
        mx = dns.resolver.resolve(domain, 'MX')
        osint["mx_records"] = [str(r.exchange).rstrip('.') for r in mx]
    except Exception:
        osint["mx_records"] = ["No MX Records Found"]

    try:
        txt = dns.resolver.resolve(domain, 'TXT')
        for r in txt:
            val = str(r).strip('"')
            if val.startswith('v=spf1'):
                osint["spf_record"] = val[:80]
    except Exception:
        pass

    try:
        dmarc = dns.resolver.resolve(f"_dmarc.{domain}", 'TXT')
        for r in dmarc:
            val = str(r).strip('"')
            if val.startswith('v=DMARC1'):
                osint["dmarc_record"] = val[:80]
    except Exception:
        pass

    if is_email:
        email_clean = raw_input.strip().lower()
        email_hash = hashlib.md5(email_clean.encode('utf-8')).hexdigest()

        # 1. Gravatar Public Profile API
        try:
            grav_resp = requests.get(f"https://en.gravatar.com/{email_hash}.json", timeout=5)
            if grav_resp.status_code == 200:
                entry = grav_resp.json().get("entry", [{}])[0]
                osint["gravatar"] = {
                    "found": True,
                    "name": entry.get("displayName", "Public Profile Active"),
                    "avatar": f"https://www.gravatar.com/avatar/{email_hash}?s=80",
                    "url": entry.get("profileUrl", "")
                }
        except Exception:
            pass

        # 2. GitHub Public User API
        try:
            gh_resp = requests.get(f"https://api.github.com/search/users?q={email_clean}+in:email", timeout=5)
            if gh_resp.status_code == 200:
                items = gh_resp.json().get("items", [])
                if items:
                    osint["github"] = {
                        "found": True,
                        "username": items[0].get("login", "Found"),
                        "url": items[0].get("html_url", "")
                    }
        except Exception:
            pass

        # 3. XposedOrNot Free Data Breach API
        try:
            breach_resp = requests.get(f"https://api.xposedornot.com/v1/check-email/{email_clean}", timeout=6)
            if breach_resp.status_code == 200:
                data = breach_resp.json()
                breaches_raw = data.get("breaches", [])
                if breaches_raw and isinstance(breaches_raw[0], list):
                    breach_list = breaches_raw[0]
                    osint["breaches"] = {
                        "status": f"Exposed in {len(breach_list)} Data Breach(es)",
                        "count": len(breach_list),
                        "list": breach_list[:10],
                        "risk": "HIGH"
                    }
        except Exception:
            pass

    return osint

@app.route('/', methods=['GET', 'POST'])
def index():
    scan_mode = None
    scan_time = None
    host_info = None
    scan_results = None
    web_audit = None
    email_osint = None
    
    if request.method == 'POST':
        raw_target = request.form.get('target').strip()
        if raw_target:
            scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            # SMART MODE DETECTION: Email vs Network/Web Target
            if '@' in raw_target:
                scan_mode = "EMAIL_OSINT"
                email_osint = run_email_osint(raw_target)
            else:
                scan_mode = "NETWORK_WEB"
                clean_host = raw_target.replace('http://', '').replace('https://', '').split('/')[0].split(':')[0]
                host_info, scan_results = run_nmap_scan(clean_host)
                web_audit = run_web_audit(raw_target)
                email_osint = run_email_osint(raw_target)
            
    return render_template(
        'index.html',
        scan_mode=scan_mode,
        scan_time=scan_time,
        host_info=host_info,
        results=scan_results,
        web_audit=web_audit,
        osint=email_osint
    )

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
