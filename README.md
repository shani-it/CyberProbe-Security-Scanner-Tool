# 🛡️ CyberProbe — Automated Security Scanner & OSINT Tool

![CyberProbe Port Scan](WhatsApp%20Image%202026-12-13%20at%2011.20.14%20AM.jpeg)
![CyberProbe Web & OSINT Audit](2.jpeg)

**CyberProbe** is an automated cybersecurity scanner, web security header auditor, and OSINT reconnaissance platform built with **Python**, **Flask**, and **Nmap** on **Kali Linux**.

## 🚀 Features
* **Smart Input Routing:** Automatically detects Email addresses vs. IP/Domain/URL targets.
* **Network & Port Recon:** Scans open ports, active services, and version banners using Nmap with risk severity (`HIGH`, `MEDIUM`, `LOW`).
* **Web Security Header Audit:** Checks HTTPS/SSL status, server banners, and missing security headers (`HSTS`, `CSP`, `X-Frame-Options`).
* **Email & Domain OSINT:** Checks public data breaches, linked GitHub/Gravatar profiles, exposed webpage emails, and `MX`, `SPF`, `DMARC` DNS records.
* **PDF Report Export:** One-click printable security audit reports from the dashboard.

## ⚙️ Quick Setup
```bash
git clone [https://github.com/shani-it/CyberProbe.git](https://github.com/shani-it/CyberProbe.git)
cd CyberProbe
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
