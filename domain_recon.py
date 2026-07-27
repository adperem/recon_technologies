#!/usr/bin/env python3
"""
DomainRecon v1.0 - Professional Domain Reconnaissance Tool for Pentesting
Identifies technologies running on target domains and checks for known vulnerabilities.
Designed for Kali Linux. Use only with explicit authorization.
"""

import argparse
import concurrent.futures
import dns.resolver
import hashlib
import json
import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
import urllib3
from bs4 import BeautifulSoup
from colorama import Fore, Style, init as colorama_init
from jinja2 import Template

try:
    import nmap
    NMAP_LIB = True
except ImportError:
    NMAP_LIB = False

try:
    import whois
    WHOIS_LIB = True
except ImportError:
    WHOIS_LIB = False

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
colorama_init(autoreset=True)

__version__ = "1.1.0"
__author__ = "DomainRecon Team"

BANNER = f"""
{Fore.CYAN}
 ____                        _       ____
|  _ \\  ___  _ __ ___   __ _(_)_ __ |  _ \\ ___  ___ ___  _ __
| | | |/ _ \\| '_ ` _ \\ / _` | | '_ \\| |_) / _ \\/ __/ _ \\| '_ \\
| |_| | (_) | | | | | | (_| | | | | |  _ <  __/ (_| (_) | | | |
|____/ \\___/|_| |_| |_|\\__,_|_|_| |_|_| \\_\\___|\\___\\___/|_| |_|
{Style.RESET_ALL}
{Fore.WHITE}  Professional Domain Reconnaissance Tool v{__version__}{Style.RESET_ALL}
{Fore.YELLOW}  For authorized penetration testing only{Style.RESET_ALL}
"""

LEGAL_DISCLAIMER = f"""
{Fore.RED}{'='*70}
  LEGAL DISCLAIMER
{'='*70}{Style.RESET_ALL}
{Fore.YELLOW}  This tool is intended for authorized security assessments ONLY.
  Unauthorized access to computer systems is ILLEGAL and punishable
  by law. By using this tool, you confirm that:

  1. You have explicit written authorization to test the target(s)
  2. You understand and accept all applicable laws and regulations
  3. You assume full responsibility for your actions
  4. The authors are not liable for any misuse of this tool
{Style.RESET_ALL}
{Fore.RED}{'='*70}{Style.RESET_ALL}
"""

# ============================================================
# TECHNOLOGY SIGNATURES DATABASE
# ============================================================

TECHNOLOGY_SIGNATURES = {
    "cms": {
        "WordPress": {
            "headers": {"X-Pingback": r"xmlrpc\.php", "Link": r"wp-json"},
            "html": [
                r'wp-content/', r'wp-includes/',
                r'<meta name=["\']generator["\'] content=["\']WordPress\s*([\d.]+)?',
            ],
            "cookies": ["wordpress_", "wp-settings"],
            "paths": ["/wp-login.php", "/wp-json/wp/v2/"],
        },
        "Joomla": {
            "headers": {},
            "html": [
                r'/media/jui/', r'/media/system/js/',
                r'<meta name=["\']generator["\'] content=["\']Joomla[! ]*([\d.]+)?',
            ],
            "cookies": ["joomla_"],
            "paths": ["/administrator/"],
        },
        "Drupal": {
            "headers": {"X-Drupal-Cache": r".*", "X-Generator": r"Drupal\s*([\d.]+)?"},
            "html": [r'sites/default/files/', r'Drupal\.settings', r'drupal\.js'],
            "cookies": ["SSESS", "Drupal.visitor"],
            "paths": ["/core/misc/drupal.js"],
        },
        "Magento": {
            "headers": {},
            "html": [r'skin/frontend/', r'Mage\.Cookies', r'/static/version'],
            "cookies": ["frontend=", "mage-"],
            "paths": ["/skin/frontend/", "/js/mage/"],
        },
        "Shopify": {
            "headers": {"X-ShopId": r".*"},
            "html": [r'cdn\.shopify\.com', r'Shopify\.theme'],
            "cookies": ["_shopify_"],
            "paths": [],
        },
    },
    "js_frameworks": {
        "jQuery": {"html": [r'jquery[.-]?([\d.]+)?(?:\.min)?\.js']},
        "React": {"html": [r'react(?:\.production)?\.min\.js', r'_reactRootContainer', r'data-reactroot']},
        "Angular": {"html": [r'angular[.-]?([\d.]+)?(?:\.min)?\.js', r'ng-app=', r'ng-version=["\']?([\d.]+)']},
        "Vue.js": {"html": [r'vue[.-]?([\d.]+)?(?:\.min)?\.js', r'data-v-[a-f0-9]', r'__vue__']},
        "Bootstrap": {"html": [r'bootstrap[.-]?([\d.]+)?(?:\.min)?\.(?:js|css)']},
        "Lodash": {"html": [r'lodash[.-]?([\d.]+)?(?:\.min)?\.js']},
        "Moment.js": {"html": [r'moment[.-]?([\d.]+)?(?:\.min)?\.js']},
    },
    "web_servers": {
        "Apache": {"headers": {"Server": r"Apache[/ ]?([\d.]+)?"}},
        "Nginx": {"headers": {"Server": r"nginx[/ ]?([\d.]+)?"}},
        "IIS": {"headers": {"Server": r"Microsoft-IIS[/ ]?([\d.]+)?"}},
        "LiteSpeed": {"headers": {"Server": r"LiteSpeed"}},
        "Caddy": {"headers": {"Server": r"Caddy"}},
    },
    "languages": {
        "PHP": {"headers": {"X-Powered-By": r"PHP[/ ]?([\d.]+)?"},"cookies": ["PHPSESSID"]},
        "ASP.NET": {"headers": {"X-Powered-By": r"ASP\.NET", "X-AspNet-Version": r"([\d.]+)"},"cookies": ["ASP.NET_SessionId"]},
        "Java": {"cookies": ["JSESSIONID"]},
        "Python": {"headers": {"Server": r"Python|gunicorn|uvicorn|Werkzeug"}},
        "Node.js": {"headers": {"X-Powered-By": r"Express"}},
    },
}

WAF_SIGNATURES = {
    "Cloudflare": {"headers": {"cf-ray": r".*", "server": r"cloudflare"}, "cname": r"\.cloudflare"},
    "AWS WAF": {"headers": {"x-amzn-requestid": r".*"}, "body": r"<html>.*aws.*</html>"},
    "Akamai": {"headers": {"server": r"AkamaiGHost", "x-akamai-transformed": r".*"}},
    "Sucuri": {"headers": {"x-sucuri-id": r".*", "server": r"Sucuri"}},
    "Imperva": {"headers": {"x-cdn": r"Incapsula", "x-iinfo": r".*"}},
    "ModSecurity": {"headers": {"server": r".*mod_security.*"}},
    "F5 BIG-IP": {"headers": {"server": r"BigIP", "x-cnection": r".*"}},
    "Barracuda": {"headers": {"server": r"Barracuda"}},
    "FortiWeb": {"headers": {"server": r"FortiWeb"}},
    "DDoS-Guard": {"headers": {"server": r"ddos-guard"}},
}

SECURITY_HEADERS_CHECK = [
    {"name": "Strict-Transport-Security", "severity": "HIGH",
     "desc": "HSTS not configured - vulnerable to protocol downgrade attacks"},
    {"name": "Content-Security-Policy", "severity": "HIGH",
     "desc": "CSP not configured - vulnerable to XSS and data injection"},
    {"name": "X-Frame-Options", "severity": "MEDIUM",
     "desc": "X-Frame-Options missing - vulnerable to clickjacking"},
    {"name": "X-Content-Type-Options", "severity": "MEDIUM",
     "desc": "X-Content-Type-Options missing - vulnerable to MIME sniffing"},
    {"name": "Referrer-Policy", "severity": "LOW",
     "desc": "Referrer-Policy missing - may leak sensitive URL information"},
    {"name": "Permissions-Policy", "severity": "LOW",
     "desc": "Permissions-Policy missing - browser features not restricted"},
    {"name": "X-XSS-Protection", "severity": "INFO",
     "desc": "X-XSS-Protection missing (deprecated but still useful for older browsers)"},
    {"name": "Cross-Origin-Opener-Policy", "severity": "LOW",
     "desc": "COOP missing - no cross-origin isolation"},
    {"name": "Cross-Origin-Resource-Policy", "severity": "LOW",
     "desc": "CORP missing - resources may be loaded cross-origin"},
]

HIGH_RISK_PORTS = {
    21: ("FTP", "MEDIUM", "Cleartext file transfer protocol"),
    23: ("Telnet", "HIGH", "Cleartext remote access - extremely insecure"),
    25: ("SMTP", "MEDIUM", "Mail server potentially open for relay"),
    110: ("POP3", "MEDIUM", "Cleartext email retrieval"),
    135: ("MSRPC", "HIGH", "Microsoft RPC - frequent exploit target"),
    139: ("NetBIOS", "HIGH", "NetBIOS session service - information disclosure"),
    445: ("SMB", "HIGH", "SMB file sharing - frequent exploit target (EternalBlue)"),
    1433: ("MSSQL", "HIGH", "Microsoft SQL Server exposed"),
    1521: ("Oracle DB", "HIGH", "Oracle database exposed"),
    2049: ("NFS", "HIGH", "Network File System exposed"),
    3306: ("MySQL", "HIGH", "MySQL database exposed to internet"),
    3389: ("RDP", "HIGH", "Remote Desktop - brute force target"),
    5432: ("PostgreSQL", "HIGH", "PostgreSQL database exposed"),
    5900: ("VNC", "HIGH", "VNC remote desktop exposed"),
    6379: ("Redis", "CRITICAL", "Redis often runs without authentication"),
    8080: ("HTTP-Proxy", "MEDIUM", "Alternative HTTP port / proxy"),
    8443: ("HTTPS-Alt", "LOW", "Alternative HTTPS port"),
    9200: ("Elasticsearch", "HIGH", "Elasticsearch often unauthenticated"),
    11211: ("Memcached", "HIGH", "Memcached often unauthenticated"),
    27017: ("MongoDB", "CRITICAL", "MongoDB often runs without authentication"),
}

KNOWN_VULNS_DB = {
    "apache": [
        {"affected_to": "2.4.49", "fixed_version": "2.4.50", "cve": "CVE-2021-41773", "cvss": 7.5,
         "severity": "HIGH", "desc": "Path traversal and file disclosure vulnerability",
         "exploit_available": True, "cisa_kev": True},
        {"affected_to": "2.4.50", "fixed_version": "2.4.51", "cve": "CVE-2021-42013", "cvss": 9.8,
         "severity": "CRITICAL", "desc": "Path traversal and RCE via mod_cgi",
         "exploit_available": True, "cisa_kev": True},
        {"affected_to": "2.4.53", "fixed_version": "2.4.54", "cve": "CVE-2022-31813", "cvss": 9.8,
         "severity": "CRITICAL", "desc": "mod_proxy X-Forwarded-For header bypass"},
    ],
    "nginx": [
        {"affected_to": "1.25.3", "fixed_version": "1.25.4", "cve": "CVE-2023-44487", "cvss": 7.5,
         "severity": "HIGH", "desc": "HTTP/2 Rapid Reset Attack (DDoS vulnerability)",
         "exploit_available": True, "cisa_kev": True},
        {"affected_to": "1.21.6", "fixed_version": "1.22.0", "cve": "CVE-2022-41741", "cvss": 7.8,
         "severity": "HIGH", "desc": "Memory corruption in mp4 module"},
    ],
    "wordpress": [
        {"affected_to": "6.3.1", "fixed_version": "6.3.2", "cve": "CVE-2023-39999", "cvss": 4.3,
         "severity": "MEDIUM", "desc": "Contributor+ comment read via REST API"},
        {"affected_to": "6.4.2", "fixed_version": "6.4.3", "cve": "CVE-2024-31210", "cvss": 7.2,
         "severity": "HIGH", "desc": "Remote Code Execution via plugin installation",
         "exploit_available": True},
    ],
    "jquery": [
        {"affected_to": "3.4.1", "fixed_version": "3.5.0", "cve": "CVE-2020-11022", "cvss": 6.1,
         "severity": "MEDIUM", "desc": "XSS via passing HTML from untrusted sources to DOM manipulation methods",
         "exploit_available": True},
        {"affected_to": "3.4.1", "fixed_version": "3.5.0", "cve": "CVE-2020-11023", "cvss": 6.1,
         "severity": "MEDIUM", "desc": "XSS in jQuery htmlPrefilter regex",
         "exploit_available": True},
        {"affected_to": "1.11.9", "fixed_version": "1.12.0", "cve": "CVE-2015-9251", "cvss": 6.1,
         "severity": "MEDIUM", "desc": "XSS via cross-domain AJAX request with text/javascript response"},
    ],
    "php": [
        {"affected_to": "8.1.27", "fixed_version": "8.1.28", "cve": "CVE-2024-2756", "cvss": 6.5,
         "severity": "MEDIUM", "desc": "Cookie bypass vulnerability due to __Host-/__Secure- prefix handling"},
        {"affected_to": "8.0.30", "fixed_version": "8.1.0", "cve": "CVE-2023-3824", "cvss": 9.8,
         "severity": "CRITICAL", "desc": "Buffer overflow in phar reading",
         "exploit_available": True},
    ],
    "openssl": [
        {"affected_to": "3.0.6", "fixed_version": "3.0.7", "cve": "CVE-2022-3602", "cvss": 7.5,
         "severity": "HIGH", "desc": "X.509 Email Address buffer overflow",
         "cisa_kev": True},
        {"affected_to": "3.0.6", "fixed_version": "3.0.7", "cve": "CVE-2022-3786", "cvss": 7.5,
         "severity": "HIGH", "desc": "X.509 Email Address variable length overflow"},
    ],
    "iis": [
        {"affected_to": "10.0", "fixed_version": None, "cve": "CVE-2021-31166", "cvss": 9.8,
         "severity": "CRITICAL", "desc": "HTTP Protocol Stack Remote Code Execution",
         "exploit_available": True, "cisa_kev": True},
    ],
    "drupal": [
        {"affected_to": "9.5.10", "fixed_version": "9.5.11", "cve": "CVE-2023-36665", "cvss": 9.8,
         "severity": "CRITICAL", "desc": "Prototype pollution in Drupal core library"},
        {"affected_to": "10.1.5", "fixed_version": "10.1.6", "cve": "CVE-2023-44487", "cvss": 7.5,
         "severity": "HIGH", "desc": "HTTP/2 Rapid Reset denial of service"},
    ],
    "joomla": [
        {"affected_to": "5.0.0", "fixed_version": "5.0.1", "cve": "CVE-2023-23752", "cvss": 5.3,
         "severity": "MEDIUM", "desc": "Unauthorized information disclosure via REST API",
         "exploit_available": True, "cisa_kev": True},
        {"affected_to": "4.2.7", "fixed_version": "4.2.8", "cve": "CVE-2023-23751", "cvss": 4.3,
         "severity": "MEDIUM", "desc": "Improper access check in webservice endpoints"},
    ],
    "react": [
        {"affected_to": "18.2.0", "fixed_version": "18.3.0", "cve": "CVE-2024-43800", "cvss": 6.1,
         "severity": "MEDIUM", "desc": "XSS in react-dev-utils via crafted URL"},
    ],
    "angular": [
        {"affected_to": "16.2.8", "fixed_version": "16.2.9", "cve": "CVE-2023-26116", "cvss": 5.3,
         "severity": "MEDIUM", "desc": "ReDoS vulnerability in Angular core"},
        {"affected_to": "15.2.9", "fixed_version": "15.2.10", "cve": "CVE-2023-26117", "cvss": 5.3,
         "severity": "MEDIUM", "desc": "ReDoS in angular-expressions parser"},
    ],
    "vue.js": [
        {"affected_to": "2.7.14", "fixed_version": "2.7.15", "cve": "CVE-2024-6783", "cvss": 6.1,
         "severity": "MEDIUM", "desc": "ReDoS vulnerability in Vue template compiler"},
    ],
    "bootstrap": [
        {"affected_to": "5.3.1", "fixed_version": "5.3.2", "cve": "CVE-2024-6484", "cvss": 6.1,
         "severity": "MEDIUM", "desc": "XSS via carousel component"},
        {"affected_to": "4.3.1", "fixed_version": "4.4.0", "cve": "CVE-2019-8331", "cvss": 6.1,
         "severity": "MEDIUM", "desc": "XSS in tooltip or popover data-template attribute",
         "exploit_available": True},
    ],
    "lodash": [
        {"affected_to": "4.17.20", "fixed_version": "4.17.21", "cve": "CVE-2021-23337", "cvss": 7.2,
         "severity": "HIGH", "desc": "Command injection via template function",
         "exploit_available": True},
        {"affected_to": "4.17.20", "fixed_version": "4.17.21", "cve": "CVE-2020-28500", "cvss": 5.3,
         "severity": "MEDIUM", "desc": "ReDoS via toNumber, trim, trimEnd functions"},
        {"affected_to": "4.17.15", "fixed_version": "4.17.16", "cve": "CVE-2020-8203", "cvss": 7.4,
         "severity": "HIGH", "desc": "Prototype pollution via zipObjectDeep"},
    ],
    "moment.js": [
        {"affected_to": "2.29.3", "fixed_version": "2.29.4", "cve": "CVE-2022-31129", "cvss": 7.5,
         "severity": "HIGH", "desc": "ReDoS in string parsing via rfc2822 regex",
         "exploit_available": True},
        {"affected_to": "2.29.1", "fixed_version": "2.29.2", "cve": "CVE-2022-24785", "cvss": 7.5,
         "severity": "HIGH", "desc": "Path traversal in moment.locale"},
    ],
    "express": [
        {"affected_to": "4.19.1", "fixed_version": "4.19.2", "cve": "CVE-2024-29041", "cvss": 6.1,
         "severity": "MEDIUM", "desc": "Open redirect via URL validation bypass"},
        {"affected_to": "4.17.2", "fixed_version": "4.17.3", "cve": "CVE-2022-24999", "cvss": 7.5,
         "severity": "HIGH", "desc": "Prototype pollution via qs module",
         "exploit_available": True},
    ],
    "magento": [
        {"affected_to": "2.4.3", "fixed_version": "2.4.3-p2", "cve": "CVE-2022-24086", "cvss": 9.8,
         "severity": "CRITICAL", "desc": "Improper input validation leading to RCE",
         "exploit_available": True, "cisa_kev": True},
        {"affected_to": "2.4.4", "fixed_version": "2.4.5", "cve": "CVE-2022-24093", "cvss": 9.1,
         "severity": "CRITICAL", "desc": "OS command injection via crafted request"},
    ],
    "tomcat": [
        {"affected_to": "10.1.18", "fixed_version": "10.1.19", "cve": "CVE-2024-50379", "cvss": 9.8,
         "severity": "CRITICAL", "desc": "RCE via TOCTOU race condition on case-insensitive FS",
         "exploit_available": True, "cisa_kev": True},
        {"affected_to": "9.0.85", "fixed_version": "9.0.86", "cve": "CVE-2024-23672", "cvss": 7.5,
         "severity": "HIGH", "desc": "Denial of service via WebSocket connection"},
        {"affected_to": "10.1.0", "fixed_version": "10.1.1", "cve": "CVE-2023-46589", "cvss": 7.5,
         "severity": "HIGH", "desc": "HTTP request smuggling via malformed trailer headers"},
    ],
    "mysql": [
        {"affected_to": "8.0.35", "fixed_version": "8.0.36", "cve": "CVE-2024-20960", "cvss": 6.5,
         "severity": "MEDIUM", "desc": "Optimizer vulnerability allowing DoS"},
        {"affected_to": "8.0.33", "fixed_version": "8.0.34", "cve": "CVE-2023-22008", "cvss": 4.9,
         "severity": "MEDIUM", "desc": "InnoDB vulnerability allowing DoS via privileged user"},
    ],
    "postgresql": [
        {"affected_to": "16.1", "fixed_version": "16.2", "cve": "CVE-2024-0985", "cvss": 8.0,
         "severity": "HIGH", "desc": "Privilege escalation via REFRESH MATERIALIZED VIEW CONCURRENTLY"},
        {"affected_to": "15.4", "fixed_version": "15.5", "cve": "CVE-2023-5868", "cvss": 4.3,
         "severity": "MEDIUM", "desc": "Memory disclosure in aggregate function calls"},
    ],
    "redis": [
        {"affected_to": "7.0.14", "fixed_version": "7.0.15", "cve": "CVE-2024-31228", "cvss": 6.5,
         "severity": "MEDIUM", "desc": "Denial of service via pattern matching on ACL keys"},
        {"affected_to": "7.0.11", "fixed_version": "7.0.12", "cve": "CVE-2023-45145", "cvss": 3.6,
         "severity": "LOW", "desc": "Race condition in Unix socket permissions on startup"},
    ],
    "mongodb": [
        {"affected_to": "7.0.3", "fixed_version": "7.0.4", "cve": "CVE-2024-1351", "cvss": 8.1,
         "severity": "HIGH", "desc": "Improper input validation in mongos query serialization"},
        {"affected_to": "6.0.11", "fixed_version": "6.0.12", "cve": "CVE-2023-1409", "cvss": 5.3,
         "severity": "MEDIUM", "desc": "TLS certificate validation bypass"},
    ],
    "elasticsearch": [
        {"affected_to": "8.10.3", "fixed_version": "8.10.4", "cve": "CVE-2023-31419", "cvss": 7.5,
         "severity": "HIGH", "desc": "StackOverflow DoS via _search API with crafted query"},
        {"affected_to": "8.9.0", "fixed_version": "8.9.1", "cve": "CVE-2023-31418", "cvss": 7.5,
         "severity": "HIGH", "desc": "DoS via specially crafted regex in search queries"},
    ],
    "gunicorn": [
        {"affected_to": "21.2.0", "fixed_version": "22.0.0", "cve": "CVE-2024-1135", "cvss": 7.5,
         "severity": "HIGH", "desc": "HTTP request smuggling via improper chunked transfer parsing"},
    ],
    "werkzeug": [
        {"affected_to": "3.0.2", "fixed_version": "3.0.3", "cve": "CVE-2024-34069", "cvss": 7.5,
         "severity": "HIGH", "desc": "RCE via debugger when running on non-localhost",
         "exploit_available": True},
        {"affected_to": "2.3.7", "fixed_version": "2.3.8", "cve": "CVE-2023-46136", "cvss": 7.5,
         "severity": "HIGH", "desc": "DoS via high resource usage in multipart form parser"},
    ],
    "asp.net": [
        {"affected_to": "8.0.1", "fixed_version": "8.0.2", "cve": "CVE-2024-21386", "cvss": 7.5,
         "severity": "HIGH", "desc": "DoS via SignalR server"},
        {"affected_to": "7.0.12", "fixed_version": "7.0.13", "cve": "CVE-2023-36899", "cvss": 8.1,
         "severity": "HIGH", "desc": "Elevation of privilege via crafted request"},
    ],
    "litespeed": [
        {"affected_to": "6.0.11", "fixed_version": "6.0.12", "cve": "CVE-2022-0073", "cvss": 8.8,
         "severity": "HIGH", "desc": "Privilege escalation via race condition"},
        {"affected_to": "5.4.12", "fixed_version": "6.0.0", "cve": "CVE-2022-0074", "cvss": 8.8,
         "severity": "HIGH", "desc": "Privilege escalation through unchecked path"},
    ],
}

CPE_MAPPINGS = {
    "apache": "cpe:2.3:a:apache:http_server",
    "nginx": "cpe:2.3:a:f5:nginx",
    "wordpress": "cpe:2.3:a:wordpress:wordpress",
    "jquery": "cpe:2.3:a:jquery:jquery",
    "php": "cpe:2.3:a:php:php",
    "openssl": "cpe:2.3:a:openssl:openssl",
    "iis": "cpe:2.3:a:microsoft:internet_information_services",
    "drupal": "cpe:2.3:a:drupal:drupal",
    "joomla": "cpe:2.3:a:joomla:joomla",
    "mysql": "cpe:2.3:a:oracle:mysql",
    "postgresql": "cpe:2.3:a:postgresql:postgresql",
    "tomcat": "cpe:2.3:a:apache:tomcat",
    "redis": "cpe:2.3:a:redis:redis",
    "elasticsearch": "cpe:2.3:a:elastic:elasticsearch",
    "mongodb": "cpe:2.3:a:mongodb:mongodb",
    "react": "cpe:2.3:a:facebook:react",
    "angular": "cpe:2.3:a:google:angular",
    "vue.js": "cpe:2.3:a:vuejs:vue.js",
    "bootstrap": "cpe:2.3:a:getbootstrap:bootstrap",
    "lodash": "cpe:2.3:a:lodash:lodash",
    "moment.js": "cpe:2.3:a:momentjs:moment",
    "express": "cpe:2.3:a:expressjs:express",
    "magento": "cpe:2.3:a:adobe:magento",
    "gunicorn": "cpe:2.3:a:gunicorn:gunicorn",
    "werkzeug": "cpe:2.3:a:palletsprojects:werkzeug",
    "litespeed": "cpe:2.3:a:litespeedtech:litespeed_web_server",
    "asp.net": "cpe:2.3:a:microsoft:asp.net_core",
}

TECH_NAME_TO_DB_KEY = {
    "wordpress": "wordpress", "joomla": "joomla", "drupal": "drupal",
    "magento": "magento", "shopify": "shopify",
    "jquery": "jquery", "react": "react", "angular": "angular",
    "vue.js": "vue.js", "bootstrap": "bootstrap", "lodash": "lodash",
    "moment.js": "moment.js",
    "apache": "apache", "nginx": "nginx", "iis": "iis",
    "litespeed": "litespeed", "caddy": "caddy",
    "php": "php", "asp.net": "asp.net", "java": "java",
    "python": "python", "node.js": "express",
    "openssl": "openssl", "tomcat": "tomcat",
    "mysql": "mysql", "postgresql": "postgresql", "redis": "redis",
    "mongodb": "mongodb", "elasticsearch": "elasticsearch",
    "gunicorn": "gunicorn", "werkzeug": "werkzeug",
}

OSV_ECOSYSTEM_MAP = {
    "jquery": ("npm", "jquery"),
    "lodash": ("npm", "lodash"),
    "moment.js": ("npm", "moment"),
    "react": ("npm", "react"),
    "angular": ("npm", "@angular/core"),
    "vue.js": ("npm", "vue"),
    "bootstrap": ("npm", "bootstrap"),
    "express": ("npm", "express"),
    "wordpress": ("Packagist", "wordpress/wordpress"),
    "drupal": ("Packagist", "drupal/core"),
    "werkzeug": ("PyPI", "werkzeug"),
    "gunicorn": ("PyPI", "gunicorn"),
}

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


# ============================================================
# HELPER CLASSES
# ============================================================

class ReconLogger:
    """Colorized logging with severity levels and phase tracking."""

    def __init__(self, verbose=False, quiet=False, no_color=False):
        self.verbose = verbose
        self.quiet = quiet
        self.no_color = no_color

    def _c(self, color, text):
        if self.no_color:
            return text
        return f"{color}{text}{Style.RESET_ALL}"

    def banner(self):
        if not self.quiet:
            print(BANNER)

    def disclaimer(self):
        if not self.quiet:
            print(LEGAL_DISCLAIMER)

    def info(self, msg):
        if not self.quiet:
            print(f"  {self._c(Fore.BLUE, '[*]')} {msg}")

    def success(self, msg):
        if not self.quiet:
            print(f"  {self._c(Fore.GREEN, '[+]')} {msg}")

    def warning(self, msg):
        print(f"  {self._c(Fore.YELLOW, '[!]')} {msg}")

    def error(self, msg):
        print(f"  {self._c(Fore.RED, '[-]')} {msg}")

    def critical(self, msg):
        print(f"  {self._c(Fore.RED + Style.BRIGHT, '[CRITICAL]')} {msg}")

    def debug(self, msg):
        if self.verbose and not self.quiet:
            print(f"  {self._c(Fore.WHITE, '[D]')} {msg}")

    def phase_start(self, name):
        if not self.quiet:
            sep = self._c(Fore.CYAN, '=' * 60)
            print(f"\n{sep}")
            print(f"  {self._c(Fore.CYAN + Style.BRIGHT, name)}")
            print(sep)

    def phase_end(self, name, elapsed):
        if not self.quiet:
            print(f"  {self._c(Fore.GREEN, '[✓]')} {name} completed in {elapsed:.1f}s\n")

    def vuln(self, severity, msg):
        colors = {
            "CRITICAL": Fore.RED + Style.BRIGHT,
            "HIGH": Fore.RED,
            "MEDIUM": Fore.YELLOW,
            "LOW": Fore.BLUE,
            "INFO": Fore.WHITE,
        }
        color = colors.get(severity, Fore.WHITE)
        print(f"    {self._c(color, f'[{severity}]')} {msg}")


class RateLimiter:
    """Token-bucket rate limiter for HTTP requests."""

    def __init__(self, rate=5.0):
        self._lock = threading.Lock()
        self._rate = rate
        self._tokens = rate
        self._max_tokens = rate
        self._last = time.monotonic()

    def acquire(self):
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            self._tokens = min(self._max_tokens, self._tokens + elapsed * self._rate)
            self._last = now
            if self._tokens < 1:
                sleep_time = (1 - self._tokens) / self._rate
                time.sleep(sleep_time)
                self._tokens = 0
            else:
                self._tokens -= 1


class ToolRunner:
    """Runs external Kali tools with timeout and output capture."""

    @staticmethod
    def available(tool_name):
        return shutil.which(tool_name) is not None

    @staticmethod
    def run(cmd, timeout=60):
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
            return result.stdout, result.stderr, result.returncode
        except subprocess.TimeoutExpired:
            return "", "Command timed out", -1
        except FileNotFoundError:
            return "", f"Command not found: {cmd[0]}", -1
        except Exception as e:
            return "", str(e), -1


class CVECache:
    """File-based cache for CVE API responses to avoid redundant queries."""

    def __init__(self, cache_dir=None, ttl_hours=24):
        self.cache_dir = cache_dir or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), ".cve_cache")
        self.ttl = ttl_hours * 3600

    def get(self, key):
        path = self._key_to_path(key)
        if not os.path.exists(path):
            return None
        try:
            with open(path, "r") as f:
                entry = json.load(f)
            if time.time() - entry.get("ts", 0) > self.ttl:
                return None
            return entry.get("data")
        except Exception:
            return None

    def set(self, key, data):
        try:
            os.makedirs(self.cache_dir, exist_ok=True)
            path = self._key_to_path(key)
            with open(path, "w") as f:
                json.dump({"ts": time.time(), "data": data}, f)
        except Exception:
            pass

    def _key_to_path(self, key):
        h = hashlib.sha256(key.encode()).hexdigest()[:24]
        return os.path.join(self.cache_dir, f"{h}.json")


class NVDRateLimiter:
    """Sliding-window rate limiter specific to NVD API constraints."""

    def __init__(self, has_api_key=False):
        self.window = 30.0
        self.max_requests = 50 if has_api_key else 5
        self._lock = threading.Lock()
        self._request_times = []

    def wait(self):
        with self._lock:
            now = time.monotonic()
            self._request_times = [t for t in self._request_times if now - t < self.window]
            if len(self._request_times) >= self.max_requests:
                oldest = self._request_times[0]
                sleep_for = self.window - (now - oldest) + 0.5
                if sleep_for > 0:
                    time.sleep(sleep_for)
            self._request_times.append(time.monotonic())


class ReconData:
    """Central data store for all reconnaissance findings on a single domain."""

    def __init__(self, domain):
        self.domain = domain
        self.timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        self.scan_duration = 0.0
        # Phase 1
        self.dns = {}
        self.whois_info = {}
        self.subdomains = []
        self.reverse_dns = {}
        self.geolocation = {}
        # Phase 2
        self.headers = {}
        self.ssl = {}
        self.technologies = []
        self.waf = {"detected": False, "name": None}
        self.security_headers = []
        self.cookies = []
        self.robots = {}
        self.cms = {}
        # Phase 3
        self.ports = []
        # Phase 4
        self.vulnerabilities = []
        # Risk
        self.risk_score = 0
        self.risk_level = "INFO"

    def compute_risk_score(self):
        score = 0
        kev_bonus = 0
        for v in self.vulnerabilities:
            sev = v.get("severity", "INFO")
            if sev == "CRITICAL":
                score += 25
            elif sev == "HIGH":
                score += 10
            elif sev == "MEDIUM":
                score += 5
            elif sev == "LOW":
                score += 2
            # Extra weight for actively exploited CVEs
            if v.get("cisa_kev"):
                kev_bonus += 15
            elif v.get("exploit_available"):
                kev_bonus += 5
            # High EPSS probability
            if (v.get("epss_score") or 0) > 0.5:
                kev_bonus += 5
        score += min(kev_bonus, 40)
        # Missing security headers
        for sh in self.security_headers:
            if not sh.get("present", False):
                if sh.get("severity") == "HIGH":
                    score += 4
                elif sh.get("severity") == "MEDIUM":
                    score += 2
                else:
                    score += 1
        # No WAF
        if not self.waf.get("detected", False):
            score += 3
        # SSL issues
        if self.ssl.get("expired", False):
            score += 10
        protocols = self.ssl.get("protocols", {})
        if protocols.get("TLSv1.0"):
            score += 5
        if protocols.get("SSLv3"):
            score += 10
        self.risk_score = min(score, 100)
        if self.risk_score >= 75:
            self.risk_level = "CRITICAL"
        elif self.risk_score >= 50:
            self.risk_level = "HIGH"
        elif self.risk_score >= 25:
            self.risk_level = "MEDIUM"
        elif self.risk_score >= 10:
            self.risk_level = "LOW"
        else:
            self.risk_level = "INFO"

    def vuln_summary(self):
        summary = {
            "total": len(self.vulnerabilities),
            "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "by_source": {},
            "cisa_kev_count": 0,
            "exploitable_count": 0,
        }
        for v in self.vulnerabilities:
            sev = v.get("severity", "INFO")
            summary["by_severity"][sev] = summary["by_severity"].get(sev, 0) + 1
            src = v.get("source", "unknown")
            summary["by_source"][src] = summary["by_source"].get(src, 0) + 1
            if v.get("cisa_kev"):
                summary["cisa_kev_count"] += 1
            if v.get("exploit_available"):
                summary["exploitable_count"] += 1
        return summary

    def to_dict(self):
        return {
            "domain": self.domain,
            "timestamp": self.timestamp,
            "scan_duration": round(self.scan_duration, 2),
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "dns": self.dns,
            "whois": self.whois_info,
            "subdomains": self.subdomains,
            "reverse_dns": self.reverse_dns,
            "geolocation": self.geolocation,
            "headers": self.headers,
            "ssl": self.ssl,
            "technologies": self.technologies,
            "waf": self.waf,
            "security_headers": self.security_headers,
            "cookies": self.cookies,
            "robots": self.robots,
            "ports": self.ports,
            "vulnerabilities": self.vulnerabilities,
            "vuln_summary": self.vuln_summary(),
        }


# ============================================================
# PHASE 1: DNS & INFRASTRUCTURE RECONNAISSANCE
# ============================================================

class DNSRecon:
    """Performs DNS enumeration, WHOIS, subdomain discovery, and geolocation."""

    def __init__(self, config, logger, rate_limiter):
        self.config = config
        self.log = logger
        self.rl = rate_limiter
        self.session = requests.Session()
        self.session.headers["User-Agent"] = config.user_agent
        self.session.verify = False
        if config.proxy:
            self.session.proxies = {"http": config.proxy, "https": config.proxy}
        self.timeout = config.timeout

    def run(self, data):
        self._resolve_dns(data)
        self._whois_lookup(data)
        self._enumerate_subdomains(data)
        self._reverse_dns(data)
        self._geolocate(data)
        return data

    def _resolve_dns(self, data):
        self.log.info(f"Resolving DNS records for {data.domain}")
        resolver = dns.resolver.Resolver()
        resolver.timeout = self.timeout
        resolver.lifetime = self.timeout
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]
        for rtype in record_types:
            try:
                answers = resolver.resolve(data.domain, rtype)
                records = []
                for rdata in answers:
                    records.append(str(rdata))
                if records:
                    data.dns[rtype] = records
                    self.log.success(f"{rtype}: {', '.join(records[:3])}" +
                                     (f" (+{len(records)-3} more)" if len(records) > 3 else ""))
            except dns.resolver.NoAnswer:
                self.log.debug(f"No {rtype} records found")
            except dns.resolver.NXDOMAIN:
                self.log.error(f"Domain {data.domain} does not exist (NXDOMAIN)")
                return
            except dns.resolver.NoNameservers:
                self.log.debug(f"No nameservers for {rtype} query")
            except Exception as e:
                self.log.debug(f"DNS {rtype} error: {e}")

    def _whois_lookup(self, data):
        self.log.info(f"Performing WHOIS lookup for {data.domain}")
        if not WHOIS_LIB:
            self.log.warning("python-whois not installed, skipping WHOIS")
            return
        try:
            w = whois.whois(data.domain)
            info = {}
            if w.registrar:
                info["registrar"] = str(w.registrar)
            if w.creation_date:
                cd = w.creation_date
                if isinstance(cd, list):
                    cd = cd[0]
                info["creation_date"] = str(cd)
            if w.expiration_date:
                ed = w.expiration_date
                if isinstance(ed, list):
                    ed = ed[0]
                info["expiration_date"] = str(ed)
            if w.name_servers:
                ns = w.name_servers
                if isinstance(ns, list):
                    info["name_servers"] = ", ".join(ns[:5])
                else:
                    info["name_servers"] = str(ns)
            if w.status:
                st = w.status
                if isinstance(st, list):
                    info["status"] = ", ".join(st[:3])
                else:
                    info["status"] = str(st)
            if w.org:
                info["organization"] = str(w.org)
            if w.country:
                info["country"] = str(w.country)
            data.whois_info = info
            for k, v in info.items():
                self.log.success(f"WHOIS {k}: {v}")
        except Exception as e:
            self.log.warning(f"WHOIS lookup failed: {e}")

    def _enumerate_subdomains(self, data):
        self.log.info(f"Enumerating subdomains (passive) for {data.domain}")
        found = set()
        # crt.sh
        try:
            self.rl.acquire()
            resp = self.session.get(
                f"https://crt.sh/?q=%.{data.domain}&output=json",
                timeout=15
            )
            if resp.status_code == 200:
                for entry in resp.json():
                    name = entry.get("name_value", "")
                    for sub in name.split("\n"):
                        sub = sub.strip().lower()
                        if sub and "*" not in sub and sub.endswith(data.domain):
                            found.add(sub)
                self.log.success(f"crt.sh: found {len(found)} unique entries")
        except Exception as e:
            self.log.debug(f"crt.sh error: {e}")

        # HackerTarget
        try:
            self.rl.acquire()
            resp = self.session.get(
                f"https://api.hackertarget.com/hostsearch/?q={data.domain}",
                timeout=10
            )
            if resp.status_code == 200 and "error" not in resp.text.lower():
                for line in resp.text.strip().split("\n"):
                    parts = line.split(",")
                    if parts:
                        sub = parts[0].strip().lower()
                        if sub and sub.endswith(data.domain):
                            found.add(sub)
        except Exception as e:
            self.log.debug(f"HackerTarget error: {e}")

        # Resolve subdomains to IPs (parallel)
        subs = []
        def resolve_sub(subdomain):
            try:
                ips = socket.gethostbyname(subdomain)
                return {"name": subdomain, "ip": ips}
            except socket.gaierror:
                return {"name": subdomain, "ip": None}

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.config.threads) as pool:
            futures = {pool.submit(resolve_sub, s): s for s in list(found)[:100]}
            for f in concurrent.futures.as_completed(futures):
                try:
                    subs.append(f.result())
                except Exception:
                    pass

        data.subdomains = sorted(subs, key=lambda x: x["name"])
        self.log.success(f"Total subdomains found: {len(data.subdomains)}")

    def _reverse_dns(self, data):
        ips = set()
        for rtype in ["A"]:
            for ip in data.dns.get(rtype, []):
                ips.add(ip)
        for sub in data.subdomains:
            if sub.get("ip"):
                ips.add(sub["ip"])
        if not ips:
            return
        self.log.info(f"Performing reverse DNS on {len(ips)} IPs")
        for ip in list(ips)[:20]:
            try:
                hostname = socket.gethostbyaddr(ip)
                data.reverse_dns[ip] = hostname[0]
                self.log.debug(f"rDNS {ip} -> {hostname[0]}")
            except socket.herror:
                pass
            except Exception:
                pass

    def _geolocate(self, data):
        ips = data.dns.get("A", [])
        if not ips:
            return
        ip = ips[0]
        self.log.info(f"Geolocating primary IP: {ip}")
        try:
            self.rl.acquire()
            resp = self.session.get(f"http://ip-api.com/json/{ip}", timeout=10)
            if resp.status_code == 200:
                geo = resp.json()
                data.geolocation = {
                    "ip": ip,
                    "country": geo.get("country", "N/A"),
                    "region": geo.get("regionName", "N/A"),
                    "city": geo.get("city", "N/A"),
                    "isp": geo.get("isp", "N/A"),
                    "org": geo.get("org", "N/A"),
                    "as": geo.get("as", "N/A"),
                }
                self.log.success(f"Location: {geo.get('city')}, {geo.get('country')} ({geo.get('isp')})")
        except Exception as e:
            self.log.debug(f"Geolocation error: {e}")


# ============================================================
# PHASE 2: WEB TECHNOLOGY FINGERPRINTING
# ============================================================

class TechFingerprinter:
    """Detects web technologies, CMS, frameworks, WAF, SSL, and security headers."""

    def __init__(self, config, logger, rate_limiter):
        self.config = config
        self.log = logger
        self.rl = rate_limiter
        self.session = requests.Session()
        self.session.headers["User-Agent"] = config.user_agent
        self.session.verify = False
        self.session.max_redirects = 5
        if config.proxy:
            self.session.proxies = {"http": config.proxy, "https": config.proxy}
        self.timeout = config.timeout
        self._html = ""
        self._response = None
        self._resp_headers = {}

    def run(self, data):
        self._fetch_page(data)
        self._analyze_headers(data)
        self._analyze_ssl(data)
        self._detect_technologies(data)
        self._detect_waf(data)
        self._check_security_headers(data)
        self._analyze_cookies(data)
        self._analyze_robots(data)
        self._run_whatweb(data)
        return data

    def _fetch_page(self, data):
        self.log.info(f"Fetching {data.domain}")
        for scheme in ["https", "http"]:
            try:
                self.rl.acquire()
                url = f"{scheme}://{data.domain}/"
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
                self._response = resp
                self._html = resp.text
                self._resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                data.headers["url"] = resp.url
                data.headers["status_code"] = resp.status_code
                data.headers["raw"] = dict(resp.headers)
                self.log.success(f"Fetched {resp.url} [{resp.status_code}]")
                return
            except requests.exceptions.SSLError:
                if scheme == "https":
                    self.log.debug(f"SSL error on HTTPS, trying HTTP")
                    continue
            except Exception as e:
                self.log.debug(f"{scheme}://{data.domain} failed: {e}")
        self.log.warning("Could not fetch target page via HTTP or HTTPS")

    def _analyze_headers(self, data):
        if not self._resp_headers:
            return
        self.log.info("Analyzing HTTP response headers")
        interesting = ["server", "x-powered-by", "x-aspnet-version", "x-generator",
                       "x-drupal-cache", "via", "x-varnish", "x-cache", "x-cdn"]
        for h in interesting:
            val = self._resp_headers.get(h)
            if val:
                self.log.success(f"Header {h}: {val}")

    def _analyze_ssl(self, data):
        self.log.info(f"Analyzing SSL/TLS for {data.domain}")
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((data.domain, 443), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=data.domain) as ssock:
                    cert = ssock.getpeercert(binary_form=True)
                    peer = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

            ssl_info = {}
            if peer:
                subject = dict(x[0] for x in peer.get("subject", ()))
                issuer = dict(x[0] for x in peer.get("issuer", ()))
                ssl_info["subject_cn"] = subject.get("commonName", "N/A")
                ssl_info["issuer_cn"] = issuer.get("commonName", "N/A")
                ssl_info["issuer_org"] = issuer.get("organizationName", "N/A")
                ssl_info["not_before"] = peer.get("notBefore", "N/A")
                ssl_info["not_after"] = peer.get("notAfter", "N/A")

                # Check expiry
                try:
                    from datetime import datetime
                    not_after = datetime.strptime(peer["notAfter"], "%b %d %H:%M:%S %Y %Z")
                    days_left = (not_after - datetime.utcnow()).days
                    ssl_info["days_until_expiry"] = days_left
                    ssl_info["expired"] = days_left < 0
                    if days_left < 0:
                        self.log.critical(f"SSL certificate EXPIRED ({abs(days_left)} days ago)")
                    elif days_left < 30:
                        self.log.warning(f"SSL certificate expires in {days_left} days")
                    else:
                        self.log.success(f"SSL certificate valid for {days_left} days")
                except Exception:
                    pass

                # SANs
                sans = []
                for san_type, san_val in peer.get("subjectAltName", ()):
                    sans.append(san_val)
                if sans:
                    ssl_info["subject_alt_names"] = sans[:20]
                    self.log.success(f"SANs: {', '.join(sans[:5])}" +
                                     (f" (+{len(sans)-5} more)" if len(sans) > 5 else ""))

            if cipher:
                ssl_info["cipher_suite"] = cipher[0]
                ssl_info["cipher_bits"] = cipher[2]
            if version:
                ssl_info["negotiated_protocol"] = version

            # Test protocol support
            protocols = {}
            test_protocols = {
                "TLSv1.0": ssl.TLSVersion.TLSv1 if hasattr(ssl, "TLSVersion") else None,
                "TLSv1.1": ssl.TLSVersion.TLSv1_1 if hasattr(ssl, "TLSVersion") else None,
                "TLSv1.2": ssl.TLSVersion.TLSv1_2 if hasattr(ssl, "TLSVersion") else None,
                "TLSv1.3": ssl.TLSVersion.TLSv1_3 if hasattr(ssl, "TLSVersion") else None,
            }
            for proto_name, proto_ver in test_protocols.items():
                if proto_ver is None:
                    continue
                try:
                    test_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    test_ctx.check_hostname = False
                    test_ctx.verify_mode = ssl.CERT_NONE
                    test_ctx.minimum_version = proto_ver
                    test_ctx.maximum_version = proto_ver
                    with socket.create_connection((data.domain, 443), timeout=5) as ts:
                        with test_ctx.wrap_socket(ts, server_hostname=data.domain) as tss:
                            protocols[proto_name] = True
                except Exception:
                    protocols[proto_name] = False

            ssl_info["protocols"] = protocols
            data.ssl = ssl_info

            for p, supported in protocols.items():
                if supported:
                    if p in ("TLSv1.0", "TLSv1.1"):
                        self.log.warning(f"Deprecated protocol {p} is SUPPORTED")
                    else:
                        self.log.success(f"Protocol {p}: supported")
                else:
                    self.log.debug(f"Protocol {p}: not supported")

            self.log.success(f"Issuer: {ssl_info.get('issuer_org', 'N/A')}")
        except ConnectionRefusedError:
            self.log.debug("Port 443 closed, skipping SSL analysis")
        except socket.timeout:
            self.log.debug("SSL connection timed out")
        except Exception as e:
            self.log.debug(f"SSL analysis error: {e}")

    def _detect_technologies(self, data):
        self.log.info("Detecting technologies")
        detected = []

        # Header-based detection
        for category, techs in TECHNOLOGY_SIGNATURES.items():
            for tech_name, sigs in techs.items():
                confidence = "Low"
                version = None
                found = False

                # Check headers
                header_sigs = sigs.get("headers", {})
                for header_name, pattern in header_sigs.items():
                    val = self._resp_headers.get(header_name.lower(), "")
                    if val:
                        m = re.search(pattern, val, re.I)
                        if m:
                            found = True
                            confidence = "High"
                            if m.groups():
                                version = m.group(1)

                # Check HTML patterns
                html_sigs = sigs.get("html", [])
                for pattern in html_sigs:
                    m = re.search(pattern, self._html, re.I)
                    if m:
                        found = True
                        if confidence != "High":
                            confidence = "Medium"
                        if m.groups() and not version:
                            version = m.group(1)

                # Check cookies
                cookie_sigs = sigs.get("cookies", [])
                if self._response:
                    cookie_str = "; ".join(
                        f"{c.name}={c.value}" for c in self._response.cookies
                    )
                    raw_set_cookie = self._resp_headers.get("set-cookie", "")
                    all_cookies = cookie_str + " " + raw_set_cookie
                    for cpat in cookie_sigs:
                        if cpat.lower() in all_cookies.lower():
                            found = True
                            if confidence == "Low":
                                confidence = "Medium"

                if found:
                    detected.append({
                        "name": tech_name,
                        "version": version,
                        "category": category,
                        "confidence": confidence,
                    })
                    ver_str = f" v{version}" if version else ""
                    self.log.success(f"Detected: {tech_name}{ver_str} [{category}] (confidence: {confidence})")

        # Probe specific CMS paths
        cms_probes = {
            "WordPress": ["/wp-login.php", "/wp-json/wp/v2/"],
            "Joomla": ["/administrator/"],
            "Drupal": ["/core/misc/drupal.js", "/user/login"],
        }
        already = {t["name"] for t in detected}
        for cms_name, paths in cms_probes.items():
            if cms_name in already:
                continue
            for path in paths:
                try:
                    self.rl.acquire()
                    url = f"https://{data.domain}{path}"
                    resp = self.session.get(url, timeout=8, allow_redirects=True)
                    if resp.status_code in (200, 301, 302, 403):
                        if cms_name == "WordPress" and "wp-" in resp.text.lower():
                            detected.append({"name": cms_name, "version": None,
                                             "category": "cms", "confidence": "Medium"})
                            self.log.success(f"Detected: {cms_name} [cms] via path probe")
                            already.add(cms_name)
                            break
                        elif cms_name == "Joomla" and resp.status_code in (200, 302):
                            detected.append({"name": cms_name, "version": None,
                                             "category": "cms", "confidence": "Low"})
                            self.log.success(f"Detected: {cms_name} [cms] via path probe")
                            already.add(cms_name)
                            break
                        elif cms_name == "Drupal" and "drupal" in resp.text.lower():
                            detected.append({"name": cms_name, "version": None,
                                             "category": "cms", "confidence": "Medium"})
                            self.log.success(f"Detected: {cms_name} [cms] via path probe")
                            already.add(cms_name)
                            break
                except Exception:
                    pass

        data.technologies = detected

    def _detect_waf(self, data):
        self.log.info("Detecting WAF/CDN")
        for waf_name, sigs in WAF_SIGNATURES.items():
            header_sigs = sigs.get("headers", {})
            for h_name, pattern in header_sigs.items():
                val = self._resp_headers.get(h_name.lower(), "")
                if val and re.search(pattern, val, re.I):
                    data.waf = {"detected": True, "name": waf_name, "confidence": "High"}
                    self.log.success(f"WAF detected: {waf_name} (via header {h_name})")
                    return

        # Check CNAME chain for CDN/WAF
        cname_sigs = {name: sig.get("cname") for name, sig in WAF_SIGNATURES.items() if sig.get("cname")}
        for rtype in ["CNAME"]:
            for record in data.dns.get(rtype, []):
                for waf_name, pattern in cname_sigs.items():
                    if re.search(pattern, record, re.I):
                        data.waf = {"detected": True, "name": waf_name, "confidence": "Medium"}
                        self.log.success(f"WAF/CDN detected: {waf_name} (via CNAME)")
                        return

        self.log.info("No WAF detected")

    def _check_security_headers(self, data):
        self.log.info("Checking security headers")
        for check in SECURITY_HEADERS_CHECK:
            name = check["name"]
            val = self._resp_headers.get(name.lower())
            entry = {
                "name": name,
                "present": val is not None,
                "value": val if val else None,
                "severity": check["severity"] if not val else "INFO",
                "description": check["desc"] if not val else "Header present",
            }
            data.security_headers.append(entry)
            if val:
                self.log.success(f"{name}: {val[:80]}")
            else:
                self.log.vuln(check["severity"], f"Missing: {name} - {check['desc']}")

    def _analyze_cookies(self, data):
        if not self._response:
            return
        self.log.info("Analyzing cookies")
        raw = self._resp_headers.get("set-cookie", "")
        if not raw and not self._response.cookies:
            self.log.debug("No cookies found")
            return
        for cookie in self._response.cookies:
            c_info = {
                "name": cookie.name,
                "domain": cookie.domain,
                "path": cookie.path,
                "secure": cookie.secure,
                "httponly": bool(cookie._rest.get("HttpOnly", cookie._rest.get("httponly", False))),
                "samesite": cookie._rest.get("SameSite", cookie._rest.get("samesite", "Not Set")),
            }
            data.cookies.append(c_info)
            flags = []
            if not cookie.secure:
                flags.append("Missing Secure")
            if not c_info["httponly"]:
                flags.append("Missing HttpOnly")
            if flags:
                self.log.warning(f"Cookie '{cookie.name}': {', '.join(flags)}")
            else:
                self.log.success(f"Cookie '{cookie.name}': properly secured")

    def _analyze_robots(self, data):
        self.log.info("Checking robots.txt and sitemap.xml")
        for path, key in [("/robots.txt", "robots"), ("/sitemap.xml", "sitemap")]:
            try:
                self.rl.acquire()
                url = f"https://{data.domain}{path}"
                resp = self.session.get(url, timeout=8)
                if resp.status_code == 200 and len(resp.text) > 10:
                    if key == "robots":
                        lines = resp.text.strip().split("\n")
                        disallowed = [l.split(":", 1)[1].strip() for l in lines
                                      if l.lower().startswith("disallow") and ":" in l]
                        interesting = [d for d in disallowed if any(
                            kw in d.lower() for kw in ["admin", "backup", "config", "private",
                                                        "secret", "api", "internal", "debug",
                                                        "test", "staging", "dev", "tmp", "log"]
                        )]
                        data.robots["disallowed_paths"] = disallowed[:30]
                        data.robots["interesting_paths"] = interesting
                        self.log.success(f"robots.txt: {len(disallowed)} disallowed paths")
                        if interesting:
                            self.log.warning(f"Interesting paths: {', '.join(interesting[:5])}")
                    else:
                        data.robots["sitemap_found"] = True
                        self.log.success("sitemap.xml found")
                else:
                    self.log.debug(f"{path} not found or empty")
            except Exception as e:
                self.log.debug(f"Error fetching {path}: {e}")

    def _run_whatweb(self, data):
        if not ToolRunner.available("whatweb"):
            self.log.debug("whatweb not available, skipping")
            return
        self.log.info("Running whatweb for additional fingerprinting")
        try:
            stdout, stderr, rc = ToolRunner.run(
                ["whatweb", "--color=never", "-q", f"https://{data.domain}"],
                timeout=30
            )
            if stdout.strip():
                self.log.success(f"whatweb: {stdout.strip()[:200]}")
                data.headers["whatweb"] = stdout.strip()
        except Exception as e:
            self.log.debug(f"whatweb error: {e}")


# ============================================================
# PHASE 3: PORT SCANNING & SERVICE DETECTION
# ============================================================

class PortScanner:
    """Scans ports using nmap (preferred) or socket fallback."""

    COMMON_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
        993, 995, 1433, 1521, 1723, 2049, 3306, 3389, 5432, 5900,
        5985, 6379, 8080, 8443, 8888, 9200, 9443, 11211, 27017,
    ]

    def __init__(self, config, logger):
        self.config = config
        self.log = logger
        self.timeout = config.timeout

    def run(self, data):
        target_ip = data.dns.get("A", [None])
        target = target_ip[0] if target_ip else data.domain

        if NMAP_LIB and ToolRunner.available("nmap"):
            self._nmap_scan(data, target)
        else:
            self.log.warning("nmap not available, using socket-based port scan")
            self._socket_scan(data, target)
        return data

    def _nmap_scan(self, data, target):
        self.log.info(f"Running nmap scan on {target}")
        try:
            nm = nmap.PortScanner()
            port_mode = self.config.port_mode
            if port_mode == "quick":
                args = "-sV --top-ports 100 -T4"
            elif port_mode == "full":
                args = "-sV -p- -T4"
            else:
                args = "-sV --top-ports 1000 -T4"

            # Use TCP connect if not root
            if os.geteuid() != 0:
                args = "-sT " + args
                self.log.warning("Not running as root, using TCP connect scan (-sT)")

            self.log.info(f"nmap args: {args}")
            nm.scan(target, arguments=args)

            for host in nm.all_hosts():
                for proto in nm[host].all_protocols():
                    ports = nm[host][proto].keys()
                    for port in sorted(ports):
                        info = nm[host][proto][port]
                        if info["state"] == "open":
                            port_data = {
                                "port": port,
                                "protocol": proto,
                                "state": info["state"],
                                "service": info.get("name", "unknown"),
                                "version": f"{info.get('product', '')} {info.get('version', '')}".strip(),
                                "banner": info.get("extrainfo", ""),
                            }
                            data.ports.append(port_data)
                            self.log.success(
                                f"Port {port}/{proto} OPEN - {port_data['service']} "
                                f"{port_data['version']}"
                            )
            self.log.success(f"nmap scan complete: {len(data.ports)} open ports found")
        except nmap.PortScannerError as e:
            self.log.error(f"nmap error: {e}")
            self.log.info("Falling back to socket scan")
            self._socket_scan(data, target)
        except Exception as e:
            self.log.error(f"nmap scan failed: {e}")
            self._socket_scan(data, target)

    def _socket_scan(self, data, target):
        self.log.info(f"Socket scanning {len(self.COMMON_PORTS)} common ports on {target}")
        open_ports = []
        lock = threading.Lock()

        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                result = sock.connect_ex((target, port))
                if result == 0:
                    banner = self._grab_banner(target, port)
                    service = HIGH_RISK_PORTS.get(port, (f"port-{port}",))[0] if port in HIGH_RISK_PORTS else f"port-{port}"
                    with lock:
                        open_ports.append({
                            "port": port,
                            "protocol": "tcp",
                            "state": "open",
                            "service": service,
                            "version": "",
                            "banner": banner,
                        })
                sock.close()
            except Exception:
                pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.config.threads) as pool:
            pool.map(scan_port, self.COMMON_PORTS)

        data.ports = sorted(open_ports, key=lambda x: x["port"])
        for p in data.ports:
            self.log.success(f"Port {p['port']}/tcp OPEN - {p['service']}")
        self.log.success(f"Socket scan complete: {len(data.ports)} open ports found")

    def _grab_banner(self, target, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((target, port))
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            sock.close()
            return banner[:200]
        except Exception:
            return ""


# ============================================================
# PHASE 4: VULNERABILITY ASSESSMENT
# ============================================================

class VulnChecker:
    """Checks detected technologies against multiple CVE databases and assesses security posture."""

    NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    VULNERS_API = "https://vulners.com/api/v3/burp/software/"
    OSV_API = "https://api.osv.dev/v1/query"
    CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    EPSS_API = "https://api.first.org/data/v1/epss"

    def __init__(self, config, logger, rate_limiter):
        self.config = config
        self.log = logger
        self.rl = rate_limiter
        self.session = requests.Session()
        self.session.headers["User-Agent"] = config.user_agent
        self.session.verify = False
        if config.proxy:
            self.session.proxies = {"http": config.proxy, "https": config.proxy}
        self.timeout = config.timeout
        self._checked_products = set()
        self._vuln_lock = threading.Lock()
        nvd_key = getattr(config, "nvd_api_key", None)
        self._nvd_rl = NVDRateLimiter(has_api_key=bool(nvd_key))
        self._cache = CVECache()
        self._cve_sources = getattr(config, "cve_sources", ["builtin", "nvd"])
        self._cve_depth = getattr(config, "cve_depth", "standard")
        self._min_severity = getattr(config, "cve_severity", "LOW")
        # Load external CVE database if configured
        self._external_db = {}
        self._load_external_db()

    def _load_external_db(self):
        """Load external CVE database JSON file if available."""
        db_path = getattr(self.config, "cve_db", None)
        if not db_path:
            default_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cve_database.json")
            if os.path.exists(default_path):
                db_path = default_path
        if not db_path or not os.path.exists(db_path):
            return
        try:
            with open(db_path, "r") as f:
                data = json.load(f)
            self._external_db = data.get("vulnerabilities", {})
            total = sum(len(v) for v in self._external_db.values())
            self.log.info(f"Loaded external CVE database: {total} entries from {db_path}")
        except Exception as e:
            self.log.warning(f"Failed to load external CVE DB: {e}")

    # ---- Helpers ----

    def _make_vuln_entry(self, cve_id, cvss_score, severity, description,
                         affected_component, source, references=None,
                         fixed_version=None, exploit_available=False,
                         cisa_kev=False, remediation=None):
        """Construct a standardized vulnerability entry dict."""
        return {
            "cve_id": cve_id,
            "cvss_score": cvss_score,
            "severity": severity,
            "description": description,
            "affected_component": affected_component,
            "source": source,
            "references": references or [],
            "epss_score": None,
            "exploit_available": exploit_available,
            "cisa_kev": cisa_kev,
            "fixed_version": fixed_version,
            "remediation": remediation,
        }

    def _meets_severity(self, severity):
        return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(self._min_severity, 0)

    def _add_vuln(self, data, entry):
        """Thread-safe deduplication and append."""
        if not self._meets_severity(entry["severity"]):
            return
        with self._vuln_lock:
            cve_id = entry["cve_id"]
            if cve_id and cve_id != "N/A":
                if any(v["cve_id"] == cve_id for v in data.vulnerabilities):
                    return
            data.vulnerabilities.append(entry)

    def _parse_version(self, version_str):
        """Parse version string into comparable tuple of ints."""
        if not version_str:
            return ()
        v = version_str.strip().lstrip("v")
        parts = re.findall(r'\d+', v)
        return tuple(int(p) for p in parts)

    def _version_in_range(self, detected, affected_from=None, affected_to=None):
        """Check if detected version falls within affected range.
        If only affected_to: detected <= affected_to (backward compat with max_ver).
        If both: affected_from <= detected <= affected_to.
        """
        if not detected:
            return False
        try:
            d = self._parse_version(detected)
            if not d:
                return False
            if affected_to:
                t = self._parse_version(affected_to)
                if not t:
                    return False
                # Pad to same length
                maxlen = max(len(d), len(t))
                d_padded = d + (0,) * (maxlen - len(d))
                t_padded = t + (0,) * (maxlen - len(t))
                if d_padded > t_padded:
                    return False
            if affected_from:
                f = self._parse_version(affected_from)
                if f:
                    maxlen = max(len(d), len(f))
                    d_padded = d + (0,) * (maxlen - len(d))
                    f_padded = f + (0,) * (maxlen - len(f))
                    if d_padded < f_padded:
                        return False
            return True
        except Exception:
            return False

    def _extract_cvss(self, metrics):
        """Extract CVSS score and severity from NVD metrics."""
        return VulnChecker._extract_cvss_static(metrics)

    @staticmethod
    def _extract_cvss_static(metrics):
        """Extract CVSS score and severity from NVD metrics (static version)."""
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            data = metrics.get(key, [])
            if data:
                cvss_data = data[0].get("cvssData", {})
                score = cvss_data.get("baseScore", 0)
                sev = cvss_data.get("baseSeverity", "")
                if sev:
                    return score, sev.upper()
                if score >= 9:
                    return score, "CRITICAL"
                elif score >= 7:
                    return score, "HIGH"
                elif score >= 4:
                    return score, "MEDIUM"
                else:
                    return score, "LOW"
        return 0.0, "INFO"

    # ---- Orchestration ----

    def run(self, data):
        sources = self._cve_sources

        if "builtin" in sources:
            self._check_known_vulns(data)
        if "nvd" in sources:
            self._check_nvd(data)
        if "osv" in sources:
            self._check_osv(data)
        if "vulners" in sources:
            self._check_vulners(data)
        if "cvemap" in sources:
            self._check_cvemap(data)

        # Always run infrastructure checks
        self._check_ssl_vulns(data)
        self._check_missing_headers(data)
        self._check_risky_ports(data)

        # Enrichment passes (on all discovered CVEs)
        self._enrich_cisa_kev(data)
        self._enrich_epss(data)

        data.compute_risk_score()
        return data

    # ---- Built-in DB ----

    def _check_known_vulns(self, data):
        self.log.info("Checking built-in vulnerability database")
        before = len(data.vulnerabilities)

        all_dbs = dict(KNOWN_VULNS_DB)
        for key, entries in self._external_db.items():
            if key in all_dbs:
                existing_cves = {e["cve"] for e in all_dbs[key]}
                all_dbs[key] = list(all_dbs[key]) + [e for e in entries if e.get("cve") not in existing_cves]
            else:
                all_dbs[key] = entries

        for tech in data.technologies:
            name = tech["name"].lower()
            version = tech.get("version")
            if not version:
                continue
            db_key = TECH_NAME_TO_DB_KEY.get(name)
            if not db_key:
                for key in all_dbs:
                    if key in name:
                        db_key = key
                        break
            if not db_key or db_key not in all_dbs:
                continue

            for vuln in all_dbs[db_key]:
                affected_to = vuln.get("affected_to") or vuln.get("max_ver")
                affected_from = vuln.get("affected_from")
                if self._version_in_range(version, affected_from, affected_to):
                    fixed = vuln.get("fixed_version")
                    remediation = f"Upgrade to {fixed}" if fixed else None
                    entry = self._make_vuln_entry(
                        cve_id=vuln["cve"], cvss_score=vuln["cvss"],
                        severity=vuln["severity"], description=vuln["desc"],
                        affected_component=f"{tech['name']} {version}",
                        source="built-in-db",
                        references=[f"https://nvd.nist.gov/vuln/detail/{vuln['cve']}"],
                        fixed_version=fixed,
                        exploit_available=vuln.get("exploit_available", False),
                        cisa_kev=vuln.get("cisa_kev", False),
                        remediation=remediation,
                    )
                    self._add_vuln(data, entry)
                    self.log.vuln(vuln["severity"],
                                  f"{vuln['cve']} - {tech['name']} {version}: {vuln['desc']} (CVSS: {vuln['cvss']})")

        found = len(data.vulnerabilities) - before
        if found:
            self.log.success(f"Built-in DB: {found} vulnerabilities matched")
        else:
            self.log.info("Built-in DB: no known vulnerabilities matched")

    # ---- NVD API ----

    def _nvd_request(self, params, max_retries=3):
        """NVD request with rate limiting and exponential backoff retries."""
        for attempt in range(max_retries):
            try:
                self._nvd_rl.wait()
                headers = {}
                nvd_key = getattr(self.config, "nvd_api_key", None)
                if nvd_key:
                    headers["apiKey"] = nvd_key
                resp = self.session.get(self.NVD_API, params=params, headers=headers, timeout=20)
                if resp.status_code == 200:
                    return resp.json()
                elif resp.status_code == 403:
                    wait = 2 ** attempt * 10
                    self.log.warning(f"NVD rate limited, waiting {wait}s (attempt {attempt + 1})")
                    time.sleep(wait)
                elif resp.status_code == 503:
                    time.sleep(2 ** attempt * 5)
                else:
                    self.log.debug(f"NVD returned status {resp.status_code}")
                    return None
            except requests.exceptions.Timeout:
                continue
            except Exception as e:
                self.log.debug(f"NVD request error: {e}")
                return None
        return None

    def _check_nvd(self, data):
        self.log.info("Querying NIST NVD for CVEs (this may take a moment)")
        max_results = {"quick": 10, "standard": 20, "thorough": 100}.get(self._cve_depth, 20)
        page_size = min(20, max_results)

        for tech in data.technologies:
            name = tech["name"].lower()
            version = tech.get("version")
            if not version:
                continue
            product_key = f"{name}:{version}"
            if product_key in self._checked_products:
                continue
            self._checked_products.add(product_key)

            cache_key = f"nvd:{product_key}"
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._process_nvd_results(cached, tech, data)
                continue

            cpe_base = None
            for key, cpe in CPE_MAPPINGS.items():
                if key in name:
                    cpe_base = cpe
                    break

            all_vulns = []
            start_index = 0
            while start_index < max_results:
                params = {"resultsPerPage": page_size, "startIndex": start_index}
                if cpe_base:
                    params["cpeName"] = f"{cpe_base}:{version}:*:*:*:*:*:*:*"
                else:
                    params["keywordSearch"] = f"{tech['name']} {version}"
                    params["keywordExactMatch"] = ""

                result = self._nvd_request(params)
                if not result:
                    break
                vulns = result.get("vulnerabilities", [])
                all_vulns.extend(vulns)
                total = result.get("totalResults", 0)
                start_index += page_size
                if start_index >= total or not vulns:
                    break

            if all_vulns:
                self._cache.set(cache_key, all_vulns)
            self._process_nvd_results(all_vulns, tech, data)

    def _process_nvd_results(self, vulns, tech, data):
        added = 0
        for v in vulns:
            cve_data = v.get("cve", {})
            cve_id = cve_data.get("id", "N/A")
            desc_list = cve_data.get("descriptions", [])
            desc = next((d["value"] for d in desc_list if d["lang"] == "en"), "No description")
            metrics = cve_data.get("metrics", {})
            cvss_score, severity = self._extract_cvss(metrics)
            refs = [r.get("url", "") for r in cve_data.get("references", [])[:3]]

            entry = self._make_vuln_entry(
                cve_id=cve_id, cvss_score=cvss_score, severity=severity,
                description=desc[:300],
                affected_component=f"{tech['name']} {tech.get('version', '')}",
                source="nvd", references=refs,
            )
            self._add_vuln(data, entry)
            added += 1

        if added:
            self.log.success(f"NVD: {added} CVEs found for {tech['name']} {tech.get('version', '')}")

    # ---- OSV.dev API ----

    def _check_osv(self, data):
        self.log.info("Querying OSV.dev for open-source vulnerabilities")
        for tech in data.technologies:
            name = tech["name"].lower()
            version = tech.get("version")
            if not version:
                continue
            eco_info = OSV_ECOSYSTEM_MAP.get(name)
            if not eco_info:
                continue
            ecosystem, pkg_name = eco_info

            cache_key = f"osv:{pkg_name}:{version}"
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._process_osv_results(cached, tech, data)
                continue

            try:
                self.rl.acquire()
                payload = {"package": {"name": pkg_name, "ecosystem": ecosystem}, "version": version}
                resp = self.session.post(self.OSV_API, json=payload, timeout=15)
                if resp.status_code == 200:
                    result = resp.json()
                    vulns = result.get("vulns", [])
                    if vulns:
                        self._cache.set(cache_key, vulns)
                    self._process_osv_results(vulns, tech, data)
                else:
                    self.log.debug(f"OSV returned status {resp.status_code} for {pkg_name}")
            except Exception as e:
                self.log.debug(f"OSV error for {pkg_name}: {e}")

    def _process_osv_results(self, vulns, tech, data):
        added = 0
        for v in vulns:
            osv_id = v.get("id", "N/A")
            aliases = v.get("aliases", [])
            cve_id = next((a for a in aliases if a.startswith("CVE-")), osv_id)
            summary = v.get("summary", v.get("details", "No description"))[:300]
            severity_data = v.get("severity", [])
            cvss_score = 0.0
            severity = "MEDIUM"
            for s in severity_data:
                if s.get("type") == "CVSS_V3":
                    score_str = s.get("score", "")
                    try:
                        parts = score_str.split("/")
                        for part in parts:
                            try:
                                cvss_score = float(part)
                                break
                            except ValueError:
                                continue
                    except Exception:
                        pass
            if cvss_score >= 9:
                severity = "CRITICAL"
            elif cvss_score >= 7:
                severity = "HIGH"
            elif cvss_score >= 4:
                severity = "MEDIUM"
            elif cvss_score > 0:
                severity = "LOW"

            refs = [r.get("url", "") for r in v.get("references", [])[:3]]
            fixed_ver = None
            for affected in v.get("affected", []):
                for rng in affected.get("ranges", []):
                    for evt in rng.get("events", []):
                        if "fixed" in evt:
                            fixed_ver = evt["fixed"]

            entry = self._make_vuln_entry(
                cve_id=cve_id, cvss_score=cvss_score, severity=severity,
                description=summary,
                affected_component=f"{tech['name']} {tech.get('version', '')}",
                source="osv", references=refs,
                fixed_version=fixed_ver,
                remediation=f"Upgrade to {fixed_ver}" if fixed_ver else None,
            )
            self._add_vuln(data, entry)
            added += 1

        if added:
            self.log.success(f"OSV: {added} vulnerabilities found for {tech['name']}")

    # ---- Vulners API ----

    def _check_vulners(self, data):
        self.log.info("Querying Vulners.com for vulnerability data")
        for tech in data.technologies:
            name = tech["name"].lower()
            version = tech.get("version")
            if not version:
                continue

            cache_key = f"vulners:{name}:{version}"
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._process_vulners_results(cached, tech, data)
                continue

            try:
                self.rl.acquire()
                params = {"software": tech["name"], "version": version, "type": "software"}
                resp = self.session.get(self.VULNERS_API, params=params, timeout=15)
                if resp.status_code == 200:
                    result = resp.json()
                    if result.get("result") == "OK":
                        vulns = result.get("data", {}).get("search", [])
                        if vulns:
                            self._cache.set(cache_key, vulns)
                        self._process_vulners_results(vulns, tech, data)
                else:
                    self.log.debug(f"Vulners returned status {resp.status_code}")
            except Exception as e:
                self.log.debug(f"Vulners error for {name}: {e}")

    def _process_vulners_results(self, vulns, tech, data):
        added = 0
        for v in vulns[:15]:
            src = v.get("_source", v) if isinstance(v, dict) else {}
            vuln_id = src.get("id", "N/A")
            cve_list = src.get("cvelist", [])
            cve_id = cve_list[0] if cve_list else vuln_id
            cvss_score = src.get("cvss", {}).get("score", 0) if isinstance(src.get("cvss"), dict) else src.get("cvss", 0) or 0
            try:
                cvss_score = float(cvss_score)
            except (ValueError, TypeError):
                cvss_score = 0.0
            if cvss_score >= 9:
                severity = "CRITICAL"
            elif cvss_score >= 7:
                severity = "HIGH"
            elif cvss_score >= 4:
                severity = "MEDIUM"
            else:
                severity = "LOW"
            desc = src.get("description", src.get("title", "No description"))[:300]
            refs = [src.get("href", "")] if src.get("href") else []

            entry = self._make_vuln_entry(
                cve_id=cve_id, cvss_score=cvss_score, severity=severity,
                description=desc,
                affected_component=f"{tech['name']} {tech.get('version', '')}",
                source="vulners", references=refs,
            )
            self._add_vuln(data, entry)
            added += 1

        if added:
            self.log.success(f"Vulners: {added} vulnerabilities found for {tech['name']}")

    # ---- cvemap / vulnx (ProjectDiscovery) ----

    def _check_cvemap(self, data):
        """Query CVEs using ProjectDiscovery's cvemap/vulnx CLI tool."""
        # Detect available binary: prefer vulnx (v2) over cvemap (v1)
        cvemap_bin = None
        for name in ("vulnx", "cvemap"):
            if ToolRunner.available(name):
                cvemap_bin = name
                break
        if not cvemap_bin:
            self.log.warning("cvemap/vulnx not found, skipping (install: go install github.com/projectdiscovery/cvemap/cmd/cvemap@latest)")
            return

        self.log.info(f"Querying CVEs via {cvemap_bin} (ProjectDiscovery)")
        depth_limit = {"quick": 10, "standard": 25, "thorough": 50}.get(self._cve_depth, 25)

        for tech in data.technologies:
            name = tech["name"]
            version = tech.get("version")
            product_lower = name.lower()

            cache_key = f"cvemap:{product_lower}:{version or 'noversion'}"
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._process_cvemap_results(cached, tech, data)
                continue

            cmd = [cvemap_bin, "-product", product_lower, "-json", "-l", str(depth_limit), "-silent"]

            # Add severity filter if set above LOW
            if SEVERITY_ORDER.get(self._min_severity, 0) >= 2:
                severity_map = {"MEDIUM": "medium,high,critical", "HIGH": "high,critical", "CRITICAL": "critical"}
                sev_filter = severity_map.get(self._min_severity)
                if sev_filter:
                    cmd.extend(["-severity", sev_filter])

            try:
                stdout, stderr, rc = ToolRunner.run(cmd, timeout=30)
                if rc != 0:
                    self.log.debug(f"{cvemap_bin} returned exit code {rc}: {stderr[:200]}")
                    continue

                results = []
                for line in stdout.strip().split("\n"):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                        results.append(entry)
                    except json.JSONDecodeError:
                        continue

                if results:
                    self._cache.set(cache_key, results)
                self._process_cvemap_results(results, tech, data)

            except Exception as e:
                self.log.debug(f"{cvemap_bin} error for {name}: {e}")

    def _process_cvemap_results(self, results, tech, data):
        added = 0
        for entry in results:
            cve_id = entry.get("cve_id") or entry.get("cve-id") or entry.get("id", "N/A")
            if not cve_id or not cve_id.startswith("CVE-"):
                continue

            cvss_score = 0.0
            cvss_metrics = entry.get("cvss_metrics", {})
            if isinstance(cvss_metrics, dict):
                for ver_key in ("cvss31", "cvss30", "cvss20"):
                    if ver_key in cvss_metrics:
                        cvss_score = cvss_metrics[ver_key].get("score", 0)
                        break
            if not cvss_score:
                cvss_score = entry.get("cvss_score", 0) or entry.get("cvss", 0) or 0
            try:
                cvss_score = float(cvss_score)
            except (ValueError, TypeError):
                cvss_score = 0.0

            severity = entry.get("severity", "").upper()
            if not severity or severity not in SEVERITY_ORDER:
                if cvss_score >= 9:
                    severity = "CRITICAL"
                elif cvss_score >= 7:
                    severity = "HIGH"
                elif cvss_score >= 4:
                    severity = "MEDIUM"
                elif cvss_score > 0:
                    severity = "LOW"
                else:
                    severity = "INFO"

            desc = entry.get("cve_description", entry.get("description", ""))[:300]
            epss = entry.get("epss", {})
            epss_score = None
            if isinstance(epss, dict):
                epss_score = epss.get("score") or epss.get("epss_score")
            elif isinstance(epss, (int, float)):
                epss_score = float(epss)

            is_kev = bool(entry.get("is_exploited") or entry.get("kev") or entry.get("is_kev"))
            has_poc = bool(entry.get("poc") or entry.get("is_poc"))
            has_template = bool(entry.get("is_template") or entry.get("template"))

            refs = []
            if entry.get("reference") and isinstance(entry["reference"], list):
                refs = entry["reference"][:3]
            elif entry.get("references") and isinstance(entry["references"], list):
                refs = entry["references"][:3]
            refs.append(f"https://nvd.nist.gov/vuln/detail/{cve_id}")

            vuln_entry = self._make_vuln_entry(
                cve_id=cve_id, cvss_score=cvss_score, severity=severity,
                description=desc,
                affected_component=f"{tech['name']} {tech.get('version', '')}".strip(),
                source="cvemap",
                references=refs,
                exploit_available=has_poc or is_kev,
                cisa_kev=is_kev,
            )
            if epss_score is not None:
                try:
                    vuln_entry["epss_score"] = float(epss_score)
                except (ValueError, TypeError):
                    pass

            # Append nuclei template note if available
            if has_template:
                vuln_entry["remediation"] = vuln_entry.get("remediation") or "Nuclei template available for automated detection"

            self._add_vuln(data, vuln_entry)
            added += 1

        if added:
            self.log.success(f"cvemap: {added} CVEs found for {tech['name']}")

    # ---- Enrichment: CISA KEV ----

    def _enrich_cisa_kev(self, data):
        if not data.vulnerabilities:
            return
        self.log.info("Checking CISA Known Exploited Vulnerabilities catalog")
        cache_key = "cisa_kev_catalog"
        kev_ids = self._cache.get(cache_key)
        if kev_ids is None:
            try:
                self.rl.acquire()
                resp = self.session.get(self.CISA_KEV_URL, timeout=15)
                if resp.status_code == 200:
                    catalog = resp.json()
                    kev_ids = [v.get("cveID") for v in catalog.get("vulnerabilities", [])]
                    self._cache.set(cache_key, kev_ids)
                else:
                    self.log.debug(f"CISA KEV returned status {resp.status_code}")
                    return
            except Exception as e:
                self.log.debug(f"CISA KEV error: {e}")
                return

        kev_set = set(kev_ids)
        enriched = 0
        for v in data.vulnerabilities:
            if v.get("cve_id") in kev_set and not v.get("cisa_kev"):
                v["cisa_kev"] = True
                v["exploit_available"] = True
                enriched += 1
        if enriched:
            self.log.warning(f"CISA KEV: {enriched} CVEs are actively exploited in the wild")

    # ---- Enrichment: EPSS ----

    def _enrich_epss(self, data):
        cve_ids = [v["cve_id"] for v in data.vulnerabilities
                   if v.get("cve_id") and v["cve_id"].startswith("CVE-")]
        if not cve_ids:
            return
        self.log.info("Fetching EPSS exploit probability scores")

        # Batch in groups of 100
        for i in range(0, len(cve_ids), 100):
            batch = cve_ids[i:i + 100]
            cache_key = f"epss:{hashlib.md5(','.join(sorted(batch)).encode()).hexdigest()}"
            cached = self._cache.get(cache_key)
            if cached is not None:
                epss_map = cached
            else:
                try:
                    self.rl.acquire()
                    params = {"cve": ",".join(batch)}
                    resp = self.session.get(self.EPSS_API, params=params, timeout=15)
                    if resp.status_code == 200:
                        result = resp.json()
                        epss_map = {}
                        for entry in result.get("data", []):
                            epss_map[entry.get("cve")] = {
                                "score": float(entry.get("epss", 0)),
                                "percentile": float(entry.get("percentile", 0)),
                            }
                        self._cache.set(cache_key, epss_map)
                    else:
                        continue
                except Exception as e:
                    self.log.debug(f"EPSS error: {e}")
                    continue

            enriched = 0
            for v in data.vulnerabilities:
                cve = v.get("cve_id")
                if cve in epss_map:
                    v["epss_score"] = epss_map[cve]["score"]
                    enriched += 1
            if enriched:
                self.log.info(f"EPSS: enriched {enriched} CVEs with exploit probability scores")

    # ---- Infrastructure checks (SSL, headers, ports) ----

    def _check_ssl_vulns(self, data):
        if not data.ssl:
            return
        self.log.info("Checking SSL/TLS vulnerabilities")
        protocols = data.ssl.get("protocols", {})

        checks = [
            (protocols.get("TLSv1.0"), "CVE-2011-3389", 5.0, "MEDIUM",
             "TLSv1.0 supported - vulnerable to BEAST attack"),
            (protocols.get("TLSv1.1"), None, 0, "LOW",
             "TLSv1.1 supported - deprecated protocol"),
            (data.ssl.get("expired"), "N/A", 8.0, "HIGH",
             "SSL certificate has expired"),
        ]
        for condition, cve_id, cvss, severity, desc in checks:
            if condition:
                entry = self._make_vuln_entry(
                    cve_id=cve_id or "N/A", cvss_score=cvss, severity=severity,
                    description=desc,
                    affected_component=f"SSL/TLS ({data.domain})",
                    source="ssl-check",
                )
                if not any(v.get("description") == desc for v in data.vulnerabilities):
                    self._add_vuln(data, entry)
                    self.log.vuln(severity, desc)

        cipher = data.ssl.get("cipher_suite", "")
        weak_ciphers = ["RC4", "DES", "3DES", "NULL", "EXPORT", "MD5"]
        for wc in weak_ciphers:
            if wc.lower() in cipher.lower():
                entry = self._make_vuln_entry(
                    cve_id="N/A", cvss_score=5.0, severity="MEDIUM",
                    description=f"Weak cipher suite detected: {cipher} (contains {wc})",
                    affected_component=f"SSL/TLS ({data.domain})",
                    source="ssl-check",
                )
                self._add_vuln(data, entry)
                self.log.vuln("MEDIUM", f"Weak cipher: {cipher}")
                break

    def _check_missing_headers(self, data):
        self.log.info("Assessing missing security headers")
        for sh in data.security_headers:
            if not sh.get("present") and sh.get("severity") in ("HIGH", "MEDIUM"):
                entry = self._make_vuln_entry(
                    cve_id="N/A",
                    cvss_score=3.0 if sh["severity"] == "MEDIUM" else 5.0,
                    severity=sh["severity"],
                    description=sh.get("description", f"Missing header: {sh['name']}"),
                    affected_component=f"HTTP Headers ({data.domain})",
                    source="header-check",
                )
                self._add_vuln(data, entry)

    def _check_risky_ports(self, data):
        self.log.info("Assessing open port risks")
        for port_info in data.ports:
            port_num = port_info["port"]
            if port_num in HIGH_RISK_PORTS:
                service, severity, desc = HIGH_RISK_PORTS[port_num]
                entry = self._make_vuln_entry(
                    cve_id="N/A",
                    cvss_score={"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 5.0, "LOW": 3.0}.get(severity, 3.0),
                    severity=severity,
                    description=f"Port {port_num} ({service}) open: {desc}",
                    affected_component=f"Port {port_num} ({data.domain})",
                    source="port-risk",
                )
                self._add_vuln(data, entry)
                self.log.vuln(severity, f"Port {port_num} ({service}): {desc}")


# ============================================================
# PHASE 5: REPORT GENERATION
# ============================================================

class ReportGenerator:
    """Generates terminal, JSON, and HTML reports."""

    def __init__(self, config, logger):
        self.config = config
        self.log = logger

    def generate(self, data):
        self._terminal_report(data)
        os.makedirs(self.config.output_dir, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_domain = re.sub(r'[^a-zA-Z0-9._-]', '_', data.domain)

        # JSON report
        json_path = os.path.join(self.config.output_dir, f"{safe_domain}_{ts}.json")
        try:
            with open(json_path, "w") as f:
                json.dump(data.to_dict(), f, indent=2, default=str)
            self.log.success(f"JSON report saved: {json_path}")
        except Exception as e:
            self.log.error(f"Failed to write JSON report: {e}")

        # HTML report
        html_path = os.path.join(self.config.output_dir, f"{safe_domain}_{ts}.html")
        try:
            self._html_report(data, html_path)
            self.log.success(f"HTML report saved: {html_path}")
        except Exception as e:
            self.log.error(f"Failed to write HTML report: {e}")

    def _terminal_report(self, data):
        C = Fore.CYAN
        G = Fore.GREEN
        Y = Fore.YELLOW
        R = Fore.RED
        W = Fore.WHITE
        B = Style.BRIGHT
        RST = Style.RESET_ALL

        print(f"\n{'='*70}")
        print(f"{C}{B}  RECONNAISSANCE REPORT: {data.domain}{RST}")
        print(f"  Scan Date: {data.timestamp}")
        print(f"  Duration: {data.scan_duration:.1f}s")
        print(f"{'='*70}\n")

        # Risk Score
        risk_colors = {"CRITICAL": R+B, "HIGH": R, "MEDIUM": Y, "LOW": Fore.BLUE, "INFO": W}
        rc = risk_colors.get(data.risk_level, W)
        bar_len = 40
        filled = int(data.risk_score / 100 * bar_len)
        bar = f"{'█' * filled}{'░' * (bar_len - filled)}"
        print(f"  {B}Risk Score:{RST} {rc}{data.risk_score}/100 [{data.risk_level}]{RST}")
        print(f"  {rc}{bar}{RST} {data.risk_score}%")
        print(f"  Technologies: {G}{len(data.technologies)}{RST} | "
              f"Vulnerabilities: {R}{len(data.vulnerabilities)}{RST} | "
              f"Open Ports: {Y}{len(data.ports)}{RST} | "
              f"Subdomains: {C}{len(data.subdomains)}{RST}\n")

        # Technologies
        if data.technologies:
            print(f"  {C}{B}--- Technologies Detected ---{RST}")
            for t in data.technologies:
                ver = f" v{t['version']}" if t.get('version') else ""
                print(f"    {G}●{RST} {t['name']}{ver} [{t['category']}] ({t['confidence']})")
            print()

        # Vulnerabilities summary
        if data.vulnerabilities:
            vs = data.vuln_summary()
            sorted_vulns = sorted(data.vulnerabilities, key=lambda v: v.get("cvss_score", 0), reverse=True)
            print(f"  {R}{B}--- Vulnerabilities ({vs['total']}) ---{RST}")
            sev_line = " | ".join(f"{k}: {v}" for k, v in vs["by_severity"].items() if v > 0)
            print(f"    Severity: {sev_line}")
            if vs["cisa_kev_count"]:
                print(f"    {R}{B}CISA KEV (actively exploited): {vs['cisa_kev_count']}{RST}")
            if vs["exploitable_count"]:
                print(f"    {Y}Exploit available: {vs['exploitable_count']}{RST}")
            src_line = " | ".join(f"{k}: {v}" for k, v in vs["by_source"].items())
            print(f"    Sources: {src_line}")
            print()
            for v in sorted_vulns[:20]:
                sev = v.get("severity", "INFO")
                sc = risk_colors.get(sev, W)
                badges = ""
                if v.get("cisa_kev"):
                    badges += f" {R}{B}[KEV]{RST}"
                if v.get("exploit_available") and not v.get("cisa_kev"):
                    badges += f" {Y}[EXPLOIT]{RST}"
                epss = v.get("epss_score")
                epss_str = f" EPSS:{epss:.0%}" if epss else ""
                print(f"    {sc}[{sev}]{RST}{badges} {v.get('cve_id', 'N/A')} "
                      f"(CVSS: {v.get('cvss_score', 'N/A')}{epss_str}) - {v.get('description', '')[:100]}")
                detail = f"           Affected: {v.get('affected_component', 'N/A')}"
                if v.get("fixed_version"):
                    detail += f" | {G}Fixed in: {v['fixed_version']}{RST}"
                print(detail)
            if len(sorted_vulns) > 20:
                print(f"    ... and {len(sorted_vulns) - 20} more (see full report)")
            print()

        # Open ports
        if data.ports:
            print(f"  {Y}{B}--- Open Ports ({len(data.ports)}) ---{RST}")
            for p in data.ports:
                print(f"    {Y}●{RST} {p['port']}/{p.get('protocol','tcp')} - "
                      f"{p.get('service','unknown')} {p.get('version','')}")
            print()

    def _html_report(self, data, output_path):
        template_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "report_template.html")
        try:
            with open(template_path, "r") as f:
                template_str = f.read()
        except FileNotFoundError:
            self.log.warning("HTML template not found, skipping HTML report")
            return

        template = Template(template_str)
        html = template.render(**data.to_dict())
        with open(output_path, "w") as f:
            f.write(html)


# ============================================================
# ORCHESTRATOR & CLI
# ============================================================

class DomainRecon:
    """Main orchestrator: parses CLI args and runs all phases."""

    def __init__(self):
        self.config = self._parse_args()
        self.log = ReconLogger(
            verbose=self.config.verbose,
            quiet=self.config.quiet,
            no_color=self.config.no_color,
        )
        self.rate_limiter = RateLimiter(rate=self.config.rate_limit)

    def _parse_args(self):
        parser = argparse.ArgumentParser(
            description="DomainRecon - Professional Domain Reconnaissance Tool",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  python3 domain_recon.py -d example.com
  python3 domain_recon.py -d example.com example2.com -o ./reports
  python3 domain_recon.py -dL targets.txt --port-mode quick
  sudo python3 domain_recon.py -d example.com --port-mode full -v
            """,
        )
        parser.add_argument("-d", "--domains", nargs="+", help="Target domain(s)")
        parser.add_argument("-dL", "--domain-list", help="File with list of domains (one per line)")
        parser.add_argument("-o", "--output", default="./reports", dest="output_dir",
                            help="Output directory for reports (default: ./reports)")
        parser.add_argument("-p", "--port-mode", choices=["quick", "standard", "full"],
                            default="standard", help="Port scan mode (default: standard)")
        parser.add_argument("--no-ports", action="store_true", help="Skip port scanning")
        parser.add_argument("--no-vulns", action="store_true", help="Skip vulnerability checks")
        parser.add_argument("--proxy", help="HTTP/SOCKS proxy (e.g., socks5://127.0.0.1:9050)")
        parser.add_argument("--timeout", type=int, default=15, help="Request timeout in seconds (default: 15)")
        parser.add_argument("--threads", type=int, default=10, help="Concurrent threads (default: 10)")
        parser.add_argument("--rate-limit", type=float, default=5.0,
                            help="Max requests per second (default: 5.0)")
        parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
        parser.add_argument("-q", "--quiet", action="store_true", help="Quiet mode - only errors and summary")
        parser.add_argument("--user-agent", default="Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
                            help="Custom User-Agent string")
        parser.add_argument("--no-color", action="store_true", help="Disable colored output")
        parser.add_argument("--accept-disclaimer", action="store_true",
                            help="Accept legal disclaimer without prompt")

        # CVE detection options
        parser.add_argument("--nvd-api-key", default=None,
                            help="NVD API key for higher rate limits (or set NVD_API_KEY env var)")
        parser.add_argument("--cve-db", default=None,
                            help="Path to local CVE database JSON file")
        parser.add_argument("--cve-sources", default="builtin,nvd",
                            help="Comma-separated CVE sources: builtin,nvd,osv,vulners,cvemap (default: builtin,nvd)")
        parser.add_argument("--cve-severity", default="LOW",
                            choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                            help="Minimum CVE severity to report (default: LOW)")
        parser.add_argument("--cve-depth", default="standard",
                            choices=["quick", "standard", "thorough"],
                            help="CVE check depth - affects API query volume (default: standard)")
        parser.add_argument("--update-cve-db", action="store_true",
                            help="Download/update the local CVE database and exit")

        args = parser.parse_args()

        # Resolve env vars for API keys
        if not args.nvd_api_key:
            args.nvd_api_key = os.environ.get("NVD_API_KEY")
        args.cve_sources = [s.strip().lower() for s in args.cve_sources.split(",")]

        # Handle --update-cve-db (no targets needed)
        if args.update_cve_db:
            args.domains = []
            return args

        # Validate targets
        targets = []
        if args.domains:
            targets.extend(args.domains)
        if args.domain_list:
            try:
                with open(args.domain_list) as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            targets.append(line)
            except FileNotFoundError:
                print(f"Error: File not found: {args.domain_list}")
                sys.exit(1)

        if not targets:
            parser.error("No targets specified. Use -d or -dL")

        # Clean domain names
        cleaned = []
        for t in targets:
            t = t.strip().lower()
            t = re.sub(r'^https?://', '', t)
            t = t.rstrip('/')
            if t:
                cleaned.append(t)

        args.domains = cleaned
        return args

    def _update_cve_database(self):
        """Download CVE data for all mapped products and write to cve_database.json."""
        self.log.info("Updating local CVE database...")
        db = {"metadata": {"version": "1.0", "last_updated": datetime.now(timezone.utc).isoformat(),
                           "source": "DomainRecon CVE DB"}, "vulnerabilities": {}}
        session = requests.Session()
        session.headers["User-Agent"] = self.config.user_agent
        session.verify = False
        nvd_rl = NVDRateLimiter(has_api_key=bool(getattr(self.config, "nvd_api_key", None)))
        headers = {}
        if getattr(self.config, "nvd_api_key", None):
            headers["apiKey"] = self.config.nvd_api_key

        for product, cpe in CPE_MAPPINGS.items():
            self.log.info(f"  Fetching CVEs for {product}...")
            try:
                nvd_rl.wait()
                params = {"cpeName": f"{cpe}:*:*:*:*:*:*:*:*", "resultsPerPage": 20}
                resp = session.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                                   params=params, headers=headers, timeout=20)
                if resp.status_code != 200:
                    self.log.warning(f"  NVD status {resp.status_code} for {product}")
                    continue
                result = resp.json()
                entries = []
                for v in result.get("vulnerabilities", []):
                    cve_data = v.get("cve", {})
                    cve_id = cve_data.get("id")
                    if not cve_id:
                        continue
                    desc_list = cve_data.get("descriptions", [])
                    desc = next((d["value"] for d in desc_list if d["lang"] == "en"), "")[:300]
                    metrics = cve_data.get("metrics", {})
                    cvss_score, severity = VulnChecker._extract_cvss_static(metrics)
                    entries.append({"cve": cve_id, "cvss": cvss_score, "severity": severity,
                                    "desc": desc, "affected_to": None, "fixed_version": None})
                if entries:
                    db["vulnerabilities"][product] = entries
                    self.log.success(f"  {product}: {len(entries)} CVEs")
            except Exception as e:
                self.log.warning(f"  Error fetching {product}: {e}")

        db["metadata"]["total_cves"] = sum(len(v) for v in db["vulnerabilities"].values())
        out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cve_database.json")
        with open(out_path, "w") as f:
            json.dump(db, f, indent=2)
        self.log.success(f"CVE database saved: {out_path} ({db['metadata']['total_cves']} CVEs)")

    def run(self):
        self.log.banner()

        # Handle --update-cve-db
        if getattr(self.config, "update_cve_db", False):
            self._update_cve_database()
            sys.exit(0)

        # Legal disclaimer
        if not self.config.accept_disclaimer:
            self.log.disclaimer()
            try:
                resp = input(f"  {Fore.YELLOW}Do you accept? [y/N]: {Style.RESET_ALL}").strip().lower()
                if resp != "y":
                    print("\n  Scan aborted. You must accept the disclaimer to proceed.")
                    sys.exit(0)
            except (KeyboardInterrupt, EOFError):
                print("\n  Scan aborted.")
                sys.exit(0)

        # Check available tools
        self._check_tools()

        print(f"\n  {Fore.CYAN}Targets: {', '.join(self.config.domains)}{Style.RESET_ALL}")
        print(f"  {Fore.CYAN}Output: {self.config.output_dir}{Style.RESET_ALL}\n")

        results = []
        for i, domain in enumerate(self.config.domains, 1):
            print(f"\n{'#'*70}")
            print(f"  Scanning target {i}/{len(self.config.domains)}: {domain}")
            print(f"{'#'*70}")

            data = ReconData(domain)
            start = time.monotonic()

            # Phase 1: DNS
            self.log.phase_start("Phase 1: DNS & Infrastructure Reconnaissance")
            t0 = time.monotonic()
            try:
                dns_recon = DNSRecon(self.config, self.log, self.rate_limiter)
                dns_recon.run(data)
            except Exception as e:
                self.log.error(f"Phase 1 error: {e}")
                if self.config.verbose:
                    traceback.print_exc()
            self.log.phase_end("Phase 1", time.monotonic() - t0)

            # Phase 2: Tech Fingerprinting
            self.log.phase_start("Phase 2: Web Technology Fingerprinting")
            t0 = time.monotonic()
            try:
                fingerprinter = TechFingerprinter(self.config, self.log, self.rate_limiter)
                fingerprinter.run(data)
            except Exception as e:
                self.log.error(f"Phase 2 error: {e}")
                if self.config.verbose:
                    traceback.print_exc()
            self.log.phase_end("Phase 2", time.monotonic() - t0)

            # Phase 3: Port Scanning
            if not self.config.no_ports:
                self.log.phase_start("Phase 3: Port Scanning & Service Detection")
                t0 = time.monotonic()
                try:
                    scanner = PortScanner(self.config, self.log)
                    scanner.run(data)
                except Exception as e:
                    self.log.error(f"Phase 3 error: {e}")
                    if self.config.verbose:
                        traceback.print_exc()
                self.log.phase_end("Phase 3", time.monotonic() - t0)
            else:
                self.log.info("Port scanning skipped (--no-ports)")

            # Phase 4: Vulnerability Assessment
            if not self.config.no_vulns:
                self.log.phase_start("Phase 4: Vulnerability Assessment")
                t0 = time.monotonic()
                try:
                    checker = VulnChecker(self.config, self.log, self.rate_limiter)
                    checker.run(data)
                except Exception as e:
                    self.log.error(f"Phase 4 error: {e}")
                    if self.config.verbose:
                        traceback.print_exc()
                self.log.phase_end("Phase 4", time.monotonic() - t0)
            else:
                self.log.info("Vulnerability checks skipped (--no-vulns)")
                data.compute_risk_score()

            data.scan_duration = time.monotonic() - start

            # Phase 5: Reports
            self.log.phase_start("Phase 5: Report Generation")
            t0 = time.monotonic()
            try:
                reporter = ReportGenerator(self.config, self.log)
                reporter.generate(data)
            except Exception as e:
                self.log.error(f"Phase 5 error: {e}")
                if self.config.verbose:
                    traceback.print_exc()
            self.log.phase_end("Phase 5", time.monotonic() - t0)

            results.append(data)

        # Summary for multiple domains
        if len(results) > 1:
            self._print_summary(results)

        print(f"\n  {Fore.GREEN}{Style.BRIGHT}All scans complete.{Style.RESET_ALL}\n")

    def _check_tools(self):
        tools = {
            "nmap": "Port scanning with service detection",
            "whatweb": "Web technology fingerprinting",
            "wafw00f": "WAF detection",
            "dig": "DNS queries",
            "subfinder": "Subdomain enumeration",
            "cvemap": "CVE vulnerability lookup (ProjectDiscovery)",
            "vulnx": "CVE vulnerability lookup (ProjectDiscovery v2)",
        }
        self.log.info("Checking available external tools:")
        for tool, desc in tools.items():
            if ToolRunner.available(tool):
                self.log.success(f"  {tool}: available ({desc})")
            else:
                self.log.debug(f"  {tool}: not found ({desc})")

    def _print_summary(self, results):
        print(f"\n{'='*70}")
        print(f"  {Fore.CYAN}{Style.BRIGHT}MULTI-TARGET SUMMARY{Style.RESET_ALL}")
        print(f"{'='*70}")
        for data in results:
            rc = {"CRITICAL": Fore.RED+Style.BRIGHT, "HIGH": Fore.RED,
                  "MEDIUM": Fore.YELLOW, "LOW": Fore.BLUE, "INFO": Fore.WHITE}
            c = rc.get(data.risk_level, Fore.WHITE)
            print(f"  {data.domain:<30} Risk: {c}{data.risk_score}/100 [{data.risk_level}]{Style.RESET_ALL} "
                  f"| Techs: {len(data.technologies)} | Vulns: {len(data.vulnerabilities)} "
                  f"| Ports: {len(data.ports)}")


def main():
    try:
        recon = DomainRecon()
        recon.run()
    except KeyboardInterrupt:
        print(f"\n\n  {Fore.YELLOW}[!] Scan interrupted by user.{Style.RESET_ALL}")
        sys.exit(130)
    except Exception as e:
        print(f"\n  {Fore.RED}[-] Fatal error: {e}{Style.RESET_ALL}")
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()