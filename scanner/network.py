import base64
import hashlib
import html
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urljoin, urlparse

import urllib3
import config

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    from curl_cffi import requests as http_client
    USING_CFFI = True
except ImportError:
    import requests as http_client
    USING_CFFI = False


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python 32-bit signed MurmurHash3 (Shodan-compatible favicon hash)."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed
    rounded_end = length & 0xFFFFFFFC

    for i in range(0, rounded_end, 4):
        k1 = (
            data[i]
            | (data[i + 1] << 8)
            | (data[i + 2] << 16)
            | (data[i + 3] << 24)
        )
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF

        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    k1 = 0
    val = length & 0x03
    if val == 3:
        k1 = (data[rounded_end + 2] & 0xFF) << 16
    if val in (2, 3):
        k1 |= (data[rounded_end + 1] & 0xFF) << 8
    if val in (1, 2, 3):
        k1 |= data[rounded_end] & 0xFF
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 & 0x80000000:
        return -((h1 ^ 0xFFFFFFFF) + 1)
    return h1


def http_get_detailed(url, timeout=10, headers=None, allow_redirects=True):
    """Perform HTTP GET and return (response_or_None, elapsed_ms, error_reason_or_None)."""
    req_headers = {**config.HEADERS, **(headers or {})}
    start = time.perf_counter()
    try:
        if USING_CFFI:
            res = http_client.get(
                url,
                headers=req_headers,
                timeout=timeout,
                allow_redirects=allow_redirects,
                impersonate="chrome",
                verify=False,
            )
        else:
            res = http_client.get(
                url,
                headers=req_headers,
                timeout=timeout,
                allow_redirects=allow_redirects,
                verify=False,
            )
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        return res, elapsed_ms, None
    except Exception as exc:
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        err_name = type(exc).__name__
        err_msg = str(exc).split("\n")[0][:75]
        return None, elapsed_ms, f"{err_name}: {err_msg}" if err_msg else err_name


def resolve_public_host(domain):
    """Resolve DNS and verify IP is public (SSRF protection). Returns (is_valid, ip_or_reason)."""
    try:
        infos = socket.getaddrinfo(domain, None)
        if not infos:
            return False, "DNS Empty Answer"
        first_ip = infos[0][4][0]
        for info in infos:
            ip_obj = ipaddress.ip_address(info[4][0])
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            ):
                return False, f"SSRF Guard Blocked Private IP ({info[4][0]})"
        return True, first_ip
    except socket.gaierror as e:
        return False, f"DNS NXDOMAIN ({e.strerror or 'Unresolved'})"
    except Exception as e:
        return False, f"DNS Failure ({type(e).__name__})"


def clean_domain(raw, keyword=None):
    if not raw:
        return ""
    dom = raw.strip().lower().lstrip("*.").removeprefix("www.").split(":")[0].rstrip(".")
    if "." not in dom or " " in dom or "/" in dom:
        return ""
    if keyword and keyword not in dom:
        return ""
    return dom


def get_apex_domain(domain):
    parts = domain.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "ac", "gov", "edu"):
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def is_exact_brand_apex(apex_domain, keyword):
    label = apex_domain.split(".")[0]
    return label == keyword or label.startswith(keyword)


def clean_text(raw, max_len=120):
    if not raw:
        return "-"
    unescaped = html.unescape(raw)
    collapsed = re.sub(r"\s+", " ", unescaped).strip()
    if not collapsed:
        return "-"
    return collapsed[: max_len - 3] + "..." if len(collapsed) > max_len else collapsed


def extract_metadata(raw_html):
    title_match = re.search(r"<title[^>]*>(.*?)</title>", raw_html, re.IGNORECASE | re.DOTALL)
    title = clean_text(title_match.group(1), max_len=90) if title_match else "No title"

    desc = "-"
    desc_patterns = [
        r'<meta[^>]+(?:name=["\']description["\']|property=["\']og:description["\'])[^>]+content=["\']([^"\']+)["\']',
        r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:name=["\']description["\']|property=["\']og:description["\'])',
    ]
    for pat in desc_patterns:
        m = re.search(pat, raw_html, re.IGNORECASE | re.DOTALL)
        if m and m.group(1).strip():
            desc = clean_text(m.group(1), max_len=140)
            break

    return title, desc


def extract_matching_links(base_url, raw_html, keyword):
    discovered = set()
    candidates = re.findall(r'href=["\']([^"\']+)["\']', raw_html, re.IGNORECASE)
    candidates += re.findall(r'content=["\']\d+\s*;\s*url=([^"\']+)["\']', raw_html, re.IGNORECASE)
    candidates += re.findall(r'(?:window\.location|location\.href)\s*=\s*["\']([^"\']+)["\']', raw_html, re.IGNORECASE)

    for link in candidates:
        full_url = urljoin(base_url, link.strip())
        parsed = urlparse(full_url)
        if parsed.scheme in ("http", "https"):
            dom = clean_domain(parsed.netloc, keyword)
            if dom:
                discovered.add(dom)
    return discovered


def extract_ssl_sans(domain, keyword, allow_all_sans=False):
    sans = set()
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((domain, 443), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                for entry_type, value in cert.get("subjectAltName", ()):
                    if entry_type == "DNS":
                        dom = clean_domain(value, None if allow_all_sans else keyword)
                        if dom and dom != domain:
                            sans.add(dom)
    except Exception:
        pass
    return sans


def fetch_favicon_hashes(base_url, raw_html):
    icon_href = "/favicon.ico"
    m = re.search(r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]+href=["\']([^"\']+)["\']', raw_html, re.IGNORECASE)
    if not m:
        m = re.search(r'<link[^>]+href=["\']([^"\']+)["\'][^>]+rel=["\'][^"\']*icon[^"\']*["\']', raw_html, re.IGNORECASE)
    if m and m.group(1).strip():
        icon_href = m.group(1).strip()

    icon_url = urljoin(base_url, icon_href)
    res, _, _ = http_get_detailed(icon_url, timeout=6, allow_redirects=True)
    if res and res.status_code == 200 and res.content and len(res.content) < 512_000:
        b64_bytes = base64.encodebytes(res.content)
        fav_mmh3 = mmh3_32(b64_bytes)
        fav_sha256 = hashlib.sha256(res.content).hexdigest()
        return fav_mmh3, fav_sha256
    return None, None