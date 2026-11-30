from urllib.parse import urlparse
import config
from scanner.network import clean_domain, http_get_detailed


def fetch_urlscan(keyword):
    found = {}
    headers = {"API-Key": config.URLSCAN_API_KEY} if config.URLSCAN_API_KEY else {}
    queries = [
        f"(page.domain.keyword:*{keyword}* OR domain.keyword:*{keyword}* OR page.title:{keyword})",
        f"(page.domain:{keyword}* OR domain:{keyword}* OR page.title:{keyword})",
    ]
    total_ms = 0
    for idx, q in enumerate(queries):
        url = f"https://urlscan.io/api/v1/search/?q={q}&size=150"
        res, ms, err = http_get_detailed(url, timeout=12, headers=headers)
        total_ms += ms
        if err:
            return found, {"source": "urlscan.io", "ok": False, "count": 0, "ms": total_ms, "detail": err}
        if res.status_code == 200:
            for item in res.json().get("results", []):
                raw_dom = item.get("page", {}).get("domain") or item.get("task", {}).get("domain") or ""
                dom = clean_domain(raw_dom, keyword)
                date = item.get("task", {}).get("time") or ""
                if dom and (dom not in found or date > found[dom]["date"]):
                    found[dom] = {"date": date, "source": "urlscan"}
            return found, {"source": "urlscan.io", "ok": True, "count": len(found), "ms": total_ms, "detail": f"HTTP 200 ({len(found)} hits)"}
        if res.status_code == 400 and idx == 0:
            continue
        return found, {"source": "urlscan.io", "ok": False, "count": 0, "ms": total_ms, "detail": f"HTTP {res.status_code}"}
    return found, {"source": "urlscan.io", "ok": False, "count": 0, "ms": total_ms, "detail": "Query rejected"}


def pivot_urlscan_by_title(exact_title):
    found = {}
    if not exact_title or exact_title in ("No title", "-") or len(exact_title) < 8:
        return found
    safe_title = exact_title.replace('"', "").strip()[:65]
    headers = {"API-Key": config.URLSCAN_API_KEY} if config.URLSCAN_API_KEY else {}
    url = f'https://urlscan.io/api/v1/search/?q=page.title:"{safe_title}"&size=50'
    res, _, err = http_get_detailed(url, timeout=10, headers=headers)
    if not err and res and res.status_code == 200:
        for item in res.json().get("results", []):
            raw_dom = item.get("page", {}).get("domain") or item.get("task", {}).get("domain") or ""
            dom = clean_domain(raw_dom, None)
            date = item.get("task", {}).get("time") or ""
            if dom and (dom not in found or date > found[dom]["date"]):
                found[dom] = {"date": date, "source": "title-pivot"}
    return found


def fetch_crt_sh(keyword):
    found = {}
    url = f"https://crt.sh/?q=%25{keyword}%25&output=json"
    res, ms, err = http_get_detailed(url, timeout=18)
    if err:
        return found, {"source": "crt.sh", "ok": False, "count": 0, "ms": ms, "detail": err}
    if res.status_code == 200 and res.text.strip().startswith("["):
        for entry in res.json()[:400]:
            date = entry.get("entry_timestamp") or entry.get("not_before") or ""
            for raw in (entry.get("name_value") or "").splitlines():
                dom = clean_domain(raw, keyword)
                if dom and (dom not in found or date > found[dom]["date"]):
                    found[dom] = {"date": date, "source": "crt.sh"}
        return found, {"source": "crt.sh", "ok": True, "count": len(found), "ms": ms, "detail": f"HTTP 200 ({len(found)} hits)"}
    return found, {"source": "crt.sh", "ok": False, "count": 0, "ms": ms, "detail": f"HTTP {res.status_code} (Overloaded)"}


def fetch_certspotter(keyword):
    found = {}
    total_ms = 0
    rate_limited = False
    for tld in ("com", "in", "top", "im", "xyz", "org"):
        target = f"{keyword}.{tld}"
        url = f"https://api.certspotter.com/v1/issuances?domain={target}&include_subdomains=true&expand=dns_names"
        res, ms, err = http_get_detailed(url, timeout=6)
        total_ms += ms
        if err:
            continue
        if res.status_code == 200 and isinstance(res.json(), list):
            for entry in res.json():
                date = entry.get("not_before") or ""
                for raw in entry.get("dns_names", []):
                    dom = clean_domain(raw, keyword)
                    if dom and (dom not in found or date > found[dom]["date"]):
                        found[dom] = {"date": date, "source": "certspotter"}
        elif res.status_code == 429:
            rate_limited = True
            break
    detail = f"{len(found)} hits" + (" (HTTP 429 rate-capped)" if rate_limited else "")
    return found, {"source": "CertSpotter", "ok": True, "count": len(found), "ms": total_ms, "detail": detail}


def fetch_wayback(keyword):
    found = {}
    url = f"https://web.archive.org/cdx/search/cdx?url=*{keyword}*&matchType=domain&output=json&fl=original,timestamp&collapse=urlkey&limit=120"
    res, ms, err = http_get_detailed(url, timeout=10)
    if err:
        return found, {"source": "Wayback CDX", "ok": False, "count": 0, "ms": ms, "detail": err}
    if res.status_code == 200:
        for row in res.json()[1:]:
            raw_url, ts = row[0], row[1]
            parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
            dom = clean_domain(parsed.netloc, keyword)
            iso_date = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ""
            if dom and (dom not in found or iso_date > found[dom]["date"]):
                found[dom] = {"date": iso_date, "source": "wayback"}
        return found, {"source": "Wayback CDX", "ok": True, "count": len(found), "ms": ms, "detail": f"HTTP 200 ({len(found)} hits)"}
    return found, {"source": "Wayback CDX", "ok": False, "count": 0, "ms": ms, "detail": f"HTTP {res.status_code}"}