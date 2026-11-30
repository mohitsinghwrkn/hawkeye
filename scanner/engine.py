import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlparse

import config
from scanner.network import (
    extract_matching_links,
    extract_metadata,
    extract_ssl_sans,
    fetch_favicon_hashes,
    get_apex_domain,
    http_get_detailed,
    is_exact_brand_apex,
    resolve_public_host,
)
from scanner.osint import (
    fetch_certspotter,
    fetch_crt_sh,
    fetch_urlscan,
    fetch_wayback,
    pivot_urlscan_by_title,
)


def now_str():
    return time.strftime("%H:%M:%S")


def status_priority(status):
    if status == "200 LIVE":
        return 0
    if status == "200 (NO MATCH)":
        return 1
    if status == "200 PARKED":
        return 2
    if "WAF/CF" in status:
        return 3
    if status.startswith("HTTP"):
        return 4
    return 5


def build_candidates(keyword, discovered):
    combined = dict(discovered)

    for tld in config.PROBE_TLDS:
        cand = f"{keyword}.{tld}"
        if cand not in combined:
            combined[cand] = {"date": "", "source": "tld-probe"}

    exact_apexes = {
        get_apex_domain(d)
        for d in combined
        if is_exact_brand_apex(get_apex_domain(d), keyword)
    }
    for apex in sorted(exact_apexes)[:15]:
        for sub in config.MIRROR_SUBDOMAINS:
            cand = f"{sub}.{apex}"
            if cand not in combined:
                combined[cand] = {"date": "", "source": "sub-probe"}

    dated = sorted(
        [(d, m) for d, m in combined.items() if m["date"]],
        key=lambda x: (is_exact_brand_apex(get_apex_domain(x[0]), keyword), x[1]["date"]),
        reverse=True,
    )
    probes = [(d, m) for d, m in combined.items() if not m["date"]]
    return (dated + probes)[: config.MAX_CANDIDATES]


def inspect_domain(domain, meta, keyword, verify_word, capture_html=False):
    seen_date = meta["date"].split("T")[0] if meta["date"] else "probe"
    source = meta["source"]

    dns_ok, ip_or_reason = resolve_public_host(domain)
    if not dns_ok:
        return {
            "domain": domain,
            "ip": "-",
            "latency_ms": 0,
            "seen": seen_date,
            "source": source,
            "status": "DNS_DEAD",
            "priority": 99,
            "redirect": "-",
            "final_url": f"https://{domain}",
            "title": "-",
            "desc": "-",
            "error_detail": ip_or_reason,
            "links": set(),
            "sans": set(),
            "raw_html": "",
        }

    scheme_errors = []
    for scheme in ("https", "http"):
        res, elapsed_ms, err = http_get_detailed(f"{scheme}://{domain}", timeout=7, allow_redirects=True)
        if err or res is None:
            scheme_errors.append(f"{scheme.upper()}: {err or 'No response'}")
            continue

        final_host = urlparse(res.url).netloc.lower().removeprefix("www.") or domain
        raw_html = res.text or ""
        html_lower = raw_html.lower()

        title, desc = extract_metadata(raw_html)
        extracted_links = extract_matching_links(res.url, raw_html, keyword)
        is_parked = any(p in final_host or p in html_lower[:3500] for p in config.PARKED_HINTS)

        sans = set()
        if res.url.startswith("https://"):
            apex = get_apex_domain(final_host)
            sans = extract_ssl_sans(final_host, keyword, allow_all_sans=is_exact_brand_apex(apex, keyword))

        error_detail = "OK"
        if res.status_code == 200:
            if is_parked:
                status = "200 PARKED"
                error_detail = "Domain parking signature detected"
            elif verify_word and verify_word not in html_lower and verify_word not in title.lower():
                status = "200 (NO MATCH)"
                error_detail = f"Missing verify keyword '{verify_word}'"
            else:
                status = "200 LIVE"
        elif res.status_code in (403, 503) and ("cloudflare" in html_lower or "just a moment" in title.lower()):
            status = f"{res.status_code} WAF/CF"
            error_detail = "Blocked by Cloudflare / WAF challenge"
        else:
            status = f"HTTP {res.status_code}"
            error_detail = f"Origin returned HTTP {res.status_code}"

        redirect_note = f"-> {final_host}" if final_host != domain else "-"
        return {
            "domain": domain,
            "ip": ip_or_reason,
            "latency_ms": elapsed_ms,
            "seen": seen_date,
            "source": source,
            "status": status,
            "priority": status_priority(status),
            "redirect": redirect_note,
            "final_url": res.url,
            "title": title,
            "desc": desc,
            "error_detail": error_detail,
            "links": extracted_links,
            "sans": sans,
            "raw_html": raw_html if capture_html else "",
        }

    return {
        "domain": domain,
        "ip": ip_or_reason,
        "latency_ms": 0,
        "seen": seen_date,
        "source": source,
        "status": "TIMEOUT/BLOCKED",
        "priority": status_priority("TIMEOUT/BLOCKED"),
        "redirect": "-",
        "final_url": f"https://{domain}",
        "title": "-",
        "desc": "-",
        "error_detail": " | ".join(scheme_errors) or "Connection timed out / ISP filtered",
        "links": set(),
        "sans": set(),
        "raw_html": "",
    }


def run_scan_stream(raw_kw, verify_word, mode, save_cache_fn, cache_key):
    is_admin = mode == "admin"

    if is_admin:
        yield {"type": "log", "level": "info", "time": now_str(), "tag": "INIT", "message": f"Target acquired: '{raw_kw}' | Verify filter: '{verify_word or 'NONE'}'"}

    yield {"type": "status", "message": f"Querying OSINT intelligence feeds for '{raw_kw}'..."}

    discovered = {}
    with ThreadPoolExecutor(max_workers=4) as osint_pool:
        futures_osint = {
            osint_pool.submit(fetch_urlscan, raw_kw): "urlscan.io",
            osint_pool.submit(fetch_crt_sh, raw_kw): "crt.sh",
            osint_pool.submit(fetch_certspotter, raw_kw): "CertSpotter",
            osint_pool.submit(fetch_wayback, raw_kw): "Wayback CDX",
        }
        for fut in as_completed(futures_osint):
            hits, telemetry = fut.result()
            for dom, info in hits.items():
                if dom not in discovered or info["date"] > discovered[dom]["date"]:
                    discovered[dom] = info
            if is_admin:
                lvl = "success" if telemetry["ok"] else "error"
                yield {
                    "type": "log",
                    "level": lvl,
                    "time": now_str(),
                    "tag": "OSINT",
                    "message": f"{telemetry['source']}: {telemetry['detail']} [{telemetry['ms']} ms]",
                }

    candidates = build_candidates(raw_kw, discovered)
    total_cands = len(candidates)
    if is_admin:
        yield {
            "type": "log",
            "level": "info",
            "time": now_str(),
            "tag": "QUEUE",
            "message": f"Built {total_cands} probe targets ({len(discovered)} OSINT + TLD/mirror probes).",
        }

    yield {"type": "status", "message": f"Scanning {total_cands} candidate domains in real time..."}

    checked = 0
    dead_count = 0
    checked_domains = set()
    pivot_targets = {}
    stored_records = []
    primary_live_hit = None

    with ThreadPoolExecutor(max_workers=22) as pool:
        futures = {
            pool.submit(inspect_domain, dom, meta, raw_kw, verify_word, True): dom
            for dom, meta in candidates
        }
        for fut in as_completed(futures):
            checked += 1
            res = fut.result()
            checked_domains.add(res["domain"])

            for link_dom in res["links"]:
                pivot_targets.setdefault(link_dom, "gateway-link")
            for san_dom in res["sans"]:
                pivot_targets.setdefault(san_dom, "ssl-san")

            if res["status"] == "DNS_DEAD":
                dead_count += 1
                if is_admin and "SSRF" in res["error_detail"]:
                    yield {"type": "log", "level": "error", "time": now_str(), "tag": "SSRF", "message": f"{res['domain']} -> {res['error_detail']}"}
                elif checked % 15 == 0:
                    yield {"type": "progress", "checked": checked, "dead": dead_count}
                continue

            if (
                res["status"] == "200 LIVE"
                and primary_live_hit is None
                and is_exact_brand_apex(get_apex_domain(res["domain"]), raw_kw)
            ):
                primary_live_hit = res

            if is_admin:
                if res["status"] == "200 LIVE":
                    lvl = "success"
                elif res["status"] == "TIMEOUT/BLOCKED":
                    lvl = "error"
                else:
                    lvl = "warn"
                yield {
                    "type": "log",
                    "level": lvl,
                    "time": now_str(),
                    "tag": "PROBE",
                    "message": f"{res['domain']} [{res['ip']}] -> {res['status']} ({res['latency_ms']}ms) | {res['error_detail']}",
                }

            clean_rec = {k: v for k, v in res.items() if k not in ("links", "sans", "raw_html")}
            stored_records.append(clean_rec)
            yield {"type": "result", "checked": checked, "dead": dead_count, "record": clean_rec}

    # Pivot on Favicon & Exact Title from primary 200 LIVE hit
    fingerprint_msg = ""
    if primary_live_hit:
        fav_mmh3, fav_sha256 = fetch_favicon_hashes(primary_live_hit["final_url"], primary_live_hit["raw_html"])
        if fav_mmh3 is not None:
            fingerprint_msg = f"Primary Target ({primary_live_hit['domain']}) · Favicon MMH3: {fav_mmh3} · SHA256: {fav_sha256[:16]}..."
            if is_admin:
                yield {"type": "fingerprint", "message": fingerprint_msg}
                yield {"type": "log", "level": "pivot", "time": now_str(), "tag": "HASH", "message": fingerprint_msg}

        title_matches = pivot_urlscan_by_title(primary_live_hit["title"])
        for t_dom in title_matches:
            pivot_targets.setdefault(t_dom, "title-pivot")

    # Pass 2: Pivot across SSL SANs, gateway links & title matches
    unseen_pivots = [
        (dom, src)
        for dom, src in pivot_targets.items()
        if dom not in checked_domains
    ][: config.MAX_PASS2_TARGETS]

    if unseen_pivots:
        if is_admin:
            yield {
                "type": "log",
                "level": "pivot",
                "time": now_str(),
                "tag": "PIVOT",
                "message": f"Pass 2 triggered: pivoting across {len(unseen_pivots)} SSL SAN, gateway & title-matched domains.",
            }
        yield {"type": "status", "message": f"Following {len(unseen_pivots)} secondary mirror & SSL SAN leads..."}

        today = datetime.now().strftime("%Y-%m-%d")
        with ThreadPoolExecutor(max_workers=15) as pool:
            futures2 = {
                pool.submit(inspect_domain, dom, {"date": today, "source": src}, raw_kw, verify_word, False): dom
                for dom, src in unseen_pivots
            }
            for fut in as_completed(futures2):
                checked += 1
                res = fut.result()
                if res["status"] == "DNS_DEAD":
                    dead_count += 1
                    continue

                if is_admin:
                    lvl = "success" if res["status"] == "200 LIVE" else ("error" if res["status"] == "TIMEOUT/BLOCKED" else "warn")
                    yield {
                        "type": "log",
                        "level": lvl,
                        "time": now_str(),
                        "tag": "PASS-2",
                        "message": f"{res['domain']} ({res['source']}) -> {res['status']} | {res['error_detail']}",
                    }

                clean_rec = {k: v for k, v in res.items() if k not in ("links", "sans", "raw_html")}
                stored_records.append(clean_rec)
                yield {"type": "result", "checked": checked, "dead": dead_count, "record": clean_rec}

    stored_records.sort(
        key=lambda r: (
            r["priority"],
            -(int(r["seen"].replace("-", "")) if r["seen"][:4].isdigit() else 0),
            r["domain"],
        )
    )

    save_cache_fn(
        cache_key,
        {
            "records": stored_records,
            "checked_count": checked,
            "dead_count": dead_count,
            "fingerprint": fingerprint_msg,
        },
    )

    if is_admin:
        yield {
            "type": "log",
            "level": "success",
            "time": now_str(),
            "tag": "DONE",
            "message": f"Scan complete. {len(stored_records)} resolving, {dead_count} NXDOMAIN/dead out of {checked} probed.",
        }

    yield {
        "type": "done",
        "checked": checked,
        "dead": dead_count,
        "message": f"Target lock complete — {len(stored_records)} resolving domains ranked by priority.",
    }