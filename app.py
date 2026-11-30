import json
import os
import re
import threading
import time
from collections import deque

from flask import Flask, Response, render_template, request, stream_with_context
from werkzeug.middleware.proxy_fix import ProxyFix

import config
from scanner.engine import run_scan_stream
from scanner.network import USING_CFFI

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

SCAN_CACHE = {}
CACHE_LOCK = threading.Lock()
IP_HISTORY = {}
RATE_LOCK = threading.Lock()
SCAN_SEMAPHORE = threading.Semaphore(config.MAX_CONCURRENT_SCANS)


def sse_event(payload: dict) -> str:
    return f"data: {json.dumps(payload)}\n\n"


def check_rate_limit(client_ip: str) -> bool:
    now = time.time()
    with RATE_LOCK:
        dq = IP_HISTORY.setdefault(client_ip, deque())
        while dq and now - dq[0] > config.RATE_LIMIT_WINDOW:
            dq.popleft()
        if len(dq) >= config.RATE_LIMIT_MAX_SCANS:
            return False
        dq.append(now)
        return True


def get_cached_scan(cache_key):
    now = time.time()
    with CACHE_LOCK:
        entry = SCAN_CACHE.get(cache_key)
        if not entry:
            return None
        if now - entry["ts"] > config.CACHE_TTL_SECONDS:
            del SCAN_CACHE[cache_key]
            return None
        return entry


def set_cached_scan(cache_key, payload):
    with CACHE_LOCK:
        if len(SCAN_CACHE) >= config.MAX_CACHE_ENTRIES:
            oldest_key = min(SCAN_CACHE, key=lambda k: SCAN_CACHE[k]["ts"])
            del SCAN_CACHE[oldest_key]
        SCAN_CACHE[cache_key] = {"ts": time.time(), "payload": payload}


@app.route("/")
def landing():
    engine = "Chrome TLS (curl_cffi)" if USING_CFFI else "Standard HTTP (requests)"
    return render_template("landing.html", engine=engine)


@app.route("/admin")
def admin_view():
    engine = "Chrome TLS (curl_cffi)" if USING_CFFI else "Standard HTTP (requests)"
    return render_template("admin.html", engine=engine)


@app.route("/user")
def user_view():
    return render_template("user.html")


@app.route("/stream")
def stream():
    raw_kw = request.args.get("keyword", "").strip().lower()
    verify_word = request.args.get("verify", "").strip().lower()
    mode = request.args.get("mode", "user").strip().lower()
    client_ip = request.remote_addr or "unknown"

    if not re.fullmatch(r"[a-z0-9-]{2,45}", raw_kw):
        def err_gen():
            yield sse_event({
                "type": "error",
                "message": "Invalid target name. Use 2–45 letters, numbers, or hyphens only.",
            })
        return Response(stream_with_context(err_gen()), mimetype="text/event-stream")

    cache_key = (raw_kw, verify_word)
    cached = get_cached_scan(cache_key)
    if cached:
        def cached_gen():
            data = cached["payload"]
            records = data["records"]
            if mode == "admin":
                yield sse_event({
                    "type": "log",
                    "level": "info",
                    "time": time.strftime("%H:%M:%S"),
                    "tag": "CACHE",
                    "message": f'Cache hit for "{raw_kw}" — replaying {len(records)} stored targets.',
                })
                if data.get("fingerprint"):
                    yield sse_event({"type": "fingerprint", "message": data["fingerprint"]})

            for idx, rec in enumerate(records, start=1):
                yield sse_event({
                    "type": "result",
                    "checked": idx,
                    "dead": data["dead_count"],
                    "record": rec,
                })

            yield sse_event({
                "type": "done",
                "checked": data["checked_count"],
                "dead": data["dead_count"],
                "message": f"Target lock complete (cached) — {len(records)} resolving domains.",
            })
        return Response(stream_with_context(cached_gen()), mimetype="text/event-stream")

    if not check_rate_limit(client_ip):
        def rate_gen():
            yield sse_event({
                "type": "error",
                "message": "Rate limit reached (max 6 fresh scans/min). Please wait a moment.",
            })
        return Response(stream_with_context(rate_gen()), mimetype="text/event-stream")

    def generate():
        acquired = SCAN_SEMAPHORE.acquire(timeout=10)
        if not acquired:
            yield sse_event({
                "type": "error",
                "message": "Hawkeye quiver full (active scans running). Retry in 10 seconds.",
            })
            return

        try:
            for event in run_scan_stream(raw_kw, verify_word, mode, set_cached_scan, cache_key):
                yield sse_event(event)
        finally:
            SCAN_SEMAPHORE.release()

    return Response(stream_with_context(generate()), mimetype="text/event-stream")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST", "127.0.0.1")
    print(f"Hawkeye Recon System active at http://{host}:{port}")
    app.run(host=host, port=port, debug=False, threaded=True)