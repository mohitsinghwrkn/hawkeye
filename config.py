import os

# Load from environment in production; falls back to your key locally
URLSCAN_API_KEY = os.environ.get("URLSCAN_API_KEY", "01a20bc3-60ac-71ce-aa96-ce40d104e921")

# Production tuning (safe for 512MB free-tier hosting)
MAX_CANDIDATES = 320
MAX_PASS2_TARGETS = 60
MAX_CONCURRENT_SCANS = 3
CACHE_TTL_SECONDS = 1800  # 30 minutes
MAX_CACHE_ENTRIES = 200
RATE_LIMIT_WINDOW = 60    # seconds
RATE_LIMIT_MAX_SCANS = 6  # uncached scans per IP per window

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

PROBE_TLDS = [
    "com", "in", "net", "org", "co", "io", "ai", "app", "dev", "xyz",
    "top", "im", "vin", "dad", "live", "site", "online", "tech", "me",
    "tv", "cc", "to", "vip", "pro", "club", "info", "biz", "us", "uk",
    "ca", "au", "de", "shop", "store", "cloud", "gg", "run", "one", "best"
]

# Probed only on exact-brand apex domains
MIRROR_SUBDOMAINS = ["v1", "v2", "v3", "v4", "v5", "new", "new1", "new2", "new3", "app", "m"]

PARKED_HINTS = (
    "above.com", "hugedomains.com", "sedoparking", "bodis.com",
    "expireddomains.com", "afternic.com", "dan.com",
    "domain is for sale", "buy this domain", "parked free", "domain parking"
)