"""Resilient vendor-feed ingestion and feed health.

Every allow-listed feed (sources.VENDORS) is fetched through the SSRF-guarded client with:
  * rotating standard browser / RSS-reader User-Agent strings (some CDNs refuse unknown agents),
  * conditional requests (ETag / If-Modified-Since); a 304 is served from the on-disk copy of the last good body,
  * exponential backoff retries on 403 / 429 / 5xx / timeouts (Retry-After honoured, capped),
  * fallback URLs per vendor, tried in order when the primary keeps failing,
  * a stale-cache fallback (last good body, up to STALE_HOURS old) when every URL fails,
  * CISA KEV JSON converted into feed entries (one per catalogue addition), so KEV additions cluster like articles.

The SSRF guard is never relaxed. A host that does not resolve at all is reported as a DNS failure rather than as a
blocked address, so the health page says what is actually wrong.

Health per vendor lives in the `setting` row ``feed_health``; ingested articles in the ``feed_item`` table.
"""

from __future__ import annotations

import hashlib
import html
import json
import logging
import random
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import feedparser
import httpx
from sqlalchemy.orm import Session

from .config import get_settings
from .db import SessionLocal
from .models import FeedItem, Setting

log = logging.getLogger(__name__)

HEALTH_KEY = "feed_health"
INGEST_KEY = "feed_ingest"
MAX_ATTEMPTS = 3
BACKOFF_S = 0.6
MAX_RETRY_AFTER_S = 8.0
STALE_HOURS = 48
KEEP_DAYS = 14
RETRY_STATUS = {403, 408, 425, 429, 500, 502, 503, 504}
GOV_VENDORS = {"cisa", "cisa_kev", "ncsc", "certeu", "acsc"}

USER_AGENTS = [  # (label shown on the health page, header value)
    ("Chrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    ("Safari", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"),
    ("Firefox", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"),
    ("Feedly", "Feedly/1.0 (+http://www.feedly.com/fetcher.html; like FeedFetcher-Google)"),
    ("Inoreader", "Mozilla/5.0 (compatible; Inoreader/1.0; +https://www.inoreader.com)"),
    ("NetNewsWire", "NetNewsWire (RSS Reader; https://netnewswire.com/)"),
]
ACCEPT = "application/rss+xml, application/atom+xml, application/feed+json, application/json;q=0.9, application/xml;q=0.9, text/xml;q=0.8, */*;q=0.5"

_state_lock = threading.Lock()


class FeedFailure(Exception):
    def __init__(self, kind: str, detail: str, status: int | None = None):
        super().__init__(detail)
        self.kind, self.detail, self.status = kind, detail, status


def now() -> datetime:
    return datetime.now(timezone.utc)


def _cache_path(vendor_id: str, url: str):
    folder = get_settings().data_dir / "feed-cache"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / f"{vendor_id}-{hashlib.sha1(url.encode()).hexdigest()[:12]}"


def _classify(e: Exception, url: str) -> FeedFailure:
    from .sources import BlockedAddress

    if isinstance(e, FeedFailure):
        return e
    if isinstance(e, BlockedAddress):
        host = urlparse(url).hostname or ""
        try:
            socket.getaddrinfo(host, 443)
        except OSError:
            return FeedFailure("dns", f"{host} does not resolve (DNS lookup failed)")
        return FeedFailure("blocked_address", f"{host} resolves to a non-public address; the SSRF guard blocked it")
    if isinstance(e, httpx.HTTPStatusError):
        code = e.response.status_code
        hint = {403: "refused (bot protection or geo/IP block)", 404: "not found (feed moved?)", 429: "rate limited"}.get(code, "")
        return FeedFailure(f"http_{code}", f"HTTP {code} {hint}".strip(), code)
    if isinstance(e, httpx.TimeoutException):
        return FeedFailure("timeout", "Timed out")
    if isinstance(e, ValueError):
        return FeedFailure("not_a_feed", str(e) or "Response is not an RSS/Atom feed")
    return FeedFailure("network", f"{type(e).__name__}: {str(e)[:120]}")


def _retryable(f: FeedFailure) -> bool:
    return f.kind in ("timeout", "network") or (f.status in RETRY_STATUS)


def kev_to_feed(body: bytes, days: int = 30, at: datetime | None = None) -> feedparser.FeedParserDict:
    """CISA KEV JSON -> feed-like entries, one per vulnerability added in the last `days` (newest first)."""
    data = json.loads(body)
    cutoff = ((at or now()) - timedelta(days=days)).date().isoformat()
    entries = []
    for v in sorted(data.get("vulnerabilities", []), key=lambda x: x.get("dateAdded", ""), reverse=True):
        added = v.get("dateAdded", "")
        if added < cutoff or not v.get("cveID"):
            continue
        cve = v["cveID"].upper()
        d = datetime.strptime(added, "%Y-%m-%d").replace(hour=12, tzinfo=timezone.utc)
        tags = [{"term": "CISA KEV"}] + ([{"term": "ransomware"}] if v.get("knownRansomwareCampaignUse") == "Known" else [])
        entries.append(feedparser.FeedParserDict({
            "title": f"CISA adds {cve} to KEV: {v.get('vulnerabilityName') or (v.get('vendorProject', '') + ' ' + v.get('product', '')).strip()}",
            "link": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "summary": (f"{v.get('vendorProject', '')} {v.get('product', '')}: {v.get('shortDescription', '')} "
                        f"Required action: {v.get('requiredAction', '')} Due {v.get('dueDate', '')}.").strip(),
            "published_parsed": d.timetuple(), "tags": tags, "kev": True, "kev_cve": cve,
            "kev_vendor_product": f"{v.get('vendorProject', '')} {v.get('product', '')}".strip(),
        }))
    return feedparser.FeedParserDict({"entries": entries, "bozo": False})


def _parse(v: dict, body: bytes):
    if v.get("kind") == "kev_json":
        return kev_to_feed(body)
    feed = feedparser.parse(body)
    if not feed.entries and feed.bozo:  # e.g. a moved feed answering 200 with an HTML page
        raise ValueError("Response is not an RSS/Atom feed (HTML page or error)")
    return feed


def fetch_vendor(v: dict, prev: dict | None = None, sleep=time.sleep, get=None) -> tuple[object, dict]:
    """Fetch one vendor's feed with retries, UA rotation, conditional requests and fallbacks.
    Returns (parsed feed, health entry). Raises FeedFailure (with .health attached) when nothing usable was obtained.
    `get(url, headers) -> httpx.Response` is injectable for tests."""
    from .sources import guarded_client, guarded_get

    prev = prev or {}
    validators = dict(prev.get("validators") or {})  # url -> {etag, last_modified}
    urls = [u for u in [v.get("feed")] + list(v.get("feed_fallbacks", [])) if u]
    rot = random.randrange(len(USER_AGENTS))
    attempts: list[dict] = []
    last: FeedFailure | None = None

    def default_get(url: str, headers: dict) -> httpx.Response:
        with guarded_client(15) as client:
            client.headers.update(headers)
            r, _ = guarded_get(client, url)
            return r

    get = get or default_get
    for ui, url in enumerate(urls):
        for attempt in range(MAX_ATTEMPTS):
            ua_label, ua = USER_AGENTS[(rot + len(attempts)) % len(USER_AGENTS)]
            headers = {"User-Agent": ua, "Accept": ACCEPT, "Accept-Language": "en-US,en;q=0.8", "Cache-Control": "no-cache"}
            val = validators.get(url) or {}
            cache = _cache_path(v["id"], url)
            if cache.exists():
                if val.get("etag"):
                    headers["If-None-Match"] = val["etag"]
                if val.get("last_modified"):
                    headers["If-Modified-Since"] = val["last_modified"]
            try:
                r = get(url, headers)
                if getattr(r, "status_code", 200) == 304 and cache.exists():
                    feed = _parse(v, cache.read_bytes())
                    served = "not_modified"
                else:
                    r.raise_for_status()
                    feed = _parse(v, r.content)
                    cache.write_bytes(r.content)
                    hdrs = getattr(r, "headers", {}) or {}
                    validators[url] = {"etag": hdrs.get("etag"), "last_modified": hdrs.get("last-modified")}
                    served = "network"
                attempts.append({"url": url, "ua": ua_label, "result": "ok" if served == "network" else "304"})
                return feed, {"url_used": url, "used_fallback": ui > 0, "served_from": served, "attempts": attempts,
                              "entries": len(feed.entries), "validators": validators}
            except Exception as e:  # noqa: BLE001
                f = _classify(e, url)
                last = f
                attempts.append({"url": url, "ua": ua_label, "result": f.kind})
                if not _retryable(f) or attempt == MAX_ATTEMPTS - 1:
                    break
                wait = BACKOFF_S * (2 ** attempt)
                if isinstance(e, httpx.HTTPStatusError):
                    ra = e.response.headers.get("retry-after", "")
                    if ra.isdigit():
                        wait = min(MAX_RETRY_AFTER_S, max(wait, float(ra)))
                sleep(wait)
    # Every URL failed: serve the last good body if it is recent enough.
    for url in urls:
        cache = _cache_path(v["id"], url)
        if cache.exists() and now() - datetime.fromtimestamp(cache.stat().st_mtime, timezone.utc) < timedelta(hours=STALE_HOURS):
            try:
                feed = _parse(v, cache.read_bytes())
            except Exception:  # noqa: BLE001
                continue
            return feed, {"url_used": url, "used_fallback": url != urls[0], "served_from": "stale_cache", "attempts": attempts,
                          "entries": len(feed.entries), "validators": validators,
                          "error_kind": last.kind if last else None, "error": last.detail if last else None}
    failure = last or FeedFailure("network", "No feed URL configured")
    failure.health = {"attempts": attempts, "validators": validators}  # type: ignore[attr-defined]
    raise failure


def _status(entry: dict, at: datetime) -> str:
    """healthy: primary URL answered directly. degraded: a fallback, the stale cache or a recent success carried it.
    failing: nothing usable now and no success in STALE_HOURS."""
    if entry.get("ok"):
        if entry.get("used_fallback") or entry.get("served_from") == "stale_cache":
            return "degraded"
        return "degraded" if any(a["result"] not in ("ok", "304") for a in entry.get("attempts", [])) else "healthy"
    last_ok = entry.get("last_success")
    if last_ok and at - datetime.fromisoformat(last_ok) < timedelta(hours=STALE_HOURS):
        return "degraded"
    return "failing"


def _record(health: dict, v: dict, ok: bool, info: dict, at: datetime) -> None:
    e = dict(health.get(v["id"]) or {})
    e.update({"vendor_id": v["id"], "name": v.get("name", v["id"]), "primary_url": v.get("feed"), "fallback_urls": v.get("feed_fallbacks", []),
              "last_attempt": at.isoformat(), "ok": ok, "attempts": info.get("attempts", []),
              "validators": info.get("validators", e.get("validators", {}))})
    if ok:
        e.update({"last_success": at.isoformat(), "url_used": info["url_used"], "used_fallback": info["used_fallback"],
                  "served_from": info["served_from"], "entries": info["entries"], "consecutive_failures": 0,
                  "error_kind": info.get("error_kind"), "error": info.get("error")})
    else:
        e.update({"served_from": None, "used_fallback": False, "consecutive_failures": int(e.get("consecutive_failures") or 0) + 1,
                  "error_kind": info.get("error_kind"), "error": info.get("error")})
    e["status"] = _status(e, at)
    health[v["id"]] = e


def pull_all(vendors: list[dict], record_health: bool = True) -> list[tuple[dict, object, Exception | None]]:
    """Fetch every vendor in parallel: [(vendor, parsed feed or None, error or None)], updating feed health."""
    vendors = [v for v in vendors if v.get("feed")]
    try:
        with SessionLocal() as db:
            prev = dict((db.get(Setting, HEALTH_KEY) or Setting(value={})).value or {})
    except Exception:  # noqa: BLE001 - no database (scripts, early startup): fetch without health history
        prev, record_health = {}, False

    def one(v: dict):
        try:
            feed, info = fetch_vendor(v, prev.get(v["id"]))
            return v, feed, None, info
        except FeedFailure as f:
            return v, None, f, {**getattr(f, "health", {}), "error_kind": f.kind, "error": f.detail}
        except Exception as e:  # noqa: BLE001 - one bad feed must not stop the rest
            f = _classify(e, v.get("feed", ""))
            return v, None, f, {"error_kind": f.kind, "error": f.detail}

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(one, vendors))
    if record_health:
        at = now()
        with _state_lock, SessionLocal() as db:
            row = db.get(Setting, HEALTH_KEY)
            health = dict((row.value if row else None) or {})
            for v, feed, err, info in results:
                _record(health, v, err is None, info, at)
            if row is None:
                db.add(Setting(key=HEALTH_KEY, value=health))
            else:
                row.value = health
            db.commit()
    return [(v, feed, err) for v, feed, err, _ in results]


def health(db: Session) -> list[dict]:
    from .sources import VENDORS

    h = (db.get(Setting, HEALTH_KEY) or Setting(value={})).value or {}
    out = []
    for v in VENDORS:
        if not v.get("feed"):
            continue
        e = h.get(v["id"]) or {}
        out.append({"vendor_id": v["id"], "name": v["name"], "kind": v.get("kind", "rss"), "government": v["id"] in GOV_VENDORS,
                    "reliability": v["reliability"], "primary_url": v["feed"], "fallback_urls": v.get("feed_fallbacks", []),
                    "status": e.get("status", "unknown"), "last_success": e.get("last_success"), "last_attempt": e.get("last_attempt"),
                    "url_used": e.get("url_used"), "used_fallback": bool(e.get("used_fallback")), "served_from": e.get("served_from"),
                    "entries": e.get("entries"), "error_kind": e.get("error_kind"), "error": e.get("error"),
                    "consecutive_failures": e.get("consecutive_failures", 0), "attempts": e.get("attempts", [])[-6:],
                    "conditional": any((x or {}).get("etag") or (x or {}).get("last_modified") for x in (e.get("validators") or {}).values())})
    return out


# ------------------------------------------------------------------ ingestion into feed_item

_TAGS = re.compile(r"<[^>]+>")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_ingest_lock = threading.Lock()


def ingest(pulled=None, at: datetime | None = None) -> dict:
    """Pull every feed and upsert the articles of the last KEEP_DAYS into feed_item. `pulled` (tests) replaces the pull."""
    from . import intake, sources

    if not _ingest_lock.acquire(blocking=False):
        return {"ok": False, "error": "Feed ingestion is already running"}
    try:
        at = at or now()
        if pulled is None:
            pulled = pull_all(sources.VENDORS)
        cutoff = at - timedelta(days=KEEP_DAYS)
        added = updated = 0
        with SessionLocal() as db:
            for v, feed, err in pulled:
                if err is not None or feed is None:
                    continue
                for e in feed.entries[:80]:
                    link, title = e.get("link", ""), (e.get("title") or "").strip()
                    if not re.match(r"https?://", link or "", re.I) or not title or not e.get("published_parsed"):
                        continue
                    pub = datetime(*e.published_parsed[:6], tzinfo=timezone.utc)
                    if pub < cutoff or pub > at + timedelta(hours=6):
                        continue
                    key = sources.canonical(link)[:500]
                    summary = " ".join(html.unescape(_TAGS.sub(" ", e.get("summary") or "")).split())[:800]
                    text = f"{title} {summary} {' '.join(t.get('term', '') for t in e.get('tags', []))}"
                    actors, malware = intake._names(db, text)
                    row = db.get(FeedItem, key)
                    vals = {"vendor_id": v["id"], "url": link, "title": title[:400], "summary": summary, "published": pub,
                            # A KEV entry is about exactly one CVE; its description may name others in a chain.
                            "cves": [e["kev_cve"]] if e.get("kev_cve") else sorted({c.upper() for c in CVE_RE.findall(text)}),
                            "actors": actors, "malware": malware}
                    if row is None:
                        db.add(FeedItem(id=key, fetched_at=at, **vals))
                        added += 1
                    else:
                        for k, val in vals.items():
                            setattr(row, k, val)
                        updated += 1
            db.query(FeedItem).filter(FeedItem.published < cutoff).delete()
            result = {"ok": True, "at": at.isoformat(), "added": added, "updated": updated,
                      "feeds_ok": sum(1 for _, f, e in pulled if e is None and f is not None), "feeds_total": len(pulled)}
            row = db.get(Setting, INGEST_KEY)
            if row is None:
                db.add(Setting(key=INGEST_KEY, value=result))
            else:
                row.value = result
            db.commit()
        log.info("feeds: ingested %d new, %d updated from %d/%d feeds", added, updated, result["feeds_ok"], len(pulled))
        return result
    finally:
        _ingest_lock.release()
