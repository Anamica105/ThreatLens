"""Daily emerging-threat digest.

Once a day the scheduler:
1. pulls every allow-listed vendor RSS feed (sources.VENDORS) and keeps what was published in the lookback window,
2. tags each article with the CVEs, actors and malware it names and clusters articles that share one, so the same
   threat reported by three vendors becomes one item,
3. ranks the clusters (vendor corroboration, CVE, government advisory, named actor/malware, recency) and drops the ones
   already sent in the last SEEN_DAYS,
4. optionally runs the normal research pipeline on the top few for the digest workspace (same code path as
   POST /api/research, so each becomes an ordinary draft research record with sources, ATT&CK, IoCs and queries),
5. emails one HTML digest (summary, key IoCs, the workspace's hunt queries, link to the full report) with an IoC CSV
   per researched threat, over SMTP, or saves it as an .eml when SMTP is not configured.

Feed text is untrusted third-party content: it is only regex-scanned and shown back (auto-escaped); nothing in it is
followed or fetched here. The pipeline applies its own guardrails when it reads the linked articles.

State lives in the `setting` table: ``digest_state`` (last run) and ``digest_seen`` (cluster keys already sent).
"""

from __future__ import annotations

import hashlib
import html
import logging
import re
import smtplib
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import make_msgid
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy.orm import Session

from . import attack, intake, ioc, llm, sources
from .config import get_settings
from .db import SessionLocal
from .detection import PLATFORM_BY_ID
from .models import Research, Run, Setting, User, Workspace
from .records import log_activity

log = logging.getLogger(__name__)

STATE_KEY = "digest_state"
SEEN_KEY = "digest_seen"
SEEN_DAYS = 7
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_TAGS = re.compile(r"<[^>]+>")

_env = Environment(loader=FileSystemLoader(Path(__file__).parent / "exports" / "templates"), autoescape=select_autoescape(["html"]))
_lock = threading.Lock()


def now() -> datetime:
    return datetime.now(timezone.utc)


def _setting(db: Session, key: str) -> dict:
    row = db.get(Setting, key)
    return dict(row.value or {}) if row else {}


def _put(db: Session, key: str, value: dict) -> None:
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value  # reassign: JSON columns are not mutation-tracked


def _norm_title(t: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (t or "").lower()).strip()[:80]


# ------------------------------------------------------------------ 1-3: collect, cluster, rank


def feed_articles(db: Session, pulled, since: datetime) -> list[dict]:
    """Articles from parsed feeds published after `since`, each tagged with the entities it names."""
    out, seen = [], set()
    for v, feed, err in pulled:
        if err is not None or feed is None:
            log.warning("digest: %s feed unavailable (%s)", v["name"], type(err).__name__)
            continue
        for e in feed.entries[:60]:
            link, title = e.get("link", ""), (e.get("title") or "").strip()
            if not re.match(r"https?://", link, re.I) or not title or not e.get("published_parsed"):
                continue
            pub = datetime(*e.published_parsed[:6], tzinfo=timezone.utc)
            key = sources.canonical(link)
            if pub < since or key in seen:
                continue
            seen.add(key)
            summary = " ".join(html.unescape(_TAGS.sub(" ", e.get("summary") or "")).split())[:600]
            text = f"{title} {summary} {' '.join(t.get('term', '') for t in e.get('tags', []))}"
            actors, malware = intake._names(db, text)
            out.append({"url": link, "title": title, "summary": summary, "published": pub, "publisher": v["name"],
                        "vendor_id": v["id"], "reliability": v["reliability"],
                        "cves": sorted({c.upper() for c in CVE_RE.findall(text)}), "actors": actors, "malware": malware})
    return out


SIM_THRESHOLD = 0.70  # cosine over title + entity tokens, for the actor/malware rule
ENTITY_WINDOW = timedelta(hours=48)
GOV_VENDORS = {"cisa", "cisa_kev", "ncsc", "certeu", "acsc"}
_STOP = set("""a an and are as at be by for from has have in into is it its new of on or over the their this to via was were
with after against amid more now how what why who will can could than that these those our your you we they he she update
updated report reports reported research analysis blog post week weekly threat threats security attack attacks campaign""".split())
_WORD = re.compile(r"[a-z0-9][a-z0-9._-]*[a-z0-9]|[a-z0-9]")


def _keys(a: dict) -> set[str]:
    ks = {f"cve:{c}" for c in a["cves"]} | {f"actor:{x.lower()}" for x in a["actors"]} | {f"malware:{x.lower()}" for x in a["malware"]}
    return ks | {f"url:{sources.canonical(a['url'])}"} | ({f"title:{_norm_title(a['title'])}"} if not ks else set())


def _tokens(text: str) -> list[str]:
    out = []
    for w in _WORD.findall((text or "").lower()):
        if w in _STOP or len(w) < 3:
            continue
        out.append(w[:-1] if len(w) > 4 and w.endswith("s") and not w.endswith("ss") else w)
    return out


def _vector(a: dict, ignore: set[str]) -> dict[str, float]:
    """Title tokens plus entity tokens (CVEs and other names, weighted 2x), minus `ignore` (the shared actor/malware name:
    it is the precondition of the rule, so it must not also count as evidence of similarity)."""
    v: dict[str, float] = {}
    for t in _tokens(a["title"]):
        if t not in ignore:
            v[t] = v.get(t, 0) + 1.0
    for e in a["cves"] + a["actors"] + a["malware"]:
        for t in _tokens(e) or [e.lower()]:
            if t not in ignore:
                v[t] = v.get(t, 0) + 2.0
    return v


def similarity(a: dict, b: dict) -> float:
    """Cosine similarity of title + entity tokens, excluding the actor/malware names both articles share."""
    shared = {x.lower() for x in a["actors"] + a["malware"]} & {x.lower() for x in b["actors"] + b["malware"]}
    ignore = {t for name in shared for t in (_tokens(name) or [name])}
    va, vb = _vector(a, ignore), _vector(b, ignore)
    dot = sum(w * vb.get(t, 0.0) for t, w in va.items())
    na = sum(w * w for w in va.values()) ** 0.5
    nb = sum(w * w for w in vb.values()) ** 0.5
    return round(dot / (na * nb), 3) if na and nb else 0.0


def _sentences(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+", text or "") if len(s.strip()) > 25]


def _summary(arts: list[dict], publishers: list[str]) -> str:
    """Two-sentence extractive summary: the lead of the most reliable article, then the most novel lead from a different
    publisher (or a coverage sentence when no other publisher adds anything)."""
    def lead(a: dict) -> str:
        s = _sentences(a["summary"])
        text = s[0] if s else a["title"].rstrip(".") + "."
        return text if len(text) <= 260 else text[:257].rsplit(" ", 1)[0] + "…"

    first = lead(arts[0])
    seen = set(_tokens(first))
    best, novelty = None, 0.0
    for a in arts[1:]:
        if a["publisher"] == arts[0]["publisher"]:
            continue
        cand = lead(a)
        toks = set(_tokens(cand))
        n = len(toks - seen) / max(1, len(toks))
        if n > novelty:
            best, novelty = cand, n
    if best and novelty >= 0.4:
        return f"{first} {best}"
    others = [p for p in publishers if p != arts[0]["publisher"]]
    return f"{first} Also covered by {', '.join(others[:3])}{' and others' if len(others) > 3 else ''}." if others else first


def cluster(articles: list[dict], at: datetime | None = None) -> list[dict]:
    """Group articles into DigestClusters (union-find) when they share
      1. an identical CVE id, or
      2. an actor / malware family name AND title+entity cosine similarity >= SIM_THRESHOLD, published within 48 h,
      3. (syndication) an identical normalised title,
    then score and rank: independent vendors, government advisories (CISA, NCSC, CERT-EU, ACSC), KEV, CVE, recency."""
    at = at or now()
    n = len(articles)
    parent = list(range(n))
    reasons: dict[int, set[str]] = {}

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i: int, j: int, why: str) -> None:
        ri, rj = find(i), find(j)
        merged = reasons.pop(ri, set()) | reasons.pop(rj, set()) | {why}
        if ri != rj:
            parent[ri] = rj
        reasons[rj] = merged

    owner: dict[str, int] = {}
    for i, a in enumerate(articles):
        for c in a["cves"]:
            if f"cve:{c}" in owner:
                union(i, owner[f"cve:{c}"], f"shared {c}")
            else:
                owner[f"cve:{c}"] = i
        t = f"title:{_norm_title(a['title'])}"
        if t in owner:
            union(i, owner[t], "same headline")
        else:
            owner[t] = i
    for i in range(n):
        a = articles[i]
        names_a = {x.lower() for x in a["actors"] + a["malware"]}
        if not names_a:
            continue
        for j in range(i + 1, n):
            b = articles[j]
            shared = names_a & {x.lower() for x in b["actors"] + b["malware"]}
            if not shared or abs(a["published"] - b["published"]) > ENTITY_WINDOW or find(i) == find(j):
                continue
            s = similarity(a, b)
            if s >= SIM_THRESHOLD:
                name = next(x for x in a["actors"] + a["malware"] if x.lower() in shared)
                union(i, j, f"{name} + {s:.2f} similarity")

    groups: dict[int, list[dict]] = {}
    for i, a in enumerate(articles):
        groups.setdefault(find(i), []).append(a)

    out = []
    for root, arts in groups.items():
        arts.sort(key=lambda a: (a["reliability"], a["published"]))  # A before B, then earliest first
        cves = sorted({c for a in arts for c in a["cves"]})
        actors = list(dict.fromkeys(x for a in arts for x in a["actors"]))
        malware = list(dict.fromkeys(x for a in arts for x in a["malware"]))
        publishers = list(dict.fromkeys(a["publisher"] for a in arts))
        vendors = list(dict.fromkeys(a.get("vendor_id") or a["publisher"] for a in arts))
        gov = list(dict.fromkeys(a["publisher"] for a in arts if a.get("vendor_id") in GOV_VENDORS or a["reliability"] == "A"))
        kev = any(a.get("vendor_id") == "cisa_kev" for a in arts)
        newest = max(a["published"] for a in arts)
        first_seen = min(a["published"] for a in arts)
        why = []
        score = 3 * len(vendors)
        if len(vendors) > 1:
            why.append(f"reported by {len(vendors)} independent publishers")
        if gov:
            score += 4 * len(gov)
            why.append("government advisory")
        if kev:
            score += 3
            why.append("CISA KEV addition")
        if cves:
            score += 2
            why.append("names a CVE")
        if actors or malware:
            score += 1
            why.append("named actor or malware")
        if at - newest <= timedelta(hours=12):
            score += 1
            why.append("published in the last 12 h")
        # Prefer a vendor's own headline over a generated KEV title.
        lead = next((a for a in arts if a.get("vendor_id") != "cisa_kev"), arts[0])
        label = " · ".join((cves[:2] + actors[:1] + malware[:1])) or lead["title"]
        oldest = min(arts, key=lambda a: a["published"])
        out.append({
            "id": "DC-" + hashlib.sha1(sources.canonical(oldest["url"]).encode()).hexdigest()[:10],
            "key": sorted(set().union(*(_keys(a) for a in arts))), "title": lead["title"], "label": label, "score": score,
            "why": why, "grouped_by": sorted(reasons.get(root, set())),
            "summary": _summary([lead] + [a for a in arts if a is not lead], publishers),
            "cves": cves, "actors": actors, "malware": malware, "publishers": publishers, "independent_vendors": len(vendors),
            "government": gov, "kev": kev, "newest": newest, "first_seen": first_seen, "articles": arts,
        })
    out.sort(key=lambda c: (c["score"], c["newest"]), reverse=True)
    return out


def pick(db: Session, clusters: list[dict], limit: int, at: datetime | None = None) -> list[dict]:
    """Top `limit` clusters none of whose keys went out in the last SEEN_DAYS."""
    at = at or now()
    cutoff = (at - timedelta(days=SEEN_DAYS)).isoformat()
    seen = {k for k, ts in _setting(db, SEEN_KEY).items() if ts >= cutoff}
    return [c for c in clusters if not seen.intersection(c["key"])][:limit]


def remember(db: Session, threats: list[dict], at: datetime | None = None) -> None:
    at = at or now()
    cutoff = (at - timedelta(days=SEEN_DAYS)).isoformat()
    seen = {k: ts for k, ts in _setting(db, SEEN_KEY).items() if ts >= cutoff}
    seen.update({k: at.isoformat() for t in threats for k in t["key"]})
    _put(db, SEEN_KEY, seen)


# ------------------------------------------------------------------ 4: research


def digest_workspace(db: Session) -> Workspace | None:
    wid = get_settings().digest_workspace_id
    return (db.get(Workspace, wid) if wid else None) or db.query(Workspace).order_by(Workspace.created_at, Workspace.id).first()


def _system_user(db: Session) -> User | None:
    return (db.query(User).filter(User.role.in_(["admin", "lead"])).order_by(User.id).first()
            or db.query(User).order_by(User.id).first())


def research(threat: dict, ws: Workspace) -> str | None:
    """Run the full pipeline on one threat (synchronously, in this thread). Returns the research id."""
    from .pipeline import runner
    from .routers import research as research_router
    from .routers.intake import _platforms_for

    s = get_settings()
    with SessionLocal() as db:
        user = _system_user(db)
        if user is None:
            return None
        lines = [threat["title"]]
        if threat["cves"] or threat["actors"] or threat["malware"]:
            lines.append("Entities: " + ", ".join(threat["cves"] + threat["actors"] + threat["malware"]))
        lines += [f"- {a['publisher']}: {a['title']}" for a in threat["articles"][:5]]
        body = research_router.NewRun(
            seed="\n".join(lines), seed_urls=[a["url"] for a in threat["articles"][:10]], workspace_ids=[ws.id],
            platforms=_platforms_for(db, [ws.id]), depth=s.digest_depth if s.digest_depth in sources.DEPTH_SOURCES else "quick",
            tlp=ws.default_tlp or "AMBER", draft=True)
        out = research_router.create_research(body, db=db, user=user)
        log_activity(db, out["id"], "created", f"Created by the daily emerging-threat digest ({threat['label']})", user.id)
        db.commit()
    runner.execute_run(out["run_id"])
    return out["id"]


# ------------------------------------------------------------------ 5: render and send


def _threat_view(db: Session, t: dict, ws: Workspace | None, max_queries: int) -> dict:
    from .exports import context as export_ctx

    view = {**t, "newest": export_ctx.fmt_utc(t["newest"]), "research": None}
    rid = t.get("research_id")
    r = db.get(Research, rid) if rid else None
    if r is None or not r.record:
        view["failed"] = bool(rid)
        view["report_url"] = f"{get_settings().web_base_url}/research/{rid}" if rid else None
        return view
    vm = export_ctx.build(db, r, ws.id if ws else None)
    view["report_url"] = vm["report_url"]
    run = db.query(Run).filter_by(research_id=r.id).order_by(Run.started_at.desc().nullslast()).first()
    if vm["tlp"] == "RED":  # never email TLP:RED content; point at the report instead
        view["research"] = {"id": r.id, "tlp": "RED", "redacted": True}
        return view
    rec = vm["rec"]
    queries = [q for q in vm["hunt_queries"] if q.get("origin") != "reference"]
    view["research"] = {
        "id": r.id, "tlp": vm["tlp"], "redacted": False, "sev": vm["sev"], "confidence": rec.get("confidence") or r.confidence,
        "status": r.status, "offline": bool(run and run.mode == "offline"),
        "summary": [p for p in (rec.get("executive_summary") or "").split("\n\n") if p.strip()][:3],
        "ttps": [{"id": tid, "name": (attack.technique(tid) or {}).get("name", "")}
                 for tid in dict.fromkeys(m["technique_id"] for m in vm["top_ttps"])],
        "iocs": [{"type": i["type"], "value": ioc.defang(i["value"], i["type"]), "verdict": i.get("verdict") or "unknown"}
                 for i in vm["key_iocs"]],
        "n_iocs": len(rec.get("iocs", [])),
        "queries": [{"title": q.get("title") or q["id"], "type": q.get("type", ""), "platform": PLATFORM_BY_ID.get(q["platform"], {}).get("name", q["platform"]),
                     "body": q.get("body", "")} for q in queries[:max_queries]],
        "n_queries": len(queries),
        "recs": [x["action"] for x in rec.get("recommendations", []) if x.get("horizon") == "immediate"][:4],
        "csv": _iocs_csv(vm) if rec.get("iocs") else None,
    }
    return view


def _iocs_csv(vm: dict) -> bytes:
    from .exports import render

    return render.iocs_csv(vm)


def render(db: Session, threats: list[dict], ws: Workspace | None, at: datetime | None = None) -> tuple[str, str, str, list[dict]]:
    """(subject, html, text, per-threat views) for the digest email."""
    s = get_settings()
    at = at or now()
    views = [_threat_view(db, t, ws, s.digest_max_queries) for t in threats]
    day = at.strftime("%d %b %Y")
    subject = f"[ThreatLens] Emerging threats · {day} · {len(views)} item{'s' if len(views) != 1 else ''}"
    body = _env.get_template("digest.html").render(threats=views, day=day, client=ws.name if ws else "All workspaces",
                                                    lookback=s.digest_lookback_hours, web=s.web_base_url, researched=s.digest_auto_research)
    text = [f"ThreatLens emerging-threat digest, {day}", ""]
    if not views:
        text.append("Nothing new in the vendor feeds that has not already been sent in the last week.")
    for i, v in enumerate(views, 1):
        text += [f"{i}. {v['title']}", f"   {v['label']} | {', '.join(v['publishers'])} | why: {', '.join(v['why'])}"]
        if v["report_url"]:
            text.append(f"   Report: {v['report_url']}")
        text += [f"   - {a['url']}" for a in v["articles"][:5]] + [""]
    text.append("Automated research drafts are unreviewed. Verify against the sources before any client use.")
    return subject, body, "\n".join(text), views


def build_message(subject: str, body_html: str, body_text: str, views: list[dict]) -> EmailMessage:
    s = get_settings()
    msg = EmailMessage(policy=SMTP)
    msg["Subject"] = subject
    msg["From"] = s.smtp_from
    msg["To"] = ", ".join(recipients())
    msg["Message-ID"] = make_msgid(domain="threatlens.local")
    msg.set_content(body_text)
    msg.add_alternative(body_html, subtype="html")
    for v in views:
        r = v.get("research") or {}
        if r.get("csv"):
            msg.add_attachment(r["csv"], maintype="text", subtype="csv", filename=f"{r['id']}-iocs.csv")
    return msg


def recipients() -> list[str]:
    return [x.strip() for x in get_settings().digest_recipients.split(",") if x.strip()]


def send(msg: EmailMessage) -> str:
    """Send over SMTP; with no SMTP_HOST (or no recipients) save an .eml instead. Returns where it went."""
    s = get_settings()
    if not s.smtp_host or not recipients():
        folder = s.data_dir / "exports" / "digests"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"digest-{now().strftime('%Y%m%d-%H%M%S')}.eml"
        path.write_bytes(bytes(msg))
        return f"saved {path}"
    ctx = ssl.create_default_context()
    if s.smtp_port == 465:
        server = smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=30, context=ctx)
    else:
        server = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=30)
    with server:
        if s.smtp_port != 465 and s.smtp_starttls:
            server.starttls(context=ctx)
        if s.smtp_user:
            server.login(s.smtp_user, s.smtp_password)
        server.send_message(msg)
    return f"sent to {len(recipients())} recipient(s)"


# ------------------------------------------------------------------ orchestration and scheduler


def run_digest(dry_run: bool = False, pulled=None, at: datetime | None = None) -> dict:
    """One digest end to end. `dry_run` skips research and sending and returns the rendered email for preview.
    `pulled` (tests) replaces the live feed pull."""
    if not _lock.acquire(blocking=False):
        return {"ok": False, "error": "A digest is already running"}
    s = get_settings()
    at = at or now()
    started = now()
    try:
        if pulled is None:
            pulled = sources.pull_feeds(sources.VENDORS)
        with SessionLocal() as db:
            articles = feed_articles(db, pulled, at - timedelta(hours=s.digest_lookback_hours))
            from .source_registry import tier_of

            # Standalone Digest alerts need a Tier-1 (verified publisher) source in the cluster.
            verified = [c for c in cluster(articles, at) if any(tier_of(a.get("vendor_id", "")) == "tier1_verified" for a in c["articles"])]
            threats = pick(db, verified, max(1, s.digest_max_threats), at)
            ws = digest_workspace(db)
        if s.digest_auto_research and not dry_run and ws is not None:
            for t in threats:
                try:
                    t["research_id"] = research(t, ws)
                except Exception:  # noqa: BLE001 - one failed run must not stop the digest
                    log.exception("digest: research failed for %s", t["label"])
                    t["research_id"] = None
        with SessionLocal() as db:
            ws = db.get(Workspace, ws.id) if ws else None
            subject, body_html, body_text, views = render(db, threats, ws, at)
            result = {"ok": True, "at": at.isoformat(), "articles": len(articles), "subject": subject,
                      "threats": [{"label": t["label"], "title": t["title"], "score": t["score"], "why": t["why"],
                                   "publishers": t["publishers"], "research_id": t.get("research_id")} for t in threats]}
            if dry_run:
                return {**result, "html": body_html, "text": body_text, "dry_run": True}
            result["delivery"] = send(build_message(subject, body_html, body_text, views))
            remember(db, threats, at)
            result["seconds"] = round((now() - started).total_seconds(), 1)
            _put(db, STATE_KEY, {**_setting(db, STATE_KEY), "last_date": at.date().isoformat(), "last_run": result})
            db.commit()
            log.info("digest: %s (%d threat(s))", result["delivery"], len(threats))
            return result
    except Exception as e:  # noqa: BLE001
        log.exception("digest failed")
        if not dry_run:
            with SessionLocal() as db:
                _put(db, STATE_KEY, {**_setting(db, STATE_KEY), "last_error": {"at": at.isoformat(), "error": str(e)[:400]}})
                db.commit()
        return {"ok": False, "error": str(e)[:400]}
    finally:
        _lock.release()


def due(at: datetime, last_date: str | None) -> bool:
    hh, _, mm = (get_settings().digest_time_utc or "06:30").partition(":")
    slot = at.replace(hour=int(hh), minute=int(mm or 0), second=0, microsecond=0)
    return at >= slot and last_date != at.date().isoformat()


def _ingest_due(at: datetime, last: str | None) -> bool:
    if not get_settings().feeds_auto_ingest:
        return False
    return not last or at - datetime.fromisoformat(last) >= timedelta(minutes=max(10, get_settings().feeds_refresh_minutes))


def _loop() -> None:
    """One scheduler thread, ticking every minute: feed ingestion, overnight auto-research rules, the daily email."""
    from . import autorun, feeds

    while True:
        s = get_settings()
        try:
            with SessionLocal() as db:
                last_ingest = (_setting(db, feeds.INGEST_KEY) or {}).get("at")
            if _ingest_due(now(), last_ingest):
                feeds.ingest()
        except Exception:  # noqa: BLE001 - keep the scheduler alive
            log.exception("feed ingestion tick failed")
        if s.autorun_enabled:
            try:
                autorun.tick()
            except Exception:  # noqa: BLE001
                log.exception("auto-research tick failed")
        if s.digest_enabled:
            try:
                with SessionLocal() as db:
                    last = _setting(db, STATE_KEY).get("last_date")
                if due(now(), last):
                    run_digest()
            except Exception:  # noqa: BLE001
                log.exception("digest scheduler tick failed")
        time.sleep(60)


_started = False


def start_scheduler() -> None:
    """Start the scheduler thread (single API process only; see README): feeds, auto-research rules, daily email."""
    global _started
    s = get_settings()
    if _started or not (s.digest_enabled or s.feeds_auto_ingest or s.autorun_enabled):
        return
    _started = True
    threading.Thread(target=_loop, name="threatlens-scheduler", daemon=True).start()
    if s.digest_enabled:
        log.info("digest: scheduled daily at %s UTC for %s (LLM %s)", s.digest_time_utc,
                 ", ".join(recipients()) or "no recipients (saving .eml)", "on" if llm.available() else "off, offline mode")
    log.info("scheduler: feed ingestion %s, auto-research rules %s", f"every {s.feeds_refresh_minutes} min" if s.feeds_auto_ingest else "off",
             "on" if s.autorun_enabled else "off")


def status(db: Session) -> dict:
    s = get_settings()
    ws = digest_workspace(db)
    return {"enabled": s.digest_enabled, "time_utc": s.digest_time_utc, "recipients": recipients(),
            "workspace": {"id": ws.id, "name": ws.name} if ws else None, "max_threats": s.digest_max_threats,
            "lookback_hours": s.digest_lookback_hours, "auto_research": s.digest_auto_research, "depth": s.digest_depth,
            "smtp_configured": bool(s.smtp_host), "llm": llm.available(), **_setting(db, STATE_KEY)}
