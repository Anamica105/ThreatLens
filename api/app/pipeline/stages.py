"""The ten pipeline stages (spec section 2). Each returns (artifact, badge).

Every stage has an LLM path (Claude, structured outputs) and an offline path
(regex + heuristics + canned templates) so the product works without an API key.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from .. import attack, detection, llm, osint, vulns
from ..client_assets import AssetIndex
from ..ioc_lifecycle import suppression
from ..config import get_settings
from ..db import SessionLocal
from ..ioc import (KNOWN_GOOD_HASHES_SETTING, _in_allow_list, _is_public_ip, defang, extract as extract_iocs,
                   known_good_hash, refang)
from ..models import Actor, Ioc, MalwareTool, Research, Setting, Workspace
from ..records import (applicability, apply_ioc_review, coverage_gaps, ensure_results, hidden_from_hunts, ioc_key,
                       library_overrides_by_key, log_activity, mitre_source_ids, next_id, opportunity_source_ids,
                       save_record, sort_sids, spec_key, step_index)
from ..sources import VENDORS, canonical, discover, fetch, relevance, tier2_cve_sources, vendor_for_url
from .runner import STAGES, Ctx, StageWarning
from . import schemas as SC
from .templates import TECHNIQUE_OPPORTUNITIES

ACTOR_PATTERNS = [
    r"\bStorm-\d{4}\b", r"\bAPT ?\d{1,3}\b", r"\bUNC\d{3,5}\b", r"\bTA\d{3,4}\b", r"\bFIN\d{1,2}\b", r"\bCL-[A-Z]{3}-\d{4}\b",
    r"\b[A-Z][a-z]+ (?:Typhoon|Blizzard|Sandstorm|Sleet|Tempest|Hail|Rain|Flood|Cyclone|Tsunami|Dust)\b",
    r"\b[A-Z][a-z]+ (?:Panda|Bear|Kitten|Chollima|Spider|Jackal|Buffalo|Tiger)\b",
    r"\bLazarus\b", r"\bScattered Spider\b", r"\bVolt Typhoon\b",
]
SEVERITY_ORDER = ["low", "medium", "high", "critical"]
MAX_SOURCE_CHARS = 150_000


def _use_llm(ctx: Ctx) -> bool:
    return ctx.mode == "llm" and llm.available()


def _sentences(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])", re.sub(r"\s+", " ", text)) if 20 < len(s.strip()) < 600]


def _clip_quote(s: str, words: int = 25) -> str:
    w = s.split()
    return " ".join(w[:words]) + ("…" if len(w) > words else "")


# --------------------------------------------------------------------------- 1. Intake

def stage_intake(ctx: Ctx):
    seed = ctx.config.get("seed", "")
    cves = sorted({m.upper() for m in re.findall(r"CVE-\d{4}-\d{4,7}", seed, re.I)})
    urls = list(dict.fromkeys(ctx.config.get("seed_urls", []) + re.findall(r"https?://[^\s<>\"')\]]+", seed)))
    actors = []
    for p in ACTOR_PATTERNS:
        actors += re.findall(p, seed)
    malware = []
    with SessionLocal() as db:
        for a in db.query(Actor).all():
            for n in [a.name] + list(a.aliases or []):
                if n and re.search(rf"\b{re.escape(n)}\b", seed, re.I):
                    actors.append(a.name)
        for m in db.query(MalwareTool).all():
            if len(m.name) > 3 and re.search(rf"\b{re.escape(m.name)}\b", seed, re.I):
                malware.append(m.name)
    first_line = next((ln.strip() for ln in seed.splitlines() if ln.strip()), "Untitled threat")
    first_line = re.split(r"(?<=[.!?])\s", first_line, maxsplit=1)[0].rstrip(".")
    out = {"title_guess": first_line[:120], "cves": cves, "actors": sorted(set(actors)), "malware": sorted(set(malware)),
           "products": [], "keywords": [], "urls": urls}

    if _use_llm(ctx) and seed.strip():
        res, tok = llm.structured(
            SC.IntakeOut,
            "Identify the threat described in this seed (a headline, email or note from a threat hunter). "
            "Return the entities it names and 3-8 distinctive search keywords for finding vendor coverage.",
            context=f"<seed>\n{seed[:20000]}\n</seed>", effort="low", max_tokens=4000)
        ctx.tokens += tok
        out["title_guess"] = res.title_guess or out["title_guess"]
        out["cves"] = sorted(set(out["cves"]) | {c.upper() for c in res.cves if re.match(r"CVE-\d{4}-\d{4,}", c, re.I)})
        out["actors"] = sorted(set(out["actors"]) | set(res.actors))
        out["malware"] = sorted(set(out["malware"]) | set(res.malware))
        out["products"] = res.products
        out["keywords"] = res.keywords
    elif not out["keywords"]:
        # Offline: distinctive tokens only — product names, mixed-case or hyphenated terms, not ordinary sentence words.
        stop = {"the", "fresh", "new", "attackers", "attacker", "threat", "exploitation", "exploited", "active", "actively", "update",
                "critical", "vulnerability", "vulnerabilities", "campaign", "report", "security", "against", "using", "patch", "urgent"}
        words = [w for w in re.findall(r"\b[A-Z][A-Za-z0-9]*[A-Z0-9][A-Za-z0-9]*\b|\b[A-Z][a-z]{4,}\b", first_line) if w.lower() not in stop]
        out["keywords"] = [w for w in dict.fromkeys(words) if w not in out["cves"] + out["actors"]][:4]

    n = len(out["cves"]) + len(out["actors"]) + len(out["malware"]) + len(urls)
    ctx.log(f"Seed entities: {', '.join(out['cves'] + out['actors'] + out['malware']) or 'none'}; {len(urls)} URL(s)")
    return out, f"{n} entities"


# --------------------------------------------------------------------------- 2. Source discovery

def stage_discovery(ctx: Ctx):
    intake = ctx.artifacts.get("intake", {})
    entities = {"cves": intake.get("cves", []), "actors": intake.get("actors", []), "malware": intake.get("malware", []),
                "keywords": intake.get("keywords", []) + intake.get("products", [])}
    cands = discover(entities, intake.get("urls", []), ctx.config.get("vendors"), ctx.config.get("open_web", True),
                     ctx.config.get("depth", "standard"), logf=ctx.log)
    if entities["cves"]:  # Tier-2 discovery: NVD entry + tagged references (classified per source at read time)
        have = {canonical(c["url"]) for c in cands}
        cands += [c for c in tier2_cve_sources(entities["cves"], logf=ctx.log) if canonical(c["url"]) not in have]
    sources = []
    for i, c in enumerate(cands, 1):
        sources.append({**c, "id": f"S{i}"})
    seed = ctx.config.get("seed", "")
    if len(seed) > 150:
        sources.append({"id": f"S{len(sources) + 1}", "url": "", "title": "Seed text (pasted by hunter)", "publisher": "Hunter seed",
                        "published": datetime.now(timezone.utc).date().isoformat(), "reliability": "C", "origin": "seed_text", "score": 0})
    if not sources:
        raise RuntimeError("No sources found. Add a seed URL, or configure BRAVE_SEARCH_API_KEY for open-web search.")
    for s in sources:
        ctx.log(f"{s['id']} · {s['publisher']} · {s.get('title') or s['url']}")
    return {"sources": sources}, f"{len(sources)} sources"


# --------------------------------------------------------------------------- 3. Extraction

def _offline_notes(text: str) -> dict:
    sents = _sentences(text)
    ttps, seen = [], set()
    for s in sents:
        for pat, tid in attack.KEYWORD_HINTS:
            if tid not in seen and re.search(pat, s, re.I):
                seen.add(tid)
                ttps.append({"technique_id": tid, "behaviour": _clip_quote(s, 30), "evidence_quote": _clip_quote(s)})
    actors = []
    for p in ACTOR_PATTERNS:
        for m in dict.fromkeys(re.findall(p, text)):
            actors.append({"name": m, "aliases": [], "origin": "", "motivation": [], "attribution_confidence": "low"})
    ioas = [s for s in sents if re.search(r"(spawn|child process|w3wp|POST /|GET /|-enc|\.aspx)", s, re.I)][:8]
    return {
        "summary": " ".join(sents[:4]),
        "claims": [{"statement": s, "evidence_quote": _clip_quote(s)} for s in sents[:6]],
        "ttps": ttps,
        "cves": sorted({c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,7}", text, re.I)}),
        "actors": actors[:6], "malware": [], "iocs": [], "ioas": ioas, "timeline": [],
        "industries": [i for i in ["Government", "Education", "Healthcare", "Finance", "Energy", "Telecommunications",
                                   "Manufacturing", "Retail", "Technology"] if re.search(rf"\b{i}\b", text, re.I)],
        "regions": [], "vendor_queries": [], "recommendations": [s for s in sents if re.search(r"\b(patch|update|rotate|disable|apply|upgrade)\b", s, re.I)][:5],
    }


def _extract_one(ctx: Ctx, src: dict, seed: str) -> dict:
    if src.get("origin") == "seed_text":
        doc = {"text": seed, "title": src["title"], "published": src.get("published"), "last_modified": None, "content_hash": "", "method": "seed"}
    else:
        doc = fetch(src["url"], logf=ctx.log)
    text = doc["text"] or ""
    if not text:
        ctx.log(f"{src['id']}: no readable text at {src['url']}", "warn")
        return {"id": src["id"], "ok": False, "fetch": {k: v for k, v in doc.items() if k != "text"}}
    if len(text) > MAX_SOURCE_CHARS:
        ctx.log(f"{src['id']}: article is {len(text):,} chars; only the first {MAX_SOURCE_CHARS:,} are analysed", "warn")
        text = text[:MAX_SOURCE_CHARS]
    art_dir = get_settings().data_dir / "articles" / ctx.run_id
    art_dir.mkdir(parents=True, exist_ok=True)
    (art_dir / f"{src['id']}.txt").write_text(text, encoding="utf-8")

    intake = ctx.artifacts.get("intake", {})
    rel = relevance(text, {"cves": intake.get("cves", []), "actors": intake.get("actors", []),
                           "malware": intake.get("malware", []), "keywords": intake.get("keywords", []) + intake.get("products", [])})
    if rel == 0 and src.get("origin") not in ("seed", "seed_text"):
        ctx.log(f"{src['id']}: does not mention the seed's CVEs, actors or keywords; skipped as not relevant", "warn")
        return {"id": src["id"], "ok": False, "irrelevant": True, "fetch": {k: v for k, v in doc.items() if k != "text"}}
    regex_iocs = [{"type": e.type, "value": e.value, "contexts": e.contexts[:3]} for e in extract_iocs(text)]
    if _use_llm(ctx):
        res, tok = llm.structured(
            SC.SourceNotes,
            f"Read source {src['id']} and write structured research notes. Capture every ATT&CK-relevant behaviour with the "
            "most specific technique ID, every indicator exactly as written (keep defanging as-is), CVEs, actors with aliases "
            "and the source's own confidence wording, malware/tools and their role, behavioural IoAs, dated events, targeted "
            "industries/regions, any hunting queries the vendor published (verbatim), and the vendor's recommendations.",
            sources=[{"id": src["id"], "publisher": src.get("publisher"), "url": src.get("url"), "published": doc.get("published") or src.get("published"), "text": text}],
            effort="medium", max_tokens=16000)
        ctx.tokens += tok
        notes = res.model_dump()
    else:
        notes = _offline_notes(text)
    ctx.log(f"{src['id']}: {len(notes['ttps'])} behaviours, {len(regex_iocs) + len(notes['iocs'])} indicators, {len(notes['claims'])} claims")
    return {"id": src["id"], "ok": True, "notes": notes, "regex_iocs": regex_iocs, "relevance": rel,
            "fetch": {k: v for k, v in doc.items() if k != "text"}, "chars": len(text)}


def stage_extraction(ctx: Ctx):
    sources = ctx.artifacts["discovery"]["sources"]
    seed = ctx.config.get("seed", "")
    results: dict[str, dict] = {}
    done = [0]

    def work(src):
        cfg = ctx.refresh_config()
        if src["id"] in cfg.get("excluded_sources", []):
            ctx.log(f"{src['id']} excluded by hunter")
            return {"id": src["id"], "ok": False, "excluded": True}
        ctx.check_cancel()
        try:
            r = _extract_one(ctx, src, seed)
        except (llm.LLMUnavailable, llm.LLMRefused):
            raise
        except Exception as e:  # noqa: BLE001 - one bad source should not fail the run
            ctx.log(f"{src['id']}: extraction failed ({e})", "warn")
            r = {"id": src["id"], "ok": False, "error": str(e)[:200]}
        done[0] += 1
        ctx.progress(f"{done[0]} of {len(sources)} read")
        return r

    with ThreadPoolExecutor(max_workers=4) as ex:
        for r in ex.map(work, sources):
            results[r["id"]] = r
    ok = [r for r in results.values() if r.get("ok")]
    if not ok:
        if any(r.get("irrelevant") for r in results.values()):
            raise RuntimeError("None of the sources mention the seed's CVEs, actors or keywords. Add a seed URL, paste the article "
                               "text into the seed, or configure BRAVE_SEARCH_API_KEY for open-web search.")
        raise RuntimeError("None of the sources could be read. Check the URLs or network access, then retry.")
    badge = f"{len(ok)} of {len(sources)} read"
    if len(ok) < len([s for s in sources if s["id"] not in ctx.config.get("excluded_sources", [])]):
        w = StageWarning(badge, f"{len(sources) - len(ok)} source(s) could not be read; synthesis uses the rest")
        w.data = {"results": results}
        raise w
    return {"results": results}, badge


def _notes(ctx: Ctx) -> list[tuple[dict, dict]]:
    """[(source, notes)] for sources read successfully and not excluded."""
    excluded = set(ctx.refresh_config().get("excluded_sources", []))
    res = ctx.artifacts["extraction"]["results"]
    out = []
    for s in ctx.artifacts["discovery"]["sources"]:
        r = res.get(s["id"], {})
        if r.get("ok") and s["id"] not in excluded:
            out.append((s, r["notes"]))
    return out


def _notes_context(pairs: list[tuple[dict, dict]], keys: list[str] | None = None) -> str:
    blocks = []
    for s, n in pairs:
        d = n if keys is None else {k: n.get(k) for k in keys}
        blocks.append(f'<notes source="{s["id"]}" publisher="{s["publisher"]}" published="{s.get("published") or ""}" '
                      f'reliability="{s.get("reliability", "C")}">\n{json.dumps(d, ensure_ascii=False)}\n</notes>')
    return "\n".join(blocks)


# --------------------------------------------------------------------------- 4. Synthesis

def _source_text(ctx: Ctx, sid: str) -> str:
    p = get_settings().data_dir / "articles" / ctx.run_id / f"{sid}.txt"
    try:
        return p.read_text(encoding="utf-8")
    except OSError:
        return ""


def _offline_synthesis(ctx: Ctx, pairs) -> tuple[dict, dict]:
    """Heuristic synthesis: keep only sentences that mention the seed's entities, so unrelated parts of an article don't leak in."""
    intake = ctx.artifacts["intake"]
    terms = [t for t in intake.get("cves", []) + intake.get("actors", []) + intake.get("malware", []) + intake.get("keywords", [])
             + intake.get("products", []) if len(t) > 2]
    term_re = re.compile("|".join(re.escape(t) for t in terms), re.I) if terms else None
    seed_sents = _sentences(ctx.config.get("seed", ""))
    scored: list[tuple[int, str, str]] = []
    texts: dict[str, str] = {}
    for s, _ in pairs:
        texts[s["id"]] = ctx.config.get("seed", "") if s.get("origin") == "seed_text" else _source_text(ctx, s["id"])
        if s.get("origin") == "seed_text":
            continue
        for sent in _sentences(texts[s["id"]]):
            hits = len(term_re.findall(sent)) if term_re else 0
            if hits:
                scored.append((hits, s["id"], sent))
    scored.sort(key=lambda x: -x[0])
    picked, seen_s = [], set()
    for sent in seed_sents[:3] + [x[2] for x in scored]:
        key = sent.lower()[:80]
        if key not in seen_s:
            seen_s.add(key)
            picked.append(sent)
        if len(" ".join(picked).split()) > 200:
            break
    summary = " ".join(" ".join(picked).split()[:230])
    relevant_sents = seed_sents + [x[2] for x in scored]
    # Entities: those named in the seed, plus ones that co-occur with a seed entity in the same sentence.
    cves = set(intake.get("cves", []))
    for sent in relevant_sents:
        cves |= {c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,7}", sent, re.I)}
    cves = sorted(cves)
    ttps = []
    seen = set()
    for s, n in pairs:
        for t in n["ttps"]:
            if t["technique_id"] not in seen and (not term_re or term_re.search(t["behaviour"]) or s.get("origin") == "seed_text"
                                                  or any(t["behaviour"][:40] in rs for rs in relevant_sents)):
                seen.add(t["technique_id"])
                ttps.append({**t, "source_ids": [s["id"]]})
    tactic_idx = {t["id"]: i for i, t in enumerate(attack.TACTICS)}
    ttps.sort(key=lambda t: min([tactic_idx.get(x, 99) for x in (attack.technique(t["technique_id"]) or {}).get("tactic_ids", [])] or [99]))
    exploited = any(t["technique_id"] == "T1190" for t in ttps)
    sev = "critical" if cves and exploited else "high" if cves or exploited else "medium"
    classification = (["vulnerability_exploitation"] if cves else []) + (["campaign"] if len(pairs) > 1 else ["ttp_trend"])
    actors = {a: {"name": a, "aliases": [], "origin": "", "motivation": [], "attribution_confidence": "low", "source_ids": []}
              for a in intake.get("actors", [])}
    for s, n in pairs:
        for a in n["actors"]:
            if a["name"] in actors or any(a["name"] in rs for rs in relevant_sents):
                actors.setdefault(a["name"], {**a, "source_ids": []})["source_ids"].append(s["id"])
    rec_re = re.compile(r"\b(patch|update|upgrade|rotate|disable|apply|restrict|block|enable|hunt|monitor|isolate|reset|install)\b", re.I)
    advice_re = re.compile(r"(\bshould\b|\brecommend|\bmust\b|\badvise|\bmitigat|to protect|immediately|^\s*(apply|rotate|patch|enable|disable|restrict|block|install|upgrade|isolate|reset|monitor|hunt)\b)", re.I)
    recs = []
    for s, _ in pairs:
        for sent in _sentences(texts.get(s["id"], "")):
            if len(sent) > 400 or not rec_re.search(sent) or not advice_re.search(sent):
                continue
            if len(recs) < 8 and not any(sent[:60] == r["action"][:60] for r in recs):
                recs.append({"horizon": "immediate" if re.search(r"\b(patch|rotate|isolate|disable|block)\b", sent, re.I) else "short_term",
                             "action": sent, "owner_role": "IT operations", "source_ids": [s["id"]]})
    narrative = {
        "title": intake.get("title_guess", "Untitled threat")[:120],
        "executive_summary": summary or "No summary could be generated offline. Review the sources.",
        "classification": classification, "confidence": "low",
        "impact": {"severity": sev, "business_impact": "Assess against the affected technology in each workspace.",
                   "cia": {"confidentiality": True, "integrity": exploited, "availability": any(t["technique_id"] in ("T1486", "T1490") for t in ttps)},
                   "blast_radius": "Systems running the affected technology and anything reachable from them."},
        "patching_insufficient": False,
        "recommendations": recs,
        "claims": [{"statement": x[2], "source_ids": [x[1]], "status": "confirmed"} for x in scored[:8]],
        "conflicts": [],
        "industries": [{"industry": i, "evidence": "observed", "source_ids": [s["id"]]} for s, n in pairs for i in n["industries"]],
        "geography": sorted({r for _, n in pairs for r in n["regions"]}),
        "timeline": [], "study": {"background": summary, "how_it_works": "", "kill_chain_narrative": "", "remember": []},
    }
    # de-duplicate industries
    ind = {}
    for i in narrative["industries"]:
        ind.setdefault(i["industry"], i)
    narrative["industries"] = list(ind.values())
    entities = {
        "vulnerabilities": [{"cve": c, "cvss": 0.0, "affected_products": intake.get("products", []), "fixed_versions": [], "patch_kb": [],
                             "source_ids": [s["id"] for s, n in pairs if c in n["cves"]]} for c in cves],
        "threat_actors": list(actors.values()),
        "malware_tools": [],
        "attack_paths": [{"name": "Observed behaviour chain", "steps": [
            {"behaviour": t["behaviour"], "technique_id": t["technique_id"], "source_ids": t["source_ids"]} for t in ttps[:10]]}] if ttps else [],
        "ioas": [{"description": i, "kind": "other", "source_ids": [s["id"]]} for s, n in pairs for i in n["ioas"][:3]
                 if s.get("origin") == "seed_text" or (term_re and term_re.search(i))],
    }
    return narrative, entities


def stage_synthesis(ctx: Ctx):
    pairs = _notes(ctx)
    if not pairs:
        raise RuntimeError("All sources are excluded or unreadable.")
    if not _use_llm(ctx):
        narrative, entities = _offline_synthesis(ctx, pairs)
        ctx.log("Offline mode: heuristic synthesis (set ANTHROPIC_API_KEY for full synthesis)", "warn")
        return {"narrative": narrative, "entities": entities}, "draft ready (offline)"

    context = _notes_context(pairs)
    workspaces = []
    with SessionLocal() as db:
        for wid in ctx.config.get("workspace_ids", []):
            ws = db.get(Workspace, wid)
            if ws:
                workspaces.append(f"- industry: {ws.industry}; technology in scope: {', '.join(ws.products or []) or 'unknown'}")
    narrative, tok1 = llm.structured(
        SC.NarrativeOut,
        "Synthesise these per-source notes into one research record. Reconcile the sources: when they disagree (for example "
        "a vendor later corrected which CVE was exploited, or raised attribution confidence), record a conflict with each "
        "dated statement and mark superseded/disputed/confirmed. Every claim and recommendation must cite source ids. "
        "Group recommendations as immediate (0-48 h), short_term (<= 30 days) and strategic, and set patching_insufficient "
        "when sources say patching alone does not remediate (e.g. key rotation needed). The executive summary explains what "
        "it is, how it works, who is behind it and why it matters, in plain language with no indicators. The study section "
        "is a long-form digest a hunter reads instead of the articles.",
        context=context + ("\n<client_context>\n" + "\n".join(workspaces) + "\n</client_context>" if workspaces else ""),
        effort="high", max_tokens=16000)
    ctx.log(f"Narrative drafted: {len(narrative.claims)} claims, {len(narrative.conflicts)} conflict(s)")
    entities, tok2 = llm.structured(
        SC.EntitiesOut,
        "From these notes, produce the de-duplicated entities: vulnerabilities (with CVSS, affected products, fixed versions, "
        "patch KBs), threat actors (merge aliases such as vendor cluster names that sources say overlap, keep the stated "
        "confidence), malware and tools with their role in the chain, attack paths (ordered, concrete behaviours, one ATT&CK "
        "technique per step; separate distinct paths such as initial exploitation vs. post-exploitation to ransomware), and "
        "behavioural IoAs (process chains, HTTP request patterns, file writes) separate from IoCs.",
        context=context, effort="high", max_tokens=16000)
    ctx.tokens += tok1 + tok2
    ctx.log(f"Entities: {len(entities.vulnerabilities)} CVEs, {len(entities.threat_actors)} actors, "
            f"{len(entities.malware_tools)} malware/tools, {len(entities.attack_paths)} attack paths")
    return {"narrative": narrative.model_dump(), "entities": entities.model_dump()}, \
        f"{len(entities.attack_paths)} attack paths"


# --------------------------------------------------------------------------- 5. ATT&CK mapping

def _finish_mitre(ctx: Ctx, rows: list[dict]) -> tuple[list[dict], list[str]]:
    out, dropped, seen = [], [], set()
    for m in rows:
        tid = m["technique_id"].strip().upper()
        t = attack.technique(tid)
        if not t:
            dropped.append(tid)
            continue
        tactic_id = m.get("tactic_id") if m.get("tactic_id") in t["tactic_ids"] else (t["tactic_ids"] or [""])[0]
        key = (tid, tactic_id)
        if key in seen:
            continue
        seen.add(key)
        tactic = attack.TACTIC_BY_ID.get(tactic_id, {})
        name = t["name"]
        technique, sub = (name.split(": ", 1) + [""])[:2] if "." in tid else (name, "")
        out.append({"tactic_id": tactic_id, "tactic": tactic.get("name", ""), "technique_id": tid, "technique": technique,
                    "sub_technique": sub, "procedure": m.get("procedure", ""), "evidence_quote": m.get("evidence_quote", ""),
                    "source_ids": m.get("source_ids", []), "confidence": m.get("confidence", "moderate")})
    order = {t["id"]: i for i, t in enumerate(attack.TACTICS)}
    out.sort(key=lambda x: (order.get(x["tactic_id"], 99), x["technique_id"]))
    return out, dropped


def stage_attack(ctx: Ctx):
    pairs = _notes(ctx)
    syn = ctx.artifacts["synthesis"]
    if _use_llm(ctx):
        res, tok = llm.structured(
            SC.MitreList,
            "Map every attacker behaviour to MITRE ATT&CK Enterprise. Use the most specific sub-technique supported by the "
            "evidence, give the tactic the procedure serves, a one-sentence procedure in this threat's terms, a verbatim "
            "evidence quote (max 25 words) and the source ids. Confidence reflects how directly the source describes it. "
            "Do not add techniques the sources do not support.",
            context=_notes_context(pairs, ["ttps", "ioas", "claims"]) + "\n<attack_paths>\n" +
            json.dumps(syn["entities"]["attack_paths"], ensure_ascii=False) + "\n</attack_paths>",
            effort="medium", max_tokens=16000)
        ctx.tokens += tok
        rows = [m.model_dump() for m in res.mitre]
    else:
        rows = []
        for s, n in pairs:
            for t in n["ttps"]:
                rows.append({"technique_id": t["technique_id"], "tactic_id": "", "procedure": t["behaviour"],
                             "evidence_quote": t["evidence_quote"], "source_ids": [s["id"]], "confidence": "low"})
        merged: dict[str, dict] = {}
        for r in rows:
            m = merged.setdefault(r["technique_id"], {**r, "source_ids": []})
            m["source_ids"] = sorted(set(m["source_ids"]) | set(r["source_ids"]))
        rows = list(merged.values())
    mitre, dropped = _finish_mitre(ctx, rows)
    if dropped:
        ctx.log(f"Dropped technique IDs not in the current ATT&CK catalog: {', '.join(sorted(set(dropped)))}", "warn")
    techs = len({m["technique_id"] for m in mitre})
    ctx.log(f"{techs} techniques across {len({m['tactic_id'] for m in mitre})} tactics")
    return {"mitre": mitre}, f"{techs} TTPs"


# --------------------------------------------------------------------------- 6. Detection reasoning

MAX_OPPS_PER_STEP = 2       # best 1-2 opportunities per attack-path step
MAX_OPPS_TOTAL = 15
MAX_GENERIC_HUNTS = 5       # cap on generic (not threat-specific) TTP hunt groups when opted in
STRONG_CATEGORIES = {"process_creation": 2, "web": 2, "file_event": 1}  # behaviours that survive IoC rotation


def select_opportunities(opps: list[dict], paths: list[dict], mitre: list[dict], per_step: int = MAX_OPPS_PER_STEP,
                         max_total: int = MAX_OPPS_TOTAL) -> list[dict]:
    """De-duplicate opportunities with the same logic, keep the best `per_step` per attack-path step, number them
    DO-n and attach data_sources and source_ids."""
    steps = step_index(paths)
    merged: dict[str, dict] = {}
    for o in opps:
        k = spec_key(o["spec"])
        if k in merged:  # same logic: keep the first, merge techniques
            m = merged[k]
            m["techniques"] = list(dict.fromkeys(m.get("techniques", []) + o.get("techniques", [])))
            continue
        merged[k] = {**o, "techniques": list(o.get("techniques", []))}
    uniq = list(merged.values())

    def score(o: dict) -> float:
        spec = o["spec"]
        st = steps.get(o.get("behaviour_ref") or "") or {}
        s = len(spec.get("conditions", [])) + len({c.get("field") for c in spec.get("conditions", [])}) * 0.5
        s += STRONG_CATEGORIES.get(spec.get("category"), 0)
        if st.get("technique_id") and st["technique_id"] in o.get("techniques", []):
            s += 2
        if o.get("type") == "ioa":
            s += 1
        return s

    by_step: dict[str, list[int]] = {}
    for idx, o in enumerate(uniq):
        key = o.get("behaviour_ref") or f"tech:{(o.get('techniques') or [''])[0]}"
        by_step.setdefault(key, []).append(idx)
    keep: set[int] = set()
    for idxs in by_step.values():
        keep |= set(sorted(idxs, key=lambda i: -score(uniq[i]))[:per_step])
    if len(keep) > max_total:
        keep = set(sorted(keep, key=lambda i: -score(uniq[i]))[:max_total])
    out = []
    for idx, o in enumerate(uniq):
        if idx not in keep:
            continue
        o = dict(o)
        o["id"] = f"DO-{len(out) + 1}"
        o["data_sources"] = [o["spec"]["category"]]
        o["source_ids"] = opportunity_source_ids(o, steps, mitre)
        out.append(o)
    return out


def stage_detection(ctx: Ctx):
    syn = ctx.artifacts["synthesis"]
    mitre = ctx.artifacts["attack"]["mitre"]
    paths = syn["entities"]["attack_paths"]
    opps: list[dict] = []
    if _use_llm(ctx):
        numbered = [{"ref": f"AP-{i}.{j}", "path": p["name"], "behaviour": s["behaviour"], "technique_id": s["technique_id"]}
                    for i, p in enumerate(paths, 1) for j, s in enumerate(p["steps"], 1)]
        res, tok = llm.structured(
            SC.OpportunityList,
            "For each attack-path step below, write the one or two best behavioural detection opportunities a hunter can act "
            "on (never more than two per step, and never two with the same logic). Prefer "
            "behaviours that survive indicator rotation (process lineage, HTTP request shape, file writes in unusual paths). "
            "For each, express the logic as a neutral detection spec using only these fields: parent_image, grandparent_image, "
            "image, command_line (process_creation); target_filename (file_event); http_method, url_path, referer, user_agent, "
            "src_ip (web); dst_ip (network); domain (dns); sha256 (file_hash). Image fields hold paths ending in the binary, e.g. "
            "'\\\\w3wp.exe'. Include false-positive notes. Skip steps with no observable signal.",
            context="<steps>\n" + json.dumps(numbered, ensure_ascii=False) + "\n</steps>\n<ioas>\n" +
            json.dumps(syn["entities"]["ioas"], ensure_ascii=False) + "\n</ioas>",
            effort="high", max_tokens=16000)
        ctx.tokens += tok
        opps = [o.model_dump() for o in res.opportunities]
    else:
        step_ref = {}
        for i, p in enumerate(paths, 1):
            for j, s in enumerate(p["steps"], 1):
                step_ref.setdefault(s["technique_id"], f"AP-{i}.{j}")
        for tid in dict.fromkeys(m["technique_id"] for m in mitre):
            for t in TECHNIQUE_OPPORTUNITIES.get(tid, []):
                if t["type"] == "ioa":
                    opps.append({**t, "behaviour_ref": step_ref.get(tid, ""), "techniques": [tid]})
    raw = len(opps)
    opps = select_opportunities(opps, paths, mitre)
    if raw != len(opps):
        ctx.log(f"{raw} candidate opportunities → {len(opps)} after de-duplication and the {MAX_OPPS_PER_STEP}-per-step cap")
    ctx.log(f"{len(opps)} detection opportunities")
    return {"opportunities": opps}, f"{len(opps)} opportunities"


# --------------------------------------------------------------------------- 7. Query generation

def _vuln_queries(cves: list[str], platforms: list[str], days: int) -> list[dict]:
    out = []
    cl = ", ".join(f'"{c}"' for c in cves)
    if "kql_defender" in platforms or "kql_sentinel" in platforms:
        body = (f"DeviceTvmSoftwareVulnerabilities\n| where CveId in ({cl})\n"
                "| summarize Devices = dcount(DeviceId), DeviceNames = make_set(DeviceName, 50) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel")
        for p in [x for x in ("kql_defender", "kql_sentinel") if x in platforms]:
            out.append({"platform": p, "body": body, "log_sources": ["DeviceTvmSoftwareVulnerabilities"]})
    if "spl" in platforms:
        spl_list = " OR ".join(f'cve="{c}"' for c in cves)
        out.append({"platform": "spl", "body": f"index=vuln_scans ({spl_list})\n| stats latest(_time) as last_scan values(dest) as hosts by cve, severity\n| convert ctime(last_scan)",
                    "log_sources": ["Vulnerability scanner data"]})
    if "cql" in platforms:
        out.append({"platform": "cql", "body": f"#repo=spotlight\n| in(field=\"CveId\", values=[{cl}])\n| groupBy([CveId, ComputerName])",
                    "log_sources": ["Falcon Spotlight"]})
    return out


def workspace_platforms(db, workspace_ids: list[str]) -> list[str]:
    """Union of the selected workspaces' configured platforms (their defaults), Sigma always included."""
    out: list[str] = []
    for wid in workspace_ids or []:
        ws = db.get(Workspace, wid)
        for p in (ws.platforms or []) if ws else []:
            if p in detection.PLATFORM_IDS and p not in out:
                out.append(p)
    return ["sigma"] + [p for p in out if p != "sigma"]


def stage_queries(ctx: Ctx):
    cfg = ctx.refresh_config()
    days = int(cfg.get("lookback_days", 30))
    with SessionLocal() as db:
        platforms = [p for p in (cfg.get("platforms") or workspace_platforms(db, cfg.get("workspace_ids", [])))
                     if p in detection.PLATFORM_IDS]
    ext = ctx.artifacts["extraction"]["results"]
    ioc_values: dict[str, dict[str, set]] = {t: {} for t in IOC_HUNT_TYPES}
    with SessionLocal() as db:
        hidden, note = pipeline_hunt_filter(db, ctx.research_id, ctx.artifacts)
    if note:
        ctx.log(note)
    vendor_queries = []
    from ..corroboration import low_trust_sids

    low = low_trust_sids(ctx.artifacts.get("discovery", {}).get("sources", []))
    for r in ext.values():
        if not r.get("ok"):
            continue
        for i in r.get("regex_iocs", []) + [{"type": x["type"], "value": x["value"]} for x in r["notes"].get("iocs", [])]:
            if i["type"] in ioc_values and r["id"] in low:
                continue  # an indicator seen only in unverified OSINT is quarantined (another source may still add it)
            if i["type"] in ioc_values:
                v = refang(i["value"]).lower()
                if ioc_key(i["type"], v) in hidden or not _hunt_candidate(i["type"], v):
                    continue
                ioc_values[i["type"]].setdefault(v, set()).add(r["id"])
        for vq in r["notes"].get("vendor_queries", []):
            vendor_queries.append({**vq, "source_id": r["id"]})

    def llm_fill(missing: list[dict]) -> list[dict]:
        fields = {p: {cat: detection.F.get(cat, {}).get(p) for cat in detection.F} for p in {m["platform"] for m in missing}}
        res, tok = llm.structured(
            SC.QueryList,
            "Write a hunt query for each (opportunity, platform) pair below, from its Sigma rule. Use the platform's native "
            f"syntax and the field dictionary, with a {days}-day look-back. If the platform has no telemetry for this data "
            "source, still write the closest equivalent and say so in a comment line. Return only valid query text.",
            context="<pairs>\n" + json.dumps([{"opportunity_id": m["opportunity"]["id"], "platform": m["platform"], "sigma": m["sigma"]}
                                              for m in missing], ensure_ascii=False) + "\n</pairs>\n<field_dictionary>\n" +
            json.dumps(fields) + "\n</field_dictionary>", effort="medium", max_tokens=16000)
        ctx.tokens += tok
        return [q.model_dump() for q in res.queries]

    with SessionLocal() as db:
        queries = generate_queries(
            db, ctx.artifacts["detection"]["opportunities"], platforms, days,
            {k: {v: sort_sids(s) for v, s in sorted(vals.items())} for k, vals in ioc_values.items()},
            ctx.artifacts["synthesis"]["entities"]["vulnerabilities"],
            [m["technique_id"] for m in ctx.artifacts["attack"]["mitre"]], vendor_queries,
            llm_fill if _use_llm(ctx) else None, ctx.log,
            mitre=ctx.artifacts["attack"]["mitre"], include_generic=bool(cfg.get("include_generic_hunts", False)))
        db.commit()
    lint_fail = sum(1 for q in queries if q["lint"])
    groups = len({q["group"] for q in queries})
    ctx.log(f"{groups} detections, {len(queries)} query variants on {', '.join(platforms)} "
            f"({sum(1 for q in queries if q['origin'] == 'reference')} vendor reference); {lint_fail} failed lint")
    return {"queries": queries}, f"{groups} detections · {len(queries)} queries"


def _query_row(db, type_, title, platform, body, group, source_ids, provenance, opp=None, techniques=(), fp="",
               data_sources=(), origin="generated", log_sources=None, sigma_ref=None, engine=None) -> dict:
    """One query dict as stored in record.hunts.queries (allocates the next Q- id). `engine` records what produced the
    body: "pysigma:<backend>" | "builtin" | "llm" (defaults to builtin for generated queries, None for vendor ones)."""
    issues = detection.lint(platform, body) if origin == "generated" else []
    return {
        "id": next_id(db, "query", "Q"), "group": group, "type": type_, "title": title, "platform": platform, "body": body,
        "opportunity_id": opp, "techniques": list(techniques), "fp_notes": fp, "data_sources": list(data_sources),
        "log_sources": log_sources if log_sources is not None else [detection.LOG_SOURCES.get(c, {}).get(platform, c) for c in data_sources],
        "status": "reference" if origin == "reference" else ("syntax_checked" if not issues else "generated"),
        "lint": issues, "origin": origin, "sigma_ref": sigma_ref,
        "engine": engine if engine is not None else (None if origin == "reference" else detection.ENGINE_BUILTIN),
        "source_ids": list(source_ids), "provenance": provenance,
    }


# ---- IoC retro-hunt groups (IOC-IPV4 / IOC-DOMAIN / IOC-SHA256) ----
# Indicators hidden from hunts (spec 9): benign / false positive (analyst, library override, GreyNoise, known-good
# hash), excluded by the analyst, or expired unless the hunter opted in (record.ioc_review.include_expired).

IOC_HUNT_TYPES = ("ipv4", "domain", "sha256")
IOC_HUNT_MAX = 200
_IOC_CAT = {"ipv4": "network", "domain": "dns", "sha256": "file_hash"}


def ioc_group(t: str) -> str:
    return f"IOC-{t.upper()}"


def _hunt_candidate(t: str, v: str) -> bool:
    """Allow-list check applied to every retro-hunt value (LLM-noted indicators skip the regex extractor's filters)."""
    if t == "ipv4":
        return _is_public_ip(v)
    if t == "domain":
        return not _in_allow_list(v)
    if t == "sha256":
        return known_good_hash(v) is None
    return True


def build_ioc_queries(db, platforms: list[str], days: int, ioc_values: dict, types=IOC_HUNT_TYPES) -> list[dict]:
    """IoC retro-hunt queries: one group per indicator type, Sigma (when in `platforms`) plus each native platform.
    ioc_values: {type: {value: [source ids]}} (or {type: [values]}). Each query carries `ioc_values` (the refanged
    values it hunts) so a later regeneration can tell whether the group changed."""
    platforms = [p for p in dict.fromkeys(platforms) if p in detection.PLATFORM_IDS]
    native = [p for p in platforms if p != "sigma"]
    out: list[dict] = []
    assets = AssetIndex.load(db) if db is not None else None
    for t in types:
        vals = ioc_values.get(t) or {}
        if not isinstance(vals, dict):
            vals = {v: [] for v in vals}
        if assets:  # a client's own host or range must never be hunted as a malicious indicator
            vals = {v: s for v, s in vals.items() if not assets.match(t, v)}
        vals = {v: s for v, s in vals.items() if not suppression(t, v)}  # CDN edges, public resolvers
        vs = sorted(vals)[:IOC_HUNT_MAX]
        if not vs:
            continue
        group = ioc_group(t)
        sids = sort_sids(s for v in vs for s in vals.get(v, []))
        title = f"Retro-hunt: {len(vs)} {t.upper() if t != 'domain' else 'domain'} indicator(s)"
        cat = _IOC_CAT[t]
        field = {"network": "dst_ip", "dns": "domain", "file_hash": "sha256"}[cat]
        sig_id = None
        rows: list[dict] = []
        if "sigma" in platforms:
            spec = {"category": cat, "conditions": [{"field": field, "op": "contains" if cat == "file_hash" else "equals", "values": vs}]}
            rows.append(_query_row(db, "ioc", title, "sigma", detection.to_sigma(
                title, spec, group, [], "Shared or re-assigned infrastructure; check timestamps against the campaign window."),
                group, sids, "derived", data_sources=[cat]))
            sig_id = rows[-1]["id"]
        for p in native:
            r = detection.render_ioc_query(p, cat, vs, days)
            if r:
                rows.append(_query_row(db, "ioc", title, p, r["body"], group, sids, "derived", data_sources=[cat], sigma_ref=sig_id,
                                       log_sources=r.get("log_sources"), engine=r["engine"]))
        for q in rows:
            q["ioc_values"] = vs
        out += rows
    return out


def record_hunt_values(rec: dict) -> dict[str, dict[str, list[str]]]:
    """{type: {refanged lower value: [source ids]}} for the record's indicators that are not hidden from hunts.
    Call records.apply_ioc_review(rec, ...) first so `hidden_from_hunts` is current."""
    out: dict[str, dict[str, set]] = {t: {} for t in IOC_HUNT_TYPES}
    from ..corroboration import keep_for_hunt, low_trust_sids

    low = low_trust_sids(rec.get("sources", []))
    for i in rec.get("iocs", []) or []:
        t = i.get("type")
        if t not in out or i.get("hidden_from_hunts") or not keep_for_hunt(i.get("source_ids"), low):
            continue  # hidden by the analyst, or quarantined (only unverified D4 sources)
        v = refang(i.get("value", "")).lower()
        if v and _hunt_candidate(t, v):
            out[t].setdefault(v, set()).update(i.get("source_ids") or [])
    return {t: {v: sort_sids(s) for v, s in sorted(vals.items())} for t, vals in out.items()}


def _group_count(qs: list[dict]) -> int:
    for q in qs:
        if isinstance(q.get("ioc_values"), list):
            return len(q["ioc_values"])
    m = re.match(r"Retro-hunt: (\d+)", (qs[0].get("title") if qs else "") or "")
    return int(m.group(1)) if m else 0


def log_sources_required(queries: list[dict]) -> list[dict]:
    out: list[dict] = []
    for q in queries:
        for cat in q.get("data_sources", []):
            row = {"data_source": cat, "label": detection.CATEGORIES.get(cat, cat), **detection.LOG_SOURCES.get(cat, {})}
            if row not in out:
                out.append(row)
    return out


def regenerate_ioc_queries(db, rec: dict, platforms: list[str] | None = None, days: int | None = None,
                           fallback_platforms: list[str] | None = None, force: bool = False) -> list[dict]:
    """Rebuild ONLY the IoC retro-hunt groups of a record from its current (non-hidden) indicators; every other query
    group is left untouched. A group whose value set is unchanged keeps its queries (ids, statuses) unless `force`;
    a changed group gets fresh query ids; a group left with no values is removed.

    Platforms: those the record's IoC queries were generated for, else every platform in its generated queries, else
    hunts.platforms, else `fallback_platforms` (e.g. the workspaces' defaults). Mutates `rec`.
    Returns [{"group", "before", "after"}] (indicator counts) for groups that changed."""
    hunts = rec.setdefault("hunts", {})
    queries = list(hunts.get("queries") or [])
    old_by_group: dict[str, list[dict]] = {}
    for q in queries:
        if str(q.get("group", "")).startswith("IOC-") and q.get("type") == "ioc":
            old_by_group.setdefault(q["group"], []).append(q)
    if platforms is None:
        ioc_plats = [q["platform"] for qs in old_by_group.values() for q in qs]
        gen_plats = [q["platform"] for q in queries if q.get("origin", "generated") == "generated" and q.get("platform")]
        platforms = list(dict.fromkeys(ioc_plats or gen_plats or hunts.get("platforms") or fallback_platforms or ["sigma"]))
    days = int(days or hunts.get("lookback_days") or 30)
    values = record_hunt_values(rec)

    changes: list[dict] = []
    rebuilt: dict[str, list[dict]] = {}
    for t in IOC_HUNT_TYPES:
        g = ioc_group(t)
        old = old_by_group.get(g, [])
        new_vals = sorted(values.get(t) or {})[:IOC_HUNT_MAX]
        old_vals = next((q["ioc_values"] for q in old if isinstance(q.get("ioc_values"), list)), None)
        if old_vals is None and old:
            # Queries written before `ioc_values` existed: same count and every value present in the body = unchanged.
            body = " ".join(q.get("body", "") for q in old).lower()
            same = _group_count(old) == len(new_vals) and all(v in body for v in new_vals)
        else:
            same = old_vals == new_vals
        if old and not force and same:
            rebuilt[g] = old
            continue
        if not old and not new_vals:
            continue
        rebuilt[g] = build_ioc_queries(db, platforms, days, {t: values.get(t) or {}}, types=(t,)) if new_vals else []
        before, after = _group_count(old), len(new_vals)
        if old or after:
            changes.append({"group": g, "before": before, "after": after})

    if not changes:
        return []
    first = next((n for n, q in enumerate(queries) if str(q.get("group", "")).startswith("IOC-") and q.get("type") == "ioc"), None)
    if first is None:
        first = next((n for n, q in enumerate(queries) if re.match(r"(VULN|TTP|VREF)-", str(q.get("group", "")))), len(queries))
    others_before = [q for q in queries[:first] if not (str(q.get("group", "")).startswith("IOC-") and q.get("type") == "ioc")]
    others_after = [q for q in queries[first:] if not (str(q.get("group", "")).startswith("IOC-") and q.get("type") == "ioc")]
    new_ioc = [q for t in IOC_HUNT_TYPES for q in rebuilt.get(ioc_group(t), [])]
    hunts["queries"] = others_before + new_ioc + others_after
    hunts["ioc_queries"] = [q["id"] for q in hunts["queries"] if q.get("type") == "ioc"]
    rec["log_sources_required"] = log_sources_required(hunts["queries"])
    return changes


_AUTO_STATUSES = (None, "", "generated", "syntax_checked")


def regenerate_detection_queries(rec: dict, days: int | None = None, force: bool = False) -> list[str]:
    """Re-render the record's behavioural queries (DET-* from detection opportunities, TTP-* generic hunts) with the
    current engines (pySigma where available, built-in otherwise), in place: query ids, groups and sigma_refs are kept.

    Only queries still at an automatic status (generated / syntax_checked) are touched, so analyst-reviewed or deployed
    queries never change under the analyst; LLM-written variants are kept unless `force`, in which case a
    deterministic engine replaces them where it can. Sigma rows are re-rendered too (UUID ids, escaping).
    IoC groups are handled by regenerate_ioc_queries(force=True). Mutates `rec`; returns the ids of changed queries."""
    hunts = rec.get("hunts") or {}
    days = int(days or hunts.get("lookback_days") or 30)
    opps = {o.get("id"): o for o in rec.get("detection_opportunities", []) or [] if o.get("spec")}
    templates = {t["title"]: (tid, t) for tid, ts in TECHNIQUE_OPPORTUNITIES.items() for t in ts}
    changed: list[str] = []
    sigma_by_group: dict[str, str] = {}
    queries = hunts.get("queries") or []
    # Sigma rows first so the per-platform rows translate from the refreshed rule.
    for q in sorted(queries, key=lambda q: q.get("platform") != "sigma"):
        if q.get("origin", "generated") != "generated" or q.get("type") in ("ioc", "vuln"):
            continue
        if q.get("opportunity_id") in opps:
            o = opps[q["opportunity_id"]]
            spec, title, rule_id = o["spec"], o.get("title", q.get("title", "")), o["id"]
            techs, fp, level = o.get("techniques", []), o.get("fp_notes", ""), "high"
        elif str(q.get("group", "")).startswith("TTP-") and q.get("title") in templates:
            tid, t = templates[q["title"]]
            spec, title, rule_id, techs, fp, level = t["spec"], t["title"], q["group"], [tid], t["fp_notes"], "medium"
        else:
            continue
        sigma = sigma_by_group.get(q.get("group")) or detection.to_sigma(title, spec, rule_id, techs, fp, level=level)
        sigma_by_group[q.get("group")] = sigma
        if q.get("status") not in _AUTO_STATUSES or (q.get("engine") == detection.ENGINE_LLM and not force):
            continue
        if q.get("platform") == "sigma":
            new = {"body": sigma, "engine": detection.ENGINE_BUILTIN}
        else:
            new = detection.render_query(spec, q.get("platform", ""), days, title, sigma)
        if not new or (new["body"] == q.get("body") and new["engine"] == q.get("engine")):
            continue
        q["body"], q["engine"] = new["body"], new["engine"]
        if new.get("log_sources"):
            q["log_sources"] = new["log_sources"]
        q["lint"] = detection.lint(q["platform"], q["body"], q.get("techniques"))
        q["status"] = "generated" if q["lint"] else "syntax_checked"
        changed.append(q.get("id"))
    return changed


def pipeline_hunt_filter(db, research_id: str | None, artifacts: dict) -> tuple[set[str], str]:
    """Keys (records.ioc_key) of indicators to leave out of retro-hunts when query generation runs.

    Query generation runs in parallel with IoC enrichment (runner.MAIN_CHAIN vs the "iocs" thread), so this run's OSINT
    verdicts may not exist yet. It uses what is available: the record's analyst decisions from earlier versions,
    library verdict overrides, the verdicts of the latest completed IoC stage (a previous run, or this run if it has
    finished) and the known-good hash list. The allow-lists are applied by _hunt_candidate. stage_report then re-applies
    the final verdicts and regenerates the IoC groups if anything else must be hidden."""
    prev = {}
    if research_id:
        r = db.get(Research, research_id)
        prev = (r.record or {}) if r else {}
    review = prev.get("ioc_review") or {}
    decisions = review.get("decisions") or {}
    include_expired = bool(review.get("include_expired"))
    lib = library_overrides_by_key(db)
    art_verdicts = {ioc_key(i["type"], i["value"]): i.get("verdict") for i in (artifacts.get("iocs") or {}).get("iocs", []) or []}
    hidden: set[str] = set()
    for k in set(decisions) | set(lib) | set(art_verdicts):
        d, lo = decisions.get(k) or {}, lib.get(k) or {}
        v = d.get("verdict") or lo.get("verdict") or art_verdicts.get(k)
        if hidden_from_hunts(v, bool(d.get("excluded")), include_expired):
            hidden.add(k)
    note = (f"{len(hidden)} indicator(s) left out of retro-hunts (benign, false positive, excluded or expired)"
            if hidden else "")
    return hidden, note


def generate_queries(db, opps: list[dict], platforms: list[str], days: int, ioc_values: dict, cves: list,
                     techniques: list[str], vendor_queries: list[dict], llm_fill=None, logf=lambda m, level="info": None,
                     *, mitre: list[dict] | None = None, include_generic: bool = False,
                     max_generic: int = MAX_GENERIC_HUNTS) -> list[dict]:
    """Sigma first, then per-platform translation, plus IoC, vulnerability, TTP and vendor reference queries.

    Every query carries `group` (shared by all platform variants of one detection), `source_ids` and `provenance`
    ("vendor" copied from an article, "derived" from sourced behaviours/IoCs/CVEs, "generic" not threat-specific).

    ioc_values: {type: {value: [source ids]}} (or {type: [values]} with no source trail).
    cves: [{"cve", "source_ids"}] (or plain CVE strings).
    Only `platforms` are generated; Sigma is always written for behavioural groups as the neutral source of truth.
    Generic TTP hunts are opt-in (`include_generic`) and capped at `max_generic` groups.
    """
    mitre = mitre or []
    platforms = [p for p in dict.fromkeys(platforms) if p in detection.PLATFORM_IDS]
    native = [p for p in platforms if p != "sigma"]
    queries: list[dict] = []
    missing: list[dict] = []

    def add(type_, title, platform, body, group, source_ids, provenance, opp=None, techniques=(), fp="", data_sources=(),
            origin="generated", log_sources=None, sigma_ref=None, engine=None):
        queries.append(_query_row(db, type_, title, platform, body, group, source_ids, provenance, opp, techniques, fp,
                                  data_sources, origin, log_sources, sigma_ref, engine))

    # IoA / TTP queries from detection opportunities (Sigma first, then per platform). One group per opportunity.
    for o in opps:
        group = "DET-" + o["id"].split("-", 1)[-1] if o["id"].startswith("DO-") else f"DET-{o['id']}"
        sids = o.get("source_ids") or mitre_source_ids(mitre, o.get("techniques", []))
        sigma = detection.to_sigma(o["title"], o["spec"], o["id"], o.get("techniques", []), o.get("fp_notes", ""))
        add(o["type"], o["title"], "sigma", sigma, group, sids, "derived", o["id"], o.get("techniques", []), o.get("fp_notes", ""),
            o["data_sources"])
        sig_id = queries[-1]["id"]
        for p in native:
            r = detection.render_query(o["spec"], p, days, o["title"], sigma)
            if r is None:
                missing.append({"opportunity": o, "platform": p, "sigma": sigma, "sigma_ref": sig_id, "group": group, "source_ids": sids})
                continue
            add(o["type"], o["title"], p, r["body"], group, sids, "derived", o["id"], o.get("techniques", []), o.get("fp_notes", ""),
                o["data_sources"], sigma_ref=sig_id, log_sources=r.get("log_sources"), engine=r["engine"])

    if missing and llm_fill:
        by_pair = {(m["opportunity"]["id"], m["platform"]): m for m in missing}
        for q in llm_fill(missing):
            m = by_pair.pop((q["opportunity_id"], q["platform"]), None)
            if m:
                o = m["opportunity"]
                add(o["type"], o["title"], q["platform"], q["query"], m["group"], m["source_ids"], "derived", o["id"],
                    o.get("techniques", []), o.get("fp_notes", ""), o["data_sources"], sigma_ref=m["sigma_ref"],
                    engine=detection.ENGINE_LLM)
    elif missing:
        gaps = sorted({f"{detection.PLATFORM_BY_ID[m['platform']]['short']} ({detection.CATEGORIES[m['opportunity']['spec']['category']]})" for m in missing})
        logf(f"No native telemetry for: {', '.join(gaps)}", "warn")

    # IoC retro-hunt: one group per indicator type, Sigma plus each platform.
    queries += build_ioc_queries(db, platforms, days, ioc_values)

    # Vulnerability exposure: one group for all CVEs.
    cve_rows = [c if isinstance(c, dict) else {"cve": c, "source_ids": []} for c in cves or []]
    cve_ids = list(dict.fromkeys(c["cve"] for c in cve_rows if c.get("cve")))
    if cve_ids:
        sids = sort_sids(s for c in cve_rows for s in c.get("source_ids", []))
        title = f"Exposure to {', '.join(cve_ids[:4])}{' +' + str(len(cve_ids) - 4) if len(cve_ids) > 4 else ''}"
        for v in _vuln_queries(cve_ids, platforms, days):
            add("vuln", title, v["platform"], v["body"], "VULN-1", sids, "derived", data_sources=["vuln_mgmt"],
                log_sources=v["log_sources"])

    # Wider TTP hunts (not threat-specific): opt-in, capped, never duplicating an opportunity's logic.
    if include_generic:
        used_titles = {o["title"] for o in opps}
        used_specs = {spec_key(o["spec"]) for o in opps}
        n = 0
        for tid in dict.fromkeys(techniques):
            for t in TECHNIQUE_OPPORTUNITIES.get(tid, []):
                if n >= max_generic:
                    break
                if t["type"] != "ttp" or t["title"] in used_titles or spec_key(t["spec"]) in used_specs:
                    continue
                used_titles.add(t["title"])
                used_specs.add(spec_key(t["spec"]))
                n += 1
                group = f"TTP-{n}"
                sids = mitre_source_ids(mitre, [tid])
                sigma = detection.to_sigma(t["title"], t["spec"], group, [tid], t["fp_notes"], level="medium")
                add("ttp", t["title"], "sigma", sigma, group, sids, "generic", None, [tid], t["fp_notes"], [t["spec"]["category"]])
                sig_id = queries[-1]["id"]
                for p in native:
                    r = detection.render_query(t["spec"], p, days, t["title"], sigma)
                    if r:
                        add("ttp", t["title"], p, r["body"], group, sids, "generic", None, [tid], t["fp_notes"], [t["spec"]["category"]],
                            sigma_ref=sig_id, log_sources=r.get("log_sources"), engine=r["engine"])

    # Vendor-supplied reference queries: each its own group, kept verbatim (deduplicated by body).
    seen_bodies: set[str] = set()
    n = 0
    for vq in vendor_queries:
        norm = re.sub(r"\s+", " ", vq.get("query", "")).strip().lower()
        if not norm or norm in seen_bodies:
            continue
        seen_bodies.add(norm)
        n += 1
        plat = vq["platform"] if vq["platform"] in detection.PLATFORM_IDS else "kql_defender" if "kql" in vq["platform"].lower() else vq["platform"]
        add("ioa", f"{vq['title']} (vendor, {vq.get('source_id', '')})".replace(", )", ")"), plat, vq["query"], f"VREF-{n}",
            [vq["source_id"]] if vq.get("source_id") else [], "vendor", origin="reference", log_sources=[])
    return queries


# --------------------------------------------------------------------------- 8. IoC extraction + enrichment

ROLE_MALICIOUS = re.compile(r"(c2|command|payload|malicious|exploit|attacker|dropp|web ?shell|ransom|backdoor|stag|download)", re.I)


def stage_iocs(ctx: Ctx):
    sources = {s["id"]: s for s in ctx.artifacts["discovery"]["sources"]}
    ext = ctx.artifacts["extraction"]["results"]
    merged: dict[tuple[str, str], dict] = {}
    for sid, r in ext.items():
        if not r.get("ok"):
            continue
        for i in r["notes"].get("iocs", []):
            v = refang(i["value"])
            k = (i["type"], v.lower())
            m = merged.setdefault(k, {"type": i["type"], "value": v, "roles": set(), "source_ids": set(), "contexts": []})
            m["source_ids"].add(sid)
            if i.get("role"):
                m["roles"].add(i["role"])
        for i in r.get("regex_iocs", []):
            if i["type"] == "cve":
                continue
            k = (i["type"], i["value"].lower())
            m = merged.setdefault(k, {"type": i["type"], "value": i["value"], "roles": set(), "source_ids": set(), "contexts": []})
            m["source_ids"].add(sid)
            for c in i.get("contexts", []):
                if c not in m["contexts"] and len(m["contexts"]) < 3:
                    m["contexts"].append(c)
    ctx.log(f"{len(merged)} unique indicators after refang + dedupe")

    # The clients' own domains, hostnames and IP ranges are target assets, not IoCs: never enriched (that would send
    # client infrastructure to third-party OSINT providers) and never hunted as malicious.
    with SessionLocal() as db:
        assets = AssetIndex.load(db)
    target_assets = []
    for k, m in list(merged.items()):
        hit = assets.match(m["type"], m["value"])
        if hit:
            target_assets.append({"type": m["type"], "value": m["value"], **hit.as_dict(), "source_ids": sorted(m["source_ids"]),
                                  "context": m["contexts"][0] if m["contexts"] else ""})
            del merged[k]
    if target_assets:
        ctx.log(f"{len(target_assets)} client-owned value(s) kept as target assets, not IoCs: "
                + ", ".join(sorted({t['value'] for t in target_assets})[:5]))

    # Publication date per vendor source, for the intel first-seen that expiry is counted from (seed text has none).
    published = {sid: ((ext.get(sid) or {}).get("fetch") or {}).get("published") or s.get("published")
                 for sid, s in sources.items() if s.get("origin") != "seed_text"}
    with SessionLocal() as db:
        keys = osint.get_keys(db)
        expiry = osint.get_expiry(db)
        extra_good = (db.get(Setting, KNOWN_GOOD_HASHES_SETTING) or Setting(value={})).value or {}
        enabled = [p["name"] for p in osint.PROVIDERS if keys.get(p["id"])]
        if not enabled:
            ctx.log("No OSINT API keys configured; verdicts use vendor context only (Settings > OSINT API keys)", "warn")
        out = []
        enrich_budget = 150
        done = 0
        for m in sorted(merged.values(), key=lambda x: -len(x["source_ids"])):
            ctx.check_cancel()
            cached = db.query(Ioc).filter_by(type=m["type"], value=m["value"]).first()
            rep = {}
            if cached and cached.enriched_at and (datetime.now(timezone.utc) - cached.enriched_at.replace(tzinfo=timezone.utc)) < osint.CACHE_TTL:
                rep = cached.reputation or {}
            elif enabled and enrich_budget > 0 and m["type"] in ("ipv4", "domain", "url", "sha256", "sha1", "md5"):
                rep = osint.enrich(m["type"], m["value"], keys)
                enrich_budget -= 1
                if cached is None:
                    cached = Ioc(type=m["type"], value=m["value"], first_seen=datetime.now(timezone.utc))
                    db.add(cached)
                cached.reputation = rep
                cached.enriched_at = datetime.now(timezone.utc)
                db.commit()
            done += 1
            if done % 5 == 0:
                ctx.progress(f"{done} of {len(merged)} enriched")
            vendor_sids = [s for s in m["source_ids"] if sources.get(s, {}).get("origin") != "seed_text"]
            best_rel = min((sources.get(s, {}).get("reliability", "C") for s in vendor_sids), default="C")
            # "Named as C2/payload by a vendor": the role, or the sentence the indicator came from, says what it is.
            named = any(ROLE_MALICIOUS.search(r) for r in m["roles"]) or any(ROLE_MALICIOUS.search(c) for c in m["contexts"])
            listed = bool(vendor_sids)  # appears in a vendor's indicator list without a stated role
            good = known_good_hash(m["value"], extra_good) if m["type"] in ("sha256", "sha1", "md5") else None
            fs = osint.intel_first_seen(rep, [published.get(s) for s in m["source_ids"]])
            if named and vendor_sids:
                v = osint.verdict(m["type"], rep, True, best_rel, fs, expiry, known_good=bool(good))
            else:
                v = osint.verdict(m["type"], rep, listed and m["type"] not in ("file_name", "file_path"), "C", fs, expiry,
                                  known_good=bool(good))
            role = "; ".join(sorted(m["roles"]))
            exp = osint.expires_at(m["type"], fs, expiry)
            out.append({
                "type": m["type"], "value": defang(m["value"], m["type"]), "role": role,
                "context": m["contexts"][0] if m["contexts"] else role,
                "contexts": m["contexts"], "source_ids": sorted(m["source_ids"]), "reputation": rep,
                "reputation_summary": osint.reputation_summary(rep), "verdict": v,
                "intel_first_seen": fs.isoformat() if fs else None, "expires_at": exp.isoformat() if exp else None,
                **({"known_good": good} if good else {}),
            })
    counts = {}
    for i in out:
        counts[i["verdict"]] = counts.get(i["verdict"], 0) + 1
    ctx.log("Verdicts: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    return {"iocs": out, "providers": enabled, "target_assets": target_assets}, f"{len(out)} IoCs"


# --------------------------------------------------------------------------- 9. Report build

def enrich_vulnerabilities(ctx: Ctx, ent_vulns: list[dict]) -> list[dict]:
    """Deterministic post-check (spec section 12): look every CVE up in NVD, CISA KEV and EPSS.

    Runs before the report transaction opens (NVD is rate limited). Hunter-edited vulnerabilities are enriched in
    place of the generated ones. Network failures only log a warning and keep the existing values.
    """
    with SessionLocal() as db:
        prev = db.get(Research, ctx.research_id).record or {}
    base = prev.get("vulnerabilities", []) if "vulnerabilities" in prev.get("_edited", []) else ent_vulns
    base = [{"kev_added": None, "epss": None, **v} for v in base]
    try:
        out, _ = vulns.enrich(base, logf=ctx.log)
    except Exception as e:  # noqa: BLE001 - enrichment never fails a run
        ctx.log(f"CVE enrichment skipped: {e}", "warn")
        out = base
    return out


def stage_report(ctx: Ctx):
    arts = ctx.artifacts
    syn = arts["synthesis"]
    nar, ent = syn["narrative"], syn["entities"]
    ext = arts["extraction"]["results"]
    enriched_vulns = enrich_vulnerabilities(ctx, ent["vulnerabilities"])
    with SessionLocal() as db:
        r = db.get(Research, ctx.research_id)
        prev = r.record or {}
        edited = set(prev.get("_edited", []))
        from ..models import Run  # local import to avoid cycle at module import
        run = db.get(Run, ctx.run_id)
        stage_status = run.stage_status or {}

        sources = []
        for s in arts["discovery"]["sources"]:
            e = ext.get(s["id"], {})
            f = e.get("fetch", {})
            notes = e.get("notes", {}) if e.get("ok") else {}
            sources.append({
                "id": s["id"], "url": s["url"], "title": f.get("title") or s.get("title") or s["url"], "publisher": s["publisher"],
                "published": f.get("published") or s.get("published"), "last_modified": f.get("last_modified"),
                "last_fetched": datetime.now(timezone.utc).date().isoformat(), "reliability": s.get("reliability", "C"),
                "credibility": 2 if s.get("reliability") in ("A", "B") else 3, "origin": s.get("origin"),
                "content_hash": f.get("content_hash"), "fetch_method": f.get("method"),
                "included": e.get("ok", False) and s["id"] not in ctx.config.get("excluded_sources", []),
                "status": "read" if e.get("ok") else ("excluded" if e.get("excluded") else "unreadable"),
                "summary": notes.get("summary", ""), "counts": {
                    "claims": len(notes.get("claims", [])), "techniques": len(notes.get("ttps", [])),
                    "iocs": len(notes.get("iocs", [])) + len(e.get("regex_iocs", [])), "queries": len(notes.get("vendor_queries", []))},
            })

        attack_paths = []
        for i, p in enumerate(ent["attack_paths"], 1):
            attack_paths.append({"id": f"AP-{i}", "name": p["name"],
                                 "steps": [{**s, "ref": f"AP-{i}.{j}"} for j, s in enumerate(p["steps"], 1)]})
        opps = arts["detection"]["opportunities"]
        queries = arts["queries"]["queries"]
        for o in opps:
            o["queries"] = [q["id"] for q in queries if q.get("opportunity_id") == o["id"]]

        hunts = {
            "queries": queries,
            "ioc_queries": [q["id"] for q in queries if q["type"] == "ioc"],
            "ioa_queries": [q["id"] for q in queries if q["type"] == "ioa"],
            "vulnerability_queries": [q["id"] for q in queries if q["type"] == "vuln"],
            "ttp_queries": [q["id"] for q in queries if q["type"] == "ttp"],
            "platforms": ctx.config.get("platforms", []), "lookback_days": ctx.config.get("lookback_days", 30),
        }
        log_sources_req = log_sources_required(queries)

        workflow = []
        for sid, label in STAGES:
            st = stage_status.get(sid, {})
            if sid in ("report", "export"):
                continue
            workflow.append({"step": label, "actor": "agent", "started_at": st.get("started_at"), "finished_at": st.get("finished_at"),
                             "notes": st.get("badge") or ""})
        workflow.append({"step": "Hunter review", "actor": "hunter", "started_at": None, "finished_at": None, "notes": "Pending"})

        providers = arts.get("iocs", {}).get("providers", [])
        tools_used = [{"name": "ThreatLens pipeline agents", "category": "platform", "detail": f"{'Claude ' + get_settings().llm_model if _use_llm(ctx) else 'Offline heuristics'}"}]
        tools_used += [{"name": p, "category": "osint", "detail": "IoC reputation"} for p in providers]
        tools_used += [{"name": "MITRE ATT&CK", "category": "reference", "detail": "Technique validation"}]

        record = {
            "title": nar["title"], "status": r.status, "tlp": ctx.config.get("tlp", r.tlp), "classification": nar["classification"],
            "severity": nar["impact"]["severity"], "confidence": nar["confidence"],
            "executive_summary": nar["executive_summary"], "impact": nar["impact"],
            "patching_insufficient": nar.get("patching_insufficient", False),
            "recommendations": nar["recommendations"], "results": [], "mitre": arts["attack"]["mitre"],
            "tools_used": tools_used, "workflow": workflow, "hunts": hunts, "industries": nar["industries"],
            "vulnerabilities": enriched_vulns,
            "threat_actors": ent["threat_actors"], "malware_tools": ent["malware_tools"], "attack_paths": attack_paths,
            "ioas": [{**x, "id": f"IOA-{i}"} for i, x in enumerate(ent["ioas"], 1)],
            "iocs": arts.get("iocs", {}).get("iocs", []),
            "target_assets": arts.get("iocs", {}).get("target_assets", []),
            "detection_opportunities": opps, "log_sources_required": log_sources_req,
            "timeline": nar["timeline"], "sources": sources, "claims": nar["claims"], "conflicts": nar["conflicts"],
            "geography": nar["geography"], "study": nar["study"], "tags": [], "related_research_ids": prev.get("related_research_ids", []),
            "affected_technologies": sorted({p for v in enriched_vulns for p in v.get("affected_products", [])}),
            "run": {"id": ctx.run_id, "mode": ctx.mode, "tokens": run.cost_tokens},
            "review": {k: "generated" for k in ("executive_summary", "impact", "recommendations", "mitre", "hunts", "iocs", "study", "attack_paths")},
            "_edited": sorted(edited),
        }
        # Keep hunter edits made to an earlier version of this record.
        for k in edited:
            if k in prev:
                record[k] = prev[k]
                record["review"][k] = "edited"
        record["vulnerabilities"] = enriched_vulns  # already built from the hunter's edits when there are any

        # Analyst IoC decisions (false positive / benign / excluded) survive re-runs. Apply them and the library
        # overrides, then drop from the retro-hunts anything now hidden that query generation could not know about
        # (it runs in parallel with enrichment); only the IOC-* groups are touched.
        if prev.get("ioc_review"):
            record["ioc_review"] = prev["ioc_review"]
        apply_ioc_review(record, library_overrides_by_key(db))
        changed = regenerate_ioc_queries(db, record)
        if changed:
            ctx.log("Retro-hunt queries regenerated after IoC verdicts: " +
                    ", ".join(f"{c['group']} {c['before']}→{c['after']}" for c in changed))

        applic, gaps = [], []
        for wid in ctx.config.get("workspace_ids", []):
            ws = db.get(Workspace, wid)
            if ws:
                applic.append(applicability(record, ws))
                gaps += coverage_gaps(record, ws)
        record["applicability"] = applic
        record["coverage_gaps"] = gaps

        # Related research: shared CVEs or actors.
        keys = {v["cve"] for v in record["vulnerabilities"]} | {a["name"].lower() for a in record["threat_actors"]}
        related = []
        for other in db.query(Research).filter(Research.id != r.id).all():
            orec = other.record or {}
            okeys = {v.get("cve") for v in orec.get("vulnerabilities", [])} | {a.get("name", "").lower() for a in orec.get("threat_actors", [])}
            if keys & okeys:
                related.append(other.id)
        record["related_research_ids"] = sorted(set(record["related_research_ids"]) | set(related))

        first = not prev
        r.workspace_ids = ctx.config.get("workspace_ids", r.workspace_ids)
        save_record(db, r, record, r.created_by, "Run completed" if first else "Pipeline re-run", bump=not first)
        db.flush()
        vulns.update_library(db, record["vulnerabilities"])
        ensure_results(db, r)
        # Mirror results into the record for exports.
        from ..models import Result
        r.record = {**r.record, "results": [
            {"workspace_id": x.workspace_id, "status": x.status, "summary": x.summary, "hunt_window": x.hunt_window,
             "queries_run": x.queries_run, "analyst": x.analyst_id} for x in db.query(Result).filter_by(research_id=r.id).all()]}
        started = run.started_at.replace(tzinfo=timezone.utc) if run.started_at and run.started_at.tzinfo is None else run.started_at
        dur = (datetime.now(timezone.utc) - started).total_seconds() if started else 0
        read = sum(1 for s in sources if s["status"] == "read")
        log_activity(db, r.id, "run_completed", f"Run completed · {read} sources · {int(dur // 60)} min {int(dur % 60)} s",
                     run_id=ctx.run_id)
        db.commit()
    return {"record_version": r.version}, f"v{r.version}"


# --------------------------------------------------------------------------- 10. Export readiness

def stage_export(ctx: Ctx):
    with SessionLocal() as db:
        r = db.get(Research, ctx.research_id)
        rec = r.record or {}
    issues = []
    unsupported = [c for c in rec.get("claims", []) if not c.get("source_ids")]
    if unsupported:
        issues.append(f"{len(unsupported)} unsupported claim(s) must be edited before publishing")
    disputed = [c for c in rec.get("conflicts", []) if c.get("status") == "disputed"]
    if disputed:
        issues.append(f"{len(disputed)} disputed claim(s) need a reviewer decision")
    bad_cves = [v.get("cve") for v in rec.get("vulnerabilities", []) if v.get("validation") in ("not_found", "rejected", "invalid_format")]
    if bad_cves:
        issues.append(f"CVE id(s) not found or rejected in NVD: {', '.join(bad_cves)}")
    lint = [q for q in rec.get("hunts", {}).get("queries", []) if q.get("lint")]
    if lint:
        issues.append(f"{len(lint)} quer{'y' if len(lint) == 1 else 'ies'} failed syntax lint")
    if rec.get("tlp") == "RED":
        issues.append("TLP:RED — email export disabled")
    for i in issues:
        ctx.log(i, "warn")
    if issues:
        w = StageWarning(f"{len(issues)} to review", "; ".join(issues))
        w.data = {"issues": issues}
        raise w
    ctx.log("Draft ready for review and export")
    return {"issues": []}, "ready"
