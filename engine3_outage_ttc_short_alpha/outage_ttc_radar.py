"""Engine 3: US-Direct Cloud/LLM Outage Detector, S2-14 TTC Amplification Radar & Live Tradable Market Alpha Feeder."""
from __future__ import annotations

import datetime as dt
import email.utils
import json
import re
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote

from core_cost_crusher.net_guard import canonical_json_bytes, fetch_public_bytes, fetch_public_json, sha256_hex, utc_now

LLM_PROBE_ENDPOINTS: Tuple[Tuple[str, str], ...] = (
    ("openrouter", "https://openrouter.ai/api/v1/models"),
    ("openai", "https://api.openai.com/v1/models"),
    ("anthropic", "https://api.anthropic.com/v1/models"),
    ("groq", "https://api.groq.com/openai/v1/models"),
    ("together", "https://api.together.xyz/v1/models"),
    ("deepseek", "https://api.deepseek.com/models"),
    ("fireworks", "https://api.fireworks.ai/inference/v1/models"),
    ("google_ai", "https://generativelanguage.googleapis.com/v1beta/models"),
)

# Authoritative live public incident/status feeds across AWS, GCP, Azure, Cloudflare, OpenAI, Anthropic, GitHub
CLOUD_STATUS_FEEDS: Tuple[Tuple[str, str], ...] = (
    ("aws_currentevents", "https://health.aws.amazon.com/public/currentevents"),
    ("aws_cloudfront_rss", "https://status.aws.amazon.com/rss/cloudfront.rss"),
    ("gcp_incidents", "https://status.cloud.google.com/incidents.json"),
    ("azure_status_rss", "https://azure.status.microsoft/en-us/status/feed/"),
    ("cloudflare_incidents", "https://www.cloudflarestatus.com/api/v2/incidents.json"),
    ("openai_incidents", "https://status.openai.com/api/v2/incidents.json"),
    ("anthropic_incidents", "https://status.anthropic.com/api/v2/incidents.json"),
    ("github_incidents", "https://www.githubstatus.com/api/v2/incidents.json"),
)

# Public AI/inference targets for passive, single-request S2-14 TTC amplification auditing (0 floods)
TTC_PUBLIC_TARGETS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("openrouter.ai", ("https://openrouter.ai/api/v1/models",)),
    ("api.openai.com", ("https://api.openai.com/v1/models",)),
    ("api.anthropic.com", ("https://api.anthropic.com/v1/models",)),
    ("api.groq.com", ("https://api.groq.com/openai/v1/models",)),
    ("api.deepseek.com", ("https://api.deepseek.com/models",)),
    ("api.together.xyz", ("https://api.together.xyz/v1/models",)),
)

# Authoritative live public market endpoints (strictly read-only public feeds, zero synthetic prices)
POLYMARKET_MARKETS_URL = (
    "https://gamma-api.polymarket.com/markets?active=true&closed=false&limit=100&order=volume24hr&ascending=false"
)
POLYMARKET_AI_EVENTS_URL = (
    "https://gamma-api.polymarket.com/events?active=true&closed=false&tag_slug=ai&limit=40"
)
POLYMARKET_TECH_EVENTS_URL = (
    "https://gamma-api.polymarket.com/events?active=true&closed=false&tag_slug=tech&limit=30"
)
POLYMARKET_CLOB_BOOK_URL = "https://clob.polymarket.com/book?token_id="
HYPERLIQUID_INFO_URL = "https://api.hyperliquid.xyz/info"
KALSHI_EVENTS_URL = (
    "https://api.elections.kalshi.com/trade-api/v2/events?status=open&with_nested_markets=true&limit=40"
)

HYPERLIQUID_COMPUTE_AI_PERPS: Tuple[Tuple[str, str], ...] = (
    ("TAO", "depin_compute"),
    ("RENDER", "depin_compute"),
    ("IO", "depin_compute"),
    ("FET", "ai_agent_infra"),
    ("WLD", "ai_agent_infra"),
    ("VIRTUAL", "ai_agent_infra"),
    ("GRASS", "depin_compute"),
    ("FIL", "depin_storage"),
    ("AR", "depin_storage"),
    ("NEAR", "l1_ai_compute"),
    ("SOL", "l1_ai_compute"),
    ("ETH", "l1_ai_compute"),
    ("ICP", "l1_ai_compute"),
    ("NVDA", "ai_equity_perp"),
)

_POLYMARKET_THEME_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("gpu_h100_compute", re.compile(r"\b(h100|h200|b200|gpu|ornn|rental price|compute|datacenter|data center)\b", re.I)),
    ("openai", re.compile(r"\b(openai|chatgpt|gpt-?5|gpt-?4|sam altman|agi)\b", re.I)),
    ("anthropic", re.compile(r"\b(anthropic|claude|dario amodei)\b", re.I)),
    ("google_ai", re.compile(r"\b(google|alphabet|gemini|deepmind|gcp)\b", re.I)),
    ("nvidia_semis", re.compile(r"\b(nvidia|nvda|tsmc|semiconductor|largest company)\b", re.I)),
    ("cloud_hyperscaler", re.compile(r"\b(aws|amazon|microsoft|azure|cloudflare|cloud|outage)\b", re.I)),
    ("crypto_ai_depin", re.compile(r"\b(bittensor|tao|render|fetch\.ai|worldcoin|deepseek|xai|grok|llm|dllm)\b", re.I)),
)

_KALSHI_AI_TECH_RE = re.compile(
    r"\b(ai|artificial intelligence|openai|anthropic|claude|gpt|google|gemini|nvidia|nvda|cloud|aws|azure|h100|gpu|deepseek|xai|grok|microsoft|amazon|meta|outage|llm|model|robot|chip|semiconductor)\b",
    re.I,
)


def _parse_iso_dt(raw: Any) -> Optional[dt.datetime]:
    txt = str(raw or "").strip()
    if not txt:
        return None
    if txt.isdigit():
        try:
            return dt.datetime.fromtimestamp(int(txt), tz=dt.timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    try:
        if txt.endswith("Z"):
            txt = txt[:-1] + "+00:00"
        parsed = dt.datetime.fromisoformat(txt)
        return parsed.astimezone(dt.timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        pass
    try:
        parsed_rfc = email.utils.parsedate_to_datetime(txt)
        if parsed_rfc is not None:
            return parsed_rfc.astimezone(dt.timezone.utc) if parsed_rfc.tzinfo else parsed_rfc.replace(tzinfo=dt.timezone.utc)
    except (TypeError, ValueError):
        pass
    return None


def _fmt_utc(d: Optional[dt.datetime]) -> str:
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else ""


def _duration_minutes(start_dt: Optional[dt.datetime], end_dt: Optional[dt.datetime]) -> Optional[float]:
    if not start_dt:
        return None
    stop = end_dt or dt.datetime.now(dt.timezone.utc)
    diff = (stop - start_dt).total_seconds() / 60.0
    return round(max(0.0, diff), 2)


def _safe_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _safe_json_list(raw: Any) -> List[Any]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, list) else []
        except ValueError:
            return []
    return []


def _match_polymarket_themes(text: str) -> List[str]:
    themes: List[str] = []
    for name, pat in _POLYMARKET_THEME_PATTERNS:
        if pat.search(text):
            themes.append(name)
    return themes


def _fetch_polymarket_clob_book(token_id: str, timeout: float = 5.0) -> dict[str, Any]:
    """Fetch live best bid/ask from Polymarket CLOB for a single token_id (None on failure)."""
    tid = str(token_id or "").strip()
    if not tid:
        return {"ok": False, "best_bid": None, "best_ask": None, "spread_bps": None}
    res = fetch_public_json(f"{POLYMARKET_CLOB_BOOK_URL}{quote(tid)}", timeout=timeout)
    if not res.get("ok") or not isinstance(res.get("data"), dict):
        return {"ok": False, "best_bid": None, "best_ask": None, "spread_bps": None, "status": res.get("status", 0)}
    data = res["data"]
    bids = [b for b in (data.get("bids") or []) if isinstance(b, dict)]
    asks = [a for a in (data.get("asks") or []) if isinstance(a, dict)]
    bid_prices = [_safe_float(b.get("price")) for b in bids]
    ask_prices = [_safe_float(a.get("price")) for a in asks]
    bid_vals = [p for p in bid_prices if p is not None]
    ask_vals = [p for p in ask_prices if p is not None]
    best_bid = max(bid_vals) if bid_vals else None
    best_ask = min(ask_vals) if ask_vals else None
    spread_bps: Optional[int] = None
    if best_bid is not None and best_ask is not None and best_ask >= best_bid:
        spread_bps = int(round((best_ask - best_bid) * 10000.0))
    return {
        "ok": True,
        "best_bid": best_bid,
        "best_ask": best_ask,
        "spread_bps": spread_bps,
        "raw_sha256": res.get("raw_sha256", ""),
    }


def _normalize_polymarket_market(
    mkt: Mapping[str, Any],
    *,
    raw_sha256: str,
    source_feed: str,
    event_slug: str = "",
    event_title: str = "",
) -> Optional[dict[str, Any]]:
    """Filter & extract real live AI/Cloud/Compute/NVDA Polymarket contracts (zero synthetic prices)."""
    if bool(mkt.get("closed")):
        return None
    question = str(mkt.get("question") or "").strip()
    slug = str(mkt.get("slug") or "").strip()
    combined = f"{question} {slug} {event_title} {event_slug}"
    themes = _match_polymarket_themes(combined)
    if not themes:
        return None

    prices_raw = _safe_json_list(mkt.get("outcomePrices"))
    parsed_prices: List[float] = []
    for item in prices_raw:
        pf = _safe_float(item)
        if pf is not None and 0.0 <= pf <= 1.0:
            parsed_prices.append(pf)
    yes_price = parsed_prices[0] if len(parsed_prices) >= 1 else None
    no_price = parsed_prices[1] if len(parsed_prices) >= 2 else None

    # Skip already-settled 0/1 sub-markets inside multi-date events
    if yes_price is not None and (yes_price <= 0.0001 or yes_price >= 0.9999):
        return None

    clob_tokens = [str(t) for t in _safe_json_list(mkt.get("clobTokenIds")) if str(t).strip()]
    vol_total = _safe_float(mkt.get("volumeNum") if mkt.get("volumeNum") is not None else mkt.get("volume"))
    vol_24h = _safe_float(mkt.get("volume24hr"))
    liq = _safe_float(mkt.get("liquidityNum") if mkt.get("liquidityNum") is not None else mkt.get("liquidity"))

    return {
        "market_id": str(mkt.get("id") or ""),
        "condition_id": str(mkt.get("conditionId") or ""),
        "question": question[:220],
        "slug": slug,
        "event_slug": event_slug,
        "event_title": event_title[:160],
        "outcome_prices": parsed_prices if parsed_prices else None,
        "yes_price": yes_price,
        "no_price": no_price,
        "volume": round(vol_total, 2) if vol_total is not None else None,
        "volume24hr": round(vol_24h, 2) if vol_24h is not None else None,
        "liquidity": round(liq, 2) if liq is not None else None,
        "clob_token_ids": clob_tokens,
        "best_bid": None,
        "best_ask": None,
        "spread_bps": None,
        "matched_themes": themes,
        "source_feed": source_feed,
        "market_raw_sha256": raw_sha256,
    }


def fetch_polymarket_ai_compute_markets(
    *,
    timeout: float = 8.0,
    include_clob_books: bool = True,
    max_clob_lookups: int = 6,
) -> dict[str, Any]:
    """Fetch live active Polymarket AI / OpenAI / Anthropic / Google / Cloud / H100 / NVDA contracts."""
    t0 = time.monotonic()
    feed_specs = (
        ("gamma_markets_vol24h", POLYMARKET_MARKETS_URL),
        ("gamma_events_ai", POLYMARKET_AI_EVENTS_URL),
        ("gamma_events_tech", POLYMARKET_TECH_EVENTS_URL),
    )
    receipts: Dict[str, Any] = {}
    by_slug: Dict[str, Dict[str, Any]] = {}
    scanned_raw_markets = 0
    any_ok = False

    for name, url in feed_specs:
        res = fetch_public_json(url, timeout=timeout)
        receipts[name] = {
            "url": url,
            "ok": bool(res.get("ok")),
            "http_status": int(res.get("status") or 0),
            "raw_sha256": str(res.get("raw_sha256") or ""),
        }
        if not res.get("ok") or not isinstance(res.get("data"), list):
            continue
        any_ok = True
        raw_sha = str(res.get("raw_sha256") or "")
        rows = res["data"]
        if name == "gamma_markets_vol24h":
            scanned_raw_markets += len(rows)
            for mkt in rows:
                if not isinstance(mkt, dict):
                    continue
                norm = _normalize_polymarket_market(mkt, raw_sha256=raw_sha, source_feed=name)
                if norm and norm["slug"] and norm["slug"] not in by_slug:
                    by_slug[norm["slug"]] = norm
        else:
            for ev in rows:
                if not isinstance(ev, dict) or bool(ev.get("closed")):
                    continue
                ev_slug = str(ev.get("slug") or "")
                ev_title = str(ev.get("title") or "")
                mkts = ev.get("markets") or []
                if not isinstance(mkts, list):
                    continue
                scanned_raw_markets += len(mkts)
                for mkt in mkts:
                    if not isinstance(mkt, dict):
                        continue
                    norm = _normalize_polymarket_market(
                        mkt,
                        raw_sha256=raw_sha,
                        source_feed=name,
                        event_slug=ev_slug,
                        event_title=ev_title,
                    )
                    if norm and norm["slug"] and norm["slug"] not in by_slug:
                        by_slug[norm["slug"]] = norm

    markets = sorted(
        by_slug.values(),
        key=lambda x: (
            float(x.get("volume24hr") or 0.0),
            float(x.get("liquidity") or 0.0),
            float(x.get("volume") or 0.0),
        ),
        reverse=True,
    )

    clob_enriched = 0
    if include_clob_books and markets and max_clob_lookups > 0:
        for mkt in markets[:max_clob_lookups]:
            toks = mkt.get("clob_token_ids") or []
            if not toks:
                continue
            bk = _fetch_polymarket_clob_book(toks[0], timeout=min(timeout, 4.0))
            if bk.get("ok"):
                mkt["best_bid"] = bk.get("best_bid")
                mkt["best_ask"] = bk.get("best_ask")
                mkt["spread_bps"] = bk.get("spread_bps")
                clob_enriched += 1

    return {
        "ok": any_ok,
        "venue": "polymarket",
        "fetched_at_utc": utc_now(),
        "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "scanned_raw_markets": scanned_raw_markets,
        "matched_count": len(markets),
        "clob_books_enriched": clob_enriched,
        "http_receipts": receipts,
        "markets": markets[:30],
    }


def fetch_hyperliquid_ai_depin_perps(
    *,
    tickers: Sequence[Tuple[str, str]] = HYPERLIQUID_COMPUTE_AI_PERPS,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Fetch live Hyperliquid metaAndAssetCtxs for compute/AI/DePIN perps (strictly None if unlisted/unreachable)."""
    t0 = time.monotonic()
    res = fetch_public_json(
        HYPERLIQUID_INFO_URL,
        method="POST",
        payload={"type": "metaAndAssetCtxs"},
        timeout=timeout,
    )
    if not res.get("ok") or not isinstance(res.get("data"), list) or len(res["data"]) < 2:
        return {
            "ok": False,
            "venue": "hyperliquid",
            "fetched_at_utc": utc_now(),
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "http_status": int(res.get("status") or 0),
            "error": str(res.get("error") or f"http_{res.get('status', 0)}"),
            "raw_sha256": str(res.get("raw_sha256") or ""),
            "total_universe_perps": 0,
            "matched_count": 0,
            "perps": [],
            "unlisted_tickers": [t for t, _ in tickers],
        }

    meta, ctxs = res["data"][0], res["data"][1]
    universe = meta.get("universe") if isinstance(meta, dict) else []
    if not isinstance(universe, list) or not isinstance(ctxs, list):
        return {
            "ok": False,
            "venue": "hyperliquid",
            "fetched_at_utc": utc_now(),
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": "unexpected_hyperliquid_schema",
            "raw_sha256": str(res.get("raw_sha256") or ""),
            "total_universe_perps": 0,
            "matched_count": 0,
            "perps": [],
            "unlisted_tickers": [t for t, _ in tickers],
        }

    raw_sha = str(res.get("raw_sha256") or "")
    target_map = {sym.upper(): sector for sym, sector in tickers}
    found_syms: set[str] = set()
    perps: List[Dict[str, Any]] = []

    for u, ctx in zip(universe, ctxs):
        if not isinstance(u, dict) or not isinstance(ctx, dict):
            continue
        sym = str(u.get("name") or "").upper()
        if sym not in target_map:
            continue
        found_syms.add(sym)
        mark_px = _safe_float(ctx.get("markPx"))
        oracle_px = _safe_float(ctx.get("oraclePx"))
        oi_base = _safe_float(ctx.get("openInterest"))
        vol_24h = _safe_float(ctx.get("dayNtlVlm"))
        funding_hr = _safe_float(ctx.get("funding"))
        oi_usd = round(oi_base * mark_px, 2) if (oi_base is not None and mark_px is not None) else None
        ann_funding_pct = round(funding_hr * 24.0 * 365.0 * 100.0, 4) if funding_hr is not None else None
        basis_bps: Optional[float] = None
        if mark_px is not None and oracle_px is not None and oracle_px > 0:
            basis_bps = round(((mark_px - oracle_px) / oracle_px) * 10000.0, 2)
        dislocated = bool(
            (ann_funding_pct is not None and abs(ann_funding_pct) >= 25.0)
            or (basis_bps is not None and abs(basis_bps) >= 15.0)
        )
        perps.append(
            {
                "ticker": sym,
                "sector": target_map[sym],
                "is_delisted": bool(u.get("isDelisted")),
                "mark_px": mark_px,
                "oracle_px": oracle_px,
                "open_interest": oi_base,
                "open_interest_usd": oi_usd,
                "volume_24h_usd": round(vol_24h, 2) if vol_24h is not None else None,
                "hourly_funding_rate": funding_hr,
                "annualized_funding_pct": ann_funding_pct,
                "basis_bps": basis_bps,
                "funding_dislocation": dislocated,
                "market_raw_sha256": raw_sha,
            }
        )

    perps.sort(key=lambda p: (bool(p.get("funding_dislocation")), float(p.get("volume_24h_usd") or 0.0)), reverse=True)
    unlisted = [sym for sym, _ in tickers if sym.upper() not in found_syms]

    return {
        "ok": True,
        "venue": "hyperliquid",
        "fetched_at_utc": utc_now(),
        "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "http_status": int(res.get("status") or 200),
        "raw_sha256": raw_sha,
        "total_universe_perps": len(universe),
        "matched_count": len(perps),
        "dislocated_count": sum(1 for p in perps if p.get("funding_dislocation")),
        "perps": perps,
        "unlisted_tickers": unlisted,
    }


def _parse_kalshi_price(mkt: Mapping[str, Any], dollar_key: str, cent_key: str) -> Optional[float]:
    dv = _safe_float(mkt.get(dollar_key))
    if dv is not None and 0.0 <= dv <= 1.0:
        return round(dv, 4)
    cv = _safe_float(mkt.get(cent_key))
    if cv is not None and 0.0 <= cv <= 100.0:
        return round(cv / 100.0, 4)
    return None


def fetch_kalshi_ai_tech_markets(*, timeout: float = 8.0) -> dict[str, Any]:
    """Fetch live open Kalshi AI/Tech/Science events & nested markets (strictly None if price absent)."""
    t0 = time.monotonic()
    res = fetch_public_json(KALSHI_EVENTS_URL, timeout=timeout)
    if not res.get("ok") or not isinstance(res.get("data"), dict):
        return {
            "ok": False,
            "venue": "kalshi",
            "fetched_at_utc": utc_now(),
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "http_status": int(res.get("status") or 0),
            "error": str(res.get("error") or f"http_{res.get('status', 0)}"),
            "raw_sha256": str(res.get("raw_sha256") or ""),
            "events_scanned": 0,
            "matched_count": 0,
            "markets": [],
        }

    raw_sha = str(res.get("raw_sha256") or "")
    events = res["data"].get("events") or []
    matched: List[Dict[str, Any]] = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        title = str(ev.get("title") or "")
        cat = str(ev.get("category") or "")
        ev_ticker = str(ev.get("event_ticker") or "")
        if not (_KALSHI_AI_TECH_RE.search(f"{title} {ev_ticker}") or "technology" in cat.lower()):
            continue
        for m in (ev.get("markets") or [])[:3]:
            if not isinstance(m, dict):
                continue
            yes_bid = _parse_kalshi_price(m, "yes_bid_dollars", "yes_bid")
            yes_ask = _parse_kalshi_price(m, "yes_ask_dollars", "yes_ask")
            last_px = _parse_kalshi_price(m, "last_price_dollars", "last_price")
            mid_px: Optional[float] = None
            if yes_bid is not None and yes_ask is not None:
                mid_px = round((yes_bid + yes_ask) / 2.0, 4)
            elif last_px is not None:
                mid_px = last_px
            matched.append(
                {
                    "event_ticker": ev_ticker,
                    "market_ticker": str(m.get("ticker") or ev_ticker),
                    "title": str(m.get("title") or title)[:200],
                    "category": cat,
                    "yes_bid": yes_bid,
                    "yes_ask": yes_ask,
                    "last_price": last_px,
                    "mid_price": mid_px,
                    "volume_24h": _safe_float(m.get("volume_24h_fp") or m.get("volume_24h")),
                    "open_interest": _safe_float(m.get("open_interest_fp") or m.get("open_interest")),
                    "market_raw_sha256": raw_sha,
                }
            )

    matched.sort(key=lambda x: (x.get("mid_price") is not None, float(x.get("volume_24h") or 0.0)), reverse=True)
    return {
        "ok": True,
        "venue": "kalshi",
        "fetched_at_utc": utc_now(),
        "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "http_status": int(res.get("status") or 200),
        "raw_sha256": raw_sha,
        "events_scanned": len(events),
        "matched_count": len(matched),
        "markets": matched[:15],
    }


def _probe_single_llm(name: str, url: str, timeout: float = 6.0) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        status, hdrs, raw, raw_sha = fetch_public_bytes(url, timeout=timeout, max_bytes=32768)
        ms = round((time.monotonic() - t0) * 1000.0, 2)
        degraded = status == 429 or status >= 500 or ms > 4000.0
        return {
            "provider": name,
            "endpoint": url,
            "http_status": status,
            "latency_ms": ms,
            "response_bytes": len(raw),
            "degraded": degraded,
            "cf_ray": hdrs.get("cf-ray", ""),
            "ratelimit_remaining": hdrs.get("x-ratelimit-remaining-requests", hdrs.get("x-ratelimit-remaining", "")),
            "evidence_sha256": raw_sha,
        }
    except Exception as exc:
        return {
            "provider": name,
            "endpoint": url,
            "http_status": 0,
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "response_bytes": 0,
            "degraded": True,
            "error": str(exc),
            "evidence_sha256": "",
        }


def _parse_statuspage_incidents(
    provider: str,
    url: str,
    data: Any,
    raw_sha: str,
) -> Tuple[str, str, int, List[Dict[str, Any]]]:
    incidents_raw = data.get("incidents") if isinstance(data, dict) else []
    if not isinstance(incidents_raw, list):
        incidents_raw = []
    windows: List[Dict[str, Any]] = []
    active_count = 0
    highest_impact = "none"
    rank_map = {"none": 0, "maintenance": 1, "minor": 2, "major": 3, "critical": 4}
    for inc in incidents_raw[:8]:
        if not isinstance(inc, dict):
            continue
        st = str(inc.get("status") or "").lower()
        imp = str(inc.get("impact") or "none").lower()
        is_active = st not in ("resolved", "postmortem", "completed")
        if is_active:
            active_count += 1
            if rank_map.get(imp, 0) > rank_map.get(highest_impact, 0):
                highest_impact = imp if imp != "none" else "minor"
        s_dt = _parse_iso_dt(inc.get("started_at") or inc.get("created_at"))
        e_dt = _parse_iso_dt(inc.get("resolved_at"))
        if not e_dt and not is_active:
            e_dt = _parse_iso_dt(inc.get("updated_at"))
        s_iso = _fmt_utc(s_dt)
        e_iso = _fmt_utc(e_dt)
        windows.append(
            {
                "provider": provider,
                "incident_id": str(inc.get("id") or ""),
                "title": str(inc.get("name") or "")[:180],
                "service_or_region": provider,
                "impact": imp,
                "status": "active" if is_active else st or "resolved",
                "started_at_utc": s_iso,
                "ended_at_utc": e_iso or None,
                "duration_minutes": _duration_minutes(s_dt, e_dt),
                "window_iso": f"{s_iso}/{e_iso or 'ongoing'}" if s_iso else "",
                "source_url": str(inc.get("shortlink") or url),
                "evidence_sha256": raw_sha,
            }
        )
    desc = f"{active_count} active / {len(windows)} recent {provider} incidents"
    return highest_impact, desc, active_count, windows


def _parse_aws_currentevents(url: str, raw: bytes, raw_sha: str) -> Tuple[str, str, int, List[Dict[str, Any]]]:
    txt = raw.decode("utf-16", errors="ignore") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", errors="replace")
    txt = txt.strip()
    if not txt:
        return "none", "0 active AWS current events", 0, []
    evs = json.loads(txt)
    if not isinstance(evs, list):
        return "none", "0 active AWS current events", 0, []
    windows: List[Dict[str, Any]] = []
    active_count = 0
    for ev in evs[:10]:
        if not isinstance(ev, dict):
            continue
        logs = ev.get("event_log") if isinstance(ev.get("event_log"), list) else []
        ts_list = [_parse_iso_dt(lg.get("timestamp")) for lg in logs if isinstance(lg, dict)]
        ts_list = [t for t in ts_list if t is not None]
        s_dt = min(ts_list) if ts_list else _parse_iso_dt(ev.get("date"))
        latest_status = str(ev.get("status") or "")
        is_active = latest_status in ("2", "3")
        e_dt = None if is_active else (max(ts_list) if len(ts_list) >= 2 else None)
        if is_active:
            active_count += 1
        s_iso = _fmt_utc(s_dt)
        e_iso = _fmt_utc(e_dt)
        impacted = ev.get("impacted_services")
        svc_label = str(ev.get("service_name") or ev.get("service") or "aws")
        if isinstance(impacted, dict) and impacted:
            svc_label = f"{svc_label} ({','.join(list(impacted.keys())[:4])})"
        windows.append(
            {
                "provider": "aws",
                "incident_id": str(ev.get("arn") or ev.get("date") or ""),
                "title": str(ev.get("summary") or "AWS Health Event")[:180],
                "service_or_region": f"{svc_label} @ {ev.get('region_name') or 'global'}",
                "impact": "major" if latest_status == "3" else ("minor" if latest_status == "2" else "resolved"),
                "status": "active" if is_active else "resolved",
                "started_at_utc": s_iso,
                "ended_at_utc": e_iso or None,
                "duration_minutes": _duration_minutes(s_dt, e_dt),
                "window_iso": f"{s_iso}/{e_iso or 'ongoing'}" if s_iso else "",
                "source_url": url,
                "evidence_sha256": raw_sha,
            }
        )
    indicator = "major" if active_count > 0 else "none"
    desc = f"{active_count} active / {len(windows)} AWS Health currentevents"
    return indicator, desc, active_count, windows


def _parse_rss_incidents(provider: str, url: str, raw: bytes, raw_sha: str) -> Tuple[str, str, int, List[Dict[str, Any]]]:
    txt = raw.decode("utf-8", errors="replace").strip()
    windows: List[Dict[str, Any]] = []
    active_count = 0
    try:
        root = ET.fromstring(txt)
        for item in root.findall(".//item")[:8]:
            title = (item.findtext("title") or "").strip()
            pub = (item.findtext("pubDate") or "").strip()
            guid = (item.findtext("guid") or item.findtext("link") or "").strip()
            p_dt = _parse_iso_dt(pub)
            p_iso = _fmt_utc(p_dt)
            resolved = "[resolved]" in title.lower() or "operating normally" in title.lower()
            if not resolved:
                active_count += 1
            windows.append(
                {
                    "provider": provider,
                    "incident_id": guid[:160],
                    "title": title[:180],
                    "service_or_region": provider,
                    "impact": "none" if resolved else "minor",
                    "status": "resolved" if resolved else "active",
                    "started_at_utc": p_iso,
                    "ended_at_utc": p_iso if resolved else None,
                    "duration_minutes": 0.0 if resolved else _duration_minutes(p_dt, None),
                    "window_iso": f"{p_iso}/{p_iso}" if (p_iso and resolved) else (f"{p_iso}/ongoing" if p_iso else ""),
                    "source_url": url,
                    "evidence_sha256": raw_sha,
                }
            )
    except ET.ParseError:
        pass
    indicator = "minor" if active_count > 0 else "none"
    desc = f"{active_count} active / {len(windows)} {provider} RSS items"
    return indicator, desc, active_count, windows


def _parse_gcp_incidents(url: str, data: Any, raw_sha: str) -> Tuple[str, str, int, List[Dict[str, Any]]]:
    if not isinstance(data, list):
        return "unknown", "unexpected GCP payload", 0, []
    windows: List[Dict[str, Any]] = []
    active_count = 0
    for inc in data[:8]:
        if not isinstance(inc, dict):
            continue
        is_active = not bool(inc.get("end"))
        if is_active:
            active_count += 1
        s_dt = _parse_iso_dt(inc.get("begin"))
        e_dt = _parse_iso_dt(inc.get("end"))
        s_iso = _fmt_utc(s_dt)
        e_iso = _fmt_utc(e_dt)
        uri = str(inc.get("uri") or "")
        src_url = f"https://status.cloud.google.com/{uri.lstrip('/')}" if uri else url
        windows.append(
            {
                "provider": "gcp",
                "incident_id": str(inc.get("id") or inc.get("number") or ""),
                "title": str(inc.get("external_desc") or inc.get("service_name") or "GCP Incident")[:180],
                "service_or_region": str(inc.get("service_name") or "gcp"),
                "impact": str(inc.get("severity") or ("major" if is_active else "resolved")).lower(),
                "status": "active" if is_active else "resolved",
                "started_at_utc": s_iso,
                "ended_at_utc": e_iso or None,
                "duration_minutes": _duration_minutes(s_dt, e_dt),
                "window_iso": f"{s_iso}/{e_iso or 'ongoing'}" if s_iso else "",
                "source_url": src_url,
                "evidence_sha256": raw_sha,
            }
        )
    indicator = "major" if active_count > 0 else "none"
    desc = f"{active_count} active / {len(windows)} recent GCP incidents"
    return indicator, desc, active_count, windows


def _probe_cloud_status(name: str, url: str, timeout: float = 8.0) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        max_b = 3_000_000 if name in ("gcp_incidents", "github_incidents") else 1_200_000
        st, _, raw, raw_sha = fetch_public_bytes(url, timeout=timeout, max_bytes=max_b)
        ms = round((time.monotonic() - t0) * 1000.0, 2)
        if not (200 <= st < 300):
            return {
                "feed": name,
                "ok": False,
                "http_status": st,
                "latency_ms": ms,
                "indicator": "unreachable",
                "description": f"HTTP {st}",
                "active_incidents": 0,
                "incidents": [],
                "evidence_sha256": raw_sha,
            }

        if name == "aws_currentevents":
            ind, desc, act, wins = _parse_aws_currentevents(url, raw, raw_sha)
        elif name == "aws_cloudfront_rss":
            ind, desc, act, wins = _parse_rss_incidents("aws", url, raw, raw_sha)
        elif name == "azure_status_rss":
            ind, desc, act, wins = _parse_rss_incidents("azure", url, raw, raw_sha)
        elif name == "gcp_incidents":
            ind, desc, act, wins = _parse_gcp_incidents(url, json.loads(raw.decode("utf-8", errors="replace")), raw_sha)
        else:
            prov = name.split("_")[0]
            ind, desc, act, wins = _parse_statuspage_incidents(prov, url, json.loads(raw.decode("utf-8", errors="replace")), raw_sha)

        return {
            "feed": name,
            "ok": True,
            "http_status": st,
            "latency_ms": ms,
            "indicator": ind,
            "description": desc,
            "active_incidents": act,
            "recent_incidents_count": len(wins),
            "incidents": wins,
            "evidence_sha256": raw_sha,
        }
    except Exception as exc:
        return {
            "feed": name,
            "ok": False,
            "http_status": 0,
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "indicator": "unreachable",
            "description": str(exc),
            "active_incidents": 0,
            "incidents": [],
            "error": str(exc),
        }


def measure_ttc_amplification(
    *,
    target_domain: str,
    exposed_ai_endpoints: Sequence[str] = (),
    unauthenticated_chat_widget: bool = False,
    anonymous_cap_tokens: Optional[int] = None,
    avg_downstream_cost_usd_per_turn: Optional[float] = None,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Non-destructive S2-14 Test-Time Compute (TTC) amplification ratio (rho) & OPEX bleed estimator.

    Strictly respects rate limits (single passive HEAD/GET check per supplied endpoint, 0 floods).
    """
    probed_endpoints: List[Dict[str, Any]] = []
    for ep in list(exposed_ai_endpoints)[:4]:
        t0 = time.monotonic()
        try:
            st, hdrs, raw, digest = fetch_public_bytes(ep, method="GET", timeout=timeout, max_bytes=32768)
            ms = round((time.monotonic() - t0) * 1000.0, 2)
            has_rate_limit = any(k.startswith("x-ratelimit") or k == "retry-after" or k == "ratelimit-limit" for k in hdrs)
            auth_wall = st in (401, 403)
            req_est_bytes = max(64, len(ep.encode("utf-8")) + 48)
            byte_amp = round(len(raw) / req_est_bytes, 2)
            probed_endpoints.append(
                {
                    "endpoint": ep,
                    "http_status": st,
                    "latency_ms": ms,
                    "response_bytes": len(raw),
                    "byte_amplification_ratio": byte_amp,
                    "rate_limit_header_present": has_rate_limit,
                    "auth_wall_detected": auth_wall,
                    "evidence_sha256": digest,
                }
            )
        except Exception as exc:
            probed_endpoints.append(
                {
                    "endpoint": ep,
                    "http_status": 0,
                    "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "response_bytes": 0,
                    "byte_amplification_ratio": 0.0,
                    "error": str(exc),
                    "auth_wall_detected": False,
                }
            )

    unwalled = [p for p in probed_endpoints if not p.get("auth_wall_detected") and not p.get("error") and int(p.get("http_status") or 0) > 0]
    unwalled_count = len(unwalled)
    max_byte_amp = max((float(p.get("byte_amplification_ratio") or 0.0) for p in probed_endpoints), default=0.0)
    avg_latency_ms = round(
        sum(float(p.get("latency_ms") or 0.0) for p in probed_endpoints) / len(probed_endpoints), 2
    ) if probed_endpoints else 0.0

    # Derive amplification ratio strictly from observed surface + caller-supplied cost (zero fabricated constants)
    if unauthenticated_chat_widget or unwalled_count > 0:
        if avg_downstream_cost_usd_per_turn is not None and avg_downstream_cost_usd_per_turn > 0:
            rho = round(float(avg_downstream_cost_usd_per_turn) / 0.0001, 2)
        else:
            rho = round(max(1.0, max_byte_amp), 2)
        cap_factor = 1.0 if (anonymous_cap_tokens is None or anonymous_cap_tokens > 4000) else 0.25
        rl_unprotected = sum(1 for p in unwalled if not p.get("rate_limit_header_present"))
        rl_factor = 1.0 if (unauthenticated_chat_widget or rl_unprotected > 0) else 0.35
        bleed_score = round(min(100.0, (rho / 10.0) * cap_factor * rl_factor), 2)
    else:
        rho = 1.0
        bleed_score = 0.0

    return {
        "ok": True,
        "domain": target_domain,
        "measured_at_utc": utc_now(),
        "ttc_amplification_rho": rho,
        "max_byte_amplification_ratio": max_byte_amp,
        "avg_latency_ms": avg_latency_ms,
        "unwalled_public_endpoints": unwalled_count,
        "anonymous_cap_tokens": anonymous_cap_tokens,
        "ttc_margin_bleed_score": bleed_score,
        "probed_endpoints": probed_endpoints,
    }


def correlate_tradable_alpha_signals(
    *,
    llm_probes: Sequence[Mapping[str, Any]],
    detected_incidents: Sequence[Mapping[str, Any]],
    ttc_probes: Sequence[Mapping[str, Any]],
    polymarket_feed: Mapping[str, Any],
    hyperliquid_feed: Mapping[str, Any],
    kalshi_feed: Mapping[str, Any],
    now_iso: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Cross-correlate live LLM/Cloud incidents & S2-14 TTC amplification onto live Polymarket/Hyperliquid/Kalshi contracts.

    Emits strictly `empire-tradable-alpha/1.0` records (`is_public: 0`, zero synthetic prices/probabilities).
    """
    ts = now_iso or utc_now()
    active_incs = [dict(i) for i in detected_incidents if i.get("status") == "active"]
    recent_incs = [dict(i) for i in detected_incidents]
    degraded_llms = [dict(r) for r in llm_probes if r.get("degraded")]

    top_ttc: Optional[Mapping[str, Any]] = None
    if ttc_probes:
        ranked_ttc = sorted(
            ttc_probes,
            key=lambda t: (float(t.get("ttc_margin_bleed_score") or 0.0), float(t.get("ttc_amplification_rho") or 0.0)),
            reverse=True,
        )
        top_ttc = ranked_ttc[0]
    top_ttc_domain = str(top_ttc.get("domain") or "") if top_ttc else ""
    top_ttc_rho = float(top_ttc.get("ttc_amplification_rho") or 0.0) if top_ttc else None
    top_ttc_bleed = float(top_ttc.get("ttc_margin_bleed_score") or 0.0) if top_ttc else None

    def _incidents_for_themes(themes: Sequence[str]) -> List[Dict[str, Any]]:
        prov_map = {
            "openai": {"openai"},
            "anthropic": {"anthropic"},
            "google_ai": {"gcp"},
            "cloud_hyperscaler": {"aws", "gcp", "azure", "cloudflare", "github"},
            "gpu_h100_compute": {"openai", "anthropic", "aws", "gcp", "azure", "cloudflare"},
            "nvidia_semis": {"aws", "gcp", "azure", "openai", "anthropic"},
            "crypto_ai_depin": {"openai", "anthropic", "aws", "gcp", "cloudflare"},
        }
        want: set[str] = set()
        for th in themes:
            want.update(prov_map.get(th, set()))
        hits = [inc for inc in active_incs if str(inc.get("provider") or "").lower() in want]
        if not hits:
            hits = [inc for inc in recent_incs if str(inc.get("provider") or "").lower() in want][:3]
        return hits[:3]

    signals: List[Dict[str, Any]] = []

    # 1. Polymarket live AI / H100-H200-B200 GPU / Cloud contracts (diversified: top GPU + top AI lab/cloud)
    if polymarket_feed.get("ok"):
        pm_all = [m for m in (polymarket_feed.get("markets") or []) if m.get("yes_price") is not None]
        pm_gpu = [m for m in pm_all if "gpu_h100_compute" in (m.get("matched_themes") or [])][:7]
        pm_other = [m for m in pm_all if "gpu_h100_compute" not in (m.get("matched_themes") or [])][:5]
        selected_pm = pm_gpu + pm_other
        if len(selected_pm) < 12:
            seen_s = {m.get("slug") for m in selected_pm}
            for m in pm_all:
                if m.get("slug") not in seen_s and len(selected_pm) < 12:
                    selected_pm.append(m)
                    seen_s.add(m.get("slug"))
        for mkt in selected_pm:
            yes_px = mkt.get("yes_price")
            if yes_px is None:
                continue
            themes = list(mkt.get("matched_themes") or [])
            matched_incs = _incidents_for_themes(themes)
            has_active = any(i.get("status") == "active" for i in matched_incs)
            inc_sha = str(matched_incs[0].get("evidence_sha256") or "") if matched_incs else ""

            if "gpu_h100_compute" in themes:
                sig_type = "polymarket_h100_ttc_compute_shock"
                if (top_ttc_rho is not None and top_ttc_rho >= 50.0) or has_active:
                    direction = "LONG_YES_GPU_RENTAL_FLOOR" if float(yes_px) < 0.65 else "MONITOR_H100_LADDER_BASIS"
                else:
                    direction = "MONITOR_H100_RENTAL_CURVE"
                rationale = (
                    f"Live Polymarket H100 rental contract (yes={yes_px}, vol24h={mkt.get('volume24hr')}) "
                    f"cross-linked with S2-14 TTC amplification rho={top_ttc_rho} ({top_ttc_domain}) "
                    f"and {len(matched_incs)} cloud/LLM incident witness(es)."
                )
            else:
                sig_type = "polymarket_ai_incident_link"
                if has_active:
                    direction = "SHORT_YES_OR_LONG_VOL_ON_ACTIVE_INCIDENT"
                elif degraded_llms:
                    direction = "HEDGE_DEGRADED_LLM_RELIABILITY"
                else:
                    direction = "MONITOR_AI_EVENT_CATALYST"
                rationale = (
                    f"Live Polymarket AI/Tech contract (yes={yes_px}, liq={mkt.get('liquidity')}) "
                    f"mapped to themes={themes}, active_incidents={sum(1 for i in matched_incs if i.get('status')=='active')}, "
                    f"recent_incidents={len(matched_incs)}, degraded_llms={len(degraded_llms)}."
                )

            rec: Dict[str, Any] = {
                "schema_version": "empire-tradable-alpha/1.0",
                "is_public": 0,
                "visibility": "private_veritas_alpha_only",
                "consumer": "veritas_predator:231e3ef1",
                "detected_at_utc": ts,
                "signal_type": sig_type,
                "venue": "polymarket",
                "market_id": mkt.get("market_id", ""),
                "slug_or_ticker": mkt.get("slug", ""),
                "question_or_symbol": mkt.get("question", ""),
                "clob_token_ids": mkt.get("clob_token_ids") or [],
                "live_price": yes_px,
                "yes_price": yes_px,
                "no_price": mkt.get("no_price"),
                "best_bid": mkt.get("best_bid"),
                "best_ask": mkt.get("best_ask"),
                "spread_bps": mkt.get("spread_bps"),
                "mark_px": None,
                "oracle_px": None,
                "hourly_funding_rate": None,
                "annualized_funding_pct": None,
                "funding_dislocation": False,
                "open_interest_usd": None,
                "volume_24h_usd": mkt.get("volume24hr"),
                "liquidity_usd": mkt.get("liquidity"),
                "matched_themes": themes,
                "trigger_kind": "combined_outage_ttc" if matched_incs else "s2_14_ttc_amplification",
                "matched_incidents": [
                    {
                        "provider": i.get("provider", ""),
                        "incident_id": i.get("incident_id", ""),
                        "status": i.get("status", ""),
                        "title": i.get("title", ""),
                        "evidence_sha256": i.get("evidence_sha256", ""),
                    }
                    for i in matched_incs
                ],
                "incident_sha256": inc_sha or None,
                "ttc_domain": top_ttc_domain or None,
                "ttc_amplification_rho": top_ttc_rho,
                "ttc_margin_bleed_score": top_ttc_bleed,
                "direction_hypothesis": direction,
                "rationale": rationale,
                "market_raw_sha256": mkt.get("market_raw_sha256", ""),
                "veritas_schema_compatible": True,
            }
            pm_seed = f"{rec['market_id']}:{rec['slug_or_ticker']}:{ts}"
            rec["signal_id"] = f"emp_pm_{sha256_hex(pm_seed)[:12]}"
            rec["evidence_sha256"] = sha256_hex(canonical_json_bytes(rec))
            signals.append(rec)

    # 2. Hyperliquid live compute/AI/DePIN perps (funding dislocation x outage/TTC stress)
    if hyperliquid_feed.get("ok"):
        cloud_inc_refs = (active_incs or recent_incs)[:3]
        inc_sha = str(cloud_inc_refs[0].get("evidence_sha256") or "") if cloud_inc_refs else ""
        for perp in hyperliquid_feed.get("perps") or []:
            mark_px = perp.get("mark_px")
            if mark_px is None or perp.get("is_delisted"):
                continue
            ann_fund = perp.get("annualized_funding_pct")
            disloc = bool(perp.get("funding_dislocation"))
            sector = str(perp.get("sector") or "")
            if disloc and ann_fund is not None and ann_fund <= -25.0:
                direction = "LONG_DEPIN_PERP_NEGATIVE_FUNDING_CARRY"
            elif disloc and ann_fund is not None and ann_fund >= 25.0:
                direction = "SHORT_OVERHEATED_AI_PERP_FUNDING_CARRY"
            elif active_incs or degraded_llms:
                direction = "LONG_DEPIN_OVERFLOW_HEDGE" if "depin" in sector else "MONITOR_COMPUTE_BETA"
            else:
                direction = "MONITOR_COMPUTE_PERP_BASIS"

            rationale = (
                f"Live Hyperliquid {perp['ticker']} perp (mark=${mark_px}, oi_usd={perp.get('open_interest_usd')}, "
                f"vol24h=${perp.get('volume_24h_usd')}, ann_funding={ann_fund}%, basis_bps={perp.get('basis_bps')}) "
                f"cross-linked with S2-14 TTC rho={top_ttc_rho} ({top_ttc_domain}) and {len(active_incs)} active / "
                f"{len(recent_incs)} recent cloud/LLM incidents."
            )
            rec = {
                "schema_version": "empire-tradable-alpha/1.0",
                "is_public": 0,
                "visibility": "private_veritas_alpha_only",
                "consumer": "veritas_predator:231e3ef1",
                "detected_at_utc": ts,
                "signal_type": "hyperliquid_depin_funding_outage_link",
                "venue": "hyperliquid",
                "market_id": f"HL:{perp['ticker']}-PERP",
                "slug_or_ticker": f"{perp['ticker']}-PERP",
                "question_or_symbol": f"Hyperliquid {perp['ticker']} Perpetual ({sector})",
                "clob_token_ids": [],
                "live_price": mark_px,
                "yes_price": None,
                "no_price": None,
                "best_bid": None,
                "best_ask": None,
                "spread_bps": None,
                "mark_px": mark_px,
                "oracle_px": perp.get("oracle_px"),
                "hourly_funding_rate": perp.get("hourly_funding_rate"),
                "annualized_funding_pct": ann_fund,
                "basis_bps": perp.get("basis_bps"),
                "funding_dislocation": disloc,
                "open_interest_usd": perp.get("open_interest_usd"),
                "volume_24h_usd": perp.get("volume_24h_usd"),
                "liquidity_usd": perp.get("open_interest_usd"),
                "matched_themes": [sector, "crypto_ai_depin"],
                "trigger_kind": "combined_outage_ttc_funding" if disloc else "s2_14_ttc_amplification",
                "matched_incidents": [
                    {
                        "provider": i.get("provider", ""),
                        "incident_id": i.get("incident_id", ""),
                        "status": i.get("status", ""),
                        "title": i.get("title", ""),
                        "evidence_sha256": i.get("evidence_sha256", ""),
                    }
                    for i in cloud_inc_refs
                ],
                "incident_sha256": inc_sha or None,
                "ttc_domain": top_ttc_domain or None,
                "ttc_amplification_rho": top_ttc_rho,
                "ttc_margin_bleed_score": top_ttc_bleed,
                "direction_hypothesis": direction,
                "rationale": rationale,
                "market_raw_sha256": perp.get("market_raw_sha256", ""),
                "veritas_schema_compatible": True,
            }
            hl_seed = f"{perp['ticker']}:{ts}"
            rec["signal_id"] = f"emp_hl_{sha256_hex(hl_seed)[:12]}"
            rec["evidence_sha256"] = sha256_hex(canonical_json_bytes(rec))
            signals.append(rec)

    # 3. Kalshi live AI/Tech contracts (only when live price is non-null)
    if kalshi_feed.get("ok"):
        cloud_inc_refs = (active_incs or recent_incs)[:2]
        inc_sha = str(cloud_inc_refs[0].get("evidence_sha256") or "") if cloud_inc_refs else ""
        for km in (kalshi_feed.get("markets") or [])[:5]:
            mid = km.get("mid_price")
            if mid is None:
                continue
            rec = {
                "schema_version": "empire-tradable-alpha/1.0",
                "is_public": 0,
                "visibility": "private_veritas_alpha_only",
                "consumer": "veritas_predator:231e3ef1",
                "detected_at_utc": ts,
                "signal_type": "kalshi_ai_tech_event_link",
                "venue": "kalshi",
                "market_id": km.get("market_ticker", ""),
                "slug_or_ticker": km.get("event_ticker", ""),
                "question_or_symbol": km.get("title", ""),
                "clob_token_ids": [],
                "live_price": mid,
                "yes_price": mid,
                "no_price": round(1.0 - float(mid), 4),
                "best_bid": km.get("yes_bid"),
                "best_ask": km.get("yes_ask"),
                "spread_bps": int(round((km["yes_ask"] - km["yes_bid"]) * 10000))
                if (km.get("yes_bid") is not None and km.get("yes_ask") is not None and km["yes_ask"] >= km["yes_bid"])
                else None,
                "mark_px": None,
                "oracle_px": None,
                "hourly_funding_rate": None,
                "annualized_funding_pct": None,
                "funding_dislocation": False,
                "open_interest_usd": km.get("open_interest"),
                "volume_24h_usd": km.get("volume_24h"),
                "liquidity_usd": None,
                "matched_themes": ["ai_tech_kalshi"],
                "trigger_kind": "cloud_llm_incident" if active_incs else "cross_venue_monitoring",
                "matched_incidents": [
                    {
                        "provider": i.get("provider", ""),
                        "incident_id": i.get("incident_id", ""),
                        "status": i.get("status", ""),
                        "title": i.get("title", ""),
                        "evidence_sha256": i.get("evidence_sha256", ""),
                    }
                    for i in cloud_inc_refs
                ],
                "incident_sha256": inc_sha or None,
                "ttc_domain": top_ttc_domain or None,
                "ttc_amplification_rho": top_ttc_rho,
                "ttc_margin_bleed_score": top_ttc_bleed,
                "direction_hypothesis": "CROSS_VENUE_CLAUSE_ARB_WATCH",
                "rationale": (
                    f"Live Kalshi contract {km.get('market_ticker')} (bid={km.get('yes_bid')}, ask={km.get('yes_ask')}, "
                    f"last={km.get('last_price')}) aligned for Veritas S01-29 cross-venue clause auditing."
                ),
                "market_raw_sha256": km.get("market_raw_sha256", ""),
                "veritas_schema_compatible": True,
            }
            ka_seed = f"{rec['market_id']}:{ts}"
            rec["signal_id"] = f"emp_ka_{sha256_hex(ka_seed)[:12]}"
            rec["evidence_sha256"] = sha256_hex(canonical_json_bytes(rec))
            signals.append(rec)

    return signals


def run_outage_ttc_sweep(
    *,
    alpha_jsonl_path: Optional[str | Path] = None,
    veritas_alpha_mirror_path: Optional[str | Path] = None,
    tradable_alpha_jsonl_path: Optional[str | Path] = None,
    veritas_tradable_alpha_mirror_path: Optional[str | Path] = None,
    ttc_targets: Sequence[Tuple[str, Sequence[str]]] = TTC_PUBLIC_TARGETS,
    timeout: float = 8.0,
    include_live_markets: bool = True,
    include_clob_books: bool = True,
) -> dict[str, Any]:
    """Run concurrent US-direct LLM + Cloud status + S2-14 TTC + Polymarket/Hyperliquid/Kalshi sweep for Veritas (231e3ef1)."""
    llm_results: List[Dict[str, Any]] = []
    cloud_results: List[Dict[str, Any]] = []
    ttc_results: List[Dict[str, Any]] = []
    pm_feed: Dict[str, Any] = {"ok": False, "venue": "polymarket", "matched_count": 0, "markets": []}
    hl_feed: Dict[str, Any] = {"ok": False, "venue": "hyperliquid", "matched_count": 0, "perps": [], "unlisted_tickers": []}
    ka_feed: Dict[str, Any] = {"ok": False, "venue": "kalshi", "matched_count": 0, "markets": []}

    with ThreadPoolExecutor(max_workers=16) as pool:
        f_llm = [pool.submit(_probe_single_llm, n, u, min(timeout, 6.0)) for n, u in LLM_PROBE_ENDPOINTS]
        f_cld = [pool.submit(_probe_cloud_status, n, u, timeout) for n, u in CLOUD_STATUS_FEEDS]
        f_ttc = [
            pool.submit(
                measure_ttc_amplification,
                target_domain=dom,
                exposed_ai_endpoints=eps,
                timeout=min(timeout, 6.0),
            )
            for dom, eps in ttc_targets
        ]
        f_pm = pool.submit(fetch_polymarket_ai_compute_markets, timeout=timeout, include_clob_books=include_clob_books) if include_live_markets else None
        f_hl = pool.submit(fetch_hyperliquid_ai_depin_perps, timeout=timeout) if include_live_markets else None
        f_ka = pool.submit(fetch_kalshi_ai_tech_markets, timeout=timeout) if include_live_markets else None

        for fut in f_llm:
            llm_results.append(fut.result())
        for fut in f_cld:
            cloud_results.append(fut.result())
        for fut in f_ttc:
            ttc_results.append(fut.result())
        if f_pm is not None:
            pm_feed = f_pm.result()
        if f_hl is not None:
            hl_feed = f_hl.result()
        if f_ka is not None:
            ka_feed = f_ka.result()

    degraded_llms = [r for r in llm_results if r.get("degraded")]
    degraded_clouds = [c for c in cloud_results if c.get("indicator") not in ("none", "reachable", "unknown")]

    detected_incidents: List[Dict[str, Any]] = []
    for c in cloud_results:
        for inc in c.get("incidents") or []:
            if isinstance(inc, dict):
                detected_incidents.append(inc)
    active_incidents = [inc for inc in detected_incidents if inc.get("status") == "active"]

    alpha_signals: List[Dict[str, Any]] = []
    now_iso = utc_now()
    for r in degraded_llms:
        alpha_signals.append(
            {
                "signal_type": "llm_provider_degradation",
                "provider": r["provider"],
                "http_status": r["http_status"],
                "latency_ms": r["latency_ms"],
                "detected_at_utc": now_iso,
            }
        )
    for c in degraded_clouds:
        alpha_signals.append(
            {
                "signal_type": "cloud_status_incident",
                "feed": c["feed"],
                "indicator": c["indicator"],
                "active_incidents": c.get("active_incidents", 0),
                "description": c.get("description", ""),
                "detected_at_utc": now_iso,
            }
        )
    for t in ttc_results:
        if float(t.get("ttc_margin_bleed_score") or 0.0) > 0.0:
            alpha_signals.append(
                {
                    "signal_type": "s2_14_ttc_amplification_exposure",
                    "domain": t["domain"],
                    "ttc_amplification_rho": t["ttc_amplification_rho"],
                    "ttc_margin_bleed_score": t["ttc_margin_bleed_score"],
                    "unwalled_public_endpoints": t["unwalled_public_endpoints"],
                    "detected_at_utc": now_iso,
                }
            )

    tradable_signals = correlate_tradable_alpha_signals(
        llm_probes=llm_results,
        detected_incidents=detected_incidents,
        ttc_probes=ttc_results,
        polymarket_feed=pm_feed,
        hyperliquid_feed=hl_feed,
        kalshi_feed=ka_feed,
        now_iso=now_iso,
    )

    cloud_summary = [
        {k: v for k, v in c.items() if k != "incidents"}
        for c in cloud_results
    ]

    sweep = {
        "ok": True,
        "schema_version": "empire-outage-ttc-alpha/3.0",
        "is_public": 0,
        "visibility": "private_veritas_alpha_only",
        "consumer": "veritas_predator:231e3ef1",
        "measured_at_utc": now_iso,
        "llm_probes": llm_results,
        "cloud_status": cloud_summary,
        "detected_incident_windows": detected_incidents,
        "ttc_amplification_probes": ttc_results,
        "market_feeds": {
            "polymarket": {k: v for k, v in pm_feed.items() if k != "markets"},
            "hyperliquid": {k: v for k, v in hl_feed.items() if k != "perps"},
            "kalshi": {k: v for k, v in ka_feed.items() if k != "markets"},
        },
        "polymarket_markets_matched": pm_feed.get("matched_count", 0),
        "hyperliquid_perps_matched": hl_feed.get("matched_count", 0),
        "hyperliquid_dislocated_count": hl_feed.get("dislocated_count", 0),
        "kalshi_markets_matched": ka_feed.get("matched_count", 0),
        "degraded_llm_count": len(degraded_llms),
        "degraded_cloud_count": len(degraded_clouds),
        "active_incident_count": len(active_incidents),
        "recent_incident_count": len(detected_incidents),
        "alpha_signals": alpha_signals,
        "tradable_alpha_signal_count": len(tradable_signals),
        "tradable_alpha_signals": tradable_signals,
    }
    sweep["evidence_sha256"] = sha256_hex(canonical_json_bytes(sweep))

    line = json.dumps(sweep, ensure_ascii=False) + "\n"
    for p_raw in (alpha_jsonl_path, veritas_alpha_mirror_path):
        if p_raw:
            p = Path(p_raw)
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "a", encoding="utf-8") as fh:
                fh.write(line)

    # Derive companion empire_tradable_alpha_signals.jsonl paths automatically when primary/mirror paths are supplied
    tradable_targets: List[Path] = []
    if tradable_alpha_jsonl_path:
        tradable_targets.append(Path(tradable_alpha_jsonl_path))
    elif alpha_jsonl_path:
        tradable_targets.append(Path(alpha_jsonl_path).parent / "empire_tradable_alpha_signals.jsonl")

    if veritas_tradable_alpha_mirror_path:
        tradable_targets.append(Path(veritas_tradable_alpha_mirror_path))
    elif veritas_alpha_mirror_path:
        tradable_targets.append(Path(veritas_alpha_mirror_path).parent / "empire_tradable_alpha_signals.jsonl")

    if tradable_signals and tradable_targets:
        sig_blob = "".join(json.dumps(sig, ensure_ascii=False) + "\n" for sig in tradable_signals)
        seen_paths: set[str] = set()
        for tp in tradable_targets:
            key = str(tp.resolve()) if tp.parent.exists() else str(tp)
            if key in seen_paths:
                continue
            seen_paths.add(key)
            tp.parent.mkdir(parents=True, exist_ok=True)
            with open(tp, "a", encoding="utf-8") as fh:
                fh.write(sig_blob)

    return sweep
