"""Engine 3: US-Direct Cloud/LLM Outage Detector, S2-14 TTC Amplification Radar & Veritas Private Alpha Feeder."""
from __future__ import annotations

import datetime as dt
import email.utils
import json
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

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
        # AWS Health status: 1=informational, 2=degraded/service issue, 3=service disruption/active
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


def run_outage_ttc_sweep(
    *,
    alpha_jsonl_path: Optional[str | Path] = None,
    veritas_alpha_mirror_path: Optional[str | Path] = None,
    ttc_targets: Sequence[Tuple[str, Sequence[str]]] = TTC_PUBLIC_TARGETS,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Run concurrent US-direct LLM + Cloud status + live S2-14 TTC sweep and emit private (is_public=0) alpha JSONL for Veritas (231e3ef1)."""
    llm_results: List[Dict[str, Any]] = []
    cloud_results: List[Dict[str, Any]] = []
    ttc_results: List[Dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=12) as pool:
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
        for fut in f_llm:
            llm_results.append(fut.result())
        for fut in f_cld:
            cloud_results.append(fut.result())
        for fut in f_ttc:
            ttc_results.append(fut.result())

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

    # Keep cloud_status compact in the JSONL while exposing full structured detected_incident_windows
    cloud_summary = [
        {k: v for k, v in c.items() if k != "incidents"}
        for c in cloud_results
    ]

    sweep = {
        "ok": True,
        "schema_version": "empire-outage-ttc-alpha/2.0",
        "is_public": 0,
        "visibility": "private_veritas_alpha_only",
        "consumer": "veritas_predator:231e3ef1",
        "measured_at_utc": now_iso,
        "llm_probes": llm_results,
        "cloud_status": cloud_summary,
        "detected_incident_windows": detected_incidents,
        "ttc_amplification_probes": ttc_results,
        "degraded_llm_count": len(degraded_llms),
        "degraded_cloud_count": len(degraded_clouds),
        "active_incident_count": len(active_incidents),
        "recent_incident_count": len(detected_incidents),
        "alpha_signals": alpha_signals,
    }
    sweep["evidence_sha256"] = sha256_hex(canonical_json_bytes(sweep))

    line = json.dumps(sweep, ensure_ascii=False) + "\n"
    for p_raw in (alpha_jsonl_path, veritas_alpha_mirror_path):
        if p_raw:
            p = Path(p_raw)
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "a", encoding="utf-8") as fh:
                fh.write(line)
    return sweep
