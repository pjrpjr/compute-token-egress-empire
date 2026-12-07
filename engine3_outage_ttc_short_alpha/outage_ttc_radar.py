"""Engine 3: US-Direct Cloud/LLM Outage Detector, TTC Margin-Bleed Short Alpha & Veritas Feeder."""
from __future__ import annotations

import json
import time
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

CLOUD_STATUS_FEEDS: Tuple[Tuple[str, str], ...] = (
    ("openai_status", "https://status.openai.com/api/v2/status.json"),
    ("anthropic_status", "https://status.anthropic.com/api/v2/status.json"),
    ("cloudflare_status", "https://www.cloudflarestatus.com/api/v2/status.json"),
    ("github_status", "https://www.githubstatus.com/api/v2/status.json"),
    ("gcp_incidents", "https://status.cloud.google.com/incidents.json"),
    ("aws_status_page", "https://health.aws.amazon.com/health/status"),
)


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
            "degraded": True,
            "error": str(exc),
            "evidence_sha256": "",
        }


def _probe_cloud_status(name: str, url: str, timeout: float = 6.0) -> dict[str, Any]:
    try:
        if name == "aws_status_page":
            st, hdrs, raw, raw_sha = fetch_public_bytes(url, timeout=timeout, max_bytes=65536)
            return {
                "feed": name,
                "ok": 200 <= st < 400,
                "http_status": st,
                "indicator": "check_incidents" if st >= 500 else "reachable",
                "evidence_sha256": raw_sha,
            }
        res = fetch_public_json(url, timeout=timeout)
        indicator = "unknown"
        description = ""
        active_incidents = 0
        if res["ok"]:
            data = res["data"]
            if isinstance(data, dict) and isinstance(data.get("status"), dict):
                indicator = str(data["status"].get("indicator") or "none")
                description = str(data["status"].get("description") or "")
            elif isinstance(data, list):
                recent = [x for x in data[:20] if isinstance(x, dict) and not x.get("end")]
                active_incidents = len(recent)
                indicator = "major" if active_incidents > 0 else "none"
                description = f"{active_incidents} active GCP incidents"
        return {
            "feed": name,
            "ok": res["ok"],
            "http_status": res["status"],
            "indicator": indicator,
            "description": description,
            "active_incidents": active_incidents,
            "evidence_sha256": res["raw_sha256"],
        }
    except Exception as exc:
        return {"feed": name, "ok": False, "http_status": 0, "indicator": "unreachable", "error": str(exc)}


def measure_ttc_amplification(
    *,
    target_domain: str,
    exposed_ai_endpoints: Sequence[str] = (),
    unauthenticated_chat_widget: bool = False,
    anonymous_cap_tokens: Optional[int] = None,
    avg_downstream_cost_usd_per_turn: float = 0.08,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Non-destructive S2-14 Test-Time Compute (TTC) amplification ratio (rho) & OPEX bleed estimator.

    Strictly respects rate limits (single passive HEAD/GET check per supplied endpoint, 0 floods).
    """
    probed_endpoints: List[Dict[str, Any]] = []
    for ep in list(exposed_ai_endpoints)[:4]:
        try:
            st, hdrs, _, digest = fetch_public_bytes(ep, method="HEAD", timeout=timeout, max_bytes=4096)
            has_rate_limit = any(k.startswith("x-ratelimit") or k == "retry-after" for k in hdrs)
            probed_endpoints.append(
                {
                    "endpoint": ep,
                    "http_status": st,
                    "rate_limit_header_present": has_rate_limit,
                    "auth_wall_detected": st in (401, 403),
                    "evidence_sha256": digest,
                }
            )
        except Exception as exc:
            probed_endpoints.append({"endpoint": ep, "error": str(exc), "auth_wall_detected": False})

    unwalled_count = sum(1 for p in probed_endpoints if not p.get("auth_wall_detected") and not p.get("error"))
    # Amplification rho = server TTC inference cost / client minimal query cost (~$0.0001)
    client_turn_cost = 0.0001
    rho = round(avg_downstream_cost_usd_per_turn / client_turn_cost, 1) if (unauthenticated_chat_widget or unwalled_count > 0) else 1.0
    cap_penalty = 1.0 if (anonymous_cap_tokens is None or anonymous_cap_tokens > 4000) else 0.25
    bleed_score = round(min(100.0, (rho / 10.0) * cap_penalty), 2)
    return {
        "ok": True,
        "domain": target_domain,
        "measured_at_utc": utc_now(),
        "ttc_amplification_rho": rho,
        "unwalled_public_endpoints": unwalled_count,
        "anonymous_cap_tokens": anonymous_cap_tokens,
        "ttc_margin_bleed_score": bleed_score,
        "probed_endpoints": probed_endpoints,
    }


def run_outage_ttc_sweep(
    *,
    alpha_jsonl_path: Optional[str | Path] = None,
    veritas_alpha_mirror_path: Optional[str | Path] = None,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Run concurrent US-direct LLM + Cloud status sweep and emit private alpha JSONL for 231e3ef1."""
    llm_results: List[Dict[str, Any]] = []
    cloud_results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        f_llm = [pool.submit(_probe_single_llm, n, u, timeout) for n, u in LLM_PROBE_ENDPOINTS]
        f_cld = [pool.submit(_probe_cloud_status, n, u, timeout) for n, u in CLOUD_STATUS_FEEDS]
        for fut in f_llm:
            llm_results.append(fut.result())
        for fut in f_cld:
            cloud_results.append(fut.result())

    degraded_llms = [r for r in llm_results if r.get("degraded")]
    degraded_clouds = [c for c in cloud_results if c.get("indicator") not in ("none", "reachable", "unknown")]

    sweep = {
        "ok": True,
        "measured_at_utc": utc_now(),
        "llm_probes": llm_results,
        "cloud_status": cloud_results,
        "degraded_llm_count": len(degraded_llms),
        "degraded_cloud_count": len(degraded_clouds),
        "alpha_signals": [
            {
                "signal_type": "llm_provider_degradation",
                "provider": r["provider"],
                "http_status": r["http_status"],
                "latency_ms": r["latency_ms"],
                "detected_at_utc": utc_now(),
            }
            for r in degraded_llms
        ]
        + [
            {
                "signal_type": "cloud_status_incident",
                "feed": c["feed"],
                "indicator": c["indicator"],
                "description": c.get("description", ""),
                "detected_at_utc": utc_now(),
            }
            for c in degraded_clouds
        ],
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
