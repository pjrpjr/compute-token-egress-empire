"""Engine 5A: Public Non-Intrusive DNS/HTTPS Cloud Egress Whale Fingerprinter & Discovery."""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import quote, urlsplit

from core_cost_crusher.cost_collapse_engine import ZeroEgressHypergraphSolver
from core_cost_crusher.net_guard import canonical_json_bytes, fetch_public_bytes, fetch_public_json, sha256_hex, utc_now


def _extract_host(raw: str) -> str:
    txt = (raw or "").strip().lower()
    if "://" in txt:
        txt = urlsplit(txt).hostname or ""
    txt = txt.split("/")[0].split(":")[0].strip(".")
    return txt if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", txt) else ""


def _resolve_cname_doh(domain: str, timeout: float = 5.0) -> dict[str, Any]:
    """Query Cloudflare DoH JSON API for CNAME/A records without spawning local DNS tools."""
    url = f"https://cloudflare-dns.com/dns-query?name={quote(domain)}&type=CNAME"
    res = fetch_public_json(url, headers={"Accept": "application/dns-json"}, timeout=timeout)
    cnames: List[str] = []
    if res["ok"] and isinstance(res.get("data"), dict):
        for ans in res["data"].get("Answer") or []:
            if isinstance(ans, dict) and int(ans.get("type") or 0) == 5:
                cnames.append(str(ans.get("data") or "").rstrip(".").lower())
    return {"ok": res["ok"], "cnames": cnames, "raw_sha256": res.get("raw_sha256", "")}


def fingerprint_domain_egress(domain: str, *, timeout: float = 6.0) -> dict[str, Any]:
    """Fingerprint live AWS/GCP/Azure egress stack via public DoH CNAME + HTTPS HEAD headers."""
    host = _extract_host(domain)
    if not host:
        return {"ok": False, "domain": domain, "error": "invalid_domain"}
    doh = _resolve_cname_doh(host, timeout=timeout)
    cnames = doh.get("cnames") or []

    hdrs: Dict[str, str] = {}
    http_status = 0
    raw_sha = ""
    probe_err = ""
    try:
        http_status, hdrs, _, raw_sha = fetch_public_bytes(f"https://{host}/", method="HEAD", timeout=timeout, max_bytes=4096)
    except Exception as exc:
        probe_err = str(exc)

    sig_blob = " ".join(
        cnames
        + [
            hdrs.get("server", ""),
            hdrs.get("via", ""),
            hdrs.get("x-amz-cf-id", ""),
            hdrs.get("x-amz-request-id", ""),
            hdrs.get("x-goog-generation", ""),
            hdrs.get("x-guploader-uploadid", ""),
            hdrs.get("x-azure-ref", ""),
            hdrs.get("cf-ray", ""),
        ]
    ).lower()

    detected_cloud = "other_or_cloudflare"
    egress_tax_exposed = False
    if any(k in sig_blob for k in ("cloudfront", "amazonaws.com", "amazons3", "x-amz-cf-id", "x-amz-request-id")):
        detected_cloud = "aws_s3_cloudfront"
        egress_tax_exposed = True
    elif any(k in sig_blob for k in ("storage.googleapis.com", "googleusercontent", "x-goog-", "x-guploader")):
        detected_cloud = "gcp_gcs"
        egress_tax_exposed = True
    elif any(k in sig_blob for k in ("azureedge.net", "blob.core.windows.net", "x-azure-ref")):
        detected_cloud = "azure_blob"
        egress_tax_exposed = True

    est_monthly_bleed_usd = 0.0
    if egress_tax_exposed:
        solver = ZeroEgressHypergraphSolver()
        # Conservative mid-market AI/media baseline (150 TB/mo egress -> $13k-$45k+/mo savings)
        calc = solver.analyze_stack(
            source_cloud=detected_cloud,
            target_rail="cloudflare_r2",
            monthly_egress_gb=150_000,
            monthly_cross_az_gb=30_000,
            monthly_nat_gb=20_000,
            storage_gb=50_000,
            bucket_or_domain=host,
        )
        est_monthly_bleed_usd = float(calc["monthly_savings_usd"])

    return {
        "ok": True,
        "domain": host,
        "measured_at_utc": utc_now(),
        "http_status": http_status,
        "probe_error": probe_err,
        "cnames": cnames,
        "detected_cloud": detected_cloud,
        "egress_tax_exposed": egress_tax_exposed,
        "est_annual_whale_savings_at_150tb_mo_usd": round(est_monthly_bleed_usd * 12, 2),
        "header_evidence": {k: v for k, v in hdrs.items() if k in ("server", "via", "x-amz-cf-id", "x-goog-generation", "x-azure-ref", "cf-ray")},
        "evidence_sha256": sha256_hex(f"{doh.get('raw_sha256','')}:{raw_sha}:{host}"),
    }


def discover_public_whale_candidates(
    *,
    apex_snapshot_path: Optional[str | Path] = None,
    limit: int = 20,
    timeout: float = 8.0,
) -> List[str]:
    """Pull real high-traffic AI/media domains dynamically from local Apex genome or live HN/GitHub."""
    domains: List[str] = []
    if apex_snapshot_path and Path(apex_snapshot_path).is_file():
        try:
            raw = json.loads(Path(apex_snapshot_path).read_text(encoding="utf-8"))
            rows = raw.get("platforms") if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
            for r in rows:
                if isinstance(r, dict):
                    h = _extract_host(str(r.get("url") or r.get("domain") or r.get("homepage") or ""))
                    if h and h not in domains:
                        domains.append(h)
        except (OSError, ValueError):
            pass

    if len(domains) < limit:
        for kw in ("CloudFront", "AWS", "inference", "video"):
            res = fetch_public_json(
                f"https://hn.algolia.com/api/v1/search_by_date?query={quote(kw)}&tags=story&hitsPerPage=15",
                timeout=timeout,
            )
            if res["ok"] and isinstance(res.get("data"), dict):
                for hit in res["data"].get("hits") or []:
                    if isinstance(hit, dict):
                        h = _extract_host(str(hit.get("url") or ""))
                        if h and "ycombinator.com" not in h and "github.com" not in h and h not in domains:
                            domains.append(h)
                            if len(domains) >= limit:
                                break
            if len(domains) >= limit:
                break
    return domains[:limit]


def scan_whale_domains(
    domains: Optional[Sequence[str]] = None,
    *,
    apex_snapshot_path: Optional[str | Path] = None,
    limit: int = 12,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Scan live domains concurrently for AWS/GCP/Azure egress exposure and rank by savings."""
    targets = [_extract_host(d) for d in (domains or []) if _extract_host(d)]
    if not targets:
        targets = discover_public_whale_candidates(apex_snapshot_path=apex_snapshot_path, limit=limit, timeout=timeout)

    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(fingerprint_domain_egress, host, timeout=timeout) for host in targets[:limit]]
        for f in futs:
            results.append(f.result())

    exposed = [r for r in results if r.get("egress_tax_exposed")]
    exposed.sort(key=lambda r: float(r.get("est_annual_whale_savings_at_150tb_mo_usd") or 0.0), reverse=True)
    out = {
        "ok": True,
        "measured_at_utc": utc_now(),
        "scanned_count": len(results),
        "exposed_whale_count": len(exposed),
        "whales_ranked": exposed,
        "all_probes": results,
    }
    out["evidence_sha256"] = sha256_hex(canonical_json_bytes(out))
    return out
