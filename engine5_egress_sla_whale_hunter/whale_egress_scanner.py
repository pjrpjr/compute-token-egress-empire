"""Engine 5A: Public Non-Intrusive DNS/HTTPS Cloud Egress Whale Fingerprinter & 200+ Domain Discovery."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote, urlsplit

from core_cost_crusher.cost_collapse_engine import CLOUD_EGRESS_RATE_CARDS, ZeroEgressHypergraphSolver
from core_cost_crusher.net_guard import canonical_json_bytes, fetch_public_bytes, fetch_public_json, sha256_hex, utc_now

_NOISE_DOMAINS = frozenset(
    {
        "github.com",
        "gist.github.com",
        "raw.githubusercontent.com",
        "gitlab.com",
        "bitbucket.org",
        "youtube.com",
        "youtu.be",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "reddit.com",
        "medium.com",
        "substack.com",
        "arxiv.org",
        "wikipedia.org",
        "wikimedia.org",
        "google.com",
        "docs.google.com",
        "drive.google.com",
        "colab.research.google.com",
        "npmjs.com",
        "pypi.org",
        "ycombinator.com",
        "news.ycombinator.com",
        "amazonaws.com",
        "cloudfront.net",
        "readthedocs.io",
        "t.co",
        "bit.ly",
        "archive.org",
        "nytimes.com",
        "theverge.com",
        "techcrunch.com",
        "bloomberg.com",
        "wsj.com",
        "forbes.com",
        "reuters.com",
        "cnbc.com",
        "bbc.com",
        "bbc.co.uk",
        "theguardian.com",
        "wired.com",
        "arstechnica.com",
        "theregister.com",
        "zdnet.com",
        "infoq.com",
        "dev.to",
        "stackoverflow.com",
        "discord.gg",
        "discord.com",
        "facebook.com",
        "instagram.com",
        "tiktok.com",
        "apple.com",
        "microsoft.com",
        "amazon.com",
        "en.wikipedia.org",
        "play.google.com",
        "apps.apple.com",
        "chrome.google.com",
        "chromewebstore.google.com",
        "example.com",
        "example.org",
        "localhost",
    }
)

_NOISE_SUFFIXES = (
    ".github.io",
    ".vercel.app",
    ".netlify.app",
    ".herokuapp.com",
    ".pages.dev",
    ".workers.dev",
    ".substack.com",
    ".medium.com",
    ".blogspot.com",
    ".wordpress.com",
    ".readthedocs.io",
    ".google.com",
    ".gov",
    ".edu",
)

_ASSET_SUBDOMAINS: Tuple[str, ...] = ("www", "cdn", "assets", "static", "media")

_YC_PUBLIC_FEEDS: Tuple[Tuple[str, str], ...] = (
    ("yc_top", "https://yc-oss.github.io/api/companies/top.json"),
    ("yc_video", "https://yc-oss.github.io/api/tags/video.json"),
    ("yc_infra", "https://yc-oss.github.io/api/tags/infrastructure.json"),
    ("yc_devtools", "https://yc-oss.github.io/api/tags/developer-tools.json"),
    ("yc_ai", "https://yc-oss.github.io/api/tags/ai.json"),
)

_HN_QUERIES: Tuple[str, ...] = (
    "CloudFront",
    "Amazon S3",
    "video streaming API",
    "AI inference",
    "web scraping API",
    "CDN egress",
    "vector database",
    "developer platform",
    "media processing API",
    "audio synthesis",
)

_GH_TOPICS: Tuple[str, ...] = (
    "topic:llm+stars:>2500",
    "topic:video-streaming+stars:>1000",
    "topic:web-scraping+stars:>1500",
    "topic:ai-agents+stars:>2000",
    "topic:cloud-storage+stars:>1000",
)

_EVIDENCE_HEADER_KEYS = (
    "server",
    "via",
    "x-amz-cf-id",
    "x-amz-cf-pop",
    "x-amz-request-id",
    "x-amz-id-2",
    "x-cache",
    "x-goog-generation",
    "x-guploader-uploadid",
    "x-goog-metageneration",
    "x-azure-ref",
    "x-ms-request-id",
    "x-ms-blob-type",
    "cf-ray",
    "content-type",
    "content-length",
)


def _extract_host(raw: str) -> str:
    txt = (raw or "").strip().lower()
    if not txt:
        return ""
    if "://" in txt:
        txt = urlsplit(txt).hostname or ""
    txt = txt.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip(".")
    if txt.startswith("www.") and txt.count(".") >= 2:
        txt = txt[4:]
    return txt if re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", txt) and re.search(r"\.[a-z]{2,}$", txt) else ""


def _is_candidate_corporate_domain(host: str) -> bool:
    if not host or host in _NOISE_DOMAINS:
        return False
    if any(host.endswith(suf) for suf in _NOISE_SUFFIXES):
        return False
    if host.count(".") > 2:
        return False
    return True


def _root_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "io", "ai") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def load_live_tranco_ranks(
    *,
    timeout: float = 18.0,
    max_rank: int = 1_000_000,
) -> dict[str, Any]:
    """Download the latest live Tranco Top-1M public domain ranking CSV (SSRF-guarded)."""
    meta = fetch_public_json("https://tranco-list.eu/api/lists/date/latest", timeout=min(timeout, 10.0))
    list_id = str((meta.get("data") or {}).get("list_id") or "") if meta.get("ok") else ""
    try:
        st, _, raw, raw_sha = fetch_public_bytes(
            "https://tranco-list.eu/top-1m.csv.zip",
            timeout=timeout,
            max_bytes=14_000_000,
        )
        if st != 200 or len(raw) < 1024:
            return {"ok": False, "list_id": list_id, "ranks": {}, "error": f"tranco_http_{st}"}
        ranks: Dict[str, int] = {}
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            csv_name = zf.namelist()[0]
            with zf.open(csv_name) as fh:
                for line in io.TextIOWrapper(fh, encoding="utf-8", errors="replace"):
                    parts = line.strip().split(",", 1)
                    if len(parts) != 2:
                        continue
                    try:
                        rk = int(parts[0])
                    except ValueError:
                        continue
                    if rk > max_rank:
                        break
                    dom = parts[1].strip().lower()
                    if dom:
                        ranks[dom] = rk
        return {
            "ok": True,
            "list_id": list_id,
            "created_on": str((meta.get("data") or {}).get("created_on") or "") if meta.get("ok") else "",
            "row_count": len(ranks),
            "raw_sha256": raw_sha,
            "ranks": ranks,
        }
    except Exception as exc:
        return {"ok": False, "list_id": list_id, "ranks": {}, "error": str(exc)}


def _resolve_cname_doh(hostname: str, timeout: float = 5.0) -> dict[str, Any]:
    """Query Cloudflare DoH JSON API for CNAME records without spawning local DNS tools."""
    url = f"https://cloudflare-dns.com/dns-query?name={quote(hostname)}&type=CNAME"
    try:
        res = fetch_public_json(url, headers={"Accept": "application/dns-json"}, timeout=timeout)
    except Exception as exc:
        return {"ok": False, "cnames": [], "raw_sha256": "", "error": str(exc)}
    cnames: List[str] = []
    if res["ok"] and isinstance(res.get("data"), dict):
        for ans in res["data"].get("Answer") or []:
            if isinstance(ans, dict) and int(ans.get("type") or 0) == 5:
                val = str(ans.get("data") or "").rstrip(".").lower()
                if val and val not in cnames:
                    cnames.append(val)
    return {"ok": res["ok"], "cnames": cnames, "raw_sha256": res.get("raw_sha256", "")}


def _classify_cloud_signals(cnames: Sequence[str], hdrs: Mapping[str, str]) -> Tuple[str, bool, List[str]]:
    """Classify authoritative AWS S3/CloudFront, GCP GCS, or Azure Blob/CDN egress signals."""
    matched: List[str] = []
    cname_blob = " ".join(cnames).lower()
    server = hdrs.get("server", "").lower()
    via = hdrs.get("via", "").lower()

    # AWS S3 / CloudFront / Global Accelerator
    if "cloudfront.net" in cname_blob or "cloudfront" in via or "cloudfront" in server:
        matched.append("cloudfront")
    if "amazonaws.com" in cname_blob or "amazons3" in server:
        matched.append("aws_s3_or_elb")
    if hdrs.get("x-amz-cf-id"):
        matched.append("header:x-amz-cf-id")
    if hdrs.get("x-amz-request-id") or hdrs.get("x-amz-id-2"):
        matched.append("header:x-amz-request-id")
    if matched:
        return "aws_s3_cloudfront", True, matched

    # GCP GCS / Google Cloud Storage
    if "storage.googleapis.com" in cname_blob or "googleusercontent.com" in cname_blob:
        matched.append("cname:gcs")
    if hdrs.get("x-goog-generation") or hdrs.get("x-guploader-uploadid") or hdrs.get("x-goog-metageneration"):
        matched.append("header:x-goog-storage")
    if "uploadserver" in server:
        matched.append("server:uploadserver")
    if matched:
        return "gcp_gcs", True, matched

    # Azure Blob / Azure Front Door / Azure CDN
    if any(k in cname_blob for k in ("blob.core.windows.net", "azureedge.net", "azurefd.net")):
        matched.append("cname:azure_blob_cdn")
    if hdrs.get("x-azure-ref") or hdrs.get("x-ms-blob-type") or hdrs.get("x-ms-request-id"):
        matched.append("header:azure")
    if "windows-azure-blob" in server:
        matched.append("server:windows-azure-blob")
    if matched:
        return "azure_blob", True, matched

    return "other_or_cloudflare", False, []


def _probe_single_host_http(hostname: str, timeout: float = 5.0) -> dict[str, Any]:
    t0 = time.monotonic()
    http_status = 0
    hdrs: Dict[str, str] = {}
    raw_sha = ""
    probe_err = ""
    try:
        http_status, hdrs, _, raw_sha = fetch_public_bytes(
            f"https://{hostname}/",
            method="HEAD",
            timeout=timeout,
            max_bytes=4096,
        )
        # Some CloudFront/S3/WAF origins reject HEAD with 405/403 while serving normal GET headers
        if http_status == 405 or (http_status == 403 and not hdrs):
            http_status, hdrs, _, raw_sha = fetch_public_bytes(
                f"https://{hostname}/",
                method="GET",
                headers={"Range": "bytes=0-1023"},
                timeout=timeout,
                max_bytes=4096,
            )
    except Exception as exc:
        probe_err = str(exc)
    latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return {
        "hostname": hostname,
        "http_status": http_status,
        "latency_ms": latency_ms,
        "headers": hdrs,
        "raw_sha256": raw_sha,
        "probe_error": probe_err,
    }


def fingerprint_domain_egress(
    domain: str,
    *,
    timeout: float = 6.0,
    probe_asset_subdomains: bool = True,
    tranco_rank: Optional[int] = None,
    source_feeds: Sequence[str] = (),
) -> dict[str, Any]:
    """Fingerprint live AWS/GCP/Azure egress stack via public DoH CNAME + HTTPS headers across apex & asset hosts."""
    host = _extract_host(domain)
    if not host:
        return {"ok": False, "domain": domain, "error": "invalid_domain"}

    doh_apex = _resolve_cname_doh(host, timeout=min(timeout, 5.0))
    apex_cnames = list(doh_apex.get("cnames") or [])
    apex_http = _probe_single_host_http(host, timeout=timeout)
    apex_hdrs = apex_http["headers"]

    detected_cloud, egress_tax_exposed, matched_signals = _classify_cloud_signals(apex_cnames, apex_hdrs)
    exposed_hosts: List[str] = [host] if egress_tax_exposed else []
    all_cnames: List[str] = list(apex_cnames)
    combined_hdrs: Dict[str, str] = {k: v for k, v in apex_hdrs.items() if k in _EVIDENCE_HEADER_KEYS}
    witness_hashes: List[str] = [
        f"apex_doh:{doh_apex.get('raw_sha256', '')}",
        f"apex_http:{apex_http.get('raw_sha256', '')}",
    ]
    best_status = apex_http["http_status"]
    best_latency_ms = apex_http["latency_ms"]
    probe_err = apex_http["probe_error"]

    # Probe www/cdn/assets/static/media via fast DoH CNAME; HTTPS-verify any cloud-pointing surface (or www fallback)
    if probe_asset_subdomains:
        for prefix in _ASSET_SUBDOMAINS:
            sub = f"{prefix}.{host}"
            sub_doh = _resolve_cname_doh(sub, timeout=min(timeout, 4.0))
            sub_cnames = sub_doh.get("cnames") or []
            for cn in sub_cnames:
                if cn not in all_cnames:
                    all_cnames.append(cn)
            sub_cloud_dns, sub_exposed_dns, sub_sig_dns = _classify_cloud_signals(sub_cnames, {})
            should_http_probe = sub_exposed_dns or (prefix == "www" and not egress_tax_exposed)
            if should_http_probe:
                sub_http = _probe_single_host_http(sub, timeout=min(timeout, 5.0))
                sub_cloud, sub_exposed, sub_sigs = _classify_cloud_signals(sub_cnames, sub_http["headers"])
                if sub_exposed:
                    if not egress_tax_exposed:
                        detected_cloud = sub_cloud
                        egress_tax_exposed = True
                    for s in sub_sigs:
                        if s not in matched_signals:
                            matched_signals.append(s)
                    if sub not in exposed_hosts:
                        exposed_hosts.append(sub)
                    for k, v in sub_http["headers"].items():
                        if k in _EVIDENCE_HEADER_KEYS and k not in combined_hdrs:
                            combined_hdrs[k] = v
                    if best_status == 0 and sub_http["http_status"] > 0:
                        best_status = sub_http["http_status"]
                        best_latency_ms = sub_http["latency_ms"]
                        probe_err = sub_http["probe_error"]
                    witness_hashes.append(f"{sub}_doh:{sub_doh.get('raw_sha256', '')}")
                    witness_hashes.append(f"{sub}_http:{sub_http.get('raw_sha256', '')}")
                elif sub_exposed_dns:
                    if not egress_tax_exposed:
                        detected_cloud = sub_cloud_dns
                        egress_tax_exposed = True
                    for s in sub_sig_dns:
                        if s not in matched_signals:
                            matched_signals.append(s)
                    if sub not in exposed_hosts:
                        exposed_hosts.append(sub)
                    witness_hashes.append(f"{sub}_doh:{sub_doh.get('raw_sha256', '')}")

    content_len_raw = combined_hdrs.get("content-length")
    content_length_bytes: Optional[int] = None
    if content_len_raw and content_len_raw.isdigit():
        content_length_bytes = int(content_len_raw)

    published_rate_gb: Optional[float] = None
    if egress_tax_exposed and detected_cloud in CLOUD_EGRESS_RATE_CARDS:
        published_rate_gb = float(CLOUD_EGRESS_RATE_CARDS[detected_cloud]["internet_egress_usd_per_gb"])

    proof_material = {
        "domain": host,
        "exposed_hosts": exposed_hosts,
        "cnames": all_cnames,
        "header_evidence": combined_hdrs,
        "witness_hashes": witness_hashes,
    }
    return {
        "ok": True,
        "domain": host,
        "measured_at_utc": utc_now(),
        "http_status": best_status,
        "latency_ms": best_latency_ms,
        "content_length_bytes": content_length_bytes,
        "probe_error": probe_err,
        "tranco_rank": tranco_rank,
        "source_feeds": list(source_feeds),
        "cnames": all_cnames,
        "exposed_hosts": exposed_hosts,
        "exposed_surface_count": len(exposed_hosts),
        "detected_cloud": detected_cloud,
        "egress_tax_exposed": egress_tax_exposed,
        "matched_signals": matched_signals,
        "published_egress_rate_per_gb": published_rate_gb,
        "disclosed_monthly_egress_gb": None,
        "disclosed_annual_savings_usd": None,
        "header_evidence": combined_hdrs,
        "evidence_sha256": sha256_hex(canonical_json_bytes(proof_material)),
    }


def discover_public_whale_candidates(
    *,
    apex_snapshot_path: Optional[str | Path] = None,
    limit: int = 220,
    timeout: float = 10.0,
    tranco_ranks: Optional[Mapping[str, int]] = None,
    return_metadata: bool = False,
) -> Any:
    """Discover real high-egress AI, video, scraping, CDN, SaaS & dev-infra domains from live public sources."""
    domain_sources: Dict[str, List[str]] = {}

    def _add(raw_url: str, source_tag: str) -> None:
        h = _extract_host(raw_url)
        if not _is_candidate_corporate_domain(h):
            return
        root = _root_domain(h)
        target = root if _is_candidate_corporate_domain(root) else h
        tags = domain_sources.setdefault(target, [])
        if source_tag not in tags:
            tags.append(source_tag)

    # 1) Local Apex Genome live platform snapshot (when present on RackNerd / workspace)
    if apex_snapshot_path and Path(apex_snapshot_path).is_file():
        try:
            raw = json.loads(Path(apex_snapshot_path).read_text(encoding="utf-8"))
            rows = raw.get("platforms") if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
            for r in rows:
                if isinstance(r, dict):
                    _add(str(r.get("url") or r.get("domain") or r.get("homepage") or ""), "apex_genome")
        except (OSError, ValueError):
            pass

    # 2) Live YC OSS public directories (top companies, video, infrastructure, developer-tools, AI)
    if len(domain_sources) < limit:
        for feed_name, feed_url in _YC_PUBLIC_FEEDS:
            try:
                st, _, raw_bytes, _ = fetch_public_bytes(feed_url, timeout=timeout, max_bytes=4_500_000)
                if st != 200:
                    continue
                rows = json.loads(raw_bytes.decode("utf-8", errors="replace"))
                if not isinstance(rows, list):
                    continue
                # Prioritize active companies with larger teams or Tranco visibility
                scored_rows: List[Tuple[int, int, str]] = []
                for item in rows:
                    if not isinstance(item, dict):
                        continue
                    status_str = str(item.get("status") or "").lower()
                    if status_str and status_str not in ("active", "public", "acquired"):
                        continue
                    site = str(item.get("website") or "")
                    h = _extract_host(site)
                    if not _is_candidate_corporate_domain(h):
                        continue
                    root = _root_domain(h)
                    rk = int(tranco_ranks[root]) if (tranco_ranks and root in tranco_ranks) else 9_999_999
                    team_sz = int(item.get("team_size") or 0)
                    scored_rows.append((rk, -team_sz, root))
                scored_rows.sort()
                cap = 95 if feed_name in ("yc_top", "yc_ai") else 60
                for _, _, root in scored_rows[:cap]:
                    _add(root, feed_name)
            except Exception:
                continue

    # 3) Live Hacker News Algolia queries for CloudFront/S3/video/AI/scraping/CDN launches
    if len(domain_sources) < limit * 2:
        for kw in _HN_QUERIES:
            try:
                res = fetch_public_json(
                    f"https://hn.algolia.com/api/v1/search?query={quote(kw)}&tags=story&hitsPerPage=20",
                    timeout=min(timeout, 8.0),
                )
                if res["ok"] and isinstance(res.get("data"), dict):
                    for hit in res["data"].get("hits") or []:
                        if isinstance(hit, dict):
                            _add(str(hit.get("url") or ""), "hn_algolia")
            except Exception:
                continue

    # 4) Live GitHub public high-star AI/video/scraping/cloud-storage repository homepages
    if len(domain_sources) < limit * 2:
        for q_topic in _GH_TOPICS:
            try:
                res = fetch_public_json(
                    f"https://api.github.com/search/repositories?q={q_topic}&sort=stars&order=desc&per_page=25",
                    headers={"Accept": "application/vnd.github+json"},
                    timeout=min(timeout, 8.0),
                )
                if res["ok"] and isinstance(res.get("data"), dict):
                    for repo in res["data"].get("items") or []:
                        if isinstance(repo, dict) and repo.get("homepage"):
                            _add(str(repo.get("homepage")), "github_topics")
            except Exception:
                continue

    # Sort discovered candidates by live Tranco rank (highest real-world traffic first), then source breadth
    ordered = sorted(
        domain_sources.keys(),
        key=lambda d: (
            0 if (tranco_ranks and d in tranco_ranks) else 1,
            tranco_ranks[d] if (tranco_ranks and d in tranco_ranks) else 9_999_999,
            -len(domain_sources[d]),
            d,
        ),
    )[:limit]

    if return_metadata:
        return {"domains": ordered, "sources": {d: domain_sources[d] for d in ordered}}
    return ordered


def _build_published_unit_rate_cards() -> dict[str, Any]:
    """Compute exact 1 TB/mo -> Cloudflare R2 unit migration economics from published retail tariffs."""
    solver = ZeroEgressHypergraphSolver()
    cards: Dict[str, Any] = {}
    for src_key in ("aws_s3_cloudfront", "gcp_gcs", "azure_blob"):
        calc = solver.analyze_stack(
            source_cloud=src_key,
            target_rail="cloudflare_r2",
            monthly_egress_gb=1000,
            monthly_cross_az_gb=0,
            monthly_nat_gb=0,
            storage_gb=1000,
            bucket_or_domain=f"unit-1tb-{src_key.replace('_', '-')}",
        )
        cards[src_key] = {
            "provider": calc["source_cloud"],
            "egress_usd_per_gb": float(CLOUD_EGRESS_RATE_CARDS[src_key]["internet_egress_usd_per_gb"]),
            "r2_monthly_savings_per_1tb_usd": calc["monthly_savings_usd"],
            "r2_annual_savings_per_1tb_usd": calc["annual_savings_usd"],
            "egress_collapse_pct_at_1tb": calc["egress_collapse_pct"],
            "rate_sources": calc["rate_sources"],
        }
    return cards


def scan_whale_domains(
    domains: Optional[Sequence[str]] = None,
    *,
    apex_snapshot_path: Optional[str | Path] = None,
    limit: int = 12,
    timeout: float = 6.0,
    include_tranco: Optional[bool] = None,
    probe_asset_subdomains: bool = True,
    max_workers: int = 16,
) -> dict[str, Any]:
    """Scan live public domains concurrently for AWS/GCP/Azure egress exposure and rank by real traffic & surfaces."""
    use_tranco = (limit >= 50) if include_tranco is None else bool(include_tranco)
    tranco_info = load_live_tranco_ranks(timeout=max(timeout, 15.0)) if use_tranco else {"ok": False, "ranks": {}}
    tranco_ranks: Dict[str, int] = tranco_info.get("ranks") or {}

    source_map: Dict[str, List[str]] = {}
    if domains:
        targets = []
        for raw_d in domains:
            h = _extract_host(raw_d)
            if h and h not in source_map:
                targets.append(h)
                source_map[h] = ["caller_supplied"]
    else:
        disc = discover_public_whale_candidates(
            apex_snapshot_path=apex_snapshot_path,
            limit=limit,
            timeout=max(timeout, 10.0),
            tranco_ranks=tranco_ranks,
            return_metadata=True,
        )
        targets = disc["domains"]
        source_map = disc["sources"]

    targets = targets[:limit]
    workers = max(4, min(int(max_workers), len(targets) or 4, 24))
    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(
                fingerprint_domain_egress,
                host,
                timeout=timeout,
                probe_asset_subdomains=probe_asset_subdomains,
                tranco_rank=tranco_ranks.get(host) or tranco_ranks.get(_root_domain(host)),
                source_feeds=source_map.get(host, ()),
            )
            for host in targets
        ]
        for f in futs:
            results.append(f.result())

    exposed = [r for r in results if r.get("egress_tax_exposed")]
    exposed.sort(
        key=lambda r: (
            0 if r.get("tranco_rank") is not None else 1,
            int(r["tranco_rank"]) if r.get("tranco_rank") is not None else 9_999_999,
            -int(r.get("exposed_surface_count") or 0),
            -len(r.get("cnames") or ()),
            str(r.get("domain") or ""),
        )
    )

    cloud_breakdown: Dict[str, int] = {}
    for w in exposed:
        ck = str(w.get("detected_cloud") or "unknown")
        cloud_breakdown[ck] = cloud_breakdown.get(ck, 0) + 1

    out = {
        "ok": True,
        "measured_at_utc": utc_now(),
        "tranco_list_id": tranco_info.get("list_id", ""),
        "tranco_loaded": bool(tranco_info.get("ok")),
        "scanned_count": len(results),
        "exposed_whale_count": len(exposed),
        "cloud_breakdown": cloud_breakdown,
        "published_unit_rate_cards_per_1tb": _build_published_unit_rate_cards(),
        "whales_ranked": exposed,
        "all_probes": results,
    }
    out["evidence_sha256"] = sha256_hex(canonical_json_bytes(out))
    return out


def build_whale_audit_dossier(
    whale_probe: Mapping[str, Any],
    *,
    sla_claim: Optional[Mapping[str, Any]] = None,
    base_public_url: str = "https://empire.fastmesh.dev",
    contingency_fee_pct: int = 40,
) -> dict[str, Any]:
    """Generate a live structured per-whale audit dossier for `evidence/audits/<domain>.json` & `/audit/<domain>`.

    Strictly TG-032 compliant: reports live DNS/HTTPS witness hashes, published unit-rate Terraform/R2 patches,
    and verified RFC-3161 SLA witness when present; keeps undisclosed customer billing fields strictly `None`.
    """
    domain = _extract_host(str(whale_probe.get("domain") or ""))
    if not domain:
        return {"ok": False, "error": "invalid_domain"}

    detected_cloud = str(whale_probe.get("detected_cloud") or "other_or_cloudflare")
    exposed_hosts = list(whale_probe.get("exposed_hosts") or [])
    cnames = list(whale_probe.get("cnames") or [])
    header_ev = dict(whale_probe.get("header_evidence") or {})
    matched_signals = list(whale_probe.get("matched_signals") or [])
    tranco_rank = whale_probe.get("tranco_rank")
    egress_exposed = bool(whale_probe.get("egress_tax_exposed"))

    rate_key = detected_cloud if detected_cloud in CLOUD_EGRESS_RATE_CARDS else "aws_s3_cloudfront"
    published_rate = (
        float(CLOUD_EGRESS_RATE_CARDS[detected_cloud]["internet_egress_usd_per_gb"])
        if detected_cloud in CLOUD_EGRESS_RATE_CARDS
        else None
    )

    solver = ZeroEgressHypergraphSolver()
    unit_1tb = solver.analyze_stack(
        source_cloud=rate_key,
        target_rail="cloudflare_r2",
        monthly_egress_gb=1000,
        monthly_cross_az_gb=0,
        monthly_nat_gb=0,
        storage_gb=1000,
        bucket_or_domain=domain,
    )
    scenario_100tb = solver.analyze_stack(
        source_cloud=rate_key,
        target_rail="cloudflare_r2",
        monthly_egress_gb=100_000,
        monthly_cross_az_gb=0,
        monthly_nat_gb=0,
        storage_gb=25_000,
        bucket_or_domain=domain,
    )

    sla_summary: Optional[Dict[str, Any]] = None
    if isinstance(sla_claim, Mapping) and sla_claim.get("ok"):
        d_core = sla_claim.get("dossier") if isinstance(sla_claim.get("dossier"), Mapping) else {}
        tsa = sla_claim.get("tsa_receipt") if isinstance(sla_claim.get("tsa_receipt"), Mapping) else {}
        sla_summary = {
            "ok": True,
            "cloud_provider": d_core.get("cloud_provider"),
            "outage_minutes": d_core.get("outage_minutes"),
            "availability_pct": d_core.get("availability_pct"),
            "sla_credit_pct": d_core.get("sla_credit_pct"),
            "outage_windows_utc": list(d_core.get("outage_windows_utc") or []),
            "incident_refs": list(d_core.get("incident_refs") or []),
            "evidence_sha256": str(sla_claim.get("evidence_sha256") or ""),
            "tsa_verified": bool(sla_claim.get("tsa_verified") or tsa.get("tsa_verified")),
            "tsa_provider": str(tsa.get("provider") or ""),
            "tsr_sha256": str(tsa.get("tsr_sha256") or ""),
            "issued_at_utc": str(tsa.get("issued_at_utc") or ""),
        }

    base = base_public_url.rstrip("/")
    patches = unit_1tb.get("patches") or {}
    dossier: Dict[str, Any] = {
        "ok": True,
        "schema_version": "empire-whale-audit-dossier/1.0",
        "domain": domain,
        "audit_url": f"{base}/audit/{domain}",
        "measured_at_utc": str(whale_probe.get("measured_at_utc") or utc_now()),
        "generated_at_utc": utc_now(),
        "tranco_rank": tranco_rank,
        "source_feeds": list(whale_probe.get("source_feeds") or []),
        "detected_cloud": detected_cloud,
        "egress_tax_exposed": egress_exposed,
        "exposed_hosts": exposed_hosts,
        "exposed_surface_count": len(exposed_hosts),
        "cnames": cnames,
        "matched_signals": matched_signals,
        "http_status": whale_probe.get("http_status"),
        "header_evidence": header_ev,
        "evidence_sha256": str(whale_probe.get("evidence_sha256") or ""),
        "published_egress_rate_per_gb": published_rate,
        "disclosed_monthly_egress_gb": None,
        "disclosed_annual_savings_usd": None,
        "egress_migration_1tb_unit": {
            "source_cloud": unit_1tb["source_cloud"],
            "target_rail": unit_1tb["target_rail"],
            "monthly_egress_gb": 1000,
            "incumbent_monthly_usd": unit_1tb["incumbent_monthly_usd"],
            "collapsed_monthly_usd": unit_1tb["collapsed_monthly_usd"],
            "monthly_savings_usd": unit_1tb["monthly_savings_usd"],
            "annual_savings_usd": unit_1tb["annual_savings_usd"],
            "egress_collapse_pct": unit_1tb["egress_collapse_pct"],
            "rate_sources": unit_1tb["rate_sources"],
        },
        "egress_migration_100tb_scenario": {
            "note": "Published retail rate-card illustration at 100 TB/mo egress (actual company traffic undisclosed)",
            "monthly_egress_gb": 100_000,
            "incumbent_monthly_usd": scenario_100tb["incumbent_monthly_usd"],
            "collapsed_monthly_usd": scenario_100tb["collapsed_monthly_usd"],
            "monthly_savings_usd": scenario_100tb["monthly_savings_usd"],
            "annual_savings_usd": scenario_100tb["annual_savings_usd"],
            "egress_collapse_pct": scenario_100tb["egress_collapse_pct"],
        },
        "terraform_hcl_patch": str(patches.get("terraform_hcl") or ""),
        "rclone_migration_cmd": str(patches.get("rclone_migration_cmd") or ""),
        "envoy_route_config": patches.get("envoy_route_config") or {},
        "sla_witness": sla_summary,
        "contingency_terms": {
            "upfront_fee_usd": 0,
            "fixed_retainer_usd": 0,
            "contingency_fee_pct": int(contingency_fee_pct),
            "engage_endpoint": f"{base}/v1/contingency/engage",
            "egress_proxy_endpoint": f"{base}/v1/egress-proxy/fetch",
            "sandbox_key_endpoint": f"{base}/v1/keys/sandbox",
            "x402_terraform_mcp": "https://bazaar.fastmesh.dev/x402/cards/empire_zero_egress_terraform_surgeon_v1/mcp",
            "x402_sla_mcp": "https://bazaar.fastmesh.dev/x402/cards/empire_cloud_sla_refund_witness_v1/mcp",
            "base_usdc_pay_to": "0x3A12566500467fa34987BB54791E450680Aa4d7B",
        },
    }
    dossier["dossier_sha256"] = sha256_hex(canonical_json_bytes(dossier))
    return dossier


def write_whale_audit_dossiers(
    whales: Sequence[Mapping[str, Any]],
    *,
    audits_dir: str | Path,
    sla_witness_by_domain: Optional[Mapping[str, Mapping[str, Any]]] = None,
    base_public_url: str = "https://empire.fastmesh.dev",
) -> dict[str, Any]:
    """Persist per-whale `evidence/audits/<domain>.json` dossiers and `_index.json` safely."""
    out_dir = Path(audits_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    witness_map = {str(k).lower(): v for k, v in (sla_witness_by_domain or {}).items()}
    written: List[Dict[str, Any]] = []
    seen: set[str] = set()

    for whale in whales:
        dom = _extract_host(str(whale.get("domain") or ""))
        if not dom or dom in seen:
            continue
        seen.add(dom)
        dossier = build_whale_audit_dossier(
            whale,
            sla_claim=witness_map.get(dom),
            base_public_url=base_public_url,
        )
        if not dossier.get("ok"):
            continue
        target_path = out_dir / f"{dom}.json"
        target_path.write_text(json.dumps(dossier, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        written.append(
            {
                "domain": dom,
                "tranco_rank": dossier.get("tranco_rank"),
                "detected_cloud": dossier.get("detected_cloud"),
                "exposed_hosts": dossier.get("exposed_hosts"),
                "has_sla_witness": bool(dossier.get("sla_witness")),
                "tsa_verified": bool((dossier.get("sla_witness") or {}).get("tsa_verified")),
                "audit_url": dossier.get("audit_url"),
                "dossier_sha256": dossier.get("dossier_sha256"),
            }
        )

    index_doc = {
        "ok": True,
        "generated_at_utc": utc_now(),
        "base_public_url": base_public_url.rstrip("/"),
        "dossier_count": len(written),
        "tsa_verified_count": sum(1 for w in written if w["tsa_verified"]),
        "dossiers": written,
    }
    index_doc["index_sha256"] = sha256_hex(canonical_json_bytes(index_doc))
    (out_dir / "_index.json").write_text(json.dumps(index_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return index_doc
