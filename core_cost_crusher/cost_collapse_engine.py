"""0号物理成本归零压缩核: Global Semantic Cache + V4-01 Compile-Out DFA + V5-083 Zero-Egress Solver + F03 Router."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
from contextlib import closing
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .net_guard import canonical_json_bytes, fetch_public_json, sha256_hex, utc_now

# Authoritative published retail cloud egress & storage rates (USD per GB)
CLOUD_EGRESS_RATE_CARDS: Dict[str, Dict[str, Any]] = {
    "aws_s3_cloudfront": {
        "provider": "AWS S3 + Internet / CloudFront",
        "internet_egress_usd_per_gb": Fraction(9, 100),  # $0.09/GB retail tier
        "cross_az_usd_per_gb": Fraction(2, 100),  # $0.02/GB round-trip
        "nat_gateway_usd_per_gb": Fraction(45, 1000),  # $0.045/GB
        "storage_usd_per_gb_mo": Fraction(23, 1000),  # $0.023/GB-mo
        "source_url": "https://aws.amazon.com/s3/pricing/",
    },
    "gcp_gcs": {
        "provider": "Google Cloud Storage (Americas/EU Standard)",
        "internet_egress_usd_per_gb": Fraction(12, 100),  # $0.12/GB
        "cross_az_usd_per_gb": Fraction(1, 100),
        "nat_gateway_usd_per_gb": Fraction(45, 1000),
        "storage_usd_per_gb_mo": Fraction(20, 1000),
        "source_url": "https://cloud.google.com/storage/pricing",
    },
    "azure_blob": {
        "provider": "Microsoft Azure Blob Storage",
        "internet_egress_usd_per_gb": Fraction(87, 1000),  # $0.087/GB
        "cross_az_usd_per_gb": Fraction(1, 100),
        "nat_gateway_usd_per_gb": Fraction(45, 1000),
        "storage_usd_per_gb_mo": Fraction(184, 10000),
        "source_url": "https://azure.microsoft.com/en-us/pricing/details/storage/blobs/",
    },
    "cloudflare_r2": {
        "provider": "Cloudflare R2 (2026 Legacy Rate — Ends Jan/Mar 2027)",
        "internet_egress_usd_per_gb": Fraction(0, 1),  # $0.00/GB
        "cross_az_usd_per_gb": Fraction(0, 1),
        "nat_gateway_usd_per_gb": Fraction(0, 1),
        "storage_usd_per_gb_mo": Fraction(15, 1000),  # $0.015/GB-mo
        "source_url": "https://developers.cloudflare.com/r2/pricing/",
    },
    "cloudflare_r2_2027": {
        "provider": "Cloudflare R2 (2027 Updated Rate — +23.3% Storage Hike)",
        "internet_egress_usd_per_gb": Fraction(0, 1),  # $0.00/GB (stays free)
        "cross_az_usd_per_gb": Fraction(0, 1),
        "nat_gateway_usd_per_gb": Fraction(0, 1),
        "storage_usd_per_gb_mo": Fraction(37, 2000),  # $0.0185/GB-mo effective Jan 1 / Mar 15, 2027
        "source_url": "https://developers.cloudflare.com/changelog/post/2026-12-08-r2-pricing-update/",
    },
    "empire_managed_egress_30pct": {
        "provider": "Empire Managed Zero-Egress Tollbooth (30% of AWS Rate + Hard Spend Cap)",
        "internet_egress_usd_per_gb": Fraction(27, 1000),  # $0.027/GB = exact 30% of AWS $0.09/GB
        "cross_az_usd_per_gb": Fraction(0, 1),
        "nat_gateway_usd_per_gb": Fraction(0, 1),
        "storage_usd_per_gb_mo": Fraction(6, 1000),  # $0.006/GB-mo B2 Bandwidth Alliance cold tier
        "source_url": "https://empire.fastmesh.dev/egress",
    },
    "backblaze_b2_bw_alliance": {
        "provider": "Backblaze B2 via Bandwidth Alliance (Zero Egress to CF/Vultr)",
        "internet_egress_usd_per_gb": Fraction(0, 1),
        "cross_az_usd_per_gb": Fraction(0, 1),
        "nat_gateway_usd_per_gb": Fraction(0, 1),
        "storage_usd_per_gb_mo": Fraction(6, 1000),  # $0.006/GB-mo
        "source_url": "https://www.backblaze.com/cloud-storage/pricing",
    },
    "oci_object_free_tier": {
        "provider": "Oracle Cloud Object Storage (10TB/mo Free Egress)",
        "internet_egress_usd_per_gb": Fraction(85, 10000),  # $0.0085/GB after 10TB free
        "free_egress_gb_mo": 10240,
        "cross_az_usd_per_gb": Fraction(0, 1),
        "nat_gateway_usd_per_gb": Fraction(0, 1),
        "storage_usd_per_gb_mo": Fraction(255, 10000),
        "source_url": "https://www.oracle.com/cloud/networking/pricing/",
    },
}

# Baseline frontier retail vs wholesale/crushed LLM token prices (USD per 1M blended tokens)
LLM_PRICE_CATALOG: Tuple[Dict[str, Any], ...] = (
    {
        "model": "anthropic/claude-opus-4.6",
        "tier": "frontier",
        "prompt_usd_1m": Fraction(15, 1),
        "completion_usd_1m": Fraction(75, 1),
        "provider": "anthropic",
    },
    {
        "model": "anthropic/claude-sonnet-4.6",
        "tier": "frontier",
        "prompt_usd_1m": Fraction(3, 1),
        "completion_usd_1m": Fraction(15, 1),
        "provider": "anthropic",
    },
    {
        "model": "openai/gpt-5.2",
        "tier": "frontier",
        "prompt_usd_1m": Fraction(25, 10),
        "completion_usd_1m": Fraction(10, 1),
        "provider": "openai",
    },
    {
        "model": "google/gemini-2.5-flash",
        "tier": "fast",
        "prompt_usd_1m": Fraction(15, 100),
        "completion_usd_1m": Fraction(6, 10),
        "provider": "google_ai",
    },
    {
        "model": "deepseek/deepseek-chat",
        "tier": "wholesale_reasoning",
        "prompt_usd_1m": Fraction(27, 100),
        "completion_usd_1m": Fraction(110, 100),
        "provider": "deepseek",
    },
    {
        "model": "qwen/qwen3-coder",
        "tier": "wholesale_coding",
        "prompt_usd_1m": Fraction(20, 100),
        "completion_usd_1m": Fraction(80, 100),
        "provider": "openrouter",
    },
    {
        "model": "meta-llama/llama-4-maverick",
        "tier": "wholesale_fast",
        "prompt_usd_1m": Fraction(18, 100),
        "completion_usd_1m": Fraction(60, 100),
        "provider": "together",
    },
)


def _normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def _token_shingles(text: str, k: int = 3) -> set[str]:
    words = re.findall(r"[a-z0-9_]+", _normalize_text(text))
    if not words:
        return set()
    if len(words) <= k:
        return {" ".join(words)}
    return {" ".join(words[i : i + k]) for i in range(len(words) - k + 1)}


class GlobalSemanticCache:
    """Cross-tenant exact + shingle-Jaccard semantic cache returning hits at $0 upstream COGS."""

    def __init__(self, db_path: str | Path, *, default_ttl_sec: int = 86400 * 7) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.default_ttl_sec = int(default_ttl_sec)
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS semantic_cache (
                    cache_key TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    prompt_norm TEXT NOT NULL,
                    shingles_json TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    hits INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sem_ns ON semantic_cache(namespace, expires_at)")
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def put(self, *, namespace: str, prompt: str, response: Any, ttl_sec: Optional[int] = None) -> str:
        norm = _normalize_text(prompt)
        key = sha256_hex(f"{namespace}::{norm}")
        shingles = sorted(_token_shingles(norm))[:64]
        exp = int(time.time()) + int(ttl_sec if ttl_sec is not None else self.default_ttl_sec)
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO semantic_cache(cache_key, namespace, prompt_norm, shingles_json, response_json, hits, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    response_json=excluded.response_json,
                    expires_at=excluded.expires_at
                """,
                (key, namespace, norm[:2000], json.dumps(shingles), json.dumps(response), exp, utc_now()),
            )
            conn.commit()
        return key

    def lookup(self, *, namespace: str, prompt: str, min_jaccard: float = 0.88) -> Optional[dict[str, Any]]:
        norm = _normalize_text(prompt)
        key = sha256_hex(f"{namespace}::{norm}")
        now_ts = int(time.time())
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT cache_key, response_json, hits FROM semantic_cache WHERE cache_key = ? AND expires_at > ?",
                (key, now_ts),
            ).fetchone()
            if row:
                conn.execute("UPDATE semantic_cache SET hits = hits + 1 WHERE cache_key = ?", (key,))
                conn.commit()
                return {
                    "hit": True,
                    "match_type": "exact",
                    "similarity": 1.0,
                    "cache_key": key,
                    "response": json.loads(row["response_json"]),
                }
            # Semantic shingle similarity check across bounded recent candidates
            q_shingles = _token_shingles(norm)
            if len(q_shingles) >= 3:
                rows = conn.execute(
                    "SELECT cache_key, shingles_json, response_json FROM semantic_cache WHERE namespace = ? AND expires_at > ? ORDER BY hits DESC LIMIT 120",
                    (namespace, now_ts),
                ).fetchall()
                best: Tuple[float, Optional[sqlite3.Row]] = (0.0, None)
                for cand in rows:
                    c_set = set(json.loads(cand["shingles_json"]))
                    if not c_set:
                        continue
                    union = len(q_shingles | c_set)
                    sim = len(q_shingles & c_set) / union if union else 0.0
                    if sim >= min_jaccard and sim > best[0]:
                        best = (sim, cand)
                if best[1] is not None:
                    conn.execute(
                        "UPDATE semantic_cache SET hits = hits + 1 WHERE cache_key = ?",
                        (best[1]["cache_key"],),
                    )
                    conn.commit()
                    return {
                        "hit": True,
                        "match_type": "semantic_shingle",
                        "similarity": round(best[0], 4),
                        "cache_key": best[1]["cache_key"],
                        "response": json.loads(best[1]["response_json"]),
                    }
        return None


class CompileOutDFACompiler:
    """V4-01 deterministic trace-to-rule/DFA compiler collapsing recurring LLM tolls to <1ms & $0.

    Supports learned/compiled exact token-pattern rules for recurring classification, extraction,
    routing, and schema validation workloads, with calibrated abstention fallback when confidence < threshold.
    """

    _DEFAULT_ROUTES: Tuple[Tuple[re.Pattern[str], str, str], ...] = (
        (
            re.compile(r"\b(extract|json|schema|parse|invoice|receipt|csv|table)\b", re.I),
            "structured_extraction",
            "deepseek/deepseek-chat",
        ),
        (
            re.compile(r"\b(terraform|aws|gcp|egress|s3|r2|cloudfront|nginx|envoy|kubernetes|dockerfile)\b", re.I),
            "infra_egress_ops",
            "qwen/qwen3-coder",
        ),
        (
            re.compile(r"\b(classify|triage|route|label|sentiment|spam|intent)\b", re.I),
            "deterministic_classify",
            "meta-llama/llama-4-maverick",
        ),
        (
            re.compile(r"\b(refactor|unit test|bugfix|solidity|python|rust|sql)\b", re.I),
            "coding_transform",
            "qwen/qwen3-coder",
        ),
    )

    def __init__(self) -> None:
        self._learned_dfa: Dict[str, Dict[str, Any]] = {}

    def compile_traces(self, traces: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        """Distill labeled prompt->output traces into deterministic keyword/signature states."""
        buckets: Dict[str, List[Tuple[set[str], Any]]] = {}
        for tr in traces:
            sig = str(tr.get("task_kind") or "generic")
            tokens = set(re.findall(r"[a-z0-9_]{3,}", _normalize_text(str(tr.get("prompt") or ""))))
            buckets.setdefault(sig, []).append((tokens, tr.get("output")))

        compiled_count = 0
        for sig, items in buckets.items():
            # Map frequent discriminative keywords to deterministic outputs
            output_groups: Dict[str, List[set[str]]] = {}
            output_raw: Dict[str, Any] = {}
            for toks, out in items:
                ok_key = sha256_hex(canonical_json_bytes(out))
                output_groups.setdefault(ok_key, []).append(toks)
                output_raw[ok_key] = out

            rules: List[Tuple[Tuple[str, ...], Any]] = []
            for ok_key, tok_lists in output_groups.items():
                if not tok_lists:
                    continue
                common = set.intersection(*tok_lists) if len(tok_lists) > 1 else set(tok_lists[0])
                # Fallback to tokens appearing in >=75% of class samples
                if not common:
                    counts: Dict[str, int] = {}
                    for tl in tok_lists:
                        for t in tl:
                            counts[t] = counts.get(t, 0) + 1
                    thresh = max(1, (len(tok_lists) * 3 + 3) // 4)
                    common = {t for t, c in counts.items() if c >= thresh}
                if common:
                    rules.append((tuple(sorted(common)[:12]), output_raw[ok_key]))
                    compiled_count += 1
            if rules:
                self._learned_dfa[sig] = {"rules": rules}
        return {"ok": True, "compiled_signatures": len(self._learned_dfa), "compiled_rules": compiled_count}

    def try_execute_surrogate(
        self,
        *,
        prompt: str,
        task_kind: str = "auto",
        response_format: Optional[str] = None,
    ) -> dict[str, Any]:
        """Execute deterministic <1ms DFA/extractor when confidence == high; else abstain to LLM."""
        text = (prompt or "").strip()
        lower = text.lower()
        # 1) Check compiled trace DFA rules first
        if task_kind in self._learned_dfa:
            toks = set(re.findall(r"[a-z0-9_]{3,}", _normalize_text(text)))
            best_hit = None
            best_score = 0.0
            for rule_toks, out_val in self._learned_dfa[task_kind]["rules"]:
                if not rule_toks:
                    continue
                overlap = len(toks & set(rule_toks)) / len(rule_toks)
                if overlap >= 0.75 and overlap > best_score:
                    best_score = overlap
                    best_hit = out_val
            if best_hit is not None:
                return {
                    "compiled_hit": True,
                    "engine": "dfa_surrogate_v401",
                    "confidence": round(best_score, 4),
                    "output": best_hit,
                    "cogs_usd": "0.000000",
                }

        # 2) Deterministic zero-LLM structured key-value / JSON extractor
        if response_format == "json_kv" or task_kind == "deterministic_kv_extract":
            kv_pairs = dict(re.findall(r"([a-zA-Z0-9_]{2,32})\s*[:=]\s*([^\n,;]{1,120})", text))
            if len(kv_pairs) >= 2:
                clean_kv = {k.strip(): v.strip() for k, v in kv_pairs.items()}
                return {
                    "compiled_hit": True,
                    "engine": "deterministic_kv_parser",
                    "confidence": 0.995,
                    "output": clean_kv,
                    "cogs_usd": "0.000000",
                }

        # 3) Route recommendation for abstained prompts
        routed_kind = "general"
        recommended_model = "deepseek/deepseek-chat"
        for rx, kind_name, model_id in self._DEFAULT_ROUTES:
            if rx.search(lower):
                routed_kind = kind_name
                recommended_model = model_id
                break
        return {
            "compiled_hit": False,
            "engine": "abstain_to_smart_route",
            "classified_kind": routed_kind,
            "recommended_model": recommended_model,
        }


class ZeroEgressHypergraphSolver:
    """V5-083 AWS/GCP/Azure Egress-to-Zero-Egress Hypergraph Optimizer + Patch Generator."""

    def analyze_stack(
        self,
        *,
        source_cloud: str = "aws_s3_cloudfront",
        target_rail: str = "cloudflare_r2",
        monthly_egress_gb: int = 50000,
        monthly_cross_az_gb: int = 20000,
        monthly_nat_gb: int = 15000,
        storage_gb: int = 25000,
        bucket_or_domain: str = "assets.example.com",
    ) -> dict[str, Any]:
        if source_cloud not in CLOUD_EGRESS_RATE_CARDS or target_rail not in CLOUD_EGRESS_RATE_CARDS:
            raise ValueError(f"Unsupported cloud key: {source_cloud} -> {target_rail}")
        if monthly_egress_gb <= 0 or storage_gb < 0:
            raise ValueError("monthly_egress_gb must be > 0 and storage_gb >= 0")

        src = CLOUD_EGRESS_RATE_CARDS[source_cloud]
        dst = CLOUD_EGRESS_RATE_CARDS[target_rail]

        src_egress = Fraction(monthly_egress_gb) * src["internet_egress_usd_per_gb"]
        src_az = Fraction(monthly_cross_az_gb) * src["cross_az_usd_per_gb"]
        src_nat = Fraction(monthly_nat_gb) * src["nat_gateway_usd_per_gb"]
        src_store = Fraction(storage_gb) * src["storage_usd_per_gb_mo"]
        incumbent_total = src_egress + src_az + src_nat + src_store

        free_gb = int(dst.get("free_egress_gb_mo", 0))
        billable_egress_gb = max(0, monthly_egress_gb - free_gb)
        dst_egress = Fraction(billable_egress_gb) * dst["internet_egress_usd_per_gb"]
        # Cross-AZ & NAT gateway collapsed via S3 Gateway Endpoint / Bandwidth Alliance peering
        dst_store = Fraction(storage_gb) * dst["storage_usd_per_gb_mo"]
        collapsed_total = dst_egress + dst_store

        monthly_savings = incumbent_total - collapsed_total
        collapse_pct = (
            float(monthly_savings / incumbent_total * 100) if incumbent_total > 0 else 0.0
        )

        clean_bucket = re.sub(r"[^a-z0-9-]", "-", bucket_or_domain.lower()).strip("-") or "zero-egress-assets"
        terraform_hcl = (
            f'# V5-083 Zero-Egress Migration Patch ({src["provider"]} -> {dst["provider"]})\n'
            f'resource "cloudflare_r2_bucket" "empire_zero_egress" {{\n'
            f'  account_id = var.cloudflare_account_id\n'
            f'  name       = "{clean_bucket}"\n'
            f'  location   = "WNAM"\n'
            f'}}\n\n'
            f'resource "aws_vpc_endpoint" "s3_gateway_zero_nat" {{\n'
            f'  vpc_id            = var.vpc_id\n'
            f'  service_name      = "com.amazonaws.${{var.aws_region}}.s3"\n'
            f'  vpc_endpoint_type = "Gateway"\n'
            f'}}\n'
        )
        rclone_cmd = (
            f"rclone sync s3:{clean_bucket} r2:{clean_bucket} "
            "--transfers=32 --checkers=64 --s3-no-check-bucket --fast-list"
        )
        envoy_upstream = {
            "route_prefix": "/assets/",
            "primary_zero_egress_cluster": f"{clean_bucket}.r2.cloudflarestorage.com",
            "bandwidth_alliance_fallback": "s3.us-west-004.backblazeb2.com",
            "egress_usd_per_gb": str(float(dst["internet_egress_usd_per_gb"])),
        }

        return {
            "ok": True,
            "source_cloud": src["provider"],
            "target_rail": dst["provider"],
            "incumbent_monthly_usd": round(float(incumbent_total), 2),
            "collapsed_monthly_usd": round(float(collapsed_total), 2),
            "monthly_savings_usd": round(float(monthly_savings), 2),
            "annual_savings_usd": round(float(monthly_savings * 12), 2),
            "egress_collapse_pct": round(collapse_pct, 2),
            "exact_fractions": {
                "incumbent_monthly": f"{incumbent_total.numerator}/{incumbent_total.denominator}",
                "collapsed_monthly": f"{collapsed_total.numerator}/{collapsed_total.denominator}",
                "monthly_savings": f"{monthly_savings.numerator}/{monthly_savings.denominator}",
            },
            "patches": {
                "terraform_hcl": terraform_hcl,
                "rclone_migration_cmd": rclone_cmd,
                "envoy_route_config": envoy_upstream,
            },
            "rate_sources": [src["source_url"], dst["source_url"]],
        }

    def compare_r2_2027_and_managed(
        self,
        *,
        source_cloud: str = "aws_s3_cloudfront",
        monthly_egress_gb: int = 50_000,
        storage_gb: int = 25_000,
        monthly_cross_az_gb: int = 0,
        monthly_nat_gb: int = 0,
        bucket_or_domain: str = "assets.example.com",
    ) -> dict[str, Any]:
        """Compare AWS/GCP/Azure vs R2 2026 vs R2 2027 (+23.3% hike) vs B2 Alliance vs Empire 30%-of-AWS Managed Tollbooth."""
        if source_cloud not in CLOUD_EGRESS_RATE_CARDS:
            raise ValueError(f"Unsupported source_cloud: {source_cloud}")
        if monthly_egress_gb <= 0 or storage_gb < 0:
            raise ValueError("monthly_egress_gb must be > 0 and storage_gb >= 0")

        src = CLOUD_EGRESS_RATE_CARDS[source_cloud]
        eg = Fraction(monthly_egress_gb, 1)
        st = Fraction(storage_gb, 1)
        az = Fraction(max(0, int(monthly_cross_az_gb)), 1)
        nat = Fraction(max(0, int(monthly_nat_gb)), 1)

        incumbent_egress = eg * src["internet_egress_usd_per_gb"]
        incumbent_total = (
            incumbent_egress
            + az * src["cross_az_usd_per_gb"]
            + nat * src["nat_gateway_usd_per_gb"]
            + st * src["storage_usd_per_gb_mo"]
        )
        r2_2026_total = st * CLOUD_EGRESS_RATE_CARDS["cloudflare_r2"]["storage_usd_per_gb_mo"]
        r2_2027_total = st * CLOUD_EGRESS_RATE_CARDS["cloudflare_r2_2027"]["storage_usd_per_gb_mo"]
        r2_2027_hike_monthly = r2_2027_total - r2_2026_total
        b2_total = st * CLOUD_EGRESS_RATE_CARDS["backblaze_b2_bw_alliance"]["storage_usd_per_gb_mo"]
        b2_vs_r2_2027_annual_savings = (r2_2027_total - b2_total) * 12

        # Empire Managed Zero-Egress Tollbooth: exact 30% of AWS ($0.027/GB) PAYG, 25% of AWS ($0.0225/GB) on annual prepay
        managed_30pct_monthly = eg * Fraction(27, 1000)
        managed_annual_prepay_total = eg * Fraction(225, 10000) * 12  # $0.0225/GB (75% off AWS, 16.7% annual prepay discount)
        managed_annual_savings_vs_incumbent = (incumbent_total * 12) - managed_annual_prepay_total
        proxy_self_serve_monthly = eg * Fraction(15, 1000)  # $0.015/GB self-serve edge proxy (83.3% off AWS)

        # Empire internal COGS: edge-cached repeat traffic + B2/R2 zero-egress origin (~$0.0005/GB miss overhead)
        empire_est_cogs_annual = eg * Fraction(5, 10000) * 12
        empire_gross_margin_pct = (
            float((managed_annual_prepay_total - empire_est_cogs_annual) / managed_annual_prepay_total * 100)
            if managed_annual_prepay_total > 0
            else 0.0
        )

        # Recommend optimal turnkey prepaid package
        if monthly_egress_gb <= 15_000:
            rec_tier = "starter_10tb_annual"
        elif monthly_egress_gb <= 75_000:
            rec_tier = "growth_50tb_annual"
        else:
            rec_tier = "scale_200tb_annual"

        r2_patch = self.analyze_stack(
            source_cloud=source_cloud,
            target_rail="cloudflare_r2_2027",
            monthly_egress_gb=monthly_egress_gb,
            monthly_cross_az_gb=monthly_cross_az_gb,
            monthly_nat_gb=monthly_nat_gb,
            storage_gb=storage_gb,
            bucket_or_domain=bucket_or_domain,
        )

        return {
            "ok": True,
            "domain": bucket_or_domain,
            "source_cloud": source_cloud,
            "inputs": {
                "monthly_egress_gb": monthly_egress_gb,
                "storage_gb": storage_gb,
                "monthly_cross_az_gb": max(0, int(monthly_cross_az_gb)),
                "monthly_nat_gb": max(0, int(monthly_nat_gb)),
            },
            "r2_2027_changelog_note": "Cloudflare R2 Standard storage rises +23.33% ($0.015 -> $0.0185/GB-mo) Jan 1 / Mar 15, 2027; egress remains $0.00/GB.",
            "monthly_usd": {
                "incumbent_total": round(float(incumbent_total), 2),
                "incumbent_egress_only": round(float(incumbent_egress), 2),
                "cloudflare_r2_2026_legacy": round(float(r2_2026_total), 2),
                "cloudflare_r2_2027_new": round(float(r2_2027_total), 2),
                "r2_2027_storage_hike_monthly": round(float(r2_2027_hike_monthly), 2),
                "backblaze_b2_bw_alliance": round(float(b2_total), 2),
                "empire_managed_30pct_payg": round(float(managed_30pct_monthly), 2),
                "empire_managed_annual_equiv_monthly": round(float(managed_annual_prepay_total / 12), 2),
                "empire_self_serve_proxy": round(float(proxy_self_serve_monthly), 2),
            },
            "annual_usd": {
                "incumbent_total": round(float(incumbent_total * 12), 2),
                "cloudflare_r2_2027_new": round(float(r2_2027_total * 12), 2),
                "r2_2027_storage_hike_annual": round(float(r2_2027_hike_monthly * 12), 2),
                "backblaze_b2_bw_alliance": round(float(b2_total * 12), 2),
                "b2_savings_vs_r2_2027_annual": round(float(b2_vs_r2_2027_annual_savings), 2),
                "empire_managed_30pct_payg": round(float(managed_30pct_monthly * 12), 2),
                "empire_managed_annual_prepay": round(float(managed_annual_prepay_total), 2),
                "savings_vs_incumbent_annual": round(float(managed_annual_savings_vs_incumbent), 2),
            },
            "unit_economics": {
                "managed_rate_usd_per_gb": "0.027",
                "annual_prepay_rate_usd_per_gb": "0.0225",
                "self_serve_proxy_usd_per_gb": "0.015",
                "aws_baseline_usd_per_gb": "0.090",
                "discount_vs_aws_pct": 70.0,
                "annual_prepay_discount_vs_aws_pct": 75.0,
                "empire_est_gross_margin_pct": round(empire_gross_margin_pct, 2),
                "hard_prepaid_spend_cap": True,
                "recommended_prepaid_tier": rec_tier,
                "partner_15pct_annual_commission_usd": round(float(managed_annual_prepay_total * Fraction(15, 100)), 2),
            },
            "exact_fractions": {
                "incumbent_monthly": f"{incumbent_total.numerator}/{incumbent_total.denominator}",
                "r2_2027_monthly": f"{r2_2027_total.numerator}/{r2_2027_total.denominator}",
                "b2_monthly": f"{b2_total.numerator}/{b2_total.denominator}",
                "empire_managed_annual_prepay": f"{managed_annual_prepay_total.numerator}/{managed_annual_prepay_total.denominator}",
            },
            "patches": r2_patch["patches"],
            "rate_sources": [
                src["source_url"],
                CLOUD_EGRESS_RATE_CARDS["cloudflare_r2_2027"]["source_url"],
                CLOUD_EGRESS_RATE_CARDS["backblaze_b2_bw_alliance"]["source_url"],
            ],
        }


# Multi-provider OpenAI-compatible live upstream LLM catalog (exact published wholesale Fraction rates per 1M tokens)
UPSTREAM_PROVIDER_CATALOG: Tuple[Dict[str, Any], ...] = (
    {
        "provider": "groq",
        "env_vars": ("GROQ_API_KEY",),
        "vault_domains": ("console.groq.com", "api.groq.com"),
        "endpoint": "https://api.groq.com/openai/v1/chat/completions",
        "default_model": "llama-3.1-8b-instant",
        "prompt_usd_1m": Fraction(5, 100),
        "completion_usd_1m": Fraction(8, 100),
        "extra_headers": {},
    },
    {
        "provider": "huggingface",
        "env_vars": ("HF_TOKEN", "HUGGINGFACE_API_KEY"),
        "vault_domains": ("huggingface.co", "router.huggingface.co"),
        "endpoint": "https://router.huggingface.co/v1/chat/completions",
        "default_model": "Qwen/Qwen2.5-7B-Instruct",
        "prompt_usd_1m": Fraction(8, 100),
        "completion_usd_1m": Fraction(16, 100),
        "extra_headers": {},
    },
    {
        "provider": "siliconflow",
        "env_vars": ("SILICONFLOW_API_KEY",),
        "vault_domains": ("cloud.siliconflow.cn",),
        "endpoint": "https://api.siliconflow.cn/v1/chat/completions",
        "default_model": "Qwen/Qwen2.5-7B-Instruct",
        "prompt_usd_1m": Fraction(10, 100),
        "completion_usd_1m": Fraction(20, 100),
        "extra_headers": {},
    },
    {
        "provider": "featherless",
        "env_vars": ("FEATHERLESS_API_KEY",),
        "vault_domains": ("featherless.ai",),
        "endpoint": "https://api.featherless.ai/v1/chat/completions",
        "default_model": "meta-llama/Meta-Llama-3.1-8B-Instruct",
        "prompt_usd_1m": Fraction(10, 100),
        "completion_usd_1m": Fraction(20, 100),
        "extra_headers": {},
    },
    {
        "provider": "martllm",
        "env_vars": ("MARTLLM_API_KEY",),
        "vault_domains": ("api.martllm.com", "martllm.com"),
        "endpoint": "https://api.martllm.com/v1/chat/completions",
        "default_model": "deepseek/deepseek-v4-1-flash-1017-uncensored",
        "prompt_usd_1m": Fraction(12, 100),
        "completion_usd_1m": Fraction(35, 100),
        "min_max_tokens": 256,
        "extra_headers": {},
    },
    {
        "provider": "gemini_openai",
        "env_vars": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        "vault_domains": ("generativelanguage.googleapis.com", "aistudio.google.com"),
        "endpoint": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        "default_model": "gemini-2.5-flash",
        "prompt_usd_1m": Fraction(15, 100),
        "completion_usd_1m": Fraction(60, 100),
        "extra_headers": {},
    },
    {
        "provider": "together",
        "env_vars": ("TOGETHER_API_KEY",),
        "vault_domains": ("api.together.ai", "together.xyz"),
        "endpoint": "https://api.together.xyz/v1/chat/completions",
        "default_model": "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "prompt_usd_1m": Fraction(18, 100),
        "completion_usd_1m": Fraction(60, 100),
        "extra_headers": {},
    },
    {
        "provider": "fireworks",
        "env_vars": ("FIREWORKS_API_KEY",),
        "vault_domains": ("fireworks.ai", "app.fireworks.ai"),
        "endpoint": "https://api.fireworks.ai/inference/v1/chat/completions",
        "default_model": "accounts/fireworks/models/deepseek-v3",
        "prompt_usd_1m": Fraction(20, 100),
        "completion_usd_1m": Fraction(80, 100),
        "extra_headers": {},
    },
    {
        "provider": "ppio",
        "env_vars": ("PPIO_API_KEY",),
        "vault_domains": ("ppio.cn", "ppio.com"),
        "endpoint": "https://api.ppinfra.com/v3/openai/chat/completions",
        "default_model": "deepseek/deepseek-v3",
        "prompt_usd_1m": Fraction(20, 100),
        "completion_usd_1m": Fraction(80, 100),
        "extra_headers": {},
    },
    {
        "provider": "openrouter",
        "env_vars": ("OPENROUTER_API_KEY",),
        "vault_domains": ("openrouter.ai",),
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
        "default_model": "openrouter/free",
        "prompt_usd_1m": Fraction(27, 100),
        "completion_usd_1m": Fraction(110, 100),
        "extra_headers": {"HTTP-Referer": "https://empire.fastmesh.dev", "X-Title": "Compute Empire Clearinghouse"},
    },
    {
        "provider": "deepseek",
        "env_vars": ("DEEPSEEK_API_KEY",),
        "vault_domains": ("platform.deepseek.com", "api.deepseek.com"),
        "endpoint": "https://api.deepseek.com/v1/chat/completions",
        "default_model": "deepseek-chat",
        "prompt_usd_1m": Fraction(27, 100),
        "completion_usd_1m": Fraction(110, 100),
        "extra_headers": {},
    },
)


def _read_dotenv_file_in_memory(path: Path) -> Dict[str, str]:
    """Read KEY=VALUE pairs from a 0600 local secret file strictly in memory (zero echo)."""
    vals: Dict[str, str] = {}
    if not path.is_file():
        return vals
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return vals
    for ln in raw.splitlines():
        line = ln.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and v:
            vals[k] = v
    return vals


def _read_vault_api_keys_in_memory(vault_db: Optional[Path] = None) -> Dict[str, str]:
    """Read stored API keys from local register-anything 0600 vault in read-only mode (zero echo)."""
    db_path = vault_db or (Path.home() / ".causal-store-v2" / "register_anything_vault.db")
    if not db_path.is_file():
        return {}
    out: Dict[str, str] = {}
    try:
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)) as conn:
            rows = conn.execute(
                "SELECT domain, api_key FROM accounts WHERE api_key IS NOT NULL AND length(trim(api_key)) > 0"
            ).fetchall()
            for dom, key in rows:
                d = str(dom or "").strip().lower()
                k = str(key or "").strip()
                if d and k:
                    out[d] = k
    except (sqlite3.Error, OSError):
        return {}
    return out


class LiveUpstreamLLMExecutor:
    """Zero-secret multi-provider cheapest-cost-first live LLM executor with automatic 429/5xx failover."""

    def __init__(
        self,
        *,
        secret_file_paths: Sequence[Path] = (),
        vault_db_path: Optional[Path] = None,
        timeout: float = 20.0,
        cooldown_sec: float = 30.0,
        http_post_json: Optional[Any] = None,
    ) -> None:
        self._secret_files = tuple(Path(p) for p in secret_file_paths)
        self._vault_db_path = vault_db_path
        self.timeout = float(timeout)
        self.cooldown_sec = float(cooldown_sec)
        self._http_post_json = http_post_json or fetch_public_json
        self._cooldown_until: Dict[str, float] = {}

    def _candidate_secret_files(self) -> List[Path]:
        files: List[Path] = []
        env_file = os.environ.get("EMPIRE_UPSTREAM_ENV_FILE", "").strip()
        if env_file:
            files.append(Path(env_file))
        files.extend(self._secret_files)
        return files

    @staticmethod
    def _blended_wholesale_1m(spec: Mapping[str, Any]) -> Fraction:
        return Fraction(3, 4) * spec["prompt_usd_1m"] + Fraction(1, 4) * spec["completion_usd_1m"]

    def _resolve_provider_chain(self) -> List[Tuple[Dict[str, Any], str, str]]:
        """Return cheapest-cost-first ordered list of (provider_spec, api_key, model_override) strictly in memory."""
        file_env: Dict[str, str] = {}
        for fp in self._candidate_secret_files():
            file_env.update(_read_dotenv_file_in_memory(fp))
        vault_keys = _read_vault_api_keys_in_memory(self._vault_db_path)

        preferred = (
            os.environ.get("EMPIRE_UPSTREAM_PROVIDER")
            or file_env.get("EMPIRE_UPSTREAM_PROVIDER")
            or ""
        ).strip().lower()
        global_model_override = (
            os.environ.get("EMPIRE_UPSTREAM_MODEL")
            or file_env.get("EMPIRE_UPSTREAM_MODEL")
            or ""
        ).strip()

        resolved: List[Tuple[Dict[str, Any], str, str]] = []
        for spec in UPSTREAM_PROVIDER_CATALOG:
            key = ""
            for ev in spec["env_vars"]:
                val = os.environ.get(ev, "").strip() or file_env.get(ev, "").strip()
                if val:
                    key = val
                    break
            if not key:
                for dom in spec["vault_domains"]:
                    val = vault_keys.get(dom, "").strip()
                    if val:
                        key = val
                        break
            if key:
                prov = str(spec["provider"])
                per_prov_env = f"EMPIRE_MODEL_{prov.upper()}"
                per_prov_model = (
                    os.environ.get(per_prov_env, "").strip()
                    or file_env.get(per_prov_env, "").strip()
                )
                chosen_model = per_prov_model or (
                    global_model_override if (preferred and prov == preferred and global_model_override) else ""
                )
                resolved.append((spec, key, chosen_model))

        now_mono = time.monotonic()
        # Sort: healthy (not in 429/5xx cooldown) -> preferred override -> cheapest exact Fraction wholesale blended rate
        resolved.sort(
            key=lambda item: (
                1 if self._cooldown_until.get(str(item[0]["provider"]), 0.0) > now_mono else 0,
                0 if (preferred and str(item[0]["provider"]) == preferred) else 1,
                self._blended_wholesale_1m(item[0]),
                str(item[0]["provider"]),
            )
        )
        return resolved

    def configured_providers(self) -> List[str]:
        """Return names of live upstream LLM providers currently backed by credentials (zero secrets)."""
        return [spec["provider"] for spec, _, _ in self._resolve_provider_chain()]

    def __call__(
        self,
        *,
        prompt: str,
        model: str,
        messages: Optional[Sequence[Mapping[str, Any]]] = None,
        max_tokens: int = 512,
        temperature: Optional[float] = None,
    ) -> dict[str, Any]:
        chain = self._resolve_provider_chain()
        if not chain:
            return {"ok": False, "error": "upstream_llm_key_unconfigured_for_uncached_miss"}

        req_messages: List[Dict[str, str]] = []
        if messages:
            for m in messages:
                if not isinstance(m, Mapping):
                    continue
                role = str(m.get("role") or "user").strip()
                content = m.get("content")
                if isinstance(content, list):
                    text_parts = [
                        str(blk.get("text") or "")
                        for blk in content
                        if isinstance(blk, Mapping) and blk.get("type") in (None, "text", "input_text")
                    ]
                    content_str = "\n".join(p for p in text_parts if p).strip()
                else:
                    content_str = str(content or "").strip()
                if role in ("system", "user", "assistant") and content_str:
                    req_messages.append({"role": role, "content": content_str})
        if not req_messages:
            req_messages = [{"role": "user", "content": prompt}]

        errors: List[str] = []
        providers_tried: List[str] = []
        capped_tokens = max(16, min(4096, int(max_tokens or 512)))

        for spec, api_key, override_model in chain:
            prov = str(spec["provider"])
            providers_tried.append(prov)
            if override_model:
                target_model = override_model
            elif prov == "openrouter" and "/" in model and str(spec["default_model"]) != "openrouter/free":
                target_model = model
            else:
                target_model = str(spec["default_model"])

            prov_max_tokens = max(capped_tokens, int(spec.get("min_max_tokens") or 0))
            payload: Dict[str, Any] = {
                "model": target_model,
                "messages": req_messages,
                "max_tokens": min(4096, prov_max_tokens),
            }
            if temperature is not None:
                payload["temperature"] = float(temperature)

            headers = {"Authorization": f"Bearer {api_key}", **spec.get("extra_headers", {})}
            t0 = time.monotonic()
            up_res = self._http_post_json(
                spec["endpoint"],
                method="POST",
                headers=headers,
                payload=payload,
                timeout=self.timeout,
            )
            lat_ms = round((time.monotonic() - t0) * 1000.0, 2)
            if not up_res.get("ok"):
                status_code = int(up_res.get("status") or 0)
                if status_code == 429 or status_code >= 500 or status_code == 0:
                    self._cooldown_until[prov] = time.monotonic() + self.cooldown_sec
                err_code = status_code or up_res.get("error") or "unreachable"
                errors.append(f"{prov}:{err_code}")
                continue

            data = up_res.get("data") or {}
            choices = data.get("choices") or []
            if not choices or not isinstance(choices[0], Mapping):
                errors.append(f"{prov}:empty_choices")
                continue
            msg_obj = choices[0].get("message") or {}
            out_text = msg_obj.get("content")
            if not isinstance(out_text, str) or not out_text.strip():
                errors.append(f"{prov}:empty_content")
                continue

            self._cooldown_until.pop(prov, None)
            usage_raw = data.get("usage") if isinstance(data.get("usage"), Mapping) else {}
            p_toks = int(usage_raw.get("prompt_tokens") or 0) or None
            c_toks = int(usage_raw.get("completion_tokens") or 0) or None
            return {
                "ok": True,
                "output": out_text,
                "provider": prov,
                "model": str(data.get("model") or target_model),
                "latency_ms": lat_ms,
                "prompt_tokens": p_toks,
                "completion_tokens": c_toks,
                "prompt_usd_1m": spec["prompt_usd_1m"],
                "completion_usd_1m": spec["completion_usd_1m"],
                "failover_attempts": len(errors),
                "providers_tried": providers_tried,
            }

        return {
            "ok": False,
            "error": "all_upstream_providers_failed:" + ",".join(errors[:6]),
            "providers_tried": providers_tried,
        }


class FleetArbitrageRouter:
    """F03 + Smart-Router selector fusing live OpenRouter/Vast pricing + free burst tiers."""

    def __init__(
        self,
        cache: GlobalSemanticCache,
        compiler: CompileOutDFACompiler,
        *,
        default_upstream_executor: Optional[Any] = None,
    ) -> None:
        self.cache = cache
        self.compiler = compiler
        self.default_upstream_executor = default_upstream_executor

    @staticmethod
    def model_rate_pair(model_id: str) -> Tuple[Fraction, Fraction]:
        clean = (model_id or "").strip().lower()
        for entry in LLM_PRICE_CATALOG:
            if entry["model"].lower() == clean or entry["model"].split("/")[-1].lower() == clean:
                return entry["prompt_usd_1m"], entry["completion_usd_1m"]
        return Fraction(3, 1), Fraction(15, 1)  # standard frontier retail pair ($3/$15 per 1M)

    @staticmethod
    def model_blended_usd_1m(model_id: str, prompt_ratio: Fraction = Fraction(3, 4)) -> Fraction:
        p_rate, c_rate = FleetArbitrageRouter.model_rate_pair(model_id)
        return p_rate * prompt_ratio + c_rate * (Fraction(1, 1) - prompt_ratio)

    @staticmethod
    def fetch_live_openrouter_cheapest(
        *, min_context: int = 32768, timeout: float = 8.0
    ) -> dict[str, Any]:
        """Query live public OpenRouter /api/v1/models catalog for cheapest non-free routes."""
        res = fetch_public_json("https://openrouter.ai/api/v1/models", timeout=timeout)
        if not res["ok"] or not isinstance(res.get("data"), dict):
            return {"ok": False, "error": f"openrouter_status_{res.get('status')}", "models": []}
        rows = res["data"].get("data") or []
        offers: List[Dict[str, Any]] = []
        for item in rows:
            if not isinstance(item, dict):
                continue
            mid = str(item.get("id") or "")
            if not mid or mid.endswith(":free") or "router" in mid.lower():
                continue
            ctx = int(item.get("context_length") or 0)
            if ctx < min_context:
                continue
            pr = item.get("pricing") or {}
            try:
                p_tok = float(pr.get("prompt") or 0) * 1_000_000
                c_tok = float(pr.get("completion") or 0) * 1_000_000
            except (TypeError, ValueError):
                continue
            if p_tok <= 0 or c_tok <= 0:
                continue
            blended = 0.75 * p_tok + 0.25 * c_tok
            offers.append(
                {
                    "id": mid,
                    "context_length": ctx,
                    "prompt_usd_1m": round(p_tok, 4),
                    "completion_usd_1m": round(c_tok, 4),
                    "blended_usd_1m": round(blended, 4),
                }
            )
        offers.sort(key=lambda x: x["blended_usd_1m"])
        return {
            "ok": True,
            "total_catalog_models": len(rows),
            "filtered_count": len(offers),
            "cheapest_top10": offers[:10],
            "raw_sha256": res["raw_sha256"],
        }

    def route_and_execute(
        self,
        *,
        prompt: str,
        baseline_model: str = "anthropic/claude-sonnet-4.6",
        task_kind: str = "auto",
        response_format: Optional[str] = None,
        est_tokens: int = 1500,
        messages: Optional[Sequence[Mapping[str, Any]]] = None,
        max_tokens: int = 512,
        temperature: Optional[float] = None,
        bypass_cache: bool = False,
        upstream_executor: Optional[Any] = None,
    ) -> dict[str, Any]:
        """Run SemanticCache -> V4-01 CompileOut DFA -> Wholesale Multi-Provider Route cascade."""
        baseline_p_1m, baseline_c_1m = self.model_rate_pair(baseline_model)
        baseline_1m = self.model_blended_usd_1m(baseline_model)
        tok_frac = Fraction(max(1, int(est_tokens)), 1_000_000)
        retail_cost = baseline_1m * tok_frac
        # Transparent 50%-off SLA price charged to prepaid buyer
        billed_price = retail_cost * Fraction(1, 2)
        if billed_price < Fraction(1, 10000):  # $0.0001 min ticket
            billed_price = Fraction(1, 10000)
            retail_cost = billed_price * 2

        if not bypass_cache:
            cached = self.cache.lookup(namespace=task_kind, prompt=prompt)
            if cached:
                return {
                    "ok": True,
                    "execution_tier": "global_semantic_cache",
                    "cache_hit": True,
                    "match_type": cached["match_type"],
                    "compile_out_hit": False,
                    "routed_model": "cache://zero-upstream",
                    "upstream_provider": "semantic_cache",
                    "retail_cost_usd": retail_cost,
                    "billed_price_usd": billed_price,
                    "actual_cogs_usd": Fraction(0, 1),
                    "output": cached["response"],
                }

        compiled = self.compiler.try_execute_surrogate(
            prompt=prompt, task_kind=task_kind, response_format=response_format
        )
        if compiled.get("compiled_hit"):
            self.cache.put(namespace=task_kind, prompt=prompt, response=compiled["output"])
            return {
                "ok": True,
                "execution_tier": f"v401_compileout:{compiled['engine']}",
                "cache_hit": False,
                "compile_out_hit": True,
                "routed_model": "dfa://zero-llm-hotpath",
                "upstream_provider": "dfa_surrogate",
                "retail_cost_usd": retail_cost,
                "billed_price_usd": billed_price,
                "actual_cogs_usd": Fraction(0, 1),
                "output": compiled["output"],
            }

        target_model = str(compiled.get("recommended_model") or "deepseek/deepseek-chat")
        wholesale_1m = self.model_blended_usd_1m(target_model)
        actual_cogs = wholesale_1m * tok_frac

        executor = upstream_executor if upstream_executor is not None else self.default_upstream_executor
        if executor is None:
            executor = LiveUpstreamLLMExecutor()

        try:
            up_res = executor(
                prompt=prompt,
                model=target_model,
                messages=messages,
                max_tokens=max_tokens,
                temperature=temperature,
            )
        except TypeError:
            # Backward compatibility for simple 2-arg callables (prompt, model)
            up_res = executor(prompt=prompt, model=target_model)

        if not up_res.get("ok"):
            return {
                "ok": False,
                "error": up_res.get("error", "upstream_failed"),
                "recommended_model": target_model,
                "actual_cogs_usd": Fraction(0, 1),
            }

        out_payload = up_res["output"]
        routed_model = str(up_res.get("model") or target_model)
        upstream_provider = str(up_res.get("provider") or "live_upstream")

        # Recompute exact Fraction billing & COGS from real upstream token counts when returned
        p_toks = up_res.get("prompt_tokens")
        c_toks = up_res.get("completion_tokens")
        if isinstance(p_toks, int) and isinstance(c_toks, int) and (p_toks + c_toks) > 0:
            retail_cost = (
                Fraction(p_toks, 1_000_000) * baseline_p_1m
                + Fraction(c_toks, 1_000_000) * baseline_c_1m
            )
            billed_price = retail_cost * Fraction(1, 2)
            if billed_price < Fraction(1, 10000):
                billed_price = Fraction(1, 10000)
                retail_cost = billed_price * 2
            w_p = up_res.get("prompt_usd_1m")
            w_c = up_res.get("completion_usd_1m")
            if isinstance(w_p, Fraction) and isinstance(w_c, Fraction):
                actual_cogs = (
                    Fraction(p_toks, 1_000_000) * w_p
                    + Fraction(c_toks, 1_000_000) * w_c
                )
            else:
                actual_cogs = wholesale_1m * Fraction(p_toks + c_toks, 1_000_000)

        self.cache.put(namespace=task_kind, prompt=prompt, response=out_payload)
        return {
            "ok": True,
            "execution_tier": "wholesale_smart_route",
            "cache_hit": False,
            "compile_out_hit": False,
            "routed_model": routed_model,
            "upstream_provider": upstream_provider,
            "upstream_latency_ms": up_res.get("latency_ms"),
            "upstream_usage": (
                {"prompt_tokens": p_toks, "completion_tokens": c_toks, "total_tokens": p_toks + c_toks}
                if isinstance(p_toks, int) and isinstance(c_toks, int)
                else None
            ),
            "retail_cost_usd": retail_cost,
            "billed_price_usd": billed_price,
            "actual_cogs_usd": actual_cogs,
            "output": out_payload,
        }
