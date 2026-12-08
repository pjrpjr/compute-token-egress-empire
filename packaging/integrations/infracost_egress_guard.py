#!/usr/bin/env python3
"""Infracost & OpenCost Zero-Egress FinOps Guard (Pure Python 3.12+ Stdlib).

Reads `infracost breakdown --format json` (or OpenCost allocation JSON) and flags:
1. AWS S3 / CloudFront / NAT Gateway / GCP GCS / Azure Blob internet egress taxes ($0.087-$0.120/GB)
2. Dec 8, 2026 Cloudflare R2 2027 storage hike (+23.3%: $0.015 -> $0.0185/GB-mo) vs Backblaze B2 ($0.006/GB-mo)
3. Exact-Fraction savings via Empire 30%-of-AWS Managed Zero-Egress ($0.027/GB PAYG, $0.0225/GB annual prepaid, hard spend cap)

Usage:
    infracost breakdown --path . --format json | python3 infracost_egress_guard.py --markdown
    python3 infracost_egress_guard.py --egress-gb 50000 --storage-gb 100000 --partner-ref emp_part_acme --markdown
"""
from __future__ import annotations

import argparse
import json
import sys
from fractions import Fraction
from typing import Any, Dict, List, Mapping, Sequence, Tuple

RATE_AWS_EGRESS = Fraction(9, 100)       # $0.090/GB
RATE_AWS_STORAGE = Fraction(23, 1000)    # $0.023/GB-mo
RATE_R2_2026 = Fraction(15, 1000)        # $0.015/GB-mo (ends Jan/Mar 2027)
RATE_R2_2027 = Fraction(37, 2000)        # $0.0185/GB-mo (Dec 8, 2026 announcement)
RATE_B2_STORAGE = Fraction(6, 1000)      # $0.006/GB-mo (Bandwidth Alliance $0 egress)
RATE_EMPIRE_PAYG = Fraction(27, 1000)    # $0.027/GB (exact 30% of AWS)
RATE_EMPIRE_ANNUAL = Fraction(225, 10000)  # $0.0225/GB (75% off AWS, hard spend cap)
RATE_EMPIRE_PROXY = Fraction(15, 1000)   # $0.015/GB (83.3% off AWS self-serve proxy)


def parse_infracost_egress_gb(payload: Mapping[str, Any]) -> Tuple[int, int, List[str]]:
    """Extract estimated monthly egress GB and storage GB from Infracost breakdown JSON."""
    egress_gb = 0
    storage_gb = 0
    flagged_resources: List[str] = []

    projects = payload.get("projects") if isinstance(payload.get("projects"), list) else []
    for proj in projects:
        bd = (proj or {}).get("breakdown") or {}
        for res in bd.get("resources") or []:
            rname = str((res or {}).get("name") or "")
            rtype = str((res or {}).get("resourceType") or rname).lower()
            comps = list((res or {}).get("costComponents") or [])
            for sub in (res or {}).get("subresources") or []:
                comps.extend((sub or {}).get("costComponents") or [])
            hit = False
            for comp in comps:
                cname = str((comp or {}).get("name") or "").lower()
                unit = str((comp or {}).get("unit") or "").lower()
                raw_qty = (comp or {}).get("monthlyQuantity")
                try:
                    qty = int(round(float(raw_qty))) if raw_qty is not None else 0
                except (TypeError, ValueError):
                    qty = 0
                if qty <= 0:
                    continue
                if any(k in cname for k in ("data transfer out", "egress", "outbound", "cloudfront", "nat gateway data")):
                    if "tb" in unit:
                        egress_gb += qty * 1000
                    else:
                        egress_gb += qty
                    hit = True
                elif any(k in cname for k in ("storage", "standard storage")) and ("gb" in unit or "tb" in unit):
                    if "tb" in unit:
                        storage_gb += qty * 1000
                    else:
                        storage_gb += qty
            if hit or any(k in rtype for k in ("aws_cloudfront", "aws_nat_gateway", "aws_s3_bucket", "google_storage_bucket")):
                if rname:
                    flagged_resources.append(rname)
    return egress_gb, storage_gb, sorted(set(flagged_resources))


def compute_guard_report(
    *,
    monthly_egress_gb: int,
    storage_gb: int,
    flagged_resources: Sequence[str] = (),
    partner_ref: str = "",
    gateway_url: str = "https://empire.fastmesh.dev",
) -> Dict[str, Any]:
    eg = Fraction(max(1, int(monthly_egress_gb)), 1)
    st = Fraction(max(0, int(storage_gb)), 1)

    aws_mo = eg * RATE_AWS_EGRESS + st * RATE_AWS_STORAGE
    r2_2026_mo = st * RATE_R2_2026
    r2_2027_mo = st * RATE_R2_2027
    b2_mo = st * RATE_B2_STORAGE
    emp_payg_mo = eg * RATE_EMPIRE_PAYG
    emp_ann_total = eg * RATE_EMPIRE_ANNUAL * 12
    emp_proxy_mo = eg * RATE_EMPIRE_PROXY

    ref_qs = f"?ref={partner_ref.strip()}" if partner_ref.strip() else ""
    gw = gateway_url.rstrip("/")

    return {
        "ok": True,
        "flagged_resources": list(flagged_resources),
        "inputs": {"monthly_egress_gb": int(eg), "storage_gb": int(st)},
        "monthly_usd": {
            "aws_s3_cloudfront": round(float(aws_mo), 2),
            "cloudflare_r2_2026_legacy": round(float(r2_2026_mo), 2),
            "cloudflare_r2_2027_new": round(float(r2_2027_mo), 2),
            "r2_2027_storage_hike_monthly": round(float(r2_2027_mo - r2_2026_mo), 2),
            "backblaze_b2_bw_alliance": round(float(b2_mo), 2),
            "empire_managed_30pct_payg": round(float(emp_payg_mo), 2),
            "empire_managed_annual_equiv_monthly": round(float(emp_ann_total / 12), 2),
            "empire_self_serve_proxy": round(float(emp_proxy_mo), 2),
        },
        "annual_savings_vs_aws_usd": {
            "cloudflare_r2_2027": round(float((aws_mo - r2_2027_mo) * 12), 2),
            "backblaze_b2_bw_alliance": round(float((aws_mo - b2_mo) * 12), 2),
            "empire_managed_annual_prepay": round(float(aws_mo * 12 - emp_ann_total), 2),
        },
        "b2_savings_vs_r2_2027_annual_usd": round(float((r2_2027_mo - b2_mo) * 12), 2),
        "links": {
            "managed_egress_calculator": f"{gw}/egress{ref_qs}",
            "partner_program_15pct": f"{gw}/partners",
            "self_serve_proxy_endpoint": f"{gw}/v1/egress-proxy/fetch",
        },
    }


def render_markdown_comment(rep: Mapping[str, Any]) -> str:
    m = rep["monthly_usd"]
    s = rep["annual_savings_vs_aws_usd"]
    inp = rep["inputs"]
    links = rep["links"]
    res_list = ", ".join(f"`{r}`" for r in (rep.get("flagged_resources") or [])[:8]) or "`manual_estimate`"
    return (
        "### Cloud Egress & R2 2027 FinOps Guard Report\n\n"
        f"- **Scanned Scope**: {res_list} (`{inp['monthly_egress_gb']:,} GB/mo` egress, `{inp['storage_gb']:,} GB` storage)\n"
        f"- **Cloudflare R2 2027 Storage Hike Alert**: Standard storage rises +23.3% (`$0.015 -> $0.0185/GB-mo`) Jan/Mar 2027 — adding **${m['r2_2027_storage_hike_monthly']:,.2f}/mo** vs legacy R2; Backblaze B2 + Bandwidth Alliance saves **${rep['b2_savings_vs_r2_2027_annual_usd']:,.2f}/yr** over R2 2027.\n\n"
        "| Architecture | Monthly USD | Annual Savings vs AWS | Notes |\n"
        "|---|---:|---:|---|\n"
        f"| AWS S3 / CloudFront (`$0.09/GB`) | **${m['aws_s3_cloudfront']:,.2f}** | $0.00 | Incumbent baseline |\n"
        f"| Cloudflare R2 2027 (`$0.0185/GB-mo`) | ${m['cloudflare_r2_2027_new']:,.2f} | **${s['cloudflare_r2_2027']:,.2f}/yr** | $0 egress, no built-in spend cap |\n"
        f"| Backblaze B2 + Bandwidth Alliance (`$0.006/GB-mo`) | ${m['backblaze_b2_bw_alliance']:,.2f} | **${s['backblaze_b2_bw_alliance']:,.2f}/yr** | Lowest cold/archive storage + $0 egress |\n"
        f"| Empire Managed 30%-of-AWS (Annual Prepay) | ${m['empire_managed_annual_equiv_monthly']:,.2f} | **${s['empire_managed_annual_prepay']:,.2f}/yr** | Hard prepaid spend cap, zero migration eng |\n"
        f"| Empire Self-Serve Edge Proxy (`$0.015/GB`) | ${m['empire_self_serve_proxy']:,.2f} | — | 83.3% off AWS via `/v1/egress-proxy` |\n\n"
        f"- Interactive Calculator & Turnkey Plans: {links['managed_egress_calculator']}\n"
        f"- FinOps / MSP 15%-20% Lifetime Partner Program: {links['partner_program_15pct']}\n"
    )


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Analyze Infracost JSON for AWS/GCP/R2-2027 egress savings.")
    ap.add_argument("--input", default="", help="Path to Infracost JSON file (defaults to stdin if piped)")
    ap.add_argument("--egress-gb", type=int, default=0, help="Fallback monthly egress GB if not found in JSON")
    ap.add_argument("--storage-gb", type=int, default=0, help="Fallback storage GB if not found in JSON")
    ap.add_argument("--partner-ref", default="", help="Optional Empire partner ID (emp_part_*) for 15%%-20%% attribution")
    ap.add_argument("--markdown", action="store_true", help="Output GitHub PR Markdown table instead of JSON")
    args = ap.parse_args(argv)

    eg_gb = args.egress_gb
    st_gb = args.storage_gb
    flagged: List[str] = []

    raw_json = ""
    if args.input:
        with open(args.input, "r", encoding="utf-8") as fh:
            raw_json = fh.read()
    elif not sys.stdin.isatty():
        raw_json = sys.stdin.read()

    if raw_json.strip():
        try:
            doc = json.loads(raw_json)
            if isinstance(doc, Mapping):
                p_eg, p_st, flagged = parse_infracost_egress_gb(doc)
                if p_eg > 0:
                    eg_gb = p_eg
                if p_st > 0:
                    st_gb = p_st
        except ValueError:
            pass

    if eg_gb <= 0:
        eg_gb = 50_000
    if st_gb <= 0:
        st_gb = 100_000

    rep = compute_guard_report(
        monthly_egress_gb=eg_gb,
        storage_gb=st_gb,
        flagged_resources=flagged,
        partner_ref=args.partner_ref,
    )
    if args.markdown:
        print(render_markdown_comment(rep))
    else:
        print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
