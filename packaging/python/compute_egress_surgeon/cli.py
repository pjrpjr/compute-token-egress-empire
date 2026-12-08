"""CLI entry point for compute-egress-surgeon."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .bazaar_client import LIVE_X402_MCP_ENDPOINTS, call_bazaar_mcp, list_bazaar_endpoints
from .egress import CLOUD_EGRESS_RATE_CARDS, analyze_egress_migration, compare_target_rails
from .mcp_stdio import main as mcp_stdio_main
from .sla import SLA_CREDIT_TIERS, verify_sla_credit


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="compute-egress-surgeon",
        description="Zero-dependency cloud egress collapse calculator, Terraform HCL emitter, SLA verifier, and live Causal Bazaar x402 MCP client.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_eg = sub.add_parser("egress", help="Compute exact-Fraction zero-egress savings and emit Terraform HCL")
    p_eg.add_argument("--source", default="aws_s3_cloudfront", choices=["aws_s3_cloudfront", "gcp_gcs", "azure_blob"])
    p_eg.add_argument(
        "--target",
        default="cloudflare_r2_2027",
        choices=["cloudflare_r2_2027", "cloudflare_r2", "backblaze_b2_bw_alliance", "empire_managed_egress_30pct", "oci_object_free_tier"],
    )
    p_eg.add_argument("--egress-gb", type=int, default=50_000)
    p_eg.add_argument("--cross-az-gb", type=int, default=20_000)
    p_eg.add_argument("--nat-gb", type=int, default=15_000)
    p_eg.add_argument("--storage-gb", type=int, default=25_000)
    p_eg.add_argument("--bucket", default="assets.example.com")
    p_eg.add_argument("--hcl-only", action="store_true", help="Print only runnable Terraform HCL")

    p_cmp = sub.add_parser("compare", help="Compare Cloudflare R2 vs Backblaze B2 vs OCI 10TB Free Tier")
    p_cmp.add_argument("--source", default="aws_s3_cloudfront", choices=["aws_s3_cloudfront", "gcp_gcs", "azure_blob"])
    p_cmp.add_argument("--egress-gb", type=int, default=50_000)
    p_cmp.add_argument("--cross-az-gb", type=int, default=20_000)
    p_cmp.add_argument("--nat-gb", type=int, default=15_000)
    p_cmp.add_argument("--storage-gb", type=int, default=25_000)
    p_cmp.add_argument("--bucket", default="assets.example.com")

    p_sla = sub.add_parser("sla", help="Verify published AWS/GCP/Azure SLA outage credit tier")
    p_sla.add_argument("--provider", default="aws_s3_ec2", choices=sorted(SLA_CREDIT_TIERS.keys()))
    p_sla.add_argument("--monthly-bill", type=int, required=True)
    p_sla.add_argument("--outage-minutes", type=float, required=True)
    p_sla.add_argument("--domain", default="assets.example.com")
    p_sla.add_argument("--window", action="append", default=[], help="UTC outage window string (repeatable)")
    p_sla.add_argument("--rfc3161", action="store_true", help="Seal evidence SHA-256 with live RFC-3161 TSA receipt")

    p_bl = sub.add_parser("bazaar-list", help="List and probe all 4 live Causal Bazaar x402 MCP endpoints")
    p_bl.add_argument("--offline", action="store_true", help="Skip live HTTP probe")

    p_bc = sub.add_parser("bazaar-call", help="Invoke a live Causal Bazaar x402 MCP endpoint")
    p_bc.add_argument("card_id", choices=sorted(LIVE_X402_MCP_ENDPOINTS.keys()))
    p_bc.add_argument("--json", dest="json_args", default="{}", help="JSON object of tool arguments")
    p_bc.add_argument("--payment-sig", default="", help="Optional x402 Base Mainnet USDC payment signature")

    sub.add_parser("mcp-stdio", help="Start spec-compliant MCP JSON-RPC 2.0 stdio server")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "mcp-stdio":
        return mcp_stdio_main()
    if args.cmd == "egress":
        res = analyze_egress_migration(
            source_cloud=args.source,
            target_rail=args.target,
            monthly_egress_gb=args.egress_gb,
            monthly_cross_az_gb=args.cross_az_gb,
            monthly_nat_gb=args.nat_gb,
            storage_gb=args.storage_gb,
            bucket_or_domain=args.bucket,
        )
        if args.hcl_only:
            sys.stdout.write(res["patches"]["terraform_hcl"])
        else:
            print(json.dumps(res, indent=2))
        return 0
    if args.cmd == "compare":
        res = compare_target_rails(
            source_cloud=args.source,
            monthly_egress_gb=args.egress_gb,
            monthly_cross_az_gb=args.cross_az_gb,
            monthly_nat_gb=args.nat_gb,
            storage_gb=args.storage_gb,
            bucket_or_domain=args.bucket,
        )
        print(json.dumps(res, indent=2))
        return 0
    if args.cmd == "sla":
        res = verify_sla_credit(
            cloud_provider=args.provider,
            monthly_cloud_bill_usd=args.monthly_bill,
            outage_minutes=args.outage_minutes,
            customer_domain=args.domain,
            outage_windows_utc=args.window,
            include_live_tsa=args.rfc3161,
        )
        print(json.dumps(res, indent=2))
        return 0
    if args.cmd == "bazaar-list":
        res = list_bazaar_endpoints(probe_live=not args.offline)
        print(json.dumps(res, indent=2))
        return 0
    if args.cmd == "bazaar-call":
        payload = json.loads(args.json_args)
        if not isinstance(payload, dict):
            raise SystemExit("--json must decode to a JSON object")
        res = call_bazaar_mcp(args.card_id, payload, payment_signature=args.payment_sig)
        print(json.dumps(res, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
