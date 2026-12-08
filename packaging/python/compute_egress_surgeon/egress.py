"""Exact-Fraction AWS/GCP/Azure -> Zero-Egress (R2 / Backblaze B2 / OCI) calculator & Terraform HCL emitter."""
from __future__ import annotations

import re
from fractions import Fraction
from typing import Any, Dict, List

# Published retail cloud egress & storage rates (USD per GB, exact rationals)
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
        "internet_egress_usd_per_gb": Fraction(0, 1),
        "cross_az_usd_per_gb": Fraction(0, 1),
        "nat_gateway_usd_per_gb": Fraction(0, 1),
        "storage_usd_per_gb_mo": Fraction(15, 1000),  # $0.015/GB-mo
        "source_url": "https://developers.cloudflare.com/r2/pricing/",
    },
    "cloudflare_r2_2027": {
        "provider": "Cloudflare R2 (2027 Updated Rate — +23.3% Storage Hike)",
        "internet_egress_usd_per_gb": Fraction(0, 1),
        "cross_az_usd_per_gb": Fraction(0, 1),
        "nat_gateway_usd_per_gb": Fraction(0, 1),
        "storage_usd_per_gb_mo": Fraction(37, 2000),  # $0.0185/GB-mo (Dec 8, 2026 update)
        "source_url": "https://developers.cloudflare.com/changelog/post/2026-12-08-r2-pricing-update/",
    },
    "empire_managed_egress_30pct": {
        "provider": "Empire Managed Zero-Egress Tollbooth (30% of AWS Rate + Hard Spend Cap)",
        "internet_egress_usd_per_gb": Fraction(27, 1000),  # $0.027/GB PAYG (70% off AWS)
        "cross_az_usd_per_gb": Fraction(0, 1),
        "nat_gateway_usd_per_gb": Fraction(0, 1),
        "storage_usd_per_gb_mo": Fraction(6, 1000),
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

ZERO_EGRESS_TARGETS = (
    "cloudflare_r2_2027",
    "cloudflare_r2",
    "backblaze_b2_bw_alliance",
    "empire_managed_egress_30pct",
    "oci_object_free_tier",
)


def _clean_bucket_name(raw: str) -> str:
    clean = re.sub(r"[^a-z0-9-]", "-", (raw or "").lower()).strip("-")
    return clean[:63] or "zero-egress-assets"


def analyze_egress_migration(
    *,
    source_cloud: str = "aws_s3_cloudfront",
    target_rail: str = "cloudflare_r2",
    monthly_egress_gb: int = 50_000,
    monthly_cross_az_gb: int = 20_000,
    monthly_nat_gb: int = 15_000,
    storage_gb: int = 25_000,
    bucket_or_domain: str = "assets.example.com",
) -> dict[str, Any]:
    """Calculate exact rational monthly/annual egress savings and emit runnable Terraform HCL."""
    if source_cloud not in CLOUD_EGRESS_RATE_CARDS:
        raise ValueError(f"Unsupported source_cloud: {source_cloud}")
    if target_rail not in CLOUD_EGRESS_RATE_CARDS:
        raise ValueError(f"Unsupported target_rail: {target_rail}")
    if monthly_egress_gb <= 0:
        raise ValueError("monthly_egress_gb must be > 0")
    if monthly_cross_az_gb < 0 or monthly_nat_gb < 0 or storage_gb < 0:
        raise ValueError("monthly_cross_az_gb, monthly_nat_gb, and storage_gb must be >= 0")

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
    dst_store = Fraction(storage_gb) * dst["storage_usd_per_gb_mo"]
    collapsed_total = dst_egress + dst_store

    monthly_savings = incumbent_total - collapsed_total
    collapse_pct = float(monthly_savings / incumbent_total * 100) if incumbent_total > 0 else 0.0

    clean_bucket = _clean_bucket_name(bucket_or_domain)
    if target_rail in ("cloudflare_r2", "cloudflare_r2_2027"):
        storage_resource = (
            f'resource "cloudflare_r2_bucket" "empire_zero_egress" {{\n'
            f'  account_id = var.cloudflare_account_id\n'
            f'  name       = "{clean_bucket}"\n'
            f'  location   = "WNAM"\n'
            f'}}\n'
        )
        rclone_dst = f"r2:{clean_bucket}"
        primary_cluster = f"{clean_bucket}.r2.cloudflarestorage.com"
    elif target_rail == "backblaze_b2_bw_alliance":
        storage_resource = (
            f'resource "b2_bucket" "empire_zero_egress" {{\n'
            f'  bucket_name = "{clean_bucket}"\n'
            f'  bucket_type = "allPrivate"\n'
            f'}}\n'
        )
        rclone_dst = f"b2:{clean_bucket}"
        primary_cluster = "s3.us-west-004.backblazeb2.com"
    else:
        storage_resource = (
            f'resource "oci_objectstorage_bucket" "empire_zero_egress" {{\n'
            f'  compartment_id = var.oci_compartment_id\n'
            f'  namespace      = var.oci_namespace\n'
            f'  name           = "{clean_bucket}"\n'
            f'}}\n'
        )
        rclone_dst = f"oci:{clean_bucket}"
        primary_cluster = f"{clean_bucket}.compat.objectstorage.us-ashburn-1.oraclecloud.com"

    gateway_endpoint = (
        '\nresource "aws_vpc_endpoint" "s3_gateway_zero_nat" {\n'
        '  vpc_id            = var.vpc_id\n'
        '  service_name      = "com.amazonaws.${var.aws_region}.s3"\n'
        '  vpc_endpoint_type = "Gateway"\n'
        '}\n'
        if source_cloud == "aws_s3_cloudfront"
        else ""
    )

    terraform_hcl = (
        f'# V5-083 Zero-Egress Migration Patch ({src["provider"]} -> {dst["provider"]})\n'
        f"{storage_resource}"
        f"{gateway_endpoint}"
    )

    src_remote = (
        f"s3:{clean_bucket}"
        if source_cloud == "aws_s3_cloudfront"
        else (f"gcs:{clean_bucket}" if source_cloud == "gcp_gcs" else f"azureblob:{clean_bucket}")
    )
    rclone_cmd = (
        f"rclone sync {src_remote} {rclone_dst} "
        "--transfers=32 --checkers=64 --s3-no-check-bucket --fast-list"
    )

    return {
        "ok": True,
        "source_cloud": src["provider"],
        "source_key": source_cloud,
        "target_rail": dst["provider"],
        "target_key": target_rail,
        "inputs": {
            "monthly_egress_gb": monthly_egress_gb,
            "monthly_cross_az_gb": monthly_cross_az_gb,
            "monthly_nat_gb": monthly_nat_gb,
            "storage_gb": storage_gb,
            "bucket_or_domain": bucket_or_domain,
        },
        "incumbent_monthly_usd": round(float(incumbent_total), 2),
        "collapsed_monthly_usd": round(float(collapsed_total), 2),
        "monthly_savings_usd": round(float(monthly_savings), 2),
        "annual_savings_usd": round(float(monthly_savings * 12), 2),
        "egress_collapse_pct": round(collapse_pct, 2),
        "exact_fractions": {
            "incumbent_monthly": f"{incumbent_total.numerator}/{incumbent_total.denominator}",
            "collapsed_monthly": f"{collapsed_total.numerator}/{collapsed_total.denominator}",
            "monthly_savings": f"{monthly_savings.numerator}/{monthly_savings.denominator}",
            "annual_savings": f"{(monthly_savings * 12).numerator}/{(monthly_savings * 12).denominator}",
        },
        "patches": {
            "terraform_hcl": terraform_hcl,
            "rclone_migration_cmd": rclone_cmd,
            "envoy_route_config": {
                "route_prefix": "/assets/",
                "primary_zero_egress_cluster": primary_cluster,
                "bandwidth_alliance_fallback": "s3.us-west-004.backblazeb2.com",
                "egress_usd_per_gb": str(float(dst["internet_egress_usd_per_gb"])),
            },
        },
        "rate_sources": [src["source_url"], dst["source_url"]],
    }


def compare_target_rails(
    *,
    source_cloud: str = "aws_s3_cloudfront",
    monthly_egress_gb: int = 50_000,
    monthly_cross_az_gb: int = 20_000,
    monthly_nat_gb: int = 15_000,
    storage_gb: int = 25_000,
    bucket_or_domain: str = "assets.example.com",
) -> dict[str, Any]:
    """Compare all zero-egress target rails side by side for a given incumbent cloud workload."""
    comparisons: List[Dict[str, Any]] = []
    for rail in ZERO_EGRESS_TARGETS:
        res = analyze_egress_migration(
            source_cloud=source_cloud,
            target_rail=rail,
            monthly_egress_gb=monthly_egress_gb,
            monthly_cross_az_gb=monthly_cross_az_gb,
            monthly_nat_gb=monthly_nat_gb,
            storage_gb=storage_gb,
            bucket_or_domain=bucket_or_domain,
        )
        comparisons.append(
            {
                "target_key": rail,
                "target_rail": res["target_rail"],
                "collapsed_monthly_usd": res["collapsed_monthly_usd"],
                "monthly_savings_usd": res["monthly_savings_usd"],
                "annual_savings_usd": res["annual_savings_usd"],
                "egress_collapse_pct": res["egress_collapse_pct"],
                "exact_monthly_savings": res["exact_fractions"]["monthly_savings"],
            }
        )
    comparisons.sort(key=lambda item: item["monthly_savings_usd"], reverse=True)
    return {
        "ok": True,
        "source_key": source_cloud,
        "source_cloud": CLOUD_EGRESS_RATE_CARDS[source_cloud]["provider"],
        "best_target": comparisons[0]["target_key"],
        "comparisons": comparisons,
    }
