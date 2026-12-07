"""Engine 5B: RFC-3161 Sealed AWS/GCP/Azure SLA Outage Refund Claim Dossier + R2 Migration Pack."""
from __future__ import annotations

from fractions import Fraction
from typing import Any, Dict, Sequence

from core_cost_crusher.cost_collapse_engine import ZeroEgressHypergraphSolver
from core_cost_crusher.net_guard import canonical_json_bytes, rfc3161_timestamp_sha256, sha256_hex, utc_now

# Published AWS/GCP SLA availability credit tiers
SLA_CREDIT_TIERS = {
    "aws_s3_ec2": (
        (Fraction(99, 100), 10),   # <99.9% -> 10%
        (Fraction(95, 100), 25),   # <99.0% -> 25%
        (Fraction(0, 1), 100),     # <95.0% -> 100%
    ),
    "gcp_compute_gcs": (
        (Fraction(99, 100), 10),
        (Fraction(95, 100), 25),
        (Fraction(0, 1), 50),
    ),
}


def build_sla_refund_claim(
    *,
    customer_domain: str,
    cloud_provider: str = "aws_s3_ec2",
    monthly_cloud_bill_usd: int,
    outage_minutes: float,
    outage_windows_utc: Sequence[str] = (),
    request_ids: Sequence[str] = (),
    contingency_fee_bps: int = 4000,  # 40% zero-upfront contingency on recovered SLA credits
    monthly_egress_gb: int = 100_000,
    include_live_tsa: bool = True,
) -> dict[str, Any]:
    """Assemble RFC-3161 timestamped SLA outage claim + V5-083 zero-egress migration dossier."""
    if monthly_cloud_bill_usd <= 0 or outage_minutes <= 0:
        raise ValueError("monthly_cloud_bill_usd and outage_minutes must be positive")
    if not (2500 <= contingency_fee_bps <= 5000):
        raise ValueError("contingency_fee_bps must lie in [2500, 5000]")

    # Monthly availability % over 30d (43,200 min)
    avail_pct = max(Fraction(0, 1), Fraction(43200 - int(round(outage_minutes)), 43200) * 100)
    credit_pct = 0
    if avail_pct < Fraction(999, 10):
        if avail_pct < Fraction(95, 1):
            credit_pct = 100 if "aws" in cloud_provider else 50
        elif avail_pct < Fraction(99, 1):
            credit_pct = 25
        else:
            credit_pct = 10

    bill = Fraction(monthly_cloud_bill_usd, 1)
    claim_amount = bill * Fraction(credit_pct, 100)
    contingency_fee = claim_amount * Fraction(contingency_fee_bps, 10000)

    egress_src = "gcp_gcs" if "gcp" in cloud_provider else "aws_s3_cloudfront"
    egress_pack = ZeroEgressHypergraphSolver().analyze_stack(
        source_cloud=egress_src,
        target_rail="cloudflare_r2",
        monthly_egress_gb=monthly_egress_gb,
        bucket_or_domain=customer_domain,
    )
    annual_egress_fee = Fraction(str(round(egress_pack["annual_savings_usd"], 2))) * Fraction(contingency_fee_bps, 10000)

    evidence_core = {
        "customer_domain": customer_domain,
        "cloud_provider": cloud_provider,
        "monthly_cloud_bill_usd": monthly_cloud_bill_usd,
        "outage_minutes": outage_minutes,
        "availability_pct": round(float(avail_pct), 4),
        "sla_credit_pct": credit_pct,
        "claim_amount_usd": round(float(claim_amount), 2),
        "contingency_fee_usd": round(float(contingency_fee), 2),
        "outage_windows_utc": list(outage_windows_utc),
        "request_ids": list(request_ids),
        "created_at_utc": utc_now(),
    }
    digest = sha256_hex(canonical_json_bytes(evidence_core))
    tsa_receipt = rfc3161_timestamp_sha256(digest) if include_live_tsa else {"ok": False, "skipped": True}

    return {
        "ok": True,
        "dossier": evidence_core,
        "evidence_sha256": digest,
        "tsa_receipt": tsa_receipt,
        "egress_knife_migration": egress_pack,
        "total_whale_contingency_upside_usd": round(float(contingency_fee + annual_egress_fee), 2),
    }
