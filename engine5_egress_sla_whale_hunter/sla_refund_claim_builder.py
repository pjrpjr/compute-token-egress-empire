"""Engine 5B: RFC-3161 Sealed AWS/GCP/Azure SLA Outage Refund Claim Dossier + R2 Migration Pack."""
from __future__ import annotations

import base64
from fractions import Fraction
from typing import Any, Dict, List, Mapping, Optional, Sequence

from core_cost_crusher.cost_collapse_engine import ZeroEgressHypergraphSolver
from core_cost_crusher.net_guard import canonical_json_bytes, rfc3161_timestamp_sha256, sha256_hex, utc_now

# Published AWS/GCP/Azure SLA availability credit tiers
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
    "azure_blob": (
        (Fraction(99, 100), 10),
        (Fraction(95, 100), 25),
        (Fraction(0, 1), 100),
    ),
}


def verify_rfc3161_receipt_structure(tsa_receipt: Mapping[str, Any], expected_digest_sha256: str = "") -> bool:
    """Verify non-null live RFC-3161 DER timestamp receipt structure and SHA-256 digest binding."""
    if not isinstance(tsa_receipt, Mapping) or not bool(tsa_receipt.get("ok")):
        return False
    b64 = str(tsa_receipt.get("tsr_b64") or "").strip()
    if len(b64) < 64:
        return False
    try:
        der = base64.b64decode(b64, validate=True)
    except Exception:
        return False
    if len(der) < 64 or der[0] != 0x30:
        return False
    if str(tsa_receipt.get("tsr_sha256") or "").lower() != sha256_hex(der).lower():
        return False
    if expected_digest_sha256 and str(tsa_receipt.get("digest_sha256") or "").lower() != expected_digest_sha256.lower():
        return False
    return True


def _compute_sla_availability_and_credit(cloud_provider: str, outage_minutes: float) -> tuple[Fraction, int]:
    # Monthly availability % over 30d (43,200 min)
    clamped_mins = max(0, min(43200, int(round(outage_minutes))))
    avail_pct = max(Fraction(0, 1), Fraction(43200 - clamped_mins, 43200) * 100)
    credit_pct = 0
    if avail_pct < Fraction(999, 10):
        if avail_pct < Fraction(95, 1):
            credit_pct = 50 if "gcp" in cloud_provider else 100
        elif avail_pct < Fraction(99, 1):
            credit_pct = 25
        else:
            credit_pct = 10
    return avail_pct, credit_pct


def extract_live_incident_windows_for_cloud(
    outage_sweep: Mapping[str, Any],
    cloud_provider: str,
) -> List[Dict[str, Any]]:
    """Extract real detected outage windows matching a whale's detected cloud provider from Engine 3 sweep."""
    cp = (cloud_provider or "").lower()
    if "aws" in cp:
        target_prov = "aws"
    elif "gcp" in cp or "google" in cp:
        target_prov = "gcp"
    elif "azure" in cp:
        target_prov = "azure"
    elif "cloudflare" in cp:
        target_prov = "cloudflare"
    else:
        target_prov = cp

    matched: List[Dict[str, Any]] = []
    for inc in outage_sweep.get("detected_incident_windows") or []:
        if not isinstance(inc, dict):
            continue
        if str(inc.get("provider") or "").lower() == target_prov:
            matched.append(inc)
    # Sort active incidents first, then longest verified outage duration
    matched.sort(
        key=lambda x: (
            0 if x.get("status") == "active" else 1,
            -float(x.get("duration_minutes") or 0.0),
        )
    )
    return matched


def build_sla_refund_claim(
    *,
    customer_domain: str,
    cloud_provider: str = "aws_s3_ec2",
    monthly_cloud_bill_usd: Optional[int] = None,
    outage_minutes: float,
    outage_windows_utc: Sequence[str] = (),
    request_ids: Sequence[str] = (),
    incident_refs: Sequence[Mapping[str, Any]] = (),
    contingency_fee_bps: int = 4000,  # 40% zero-upfront contingency on recovered SLA credits
    monthly_egress_gb: Optional[int] = 100_000,
    include_live_tsa: bool = True,
) -> dict[str, Any]:
    """Assemble RFC-3161 timestamped SLA outage claim + V5-083 zero-egress migration dossier."""
    if outage_minutes <= 0:
        raise ValueError("outage_minutes must be positive")
    if monthly_cloud_bill_usd is not None and monthly_cloud_bill_usd <= 0:
        raise ValueError("monthly_cloud_bill_usd must be positive when supplied")
    if not (2500 <= contingency_fee_bps <= 5000):
        raise ValueError("contingency_fee_bps must lie in [2500, 5000]")

    avail_pct, credit_pct = _compute_sla_availability_and_credit(cloud_provider, outage_minutes)

    claim_amount_usd: Optional[float] = None
    contingency_fee_usd: Optional[float] = None
    if monthly_cloud_bill_usd is not None:
        bill = Fraction(monthly_cloud_bill_usd, 1)
        claim_frac = bill * Fraction(credit_pct, 100)
        fee_frac = claim_frac * Fraction(contingency_fee_bps, 10000)
        claim_amount_usd = round(float(claim_frac), 2)
        contingency_fee_usd = round(float(fee_frac), 2)

    egress_src = "gcp_gcs" if "gcp" in cloud_provider else ("azure_blob" if "azure" in cloud_provider else "aws_s3_cloudfront")
    egress_pack: Optional[Dict[str, Any]] = None
    annual_egress_fee_frac = Fraction(0, 1)
    if monthly_egress_gb is not None and monthly_egress_gb > 0:
        egress_pack = ZeroEgressHypergraphSolver().analyze_stack(
            source_cloud=egress_src,
            target_rail="cloudflare_r2",
            monthly_egress_gb=monthly_egress_gb,
            bucket_or_domain=customer_domain,
        )
        annual_egress_fee_frac = Fraction(str(round(egress_pack["annual_savings_usd"], 2))) * Fraction(contingency_fee_bps, 10000)

    evidence_core = {
        "customer_domain": customer_domain,
        "cloud_provider": cloud_provider,
        "monthly_cloud_bill_usd": monthly_cloud_bill_usd,
        "outage_minutes": round(float(outage_minutes), 2),
        "availability_pct": round(float(avail_pct), 4),
        "sla_credit_pct": credit_pct,
        "claim_amount_usd": claim_amount_usd,
        "contingency_fee_usd": contingency_fee_usd,
        "outage_windows_utc": list(outage_windows_utc),
        "incident_refs": [dict(r) for r in incident_refs],
        "request_ids": list(request_ids),
        "created_at_utc": utc_now(),
    }
    digest = sha256_hex(canonical_json_bytes(evidence_core))
    tsa_receipt = rfc3161_timestamp_sha256(digest) if include_live_tsa else {"ok": False, "skipped": True}
    tsa_verified = verify_rfc3161_receipt_structure(tsa_receipt, expected_digest_sha256=digest)
    tsa_receipt["tsa_verified"] = tsa_verified

    total_upside: Optional[float] = None
    if contingency_fee_usd is not None:
        total_upside = round(float(Fraction(str(contingency_fee_usd)) + annual_egress_fee_frac), 2)

    return {
        "ok": True,
        "dossier": evidence_core,
        "evidence_sha256": digest,
        "tsa_verified": tsa_verified,
        "tsa_receipt": tsa_receipt,
        "egress_knife_migration": egress_pack,
        "total_whale_contingency_upside_usd": total_upside,
    }


def build_sla_claim_from_live_incidents(
    *,
    customer_domain: str,
    detected_cloud: str,
    outage_sweep: Mapping[str, Any],
    monthly_cloud_bill_usd: Optional[int] = None,
    monthly_egress_gb: Optional[int] = None,
    contingency_fee_bps: int = 4000,
    include_live_tsa: bool = True,
) -> dict[str, Any]:
    """Wire live Engine 3 detected cloud incident windows directly into an RFC-3161 sealed SLA witness."""
    incidents = extract_live_incident_windows_for_cloud(outage_sweep, detected_cloud)
    if not incidents:
        return {
            "ok": False,
            "customer_domain": customer_domain,
            "detected_cloud": detected_cloud,
            "error": "no_live_cloud_incidents_detected_for_provider",
            "tsa_verified": False,
        }

    # Prefer incidents with non-zero measured duration; sum distinct windows capped at 30d (43,200 min)
    windows: List[str] = []
    refs: List[Dict[str, Any]] = []
    total_mins = 0.0
    for inc in incidents[:4]:
        w_iso = str(inc.get("window_iso") or "").strip()
        dur = inc.get("duration_minutes")
        if w_iso and w_iso not in windows:
            windows.append(w_iso)
        if isinstance(dur, (int, float)) and dur > 0:
            total_mins += float(dur)
        refs.append(
            {
                "incident_id": inc.get("incident_id", ""),
                "title": inc.get("title", ""),
                "service_or_region": inc.get("service_or_region", ""),
                "status": inc.get("status", ""),
                "duration_minutes": dur,
                "source_url": inc.get("source_url", ""),
                "evidence_sha256": inc.get("evidence_sha256", ""),
            }
        )

    if total_mins <= 0.0:
        return {
            "ok": False,
            "customer_domain": customer_domain,
            "detected_cloud": detected_cloud,
            "error": "live_incidents_missing_positive_duration_minutes",
            "incident_refs": refs,
            "tsa_verified": False,
        }

    sla_provider = "gcp_compute_gcs" if "gcp" in detected_cloud else ("azure_blob" if "azure" in detected_cloud else "aws_s3_ec2")
    return build_sla_refund_claim(
        customer_domain=customer_domain,
        cloud_provider=sla_provider,
        monthly_cloud_bill_usd=monthly_cloud_bill_usd,
        outage_minutes=min(43200.0, round(total_mins, 2)),
        outage_windows_utc=windows,
        incident_refs=refs,
        contingency_fee_bps=contingency_fee_bps,
        monthly_egress_gb=monthly_egress_gb,
        include_live_tsa=include_live_tsa,
    )


def attach_live_sla_witness_to_dossier(
    dossier: Mapping[str, Any],
    *,
    outage_sweep: Mapping[str, Any],
    include_live_tsa: bool = True,
) -> dict[str, Any]:
    """Attach a live RFC-3161 SLA witness (when matching cloud incidents exist) onto a whale audit dossier."""
    updated = dict(dossier)
    domain = str(updated.get("domain") or "").strip().lower()
    detected_cloud = str(updated.get("detected_cloud") or "")
    claim = build_sla_claim_from_live_incidents(
        customer_domain=domain,
        detected_cloud=detected_cloud,
        outage_sweep=outage_sweep,
        monthly_cloud_bill_usd=None,
        monthly_egress_gb=None,
        include_live_tsa=include_live_tsa,
    )
    if claim.get("ok"):
        d_core = claim.get("dossier") if isinstance(claim.get("dossier"), Mapping) else {}
        tsa = claim.get("tsa_receipt") if isinstance(claim.get("tsa_receipt"), Mapping) else {}
        updated["sla_witness"] = {
            "ok": True,
            "cloud_provider": d_core.get("cloud_provider"),
            "outage_minutes": d_core.get("outage_minutes"),
            "availability_pct": d_core.get("availability_pct"),
            "sla_credit_pct": d_core.get("sla_credit_pct"),
            "outage_windows_utc": list(d_core.get("outage_windows_utc") or []),
            "incident_refs": list(d_core.get("incident_refs") or []),
            "evidence_sha256": str(claim.get("evidence_sha256") or ""),
            "tsa_verified": bool(claim.get("tsa_verified")),
            "tsa_provider": str(tsa.get("provider") or ""),
            "tsr_sha256": str(tsa.get("tsr_sha256") or ""),
            "issued_at_utc": str(tsa.get("issued_at_utc") or ""),
        }
        updated.pop("dossier_sha256", None)
        updated["dossier_sha256"] = sha256_hex(canonical_json_bytes(updated))
    return updated
