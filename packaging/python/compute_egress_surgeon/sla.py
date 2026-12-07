"""Published AWS/GCP/Azure SLA credit tier verifier + optional live RFC-3161 TSA timestamping."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, Sequence, Tuple

# Published cloud SLA credit tiers over a 30-day billing cycle (43,200 minutes)
SLA_CREDIT_TIERS: Dict[str, Dict[str, Any]] = {
    "aws_s3_ec2": {
        "provider": "AWS S3 / EC2",
        "source_url": "https://aws.amazon.com/s3/sla/",
        "tiers": (
            {"below_pct": Fraction(95, 1), "credit_pct": 100},
            {"below_pct": Fraction(99, 1), "credit_pct": 25},
            {"below_pct": Fraction(999, 10), "credit_pct": 10},
        ),
    },
    "gcp_compute_gcs": {
        "provider": "Google Cloud Storage / Compute Engine",
        "source_url": "https://cloud.google.com/storage/sla",
        "tiers": (
            {"below_pct": Fraction(95, 1), "credit_pct": 50},
            {"below_pct": Fraction(99, 1), "credit_pct": 25},
            {"below_pct": Fraction(999, 10), "credit_pct": 10},
        ),
    },
    "azure_storage_vm": {
        "provider": "Microsoft Azure Storage / Virtual Machines",
        "source_url": "https://www.microsoft.com/licensing/docs/view/Service-Level-Agreements-SLA-for-Online-Services",
        "tiers": (
            {"below_pct": Fraction(95, 1), "credit_pct": 100},
            {"below_pct": Fraction(99, 1), "credit_pct": 25},
            {"below_pct": Fraction(999, 10), "credit_pct": 10},
        ),
    },
}

_TSA_ENDPOINTS: Tuple[Tuple[str, str], ...] = (
    ("digicert", "https://timestamp.digicert.com"),
    ("sectigo", "https://timestamp.sectigo.com"),
    ("freetsa", "https://freetsa.org/tsr"),
)


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _build_rfc3161_tsq(digest_hex: str) -> bytes:
    clean = digest_hex.strip().lower()
    if len(clean) != 64:
        raise ValueError("digest_hex must be 64 hex chars")
    with tempfile.NamedTemporaryFile(suffix=".tsq", delete=False) as tf:
        tsq_path = Path(tf.name)
    try:
        proc = subprocess.run(
            ["openssl", "ts", "-query", "-digest", clean, "-sha256", "-cert", "-out", str(tsq_path)],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and tsq_path.is_file() and tsq_path.stat().st_size > 16:
            return tsq_path.read_bytes()
    except OSError:
        pass
    finally:
        tsq_path.unlink(missing_ok=True)
    digest_bytes = bytes.fromhex(clean)
    alg_id = bytes.fromhex("300d06096086480165030402010500")
    msg_imprint = b"\x30" + bytes([len(alg_id) + 2 + len(digest_bytes)]) + alg_id + b"\x04\x20" + digest_bytes
    body = b"\x02\x01\x01" + msg_imprint + b"\x01\x01\xff"
    return b"\x30" + bytes([len(body)]) + body


def request_rfc3161_timestamp(
    digest_hex: str,
    *,
    timeout: float = 6.0,
    endpoints: Sequence[Tuple[str, str]] = _TSA_ENDPOINTS,
) -> dict[str, Any]:
    """Request live RFC-3161 DER timestamp response across DigiCert / Sectigo / FreeTSA."""
    tsq = _build_rfc3161_tsq(digest_hex)
    tsq_sha = _sha256_hex(tsq)
    errors: list[str] = []
    ctx = ssl.create_default_context()
    for name, url in endpoints:
        req = urllib.request.Request(
            url,
            data=tsq,
            headers={
                "Content-Type": "application/timestamp-query",
                "User-Agent": "compute-egress-surgeon/1.0.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                status = int(getattr(resp, "status", 200))
                raw = resp.read(262_144)
                if status == 200 and len(raw) >= 64 and raw[0] == 0x30:
                    return {
                        "ok": True,
                        "provider": name,
                        "endpoint": url,
                        "digest_sha256": digest_hex,
                        "tsq_sha256": tsq_sha,
                        "tsr_sha256": _sha256_hex(raw),
                        "tsr_b64": base64.b64encode(raw).decode("ascii"),
                        "issued_at_utc": _utc_now(),
                    }
                errors.append(f"{name}:http_{status}")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            errors.append(f"{name}:{exc}")
    return {
        "ok": False,
        "provider": "none",
        "digest_sha256": digest_hex,
        "tsq_sha256": tsq_sha,
        "errors": errors,
        "issued_at_utc": _utc_now(),
    }


def verify_sla_credit(
    *,
    cloud_provider: str = "aws_s3_ec2",
    monthly_cloud_bill_usd: int,
    outage_minutes: float,
    customer_domain: str = "assets.example.com",
    outage_windows_utc: Sequence[str] = (),
    include_live_tsa: bool = False,
) -> dict[str, Any]:
    """Verify exact 30-day cloud SLA availability credit tier and optionally stamp with RFC-3161."""
    if cloud_provider not in SLA_CREDIT_TIERS:
        raise ValueError(f"Unsupported cloud_provider: {cloud_provider}")
    if monthly_cloud_bill_usd <= 0 or outage_minutes <= 0:
        raise ValueError("monthly_cloud_bill_usd and outage_minutes must be > 0")

    spec = SLA_CREDIT_TIERS[cloud_provider]
    avail_pct = max(Fraction(0, 1), Fraction(43_200 - int(round(outage_minutes)), 43_200) * 100)
    credit_pct = 0
    for tier in spec["tiers"]:
        if avail_pct < tier["below_pct"]:
            credit_pct = int(tier["credit_pct"])
            break

    bill = Fraction(monthly_cloud_bill_usd, 1)
    claim_amount = bill * Fraction(credit_pct, 100)
    dossier = {
        "customer_domain": customer_domain,
        "cloud_provider": cloud_provider,
        "provider_name": spec["provider"],
        "monthly_cloud_bill_usd": monthly_cloud_bill_usd,
        "outage_minutes": outage_minutes,
        "availability_pct": round(float(avail_pct), 4),
        "exact_availability_pct": f"{avail_pct.numerator}/{avail_pct.denominator}",
        "sla_credit_pct": credit_pct,
        "claim_amount_usd": round(float(claim_amount), 2),
        "exact_claim_amount_usd": f"{claim_amount.numerator}/{claim_amount.denominator}",
        "outage_windows_utc": list(outage_windows_utc),
        "sla_source_url": spec["source_url"],
        "created_at_utc": _utc_now(),
    }
    digest = _sha256_hex(_canonical_json_bytes(dossier))
    result: dict[str, Any] = {
        "ok": True,
        "dossier": dossier,
        "evidence_sha256": digest,
    }
    if include_live_tsa:
        result["tsa_receipt"] = request_rfc3161_timestamp(digest)
    return result
