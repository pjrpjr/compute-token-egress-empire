"""Engine 5C: Zero-Upfront 35%-50% Whale Contingency Closer (bazaar_people + cash-mouth wired)."""
from __future__ import annotations

from typing import Any, Dict

from core_cost_crusher.net_guard import canonical_json_bytes, sha256_hex, utc_now


def prepare_whale_contingency_packet(
    *,
    whale_probe: Dict[str, Any],
    sla_claim: Dict[str, Any],
    creem_wallet_url: str = "https://bazaar.fastmesh.dev/wallet",
    x402_pay_to: str = "0x3A12566500467fa34987BB54791E450680Aa4d7B",
    verified_decision_maker_email: str = "",
) -> dict[str, Any]:
    """Assemble verified zero-upfront contingency proposal for CTO/CFO outreach."""
    domain = str(whale_probe.get("domain") or "target.com")
    annual_egress = float(whale_probe.get("est_annual_whale_savings_at_150tb_mo_usd") or 0.0)
    sla_usd = float((sla_claim.get("dossier") or {}).get("claim_amount_usd") or 0.0)
    contingency_total = float(sla_claim.get("total_whale_contingency_upside_usd") or 0.0)

    subject = f"[{domain}] Recover ${sla_usd:,.0f} Cloud SLA Credit + Cut ${annual_egress:,.0f}/yr Egress ($0 Upfront)"
    body = (
        f"Hi Infra / FinOps team at {domain},\n\n"
        f"Public DNS/HTTP telemetry indicates {domain} routes media/data payloads via "
        f"{whale_probe.get('detected_cloud', 'cloud egress')}.\n"
        f"We compiled an RFC-3161 timestamped SLA outage claim (${sla_usd:,.2f} recoverable credit) "
        f"paired with a zero-downtime AWS/GCP -> Cloudflare R2 / Bandwidth Alliance patch "
        f"(est. ${annual_egress:,.2f}/yr egress savings at 150 TB/mo).\n\n"
        f"Terms: $0 upfront, $0 fixed retainer. 40% contingency fee ONLY on verified recovered SLA credits "
        f"and verified Year-1 egress savings (settled via Creem / Base USDC {x402_pay_to}).\n"
        f"Audit & Checkout Rail: {creem_wallet_url}\n"
    )
    pkt = {
        "ok": True,
        "domain": domain,
        "recipient_email": verified_decision_maker_email,
        "ready_to_send": bool(verified_decision_maker_email),
        "subject": subject,
        "body": body,
        "estimated_contingency_fee_usd": contingency_total,
        "upstream_bazaar_edges": [
            "bazaar_people_outcome_v1",
            "cash_mouth_myerson_menu_escrow",
            "verifiable_savings_x402_invoice_molecule",
        ],
        "generated_at_utc": utc_now(),
    }
    pkt["packet_sha256"] = sha256_hex(canonical_json_bytes(pkt))
    return pkt
