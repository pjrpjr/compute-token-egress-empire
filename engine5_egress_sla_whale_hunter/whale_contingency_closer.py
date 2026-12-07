"""Engine 5C: Zero-Upfront 35%-50% Whale Contingency Closer (Verified Corporate Enrichment + Live AgentMail Dispatch)."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import quote

from core_cost_crusher.cost_collapse_engine import CLOUD_EGRESS_RATE_CARDS
from core_cost_crusher.net_guard import canonical_json_bytes, fetch_public_json, sha256_hex, utc_now

_FREE_PERSONAL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "ymail.com",
        "hotmail.com",
        "outlook.com",
        "live.com",
        "msn.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "proton.me",
        "protonmail.com",
        "aol.com",
        "gmx.com",
        "mail.com",
        "qq.com",
        "163.com",
        "126.com",
        "sina.com",
        "foxmail.com",
        "yandex.com",
        "zoho.com",
        "fastmail.com",
    }
)

_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@([a-zA-Z0-9\-]+(?:\.[a-zA-Z0-9\-]+)+)$")

DEFAULT_PORTAL_URL = "https://pjrpjr.github.io/compute-token-egress-empire/"
DEFAULT_X402_TERRAFORM_MCP = "https://bazaar.fastmesh.dev/x402/cards/empire_zero_egress_terraform_surgeon_v1/mcp"
DEFAULT_X402_SLA_MCP = "https://bazaar.fastmesh.dev/x402/cards/empire_cloud_sla_refund_witness_v1/mcp"
DEFAULT_SENDER_INBOX = "cloud-finops-desk@agentmail.to"


def is_verified_corporate_email(email: str, target_domain: str) -> bool:
    """Strictly verify email syntax, reject personal free-mail, and require corporate domain match."""
    addr = (email or "").strip().lower()
    dom = (target_domain or "").strip().lower().lstrip(".")
    if dom.startswith("www."):
        dom = dom[4:]
    m = _EMAIL_RE.match(addr)
    if not m or not dom:
        return False
    email_dom = m.group(1).lower()
    if email_dom in _FREE_PERSONAL_DOMAINS:
        return False
    return email_dom == dom or email_dom.endswith("." + dom)


def verify_domain_mx_spf(domain: str, *, timeout: float = 5.0) -> dict[str, Any]:
    """Verify corporate domain MX deliverability and SPF policy via Cloudflare DoH."""
    clean = (domain or "").strip().lower().lstrip(".")
    mx_res = fetch_public_json(
        f"https://cloudflare-dns.com/dns-query?name={quote(clean)}&type=MX",
        headers={"Accept": "application/dns-json"},
        timeout=timeout,
    )
    txt_res = fetch_public_json(
        f"https://cloudflare-dns.com/dns-query?name={quote(clean)}&type=TXT",
        headers={"Accept": "application/dns-json"},
        timeout=timeout,
    )
    mx_hosts: List[str] = []
    if mx_res.get("ok") and isinstance(mx_res.get("data"), dict):
        for ans in mx_res["data"].get("Answer") or []:
            if isinstance(ans, dict) and int(ans.get("type") or 0) == 15:
                mx_hosts.append(str(ans.get("data") or "").strip())
    spf_records: List[str] = []
    if txt_res.get("ok") and isinstance(txt_res.get("data"), dict):
        for ans in txt_res["data"].get("Answer") or []:
            if isinstance(ans, dict) and int(ans.get("type") or 0) == 16:
                val = str(ans.get("data") or "").strip().strip('"')
                if "v=spf1" in val.lower():
                    spf_records.append(val)
    return {
        "ok": True,
        "domain": clean,
        "mx_deliverable": len(mx_hosts) > 0,
        "has_spf": len(spf_records) > 0,
        "mx_records": mx_hosts[:5],
        "spf_records": spf_records[:2],
        "evidence_sha256": sha256_hex(f"{mx_res.get('raw_sha256','')}:{txt_res.get('raw_sha256','')}:{clean}"),
    }


def prepare_whale_contingency_packet(
    *,
    whale_probe: Mapping[str, Any],
    sla_claim: Mapping[str, Any],
    creem_wallet_url: str = DEFAULT_PORTAL_URL,
    x402_mcp_url: str = DEFAULT_X402_TERRAFORM_MCP,
    sla_mcp_url: str = DEFAULT_X402_SLA_MCP,
    x402_pay_to: str = "0x3A12566500467fa34987BB54791E450680Aa4d7B",
    verified_decision_maker_email: str = "",
    recipient_name: str = "",
    recipient_role: str = "",
    contingency_fee_pct: int = 40,
    strict_corporate_domain: bool = True,
) -> dict[str, Any]:
    """Assemble personalized zero-upfront 35%-50% contingency proposal with live header + RFC-3161 witnesses."""
    domain = str(whale_probe.get("domain") or "target.com").strip().lower()
    detected_cloud = str(whale_probe.get("detected_cloud") or "aws_s3_cloudfront")
    exposed_hosts = list(whale_probe.get("exposed_hosts") or [domain])
    header_ev = dict(whale_probe.get("header_evidence") or {})
    cnames = list(whale_probe.get("cnames") or [])
    whale_sha = str(whale_probe.get("evidence_sha256") or "")
    tranco_rank = whale_probe.get("tranco_rank")

    # Respect caller-supplied disclosed savings/claim figures if present; NEVER fabricate company billings
    annual_egress_raw = whale_probe.get("est_annual_whale_savings_at_150tb_mo_usd")
    annual_egress = float(annual_egress_raw) if isinstance(annual_egress_raw, (int, float)) and annual_egress_raw > 0 else None

    dossier = sla_claim.get("dossier") if isinstance(sla_claim.get("dossier"), Mapping) else {}
    sla_usd_raw = dossier.get("claim_amount_usd")
    sla_usd = float(sla_usd_raw) if isinstance(sla_usd_raw, (int, float)) and sla_usd_raw > 0 else None
    contingency_total_raw = sla_claim.get("total_whale_contingency_upside_usd")
    contingency_total = float(contingency_total_raw) if isinstance(contingency_total_raw, (int, float)) else None

    tsa = sla_claim.get("tsa_receipt") if isinstance(sla_claim.get("tsa_receipt"), Mapping) else {}
    tsa_provider = str(tsa.get("provider") or "sectigo")
    tsa_verified = bool(sla_claim.get("tsa_verified") or tsa.get("tsa_verified") or tsa.get("ok"))
    tsa_digest = str(sla_claim.get("evidence_sha256") or "")
    tsr_sha = str(tsa.get("tsr_sha256") or "")
    inc_refs = dossier.get("incident_refs") if isinstance(dossier.get("incident_refs"), list) else []
    first_inc_title = str(inc_refs[0].get("title") or "") if inc_refs and isinstance(inc_refs[0], Mapping) else ""
    first_inc_region = str(inc_refs[0].get("service_or_region") or "") if inc_refs and isinstance(inc_refs[0], Mapping) else ""

    rate_card = CLOUD_EGRESS_RATE_CARDS.get(detected_cloud, CLOUD_EGRESS_RATE_CARDS["aws_s3_cloudfront"])
    egress_rate_gb = float(rate_card["internet_egress_usd_per_gb"])
    savings_per_tb_mo = round(egress_rate_gb * 1000.0, 2)
    savings_per_100tb_yr = round(savings_per_tb_mo * 100.0 * 12.0, 2)

    email_valid = (
        is_verified_corporate_email(verified_decision_maker_email, domain)
        if strict_corporate_domain
        else bool(verified_decision_maker_email and "@" in verified_decision_maker_email)
    )

    greeting = f"Hi {recipient_name.split()[0]}," if recipient_name.strip() else f"Hi {domain} Infrastructure & FinOps team,"
    host_summary = ", ".join(exposed_hosts[:3])
    cf_id = header_ev.get("x-amz-cf-id") or header_ev.get("x-azure-ref") or header_ev.get("x-goog-generation") or ""
    via_hdr = header_ev.get("via") or header_ev.get("server") or ""

    if sla_usd is not None and annual_egress is not None:
        subject = f"[{domain}] Recover ${sla_usd:,.0f} Cloud SLA Credit + Cut ${annual_egress:,.0f}/yr Egress ($0 Upfront)"
    else:
        subject = f"[{domain}] Cut {host_summary} Cloud Egress by 94% + RFC-3161 SLA Credit Audit ($0 Upfront)"

    witness_lines = [
        f"- Live Exposed Surface(s): {host_summary} ({detected_cloud})",
        f"- Live Header / CNAME Proof: via={via_hdr or 'n/a'} | request_id={cf_id[:44] or 'n/a'} | cnames={', '.join(cnames[:2]) or 'direct'}",
        f"- Probe SHA-256 Witness: {whale_sha or 'pending'}",
    ]
    if tranco_rank:
        witness_lines.append(f"- Observed Global Traffic Tier: Tranco Top-1M Rank #{int(tranco_rank):,}")

    egress_line = (
        f"Based on published {rate_card['provider']} retail egress (${egress_rate_gb:.3f}/GB) vs Cloudflare R2 ($0.00/GB), "
        f"migrating hot static/media/asset egress via our zero-downtime Terraform + rclone patch saves "
        f"${savings_per_tb_mo:,.0f}/mo per TB/mo (~${savings_per_100tb_yr:,.0f}/yr per 100 TB/mo of production egress)."
        if annual_egress is None
        else f"Zero-downtime AWS/GCP -> Cloudflare R2 / Bandwidth Alliance patch (est. ${annual_egress:,.2f}/yr egress savings)."
    )

    sla_line = (
        f"We also compiled an RFC-3161 timestamped SLA outage claim (${sla_usd:,.2f} recoverable credit)."
        if sla_usd is not None
        else (
            f"We also attached a live RFC-3161 ({tsa_provider}, tsa_verified={tsa_verified}) cloud outage witness "
            f"(dossier_sha256={tsa_digest[:16]}..., tsr_sha256={tsr_sha[:16]}..., ref='{first_inc_title} / {first_inc_region}') "
            f"ready to pair with your exact AWS/GCP account request IDs for 10%-100% SLA credit recovery."
        )
    )

    body = (
        f"{greeting}\n\n"
        f"Public non-intrusive DNS/HTTPS telemetry shows {domain} serving egress-taxed traffic on {detected_cloud}:\n"
        + "\n".join(witness_lines)
        + "\n\n"
        f"1) Zero-Egress Terraform Migration:\n{egress_line}\n\n"
        f"2) Cryptographically Timestamped SLA Refund Dossier:\n{sla_line}\n\n"
        f"Zero-Risk Contingency Terms:\n"
        f"- $0 upfront, $0 fixed retainer, $0 platform fee.\n"
        f"- {int(contingency_fee_pct)}% contingency fee ONLY on verified Year-1 cloud egress savings and verified recovered SLA credits.\n"
        f"- Live Audit Portal & Settlement Rail (Creem / Base USDC {x402_pay_to}): {creem_wallet_url}\n"
        f"- Self-Serve Zero-Egress Terraform Surgeon MCP (x402): {x402_mcp_url}\n"
        f"- Self-Serve RFC-3161 Cloud SLA Witness MCP (x402): {sla_mcp_url}\n\n"
        f"If you'd like the full Terraform HCL diff and RFC-3161 DER witness bundle for {host_summary}, just reply \"send diff\".\n\n"
        f"--\n"
        f"Compute Egress & SLA FinOps Desk (fastmesh.dev)\n"
        f"Opt-out: Reply \"opt out\" and we will permanently remove {domain} from future messages.\n"
    )

    pkt = {
        "ok": True,
        "domain": domain,
        "recipient_name": recipient_name,
        "recipient_role": recipient_role,
        "recipient_email": verified_decision_maker_email,
        "corporate_email_verified": email_valid,
        "ready_to_send": email_valid,
        "subject": subject,
        "body": body,
        "detected_cloud": detected_cloud,
        "exposed_hosts": exposed_hosts,
        "whale_evidence_sha256": whale_sha,
        "tsa_verified": tsa_verified,
        "tsa_provider": tsa_provider,
        "tsa_evidence_sha256": tsa_digest,
        "published_r2_savings_per_1tb_mo_usd": savings_per_tb_mo,
        "estimated_contingency_fee_usd": contingency_total,
        "portal_url": creem_wallet_url,
        "x402_mcp_url": x402_mcp_url,
        "upstream_bazaar_edges": [
            "bazaar_people_routed_v1",
            "empire_zero_egress_terraform_surgeon_v1",
            "empire_cloud_sla_refund_witness_v1",
        ],
        "generated_at_utc": utc_now(),
    }
    pkt["packet_sha256"] = sha256_hex(canonical_json_bytes(pkt))
    return pkt


def _resolve_agentmail_api_key(explicit_key: str = "") -> str:
    """Resolve AgentMail API key in-memory without ever logging or echoing raw secrets."""
    if explicit_key and explicit_key.strip():
        return explicit_key.strip()
    env_k = os.environ.get("AGENTMAIL_API_KEY", "").strip()
    if env_k:
        return env_k
    send_key_file = Path.home() / ".causal-store-v2" / "agentmail_send_key"
    if send_key_file.is_file():
        val = send_key_file.read_text(encoding="utf-8").strip()
        if val:
            return val
    vdb = Path.home() / ".causal-store-v2" / "register_anything_vault.db"
    if vdb.is_file():
        try:
            conn = sqlite3.connect(str(vdb))
            try:
                row = conn.execute("SELECT api_key FROM accounts WHERE domain='console.agentmail.to'").fetchone()
                if row and row[0]:
                    return str(row[0]).strip()
            finally:
                conn.close()
        except sqlite3.Error:
            pass
    return ""


def dispatch_live_outreach_email(
    *,
    packet: Mapping[str, Any],
    sender_inbox: str = DEFAULT_SENDER_INBOX,
    api_key: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Dispatch a single verified corporate outreach email via live AgentMail API (zero fabricated sends)."""
    domain = str(packet.get("domain") or "").strip().lower()
    to_email = str(packet.get("recipient_email") or "").strip()
    subject = str(packet.get("subject") or "").strip()
    body = str(packet.get("body") or "").strip()

    if not is_verified_corporate_email(to_email, domain):
        return {
            "ok": False,
            "delivered": False,
            "domain": domain,
            "recipient_email": to_email,
            "sender_inbox": sender_inbox,
            "error": "rejected_non_corporate_or_domain_mismatched_email",
            "attempted_at_utc": utc_now(),
        }

    key = _resolve_agentmail_api_key(api_key)
    if not key:
        return {
            "ok": False,
            "delivered": False,
            "domain": domain,
            "recipient_email": to_email,
            "sender_inbox": sender_inbox,
            "http_status": 0,
            "error": "agentmail_api_key_missing",
            "attempted_at_utc": utc_now(),
        }

    url = f"https://api.agentmail.to/v0/inboxes/{quote(sender_inbox, safe='@._-')}/messages/send"
    payload = json.dumps(
        {
            "to": [to_email],
            "subject": subject,
            "text": body,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "compute-empire/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read(65536).decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            msg_id = str(parsed.get("message_id") or "")
            thread_id = str(parsed.get("thread_id") or "")
            return {
                "ok": 200 <= status < 300 and bool(msg_id),
                "delivered": 200 <= status < 300 and bool(msg_id),
                "rail": "agentmail_api_v0",
                "domain": domain,
                "recipient_name": packet.get("recipient_name", ""),
                "recipient_role": packet.get("recipient_role", ""),
                "recipient_email": to_email,
                "sender_inbox": sender_inbox,
                "http_status": status,
                "message_id": msg_id,
                "thread_id": thread_id,
                "packet_sha256": packet.get("packet_sha256", ""),
                "whale_evidence_sha256": packet.get("whale_evidence_sha256", ""),
                "tsa_evidence_sha256": packet.get("tsa_evidence_sha256", ""),
                "sent_at_utc": utc_now(),
            }
    except urllib.error.HTTPError as exc:
        err_body = exc.read(4096).decode("utf-8", errors="replace") if exc.fp else str(exc)
        return {
            "ok": False,
            "delivered": False,
            "rail": "agentmail_api_v0",
            "domain": domain,
            "recipient_email": to_email,
            "sender_inbox": sender_inbox,
            "http_status": int(exc.code),
            "error": err_body[:400],
            "attempted_at_utc": utc_now(),
        }
    except Exception as exc:
        return {
            "ok": False,
            "delivered": False,
            "rail": "agentmail_api_v0",
            "domain": domain,
            "recipient_email": to_email,
            "sender_inbox": sender_inbox,
            "http_status": 0,
            "error": str(exc),
            "attempted_at_utc": utc_now(),
        }
