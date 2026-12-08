"""引擎五：单笔 $5万–$50万 大肥羊——AWS/GCP 出网费物理屠刀 + SLA 宕机赔款 40% 纯分账 (`engine5_egress_sla_whale_hunter`)."""
from .sla_refund_claim_builder import (
    attach_live_sla_witness_to_dossier,
    build_sla_claim_from_live_incidents,
    build_sla_refund_claim,
    extract_live_incident_windows_for_cloud,
    verify_rfc3161_receipt_structure,
)
from .whale_contingency_closer import (
    audit_agentmail_inbox,
    dispatch_live_outreach_email,
    is_verified_corporate_email,
    prepare_whale_contingency_packet,
    verify_domain_mx_spf,
)
from .whale_egress_scanner import (
    build_whale_audit_dossier,
    discover_public_whale_candidates,
    fingerprint_domain_egress,
    load_live_tranco_ranks,
    scan_whale_domains,
    write_whale_audit_dossiers,
)

__all__ = [
    "attach_live_sla_witness_to_dossier",
    "audit_agentmail_inbox",
    "build_sla_claim_from_live_incidents",
    "build_sla_refund_claim",
    "build_whale_audit_dossier",
    "discover_public_whale_candidates",
    "dispatch_live_outreach_email",
    "extract_live_incident_windows_for_cloud",
    "fingerprint_domain_egress",
    "is_verified_corporate_email",
    "load_live_tranco_ranks",
    "prepare_whale_contingency_packet",
    "scan_whale_domains",
    "verify_domain_mx_spf",
    "verify_rfc3161_receipt_structure",
    "write_whale_audit_dossiers",
]
