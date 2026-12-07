"""引擎五：单笔 $5万–$50万 大肥羊——AWS/GCP 出网费物理屠刀 + SLA 宕机赔款 40% 纯分账 (`engine5_egress_sla_whale_hunter`)."""
from .sla_refund_claim_builder import build_sla_refund_claim
from .whale_contingency_closer import prepare_whale_contingency_packet
from .whale_egress_scanner import discover_public_whale_candidates, fingerprint_domain_egress, scan_whale_domains

__all__ = [
    "build_sla_refund_claim",
    "discover_public_whale_candidates",
    "fingerprint_domain_egress",
    "prepare_whale_contingency_packet",
    "scan_whale_domains",
]
