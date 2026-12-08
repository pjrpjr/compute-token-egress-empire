"""Zero-dependency CLI & MCP package for cloud egress collapse, SLA verification, and x402 Bazaar MCP relay."""
from __future__ import annotations

__version__ = "2.1.0"

from .bazaar_client import LIVE_X402_MCP_ENDPOINTS, call_bazaar_mcp, list_bazaar_endpoints
from .egress import CLOUD_EGRESS_RATE_CARDS, analyze_egress_migration, compare_target_rails
from .sla import SLA_CREDIT_TIERS, verify_sla_credit

__all__ = [
    "__version__",
    "CLOUD_EGRESS_RATE_CARDS",
    "LIVE_X402_MCP_ENDPOINTS",
    "SLA_CREDIT_TIERS",
    "analyze_egress_migration",
    "compare_target_rails",
    "verify_sla_credit",
    "list_bazaar_endpoints",
    "call_bazaar_mcp",
]
