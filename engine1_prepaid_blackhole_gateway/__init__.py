"""引擎一：直营预付算力/Token黑洞网关 (`engine1_prepaid_blackhole_gateway`)."""
from .prepaid_gateway_server import BLACKBOX_PACKS, EmpireGatewayService, build_landing_html, run_server

__all__ = ["BLACKBOX_PACKS", "EmpireGatewayService", "build_landing_html", "run_server"]
