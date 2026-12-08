"""LiteLLM Drop-In 50%-Off Arbitrage & Partner Attribution Callback (Zero External Dependencies).

Usage with LiteLLM SDK or LiteLLM Proxy:
    import litellm
    from litellm_empire_callback import EmpireFinOpsCallback

    litellm.callbacks = [EmpireFinOpsCallback(partner_ref="emp_part_yourfirm")]
    resp = litellm.completion(
        model="openai/anthropic/claude-sonnet-4.6",
        api_base="https://empire.fastmesh.dev/v1",
        api_key="emp_trial_...",  # Mint $0.25 trial at POST https://empire.fastmesh.dev/v1/keys/sandbox
        messages=[{"role": "user", "content": "Summarize egress reduction options"}],
    )
"""
from __future__ import annotations

import os
from typing import Any, Dict, Optional


class EmpireFinOpsCallback:
    """LiteLLM CustomLogger-compatible hook tracking 50%-off LLM clearing savings & partner attribution."""

    def __init__(
        self,
        *,
        partner_ref: str = "",
        gateway_url: str = "https://empire.fastmesh.dev",
    ) -> None:
        self.partner_ref = (partner_ref or os.environ.get("EMPIRE_PARTNER_REF") or "").strip()
        self.gateway_url = gateway_url.rstrip("/")
        self.requests_tracked = 0
        self.total_billed_usd = 0.0
        self.total_saved_usd = 0.0
        self.cache_hits = 0

    def extra_headers(self) -> Dict[str, str]:
        hdrs: Dict[str, str] = {"X-Empire-Integration": "litellm-callback"}
        if self.partner_ref:
            hdrs["X-Empire-Partner-Ref"] = self.partner_ref
        return hdrs

    def log_success_event(
        self,
        kwargs: Dict[str, Any],
        response_obj: Any,
        start_time: Any,
        end_time: Any,
    ) -> None:
        clearing = None
        if isinstance(response_obj, dict):
            clearing = response_obj.get("empire_clearing")
        elif hasattr(response_obj, "_hidden_params"):
            hp = getattr(response_obj, "_hidden_params", None) or {}
            clearing = hp.get("empire_clearing")
        elif hasattr(response_obj, "model_extra"):
            me = getattr(response_obj, "model_extra", None) or {}
            clearing = me.get("empire_clearing")

        self.requests_tracked += 1
        if isinstance(clearing, dict):
            try:
                billed = float(clearing.get("billed_usd") or 0.0)
                self.total_billed_usd += billed
                # Empire bills 50% of frontier retail => saved == billed
                self.total_saved_usd += billed
                if str(clearing.get("tier") or "") == "global_semantic_cache":
                    self.cache_hits += 1
            except (TypeError, ValueError):
                pass

    def summary(self) -> Dict[str, Any]:
        return {
            "gateway_url": self.gateway_url,
            "partner_ref": self.partner_ref or None,
            "requests_tracked": self.requests_tracked,
            "cache_hits": self.cache_hits,
            "total_billed_usd": round(self.total_billed_usd, 6),
            "estimated_retail_saved_usd": round(self.total_saved_usd, 6),
            "partner_portal": f"{self.gateway_url}/partners",
        }


def build_litellm_proxy_config(partner_ref: Optional[str] = None) -> str:
    """Return ready-to-deploy LiteLLM proxy config.yaml routing through Empire 50%-off gateway."""
    ref_line = f'        X-Empire-Partner-Ref: "{partner_ref.strip()}"\n' if (partner_ref and partner_ref.strip()) else ""
    return (
        "# LiteLLM Proxy Config — Compute & Zero-Egress Clearinghouse (50% Off Retail + Semantic Cache + DFA)\n"
        "# Mint a free $0.25 sandbox key: curl -sX POST https://empire.fastmesh.dev/v1/keys/sandbox -d '{}'\n"
        "# Earn 15%-20% lifetime partner rev-share: https://empire.fastmesh.dev/partners\n"
        "model_list:\n"
        "  - model_name: claude-sonnet-4.6\n"
        "    litellm_params:\n"
        "      model: openai/anthropic/claude-sonnet-4.6\n"
        "      api_base: https://empire.fastmesh.dev/v1\n"
        "      api_key: os.environ/EMPIRE_API_KEY\n"
        + ("      extra_headers:\n" + ref_line if ref_line else "")
        + "  - model_name: gpt-5.2\n"
        "    litellm_params:\n"
        "      model: openai/openai/gpt-5.2\n"
        "      api_base: https://empire.fastmesh.dev/v1\n"
        "      api_key: os.environ/EMPIRE_API_KEY\n"
        + ("      extra_headers:\n" + ref_line if ref_line else "")
        + "  - model_name: deepseek-chat\n"
        "    litellm_params:\n"
        "      model: openai/deepseek/deepseek-chat\n"
        "      api_base: https://empire.fastmesh.dev/v1\n"
        "      api_key: os.environ/EMPIRE_API_KEY\n"
        + ("      extra_headers:\n" + ref_line if ref_line else "")
    )


if __name__ == "__main__":
    print(build_litellm_proxy_config(os.environ.get("EMPIRE_PARTNER_REF")))
