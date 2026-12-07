"""Live connector for the 4 Causal Bazaar x402 Streamable HTTP MCP endpoints."""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from typing import Any, Dict, List, Mapping, Optional

LIVE_X402_MCP_ENDPOINTS: Dict[str, Dict[str, Any]] = {
    "empire_zero_egress_terraform_surgeon_v1": {
        "url": "https://bazaar.fastmesh.dev/x402/cards/empire_zero_egress_terraform_surgeon_v1/mcp",
        "price_usdc": "0.2500",
        "summary": "Live DNS/HTTPS egress exposure fingerprint + zero-egress Terraform HCL patch",
    },
    "empire_cloud_sla_refund_witness_v1": {
        "url": "https://bazaar.fastmesh.dev/x402/cards/empire_cloud_sla_refund_witness_v1/mcp",
        "price_usdc": "0.3000",
        "summary": "Live RFC-3161 TSA sealed cloud SLA outage refund dossier",
    },
    "empire_prepaid_compileout_gateway_v1": {
        "url": "https://bazaar.fastmesh.dev/x402/cards/empire_prepaid_compileout_gateway_v1/mcp",
        "price_usdc": "0.1500",
        "summary": "Prepaid V4-01 DFA compile-out & LLM arbitrage clearing planner",
    },
    "empire_compute_warrant_waterfall_v1": {
        "url": "https://bazaar.fastmesh.dev/x402/cards/empire_compute_warrant_waterfall_v1/mcp",
        "price_usdc": "0.2000",
        "summary": "Exact-Fraction compute-for-warrant perpetual waterfall & blind-pod settler",
    },
}

CREEM_WALLET_URL = "https://bazaar.fastmesh.dev/wallet"
PORTAL_URL = "https://pjrpjr.github.io/compute-token-egress-empire/"


def _post_jsonrpc(
    url: str,
    payload: Mapping[str, Any],
    *,
    extra_headers: Optional[Mapping[str, str]] = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    if not url.startswith("https://bazaar.fastmesh.dev/x402/cards/"):
        raise ValueError("Only verified https://bazaar.fastmesh.dev/x402/cards/* endpoints are permitted")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "compute-egress-surgeon/1.0.0",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = int(getattr(resp, "status", 200))
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(524_288).decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except ValueError:
                body = raw
            return {"ok": True, "http_status": status, "headers": resp_headers, "body": body}
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        raw = exc.read(524_288).decode("utf-8", errors="replace") if exc.fp else ""
        try:
            body = json.loads(raw)
        except ValueError:
            body = raw
        return {
            "ok": False,
            "http_status": int(exc.code),
            "payment_required": int(exc.code) == 402,
            "payment_required_header": resp_headers.get("payment-required", ""),
            "wallet_topup_url": CREEM_WALLET_URL,
            "body": body,
        }


def list_bazaar_endpoints(*, probe_live: bool = True, timeout: float = 10.0) -> dict[str, Any]:
    """Return metadata (and optional live JSON-RPC tools/list status) for all 4 x402 MCP endpoints."""
    items: List[Dict[str, Any]] = []
    for card_id, meta in LIVE_X402_MCP_ENDPOINTS.items():
        entry: Dict[str, Any] = {"card_id": card_id, **meta}
        if probe_live:
            try:
                res = _post_jsonrpc(
                    meta["url"],
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                    timeout=timeout,
                )
                entry["live_http_status"] = res["http_status"]
                entry["live_ok"] = res["ok"]
                tools = (res.get("body") or {}).get("result", {}).get("tools", []) if isinstance(res.get("body"), dict) else []
                entry["tools"] = tools
            except Exception as exc:
                entry["live_ok"] = False
                entry["error"] = str(exc)
        items.append(entry)
    return {
        "ok": True,
        "portal_url": PORTAL_URL,
        "wallet_topup_url": CREEM_WALLET_URL,
        "endpoints": items,
    }


def call_bazaar_mcp(
    card_id: str,
    arguments: Mapping[str, Any],
    *,
    payment_signature: str = "",
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Invoke one of the 4 live paid Causal Bazaar x402 MCP tools."""
    if card_id not in LIVE_X402_MCP_ENDPOINTS:
        raise ValueError(f"Unknown card_id '{card_id}'. Valid: {sorted(LIVE_X402_MCP_ENDPOINTS)}")
    url = LIVE_X402_MCP_ENDPOINTS[card_id]["url"]
    extra_headers: Dict[str, str] = {}
    if payment_signature.strip():
        extra_headers["PAYMENT-SIGNATURE"] = payment_signature.strip()
        extra_headers["X-PAYMENT"] = payment_signature.strip()
    payload = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": card_id,
            "arguments": dict(arguments),
        },
    }
    res = _post_jsonrpc(url, payload, extra_headers=extra_headers, timeout=timeout)
    return {"card_id": card_id, "endpoint": url, **res}
