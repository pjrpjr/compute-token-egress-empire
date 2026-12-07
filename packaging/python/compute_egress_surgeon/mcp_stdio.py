"""Spec-compliant MCP stdio JSON-RPC 2.0 server (`empire-egress-mcp`)."""
from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .bazaar_client import LIVE_X402_MCP_ENDPOINTS, call_bazaar_mcp, list_bazaar_endpoints
from .egress import CLOUD_EGRESS_RATE_CARDS, analyze_egress_migration, compare_target_rails
from .sla import SLA_CREDIT_TIERS, verify_sla_credit

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "analyze_zero_egress_migration",
        "description": "Calculate exact-Fraction AWS/GCP/Azure -> Cloudflare R2 / Backblaze B2 / OCI zero-egress savings and emit runnable Terraform HCL, rclone sync command, and Envoy routing config.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_cloud": {"type": "string", "enum": ["aws_s3_cloudfront", "gcp_gcs", "azure_blob"], "default": "aws_s3_cloudfront"},
                "target_rail": {"type": "string", "enum": ["cloudflare_r2", "backblaze_b2_bw_alliance", "oci_object_free_tier"], "default": "cloudflare_r2"},
                "monthly_egress_gb": {"type": "integer", "minimum": 1, "default": 50000},
                "monthly_cross_az_gb": {"type": "integer", "minimum": 0, "default": 20000},
                "monthly_nat_gb": {"type": "integer", "minimum": 0, "default": 15000},
                "storage_gb": {"type": "integer", "minimum": 0, "default": 25000},
                "bucket_or_domain": {"type": "string", "default": "assets.example.com"},
            },
        },
    },
    {
        "name": "compare_egress_rails",
        "description": "Compare Cloudflare R2, Backblaze B2 Bandwidth Alliance, and Oracle Cloud 10TB Free Tier side by side for an incumbent cloud storage/egress workload.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_cloud": {"type": "string", "enum": ["aws_s3_cloudfront", "gcp_gcs", "azure_blob"], "default": "aws_s3_cloudfront"},
                "monthly_egress_gb": {"type": "integer", "minimum": 1, "default": 50000},
                "monthly_cross_az_gb": {"type": "integer", "minimum": 0, "default": 20000},
                "monthly_nat_gb": {"type": "integer", "minimum": 0, "default": 15000},
                "storage_gb": {"type": "integer", "minimum": 0, "default": 25000},
                "bucket_or_domain": {"type": "string", "default": "assets.example.com"},
            },
        },
    },
    {
        "name": "verify_cloud_sla_credit_tier",
        "description": "Verify exact 30-day AWS/GCP/Azure SLA outage credit tier (10%/25%/50%/100%) and optionally stamp the canonical SHA-256 dossier with a live RFC-3161 TSA receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cloud_provider": {"type": "string", "enum": sorted(SLA_CREDIT_TIERS.keys()), "default": "aws_s3_ec2"},
                "monthly_cloud_bill_usd": {"type": "integer", "minimum": 1},
                "outage_minutes": {"type": "number", "exclusiveMinimum": 0},
                "customer_domain": {"type": "string", "default": "assets.example.com"},
                "outage_windows_utc": {"type": "array", "items": {"type": "string"}, "default": []},
                "include_live_tsa": {"type": "boolean", "default": False},
            },
            "required": ["monthly_cloud_bill_usd", "outage_minutes"],
        },
    },
    {
        "name": "list_live_x402_bazaar_endpoints",
        "description": "List and optionally probe the 4 live paid Causal Bazaar Base Mainnet USDC x402 Streamable HTTP MCP endpoints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "probe_live": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "invoke_x402_bazaar_mcp",
        "description": "Invoke one of the 4 live Causal Bazaar x402 MCP cards (returns structured HTTP 402 PAYMENT-REQUIRED details if unpaid, or live result when payment_signature is provided).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "card_id": {"type": "string", "enum": sorted(LIVE_X402_MCP_ENDPOINTS.keys())},
                "arguments": {"type": "object", "default": {}},
                "payment_signature": {"type": "string", "default": ""},
            },
            "required": ["card_id"],
        },
    },
]


def handle_jsonrpc_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = str(msg.get("method") or "")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "compute-egress-surgeon",
                    "version": __version__,
                },
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        try:
            if name == "analyze_zero_egress_migration":
                out = analyze_egress_migration(**args)
            elif name == "compare_egress_rails":
                out = compare_target_rails(**args)
            elif name == "verify_cloud_sla_credit_tier":
                out = verify_sla_credit(**args)
            elif name == "list_live_x402_bazaar_endpoints":
                out = list_bazaar_endpoints(probe_live=bool(args.get("probe_live", True)))
            elif name == "invoke_x402_bazaar_mcp":
                out = call_bazaar_mcp(
                    card_id=str(args["card_id"]),
                    arguments=args.get("arguments") or {},
                    payment_signature=str(args.get("payment_signature") or ""),
                )
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(out, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)})}],
                    "isError": True,
                },
            }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _write_message(resp: Dict[str, Any], framed: bool) -> None:
    payload = json.dumps(resp, separators=(",", ":"))
    if framed:
        data = payload.encode("utf-8")
        sys.stdout.buffer.write(f"Content-Length: {len(data)}\r\n\r\n".encode("ascii") + data)
        sys.stdout.buffer.flush()
    else:
        sys.stdout.write(payload + "\n")
        sys.stdout.flush()


def main() -> int:
    """Run MCP stdio server supporting both NDJSON and Content-Length framed JSON-RPC."""
    stdin = sys.stdin.buffer
    while True:
        line = stdin.readline()
        if not line:
            break
        stripped = line.strip()
        if not stripped:
            continue
        framed = False
        if stripped.lower().startswith(b"content-length:"):
            framed = True
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stdin.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin.read(length)
        else:
            body = stripped
        try:
            msg = json.loads(body.decode("utf-8"))
        except ValueError:
            continue
        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            _write_message(resp, framed=framed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
