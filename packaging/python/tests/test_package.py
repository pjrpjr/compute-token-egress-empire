"""Unit tests for compute-egress-surgeon CLI and MCP stdio server."""
from __future__ import annotations

import json
import unittest

from compute_egress_surgeon import (
    LIVE_X402_MCP_ENDPOINTS,
    analyze_egress_migration,
    compare_target_rails,
    verify_sla_credit,
)
from compute_egress_surgeon.mcp_stdio import handle_jsonrpc_message


class TestComputeEgressSurgeon(unittest.TestCase):
    def test_exact_egress_migration_aws_to_r2(self) -> None:
        res = analyze_egress_migration(
            source_cloud="aws_s3_cloudfront",
            target_rail="cloudflare_r2",
            monthly_egress_gb=50_000,
            monthly_cross_az_gb=20_000,
            monthly_nat_gb=15_000,
            storage_gb=25_000,
            bucket_or_domain="cdn.example.com",
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["exact_fractions"]["incumbent_monthly"], "6150/1")
        self.assertEqual(res["exact_fractions"]["collapsed_monthly"], "375/1")
        self.assertEqual(res["exact_fractions"]["monthly_savings"], "5775/1")
        self.assertAlmostEqual(res["egress_collapse_pct"], 93.90, places=2)
        self.assertIn('resource "cloudflare_r2_bucket"', res["patches"]["terraform_hcl"])
        self.assertIn('resource "aws_vpc_endpoint"', res["patches"]["terraform_hcl"])

    def test_compare_rails_ranks_b2_and_r2(self) -> None:
        cmp_res = compare_target_rails(source_cloud="gcp_gcs", monthly_egress_gb=100_000, storage_gb=20_000)
        self.assertTrue(cmp_res["ok"])
        self.assertEqual(len(cmp_res["comparisons"]), 5)
        self.assertEqual(cmp_res["best_target"], "backblaze_b2_bw_alliance")
        keys = {c["target_key"] for c in cmp_res["comparisons"]}
        self.assertIn("cloudflare_r2_2027", keys)
        self.assertIn("empire_managed_egress_30pct", keys)

    def test_sla_tiers_exact_math(self) -> None:
        res_10 = verify_sla_credit(
            cloud_provider="aws_s3_ec2",
            monthly_cloud_bill_usd=150_000,
            outage_minutes=65,
            include_live_tsa=False,
        )
        self.assertEqual(res_10["dossier"]["sla_credit_pct"], 10)
        self.assertEqual(res_10["dossier"]["claim_amount_usd"], 15000.0)
        self.assertEqual(len(res_10["evidence_sha256"]), 64)

        res_25 = verify_sla_credit(
            cloud_provider="gcp_compute_gcs",
            monthly_cloud_bill_usd=200_000,
            outage_minutes=500,
            include_live_tsa=False,
        )
        self.assertEqual(res_25["dossier"]["sla_credit_pct"], 25)
        self.assertEqual(res_25["dossier"]["claim_amount_usd"], 50000.0)

    def test_mcp_stdio_protocol_and_endpoints(self) -> None:
        self.assertEqual(len(LIVE_X402_MCP_ENDPOINTS), 4)
        init = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIsNotNone(init)
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["name"], "compute-egress-surgeon")

        tools = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert tools is not None
        tool_names = [t["name"] for t in tools["result"]["tools"]]
        self.assertIn("analyze_zero_egress_migration", tool_names)
        self.assertIn("verify_cloud_sla_credit_tier", tool_names)
        self.assertIn("invoke_x402_bazaar_mcp", tool_names)

        call = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "analyze_zero_egress_migration",
                    "arguments": {"monthly_egress_gb": 100000, "storage_gb": 25000},
                },
            }
        )
        assert call is not None
        payload = json.loads(call["result"]["content"][0]["text"])
        self.assertEqual(payload["egress_collapse_pct"], 96.48)


if __name__ == "__main__":
    unittest.main()
