"""M3 Verification Suite: R2 2027 Pricing Calculator, 30%-of-AWS Managed Zero-Egress & 15%-20% Channel Partners."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from fractions import Fraction
from pathlib import Path

from core_cost_crusher.cost_collapse_engine import CLOUD_EGRESS_RATE_CARDS, ZeroEgressHypergraphSolver
from engine1_prepaid_blackhole_gateway.prepaid_gateway_server import (
    ERC20_TRANSFER_TOPIC,
    X402_PAY_TO,
    X402_USDC_CONTRACT,
    EmpireGatewayService,
    ReuseThreadingHTTPServer,
    build_landing_html,
    build_managed_egress_html,
    build_partner_portal_html,
    make_handler,
)


class TestM3EgressAndPartners(unittest.TestCase):
    def test_01_r2_2027_rate_card_and_exact_fraction_comparison(self) -> None:
        self.assertEqual(CLOUD_EGRESS_RATE_CARDS["cloudflare_r2_2027"]["storage_usd_per_gb_mo"], Fraction(37, 2000))
        self.assertEqual(CLOUD_EGRESS_RATE_CARDS["empire_managed_egress_30pct"]["internet_egress_usd_per_gb"], Fraction(27, 1000))

        solver = ZeroEgressHypergraphSolver()
        q = solver.compare_r2_2027_and_managed(
            source_cloud="aws_s3_cloudfront",
            monthly_egress_gb=50_000,
            storage_gb=100_000,
            bucket_or_domain="cdn.example.com",
        )
        self.assertTrue(q["ok"])
        # AWS: 50k*0.09 ($4500) + 100k*0.023 ($2300) = $6800/mo
        self.assertEqual(q["monthly_usd"]["incumbent_total"], 6800.0)
        # R2 2026: 100k*0.015 = $1500/mo; R2 2027: 100k*0.0185 = $1850/mo (+$350/mo = +$4200/yr)
        self.assertEqual(q["monthly_usd"]["cloudflare_r2_2026_legacy"], 1500.0)
        self.assertEqual(q["monthly_usd"]["cloudflare_r2_2027_new"], 1850.0)
        self.assertEqual(q["monthly_usd"]["r2_2027_storage_hike_monthly"], 350.0)
        self.assertEqual(q["annual_usd"]["r2_2027_storage_hike_annual"], 4200.0)
        # Backblaze B2: 100k*0.006 = $600/mo -> saves $15,000/yr vs R2 2027!
        self.assertEqual(q["monthly_usd"]["backblaze_b2_bw_alliance"], 600.0)
        self.assertEqual(q["annual_usd"]["b2_savings_vs_r2_2027_annual"], 15000.0)
        # Empire Managed 30%-of-AWS PAYG: 50k*0.027 = $1350/mo; Annual prepay: 50k*0.0225*12 = $13,500/yr
        self.assertEqual(q["monthly_usd"]["empire_managed_30pct_payg"], 1350.0)
        self.assertEqual(q["annual_usd"]["empire_managed_annual_prepay"], 13500.0)
        self.assertGreaterEqual(q["unit_economics"]["empire_est_gross_margin_pct"], 97.0)
        self.assertTrue(q["unit_economics"]["hard_prepaid_spend_cap"])

    def test_02_tg008_html_storefronts_under_50kb(self) -> None:
        for fn in (build_landing_html, build_managed_egress_html, build_partner_portal_html):
            doc = fn()
            self.assertLess(len(doc.encode("utf-8")), 50_000)
            self.assertNotIn("/Users/", doc)
            self.assertIn("mailto:finops@fastmesh.dev", doc)
        eg = build_managed_egress_html(ref_partner="emp_part_acme_1234")
        self.assertIn("emp_part_acme_1234", eg)
        self.assertIn("$12,960 / yr", eg)
        self.assertIn("$0.0185", eg)
        self.assertIn("prod_245Wwylayu4fIkyp32cpcq", eg)
        self.assertIn("prod_57BbGG6M2J1p1KewLrCmOH", eg)
        self.assertIn("prod_5KSiO61DY6V5TDCs1dYlvP", build_partner_portal_html())

    def test_03_live_http_partner_signup_egress_engage_and_x402_commission_conservation(self) -> None:
        tx_valid = "0x" + "9" * 64
        pay_to_topic = "0x" + ("0" * 24) + X402_PAY_TO.lower().removeprefix("0x")

        def fake_base_rpc(url: str, *, method: str = "POST", headers=None, payload=None, timeout: float = 10.0) -> dict:
            return {
                "ok": True,
                "status": 200,
                "data": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "status": "0x1",
                        "logs": [
                            {
                                "address": X402_USDC_CONTRACT,
                                "topics": [ERC20_TRANSFER_TOPIC, "0x" + "0" * 64, pay_to_topic],
                                "data": hex(2_700_000_000),  # $2,700.00 USDC Starter annual prepay
                            }
                        ],
                    },
                },
            }

        with tempfile.TemporaryDirectory() as td:
            svc = EmpireGatewayService(data_dir=Path(td) / "state", base_rpc_post=fake_base_rpc)
            srv = ReuseThreadingHTTPServer(("127.0.0.1", 0), make_handler(svc))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"

                # 1) GET /egress, /partners, /v1/egress/quote, /pricing
                for path in ("/egress", "/partners"):
                    with urllib.request.urlopen(f"{base}{path}") as r:
                        self.assertEqual(r.status, 200)
                        self.assertIn("text/html", r.headers.get("Content-Type", ""))

                with urllib.request.urlopen(
                    f"{base}/v1/egress/quote?source_cloud=aws_s3_cloudfront&monthly_egress_gb=50000&storage_gb=100000"
                ) as r:
                    q = json.loads(r.read().decode("utf-8"))
                self.assertTrue(q["ok"])
                self.assertEqual(q["monthly_usd"]["cloudflare_r2_2027_new"], 1850.0)

                # 2) POST /v1/partners/register (12 clients -> unlocks 2000 bps = 20% rev-share)
                p_req = urllib.request.Request(
                    f"{base}/v1/partners/register",
                    data=json.dumps(
                        {
                            "partner_name": "Dana FinOps",
                            "company_name": "Northstar Cloud MSP",
                            "partner_domain": "northstarcloud.io",
                            "contact_email": "dana@northstarcloud.io",
                            "partner_type": "aws_msp",
                            "managed_client_count": 12,
                            "rev_share_bps": 2000,
                            "payout_rail": "base_usdc",
                            "payout_address": "0x1111111111111111111111111111111111111111",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(p_req) as r:
                    p_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(p_res["ok"])
                self.assertEqual(p_res["rev_share_bps"], 2000)
                pid = p_res["partner_id"]
                self.assertTrue(pid.startswith("emp_part_"))
                self.assertIn(pid, p_res["tracked_links"]["managed_egress_calc"])

                # Small partner (<10 clients) asking for 2000 bps is capped honestly at 1500 bps
                p_small_req = urllib.request.Request(
                    f"{base}/v1/partners/register",
                    data=json.dumps(
                        {
                            "partner_name": "Solo CTO",
                            "company_name": "Solo Infra",
                            "partner_domain": "soloinfra.dev",
                            "contact_email": "cto@soloinfra.dev",
                            "partner_type": "fractional_cto",
                            "managed_client_count": 3,
                            "rev_share_bps": 2000,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(p_small_req) as r:
                    p_small = json.loads(r.read().decode("utf-8"))
                self.assertEqual(p_small["rev_share_bps"], 1500)

                # 3) POST /v1/egress/engage with Base USDC tx_hash + partner_id -> mints live key AND books exact 20% ($540) commission
                eg_req = urllib.request.Request(
                    f"{base}/v1/egress/engage",
                    data=json.dumps(
                        {
                            "domain": "media.clientcorp.com",
                            "company_name": "ClientCorp",
                            "contact_name": "Pat Infra",
                            "contact_email": "pat@clientcorp.com",
                            "tier_id": "starter_10tb_annual",
                            "monthly_egress_gb": 10000,
                            "storage_gb": 20000,
                            "payment_rail": "base_usdc_x402",
                            "tx_hash": tx_valid,
                            "partner_id": pid,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(eg_req) as r:
                    eg_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(eg_res["ok"])
                self.assertEqual(eg_res["status"], "settled_active")
                self.assertEqual(eg_res["committed_usd"], "2700.000000")
                self.assertEqual(eg_res["estimated_partner_commission_usd"], "540.000000")
                self.assertEqual(eg_res["minted_x402_key"]["balance_usd"], "2700.000000")
                self.assertEqual(eg_res["minted_x402_key"]["partner_commission"]["commission_usd"], "540.000000")

                # 4) GET /v1/partners/<pid> reflects live referred deal + $540 accrued commission (no PII email!)
                with urllib.request.urlopen(f"{base}/v1/partners/{pid}") as r:
                    p_stat = json.loads(r.read().decode("utf-8"))
                self.assertTrue(p_stat["ok"])
                self.assertEqual(p_stat["partner"]["referred_deals_count"], 1)
                self.assertEqual(p_stat["partner"]["referred_volume_usd"], "2700.000000")
                self.assertEqual(p_stat["partner"]["commission_accrued_usd"], "540.000000")
                self.assertNotIn("contact_email", p_stat["partner"])

                # 5) Exact double-entry ledger conservation MUST remain 0
                cons = svc.ledger.verify_conservation()
                self.assertTrue(cons["ok"])
                self.assertEqual(cons["net_sum_exact"], "0")
                self.assertEqual(cons["balances_usd"]["partner_commission_payable"], "540.000000")

                # 6) /health exposes channel_telemetry and URLs
                with urllib.request.urlopen(f"{base}/health") as r:
                    h = json.loads(r.read().decode("utf-8"))
                self.assertTrue(h["ok"])
                self.assertEqual(h["channel_telemetry"]["channel_partners_signed"], 2)
                self.assertEqual(h["channel_telemetry"]["managed_egress_contracts"], 1)
                self.assertTrue(h["managed_egress_url"].endswith("/egress"))
                self.assertTrue(h["partners_url"].endswith("/partners"))

                # 7) Hot-scene /audit/firecrawl.dev renders forensic_failed_run_ids, outage min, Sectigo hash, support draft, Option-1 & Option-2
                hot_pack = Path(__file__).resolve().parent.parent / "evidence" / "hot_scene_strike_pack_v1.json"
                if hot_pack.is_file():
                    svc.evidence_dir = hot_pack.parent
                    with urllib.request.urlopen(f"{base}/audit/firecrawl.dev") as r:
                        fc_html = r.read().decode("utf-8")
                    self.assertLess(len(fc_html.encode("utf-8")), 50_000)
                    self.assertIn("47910453721", fc_html)
                    self.assertIn("643.25 min", fc_html)
                    self.assertIn("25%", fc_html)
                    self.assertIn("sectigo", fc_html)
                    self.assertIn("Copy Support Ticket Draft", fc_html)
                    self.assertIn("Option 1: Success-Only Contingency", fc_html)
                    self.assertIn("Option 2: $2,500 48-Hour Fast-Track", fc_html)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
