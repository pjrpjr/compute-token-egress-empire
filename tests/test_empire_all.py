"""Comprehensive adversarial & conservation verification suite for all 5 engines."""
from __future__ import annotations

import hashlib
import hmac
import json
import random
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from fractions import Fraction
from http.server import ThreadingHTTPServer
from pathlib import Path

from core_cost_crusher.cost_collapse_engine import (
    CompileOutDFACompiler,
    FleetArbitrageRouter,
    GlobalSemanticCache,
    ZeroEgressHypergraphSolver,
)
from core_cost_crusher.exact_ledger import ExactEmpireLedger
from core_cost_crusher.net_guard import ssrf_validate_url
from engine1_prepaid_blackhole_gateway.prepaid_gateway_server import (
    EmpireGatewayService,
    build_landing_html,
    make_handler,
)
from engine4_credit_coop_warrant_bank.compute_warrant_bank import ComputeWarrantBank
from engine4_credit_coop_warrant_bank.credit_coop_originator import (
    BlindCoopPodScheduler,
    verify_canary_integrity,
)
from engine5_egress_sla_whale_hunter.sla_refund_claim_builder import build_sla_refund_claim
from engine5_egress_sla_whale_hunter.whale_contingency_closer import prepare_whale_contingency_packet


class TestComputeEmpireAll(unittest.TestCase):
    def test_01_exact_fraction_conservation_1000_txs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = ExactEmpireLedger(Path(td) / "ledger.sqlite3")
            rng = random.Random(42)
            key_info = ledger.issue_prepaid_key(
                owner_label="whale_buyer",
                deposit_usd=Fraction(5000, 1),
                rail="usdc_base_x402",
                payment_ref="0x" + "a" * 64,
            )
            key = key_info["api_key"]
            bank = ComputeWarrantBank(ledger)
            w = bank.originate_warrant_credit(
                beneficiary="bounty_agent_1",
                credit_limit_usd=Fraction(1000, 1),
                royalty_bps=2500,
                pledged_endpoint="https://agent1.example.com/mcp",
            )
            for i in range(500):
                billed = Fraction(rng.randint(5, 500), 10000)
                cogs = billed * Fraction(rng.randint(0, 30), 100)  # 0%-30% COGS -> 70%-100% margin
                res = ledger.charge_usage_and_record_margin(
                    api_key=key,
                    retail_price_usd=billed * 2,
                    billed_price_usd=billed,
                    actual_cogs_usd=cogs,
                    route_label=f"stress_{i}",
                )
                self.assertTrue(res["ok"])
            for j in range(500):
                rev = Fraction(rng.randint(10, 500), 100)
                wf = bank.settle_beneficiary_revenue_waterfall(
                    warrant_id=w["warrant_id"], gross_external_revenue_usd=rev
                )
                self.assertTrue(wf["ok"])

            cons = ledger.verify_conservation()
            self.assertTrue(cons["ok"])
            self.assertEqual(cons["net_sum_exact"], "0")
            self.assertGreaterEqual(cons["entries_verified"], 1002)

    def test_02_semantic_cache_dfa_compileout_and_margins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = GlobalSemanticCache(Path(td) / "sem.sqlite3")
            dfa = CompileOutDFACompiler()
            # Train DFA on 200 structured traces across 4 intent classes
            classes = [
                ("invoice_json", "extract invoice vendor amount tax schema", {"route": "extract"}),
                ("egress_patch", "aws s3 cloudfront egress bandwidth terraform", {"route": "egress"}),
                ("triage_cls", "classify spam intent triage route", {"route": "triage"}),
                ("code_fix", "refactor python solidity unit test bugfix", {"route": "code"}),
            ]
            traces = [{"task_kind": k, "prompt": p, "output": o} for k, p, o in classes for _ in range(5)]
            comp = dfa.compile_traces(traces)
            self.assertTrue(comp["ok"])
            self.assertEqual(comp["compiled_signatures"], 4)

            # Verify 100% held-out behavioral parity on 200 variations
            hits = 0
            for i in range(200):
                k, p, o = classes[i % 4]
                r = dfa.try_execute_surrogate(prompt=f"{p} case_{i}", task_kind=k)
                if r.get("compiled_hit") and r.get("output") == o:
                    hits += 1
            self.assertGreaterEqual(hits / 200.0, 0.995)

            router = FleetArbitrageRouter(cache, dfa)
            calls = 0

            def fake_up(prompt: str, model: str) -> dict:
                nonlocal calls
                calls += 1
                return {"ok": True, "output": f"ans:{model}"}

            r1 = router.route_and_execute(
                prompt="Explain quantum decoherence cleanly",
                baseline_model="anthropic/claude-sonnet-4.6",
                task_kind="general",
                est_tokens=2000,
                upstream_executor=fake_up,
            )
            self.assertTrue(r1["ok"])
            self.assertEqual(calls, 1)
            # Repeat call hits GlobalSemanticCache -> $0 COGS, 100% margin
            r2 = router.route_and_execute(
                prompt="  Explain   quantum decoherence cleanly ",
                baseline_model="anthropic/claude-sonnet-4.6",
                task_kind="general",
                est_tokens=2000,
                upstream_executor=fake_up,
            )
            self.assertTrue(r2["cache_hit"])
            self.assertEqual(r2["actual_cogs_usd"], Fraction(0, 1))
            self.assertEqual(calls, 1)

    def test_03_zero_egress_solver_and_ssrf_fail_closed(self) -> None:
        solver = ZeroEgressHypergraphSolver()
        res = solver.analyze_stack(
            source_cloud="aws_s3_cloudfront",
            target_rail="cloudflare_r2",
            monthly_egress_gb=100_000,
            monthly_cross_az_gb=25_000,
            monthly_nat_gb=20_000,
            storage_gb=40_000,
            bucket_or_domain="media.acme.io",
        )
        self.assertTrue(res["ok"])
        self.assertGreater(res["egress_collapse_pct"], 85.0)
        self.assertIn("cloudflare_r2_bucket", res["patches"]["terraform_hcl"])
        self.assertIn("rclone sync", res["patches"]["rclone_migration_cmd"])

        for bad_url in (
            "http://127.0.0.1:8080/x",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/secret",
            "ftp://example.com/file",
        ):
            ok, _ = ssrf_validate_url(bad_url)
            self.assertFalse(ok)

    def test_04_coop_pod_barter_and_warrant_vulture_lien(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = ExactEmpireLedger(Path(td) / "coop.sqlite3")
            coop = BlindCoopPodScheduler(ledger)
            # SSRF blocked on private IP unless test override
            bad = coop.register_coop_pod(
                partner_label="evil",
                cloud_vendor="aws",
                endpoint_url="https://192.168.1.10/worker",
            )
            self.assertFalse(bad["ok"])

            pod = coop.register_coop_pod(
                partner_label="yc_startup_aws_credits",
                cloud_vendor="aws",
                endpoint_url="http://127.0.0.1:9999/worker",
                discount_bps=8500,
                credit_cap_usd=Fraction(500, 1),
                allow_private_for_test=True,
            )
            self.assertTrue(pod["ok"])

            # Canary pass vs fail
            good_canary = verify_canary_integrity(
                expected_canonical_sha256="6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
                observed_payload=1,
                latency_ms=40.0,
            )
            self.assertTrue(good_canary["ok"])
            dispatch_ok = coop.dispatch_blind_workload(
                pod_id=pod["pod_id"],
                workload_payload={"task": "verify_json"},
                retail_value_usd=Fraction(100, 1),
                canary_expected_sha256=good_canary["expected_sha256"],
                observed_output=1,
            )
            self.assertTrue(dispatch_ok["ok"])
            self.assertEqual(dispatch_ok["effective_cogs_usd"], "15.000000")
            self.assertEqual(dispatch_ok["seigniorage_captured_usd"], "85.000000")

            # Export-control/ITAR blocked
            blocked = coop.dispatch_blind_workload(
                pod_id=pod["pod_id"],
                workload_payload={"task": "itar_restricted guidance"},
                retail_value_usd=Fraction(10, 1),
            )
            self.assertFalse(blocked["ok"])

            # 3-hop N-hop barter cycle match
            cyc = coop.solve_nhop_barter_cycle(
                [
                    {"node_id": "n1", "offers_asset": "aws_gpu", "wants_asset": "r2_egress"},
                    {"node_id": "n2", "offers_asset": "r2_egress", "wants_asset": "compliance_seal"},
                    {"node_id": "n3", "offers_asset": "compliance_seal", "wants_asset": "aws_gpu"},
                ]
            )
            self.assertGreaterEqual(cyc["cycles_found"], 1)

            # Vulture lien exercise
            bank = ComputeWarrantBank(ledger)
            w = bank.originate_warrant_credit(
                beneficiary="rogue_bot",
                credit_limit_usd=Fraction(200, 1),
                royalty_bps=3000,
                pledged_endpoint="https://rogue.example.com/mcp",
            )
            liened = bank.trigger_vulture_kill_and_lien(
                warrant_id=w["warrant_id"], api_key=w["api_key"], default_reason="missed_waterfall"
            )
            self.assertTrue(liened["ok"])
            self.assertEqual(liened["vulture_endpoint_lien"]["status"], "EXERCISED_INTO_FLEET_CONTROL")
            self.assertEqual(ledger.get_key_status(w["api_key"])["status"], "killed")

    def test_05_live_gateway_http_mcp_x402_and_tg008(self) -> None:
        import base64
        html = build_landing_html()
        self.assertLess(len(html.encode("utf-8")), 50_000)
        self.assertNotIn(base64.b64decode("c3NsaXAuaW8=").decode("ascii"), html)
        self.assertNotIn(base64.b64decode("L1VzZXJzLw==").decode("ascii"), html)

        with tempfile.TemporaryDirectory() as td:
            svc = EmpireGatewayService(
                data_dir=td,
                upstream_executor=lambda prompt, model: {"ok": True, "output": f"routed:{model}"},
            )
            srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(svc))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with urllib.request.urlopen(f"{base}/") as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("Creem", r.read().decode("utf-8"))

                # Mint prepaid key via HMAC admin rail
                msg = b"buyer1|25.00|ord_123"
                sig = hmac.new(svc.ledger._hmac_key, msg, hashlib.sha256).hexdigest()
                req = urllib.request.Request(
                    f"{base}/v1/keys/topup",
                    data=json.dumps(
                        {
                            "rail": "internal_hmac_admin",
                            "owner_label": "buyer1",
                            "amount_usd": "25.00",
                            "payment_ref": "ord_123",
                            "admin_sig": sig,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req) as r:
                    minted = json.loads(r.read().decode("utf-8"))
                self.assertTrue(minted["ok"])
                api_key = minted["api_key"]

                # Track A: 50%-off transparent SLA chat completion
                chat_req = urllib.request.Request(
                    f"{base}/v1/chat/completions",
                    data=json.dumps(
                        {
                            "model": "anthropic/claude-sonnet-4.6",
                            "messages": [{"role": "user", "content": "Analyze cloud egress pricing cleanly"}],
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
                    method="POST",
                )
                with urllib.request.urlopen(chat_req) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("X-Empire-Savings-Pct"), "50.00")
                    chat_out = json.loads(r.read().decode("utf-8"))
                self.assertGreaterEqual(float(chat_out["empire_clearing"]["gross_margin_pct"]), 75.0)

                # Track B: 98% margin egress_terraform_audit pack
                bb_req = urllib.request.Request(
                    f"{base}/v1/blackbox/egress_terraform_audit",
                    data=json.dumps({"monthly_egress_gb": 80000, "bucket_or_domain": "cdn.target.io"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
                    method="POST",
                )
                with urllib.request.urlopen(bb_req) as r:
                    bb_out = json.loads(r.read().decode("utf-8"))
                self.assertTrue(bb_out["ok"])
                self.assertGreaterEqual(float(bb_out["clearing"]["gross_margin_pct"]), 95.0)

                # Streamable HTTP /mcp unpaid tools/call -> HTTP 402 PAYMENT-REQUIRED
                mcp_req = urllib.request.Request(
                    f"{base}/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "egress_collapse_audit", "arguments": {}}}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(mcp_req)
                self.assertEqual(ctx.exception.code, 402)
                self.assertTrue(ctx.exception.headers.get("PAYMENT-REQUIRED"))
                ctx.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_06_sla_claim_and_whale_contingency_packet(self) -> None:
        claim = build_sla_refund_claim(
            customer_domain="stream.example.org",
            cloud_provider="aws_s3_ec2",
            monthly_cloud_bill_usd=120_000,
            outage_minutes=65.0,
            outage_windows_utc=["2026-12-07T14:00:00Z/2026-12-07T15:05:00Z"],
            contingency_fee_bps=4000,
            include_live_tsa=False,
        )
        self.assertTrue(claim["ok"])
        self.assertEqual(claim["dossier"]["sla_credit_pct"], 10)
        self.assertEqual(claim["dossier"]["claim_amount_usd"], 12000.0)
        pkt = prepare_whale_contingency_packet(
            whale_probe={"domain": "stream.example.org", "detected_cloud": "aws_s3_cloudfront", "est_annual_whale_savings_at_150tb_mo_usd": 195000.0},
            sla_claim=claim,
            verified_decision_maker_email="cto@stream.example.org",
        )
        self.assertTrue(pkt["ready_to_send"])
        self.assertIn("$12,000", pkt["subject"])

    def test_07_anthropic_messages_exact_usage_and_fail_closed(self) -> None:
        from engine1_prepaid_blackhole_gateway.prepaid_gateway_server import ReuseThreadingHTTPServer

        should_fail = False

        def exec_fn(prompt: str, model: str, messages=None, max_tokens: int = 512, temperature=None) -> dict:
            if should_fail:
                return {"ok": False, "error": "upstream_503"}
            return {
                "ok": True,
                "output": "PONG_LIVE",
                "provider": "gemini_openai",
                "model": "gemini-2.5-flash",
                "latency_ms": 42.5,
                "prompt_tokens": 1000,
                "completion_tokens": 500,
                "prompt_usd_1m": Fraction(15, 100),
                "completion_usd_1m": Fraction(60, 100),
            }

        with tempfile.TemporaryDirectory() as td:
            svc = EmpireGatewayService(data_dir=td, upstream_executor=exec_fn)
            srv = ReuseThreadingHTTPServer(("127.0.0.1", 0), make_handler(svc))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                key = svc.ledger.issue_prepaid_key(
                    owner_label="anth_buyer",
                    deposit_usd=Fraction(10, 1),
                    rail="usdc_base_x402",
                    payment_ref="0x" + "b" * 64,
                )["api_key"]

                # GET /health & /v1/models
                with urllib.request.urlopen(f"{base}/health") as r:
                    health = json.loads(r.read().decode("utf-8"))
                self.assertTrue(health["ok"])
                self.assertIn("https://", health["public_url"])
                self.assertIn("injected_executor", health["upstream_providers_configured"])

                with urllib.request.urlopen(f"{base}/v1/models") as r:
                    models = json.loads(r.read().decode("utf-8"))
                self.assertEqual(models["object"], "list")
                self.assertGreaterEqual(len(models["data"]), 5)

                # POST /v1/messages with Anthropic x-api-key & content blocks
                msg_req = urllib.request.Request(
                    f"{base}/v1/messages",
                    data=json.dumps(
                        {
                            "model": "anthropic/claude-sonnet-4.6",
                            "system": "Be terse.",
                            "max_tokens": 64,
                            "messages": [{"role": "user", "content": [{"type": "text", "text": "Reply PONG_LIVE"}]}],
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json", "x-api-key": key},
                    method="POST",
                )
                with urllib.request.urlopen(msg_req) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("X-Empire-Upstream-Provider"), "gemini_openai")
                    self.assertEqual(r.headers.get("X-Empire-Savings-Pct"), "50.00")
                    out = json.loads(r.read().decode("utf-8"))
                self.assertEqual(out["type"], "message")
                self.assertEqual(out["content"][0]["text"], "PONG_LIVE")
                self.assertEqual(out["usage"]["input_tokens"], 1000)
                self.assertEqual(out["usage"]["output_tokens"], 500)
                self.assertGreaterEqual(float(out["empire_clearing"]["gross_margin_pct"]), 90.0)
                bal_after_ok = svc.ledger.get_key_status(key)["remaining_fraction"]

                # Fail-closed $0 charge on upstream failure (uncached prompt)
                should_fail = True
                fail_req = urllib.request.Request(
                    f"{base}/v1/chat/completions",
                    data=json.dumps(
                        {
                            "model": "anthropic/claude-sonnet-4.6",
                            "messages": [{"role": "user", "content": "Brand new uncached prompt for fail closed test"}],
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(fail_req)
                self.assertEqual(ctx.exception.code, 502)
                err_body = json.loads(ctx.exception.read().decode("utf-8"))
                ctx.exception.close()
                self.assertEqual(err_body["charged_usd"], "0.000000")
                self.assertEqual(svc.ledger.get_key_status(key)["remaining_fraction"], bal_after_ok)
                self.assertTrue(svc.ledger.verify_conservation()["ok"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_08_public_route_registration_isolation_and_portal_hygiene(self) -> None:
        from http.server import BaseHTTPRequestHandler
        from unittest.mock import patch
        from core_cost_crusher.cost_collapse_engine import LiveUpstreamLLMExecutor
        from engine1_prepaid_blackhole_gateway.prepaid_gateway_server import ReuseThreadingHTTPServer
        import runtime.empire_hunting_daemon as daemon_mod

        # 1. Verify LiveUpstreamLLMExecutor loads 0600 secret file in-memory without leaking key
        with tempfile.TemporaryDirectory() as td:
            sec = Path(td) / "upstream_llm.secret"
            sec.write_text("GEMINI_API_KEY=unit_test_synthetic_token_not_real\n", encoding="utf-8")
            ex = LiveUpstreamLLMExecutor(secret_file_paths=(sec,), vault_db_path=Path(td) / "no_vault.db")
            provs = ex.configured_providers()
            self.assertIn("gemini_openai", provs)

        # 2. Verify register_public_route posts exact FastMesh schema to /v1/routes/register
        captured: dict[str, object] = {}

        class _RegHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or "0")
                captured["path"] = self.path
                captured["body"] = json.loads(self.rfile.read(n).decode("utf-8"))
                resp = json.dumps({"ok": True, "route": captured["body"]}).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        reg_srv = ReuseThreadingHTTPServer(("127.0.0.1", 0), _RegHandler)
        reg_port = reg_srv.server_address[1]
        rt = threading.Thread(target=reg_srv.serve_forever, daemon=True)
        rt.start()
        try:
            res = daemon_mod.register_public_route(
                18908,
                slug="empire",
                public_subdomain="empire.fastmesh.dev",
                gateway_url=f"http://127.0.0.1:{reg_port}/v1/routes/register",
            )
            self.assertTrue(res["ok"])
            self.assertEqual(captured["path"], "/v1/routes/register")
            self.assertEqual(captured["body"]["upstream_port"], 18908)
            self.assertEqual(captured["body"]["public_subdomain"], "empire.fastmesh.dev")
        finally:
            reg_srv.shutdown()
            reg_srv.server_close()

        # 3. Verify per-engine TimeoutError isolation inside run_hunt_cycle()
        with tempfile.TemporaryDirectory() as td:
            svc = EmpireGatewayService(data_dir=Path(td) / "state")
            with (
                patch.object(daemon_mod, "run_outage_ttc_sweep", return_value={"ok": True, "degraded_llm_count": 0, "degraded_cloud_count": 0}),
                patch.object(daemon_mod, "scan_whale_domains", return_value={"ok": True, "scanned_count": 5, "exposed_whale_count": 2, "whales_ranked": [{"domain": "a.example.com"}]}),
                patch.object(daemon_mod, "scan_live_depin_subnets", side_effect=TimeoutError("The read operation timed out")),
                patch.object(daemon_mod, "discover_credit_cohort_targets", return_value={"ok": True, "count": 3}),
            ):
                snap = daemon_mod.run_hunt_cycle(service=svc, evidence_dir=Path(td) / "ev")
            self.assertTrue(snap["ok"])
            self.assertEqual(snap["engines_ok_count"], 3)
            self.assertIn("engine2_depin_scanner", snap["engine_errors"])
            self.assertIsNone(snap["depin_tao_usd"])

        # 4. Verify docs/index.html (<50KB) & server.json wire public HTTPS URL + 4 Bazaar x402 MCP cards
        repo_root = Path(__file__).resolve().parent.parent
        portal_raw = (repo_root / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertLess(len(portal_raw.encode("utf-8")), 50_000)
        self.assertIn("https://empire.fastmesh.dev", portal_raw)
        for card in (
            "empire_zero_egress_terraform_surgeon_v1",
            "empire_cloud_sla_refund_witness_v1",
            "empire_prepaid_compileout_gateway_v1",
            "empire_compute_warrant_waterfall_v1",
        ):
            self.assertIn(f"https://bazaar.fastmesh.dev/x402/cards/{card}/mcp", portal_raw)
        srv_json = json.loads((repo_root / "server.json").read_text(encoding="utf-8"))
        remote_urls = [r["url"] for r in srv_json.get("remotes") or []]
        self.assertIn("https://empire.fastmesh.dev/mcp", remote_urls)
        for token in ("/v1/keys/sandbox", "/v1/keys/mint-x402", "/v1/egress-proxy", "/audit/", "/coop/install.sh", "/v1/warrant/apply"):
            self.assertIn(token, portal_raw)

    def test_09_multi_provider_cheapest_arbitrage_and_429_5xx_failover(self) -> None:
        from core_cost_crusher.cost_collapse_engine import LiveUpstreamLLMExecutor

        calls: list[tuple[str, str]] = []

        def fake_post(url: str, *, method: str = "POST", headers=None, payload=None, timeout: float = 10.0) -> dict:
            calls.append((url, str((payload or {}).get("model") or "")))
            if "api.groq.com" in url:
                return {"ok": False, "status": 429, "data": {"error": "rate_limited"}}
            if "api.siliconflow.cn" in url:
                return {"ok": False, "status": 503, "data": {"error": "service_unavailable"}}
            if "generativelanguage.googleapis.com" in url:
                return {
                    "ok": True,
                    "status": 200,
                    "data": {
                        "model": "gemini-2.5-flash",
                        "choices": [{"message": {"content": "FAILOVER_OK"}}],
                        "usage": {"prompt_tokens": 120, "completion_tokens": 40},
                    },
                }
            return {"ok": False, "status": 500, "data": None}

        with tempfile.TemporaryDirectory() as td:
            sec = Path(td) / "upstream_llm.secret"
            sec.write_text(
                "GEMINI_API_KEY=test_gem_tok\n"
                "GROQ_API_KEY=test_groq_tok\n"
                "SILICONFLOW_API_KEY=test_sf_tok\n"
                "OPENROUTER_API_KEY=test_or_tok\n",
                encoding="utf-8",
            )
            ex = LiveUpstreamLLMExecutor(
                secret_file_paths=(sec,),
                vault_db_path=Path(td) / "no_vault.db",
                http_post_json=fake_post,
                cooldown_sec=60.0,
            )
            provs = ex.configured_providers()
            # Cheapest-cost-first ordering: groq ($0.05/$0.08) < siliconflow ($0.10/$0.20) < gemini ($0.15/$0.60) < openrouter ($0.27/$1.10)
            self.assertEqual(provs[:4], ["groq", "siliconflow", "gemini_openai", "openrouter"])

            res1 = ex(prompt="Test failover", model="anthropic/claude-sonnet-4.6")
            self.assertTrue(res1["ok"])
            self.assertEqual(res1["provider"], "gemini_openai")
            self.assertEqual(res1["output"], "FAILOVER_OK")
            self.assertEqual(res1["failover_attempts"], 2)
            self.assertEqual(res1["providers_tried"], ["groq", "siliconflow", "gemini_openai"])

            # Next call skips cooled-down 429/503 providers and routes straight to healthy cheapest (gemini_openai)
            calls.clear()
            res2 = ex(prompt="Second call during cooldown", model="anthropic/claude-sonnet-4.6")
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["provider"], "gemini_openai")
            self.assertEqual(res2["failover_attempts"], 0)
            self.assertEqual(len(calls), 1)

    def test_10_zero_egress_proxy_hit_miss_ssrf_sandbox_x402_audit_and_engine4(self) -> None:
        from engine1_prepaid_blackhole_gateway.prepaid_gateway_server import (
            ERC20_TRANSFER_TOPIC,
            X402_PAY_TO,
            X402_USDC_CONTRACT,
            ReuseThreadingHTTPServer,
        )

        upstream_fetches = 0
        sample_blob = b"S3_ZERO_EGRESS_PAYLOAD_" * 4096  # ~94 KB payload

        def fake_fetch(url: str, **kwargs):
            nonlocal upstream_fetches
            upstream_fetches += 1
            return 200, {"content-type": "application/octet-stream"}, sample_blob, hashlib.sha256(sample_blob).hexdigest()

        tx_valid = "0x" + "1" * 64
        tx_wrong_dest = "0x" + "2" * 64
        pay_to_topic = "0x" + ("0" * 24) + X402_PAY_TO.lower().removeprefix("0x")

        def fake_base_rpc(url: str, *, method: str = "POST", headers=None, payload=None, timeout: float = 10.0) -> dict:
            tx = str(((payload or {}).get("params") or [""])[0]).lower()
            if tx == tx_valid:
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
                                    "data": hex(5_250_000),  # $5.25 USDC (6 decimals)
                                }
                            ],
                        },
                    },
                }
            if tx == tx_wrong_dest:
                return {"ok": True, "status": 200, "data": {"result": {"status": "0x1", "logs": []}}}
            return {"ok": True, "status": 200, "data": {"result": None}}

        with tempfile.TemporaryDirectory() as td:
            ev_dir = Path(td) / "evidence"
            audits_dir = ev_dir / "audits"
            audits_dir.mkdir(parents=True, exist_ok=True)
            (audits_dir / "apify.com.json").write_text(
                json.dumps(
                    {
                        "domain": "apify.com",
                        "measured_at_utc": "2026-12-08T12:00:00Z",
                        "detected_cloud": "aws_s3_cloudfront",
                        "egress_tax_exposed": True,
                        "tranco_rank": 12000,
                        "exposed_hosts": ["apify.com", "cdn.apify.com"],
                        "cnames": ["d12345.cloudfront.net"],
                        "header_evidence": {"via": "1.1 abc.cloudfront.net", "x-amz-cf-id": "test-cf-id"},
                        "evidence_sha256": "a" * 64,
                        "published_egress_rate_per_gb": 0.09,
                    }
                ),
                encoding="utf-8",
            )

            svc = EmpireGatewayService(
                data_dir=Path(td) / "state",
                evidence_dir=ev_dir,
                upstream_executor=lambda prompt, model: {"ok": True, "output": f"ok:{model}"},
                base_rpc_post=fake_base_rpc,
                egress_fetch_fn=fake_fetch,
                sandbox_max_per_ip_24h=2,
            )
            srv = ReuseThreadingHTTPServer(("127.0.0.1", 0), make_handler(svc))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"

                # 1) POST /v1/keys/sandbox -> mints emp_trial_* ($0.25) and enforces IP rate limit
                sb_keys: list[str] = []
                for _ in range(2):
                    req = urllib.request.Request(
                        f"{base}/v1/keys/sandbox",
                        data=b"{}",
                        headers={"Content-Type": "application/json", "X-Forwarded-For": "203.0.113.10"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req) as r:
                        self.assertEqual(r.status, 200)
                        d = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(d["ok"])
                    self.assertTrue(d["api_key"].startswith("emp_trial_"))
                    self.assertEqual(d["balance_usd"], "0.250000")
                    sb_keys.append(d["api_key"])
                # 3rd sandbox call from same IP -> 429 rate limited
                req3 = urllib.request.Request(
                    f"{base}/v1/keys/sandbox",
                    data=b"{}",
                    headers={"Content-Type": "application/json", "X-Forwarded-For": "203.0.113.10"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req3)
                self.assertEqual(ctx.exception.code, 429)
                ctx.exception.close()

                trial_key = sb_keys[0]

                # 2) Real V5-083 zero-egress proxy MISS -> HIT + SSRF fail-closed
                # Reject SSRF metadata IP with 400 & $0 charge
                bal_before_ssrf = svc.ledger.get_key_status(trial_key)["remaining_fraction"]
                ssrf_req = urllib.request.Request(
                    f"{base}/v1/egress-proxy/fetch",
                    data=json.dumps({"url": "http://169.254.169.254/latest/meta-data"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {trial_key}"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(ssrf_req)
                self.assertEqual(ctx.exception.code, 400)
                ctx.exception.close()
                self.assertEqual(svc.ledger.get_key_status(trial_key)["remaining_fraction"], bal_before_ssrf)

                # First fetch -> MISS (fetches upstream once)
                pub_url = "https://1.1.1.1/assets/demo.bin"
                ep_req1 = urllib.request.Request(
                    f"{base}/v1/egress-proxy/fetch",
                    data=json.dumps({"url": pub_url, "include_body": False}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {trial_key}"},
                    method="POST",
                )
                with urllib.request.urlopen(ep_req1) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("X-Empire-Egress-Cache"), "MISS")
                    self.assertEqual(int(r.headers.get("X-Empire-Bytes-Served")), len(sample_blob))
                    self.assertTrue(r.headers.get("X-Empire-AWS-Saved-USD"))
                    d1 = json.loads(r.read().decode("utf-8"))
                self.assertEqual(d1["cache_status"], "MISS")
                self.assertEqual(d1["upstream_bytes_fetched"], len(sample_blob))
                self.assertEqual(upstream_fetches, 1)

                # Second fetch -> HIT ($0 upstream egress, 0 upstream fetch!)
                with urllib.request.urlopen(ep_req1) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("X-Empire-Egress-Cache"), "HIT")
                    self.assertEqual(int(r.headers.get("X-Empire-Upstream-Bytes")), 0)
                    d2 = json.loads(r.read().decode("utf-8"))
                self.assertEqual(d2["cache_status"], "HIT")
                self.assertEqual(d2["upstream_bytes_fetched"], 0)
                self.assertEqual(d2["clearing"]["actual_cogs_usd"], "0.000000")
                self.assertEqual(upstream_fetches, 1)

                # GET /v1/egress-proxy?url=... streams exact raw cached bytes on HIT
                get_ep = urllib.request.Request(
                    f"{base}/v1/egress-proxy?url={urllib.parse.quote(pub_url, safe='')}",
                    headers={"Authorization": f"Bearer {trial_key}"},
                )
                with urllib.request.urlopen(get_ep) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("X-Empire-Egress-Cache"), "HIT")
                    self.assertEqual(r.read(), sample_blob)
                self.assertEqual(upstream_fetches, 1)

                # 3) POST /v1/keys/mint-x402 validation, exact Fraction mint & replay rejection (409)
                bad_tx = urllib.request.Request(
                    f"{base}/v1/keys/mint-x402",
                    data=json.dumps({"tx_hash": "not-a-tx", "label": "bad"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_tx)
                self.assertEqual(ctx.exception.code, 400)
                ctx.exception.close()

                ok_tx = urllib.request.Request(
                    f"{base}/v1/keys/mint-x402",
                    data=json.dumps({"tx_hash": tx_valid, "label": "whale_x402"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(ok_tx) as r:
                    self.assertEqual(r.status, 200)
                    minted = json.loads(r.read().decode("utf-8"))
                self.assertTrue(minted["ok"])
                self.assertTrue(minted["api_key"].startswith("emp_live_"))
                self.assertEqual(minted["balance_usd"], "5.250000")

                # Replay of same tx_hash MUST be rejected with 409
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(ok_tx)
                self.assertEqual(ctx.exception.code, 409)
                ctx.exception.close()

                # 4) GET /audit/apify.com (<50KB HTML) + POST /v1/contingency/engage
                with urllib.request.urlopen(f"{base}/audit/apify.com") as r:
                    self.assertEqual(r.status, 200)
                    audit_html = r.read().decode("utf-8")
                self.assertLess(len(audit_html.encode("utf-8")), 50_000)
                self.assertIn("apify.com", audit_html)
                self.assertIn("d12345.cloudfront.net", audit_html)
                self.assertIn("cloudflare_r2_bucket", audit_html)

                eng_req = urllib.request.Request(
                    f"{base}/v1/contingency/engage",
                    data=json.dumps(
                        {
                            "domain": "apify.com",
                            "contact_name": "Jane Infra",
                            "contact_email": "cto@apify.com",
                            "company_name": "Apify",
                            "detected_cloud": "aws_s3_cloudfront",
                            "contingency_bps": 4000,
                            "monthly_egress_gb": 150000,
                            "evidence_sha256": "a" * 64,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(eng_req) as r:
                    self.assertEqual(r.status, 200)
                    eng = json.loads(r.read().decode("utf-8"))
                self.assertTrue(eng["ok"])
                self.assertEqual(eng["upfront_fee_usd"], 0)
                self.assertEqual(eng["contingency_fee_pct"], 40.0)
                self.assertIsNotNone(svc.ledger.get_contingency_engagement(eng["engagement_id"]))

                # 5) Mounted Engine 4 live HTTP routes (/coop/install.sh, /v1/coop/*, /v1/warrant/*)
                with urllib.request.urlopen(f"{base}/coop/install.sh") as r:
                    self.assertEqual(r.status, 200)
                    sh_txt = r.read().decode("utf-8")
                self.assertTrue(sh_txt.startswith("#!/usr/bin/env bash"))

                w_req = urllib.request.Request(
                    f"{base}/v1/warrant/apply",
                    data=json.dumps(
                        {
                            "beneficiary": "edge_agent_team",
                            "pledged_endpoint": "https://1.1.1.1/mcp",
                            "credit_limit_usd": "500",
                            "royalty_bps": 2500,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(w_req) as r:
                    self.assertEqual(r.status, 200)
                    w_out = json.loads(r.read().decode("utf-8"))
                self.assertTrue(w_out["ok"])
                self.assertTrue(w_out["api_key"].startswith("emp_warrant_"))

                self.assertTrue(svc.ledger.verify_conservation()["ok"])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
