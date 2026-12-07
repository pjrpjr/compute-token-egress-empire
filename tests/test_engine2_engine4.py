"""Comprehensive verification suite for Engine 2 (DePIN Harvester) & Engine 4 (Credit Co-Op & Warrant Bank)."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

from core_cost_crusher.exact_ledger import ExactEmpireLedger
from engine2_depin_emission_harvester.depin_miner_orchestrator import (
    DePINAutoStakingController,
    generate_top_roi_miner_bundle,
)
from engine2_depin_emission_harvester.depin_subnet_scanner import (
    compute_subnet_roi_rows,
    parse_taostats_rsc_html,
)
from engine4_credit_coop_warrant_bank.compute_warrant_bank import (
    ComputeWarrantBank,
    allocate_exact_10000_bps_waterfall,
    build_warrant_waterfall_contract,
)
from engine4_credit_coop_warrant_bank.credit_coop_originator import (
    BlindCoopPodScheduler,
    parse_sec_form_d_xml,
    screen_compliance_and_zero_credentials,
    verify_canary_integrity,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestEngine2AndEngine4(unittest.TestCase):
    def test_01_exact_fraction_warrant_waterfall_conservation(self) -> None:
        # 1) Prime gross_micros & odd royalty_bps across 20%-35% window: zero lost micros
        for bps in (2000, 2333, 2500, 2777, 3333, 3500):
            for gross_rev in (Fraction(1000, 3), Fraction(77777, 100), Fraction(1, 7), Fraction(400, 1)):
                contract = build_warrant_waterfall_contract(
                    beneficiary="alpha_quant_bot",
                    pledged_endpoint="https://agent.alphaquant.example.org/mcp",
                    credit_limit_usd=Fraction(500, 1),
                    royalty_bps=bps,
                    downstream_settled_revenue_usd=gross_rev,
                    previous_collected_usd=Fraction(450, 1),
                    export_task_label="public_sec_filing_classification",
                    pod_barter_offers=[
                        {"node_id": "p1", "offers_asset": "aws_gpu", "wants_asset": "r2_egress"},
                        {"node_id": "p2", "offers_asset": "r2_egress", "wants_asset": "tsa_notary"},
                        {"node_id": "p3", "offers_asset": "tsa_notary", "wants_asset": "aws_gpu"},
                    ],
                )
                self.assertTrue(contract["ok"], msg=f"bps={bps}, rev={gross_rev}")
                self.assertEqual(contract["total_waterfall_bps"], 10_000)
                self.assertTrue(contract["micro_conservation_verified"])
                self.assertTrue(contract["fraction_conservation_verified"])
                self.assertEqual(len(contract["warrant_contract_sha256"]), 64)

                # Verify Cash-Mouth Myerson Escrow payload compatibility
                cm = contract["cash_mouth_escrow_payload"]
                self.assertEqual(cm["card_id"], "cash_mouth_myerson_menu_escrow")
                self.assertEqual(sum(r["bps"] for r in cm["waterfall"]), 10_000)
                alloc = allocate_exact_10000_bps_waterfall(
                    gross_micros=cm["gross_micros"], recipients=cm["waterfall"]
                )
                self.assertEqual(sum(a["amount_micros"] for a in alloc), cm["gross_micros"])

                # Verify empire_compute_warrant_waterfall_v1 payload compatibility
                bz = contract["bazaar_warrant_card_payload"]
                self.assertEqual(bz["card_id"], "empire_compute_warrant_waterfall_v1")
                self.assertEqual(bz["royalty_bps"], bps)

        # 2) Verify principal repayment -> perpetual warrant upside boundary in live SQLite WAL ledger
        with tempfile.TemporaryDirectory() as td:
            ledger = ExactEmpireLedger(Path(td) / "warrant_bank.sqlite3")
            bank = ComputeWarrantBank(ledger)
            w = bank.originate_warrant_credit(
                beneficiary="foundry_agent_x",
                credit_limit_usd=Fraction(500, 1),
                royalty_bps=2500,
                pledged_endpoint="https://agentx.example.org/mcp",
            )
            self.assertTrue(w["ok"])
            self.assertEqual(len(w["warrant_contract_sha256"]), 64)

            # Settle $1800 -> $450 royalty (reduces remaining principal from $500 to $50)
            s1 = bank.settle_beneficiary_revenue_waterfall(
                warrant_id=w["warrant_id"],
                gross_external_revenue_usd=Fraction(1800, 1),
            )
            self.assertTrue(s1["ok"])
            self.assertEqual(s1["royalty_captured_usd"], "450.000000")
            self.assertEqual(s1["principal_repaid_now_usd"], "450.000000")
            self.assertEqual(s1["perpetual_warrant_upside_now_usd"], "0.000000")
            self.assertEqual(s1["remaining_principal_usd"], "50.000000")

            # Settle $400 -> $100 royalty ($50 clears remaining principal + $50 perpetual upside!)
            s2 = bank.settle_beneficiary_revenue_waterfall(
                warrant_id=w["warrant_id"],
                gross_external_revenue_usd=Fraction(400, 1),
            )
            self.assertTrue(s2["ok"])
            self.assertEqual(s2["principal_repaid_now_usd"], "50.000000")
            self.assertEqual(s2["perpetual_warrant_upside_now_usd"], "50.000000")
            self.assertEqual(s2["remaining_principal_usd"], "0.000000")
            self.assertEqual(s2["beneficiary_net_usd"], "300.000000")

            cons = ledger.verify_conservation()
            self.assertTrue(cons["ok"])
            self.assertEqual(cons["net_sum_exact"], "0")

        # 3) Reject out-of-window royalty bps and SSRF endpoints
        self.assertFalse(
            build_warrant_waterfall_contract(
                beneficiary="bad_bps",
                pledged_endpoint="https://agent.example.org/mcp",
                credit_limit_usd=Fraction(100, 1),
                royalty_bps=1500,
            )["ok"]
        )
        self.assertFalse(
            build_warrant_waterfall_contract(
                beneficiary="bad_bps_hi",
                pledged_endpoint="https://agent.example.org/mcp",
                credit_limit_usd=Fraction(100, 1),
                royalty_bps=4000,
            )["ok"]
        )
        self.assertFalse(
            build_warrant_waterfall_contract(
                beneficiary="ssrf_host",
                pledged_endpoint="https://169.254.169.254/latest/meta-data",
                credit_limit_usd=Fraction(100, 1),
                royalty_bps=2500,
            )["ok"]
        )
        with self.assertRaises(TypeError):
            build_warrant_waterfall_contract(
                beneficiary="no_float",
                pledged_endpoint="https://agent.example.org/mcp",
                credit_limit_usd=100.5,  # type: ignore[arg-type]
                royalty_bps=2500,
            )

    def test_02_3hop_zero_cash_barter_rings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = ExactEmpireLedger(Path(td) / "barter.sqlite3")
            coop = BlindCoopPodScheduler(ledger)
            offers = [
                {"node_id": "pod_aws", "offers_asset": "aws_h100_gpu", "wants_asset": "cloudflare_r2_egress"},
                {"node_id": "pod_cf", "offers_asset": "cloudflare_r2_egress", "wants_asset": "gcp_tpu_v5"},
                {"node_id": "pod_gcp", "offers_asset": "gcp_tpu_v5", "wants_asset": "aws_h100_gpu"},
                # Disconnected node must NOT form a cycle
                {"node_id": "pod_orphan", "offers_asset": "azure_cpu", "wants_asset": "oracle_storage"},
            ]
            res = coop.solve_nhop_barter_cycle(offers)
            self.assertTrue(res["ok"])
            # Canonical rotation deduplication: exactly 1 unique 3-hop ring
            self.assertEqual(res["cycles_found"], 1)
            self.assertEqual(res["matched_cycles"][0], ["pod_aws", "pod_cf", "pod_gcp"])
            self.assertEqual(res["net_cash_settlement_usd"], "0.000000")
            self.assertEqual(res["cycle_details"][0]["hop_count"], 3)

    def test_03_blind_pod_handshake_and_canary_pass_fail_slashing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = ExactEmpireLedger(Path(td) / "canary.sqlite3")
            bank = ComputeWarrantBank(ledger)
            coop = BlindCoopPodScheduler(ledger)

            # 1) Cryptographic blind-pod onboarding handshake
            chal = bank.issue_blind_pod_challenge(
                partner_label="yc_s25_ai_lab",
                cloud_vendor="aws",
                endpoint_url="https://blind-pod.yc-lab.example.org/v1/exec",
                export_task_label="public_benchmark_inference",
                jurisdiction_code="US",
            )
            self.assertTrue(chal["ok"])
            expected_resp = chal["expected_canary_response_template"]

            # Valid canary response -> signed onboarding certificate
            cert = bank.verify_blind_pod_handshake(
                challenge_packet=chal,
                observed_response=expected_resp,
                observed_latency_ms=85.0,
            )
            self.assertTrue(cert["ok"])
            self.assertTrue(cert["onboarding_certificate"]["zero_master_credentials_verified"])
            self.assertTrue(cert["onboarding_certificate"]["export_control_cleared"])
            self.assertTrue(cert["onboarding_certificate"]["canary_verified"])

            # Wrong canary response -> fail-closed
            bad_resp = bank.verify_blind_pod_handshake(
                challenge_packet=chal,
                observed_response={"cheated": "cheap_model_substitution"},
                observed_latency_ms=85.0,
            )
            self.assertFalse(bad_resp["ok"])
            self.assertEqual(bad_resp["error"], "handshake_canary_failed")

            # Tampered HMAC -> fail-closed
            tampered = copy.deepcopy(chal)
            tampered["challenge"]["partner_label"] = "evil_spoof"
            bad_hmac = bank.verify_blind_pod_handshake(
                challenge_packet=tampered,
                observed_response=expected_resp,
            )
            self.assertFalse(bad_hmac["ok"])
            self.assertEqual(bad_hmac["error"], "invalid_challenge_hmac")

            # Expired challenge -> fail-closed
            expired = bank.verify_blind_pod_handshake(
                challenge_packet=chal,
                observed_response=expected_resp,
                now_epoch=int(chal["challenge"]["expires_at_epoch"]) + 10,
            )
            self.assertFalse(expired["ok"])
            self.assertEqual(expired["error"], "challenge_expired")

            # 2) Pod canary pass + 3 consecutive canary failures -> automatic quarantine slashing
            pod = coop.register_coop_pod(
                partner_label="startup_pod_1",
                cloud_vendor="gcp",
                endpoint_url="http://127.0.0.1:19999/pod",
                discount_bps=8500,
                credit_cap_usd=Fraction(500, 1),
                allow_private_for_test=True,
            )
            self.assertTrue(pod["ok"])
            pid = pod["pod_id"]

            canary_probe = verify_canary_integrity(
                expected_canonical_sha256="6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
                observed_payload=1,
                latency_ms=30.0,
            )
            self.assertTrue(canary_probe["ok"])
            ok_disp = coop.dispatch_blind_workload(
                pod_id=pid,
                workload_payload={"task": "json_extract"},
                retail_value_usd=Fraction(100, 1),
                canary_expected_sha256=canary_probe["expected_sha256"],
                observed_output=1,
            )
            self.assertTrue(ok_disp["ok"])

            # 3 failed canary checks quarantine the pod
            for fail_idx in range(1, 4):
                bad_disp = coop.dispatch_blind_workload(
                    pod_id=pid,
                    workload_payload={"task": "json_extract"},
                    retail_value_usd=Fraction(50, 1),
                    canary_expected_sha256=canary_probe["expected_sha256"],
                    observed_output=999,
                )
                self.assertFalse(bad_disp["ok"])
                self.assertEqual(bad_disp["error"], "canary_verification_failed")
                self.assertEqual(bad_disp["canary_fails"], fail_idx)

            status = coop.get_pod_status(pid)
            self.assertIsNotNone(status)
            assert status is not None
            self.assertEqual(status["status"], "quarantined")
            self.assertEqual(status["canary_passes"], 1)
            self.assertEqual(status["canary_fails"], 3)

            # Quarantined pod rejects subsequent workloads even with valid canary
            blocked_after = coop.dispatch_blind_workload(
                pod_id=pid,
                workload_payload={"task": "json_extract"},
                retail_value_usd=Fraction(10, 1),
                canary_expected_sha256=canary_probe["expected_sha256"],
                observed_output=1,
            )
            self.assertFalse(blocked_after["ok"])
            self.assertEqual(blocked_after["error"], "pod_not_active_or_missing")

            cons = ledger.verify_conservation()
            self.assertTrue(cons["ok"])
            self.assertEqual(cons["net_sum_exact"], "0")

    def test_04_export_control_ofac_itar_and_zero_credential_rejection(self) -> None:
        # Sanctioned jurisdictions
        for jur in ("KP", "IR", "SY", "CU", "RU", "BY"):
            ok, reason = screen_compliance_and_zero_credentials({"task": "benign"}, jurisdiction_code=jur)
            self.assertFalse(ok)
            self.assertIn("ofac_sanctioned_jurisdiction", reason)

        # ITAR / weapon / PII terms
        for bad_term in ("itar_restricted_sim", "missile_guidance_opt", "bioweapon_fold", "raw_customer_pii"):
            ok, reason = screen_compliance_and_zero_credentials({"task": bad_term}, jurisdiction_code="US")
            self.assertFalse(ok)
            self.assertIn("compliance_blocked", reason)

        # Master credential leaks strictly forbidden
        for cred_payload in (
            {"aws_key": "AKIAIOSFODNN7EXAMPLE"},
            {"secret": "aws_secret_access_key=abc"},
            {"pem": "-----BEGIN PRIVATE KEY-----\nMIIE..."},
        ):
            ok, reason = screen_compliance_and_zero_credentials(cred_payload, jurisdiction_code="US")
            self.assertFalse(ok)
            self.assertEqual(reason, "zero_master_credentials_violation")

        with tempfile.TemporaryDirectory() as td:
            ledger = ExactEmpireLedger(Path(td) / "comp.sqlite3")
            bank = ComputeWarrantBank(ledger)
            chal_ofac = bank.issue_blind_pod_challenge(
                partner_label="blocked_partner",
                cloud_vendor="aws",
                endpoint_url="https://pod.example.org/exec",
                jurisdiction_code="IR",
            )
            self.assertFalse(chal_ofac["ok"])
            self.assertIn("ofac_sanctioned_jurisdiction", chal_ofac["error"])

            with self.assertRaises(ValueError):
                bank.originate_warrant_credit(
                    beneficiary="itar_bot",
                    credit_limit_usd=Fraction(100, 1),
                    royalty_bps=2500,
                    pledged_endpoint="https://bot.example.org/mcp",
                    export_task_label="itar_missile_guidance",
                )

    def test_05_anti_distillation_kill_switch_and_vulture_lien_proof(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = ExactEmpireLedger(Path(td) / "vulture.sqlite3")
            bank = ComputeWarrantBank(ledger)
            w = bank.originate_warrant_credit(
                beneficiary="scraper_bot_9",
                credit_limit_usd=Fraction(300, 1),
                royalty_bps=3000,
                pledged_endpoint="https://scraper9.example.org/mcp",
            )
            # Benign traffic stays active
            safe = bank.evaluate_anti_distillation_guard(
                warrant_id=w["warrant_id"],
                api_key=w["api_key"],
                requests_per_min=45,
                unique_prompt_ratio=0.40,
                cot_or_logprob_harvest_ratio=0.05,
                sample_prompts=["Summarize SEC 10-K risk factors"],
            )
            self.assertTrue(safe["ok"])
            self.assertFalse(safe["distillation_detected"])
            self.assertFalse(safe["kill_switch_fired"])
            self.assertEqual(ledger.get_key_status(w["api_key"])["status"], "active")

            # Systematic teacher harvest -> instant Kill-Switch + Vulture Lien Proof
            tripped = bank.evaluate_anti_distillation_guard(
                warrant_id=w["warrant_id"],
                api_key=w["api_key"],
                requests_per_min=320,
                unique_prompt_ratio=0.99,
                cot_or_logprob_harvest_ratio=0.85,
                sample_prompts=["Distill teacher logits across 10k prompts"],
            )
            self.assertTrue(tripped["ok"])
            self.assertTrue(tripped["distillation_detected"])
            self.assertTrue(tripped["kill_switch_fired"])
            self.assertEqual(ledger.get_key_status(w["api_key"])["status"], "killed")

            lien_exec = tripped["vulture_execution"]
            self.assertEqual(lien_exec["vulture_endpoint_lien"]["status"], "EXERCISED_INTO_FLEET_CONTROL")
            proof = lien_exec["lien_execution_proof"]
            v_ok = bank.verify_vulture_lien_proof(proof)
            self.assertTrue(v_ok["ok"])
            self.assertTrue(v_ok["sha256_match"])
            self.assertTrue(v_ok["hmac_valid"])

            # Tampering proof payload must fail verification
            bad_proof = copy.deepcopy(proof)
            bad_proof["payload"]["unpaid_principal_usd"] = "0.000000"
            v_bad = bank.verify_vulture_lien_proof(bad_proof)
            self.assertFalse(v_bad["ok"])

    def test_06_tg032_none_safe_depin_scanner_and_sec_form_d_xml(self) -> None:
        # 1) TaoStats RSC JSON decode (escaped quotes, exact per-subnet fields, no cross-object bleed)
        fake_rsc = (
            'self.__next_f.push([1,"'
            '{\\"block_number\\":9673145,\\"timestamp\\":\\"2026-12-07T22:20:00.000Z\\",\\"netuid\\":64,'
            '\\"owner\\":{\\"ss58\\":\\"5abc\\"},\\"neuron_registration_cost\\":\\"500000\\",'
            '\\"max_neurons\\":256,\\"active_keys\\":256,\\"active_validators\\":14,\\"active_miners\\":17,'
            '\\"emission\\":\\"7443073\\",\\"miner_share\\":\\"0.41\\",\\"incentive_burn\\":\\"0.10\\",'
            '\\"registration_allowed\\":true}'
            ',{\\"block_number\\":9673145,\\"timestamp\\":\\"2026-12-07T22:20:00.000Z\\",\\"netuid\\":99,'
            '\\"owner\\":{\\"ss58\\":\\"5def\\"},\\"neuron_registration_cost\\":null,'
            '\\"max_neurons\\":256,\\"active_keys\\":256,\\"active_validators\\":3,\\"active_miners\\":0,'
            '\\"emission\\":\\"5000000\\",\\"miner_share\\":null,\\"incentive_burn\\":\\"0\\",'
            '\\"registration_allowed\\":true}'
            ',{\\"netuid\\":64,\\"subnet_name\\":\\"Chutes\\",\\"github_repo\\":\\"https://github.com/chutesai/chutes\\",\\"subnet_url\\":\\"https://chutes.ai\\"}'
            '"])'
        )
        parsed = parse_taostats_rsc_html(fake_rsc)
        self.assertIn(64, parsed)
        self.assertIn(99, parsed)
        self.assertEqual(parsed[64]["active_miners"], 17)
        self.assertEqual(parsed[64]["reg_cost_rao"], 500000)
        self.assertEqual(parsed[99]["active_miners"], 0)
        self.assertIsNone(parsed[99]["reg_cost_rao"])

        # 2) TG-032 strict None-safety when upstream fields are missing (ZERO synthetic fallbacks!)
        rows_missing = compute_subnet_roi_rows(
            subnets_raw=parsed,
            tao_usd=None,
            daily_empire_crushed_usd=None,
        )
        by_id = {r["netuid"]: r for r in rows_missing}
        self.assertIsNone(by_id[64]["daily_emission_usd"])
        self.assertIsNone(by_id[64]["est_miner_gross_daily_usd"])
        self.assertIsNone(by_id[64]["est_net_daily_usd"])
        self.assertIsNone(by_id[64]["registration_burn_usd"])
        self.assertIsNone(by_id[64]["payback_days"])

        # 3) With live prices: SN64 computes exact incentive_burn-adjusted ROI; SN99 (0 active_miners / None reg_cost) stays None!
        rows_live = compute_subnet_roi_rows(
            subnets_raw=parsed,
            tao_usd=150.0,
            daily_empire_crushed_usd=0.10,
        )
        live_by_id = {r["netuid"]: r for r in rows_live}
        sn64 = live_by_id[64]
        self.assertAlmostEqual(sn64["effective_miner_share"], 0.369, places=6)
        self.assertIsNotNone(sn64["est_net_daily_usd"])
        self.assertGreater(sn64["est_net_daily_usd"], 0.0)
        self.assertIsNotNone(sn64["payback_days"])
        sn99 = live_by_id[99]
        self.assertIsNone(sn99["est_miner_gross_daily_usd"])
        self.assertIsNone(sn99["est_net_daily_usd"])
        self.assertIsNone(sn99["registration_burn_usd"])
        self.assertIsNone(sn99["payback_days"])

        # 4) SEC EDGAR Form D XML parser: operating tech startup parsed; Pooled Investment Fund excluded; Indefinite -> None
        tech_xml = """<?xml version="1.0"?>
        <edgarSubmission>
          <primaryIssuer>
            <entityName>VectorCompute AI, Inc.</entityName>
            <entityType>Corporation</entityType>
            <jurisdictionOfInc>DELAWARE</jurisdictionOfInc>
            <issuerAddress><city>San Francisco</city><stateOrCountry>CA</stateOrCountry></issuerAddress>
            <yearOfInc><withinFiveYears>true</withinFiveYears><value>2024</value></yearOfInc>
          </primaryIssuer>
          <relatedPersonsList>
            <relatedPersonInfo><relatedPersonName><firstName>Ada</firstName><lastName>Lovelace</lastName></relatedPersonName></relatedPersonInfo>
          </relatedPersonsList>
          <offeringData>
            <industryGroup><industryGroupType>Other Technology</industryGroupType></industryGroup>
            <typeOfFiling><dateOfFirstSale><value>2026-07-01</value></dateOfFirstSale></typeOfFiling>
            <offeringSalesAmounts>
              <totalOfferingAmount>4500000</totalOfferingAmount>
              <totalAmountSold>3200000</totalAmountSold>
              <totalRemaining>1300000</totalRemaining>
            </offeringSalesAmounts>
            <investors><totalNumberAlreadyInvested>7</totalNumberAlreadyInvested></investors>
          </offeringData>
        </edgarSubmission>"""
        rec = parse_sec_form_d_xml(
            tech_xml,
            cik="0001999999",
            adsh="0001999999-26-000001",
            file_date="2026-07-15",
            sec_filing_url="https://www.sec.gov/Archives/edgar/data/1999999/000199999926000001/primary_doc.xml",
        )
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["entity_name"], "VectorCompute AI, Inc.")
        self.assertEqual(rec["total_offering_amount_usd"], 4_500_000)
        self.assertEqual(rec["total_amount_sold_usd"], 3_200_000)
        self.assertEqual(rec["investors_count"], 7)
        self.assertEqual(rec["executives"], ["Ada Lovelace"])

        fund_xml = tech_xml.replace("Other Technology", "Pooled Investment Fund").replace("VectorCompute AI, Inc.", "Alpha AI Fund LP")
        self.assertIsNone(
            parse_sec_form_d_xml(
                fund_xml,
                cik="0001999998",
                adsh="0001999998-26-000001",
                file_date="2026-07-15",
                sec_filing_url="https://www.sec.gov/Archives/edgar/data/1999998/000199999826000001/primary_doc.xml",
            )
        )

    def test_07_miner_bundle_self_test_and_wave2_gatekeeper(self) -> None:
        sample_scan = {
            "top_profitable_subnets": [
                {
                    "network": "bittensor",
                    "netuid": 113,
                    "subnet_name": "Elo",
                    "registration_allowed": True,
                    "active_miners": 1,
                    "reg_cost_rao": 999_999_999,
                    "registration_burn_tao": 1.0,
                    "registration_burn_usd": 153.33,
                    "est_net_daily_usd": 3342.38,
                    "payback_days": 0.0459,
                }
            ],
            "wave2_min_stake_threshold_usd": 153.33,
        }
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "miner_bundle_sn113"
            bundle = generate_top_roi_miner_bundle(scan_report=sample_scan, output_dir=bdir)
            self.assertTrue(bundle["ok"])
            self.assertEqual(bundle["subnet_id"], "sn113")
            for fname in (
                "Dockerfile",
                "empire_depin_miner.py",
                "empire-miner-sn113.service",
                "healthcheck.sh",
                "wave2_roi_gatekeeper.py",
                "miner_config.json",
            ):
                fp = bdir / fname
                self.assertTrue(fp.is_file(), msg=f"missing {fname}")

            # Execute generated miner --dry-run self-test
            env_python = sys.executable
            p1 = subprocess.run(
                [env_python, str(bdir / "empire_depin_miner.py"), "--dry-run"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, msg=p1.stderr)
            out1 = json.loads(p1.stdout)
            self.assertTrue(out1["ok"])
            self.assertTrue(all(out1["checks"].values()))

            # Execute healthcheck.sh --self-test
            p2 = subprocess.run(
                ["sh", str(bdir / "healthcheck.sh"), "--self-test"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, msg=p2.stderr)

            # Execute wave2_roi_gatekeeper.py
            p3 = subprocess.run(
                [env_python, str(bdir / "wave2_roi_gatekeeper.py")],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(p3.returncode, 0, msg=p3.stderr)
            gk = json.loads(p3.stdout)
            self.assertTrue(gk["ok"])
            self.assertTrue(gk["roi_gate_passed"])
            self.assertEqual(gk["mode"], "WAVE1_RESERVE_ACCUMULATING")

            # Verify DePINAutoStakingController state transitions: unfunded -> funded -> ROI rejected -> missing threshold
            ledger = ExactEmpireLedger(Path(td) / "wave2.sqlite3")
            ctrl = DePINAutoStakingController(ledger)
            r_unfunded = ctrl.evaluate_wave2_readiness(scan_report=sample_scan)
            self.assertFalse(r_unfunded["ready_to_ignite_wave2"])
            self.assertEqual(r_unfunded["mode"], "WAVE1_RESERVE_ACCUMULATING")

            ledger.post_balanced(
                tx_id="fund_depin_wave2",
                kind="wave1_profit_allocation",
                debits={"external_cash_in": Fraction(200, 1)},
                credits={"depin_staking_reserve": Fraction(200, 1)},
            )
            r_funded = ctrl.evaluate_wave2_readiness(scan_report=sample_scan)
            self.assertTrue(r_funded["ready_to_ignite_wave2"])
            self.assertEqual(r_funded["mode"], "AUTO_FUNDED_READY")
            self.assertEqual(r_funded["shortfall_usd"], "0.000000")

            r_missing = ctrl.evaluate_wave2_readiness(scan_report={"top_profitable_subnets": []})
            self.assertEqual(r_missing["mode"], "AWAITING_LIVE_THRESHOLD")

            closed_scan = copy.deepcopy(sample_scan)
            closed_scan["top_profitable_subnets"][0]["registration_allowed"] = False
            r_closed = ctrl.evaluate_wave2_readiness(scan_report=closed_scan)
            self.assertEqual(r_closed["mode"], "ROI_GATE_REJECTED")
            self.assertFalse(r_closed["ready_to_ignite_wave2"])

    def test_08_live_evidence_artifacts_present_and_non_synthetic(self) -> None:
        depin_path = REPO_ROOT / "evidence" / "depin_live_roi_table.json"
        cohort_path = REPO_ROOT / "evidence" / "live_credit_coop_cohorts.json"
        if not depin_path.is_file() and not cohort_path.is_file():
            self.skipTest("gitignored evidence/ artifacts absent in clean CI checkout")
        self.assertTrue(depin_path.is_file(), msg="missing evidence/depin_live_roi_table.json")
        depin = json.loads(depin_path.read_text(encoding="utf-8"))
        self.assertTrue(depin.get("ok"))
        self.assertTrue((depin.get("subtensor_finney_rpc") or {}).get("ok"))
        self.assertGreaterEqual(len(depin.get("top_profitable_subnets") or []), 5)
        top = depin["top_profitable_subnets"][0]
        self.assertIsNotNone(top.get("active_miners"))
        self.assertIsNotNone(top.get("reg_cost_rao"))
        self.assertIsNotNone(top.get("est_net_daily_usd"))
        self.assertIsNotNone(top.get("payback_days"))
        self.assertEqual(len(depin.get("evidence_sha256") or ""), 64)

        self.assertTrue(cohort_path.is_file(), msg="missing evidence/live_credit_coop_cohorts.json")
        cohorts = json.loads(cohort_path.read_text(encoding="utf-8"))
        self.assertTrue(cohorts.get("ok"))
        sec_rows = cohorts.get("sec_form_d_cohorts") or []
        self.assertGreaterEqual(len(sec_rows), 3)
        for row in sec_rows:
            self.assertEqual(len(str(row.get("cik") or "")), 10)
            self.assertIn("sec.gov/Archives/edgar/data/", str(row.get("url") or ""))
            self.assertEqual(len(str(row.get("xml_sha256") or "")), 64)


if __name__ == "__main__":
    unittest.main()
