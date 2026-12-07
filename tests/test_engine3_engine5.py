"""Comprehensive verification suite for Engine 3 (Outage/TTC Veritas Radar) & Engine 5 (Whale Hunter/SLA/Outreach)."""
from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core_cost_crusher.net_guard import sha256_hex, ssrf_validate_url
from engine3_outage_ttc_short_alpha.outage_ttc_radar import (
    _parse_aws_currentevents,
    _parse_gcp_incidents,
    _parse_rss_incidents,
    _parse_statuspage_incidents,
    measure_ttc_amplification,
    run_outage_ttc_sweep,
)
from engine5_egress_sla_whale_hunter.sla_refund_claim_builder import (
    build_sla_claim_from_live_incidents,
    build_sla_refund_claim,
    extract_live_incident_windows_for_cloud,
    verify_rfc3161_receipt_structure,
)
from engine5_egress_sla_whale_hunter.whale_contingency_closer import (
    DEFAULT_PORTAL_URL,
    DEFAULT_X402_TERRAFORM_MCP,
    dispatch_live_outreach_email,
    is_verified_corporate_email,
    prepare_whale_contingency_packet,
)
from engine5_egress_sla_whale_hunter.whale_egress_scanner import (
    _classify_cloud_signals,
    _extract_host,
    _is_candidate_corporate_domain,
    fingerprint_domain_egress,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = REPO_ROOT / "evidence"


class TestEngine3AndEngine5(unittest.TestCase):
    def test_01_ssrf_fail_closed_and_host_sanitization(self) -> None:
        blocked_urls = (
            "http://127.0.0.1:8080/admin",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://192.168.1.1/router",
            "https://[::1]/secret",
            "https://localhost/status",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
        )
        for bad in blocked_urls:
            ok, reason = ssrf_validate_url(bad)
            self.assertFalse(ok, f"SSRF guard failed to block {bad} ({reason})")

        self.assertEqual(_extract_host("https://www.HeyGen.com/pricing?x=1"), "heygen.com")
        self.assertEqual(_extract_host("127.0.0.1"), "")
        self.assertEqual(_extract_host("not a host!"), "")
        self.assertFalse(_is_candidate_corporate_domain("github.com"))
        self.assertFalse(_is_candidate_corporate_domain("foo.vercel.app"))
        self.assertTrue(_is_candidate_corporate_domain("heygen.com"))

        invalid_probe = fingerprint_domain_egress("http://127.0.0.1:9999/")
        self.assertFalse(invalid_probe["ok"])
        self.assertEqual(invalid_probe["error"], "invalid_domain")

    def test_02_cloud_signal_classifier_non_toy(self) -> None:
        c_aws, exp_aws, sig_aws = _classify_cloud_signals(
            ["d123abc.cloudfront.net"], {"x-amz-cf-id": "abc123==", "via": "1.1 x.cloudfront.net (CloudFront)"}
        )
        self.assertEqual(c_aws, "aws_s3_cloudfront")
        self.assertTrue(exp_aws)
        self.assertIn("cloudfront", sig_aws)

        c_gcp, exp_gcp, _ = _classify_cloud_signals(["c.storage.googleapis.com"], {"x-goog-generation": "12345"})
        self.assertEqual(c_gcp, "gcp_gcs")
        self.assertTrue(exp_gcp)

        c_az, exp_az, _ = _classify_cloud_signals(["assets.azureedge.net"], {"x-azure-ref": "0ref123"})
        self.assertEqual(c_az, "azure_blob")
        self.assertTrue(exp_az)

        c_cf, exp_cf, _ = _classify_cloud_signals([], {"server": "cloudflare", "cf-ray": "abc-ORD"})
        self.assertEqual(c_cf, "other_or_cloudflare")
        self.assertFalse(exp_cf)

    def test_03_engine3_incident_parsers_and_private_veritas_schema(self) -> None:
        aws_sample = json.dumps(
            [
                {
                    "date": "1772369485",
                    "arn": "arn:aws:health:us-east-1::event/S3/TEST",
                    "region_name": "N. Virginia",
                    "status": "3",
                    "service_name": "Amazon S3",
                    "summary": "Elevated error rates",
                    "event_log": [{"timestamp": "1772369485", "status": "3"}],
                }
            ]
        ).encode("utf-16")
        ind, _, act, wins = _parse_aws_currentevents("https://health.aws.amazon.com/public/currentevents", aws_sample, "a" * 64)
        self.assertEqual(ind, "major")
        self.assertEqual(act, 1)
        self.assertEqual(wins[0]["provider"], "aws")
        self.assertGreater(wins[0]["duration_minutes"], 0.0)

        gcp_ind, _, gcp_act, gcp_wins = _parse_gcp_incidents(
            "https://status.cloud.google.com/incidents.json",
            [
                {
                    "id": "gcp-1",
                    "service_name": "Cloud Storage",
                    "external_desc": "GCS latency spike",
                    "severity": "medium",
                    "begin": "2026-12-07T10:00:00Z",
                    "end": "2026-12-07T11:15:00Z",
                    "uri": "incidents/gcp-1",
                }
            ],
            "b" * 64,
        )
        self.assertEqual(gcp_ind, "none")
        self.assertEqual(gcp_act, 0)
        self.assertEqual(gcp_wins[0]["duration_minutes"], 75.0)
        self.assertEqual(gcp_wins[0]["window_iso"], "2026-12-07T10:00:00Z/2026-12-07T11:15:00Z")

        sp_ind, _, sp_act, sp_wins = _parse_statuspage_incidents(
            "openai",
            "https://status.openai.com/api/v2/incidents.json",
            {
                "incidents": [
                    {
                        "id": "oi-1",
                        "name": "API elevated errors",
                        "status": "investigating",
                        "impact": "major",
                        "started_at": "2026-12-07T20:00:00Z",
                    }
                ]
            },
            "c" * 64,
        )
        self.assertEqual(sp_ind, "major")
        self.assertEqual(sp_act, 1)
        self.assertEqual(sp_wins[0]["status"], "active")

        rss_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel><item>
          <title>[RESOLVED] CloudFront Issue</title>
          <pubDate>Tue, 15 Sep 2026 03:27:10 GMT</pubDate>
          <guid>cf-1</guid>
        </item></channel></rss>"""
        r_ind, _, r_act, r_wins = _parse_rss_incidents("aws", "https://status.aws.amazon.com/rss/cloudfront.rss", rss_xml, "d" * 64)
        self.assertEqual(r_ind, "none")
        self.assertEqual(r_act, 0)
        self.assertEqual(len(r_wins), 1)

    def test_04_ttc_amplification_distinct_non_synthetic(self) -> None:
        def _fake_fetch(url: str, **kwargs):  # type: ignore[no-untyped-def]
            if "openrouter" in url:
                body = b"x" * 16384
                return 200, {}, body, sha256_hex(body)
            body = b'{"error":"unauthorized"}'
            return 401, {"x-ratelimit-remaining": "100"}, body, sha256_hex(body)

        with mock.patch("engine3_outage_ttc_short_alpha.outage_ttc_radar.fetch_public_bytes", side_effect=_fake_fetch):
            res_open = measure_ttc_amplification(
                target_domain="openrouter.ai",
                exposed_ai_endpoints=["https://openrouter.ai/api/v1/models"],
            )
            res_walled = measure_ttc_amplification(
                target_domain="api.openai.com",
                exposed_ai_endpoints=["https://api.openai.com/v1/models"],
            )
        self.assertEqual(res_open["unwalled_public_endpoints"], 1)
        self.assertGreater(res_open["ttc_amplification_rho"], 10.0)
        self.assertGreater(res_open["ttc_margin_bleed_score"], 0.0)
        self.assertEqual(res_walled["unwalled_public_endpoints"], 0)
        self.assertEqual(res_walled["ttc_amplification_rho"], 1.0)
        self.assertEqual(res_walled["ttc_margin_bleed_score"], 0.0)
        self.assertNotEqual(res_open["ttc_amplification_rho"], res_walled["ttc_amplification_rho"])

    def test_05_rfc3161_der_structure_and_incident_sla_wiring(self) -> None:
        fake_der = b"\x30\x82\x01\x00" + (b"\x01" * 100)
        digest = "a" * 64
        good_tsr = {
            "ok": True,
            "provider": "sectigo",
            "digest_sha256": digest,
            "tsr_sha256": sha256_hex(fake_der),
            "tsr_b64": base64.b64encode(fake_der).decode("ascii"),
        }
        self.assertTrue(verify_rfc3161_receipt_structure(good_tsr, expected_digest_sha256=digest))
        self.assertFalse(verify_rfc3161_receipt_structure({**good_tsr, "tsr_b64": base64.b64encode(b"\x00" * 100).decode()}))
        self.assertFalse(verify_rfc3161_receipt_structure({**good_tsr, "tsr_sha256": "0" * 64}))
        self.assertFalse(verify_rfc3161_receipt_structure({"ok": False, "tsr_b64": ""}))

        fake_sweep = {
            "detected_incident_windows": [
                {
                    "provider": "gcp",
                    "incident_id": "gcp-inc-99",
                    "title": "GCS egress timeout",
                    "service_or_region": "Cloud Storage",
                    "status": "resolved",
                    "duration_minutes": 95.0,
                    "window_iso": "2026-12-07T08:00:00Z/2026-12-07T09:35:00Z",
                    "source_url": "https://status.cloud.google.com/incidents/gcp-inc-99",
                    "evidence_sha256": "e" * 64,
                }
            ]
        }
        matched = extract_live_incident_windows_for_cloud(fake_sweep, "gcp_gcs")
        self.assertEqual(len(matched), 1)
        claim = build_sla_claim_from_live_incidents(
            customer_domain="media.acme.io",
            detected_cloud="gcp_gcs",
            outage_sweep=fake_sweep,
            monthly_cloud_bill_usd=None,
            monthly_egress_gb=None,
            include_live_tsa=False,
        )
        self.assertTrue(claim["ok"])
        self.assertEqual(claim["dossier"]["sla_credit_pct"], 10)
        self.assertIsNone(claim["dossier"]["monthly_cloud_bill_usd"])
        self.assertIsNone(claim["dossier"]["claim_amount_usd"])
        self.assertEqual(claim["dossier"]["outage_windows_utc"], ["2026-12-07T08:00:00Z/2026-12-07T09:35:00Z"])

        # Verify live RFC-3161 DER witness artifact if generated
        live_sample = EVIDENCE_DIR / "live_sla_claim_sample.json"
        if live_sample.is_file():
            doc = json.loads(live_sample.read_text(encoding="utf-8"))
            self.assertTrue(doc.get("tsa_verified"))
            self.assertTrue(
                verify_rfc3161_receipt_structure(
                    doc["tsa_receipt"],
                    expected_digest_sha256=doc["evidence_sha256"],
                )
            )

    def test_06_corporate_email_hygiene_and_dispatch_fail_closed(self) -> None:
        self.assertTrue(is_verified_corporate_email("jakub.balada@apify.com", "apify.com"))
        self.assertTrue(is_verified_corporate_email("petr@raycast.com", "www.raycast.com"))
        self.assertFalse(is_verified_corporate_email("sanpatel323@gmail.com", "apify.com"))
        self.assertFalse(is_verified_corporate_email("srinivasapavan.j@workday.com", "pipedream.com"))
        self.assertFalse(is_verified_corporate_email("not-an-email", "apify.com"))

        claim = build_sla_refund_claim(
            customer_domain="apify.com",
            cloud_provider="aws_s3_ec2",
            monthly_cloud_bill_usd=None,
            outage_minutes=65.0,
            outage_windows_utc=["2026-12-07T14:00:00Z/2026-12-07T15:05:00Z"],
            monthly_egress_gb=None,
            include_live_tsa=False,
        )
        probe = {
            "domain": "apify.com",
            "detected_cloud": "aws_s3_cloudfront",
            "exposed_hosts": ["apify.com"],
            "tranco_rank": 13731,
            "header_evidence": {"via": "1.1 abc.cloudfront.net (CloudFront)", "x-amz-cf-id": "test-id"},
            "evidence_sha256": "f" * 64,
        }
        bad_pkt = prepare_whale_contingency_packet(
            whale_probe=probe,
            sla_claim=claim,
            verified_decision_maker_email="random@gmail.com",
        )
        self.assertFalse(bad_pkt["ready_to_send"])
        self.assertFalse(bad_pkt["corporate_email_verified"])
        bad_send = dispatch_live_outreach_email(packet=bad_pkt, api_key="dummy_never_sent")
        self.assertFalse(bad_send["delivered"])
        self.assertEqual(bad_send["error"], "rejected_non_corporate_or_domain_mismatched_email")

        good_pkt = prepare_whale_contingency_packet(
            whale_probe=probe,
            sla_claim=claim,
            verified_decision_maker_email="jakub.balada@apify.com",
            recipient_name="Jakub Balada",
            recipient_role="Co-Founder & CTO",
        )
        self.assertTrue(good_pkt["ready_to_send"])
        self.assertIn(DEFAULT_PORTAL_URL, good_pkt["body"])
        self.assertIn(DEFAULT_X402_TERRAFORM_MCP, good_pkt["body"])
        self.assertIn("opt out", good_pkt["body"].lower())
        self.assertIn("f" * 64, good_pkt["body"])

    def test_07_live_evidence_artifacts_integrity(self) -> None:
        sweep_p = EVIDENCE_DIR / "whale_sweep_200plus.json"
        if sweep_p.is_file():
            sw = json.loads(sweep_p.read_text(encoding="utf-8"))
            self.assertGreaterEqual(sw["scanned_count"], 200)
            self.assertGreaterEqual(sw["exposed_whale_count"], 25)
            ranks = [w["tranco_rank"] for w in sw["whales_ranked"] if w.get("tranco_rank") is not None]
            self.assertGreaterEqual(len(set(ranks)), 20)
            for w in sw["whales_ranked"][:25]:
                self.assertTrue(w["egress_tax_exposed"])
                self.assertEqual(len(w["evidence_sha256"]), 64)
                self.assertIsNone(w["disclosed_monthly_egress_gb"])
                self.assertIsNone(w["disclosed_annual_savings_usd"])

        alpha_p = EVIDENCE_DIR / "compute_outage_ttc_alpha.jsonl"
        if alpha_p.is_file():
            lines = [json.loads(ln) for ln in alpha_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertGreaterEqual(len(lines), 1)
            latest = lines[-1]
            self.assertEqual(latest.get("is_public"), 0)
            self.assertGreaterEqual(len(latest.get("ttc_amplification_probes") or []), 1)
            self.assertGreaterEqual(len(latest.get("detected_incident_windows") or []), 1)

        with tempfile.TemporaryDirectory() as td:
            out_jsonl = Path(td) / "alpha.jsonl"
            with mock.patch(
                "engine3_outage_ttc_short_alpha.outage_ttc_radar._probe_single_llm",
                return_value={"provider": "openai", "http_status": 401, "latency_ms": 120.0, "degraded": False},
            ), mock.patch(
                "engine3_outage_ttc_short_alpha.outage_ttc_radar._probe_cloud_status",
                return_value={"feed": "gcp_incidents", "ok": True, "indicator": "none", "active_incidents": 0, "incidents": []},
            ), mock.patch(
                "engine3_outage_ttc_short_alpha.outage_ttc_radar.measure_ttc_amplification",
                return_value={"ok": True, "domain": "api.openai.com", "ttc_amplification_rho": 1.0, "ttc_margin_bleed_score": 0.0, "unwalled_public_endpoints": 0},
            ):
                rec = run_outage_ttc_sweep(alpha_jsonl_path=out_jsonl, ttc_targets=[("api.openai.com", ("https://api.openai.com/v1/models",))])
                self.assertEqual(rec["is_public"], 0)
                self.assertTrue(out_jsonl.is_file())


if __name__ == "__main__":
    unittest.main()
