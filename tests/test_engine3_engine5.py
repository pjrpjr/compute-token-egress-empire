"""Comprehensive verification suite for Engine 3 (Live Market Outage/TTC Veritas Alpha) & Engine 5 (Whale Hunter/Dossiers/SLA/Outreach)."""
from __future__ import annotations

import base64
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from core_cost_crusher.net_guard import sha256_hex, ssrf_validate_url
from engine3_outage_ttc_short_alpha.outage_ttc_radar import (
    _parse_aws_currentevents,
    _parse_gcp_incidents,
    _parse_rss_incidents,
    _parse_statuspage_incidents,
    correlate_tradable_alpha_signals,
    fetch_hyperliquid_ai_depin_perps,
    fetch_kalshi_ai_tech_markets,
    fetch_polymarket_ai_compute_markets,
    measure_ttc_amplification,
    run_outage_ttc_sweep,
)
from engine5_egress_sla_whale_hunter.sla_refund_claim_builder import (
    attach_live_sla_witness_to_dossier,
    build_sla_claim_from_live_incidents,
    build_sla_refund_claim,
    extract_live_incident_windows_for_cloud,
    verify_rfc3161_receipt_structure,
)
from engine5_egress_sla_whale_hunter.whale_contingency_closer import (
    DEFAULT_EMPIRE_PUBLIC_URL,
    DEFAULT_PORTAL_URL,
    DEFAULT_X402_TERRAFORM_MCP,
    audit_agentmail_inbox,
    dispatch_live_outreach_email,
    is_verified_corporate_email,
    prepare_whale_contingency_packet,
)
from engine5_egress_sla_whale_hunter.whale_egress_scanner import (
    _classify_cloud_signals,
    _extract_host,
    _is_candidate_corporate_domain,
    build_whale_audit_dossier,
    fingerprint_domain_egress,
    write_whale_audit_dossiers,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = REPO_ROOT / "evidence"


class _FakeHTTPResponse:
    def __init__(self, payload: dict, status: int = 200) -> None:
        self._raw = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self, _n: int = -1) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *_: object) -> None:
        return None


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

    def test_05_engine3_live_market_feeds_tg032_none_safe_and_correlation(self) -> None:
        # 1. Fail-closed TG-032: unreachable APIs MUST emit ok=False and empty lists (ZERO synthetic prices)
        with mock.patch(
            "engine3_outage_ttc_short_alpha.outage_ttc_radar.fetch_public_json",
            return_value={"ok": False, "status": 503, "data": None, "raw_sha256": "", "error": "upstream_down"},
        ):
            pm_down = fetch_polymarket_ai_compute_markets(include_clob_books=False)
            hl_down = fetch_hyperliquid_ai_depin_perps()
            ka_down = fetch_kalshi_ai_tech_markets()
        self.assertFalse(pm_down["ok"])
        self.assertEqual(pm_down["markets"], [])
        self.assertFalse(hl_down["ok"])
        self.assertEqual(hl_down["perps"], [])
        self.assertIn("NVDA", hl_down["unlisted_tickers"])
        self.assertFalse(ka_down["ok"])
        self.assertEqual(ka_down["markets"], [])

        # 2. Structured live parsing + cross-correlation -> empire-tradable-alpha/1.0
        def _fake_market_json(url: str, **kwargs):  # type: ignore[no-untyped-def]
            if "gamma-api.polymarket.com/markets" in url:
                return {
                    "ok": True,
                    "status": 200,
                    "raw_sha256": "1" * 64,
                    "data": [
                        {
                            "id": "99001",
                            "conditionId": "0xabc",
                            "question": "Will the average Ornn H100 rental price in December 2026 be above $3.00?",
                            "slug": "h100-average-rental-price-in-december-2026-above-3pt00",
                            "outcomePrices": '["0.385", "0.615"]',
                            "volume": "707133.85",
                            "volume24hr": 91283.91,
                            "liquidity": "26088.42",
                            "clobTokenIds": '["tok_yes_1", "tok_no_1"]',
                            "closed": False,
                        },
                        {
                            "id": "99002",
                            "question": "Will Paris Saint-Germain win?",
                            "slug": "ucl-psg-win",
                            "outcomePrices": '["0.55", "0.45"]',
                            "closed": False,
                        },
                    ],
                }
            if "gamma-api.polymarket.com/events" in url:
                return {"ok": True, "status": 200, "raw_sha256": "2" * 64, "data": []}
            if "clob.polymarket.com/book" in url:
                return {
                    "ok": True,
                    "status": 200,
                    "raw_sha256": "3" * 64,
                    "data": {"bids": [{"price": "0.38"}], "asks": [{"price": "0.39"}]},
                }
            if "api.hyperliquid.xyz/info" in url:
                return {
                    "ok": True,
                    "status": 200,
                    "raw_sha256": "4" * 64,
                    "data": [
                        {"universe": [{"name": "TAO"}, {"name": "FET"}, {"name": "RENDER"}]},
                        [
                            {"markPx": "155.34", "oraclePx": "155.40", "openInterest": "70000", "dayNtlVlm": "3500000", "funding": "0.0000125"},
                            {"markPx": "0.0907", "oraclePx": "0.0910", "openInterest": "17354874", "dayNtlVlm": "2668239", "funding": "-0.0003385"},
                            {"markPx": "1.1025", "oraclePx": "1.1045", "openInterest": "1254337", "dayNtlVlm": "639870", "funding": "-0.0000378"},
                        ],
                    ],
                }
            if "api.elections.kalshi.com" in url:
                return {
                    "ok": True,
                    "status": 200,
                    "raw_sha256": "5" * 64,
                    "data": {
                        "events": [
                            {
                                "event_ticker": "KXROBOTMARS-35",
                                "title": "Will a humanoid robot walk on Mars before a human does?",
                                "category": "Science and Technology",
                                "markets": [
                                    {
                                        "ticker": "KXROBOTMARS-35-YES",
                                        "title": "Humanoid robot on Mars",
                                        "yes_bid_dollars": "0.1800",
                                        "yes_ask_dollars": "0.2200",
                                        "last_price_dollars": "0.2000",
                                        "volume_24h_fp": "1200.0",
                                    }
                                ],
                            }
                        ]
                    },
                }
            return {"ok": False, "status": 404, "data": None, "raw_sha256": ""}

        with mock.patch("engine3_outage_ttc_short_alpha.outage_ttc_radar.fetch_public_json", side_effect=_fake_market_json):
            pm = fetch_polymarket_ai_compute_markets(include_clob_books=True)
            hl = fetch_hyperliquid_ai_depin_perps()
            ka = fetch_kalshi_ai_tech_markets()

        self.assertTrue(pm["ok"])
        self.assertEqual(pm["matched_count"], 1)
        self.assertEqual(pm["markets"][0]["yes_price"], 0.385)
        self.assertEqual(pm["markets"][0]["best_bid"], 0.38)
        self.assertEqual(pm["markets"][0]["best_ask"], 0.39)
        self.assertEqual(pm["markets"][0]["spread_bps"], 100)

        self.assertTrue(hl["ok"])
        self.assertEqual(hl["matched_count"], 3)
        self.assertIn("NVDA", hl["unlisted_tickers"])
        fet = next(p for p in hl["perps"] if p["ticker"] == "FET")
        self.assertTrue(fet["funding_dislocation"])
        self.assertLess(fet["annualized_funding_pct"], -200.0)

        self.assertTrue(ka["ok"])
        self.assertEqual(ka["matched_count"], 1)
        self.assertEqual(ka["markets"][0]["mid_price"], 0.2)

        sigs = correlate_tradable_alpha_signals(
            llm_probes=[{"provider": "openai", "degraded": False, "http_status": 401}],
            detected_incidents=[
                {
                    "provider": "aws",
                    "incident_id": "aws-1",
                    "status": "active",
                    "title": "S3 elevated errors",
                    "evidence_sha256": "a" * 64,
                }
            ],
            ttc_probes=[
                {
                    "domain": "openrouter.ai",
                    "ttc_amplification_rho": 381.0,
                    "ttc_margin_bleed_score": 38.1,
                }
            ],
            polymarket_feed=pm,
            hyperliquid_feed=hl,
            kalshi_feed=ka,
        )
        self.assertEqual(len(sigs), 5)  # 1 PM + 3 HL + 1 Kalshi
        for s in sigs:
            self.assertEqual(s["schema_version"], "empire-tradable-alpha/1.0")
            self.assertEqual(s["is_public"], 0)
            self.assertTrue(s["veritas_schema_compatible"])
            self.assertIsNotNone(s["live_price"])
            self.assertEqual(len(s["evidence_sha256"]), 64)
        pm_sig = next(s for s in sigs if s["venue"] == "polymarket")
        self.assertEqual(pm_sig["direction_hypothesis"], "LONG_YES_GPU_RENTAL_FLOOR")
        fet_sig = next(s for s in sigs if s["slug_or_ticker"] == "FET-PERP")
        self.assertEqual(fet_sig["direction_hypothesis"], "LONG_DEPIN_PERP_NEGATIVE_FUNDING_CARRY")

    def test_06_rfc3161_der_structure_and_incident_sla_wiring(self) -> None:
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

    def test_07_whale_audit_dossier_generation_and_sla_attachment(self) -> None:
        probe = {
            "domain": "heygen.com",
            "measured_at_utc": "2026-12-08T10:00:00Z",
            "detected_cloud": "aws_s3_cloudfront",
            "egress_tax_exposed": True,
            "exposed_hosts": ["cdn.heygen.com"],
            "cnames": ["d123.cloudfront.net"],
            "tranco_rank": 11018,
            "http_status": 200,
            "header_evidence": {"via": "1.1 abc.cloudfront.net (CloudFront)", "x-amz-cf-id": "hg-test=="},
            "evidence_sha256": "9" * 64,
        }
        dossier = build_whale_audit_dossier(probe)
        self.assertTrue(dossier["ok"])
        self.assertEqual(dossier["domain"], "heygen.com")
        self.assertEqual(dossier["audit_url"], "https://empire.fastmesh.dev/audit/heygen.com")
        self.assertEqual(dossier["tranco_rank"], 11018)
        self.assertIsNone(dossier["disclosed_monthly_egress_gb"])
        self.assertIsNone(dossier["disclosed_annual_savings_usd"])
        self.assertIn("cloudflare_r2_bucket", dossier["terraform_hcl_patch"])
        self.assertIn("rclone sync", dossier["rclone_migration_cmd"])
        self.assertEqual(len(dossier["dossier_sha256"]), 64)

        fake_sweep = {
            "detected_incident_windows": [
                {
                    "provider": "aws",
                    "incident_id": "aws-inc-7",
                    "title": "CloudFront edge latency",
                    "service_or_region": "CloudFront @ global",
                    "status": "resolved",
                    "duration_minutes": 80.0,
                    "window_iso": "2026-12-07T12:00:00Z/2026-12-07T13:20:00Z",
                    "source_url": "https://health.aws.amazon.com/public/currentevents",
                    "evidence_sha256": "c" * 64,
                }
            ]
        }
        enriched = attach_live_sla_witness_to_dossier(dossier, outage_sweep=fake_sweep, include_live_tsa=False)
        self.assertIsNotNone(enriched["sla_witness"])
        self.assertEqual(enriched["sla_witness"]["sla_credit_pct"], 10)
        self.assertNotEqual(enriched["dossier_sha256"], dossier["dossier_sha256"])

        with tempfile.TemporaryDirectory() as td:
            idx = write_whale_audit_dossiers([probe], audits_dir=td)
            self.assertEqual(idx["dossier_count"], 1)
            self.assertTrue((Path(td) / "heygen.com.json").is_file())
            self.assertTrue((Path(td) / "_index.json").is_file())

    def test_08_corporate_email_hygiene_audit_and_resend_fallback(self) -> None:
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
        self.assertEqual(good_pkt["audit_url"], f"{DEFAULT_EMPIRE_PUBLIC_URL}/audit/apify.com")
        self.assertIn(good_pkt["audit_url"], good_pkt["body"])
        self.assertIn(DEFAULT_PORTAL_URL, good_pkt["body"])
        self.assertIn(DEFAULT_X402_TERRAFORM_MCP, good_pkt["body"])
        self.assertIn("opt out", good_pkt["body"].lower())
        self.assertIn("f" * 64, good_pkt["body"])

        # Test clean AgentMail 429 -> Resend DKIM fallback without real network
        def _fake_urlopen(req, timeout=15.0):  # type: ignore[no-untyped-def]
            if "api.agentmail.to" in req.full_url:
                raise urllib.error.HTTPError(
                    req.full_url, 429, "Too Many Requests", {}, io.BytesIO(b'{"code":"rate_limit_exceeded"}')
                )
            return _FakeHTTPResponse({"id": "resend-uuid-12345"}, status=200)

        with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            fb = dispatch_live_outreach_email(
                packet=good_pkt,
                api_key="am_dummy",
                fallback_to_resend=True,
                resend_api_key="re_dummy",
            )
        self.assertTrue(fb["delivered"])
        self.assertEqual(fb["rail"], "resend_api_v1")
        self.assertEqual(fb["message_id"], "resend-uuid-12345")
        self.assertTrue(fb["fallback_from_agentmail_429"])

        # Test inbox audit reconciliation logic with mocked API
        def _fake_audit_open(req, timeout=15.0):  # type: ignore[no-untyped-def]
            if "/messages" in req.full_url:
                return _FakeHTTPResponse(
                    {
                        "messages": [
                            {
                                "message_id": "<ses-1@email.amazonses.com>",
                                "thread_id": "t1",
                                "from": "cloud-finops-desk@agentmail.to",
                                "to": ["jakub.balada@apify.com"],
                                "subject": "[apify.com] Cut egress",
                                "labels": ["sent"],
                            }
                        ]
                    }
                )
            if "/threads" in req.full_url:
                return _FakeHTTPResponse({"threads": []})
            return _FakeHTTPResponse({"inboxes": [{"inbox_id": "cloud-finops-desk@agentmail.to"}]})

        with mock.patch("urllib.request.urlopen", side_effect=_fake_audit_open):
            aud = audit_agentmail_inbox(
                wave1_receipts=[
                    {
                        "domain": "apify.com",
                        "recipient_email": "jakub.balada@apify.com",
                        "message_id": "<ses-1@email.amazonses.com>",
                        "delivered": True,
                    }
                ],
                api_key="am_dummy",
            )
        self.assertTrue(aud["ok"])
        self.assertEqual(aud["external_reply_count"], 0)
        self.assertTrue(aud["wave1_outbox_reconciliation"][0]["confirmed_in_live_outbox"])

    def test_09_live_evidence_artifacts_and_dual_jsonl_sweep(self) -> None:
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

        tradable_p = EVIDENCE_DIR / "empire_tradable_alpha_signals.jsonl"
        if tradable_p.is_file():
            tlines = [json.loads(ln) for ln in tradable_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertGreaterEqual(len(tlines), 2)
            venues = {row.get("venue") for row in tlines}
            self.assertIn("polymarket", venues)
            self.assertIn("hyperliquid", venues)
            for row in tlines[-10:]:
                self.assertEqual(row.get("schema_version"), "empire-tradable-alpha/1.0")
                self.assertEqual(row.get("is_public"), 0)
                self.assertIsNotNone(row.get("live_price"))

        with tempfile.TemporaryDirectory() as td:
            out_jsonl = Path(td) / "compute_outage_ttc_alpha.jsonl"
            mirror_dir = Path(td) / "veritas"
            mirror_jsonl = mirror_dir / "compute_outage_ttc_alpha.jsonl"
            with mock.patch(
                "engine3_outage_ttc_short_alpha.outage_ttc_radar._probe_single_llm",
                return_value={"provider": "openai", "http_status": 401, "latency_ms": 120.0, "degraded": False},
            ), mock.patch(
                "engine3_outage_ttc_short_alpha.outage_ttc_radar._probe_cloud_status",
                return_value={"feed": "gcp_incidents", "ok": True, "indicator": "none", "active_incidents": 0, "incidents": []},
            ), mock.patch(
                "engine3_outage_ttc_short_alpha.outage_ttc_radar.measure_ttc_amplification",
                return_value={"ok": True, "domain": "api.openai.com", "ttc_amplification_rho": 55.0, "ttc_margin_bleed_score": 5.5, "unwalled_public_endpoints": 1},
            ), mock.patch(
                "engine3_outage_ttc_short_alpha.outage_ttc_radar.fetch_polymarket_ai_compute_markets",
                return_value={
                    "ok": True,
                    "venue": "polymarket",
                    "matched_count": 1,
                    "markets": [
                        {
                            "market_id": "pm1",
                            "slug": "h100-above-3pt00",
                            "question": "H100 above $3.00?",
                            "yes_price": 0.4,
                            "no_price": 0.6,
                            "volume24hr": 50000.0,
                            "liquidity": 15000.0,
                            "clob_token_ids": ["t1"],
                            "matched_themes": ["gpu_h100_compute"],
                            "market_raw_sha256": "a" * 64,
                        }
                    ],
                },
            ), mock.patch(
                "engine3_outage_ttc_short_alpha.outage_ttc_radar.fetch_hyperliquid_ai_depin_perps",
                return_value={
                    "ok": True,
                    "venue": "hyperliquid",
                    "matched_count": 1,
                    "dislocated_count": 1,
                    "perps": [
                        {
                            "ticker": "TAO",
                            "sector": "depin_compute",
                            "is_delisted": False,
                            "mark_px": 155.0,
                            "oracle_px": 155.1,
                            "open_interest_usd": 10_000_000.0,
                            "volume_24h_usd": 3_000_000.0,
                            "hourly_funding_rate": -0.0001,
                            "annualized_funding_pct": -87.6,
                            "basis_bps": -6.45,
                            "funding_dislocation": True,
                            "market_raw_sha256": "b" * 64,
                        }
                    ],
                    "unlisted_tickers": ["NVDA"],
                },
            ), mock.patch(
                "engine3_outage_ttc_short_alpha.outage_ttc_radar.fetch_kalshi_ai_tech_markets",
                return_value={"ok": False, "venue": "kalshi", "matched_count": 0, "markets": []},
            ):
                rec = run_outage_ttc_sweep(
                    alpha_jsonl_path=out_jsonl,
                    veritas_alpha_mirror_path=mirror_jsonl,
                    ttc_targets=[("api.openai.com", ("https://api.openai.com/v1/models",))],
                )
                self.assertEqual(rec["is_public"], 0)
                self.assertEqual(rec["tradable_alpha_signal_count"], 2)
                self.assertTrue(out_jsonl.is_file())
                self.assertTrue((Path(td) / "empire_tradable_alpha_signals.jsonl").is_file())
                self.assertTrue((mirror_dir / "empire_tradable_alpha_signals.jsonl").is_file())


if __name__ == "__main__":
    unittest.main()
