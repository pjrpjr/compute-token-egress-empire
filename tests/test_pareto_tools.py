#!/usr/bin/env python3
"""Unit tests for Pareto-100x workspace capsules: empire_spawn, empire_status, empire_doorbell, empire_delta_hook."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from tools.empire_delta_hook import handle_delta_sync, handle_pre_tool_use
from tools.empire_doorbell import emit_strike
from tools.empire_spawn import validate_spawn_request
from tools.empire_status import build_compact_ledger, inspect_peers, write_live_ledger


class TestParetoWorkspaceTools(unittest.TestCase):
    def test_01_spawn_invariants_block_dead_birth_flash_and_l1_explosion(self) -> None:
        peers = {
            "peers": {
                "M0-planner": {"conversation_id": "c0"},
                "M1": {"conversation_id": "c1"},
                "M2": {"conversation_id": "c2"},
                "M3": {"conversation_id": "c3"},
                "M4": {"conversation_id": "c4"},
            }
        }
        # Empty prompt blocked
        ok, err, _ = validate_spawn_request(slug="M2", title="T", model="frontier-x", prompt="   ", peers_data=peers, replace_slug=True)
        self.assertFalse(ok)
        self.assertIn("empty_prompt", err)

        # flash / pro downgrade blocked
        for bad_model in ("", "flash", "flash_lite", "pro"):
            ok, err, _ = validate_spawn_request(slug="M2", title="T", model=bad_model, prompt="go", peers_data=peers, replace_slug=True)
            self.assertFalse(ok)
            self.assertIn("forbidden_or_missing_model", err)

        # L1 cap blocks 6th module without cash promotion
        ok, err, _ = validate_spawn_request(slug="M5", title="T", model="frontier-x", prompt="go", peers_data=peers)
        self.assertFalse(ok)
        self.assertIn("l1_cap_exceeded", err)

        # Replacing existing slug with --enable-swarm succeeds and prepends /swarm
        ok, err, final_prompt = validate_spawn_request(
            slug="M2", title="T", model="frontier-x", prompt="Execute M2", peers_data=peers, replace_slug=True, enable_swarm=True
        )
        self.assertTrue(ok, err)
        self.assertTrue(final_prompt.startswith("/swarm "))

        # Cash-promoted proof allows expansion past 5
        ok, err, _ = validate_spawn_request(
            slug="M5", title="T", model="frontier-x", prompt="go", peers_data=peers, cash_promoted_proof="tx_0xabc"
        )
        self.assertTrue(ok, err)

    def test_02_status_sqlite_detects_dead_shells_and_undelivered(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "summaries.db"
            con = sqlite3.connect(db)
            con.execute(
                "CREATE TABLE conversation_summaries (conversation_id TEXT, step_count INT, status TEXT, project_id TEXT, nesting_depth INT, last_modified_time TEXT)"
            )
            con.execute("INSERT INTO conversation_summaries VALUES ('c1', 120, 'CASCADE_RUN_STATUS_IDLE', 'p1', 0, '2026-12-08T21:00:00Z')")
            con.execute("INSERT INTO conversation_summaries VALUES ('c2', 0, 'CASCADE_RUN_STATUS_IDLE', 'p1', 0, '2026-12-08T20:00:00Z')")
            con.commit()
            con.close()

            peers_file = root / "FRACTAL_PEERS.json"
            peers_file.write_text(json.dumps({"peers": {"M1": {"conversation_id": "c1"}, "M2": {"conversation_id": "c2"}}}), encoding="utf-8")
            undel = root / "brain" / "c2" / ".system_generated" / "messages" / "undelivered"
            undel.mkdir(parents=True)
            (undel / "msg_1").write_text("", encoding="utf-8")

            rep = inspect_peers(peers_path=peers_file, db_path=db, brain_root=root / "brain")
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["dead_peers"], ["M2"])
            self.assertEqual(rep["total_undelivered"], 1)

            compact = build_compact_ledger(status_report=rep, base_usdc=0.0, signed_agreements=0, latest_external_event="test")
            ledger_file = root / "LIVE_LEDGER.json"
            sha = write_live_ledger(ledger_file, compact)
            self.assertEqual(len(sha), 64)
            self.assertLess(ledger_file.stat().st_size, 300)

    def test_03_doorbell_envelope_and_cross_project_bus(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            res = emit_strike(
                sender="M1",
                kind="sla_hot_scene",
                ev_usd=42000,
                expires_at="6h",
                live_url="https://empire.fastmesh.dev/audit/firecrawl.dev",
                payload={"targets": ["firecrawl.dev"], "freeform_custom_field": True},
                strikes_dir=root / "strikes",
                cross_project_bus="veritas-predator",
                bus_dir=root / "bus",
            )
            self.assertTrue(res["ok"])
            self.assertIn("[STRIKE]", res["doorbell"])
            self.assertTrue(Path(res["file"]).exists())
            bus_lines = Path(res["cross_project_bus_file"]).read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(bus_lines), 1)
            parsed = json.loads(bus_lines[0])
            self.assertTrue(parsed["envelope"]["payload"]["freeform_custom_field"])

    def test_04_delta_hook_preserves_kv_cache_and_blocks_engine_bugs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "LIVE_LEDGER.json"
            ledger.write_text('{"usdc_usd":0.0,"agreements":0}\n', encoding="utf-8")
            cache_dir = root / "cache"

            # First PreInvocation injects delta
            r1 = handle_delta_sync({"conversationId": "cid-1"}, ledger_path=ledger, cache_dir=cache_dir)
            self.assertIn("injectSteps", r1)
            # Second PreInvocation with unchanged ledger returns {} (0 KV cache break!)
            r2 = handle_delta_sync({"conversationId": "cid-1"}, ledger_path=ledger, cache_dir=cache_dir)
            self.assertEqual(r2, {})
            # Mutated ledger triggers exactly 1 new delta
            ledger.write_text('{"usdc_usd":500.0,"agreements":1}\n', encoding="utf-8")
            r3 = handle_delta_sync({"conversationId": "cid-1"}, ledger_path=ledger, cache_dir=cache_dir)
            self.assertIn("injectSteps", r3)
            self.assertIn("500.0", r3["injectSteps"][0]["systemMessage"]["systemMessage"])

            # PreToolUse blocks empty-prompt CreateConversation & flash downgrade, allows normal commands & empire_spawn.py
            b1 = handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "curl http://ls/product.v1.ConversationService/CreateConversation -d '{\"title\":\"x\"}'"}}})
            self.assertEqual(b1["decision"], "deny")
            b2 = handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "curl http://ls/product.v1.ConversationService/CreateConversation -d '{\"model\":\"flash\",\"prompt\":[{\"text\":\"hi\"}]}'"}}})
            self.assertEqual(b2["decision"], "deny")
            a1 = handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "python3 tools/empire_spawn.py --slug M2"}}})
            self.assertEqual(a1["decision"], "allow")
            a2 = handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}})
            self.assertEqual(a2["decision"], "allow")


if __name__ == "__main__":
    unittest.main()
