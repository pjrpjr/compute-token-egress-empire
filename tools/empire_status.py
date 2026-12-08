#!/usr/bin/env python3
"""Fast (<5ms) SQLite Empire Peer Status, Dead-Shell Detector & Live Ledger Refresher.

Replaces ConversationService/ListConversations (which scans all 3,334+ host trajectories and
times out at 20s on small projects/tags) with direct read-only SQLite + undelivered/ inspection,
and atomically refreshes <300B evidence/LIVE_LEDGER.json for Delta-Only PreInvocation sync.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PEERS_PATH = REPO_ROOT / "FRACTAL_PEERS.json"
DEFAULT_LEDGER_PATH = REPO_ROOT / "evidence" / "LIVE_LEDGER.json"
DEFAULT_DB_PATH = Path.home() / ".gemini" / "antigravity" / "conversation_summaries.db"
DEFAULT_BRAIN_ROOT = Path.home() / ".gemini" / "antigravity" / "brain"
BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_PAYTO_HEX = "3a12566500467fa34987bb54791e450680aa4d7b"


def inspect_peers(
    *,
    peers_path: Path = DEFAULT_PEERS_PATH,
    db_path: Path = DEFAULT_DB_PATH,
    brain_root: Path = DEFAULT_BRAIN_ROOT,
) -> dict[str, Any]:
    t0 = time.monotonic()
    peers_data = json.loads(peers_path.read_text(encoding="utf-8")) if peers_path.exists() else {"peers": {}}
    peers = peers_data.get("peers") or {}

    rows_by_id: dict[str, dict[str, Any]] = {}
    if db_path.exists():
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            cids = [str(v.get("conversation_id")) for v in peers.values() if isinstance(v, dict) and v.get("conversation_id")]
            if cids:
                ph = ",".join("?" for _ in cids)
                for r in con.execute(
                    f"SELECT conversation_id, step_count, status, project_id, nesting_depth, last_modified_time "
                    f"FROM conversation_summaries WHERE conversation_id IN ({ph})",
                    cids,
                ).fetchall():
                    rows_by_id[r[0]] = {
                        "step_count": r[1],
                        "status": r[2],
                        "project_id": r[3],
                        "nesting_depth": r[4],
                        "last_modified_time": r[5],
                    }
        finally:
            con.close()

    peer_status: dict[str, Any] = {}
    dead_peers: list[str] = []
    total_undelivered = 0
    for slug, meta in peers.items():
        if not isinstance(meta, dict):
            continue
        cid = str(meta.get("conversation_id") or "")
        info = rows_by_id.get(cid, {})
        step_count = info.get("step_count")
        status = info.get("status", "UNKNOWN")
        undel_dir = brain_root / cid / ".system_generated" / "messages" / "undelivered"
        undel_ids = sorted(p.name for p in undel_dir.iterdir()) if undel_dir.is_dir() else []
        total_undelivered += len(undel_ids)
        is_dead = (step_count == 0 and status == "CASCADE_RUN_STATUS_IDLE")
        if is_dead:
            dead_peers.append(slug)
        peer_status[slug] = {
            "conversation_id": cid,
            "step_count": step_count,
            "status": status,
            "undelivered_count": len(undel_ids),
            "undelivered_ids": undel_ids,
            "dead_shell": is_dead,
        }

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return {
        "ok": True,
        "elapsed_ms": elapsed_ms,
        "deadline_utc": peers_data.get("deadline_utc", "2026-12-11T20:39:00Z"),
        "hard_target_usd": peers_data.get("hard_target_usd", 10000),
        "hard_target_agreements": peers_data.get("hard_target_agreements", 1),
        "dead_peers": dead_peers,
        "total_undelivered": total_undelivered,
        "peers": peer_status,
    }


def fetch_base_usdc_balance(timeout: float = 8.0) -> float | None:
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{"to": BASE_USDC_CONTRACT, "data": f"0x70a08231{'0' * 24}{BASE_PAYTO_HEX}"}, "latest"],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://mainnet.base.org",
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "EmpireStatus/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            res = json.loads(r.read().decode("utf-8")).get("result")
        return round(int(res, 16) / 1e6, 6) if isinstance(res, str) and res.startswith("0x") else None
    except Exception:
        return None


def build_compact_ledger(
    *,
    status_report: dict[str, Any],
    base_usdc: float | None,
    signed_agreements: int = 0,
    latest_external_event: str = "none",
) -> dict[str, Any]:
    """Build <300B live ledger for SHA-256 delta-only PreInvocation injection."""
    deadline_str = str(status_report.get("deadline_utc") or "2026-12-11T20:39:00Z")
    try:
        dt = datetime.fromisoformat(deadline_str.replace("Z", "+00:00"))
        hours_left = round(max(0.0, (dt - datetime.now(timezone.utc)).total_seconds() / 3600.0), 1)
    except Exception:
        hours_left = None
    compact = {
        "usdc_usd": base_usdc,
        "agreements": signed_agreements,
        "hrs_left": hours_left,
        "dead": status_report.get("dead_peers") or [],
        "undel": int(status_report.get("total_undelivered") or 0),
        "evt": latest_external_event[:96],
    }
    return compact


def write_live_ledger(ledger_path: Path, compact: dict[str, Any]) -> str:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(compact, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    tmp = ledger_path.with_suffix(".tmp")
    tmp.write_text(raw + "\n", encoding="utf-8")
    tmp.replace(ledger_path)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fast SQLite peer monitor & compact LIVE_LEDGER refresher.")
    ap.add_argument("--peers-file", default=str(DEFAULT_PEERS_PATH))
    ap.add_argument("--ledger-file", default=str(DEFAULT_LEDGER_PATH))
    ap.add_argument("--refresh-ledger", action="store_true", help="Query Base Mainnet USDC & write LIVE_LEDGER.json")
    ap.add_argument("--signed-agreements", type=int, default=0)
    ap.add_argument("--latest-event", default="none")
    args = ap.parse_args(argv)

    rep = inspect_peers(peers_path=Path(args.peers_file))
    if args.refresh_ledger:
        bal = fetch_base_usdc_balance()
        compact = build_compact_ledger(
            status_report=rep,
            base_usdc=bal,
            signed_agreements=args.signed_agreements,
            latest_external_event=args.latest_event,
        )
        lp = Path(args.ledger_file)
        sha = write_live_ledger(lp, compact)
        rep["live_ledger"] = compact
        rep["live_ledger_bytes"] = lp.stat().st_size
        rep["live_ledger_sha256"] = sha
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
