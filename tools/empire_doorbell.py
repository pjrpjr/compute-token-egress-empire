#!/usr/bin/env python3
"""Thin-Envelope Strike Artifact Writer & 1-Line Doorbell Generator (Pareto-100x).

Decouples control signal (1-line send_message doorbell) from freeform data payload on disk:
- Fixed 6-field routing header: {id, from, kind, ev_usd, expires_at, live_url, payload}
- payload is 100% freeform (zero rigid business schema constraining ambition)
- Optional cross-project JSONL event bus write (~/.omega-cp/bus/<target_slug>.jsonl)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STRIKES_DIR = REPO_ROOT / "evidence" / "strikes"
DEFAULT_BUS_DIR = Path.home() / ".omega-cp" / "bus"


def emit_strike(
    *,
    sender: str,
    kind: str,
    ev_usd: float | None,
    expires_at: str,
    live_url: str,
    payload: Any,
    strikes_dir: Path = DEFAULT_STRIKES_DIR,
    cross_project_bus: str = "",
    bus_dir: Path = DEFAULT_BUS_DIR,
) -> dict[str, Any]:
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    seed = json.dumps({"s": sender, "k": kind, "u": live_url, "t": now_utc}, sort_keys=True)
    strike_id = f"st_{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:10]}"
    envelope = {
        "id": strike_id,
        "from": sender,
        "kind": kind,
        "ev_usd": ev_usd,
        "expires_at": expires_at,
        "live_url": live_url,
        "created_at_utc": now_utc,
        "payload": payload,
    }
    strikes_dir.mkdir(parents=True, exist_ok=True)
    out_file = strikes_dir / f"{strike_id}.json"
    out_file.write_text(json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    ev_txt = f"${ev_usd:,.0f}" if isinstance(ev_usd, (int, float)) else "TBD"
    rel_or_name = f"evidence/strikes/{strike_id}.json"
    doorbell = f"[STRIKE] id={strike_id} from={sender} kind={kind} ev={ev_txt} exp={expires_at} url={live_url} file={rel_or_name}"

    bus_written = None
    if cross_project_bus.strip():
        bus_dir.mkdir(parents=True, exist_ok=True)
        bus_file = bus_dir / f"{cross_project_bus.strip()}.jsonl"
        line = json.dumps({"doorbell": doorbell, "envelope": envelope}, separators=(",", ":"), ensure_ascii=False)
        with bus_file.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        bus_written = str(bus_file)

    return {
        "ok": True,
        "id": strike_id,
        "file": str(out_file),
        "doorbell": doorbell,
        "cross_project_bus_file": bus_written,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Write thin-envelope strike file & emit 1-line doorbell pointer.")
    ap.add_argument("--from", dest="sender", required=True, help="Sender peer slug (e.g. M1)")
    ap.add_argument("--kind", required=True, help="Freeform event kind (e.g. sla_hot_scene, opm_whale, r2_pricing)")
    ap.add_argument("--ev-usd", type=float, default=None, help="Estimated USD EV (omit if unknown)")
    ap.add_argument("--expires-at", default="24h", help="Expiry window or ISO timestamp")
    ap.add_argument("--live-url", default="", help="Live external/audit URL")
    ap.add_argument("--payload-json", default="", help="Freeform JSON payload (or pipe JSON via stdin)")
    ap.add_argument("--strikes-dir", default=str(DEFAULT_STRIKES_DIR))
    ap.add_argument("--cross-project-bus", default="", help="Optional target empire slug for ~/.omega-cp/bus/<slug>.jsonl")
    args = ap.parse_args(argv)

    if args.payload_json:
        payload = json.loads(args.payload_json)
    elif not sys.stdin.isatty():
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
    else:
        payload = {}

    res = emit_strike(
        sender=args.sender,
        kind=args.kind,
        ev_usd=args.ev_usd,
        expires_at=args.expires_at,
        live_url=args.live_url,
        payload=payload,
        strikes_dir=Path(args.strikes_dir),
        cross_project_bus=args.cross_project_bus,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
