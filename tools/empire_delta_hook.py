#!/usr/bin/env python3
"""KV-Cache-Safe Delta-Only Ledger Hook & 3-Bug Engine Guard for Antigravity hooks.json.

Events:
- SessionStart / PreInvocation: Hashes evidence/LIVE_LEDGER.json per conversationId.
  Returns '{}' (0 injected steps, 0 Prefix Cache break) when unchanged; injects 1 compact
  (<250B) systemMessage ONLY when third-party USD / agreements / dead-peer / external-event state changes.
- PreToolUse (matcher: run_command): Zero code/process bureaucracy. Blocks ONLY 2 verified
  ConversationService self-destruct bugs: (1) empty-prompt CreateConversation (causes step_count=0
  dead birth & drops model), (2) explicit downgrade to flash/flash_lite/pro.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LEDGER_PATH = REPO_ROOT / "evidence" / "LIVE_LEDGER.json"
DEFAULT_CACHE_DIR = Path(tempfile.gettempdir()) / "empire_delta_hooks"

_CREATE_CONV_RE = re.compile(r"ConversationService/CreateConversation", re.I)
_PROMPT_KEY_RE = re.compile(r'["\']prompt["\']\s*:', re.I)
_DOWNGRADE_MODEL_RE = re.compile(r'["\']model["\']\s*:\s*["\']\s*(flash|flash_lite|pro)\s*["\']', re.I)


def handle_delta_sync(
    payload: dict[str, Any],
    *,
    ledger_path: Path = DEFAULT_LEDGER_PATH,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    force_inject: bool = False,
) -> dict[str, Any]:
    if not ledger_path.exists():
        return {}
    raw = ledger_path.read_text(encoding="utf-8", errors="ignore").strip()
    if not raw or len(raw) > 1024:
        return {}
    sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    cid = re.sub(r"[^a-zA-Z0-9_-]", "", str(payload.get("conversationId") or "default"))[:64] or "default"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_file = cache_dir / f"{cid}.sha"
    prev_sha = cache_file.read_text(encoding="utf-8").strip() if cache_file.exists() else ""
    if not force_inject and prev_sha == sha:
        return {}
    cache_file.write_text(sha, encoding="utf-8")
    msg = f"[EMPIRE_LEDGER_DELTA] {raw[:220]}"
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


def handle_pre_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    cmd = str(args.get("CommandLine") or args.get("commandLine") or "")
    if not cmd or "empire_spawn.py" in cmd:
        return {"decision": "allow"}
    if _CREATE_CONV_RE.search(cmd):
        if _DOWNGRADE_MODEL_RE.search(cmd):
            return {
                "decision": "deny",
                "reason": "Blocked CreateConversation downgrade to flash/flash_lite/pro. Inherit Founder's selected model or use python3 tools/empire_spawn.py.",
            }
        if not _PROMPT_KEY_RE.search(cmd):
            return {
                "decision": "deny",
                "reason": "Blocked empty-prompt CreateConversation (causes step_count=0 dead birth and drops model). Pass non-empty prompt or use python3 tools/empire_spawn.py.",
            }
    return {"decision": "allow"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Empire Pareto-100x delta ledger & engine-guard hook.")
    ap.add_argument("--event", required=True, choices=["SessionStart", "PreInvocation", "PreToolUse"])
    ap.add_argument("--ledger-file", default=str(DEFAULT_LEDGER_PATH))
    ap.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    args = ap.parse_args(argv)

    raw_in = sys.stdin.read() if not sys.stdin.isatty() else "{}"
    try:
        payload = json.loads(raw_in) if raw_in.strip() else {}
    except Exception:
        payload = {}

    try:
        if args.event == "PreToolUse":
            out = handle_pre_tool_use(payload)
        else:
            out = handle_delta_sync(
                payload,
                ledger_path=Path(args.ledger_file),
                cache_dir=Path(args.cache_dir),
                force_inject=(args.event == "SessionStart"),
            )
    except Exception:
        out = {"decision": "allow"} if args.event == "PreToolUse" else {}

    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
