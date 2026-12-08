#!/usr/bin/env python3
"""Atomic L1 Peer Module Igniter for Antigravity ConversationService (Pareto-100x).

Enforces empirically verified engine invariants:
1. Non-empty initial prompt (prevents step_count=0 empty-shell dead births & dropped model).
2. Explicit non-flash runtime model (prevents silent fallback to 'flash').
3. Optional --enable-swarm prefix (unlocks disable-model-invocation /swarm on Turn 1).
4. L1 cap (<= 5 active empire peers) unless replacing a slug or supplying --cash-promoted-proof.
5. Atomic FRACTAL_PEERS.json update + read-only SQLite live birth check.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PEERS_PATH = REPO_ROOT / "FRACTAL_PEERS.json"
DEFAULT_DB_PATH = Path.home() / ".gemini" / "antigravity" / "conversation_summaries.db"
FORBIDDEN_MODELS = {"", "flash", "flash_lite", "pro"}
MAX_ACTIVE_L1_PEERS = 5


def validate_spawn_request(
    *,
    slug: str,
    title: str,
    model: str,
    prompt: str,
    peers_data: dict[str, Any],
    replace_slug: bool = False,
    cash_promoted_proof: str = "",
    enable_swarm: bool = False,
) -> tuple[bool, str, str]:
    """Validate atomic spawn invariants and return (ok, error_or_ok, final_prompt)."""
    if not slug.strip():
        return False, "slug_required", ""
    if not title.strip():
        return False, "title_required", ""
    clean_model = model.strip()
    if clean_model.lower() in FORBIDDEN_MODELS:
        return False, f"forbidden_or_missing_model:{clean_model!r}", ""
    clean_prompt = prompt.strip()
    if not clean_prompt:
        return False, "empty_prompt_causes_step0_dead_birth", ""

    peers = peers_data.get("peers") or {}
    active_peers = [
        k for k, v in peers.items()
        if isinstance(v, dict) and not v.get("archived") and k != "M0-planner"
    ]
    # Count M0-planner + active L1 peers (total <= MAX_ACTIVE_L1_PEERS unless replacing or cash-promoted)
    total_active = len(active_peers) + (1 if "M0-planner" in peers else 0)
    is_existing = slug in peers and not (peers.get(slug) or {}).get("archived")
    if total_active >= MAX_ACTIVE_L1_PEERS and not (replace_slug and is_existing) and not cash_promoted_proof.strip():
        return (
            False,
            f"l1_cap_exceeded:{total_active}/{MAX_ACTIVE_L1_PEERS} (use run_workflow or /swarm inside an existing module, or pass --cash-promoted-proof)",
            "",
        )

    final_prompt = clean_prompt
    if enable_swarm and not clean_prompt.startswith("/swarm"):
        final_prompt = f"/swarm {clean_prompt}"
    return True, "ok", final_prompt


def _call_conv_service(method: str, payload: dict[str, Any], *, timeout: float = 15.0) -> dict[str, Any]:
    addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
    csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if not addr or not csrf:
        raise RuntimeError("Missing ANTIGRAVITY_LS_ADDRESS or ANTIGRAVITY_CSRF_TOKEN")
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        f"http://{addr}/product.v1.ConversationService/{method}",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": csrf,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def archive_conversation(cid: str) -> dict[str, Any]:
    return _call_conv_service(
        "UpdateConversation",
        {"conversationId": cid, "annotations": {"archived": True, "pinned": False}},
    )


def verify_live_in_sqlite(cid: str, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    if not db_path.exists():
        return {"found": False, "reason": "db_missing"}
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        row = con.execute(
            "SELECT step_count, status, project_id, nesting_depth, last_modified_time "
            "FROM conversation_summaries WHERE conversation_id = ?",
            (cid,),
        ).fetchone()
    finally:
        con.close()
    if not row:
        return {"found": False}
    return {
        "found": True,
        "step_count": row[0],
        "status": row[1],
        "project_id": row[2],
        "nesting_depth": row[3],
        "last_modified_time": row[4],
    }


def atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Atomically create & ignite an L1 empire peer conversation.")
    ap.add_argument("--slug", required=True, help="Peer slug in FRACTAL_PEERS.json (e.g. M2-opm-depin-delta-neutral)")
    ap.add_argument("--title", required=True, help="Visible conversation title")
    ap.add_argument("--model", default="", help="Explicit runtime non-flash model ID (never hardcoded)")
    ap.add_argument("--prompt", default="", help="Initial prompt text")
    ap.add_argument("--prompt-file", default="", help="Read initial prompt from file")
    ap.add_argument("--project-id", default=os.environ.get("ANTIGRAVITY_PROJECT_ID", ""), help="Target projectId")
    ap.add_argument("--enable-swarm", action="store_true", help="Prepend /swarm to initial prompt to unlock native_swarm")
    ap.add_argument("--replace-slug", action="store_true", help="Replace existing slug in FRACTAL_PEERS.json")
    ap.add_argument("--archive-old", default="", help="Archive old dead conversationId via UpdateConversation")
    ap.add_argument("--cash-promoted-proof", default="", help="Verified >$0 third-party proof to expand L1 beyond cap")
    ap.add_argument("--peers-file", default=str(DEFAULT_PEERS_PATH))
    ap.add_argument("--tags", default="empire-fractal,compute-token-egress-arbitrage-empire")
    ap.add_argument("--wait-sec", type=float, default=2.5, help="Seconds before SQLite birth verification")
    ap.add_argument("--dry-run", action="store_true", help="Validate without calling ConversationService")
    args = ap.parse_args(argv)

    prompt_text = args.prompt
    if args.prompt_file:
        prompt_text = Path(args.prompt_file).read_text(encoding="utf-8")

    peers_path = Path(args.peers_file)
    peers_data: dict[str, Any] = (
        json.loads(peers_path.read_text(encoding="utf-8"))
        if peers_path.exists()
        else {"schema_version": "empire-fractal-peers/1.1", "peers": {}}
    )

    ok, msg, final_prompt = validate_spawn_request(
        slug=args.slug,
        title=args.title,
        model=args.model,
        prompt=prompt_text,
        peers_data=peers_data,
        replace_slug=args.replace_slug,
        cash_promoted_proof=args.cash_promoted_proof,
        enable_swarm=args.enable_swarm,
    )
    if not ok:
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
        return 2

    if args.dry_run:
        print(json.dumps({"ok": True, "dry_run": True, "slug": args.slug, "model": args.model, "swarm_unlocked": final_prompt.startswith("/swarm")}, ensure_ascii=False))
        return 0

    if not args.project_id:
        print(json.dumps({"ok": False, "error": "project_id_required"}, ensure_ascii=False))
        return 2

    archived_old_res = None
    if args.archive_old:
        archived_old_res = archive_conversation(args.archive_old)

    tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    if args.slug not in tags:
        tags.append(args.slug)

    resp = _call_conv_service(
        "CreateConversation",
        {
            "projectId": args.project_id,
            "title": args.title,
            "model": args.model.strip(),
            "tags": tags,
            "prompt": [{"text": final_prompt}],
        },
    )
    conv = resp.get("conversation") or resp
    cid = str(conv.get("id") or "")
    if not cid:
        print(json.dumps({"ok": False, "error": "missing_conversation_id", "raw": resp}, ensure_ascii=False))
        return 1

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    peers = peers_data.setdefault("peers", {})
    prev = peers.get(args.slug)
    history = list(peers_data.get("archived_shells") or [])
    if args.archive_old:
        history.append({"slug": args.slug, "conversation_id": args.archive_old, "archived_at_utc": now_utc})
    elif isinstance(prev, dict) and prev.get("conversation_id") and prev.get("conversation_id") != cid:
        history.append({"slug": args.slug, "conversation_id": prev["conversation_id"], "replaced_at_utc": now_utc})
    peers_data["archived_shells"] = history
    peers[args.slug] = {
        "conversation_id": cid,
        "title": args.title,
        "swarm_unlocked": final_prompt.startswith("/swarm"),
        "spawned_at_utc": now_utc,
        "cash_promoted_proof": args.cash_promoted_proof or None,
    }
    peers_data["updated_at_utc"] = now_utc
    atomic_write_json(peers_path, peers_data)

    if args.wait_sec > 0:
        time.sleep(args.wait_sec)
    birth = verify_live_in_sqlite(cid)
    print(
        json.dumps(
            {
                "ok": True,
                "slug": args.slug,
                "conversation_id": cid,
                "swarm_unlocked": final_prompt.startswith("/swarm"),
                "archived_old": bool(archived_old_res),
                "sqlite_birth": birth,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
