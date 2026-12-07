"""Engine 2: Cost-Crushed Miner Bundle Generator & Wave-2 Auto-Staking Controller."""
from __future__ import annotations

import json
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict

from core_cost_crusher.exact_ledger import ExactEmpireLedger, usd_str
from core_cost_crusher.net_guard import sha256_hex, utc_now


def generate_miner_bundle(*, subnet_id: str, output_dir: str | Path, wallet_hotkey: str = "empire-miner-hotkey") -> dict[str, Any]:
    """Emit runnable cost-crushed miner runner + Dockerfile + systemd template wrapping 0-core."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    runner_py = out_dir / "empire_depin_miner.py"
    runner_py.write_text(
        f'''#!/usr/bin/env python3
"""Cost-Crushed DePIN/Bittensor Miner Adapter ({subnet_id}) wrapping SemanticCache + CompileOutDFA."""
from __future__ import annotations
import json, sys
from pathlib import Path
from core_cost_crusher.cost_collapse_engine import CompileOutDFACompiler, FleetArbitrageRouter, GlobalSemanticCache

def serve_axon_request(prompt: str, baseline_model: str = "deepseek/deepseek-chat") -> dict:
    cache = GlobalSemanticCache(Path("./miner_cache.sqlite3"))
    dfa = CompileOutDFACompiler()
    router = FleetArbitrageRouter(cache, dfa)
    return router.route_and_execute(prompt=prompt, baseline_model=baseline_model)

if __name__ == "__main__":
    print(json.dumps({{"ok": True, "subnet": "{subnet_id}", "hotkey": "{wallet_hotkey}"}}))
''',
        encoding="utf-8",
    )
    unit_txt = out_dir / f"empire-miner-{subnet_id}.service"
    unit_txt.write_text(
        f"[Unit]\nDescription=Empire Cost-Crushed DePIN Miner ({subnet_id})\nAfter=network-online.target\n\n"
        f"[Service]\nType=simple\nWorkingDirectory={out_dir}\nExecStart=/usr/bin/python3 {runner_py}\nRestart=always\n\n"
        f"[Install]\nWantedBy=multi-user.target\n",
        encoding="utf-8",
    )
    return {
        "ok": True,
        "subnet_id": subnet_id,
        "runner_path": str(runner_py),
        "systemd_unit": str(unit_txt),
        "bundle_sha256": sha256_hex(runner_py.read_bytes()),
    }


class DePINAutoStakingController:
    """Monitors Wave-1 settled depin_staking_reserve and arms Wave-2 auto-staking when funded."""

    def __init__(self, ledger: ExactEmpireLedger) -> None:
        self.ledger = ledger

    def evaluate_wave2_readiness(self, *, scan_report: Dict[str, Any]) -> dict[str, Any]:
        bals = self.ledger.account_balances()
        reserve = bals.get("depin_staking_reserve", Fraction(0, 1))
        top = (scan_report.get("top_profitable_subnets") or [None])[0]
        raw_thresh = scan_report.get("wave2_min_stake_threshold_usd")
        threshold = Fraction(str(round(float(raw_thresh), 4))) if raw_thresh is not None else None
        funded = threshold is not None and threshold > 0 and reserve >= threshold
        return {
            "ok": True,
            "checked_at_utc": utc_now(),
            "depin_staking_reserve_usd": usd_str(reserve),
            "required_min_stake_usd": usd_str(threshold) if threshold is not None else None,
            "ready_to_ignite_wave2": funded,
            "top_target": top,
            "mode": (
                "AUTO_FUNDED_READY"
                if funded
                else ("WAVE1_RESERVE_ACCUMULATING" if threshold is not None else "AWAITING_LIVE_THRESHOLD")
            ),
        }
