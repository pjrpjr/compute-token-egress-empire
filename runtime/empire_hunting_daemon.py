"""24x7 Autonomous Sovereign Empire Hunting Daemon (RackNerd systemd + Gateway + 4 Live Prey Loops)."""
from __future__ import annotations

import argparse
import json
import os
import signal
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

from core_cost_crusher.net_guard import sha256_hex, utc_now
from engine1_prepaid_blackhole_gateway.prepaid_gateway_server import EmpireGatewayService, make_handler
from engine2_depin_emission_harvester.depin_miner_orchestrator import DePINAutoStakingController
from engine2_depin_emission_harvester.depin_subnet_scanner import scan_live_depin_subnets
from engine3_outage_ttc_short_alpha.outage_ttc_radar import run_outage_ttc_sweep
from engine4_credit_coop_warrant_bank.credit_coop_originator import discover_credit_cohort_targets
from engine5_egress_sla_whale_hunter.whale_egress_scanner import scan_whale_domains

_STOP = threading.Event()


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def run_hunt_cycle(
    *,
    service: EmpireGatewayService,
    evidence_dir: Path,
    veritas_alpha_mirror: Optional[Path] = None,
    apex_snapshot: Optional[Path] = None,
) -> dict[str, Any]:
    """Execute one full live multi-engine prey sweep across external markets (zero mock)."""
    evidence_dir.mkdir(parents=True, exist_ok=True)
    alpha_path = evidence_dir / "compute_outage_ttc_alpha.jsonl"

    outage_sweep = run_outage_ttc_sweep(
        alpha_jsonl_path=alpha_path,
        veritas_alpha_mirror_path=veritas_alpha_mirror,
        timeout=6.0,
    )
    whale_sweep = scan_whale_domains(
        apex_snapshot_path=apex_snapshot,
        limit=25,
        timeout=6.0,
    )
    depin_scan = scan_live_depin_subnets(timeout=8.0)
    wave2_status = DePINAutoStakingController(service.ledger).evaluate_wave2_readiness(
        scan_report=depin_scan
    )
    coop_cohort = discover_credit_cohort_targets(limit=10, timeout=6.0)

    snapshot = {
        "ok": True,
        "cycle_utc": utc_now(),
        "outage_degraded_llms": outage_sweep.get("degraded_llm_count", 0),
        "outage_degraded_clouds": outage_sweep.get("degraded_cloud_count", 0),
        "whales_scanned": whale_sweep.get("scanned_count", 0),
        "whales_exposed": whale_sweep.get("exposed_whale_count", 0),
        "top_whales": [w.get("domain") for w in (whale_sweep.get("whales_ranked") or [])[:5]],
        "depin_tao_usd": (depin_scan.get("token_spot_usd") or {}).get("TAO", 0.0),
        "depin_wave2_mode": wave2_status.get("mode"),
        "coop_targets_found": coop_cohort.get("count", 0),
        "ledger_conservation": service.ledger.verify_conservation(),
    }
    snapshot["cycle_sha256"] = sha256_hex(json.dumps(snapshot, sort_keys=True))
    _atomic_write_json(evidence_dir / "latest_hunt_cycle.json", snapshot)
    _atomic_write_json(evidence_dir / "latest_whale_sweep.json", whale_sweep)
    _atomic_write_json(evidence_dir / "latest_depin_scan.json", depin_scan)
    return snapshot


def main() -> int:
    ap = argparse.ArgumentParser(description="Compute & Egress Arbitrage Empire 24x7 Hunting Daemon")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18898)
    ap.add_argument("--data-dir", default="./state")
    ap.add_argument("--evidence-dir", default="./evidence")
    ap.add_argument("--interval-sec", type=int, default=900)
    ap.add_argument("--once", action="store_true")
    ap.add_argument(
        "--veritas-alpha-mirror",
        default="/root/ainaive-work/veritas_predator/evidence/compute_outage_ttc_alpha.jsonl",
    )
    ap.add_argument(
        "--apex-snapshot",
        default="/root/ainaive-work/apex_genome_radar/data/apex_platforms_seed.json",
    )
    args = ap.parse_args()

    data_dir = Path(args.data_dir)
    ev_dir = Path(args.evidence_dir)
    veritas_path = Path(args.veritas_alpha_mirror) if Path("/root/ainaive-work/veritas_predator").exists() else None
    apex_path = Path(args.apex_snapshot) if Path(args.apex_snapshot).exists() else None

    svc = EmpireGatewayService(data_dir=data_dir)

    if args.once:
        res = run_hunt_cycle(
            service=svc,
            evidence_dir=ev_dir,
            veritas_alpha_mirror=veritas_path,
            apex_snapshot=apex_path,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    latest_state: Dict[str, Any] = {"boot_utc": utc_now()}

    def _loop() -> None:
        while not _STOP.is_set():
            try:
                latest_state.update(
                    run_hunt_cycle(
                        service=svc,
                        evidence_dir=ev_dir,
                        veritas_alpha_mirror=veritas_path,
                        apex_snapshot=apex_path,
                    )
                )
            except Exception as exc:
                latest_state["last_hunt_error"] = str(exc)
            _STOP.wait(max(30, int(args.interval_sec)))

    t = threading.Thread(target=_loop, daemon=True)
    t.start()

    srv = ThreadingHTTPServer((args.host, args.port), make_handler(svc, telemetry_provider=lambda: latest_state))

    def _sig(*_: Any) -> None:
        _STOP.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    try:
        srv.serve_forever()
    finally:
        _STOP.set()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
