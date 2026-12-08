"""24x7 Autonomous Sovereign Empire Hunting Daemon (RackNerd systemd + Public HTTPS Gateway + 4 Live Prey Loops)."""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from core_cost_crusher.net_guard import sha256_hex, utc_now
from engine1_prepaid_blackhole_gateway.prepaid_gateway_server import (
    EmpireGatewayService,
    ReuseThreadingHTTPServer,
    make_handler,
)
from engine2_depin_emission_harvester.depin_miner_orchestrator import DePINAutoStakingController
from engine2_depin_emission_harvester.depin_subnet_scanner import scan_live_depin_subnets
from engine3_outage_ttc_short_alpha.outage_ttc_radar import run_outage_ttc_sweep
from engine4_credit_coop_warrant_bank.credit_coop_originator import discover_credit_cohort_targets
from engine5_egress_sla_whale_hunter.whale_egress_scanner import scan_whale_domains

_STOP = threading.Event()
PUBLIC_GATEWAY_REGISTER_URL = os.environ.get(
    "EMPIRE_PUBLIC_REGISTER_URL", "http://127.0.0.1:8700/v1/routes/register"
)
PUBLIC_SUBDOMAIN = os.environ.get("EMPIRE_PUBLIC_SUBDOMAIN", "empire.fastmesh.dev")
PUBLIC_ROUTE_SLUG = os.environ.get("EMPIRE_PUBLIC_SLUG", "empire")


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def _load_gateway_admin_token() -> str:
    """Resolve FastMesh gateway admin token strictly in-memory (zero echo)."""
    tok = os.environ.get("GATEWAY_ADMIN_TOKEN", "").strip()
    if tok:
        return tok
    for env_path in (Path("/etc/fastmesh/.env"),):
        if not env_path.is_file():
            continue
        try:
            for ln in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r"^\s*(?:export\s+)?GATEWAY_ADMIN_TOKEN\s*=\s*(.+)$", ln)
                if m:
                    val = m.group(1).strip().strip('"').strip("'")
                    if val:
                        return val
        except OSError:
            continue
    return ""


def register_public_route(
    port: int,
    *,
    slug: str = PUBLIC_ROUTE_SLUG,
    public_subdomain: str = PUBLIC_SUBDOMAIN,
    gateway_url: str = PUBLIC_GATEWAY_REGISTER_URL,
) -> Dict[str, Any]:
    """Register live public FastMesh reverse-proxy route via /v1/routes/register."""
    payload = {
        "slug": slug,
        "loop_id": "compute_egress_empire",
        "organism_id": "compute-token-egress-arbitrage-empire",
        "upstream_host": "127.0.0.1",
        "upstream_port": int(port),
        "health_path": "/health",
        "webhook_path": "/webhooks/creem",
        "enabled": True,
        "public_subdomain": public_subdomain,
        "entrypoint": "runtime/empire_hunting_daemon.py",
    }
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    admin_tok = _load_gateway_admin_token()
    if admin_tok:
        headers["X-Admin-Token"] = admin_tok
    req = urllib.request.Request(
        gateway_url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers=headers,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=8.0) as resp:
            raw = resp.read(65_536).decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {"ok": True, "status": int(resp.status)}
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read(4096).decode("utf-8", errors="replace") if exc.fp else str(exc)
            return {"ok": False, "status": int(exc.code), "error": detail[:300]}
        finally:
            exc.close()
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _run_isolated(name: str, fn: Callable[[], dict[str, Any]], errors: Dict[str, str], timings: Dict[str, float]) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        res = fn()
        timings[name] = round(time.monotonic() - t0, 2)
        if not isinstance(res, dict):
            errors[name] = f"invalid_return_type:{type(res).__name__}"
            return {"ok": False, "error": errors[name]}
        return res
    except Exception as exc:
        timings[name] = round(time.monotonic() - t0, 2)
        errors[name] = f"{type(exc).__name__}: {exc}"
        return {"ok": False, "error": errors[name]}


def run_hunt_cycle(
    *,
    service: EmpireGatewayService,
    evidence_dir: Path,
    veritas_alpha_mirror: Optional[Path] = None,
    apex_snapshot: Optional[Path] = None,
) -> dict[str, Any]:
    """Execute one full live multi-engine prey sweep with bounded concurrency & strict per-engine isolation."""
    evidence_dir.mkdir(parents=True, exist_ok=True)
    alpha_path = evidence_dir / "compute_outage_ttc_alpha.jsonl"
    engine_errors: Dict[str, str] = {}
    engine_durations_sec: Dict[str, float] = {}
    lock = threading.Lock()

    def _safe_run(name: str, fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        local_err: Dict[str, str] = {}
        local_dur: Dict[str, float] = {}
        res = _run_isolated(name, fn, local_err, local_dur)
        with lock:
            engine_errors.update(local_err)
            engine_durations_sec.update(local_dur)
        return res

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_outage = pool.submit(
            _safe_run,
            "engine3_outage_ttc",
            lambda: run_outage_ttc_sweep(
                alpha_jsonl_path=alpha_path,
                veritas_alpha_mirror_path=veritas_alpha_mirror,
                timeout=5.0,
            ),
        )
        f_whale = pool.submit(
            _safe_run,
            "engine5_whale_egress",
            lambda: scan_whale_domains(
                apex_snapshot_path=apex_snapshot,
                limit=100,
                timeout=3.0,
                include_tranco=False,
                probe_asset_subdomains=False,
                max_workers=24,
            ),
        )
        f_depin = pool.submit(
            _safe_run,
            "engine2_depin_scanner",
            lambda: scan_live_depin_subnets(timeout=6.0),
        )
        f_coop = pool.submit(
            _safe_run,
            "engine4_credit_coop",
            lambda: discover_credit_cohort_targets(limit=10, timeout=5.0),
        )
        outage_sweep = f_outage.result()
        whale_sweep = f_whale.result()
        depin_scan = f_depin.result()
        coop_cohort = f_coop.result()

    wave2_status = _safe_run(
        "engine2_wave2_staking",
        lambda: DePINAutoStakingController(service.ledger).evaluate_wave2_readiness(
            scan_report=depin_scan
        ),
    )

    cons = service.ledger.verify_conservation()
    engines_ok = 4 - sum(
        1
        for k in ("engine3_outage_ttc", "engine5_whale_egress", "engine2_depin_scanner", "engine4_credit_coop")
        if k in engine_errors
    )
    snapshot: Dict[str, Any] = {
        "ok": bool(cons.get("ok")) and engines_ok > 0,
        "cycle_utc": utc_now(),
        "engines_ok_count": engines_ok,
        "engine_errors": engine_errors,
        "engine_durations_sec": engine_durations_sec,
        "outage_degraded_llms": outage_sweep.get("degraded_llm_count"),
        "outage_degraded_clouds": outage_sweep.get("degraded_cloud_count"),
        "whales_scanned": whale_sweep.get("scanned_count"),
        "whales_exposed": whale_sweep.get("exposed_whale_count"),
        "top_whales": [w.get("domain") for w in (whale_sweep.get("whales_ranked") or [])[:5]],
        "depin_tao_usd": (depin_scan.get("token_spot_usd") or {}).get("TAO"),
        "depin_wave2_mode": wave2_status.get("mode"),
        "coop_targets_found": coop_cohort.get("count"),
        "ledger_conservation": cons,
    }
    snapshot["cycle_sha256"] = sha256_hex(json.dumps(snapshot, sort_keys=True))
    _atomic_write_json(evidence_dir / "latest_hunt_cycle.json", snapshot)
    if whale_sweep.get("ok"):
        _atomic_write_json(evidence_dir / "latest_whale_sweep.json", whale_sweep)
    if depin_scan.get("ok"):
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
    ap.add_argument("--no-public-register", action="store_true")
    ap.add_argument("--public-slug", default=PUBLIC_ROUTE_SLUG)
    ap.add_argument("--public-subdomain", default=PUBLIC_SUBDOMAIN)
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

    svc = EmpireGatewayService(data_dir=data_dir, evidence_dir=ev_dir)

    if args.once:
        res = run_hunt_cycle(
            service=svc,
            evidence_dir=ev_dir,
            veritas_alpha_mirror=veritas_path,
            apex_snapshot=apex_path,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    state_lock = threading.Lock()
    latest_state: Dict[str, Any] = {
        "boot_utc": utc_now(),
        "public_url": f"https://{args.public_subdomain}",
        "public_route_registered": False,
    }

    if not args.no_public_register:
        reg = register_public_route(
            args.port,
            slug=args.public_slug,
            public_subdomain=args.public_subdomain,
        )
        with state_lock:
            latest_state["public_route_registered"] = bool(reg.get("ok"))
            if not reg.get("ok"):
                latest_state["public_route_error"] = str(reg.get("error") or "registration_failed")[:240]

    def _telemetry() -> dict[str, Any]:
        with state_lock:
            return dict(latest_state)

    def _loop() -> None:
        while not _STOP.is_set():
            try:
                snap = run_hunt_cycle(
                    service=svc,
                    evidence_dir=ev_dir,
                    veritas_alpha_mirror=veritas_path,
                    apex_snapshot=apex_path,
                )
                with state_lock:
                    latest_state.update(snap)
                    if not snap.get("engine_errors"):
                        latest_state.pop("last_hunt_error", None)
                    else:
                        latest_state["last_hunt_error"] = "; ".join(
                            f"{k}:{v}" for k, v in sorted(snap["engine_errors"].items())
                        )
            except Exception as exc:
                with state_lock:
                    latest_state["last_hunt_error"] = f"{type(exc).__name__}: {exc}"
            _STOP.wait(max(30, int(args.interval_sec)))

    t = threading.Thread(target=_loop, daemon=True)
    t.start()

    srv = ReuseThreadingHTTPServer((args.host, args.port), make_handler(svc, telemetry_provider=_telemetry))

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
