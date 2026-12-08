"""Engine 2: Cost-Crushed Production Miner Bundle Generator & Wave-2 Auto-Staking ROI Gatekeeper."""
from __future__ import annotations

import json
import os
import re
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, List, Optional

from core_cost_crusher.exact_ledger import ExactEmpireLedger, usd_str
from core_cost_crusher.net_guard import canonical_json_bytes, sha256_hex, utc_now


def _parse_netuid(subnet_id: str) -> Optional[int]:
    m = re.search(r"(\d+)", str(subnet_id or ""))
    return int(m.group(1)) if m else None


def _find_subnet_snapshot(scan_report: Optional[Dict[str, Any]], subnet_id: str) -> Optional[Dict[str, Any]]:
    if not isinstance(scan_report, dict):
        return None
    target_nid = _parse_netuid(subnet_id)
    for key in ("top_profitable_subnets", "top_competitive_multi_miner_subnets"):
        for row in scan_report.get(key) or []:
            if isinstance(row, dict) and target_nid is not None and row.get("netuid") == target_nid:
                return dict(row)
    top = (scan_report.get("top_profitable_subnets") or [None])[0]
    return dict(top) if isinstance(top, dict) and target_nid is None else None


def _build_miner_script(subnet_id: str, wallet_hotkey: str, default_port: int) -> str:
    return f'''#!/usr/bin/env python3
"""Cost-Crushed Production Bittensor/DePIN Miner ({subnet_id}) wrapping 0-Core Cost Collapse Engine."""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from fractions import Fraction
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

# Resolve repository root dynamically so the bundle executes cleanly from any directory
_HERE = Path(__file__).resolve().parent
for _cand in (_HERE, _HERE.parent, _HERE.parent.parent, Path.cwd(), Path("/app")):
    if (_cand / "core_cost_crusher").is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))
        break

from core_cost_crusher.cost_collapse_engine import (  # noqa: E402
    CompileOutDFACompiler,
    FleetArbitrageRouter,
    GlobalSemanticCache,
)
from core_cost_crusher.exact_ledger import ExactEmpireLedger, usd_str  # noqa: E402
from core_cost_crusher.net_guard import utc_now  # noqa: E402
from engine2_depin_emission_harvester.real_bittensor_axon import (  # noqa: E402
    RealBittensorAxonService,
    ReuseThreadingHTTPServer,
    build_signed_dendrite_headers,
    make_axon_handler,
)
from engine2_depin_emission_harvester.subtensor_wallet_bridge import (  # noqa: E402
    BittensorSS58Wallet,
)

DEFAULT_SUBNET_ID = {subnet_id!r}
DEFAULT_HOTKEY = {wallet_hotkey!r}
DEFAULT_AXON_PORT = {int(default_port)}


class CostCrushedMinerRuntime:
    """Axon execution kernel combining SemanticCache + CompileOutDFA + ExactEmpireLedger."""

    def __init__(
        self,
        *,
        subnet_id: str = DEFAULT_SUBNET_ID,
        wallet_hotkey: str = DEFAULT_HOTKEY,
        state_dir: Path | None = None,
    ) -> None:
        self.subnet_id = subnet_id
        self.wallet_hotkey = wallet_hotkey
        self.state_dir = Path(state_dir) if state_dir is not None else (_HERE / "state")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.cache = GlobalSemanticCache(self.state_dir / "miner_cache.sqlite3")
        self.dfa = CompileOutDFACompiler()
        self.router = FleetArbitrageRouter(self.cache, self.dfa)
        self.ledger = ExactEmpireLedger(self.state_dir / "miner_ledger.sqlite3")
        self.started_utc = utc_now()
        self.requests_served = 0
        self.zero_cogs_hits = 0

    def load_config(self) -> Dict[str, Any]:
        cfg_path = _HERE / "miner_config.json"
        if cfg_path.is_file():
            try:
                return json.loads(cfg_path.read_text(encoding="utf-8"))
            except ValueError:
                pass
        return {{"subnet_id": self.subnet_id, "wallet_hotkey": self.wallet_hotkey}}

    def handle_prompt(
        self,
        *,
        prompt: str,
        baseline_model: str = "deepseek/deepseek-chat",
        task_kind: str = "auto",
        response_format: Optional[str] = None,
        upstream_executor: Optional[Any] = None,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        res = self.router.route_and_execute(
            prompt=prompt,
            baseline_model=baseline_model,
            task_kind=task_kind,
            response_format=response_format,
            upstream_executor=upstream_executor,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        self.requests_served += 1
        actual_cogs = res.get("actual_cogs_usd", Fraction(0, 1))
        if res.get("ok") and actual_cogs == 0:
            self.zero_cogs_hits += 1
        return {{
            "ok": bool(res.get("ok")),
            "subnet_id": self.subnet_id,
            "wallet_hotkey": self.wallet_hotkey,
            "execution_tier": res.get("execution_tier"),
            "cache_hit": bool(res.get("cache_hit")),
            "compile_out_hit": bool(res.get("compile_out_hit")),
            "routed_model": res.get("routed_model"),
            "actual_cogs_usd": usd_str(actual_cogs) if isinstance(actual_cogs, Fraction) else str(actual_cogs),
            "latency_ms": elapsed_ms,
            "output": res.get("output"),
            "error": res.get("error"),
        }}

    def health_payload(self) -> Dict[str, Any]:
        cons = self.ledger.verify_conservation()
        return {{
            "ok": bool(cons.get("ok")),
            "subnet_id": self.subnet_id,
            "wallet_hotkey": self.wallet_hotkey,
            "started_utc": self.started_utc,
            "requests_served": self.requests_served,
            "zero_cogs_hits": self.zero_cogs_hits,
            "ledger_conservation_ok": bool(cons.get("ok")),
            "net_sum_exact": cons.get("net_sum_exact"),
        }}


def serve_axon_request(
    prompt: str,
    baseline_model: str = "deepseek/deepseek-chat",
    *,
    task_kind: str = "auto",
    response_format: Optional[str] = None,
    state_dir: Path | None = None,
    upstream_executor: Optional[Any] = None,
) -> Dict[str, Any]:
    """Single-shot Axon prompt handler wrapping SemanticCache + CompileOutDFA."""
    rt = CostCrushedMinerRuntime(state_dir=state_dir)
    return rt.handle_prompt(
        prompt=prompt,
        baseline_model=baseline_model,
        task_kind=task_kind,
        response_format=response_format,
        upstream_executor=upstream_executor,
    )


def _make_axon_handler(runtime: CostCrushedMinerRuntime):
    class _AxonHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, body: Dict[str, Any]) -> None:
            raw = json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path in ("/health", "/healthz", "/"):
                self._send_json(200, runtime.health_payload())
                return
            self._send_json(404, {{"ok": False, "error": "not_found"}})

        def do_POST(self) -> None:
            if self.path != "/axon/inference":
                self._send_json(404, {{"ok": False, "error": "not_found"}})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(min(length, 262_144)).decode("utf-8"))
            except ValueError as exc:
                self._send_json(400, {{"ok": False, "error": f"invalid_json:{{exc}}"}})
                return
            prompt = str(payload.get("prompt") or "")
            if not prompt.strip():
                self._send_json(400, {{"ok": False, "error": "prompt_required"}})
                return
            res = runtime.handle_prompt(
                prompt=prompt,
                baseline_model=str(payload.get("baseline_model") or "deepseek/deepseek-chat"),
                task_kind=str(payload.get("task_kind") or "auto"),
                response_format=payload.get("response_format"),
            )
            self._send_json(200 if res.get("ok") else 502, res)

    return _AxonHandler


def run_self_test() -> Dict[str, Any]:
    """Execute zero-external-spend end-to-end self-test of DFA, Cache, Ledger, Gatekeeper & Axon HTTP."""
    with tempfile.TemporaryDirectory() as td:
        rt = CostCrushedMinerRuntime(state_dir=Path(td))
        # 1) CompileOut DFA deterministic extraction check ($0 COGS)
        kv_res = rt.handle_prompt(
            prompt="subnet: {subnet_id}; asset: TAO; mode: verify",
            task_kind="deterministic_kv_extract",
            response_format="json_kv",
        )
        # 2) GlobalSemanticCache repeat hit check ($0 COGS)
        cache_res = rt.handle_prompt(
            prompt="  subnet: {subnet_id};  asset: TAO; mode: verify ",
            task_kind="deterministic_kv_extract",
            response_format="json_kv",
        )
        # 3) ExactEmpireLedger double-entry conservation check
        cons = rt.ledger.verify_conservation()
        # 4) Ephemeral REAL Bittensor Axon HTTP /axon/health, /TextPrompting Synapse + replay rejection smoke check
        axon_svc = RealBittensorAxonService(state_dir=Path(td) / "axon_state", subnet_name=rt.subnet_id)
        dendrite_wallet = BittensorSS58Wallet(Path(td) / "dendrite_wallet.json")
        srv = ReuseThreadingHTTPServer(("127.0.0.1", 0), make_axon_handler(axon_svc))
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        http_health_ok = False
        http_infer_ok = False
        replay_rejected_ok = False
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{{port}}/axon/health", timeout=5) as r:
                h_data = json.loads(r.read().decode("utf-8"))
                http_health_ok = (r.status == 200) and bool(h_data.get("ok"))
            body_bytes = json.dumps({{
                "prompt": "vendor: cloudflare; tier: zero_egress",
                "task_kind": "deterministic_kv_extract",
                "response_format": "json_kv",
            }}).encode("utf-8")
            hdrs = build_signed_dendrite_headers(
                dendrite_wallet=dendrite_wallet,
                axon_hotkey=axon_svc.wallet.hotkey_ss58,
                body_bytes=body_bytes,
                synapse_name="TextPrompting",
            )
            req = urllib.request.Request(
                f"http://127.0.0.1:{{port}}/TextPrompting",
                data=body_bytes,
                headers=hdrs,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r2:
                inf_data = json.loads(r2.read().decode("utf-8"))
                crusher = inf_data.get("empire_cost_crusher") or {{}}
                http_infer_ok = (
                    (r2.status == 200)
                    and bool(inf_data.get("ok"))
                    and crusher.get("actual_cogs_usd") == "0.000000"
                    and bool(inf_data.get("dendrite", {{}}).get("ed25519_verified"))
                )
            # Replaying exact same nonce must be rejected with HTTP 409
            req_replay = urllib.request.Request(
                f"http://127.0.0.1:{{port}}/TextPrompting",
                data=body_bytes,
                headers=hdrs,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req_replay, timeout=5):
                    replay_rejected_ok = False
            except urllib.error.HTTPError as exc:
                replay_rejected_ok = (int(exc.code) == 409)
                exc.close()
        finally:
            srv.shutdown()
            srv.server_close()

        cfg = rt.load_config()
        checks = {{
            "dfa_compileout_zero_cogs": bool(kv_res.get("ok")) and bool(kv_res.get("compile_out_hit")) and kv_res.get("actual_cogs_usd") == "0.000000",
            "semantic_cache_zero_cogs": bool(cache_res.get("ok")) and bool(cache_res.get("cache_hit")) and cache_res.get("actual_cogs_usd") == "0.000000",
            "ledger_conservation_exact_zero": bool(cons.get("ok")) and cons.get("net_sum_exact") == "0",
            "axon_http_health_200": http_health_ok,
            "axon_http_synapse_200": http_infer_ok,
            "axon_nonce_replay_409": replay_rejected_ok,
        }}
        return {{
            "ok": all(checks.values()),
            "mode": "self_test",
            "checked_at_utc": utc_now(),
            "subnet": rt.subnet_id,
            "hotkey": axon_svc.wallet.hotkey_ss58,
            "checks": checks,
            "target_snapshot": cfg.get("live_subnet_snapshot"),
        }}


def main() -> int:
    ap = argparse.ArgumentParser(description=f"Empire Cost-Crushed DePIN Miner ({{DEFAULT_SUBNET_ID}})")
    ap.add_argument("--dry-run", action="store_true", help="Run full self-test without binding public Axon")
    ap.add_argument("--self-test", action="store_true", help="Run full self-test and exit")
    ap.add_argument("--serve", action="store_true", help="Start live Bittensor-protocol HTTP Axon server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=int(os.environ.get("AXON_PORT", str(DEFAULT_AXON_PORT))))
    ap.add_argument("--state-dir", default=str(_HERE / "state"))
    args = ap.parse_args()

    if args.serve and not (args.dry_run or args.self_test):
        axon_svc = RealBittensorAxonService(state_dir=Path(args.state_dir), subnet_name=DEFAULT_SUBNET_ID)
        srv = ReuseThreadingHTTPServer((args.host, args.port), make_axon_handler(axon_svc))
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    res = run_self_test()
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _build_gatekeeper_script(subnet_id: str) -> str:
    return f'''#!/usr/bin/env python3
"""Wave-2 Auto-Staking ROI Gatekeeper for {subnet_id} (strict TG-032, Exact Fraction reserve check)."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict

_HERE = Path(__file__).resolve().parent
for _cand in (_HERE, _HERE.parent, _HERE.parent.parent, Path.cwd(), Path("/app")):
    if (_cand / "core_cost_crusher").is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))
        break

from core_cost_crusher.exact_ledger import ExactEmpireLedger  # noqa: E402
from engine2_depin_emission_harvester.depin_miner_orchestrator import DePINAutoStakingController  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave-2 Auto-Staking ROI Gatekeeper")
    ap.add_argument("--config", default=str(_HERE / "miner_config.json"))
    ap.add_argument("--scan-json", default="", help="Optional path to live depin_live_roi_table.json")
    ap.add_argument("--ledger-db", default="", help="Optional path to ExactEmpireLedger SQLite DB")
    args = ap.parse_args()

    cfg: Dict[str, Any] = json.loads(Path(args.config).read_text(encoding="utf-8"))
    if args.scan_json and Path(args.scan_json).is_file():
        scan_report = json.loads(Path(args.scan_json).read_text(encoding="utf-8"))
    else:
        snap = cfg.get("live_subnet_snapshot")
        scan_report = {{
            "top_profitable_subnets": [snap] if isinstance(snap, dict) else [],
            "wave2_min_stake_threshold_usd": snap.get("registration_burn_usd") if isinstance(snap, dict) else None,
        }}

    gate_cfg = cfg.get("roi_gatekeeper") or {{}}
    min_net = float(gate_cfg.get("min_net_daily_usd", 5.0))
    max_payback = float(gate_cfg.get("max_payback_days", 30.0))

    if args.ledger_db and Path(args.ledger_db).is_file():
        ledger = ExactEmpireLedger(Path(args.ledger_db))
        out = DePINAutoStakingController(ledger).evaluate_wave2_readiness(
            scan_report=scan_report,
            min_net_daily_usd=min_net,
            max_payback_days=max_payback,
        )
    else:
        with tempfile.TemporaryDirectory() as td:
            ledger = ExactEmpireLedger(Path(td) / "ephemeral_gatekeeper.sqlite3")
            out = DePINAutoStakingController(ledger).evaluate_wave2_readiness(
                scan_report=scan_report,
                min_net_daily_usd=min_net,
                max_payback_days=max_payback,
            )

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _build_dockerfile(subnet_id: str, axon_port: int) -> str:
    return (
        f"# Production Cost-Crushed DePIN Miner Container ({subnet_id})\n"
        f"FROM python:3.12-slim\n\n"
        f"ENV PYTHONUNBUFFERED=1 \\\n"
        f"    PYTHONDONTWRITEBYTECODE=1 \\\n"
        f"    AXON_PORT={int(axon_port)}\n\n"
        f"RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \\\n"
        f"    && rm -rf /var/lib/apt/lists/* \\\n"
        f"    && useradd --create-home --shell /usr/sbin/nologin miner\n\n"
        f"WORKDIR /app\n"
        f"COPY core_cost_crusher/ /app/core_cost_crusher/\n"
        f"COPY engine2_depin_emission_harvester/ /app/engine2_depin_emission_harvester/\n"
        f"COPY empire_depin_miner.py wave2_roi_gatekeeper.py miner_config.json healthcheck.sh /app/\n"
        f"RUN chmod 0755 /app/empire_depin_miner.py /app/wave2_roi_gatekeeper.py /app/healthcheck.sh \\\n"
        f"    && mkdir -p /app/state && chown -R miner:miner /app\n\n"
        f"USER miner\n"
        f"EXPOSE {int(axon_port)}\n"
        f"HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \\\n"
        f"    CMD [\"/app/healthcheck.sh\"]\n\n"
        f"ENTRYPOINT [\"python3\", \"/app/empire_depin_miner.py\"]\n"
        f"CMD [\"--serve\", \"--host\", \"0.0.0.0\", \"--port\", \"{int(axon_port)}\"]\n"
    )


def _build_healthcheck_sh(axon_port: int) -> str:
    return (
        "#!/usr/bin/env sh\n"
        "set -eu\n"
        'SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n'
        'if [ "${1:-}" = "--self-test" ] || [ "${1:-}" = "--dry-run" ]; then\n'
        '  python3 "$SCRIPT_DIR/empire_depin_miner.py" --self-test\n'
        "  exit $?\n"
        "fi\n"
        f'PORT="${{AXON_PORT:-{int(axon_port)}}}"\n'
        'BODY="$(curl -fsS --max-time 4 "http://127.0.0.1:${PORT}/health")"\n'
        'printf "%s" "$BODY" | grep -q \'"ok": true\'\n'
    )


def _build_systemd_unit(subnet_id: str, axon_port: int) -> str:
    return (
        f"[Unit]\n"
        f"Description=Empire Cost-Crushed DePIN Miner ({subnet_id})\n"
        f"After=network-online.target\n"
        f"Wants=network-online.target\n\n"
        f"[Service]\n"
        f"Type=simple\n"
        f"WorkingDirectory=/opt/empire-miner\n"
        f"Environment=PYTHONUNBUFFERED=1\n"
        f"Environment=AXON_PORT={int(axon_port)}\n"
        f"ExecStartPre=/usr/bin/python3 /opt/empire-miner/wave2_roi_gatekeeper.py --config /opt/empire-miner/miner_config.json\n"
        f"ExecStart=/usr/bin/python3 /opt/empire-miner/empire_depin_miner.py --serve --host 0.0.0.0 --port {int(axon_port)} --state-dir /var/lib/empire-miner/{subnet_id}\n"
        f"Restart=always\n"
        f"RestartSec=5\n"
        f"NoNewPrivileges=true\n"
        f"PrivateTmp=true\n"
        f"ProtectSystem=strict\n"
        f"ReadWritePaths=/var/lib/empire-miner\n\n"
        f"[Install]\n"
        f"WantedBy=multi-user.target\n"
    )


def generate_miner_bundle(
    *,
    subnet_id: str,
    output_dir: str | Path,
    wallet_hotkey: str = "empire-miner-hotkey",
    scan_report: Optional[Dict[str, Any]] = None,
    axon_port: int = 8091,
    min_net_daily_usd: float = 5.0,
    max_payback_days: float = 30.0,
) -> dict[str, Any]:
    """Emit complete production cost-crushed miner bundle (Dockerfile, runner, systemd, healthcheck, ROI gatekeeper)."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    clean_subnet = re.sub(r"[^a-zA-Z0-9_-]", "", str(subnet_id or "sn0")).lower() or "sn0"
    live_snap = _find_subnet_snapshot(scan_report, clean_subnet)

    runner_py = out_dir / "empire_depin_miner.py"
    runner_py.write_text(_build_miner_script(clean_subnet, wallet_hotkey, axon_port), encoding="utf-8")
    os.chmod(runner_py, 0o755)

    gatekeeper_py = out_dir / "wave2_roi_gatekeeper.py"
    gatekeeper_py.write_text(_build_gatekeeper_script(clean_subnet), encoding="utf-8")
    os.chmod(gatekeeper_py, 0o755)

    dockerfile = out_dir / "Dockerfile"
    dockerfile.write_text(_build_dockerfile(clean_subnet, axon_port), encoding="utf-8")

    healthcheck_sh = out_dir / "healthcheck.sh"
    healthcheck_sh.write_text(_build_healthcheck_sh(axon_port), encoding="utf-8")
    os.chmod(healthcheck_sh, 0o755)

    unit_txt = out_dir / f"empire-miner-{clean_subnet}.service"
    unit_txt.write_text(_build_systemd_unit(clean_subnet, axon_port), encoding="utf-8")

    config_doc = {
        "schema_version": "empire-depin-miner-bundle/2.0",
        "generated_at_utc": utc_now(),
        "subnet_id": clean_subnet,
        "netuid": _parse_netuid(clean_subnet),
        "wallet_hotkey": wallet_hotkey,
        "axon_port": int(axon_port),
        "roi_gatekeeper": {
            "min_net_daily_usd": float(min_net_daily_usd),
            "max_payback_days": float(max_payback_days),
        },
        "live_subnet_snapshot": live_snap,
    }
    config_json = out_dir / "miner_config.json"
    config_json.write_text(json.dumps(config_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    file_hashes = {
        "empire_depin_miner.py": sha256_hex(runner_py.read_bytes()),
        "wave2_roi_gatekeeper.py": sha256_hex(gatekeeper_py.read_bytes()),
        "Dockerfile": sha256_hex(dockerfile.read_bytes()),
        "healthcheck.sh": sha256_hex(healthcheck_sh.read_bytes()),
        unit_txt.name: sha256_hex(unit_txt.read_bytes()),
        "miner_config.json": sha256_hex(config_json.read_bytes()),
    }
    bundle_manifest_sha = sha256_hex(canonical_json_bytes(file_hashes))

    return {
        "ok": True,
        "subnet_id": clean_subnet,
        "runner_path": str(runner_py),
        "dockerfile_path": str(dockerfile),
        "systemd_unit": str(unit_txt),
        "healthcheck_path": str(healthcheck_sh),
        "gatekeeper_path": str(gatekeeper_py),
        "config_path": str(config_json),
        "files": file_hashes,
        "bundle_sha256": bundle_manifest_sha,
    }


def generate_top_roi_miner_bundle(
    *,
    scan_report: Dict[str, Any],
    output_dir: str | Path,
    wallet_hotkey: str = "empire-miner-hotkey",
    axon_port: int = 8091,
    min_net_daily_usd: float = 5.0,
    max_payback_days: float = 30.0,
) -> dict[str, Any]:
    """Select the #1 highest-net-ROI live Bittensor subnet from scan_report and emit its full bundle."""
    top = (scan_report.get("top_profitable_subnets") or [None])[0]
    if not isinstance(top, dict) or top.get("netuid") is None:
        return {"ok": False, "error": "no_live_profitable_subnet_in_scan_report"}
    subnet_id = f"sn{int(top['netuid'])}"
    res = generate_miner_bundle(
        subnet_id=subnet_id,
        output_dir=output_dir,
        wallet_hotkey=wallet_hotkey,
        scan_report=scan_report,
        axon_port=axon_port,
        min_net_daily_usd=min_net_daily_usd,
        max_payback_days=max_payback_days,
    )
    res["selected_subnet"] = {
        "netuid": top.get("netuid"),
        "subnet_name": top.get("subnet_name"),
        "est_net_daily_usd": top.get("est_net_daily_usd"),
        "registration_burn_tao": top.get("registration_burn_tao"),
        "registration_burn_usd": top.get("registration_burn_usd"),
        "payback_days": top.get("payback_days"),
    }
    return res


class DePINAutoStakingController:
    """Monitors Wave-1 settled depin_staking_reserve and enforces ROI + capital gates for Wave-2 auto-staking."""

    def __init__(self, ledger: ExactEmpireLedger) -> None:
        self.ledger = ledger

    def evaluate_wave2_readiness(
        self,
        *,
        scan_report: Dict[str, Any],
        min_net_daily_usd: float = 5.0,
        max_payback_days: float = 30.0,
    ) -> dict[str, Any]:
        bals = self.ledger.account_balances()
        reserve = bals.get("depin_staking_reserve", Fraction(0, 1))
        top = (scan_report.get("top_profitable_subnets") or [None])[0]
        raw_thresh = scan_report.get("wave2_min_stake_threshold_usd")
        if raw_thresh is None and isinstance(top, dict):
            raw_thresh = top.get("registration_burn_usd")

        threshold = Fraction(str(round(float(raw_thresh), 6))) if raw_thresh is not None else None
        burn_tao = top.get("registration_burn_tao") if isinstance(top, dict) else None

        roi_reasons: List[str] = []
        roi_ok = False
        if isinstance(top, dict):
            net_d = top.get("est_net_daily_usd")
            payback = top.get("payback_days")
            reg_open = top.get("registration_allowed")
            if net_d is None:
                roi_reasons.append("missing_live_est_net_daily_usd")
            elif float(net_d) < min_net_daily_usd:
                roi_reasons.append(f"est_net_daily_usd_below_floor:{net_d}<{min_net_daily_usd}")
            if payback is None:
                roi_reasons.append("missing_live_payback_days")
            elif float(payback) > max_payback_days:
                roi_reasons.append(f"payback_days_above_ceiling:{payback}>{max_payback_days}")
            if reg_open is False:
                roi_reasons.append("subnet_registration_closed_on_chain")
            roi_ok = len(roi_reasons) == 0
        else:
            roi_reasons.append("no_live_subnet_candidate")

        funded = threshold is not None and threshold > 0 and reserve >= threshold
        shortfall = max(Fraction(0, 1), threshold - reserve) if threshold is not None else None
        ready = bool(funded and roi_ok)

        if threshold is None:
            mode = "AWAITING_LIVE_THRESHOLD"
        elif not roi_ok:
            mode = "ROI_GATE_REJECTED"
        elif ready:
            mode = "AUTO_FUNDED_READY"
        else:
            mode = "WAVE1_RESERVE_ACCUMULATING"

        return {
            "ok": True,
            "checked_at_utc": utc_now(),
            "depin_staking_reserve_usd": usd_str(reserve),
            "required_min_stake_usd": usd_str(threshold) if threshold is not None else None,
            "required_burn_tao": burn_tao,
            "shortfall_usd": usd_str(shortfall) if shortfall is not None else None,
            "roi_gate_passed": roi_ok,
            "roi_gate_reasons": roi_reasons,
            "ready_to_ignite_wave2": ready,
            "top_target": top,
            "mode": mode,
            "bounded_risk_capital_gate": (
                {
                    "requires_external_capital_if_wave1_zero": not funded,
                    "exact_registration_burn_usd": usd_str(threshold) if threshold is not None else None,
                    "exact_registration_burn_tao": burn_tao,
                    "subnet_netuid": top.get("netuid") if isinstance(top, dict) else None,
                    "subnet_name": top.get("subnet_name") if isinstance(top, dict) else None,
                }
                if threshold is not None
                else None
            ),
        }
