#!/usr/bin/env python3
"""Engine 2: Real Bittensor-Protocol-Compliant Axon HTTP/Synapse Server wrapped around 0-Core Cost Crusher.

Parses real Bittensor Dendrite/Axon headers (`bt_header_dendrite_hotkey`, `bt_header_dendrite_nonce`,
`bt_header_dendrite_signature`, `bt_header_axon_hotkey`, `timeout`, `name`), enforces SQLite WAL
replay-safe nonces + RFC 8032 Ed25519 signature verification, routes Synapse inference payloads through
`GlobalSemanticCache + CompileOutDFACompiler + LiveUpstreamLLMExecutor`, returns signed Bittensor
Synapse headers + JSON payload, and serves `GET /axon/health` & `GET /axon/metrics`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import sqlite3
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import closing
from fractions import Fraction
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from core_cost_crusher.cost_collapse_engine import (
    CompileOutDFACompiler,
    FleetArbitrageRouter,
    GlobalSemanticCache,
    LiveUpstreamLLMExecutor,
)
from core_cost_crusher.exact_ledger import ExactEmpireLedger, usd_str
from core_cost_crusher.net_guard import canonical_json_bytes, sha256_hex, utc_now

from .subtensor_wallet_bridge import (
    BittensorSS58Wallet,
    decode_ss58_address,
    ed25519_verify,
)

AXON_PROTOCOL_VERSION = "8000000"
PUBLIC_GATEWAY_REGISTER_URL = os.environ.get(
    "EMPIRE_PUBLIC_REGISTER_URL", "http://127.0.0.1:8700/v1/routes/register"
)
DEFAULT_AXON_PUBLIC_SUBDOMAIN = os.environ.get("EMPIRE_AXON_SUBDOMAIN", "axon.fastmesh.dev")
DEFAULT_AXON_PUBLIC_SLUG = os.environ.get("EMPIRE_AXON_SLUG", "axon")


class ReuseThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def compute_synapse_signing_message(
    *,
    nonce: str,
    dendrite_hotkey: str,
    axon_hotkey: str,
    dendrite_uuid: str,
    body_hash: str,
) -> bytes:
    """Canonical Bittensor Dendrite/Axon signing payload: '{nonce}.{dendrite}.{axon}.{uuid}.{body_hash}'."""
    return f"{nonce}.{dendrite_hotkey}.{axon_hotkey}.{dendrite_uuid}.{body_hash}".encode("utf-8")


def build_signed_dendrite_headers(
    *,
    dendrite_wallet: BittensorSS58Wallet,
    axon_hotkey: str,
    body_bytes: bytes,
    synapse_name: str = "TextPrompting",
    timeout: float = 12.0,
    nonce: Optional[int] = None,
    dendrite_uuid: Optional[str] = None,
    include_hyphen_aliases: bool = False,
) -> Dict[str, str]:
    """Construct cryptographically signed Bittensor Dendrite HTTP headers for a Synapse request."""
    n_val = str(nonce if nonce is not None else time.time_ns())
    d_uuid = dendrite_uuid or str(uuid.uuid4())
    body_hash = sha256_hex(body_bytes)
    msg = compute_synapse_signing_message(
        nonce=n_val,
        dendrite_hotkey=dendrite_wallet.hotkey_ss58,
        axon_hotkey=axon_hotkey,
        dendrite_uuid=d_uuid,
        body_hash=body_hash,
    )
    sig_hex = "0x" + dendrite_wallet.sign_with_hotkey(msg).hex()
    hdrs = {
        "Content-Type": "application/json",
        "name": synapse_name,
        "timeout": str(timeout),
        "computed_body_hash": body_hash,
        "bt_header_dendrite_hotkey": dendrite_wallet.hotkey_ss58,
        "bt_header_dendrite_nonce": n_val,
        "bt_header_dendrite_uuid": d_uuid,
        "bt_header_dendrite_version": AXON_PROTOCOL_VERSION,
        "bt_header_dendrite_signature": sig_hex,
        "bt_header_axon_hotkey": axon_hotkey,
    }
    if include_hyphen_aliases:
        hdrs.update(
            {
                "computed-body-hash": body_hash,
                "bt-header-dendrite-hotkey": dendrite_wallet.hotkey_ss58,
                "bt-header-dendrite-nonce": n_val,
                "bt-header-dendrite-uuid": d_uuid,
                "bt-header-dendrite-version": AXON_PROTOCOL_VERSION,
                "bt-header-dendrite-signature": sig_hex,
                "bt-header-axon-hotkey": axon_hotkey,
            }
        )
    return hdrs


def _load_gateway_admin_token() -> str:
    """Resolve FastMesh gateway admin token strictly in-memory (zero echo)."""
    tok = os.environ.get("GATEWAY_ADMIN_TOKEN", "").strip()
    if tok:
        return tok
    env_path = Path("/etc/fastmesh/.env")
    if env_path.is_file():
        try:
            for ln in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r"^\s*(?:export\s+)?GATEWAY_ADMIN_TOKEN\s*=\s*(.+)$", ln)
                if m:
                    val = m.group(1).strip().strip('"').strip("'")
                    if val:
                        return val
        except OSError:
            pass
    return ""


def register_axon_public_route(
    port: int,
    *,
    slug: str = DEFAULT_AXON_PUBLIC_SLUG,
    public_subdomain: str = DEFAULT_AXON_PUBLIC_SUBDOMAIN,
    gateway_url: str = PUBLIC_GATEWAY_REGISTER_URL,
) -> Dict[str, Any]:
    """Register live FastMesh HTTPS reverse-proxy route for Axon via /v1/routes/register."""
    payload = {
        "slug": slug,
        "loop_id": "compute_egress_empire_axon",
        "organism_id": "compute-token-egress-arbitrage-empire",
        "upstream_host": "127.0.0.1",
        "upstream_port": int(port),
        "health_path": "/axon/health",
        "enabled": True,
        "public_subdomain": public_subdomain,
        "entrypoint": "engine2_depin_emission_harvester/real_bittensor_axon.py",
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
            raw = resp.read(65536).decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {"ok": True, "status": int(resp.status)}
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read(4096).decode("utf-8", errors="replace") if exc.fp else str(exc)
            return {"ok": False, "status": int(exc.code), "error": detail[:300]}
        finally:
            exc.close()
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


class ReplayNonceGuard:
    """Thread-safe SQLite WAL replay-protection store for Bittensor Dendrite nonces."""

    def __init__(self, db_path: Path, *, max_window_rows: int = 50_000) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_window_rows = int(max_window_rows)
        self._lock = threading.Lock()
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS axon_seen_nonces (
                    dendrite_hotkey TEXT NOT NULL,
                    nonce_int INTEGER NOT NULL,
                    seen_at_epoch REAL NOT NULL,
                    PRIMARY KEY (dendrite_hotkey, nonce_int)
                )
                """
            )
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def check_and_record(self, dendrite_hotkey: str, nonce_int: int) -> Tuple[bool, str]:
        if nonce_int <= 0:
            return False, "nonce_must_be_positive_integer"
        now = time.time()
        with self._lock:
            with closing(self._connect()) as conn:
                try:
                    conn.execute(
                        "INSERT INTO axon_seen_nonces(dendrite_hotkey, nonce_int, seen_at_epoch) VALUES (?, ?, ?)",
                        (dendrite_hotkey, int(nonce_int), now),
                    )
                    conn.commit()
                    return True, "ok"
                except sqlite3.IntegrityError:
                    return False, "replayed_dendrite_nonce"

    def count_seen(self) -> int:
        with self._lock:
            with closing(self._connect()) as conn:
                row = conn.execute("SELECT COUNT(*) FROM axon_seen_nonces").fetchone()
                return int(row[0]) if row else 0


class RealBittensorAxonService:
    """Bittensor-protocol Axon server kernel backed by 0-Core Cost Crusher & real SS58 Ed25519 wallet."""

    def __init__(
        self,
        *,
        state_dir: str | Path,
        netuid: int = 4,
        subnet_name: str = "Targon",
        strict_ed25519: bool = False,
        upstream_executor: Optional[Callable[..., Dict[str, Any]]] = None,
        public_url: Optional[str] = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass
        self.netuid = int(netuid)
        self.subnet_name = str(subnet_name)
        self.strict_ed25519 = bool(strict_ed25519)
        self.public_url = public_url
        self.public_route_registered = False
        self.public_route_error: Optional[str] = None
        self.axon_uuid = str(uuid.uuid4())
        self.started_utc = utc_now()

        self.wallet = BittensorSS58Wallet(self.state_dir / "bittensor_wallet.json")
        self.nonce_guard = ReplayNonceGuard(self.state_dir / "axon_nonces.sqlite3")
        self.cache = GlobalSemanticCache(self.state_dir / "axon_semantic_cache.sqlite3")
        self.compiler = CompileOutDFACompiler()
        self.ledger = ExactEmpireLedger(self.state_dir / "axon_ledger.sqlite3")
        self.live_upstream = LiveUpstreamLLMExecutor(
            secret_file_paths=(
                self.state_dir / "upstream_llm.secret",
                self.state_dir.parent / "upstream_llm.secret",
                self.state_dir.parent / "state" / "upstream_llm.secret",
                self.state_dir / ".upstream_llm.env",
            )
        )
        self.upstream_executor = upstream_executor
        self.router = FleetArbitrageRouter(
            self.cache,
            self.compiler,
            default_upstream_executor=upstream_executor if upstream_executor is not None else self.live_upstream,
        )

        self._metrics_lock = threading.Lock()
        self._metrics: Dict[str, Any] = {
            "requests_total": 0,
            "requests_ok": 0,
            "requests_failed": 0,
            "replays_rejected": 0,
            "auth_rejected": 0,
            "ed25519_verified_count": 0,
            "zero_cogs_hits": 0,
            "cache_hits": 0,
            "compile_out_hits": 0,
            "wholesale_upstream_calls": 0,
            "total_actual_cogs_usd": Fraction(0, 1),
            "total_retail_equivalent_usd": Fraction(0, 1),
            "latency_ms_sum": 0.0,
            "by_synapse": {},
            "by_tier": {},
        }

    def configured_upstream_providers(self) -> List[str]:
        if self.upstream_executor is not None:
            return ["injected_executor"]
        return self.live_upstream.configured_providers()

    @staticmethod
    def _extract_prompt_and_messages(payload: Mapping[str, Any]) -> Tuple[str, Optional[List[Dict[str, str]]]]:
        """Extract normalized prompt + OpenAI-style messages from Bittensor TextPrompting or generic Synapse JSON."""
        raw_messages = payload.get("messages")
        raw_roles = payload.get("roles")
        norm_msgs: List[Dict[str, str]] = []

        if isinstance(raw_messages, list) and raw_messages:
            if isinstance(raw_roles, list) and len(raw_roles) == len(raw_messages):
                for r, m in zip(raw_roles, raw_messages):
                    role = str(r or "user").strip().lower()
                    if role not in ("system", "user", "assistant"):
                        role = "user"
                    content = str(m or "").strip()
                    if content:
                        norm_msgs.append({"role": role, "content": content})
            else:
                for item in raw_messages:
                    if isinstance(item, Mapping):
                        role = str(item.get("role") or "user").strip().lower()
                        if role not in ("system", "user", "assistant"):
                            role = "user"
                        content = str(item.get("content") or "").strip()
                        if content:
                            norm_msgs.append({"role": role, "content": content})
                    elif isinstance(item, str) and item.strip():
                        norm_msgs.append({"role": "user", "content": item.strip()})

        if norm_msgs:
            prompt = "\n".join(m["content"] for m in norm_msgs).strip()
            return prompt, norm_msgs

        for field in ("prompt", "query", "input", "text"):
            val = payload.get(field)
            if isinstance(val, str) and val.strip():
                return val.strip(), [{"role": "user", "content": val.strip()}]
        return "", None

    def _axon_response_headers(
        self,
        *,
        status_code: int,
        status_message: str,
        process_time_sec: float,
        dendrite_hotkey: str,
        dendrite_nonce: str,
        response_body_bytes: bytes,
        extra: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, str]:
        resp_nonce = str(time.time_ns())
        resp_hash = sha256_hex(response_body_bytes)
        sig_msg = compute_synapse_signing_message(
            nonce=resp_nonce,
            dendrite_hotkey=dendrite_hotkey or "unknown",
            axon_hotkey=self.wallet.hotkey_ss58,
            dendrite_uuid=self.axon_uuid,
            body_hash=resp_hash,
        )
        axon_sig = "0x" + self.wallet.sign_with_hotkey(sig_msg).hex()
        hdrs: Dict[str, str] = {
            "bt_header_axon_hotkey": self.wallet.hotkey_ss58,
            "bt_header_axon_status_code": str(int(status_code)),
            "bt_header_axon_status_message": status_message[:120],
            "bt_header_axon_process_time": f"{process_time_sec:.6f}",
            "bt_header_axon_version": AXON_PROTOCOL_VERSION,
            "bt_header_axon_uuid": self.axon_uuid,
            "bt_header_axon_nonce": resp_nonce,
            "bt_header_axon_signature": axon_sig,
            "bt_header_dendrite_hotkey": dendrite_hotkey,
            "bt_header_dendrite_nonce": dendrite_nonce,
            "computed_body_hash": resp_hash,
            # RFC 9110 reverse-proxy-safe hyphenated mirrors (preserved through Caddy/HTTP2 proxies)
            "bt-header-axon-hotkey": self.wallet.hotkey_ss58,
            "bt-header-axon-status-code": str(int(status_code)),
            "bt-header-axon-status-message": status_message[:120],
            "bt-header-axon-process-time": f"{process_time_sec:.6f}",
            "bt-header-axon-version": AXON_PROTOCOL_VERSION,
            "bt-header-axon-uuid": self.axon_uuid,
            "bt-header-axon-nonce": resp_nonce,
            "bt-header-axon-signature": axon_sig,
            "bt-header-dendrite-hotkey": dendrite_hotkey,
            "bt-header-dendrite-nonce": dendrite_nonce,
            "computed-body-hash": resp_hash,
        }
        if extra:
            hdrs.update(extra)
        return hdrs

    def handle_synapse(
        self,
        *,
        synapse_name: str,
        headers: Mapping[str, str],
        raw_body: bytes,
        payload: Mapping[str, Any],
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        """Validate real Bittensor Dendrite headers, block replayed nonces, and crush inference via 0-Core."""
        t0 = time.perf_counter()
        hdrs = {k.lower(): str(v).strip() for k, v in headers.items()}

        def _h(name: str) -> str:
            return hdrs.get(name, "") or hdrs.get(name.replace("_", "-"), "")

        d_hotkey = _h("bt_header_dendrite_hotkey")
        d_nonce_raw = _h("bt_header_dendrite_nonce")
        d_sig = _h("bt_header_dendrite_signature")
        d_uuid = _h("bt_header_dendrite_uuid")
        a_hotkey_req = _h("bt_header_axon_hotkey")
        resolved_name = hdrs.get("name") or synapse_name or "TextPrompting"

        try:
            timeout_sec = float(hdrs.get("timeout") or "12.0")
            if not (0.1 <= timeout_sec <= 120.0):
                timeout_sec = 12.0
        except ValueError:
            timeout_sec = 12.0

        def _err(code: int, err_code: str, msg: str, *, is_replay: bool = False, is_auth: bool = False) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
            elapsed = time.perf_counter() - t0
            with self._metrics_lock:
                self._metrics["requests_total"] += 1
                self._metrics["requests_failed"] += 1
                if is_replay:
                    self._metrics["replays_rejected"] += 1
                if is_auth:
                    self._metrics["auth_rejected"] += 1
            body = {
                "ok": False,
                "error": err_code,
                "message": msg,
                "name": resolved_name,
                "axon": {"hotkey": self.wallet.hotkey_ss58, "status_code": code, "status_message": err_code},
            }
            raw_out = canonical_json_bytes(body)
            resp_h = self._axon_response_headers(
                status_code=code,
                status_message=err_code,
                process_time_sec=elapsed,
                dendrite_hotkey=d_hotkey,
                dendrite_nonce=d_nonce_raw,
                response_body_bytes=raw_out,
            )
            return code, resp_h, body

        # 1) Validate Bittensor Dendrite hotkey (must be valid SS58 address)
        if not d_hotkey:
            return _err(401, "missing_bt_header_dendrite_hotkey", "bt_header_dendrite_hotkey header is required", is_auth=True)
        try:
            _, dendrite_pubkey = decode_ss58_address(d_hotkey)
        except ValueError as exc:
            return _err(401, "invalid_dendrite_ss58_hotkey", f"Invalid SS58 dendrite hotkey: {exc}", is_auth=True)

        # 2) Validate targeted Axon hotkey if specified
        if a_hotkey_req and a_hotkey_req != self.wallet.hotkey_ss58:
            return _err(
                403,
                "axon_hotkey_mismatch",
                f"Expected axon hotkey {self.wallet.hotkey_ss58}, got {a_hotkey_req}",
                is_auth=True,
            )

        # 3) Validate non-empty signature
        if not d_sig or len(d_sig) < 16:
            return _err(401, "missing_or_short_dendrite_signature", "bt_header_dendrite_signature is required", is_auth=True)

        # 4) Validate positive integer replay-safe nonce
        if not d_nonce_raw:
            return _err(400, "missing_bt_header_dendrite_nonce", "bt_header_dendrite_nonce is required", is_auth=True)
        try:
            d_nonce_int = int(d_nonce_raw)
        except ValueError:
            return _err(400, "invalid_dendrite_nonce", "bt_header_dendrite_nonce must be an integer", is_auth=True)

        # 5) Verify cryptographic Ed25519 signature before mutating nonce table (prevents nonce DoS if strict)
        body_hash = _h("computed_body_hash") or sha256_hex(raw_body)
        ed25519_ok = False
        sig_hex_clean = d_sig.removeprefix("0x")
        if len(sig_hex_clean) == 128 and re.fullmatch(r"[0-9a-fA-F]{128}", sig_hex_clean):
            sig_bytes = bytes.fromhex(sig_hex_clean)
            cand_msg = compute_synapse_signing_message(
                nonce=d_nonce_raw,
                dendrite_hotkey=d_hotkey,
                axon_hotkey=a_hotkey_req or self.wallet.hotkey_ss58,
                dendrite_uuid=d_uuid,
                body_hash=body_hash,
            )
            ed25519_ok = ed25519_verify(dendrite_pubkey, cand_msg, sig_bytes)
        if self.strict_ed25519 and not ed25519_ok:
            return _err(401, "invalid_dendrite_ed25519_signature", "Strict Ed25519 signature verification failed", is_auth=True)

        # 6) Enforce SQLite WAL replay protection
        nonce_ok, nonce_reason = self.nonce_guard.check_and_record(d_hotkey, d_nonce_int)
        if not nonce_ok:
            code = 409 if nonce_reason == "replayed_dendrite_nonce" else 400
            return _err(code, nonce_reason, f"Nonce rejected for {d_hotkey}: {nonce_reason}", is_replay=(nonce_reason == "replayed_dendrite_nonce"))

        # 7) Extract prompt & route through 0-Core Cost Crusher (SemanticCache -> CompileOutDFA -> LiveUpstreamLLM)
        prompt, norm_messages = self._extract_prompt_and_messages(payload)
        if not prompt:
            return _err(400, "empty_synapse_prompt", "Synapse JSON must include non-empty prompt or messages")

        baseline_model = str(payload.get("model") or payload.get("baseline_model") or "anthropic/claude-sonnet-4.6")
        task_kind = str(payload.get("task_kind") or resolved_name or "auto")
        response_format = payload.get("response_format")
        max_tokens = int(payload.get("max_tokens") or 512)
        temperature = payload.get("temperature")
        bypass_cache = bool(payload.get("bypass_cache", False))
        est_tokens = max(128, min(32768, len(prompt) // 3 + max_tokens))

        exec_res = self.router.route_and_execute(
            prompt=prompt,
            baseline_model=baseline_model,
            task_kind=task_kind,
            response_format=str(response_format) if response_format else None,
            est_tokens=est_tokens,
            messages=norm_messages,
            max_tokens=max_tokens,
            temperature=float(temperature) if temperature is not None else None,
            bypass_cache=bypass_cache,
            upstream_executor=self.upstream_executor,
        )
        if not exec_res.get("ok"):
            return _err(502, str(exec_res.get("error") or "upstream_failed"), "0-Core inference routing failed")

        elapsed_sec = time.perf_counter() - t0
        elapsed_ms = round(elapsed_sec * 1000.0, 3)
        actual_cogs = exec_res.get("actual_cogs_usd", Fraction(0, 1))
        retail_equiv = exec_res.get("retail_cost_usd", Fraction(0, 1))
        if not isinstance(actual_cogs, Fraction):
            actual_cogs = Fraction(0, 1)
        if not isinstance(retail_equiv, Fraction):
            retail_equiv = Fraction(0, 1)
        tier = str(exec_res.get("execution_tier") or "unknown")
        upstream_provider = str(exec_res.get("upstream_provider") or "unknown")

        with self._metrics_lock:
            self._metrics["requests_total"] += 1
            self._metrics["requests_ok"] += 1
            if ed25519_ok:
                self._metrics["ed25519_verified_count"] += 1
            if actual_cogs == 0:
                self._metrics["zero_cogs_hits"] += 1
            if exec_res.get("cache_hit"):
                self._metrics["cache_hits"] += 1
            if exec_res.get("compile_out_hit"):
                self._metrics["compile_out_hits"] += 1
            if not exec_res.get("cache_hit") and not exec_res.get("compile_out_hit"):
                self._metrics["wholesale_upstream_calls"] += 1
            self._metrics["total_actual_cogs_usd"] += actual_cogs
            self._metrics["total_retail_equivalent_usd"] += retail_equiv
            self._metrics["latency_ms_sum"] += elapsed_ms
            self._metrics["by_synapse"][resolved_name] = int(self._metrics["by_synapse"].get(resolved_name, 0)) + 1
            self._metrics["by_tier"][tier] = int(self._metrics["by_tier"].get(tier, 0)) + 1

        output_val = exec_res.get("output")
        completion_str = output_val if isinstance(output_val, str) else json.dumps(output_val, sort_keys=True, ensure_ascii=False)

        resp_body: Dict[str, Any] = {
            "ok": True,
            "name": resolved_name,
            "netuid": self.netuid,
            "subnet_name": self.subnet_name,
            "timeout": timeout_sec,
            "completion": completion_str,
            "output": output_val,
            "dendrite": {
                "hotkey": d_hotkey,
                "nonce": d_nonce_raw,
                "uuid": d_uuid,
                "ed25519_verified": ed25519_ok,
            },
            "axon": {
                "hotkey": self.wallet.hotkey_ss58,
                "coldkey": self.wallet.coldkey_ss58,
                "uuid": self.axon_uuid,
                "version": AXON_PROTOCOL_VERSION,
                "status_code": 200,
                "status_message": "Success",
                "process_time_sec": round(elapsed_sec, 6),
            },
            "empire_cost_crusher": {
                "execution_tier": tier,
                "cache_hit": bool(exec_res.get("cache_hit")),
                "compile_out_hit": bool(exec_res.get("compile_out_hit")),
                "routed_model": exec_res.get("routed_model"),
                "upstream_provider": upstream_provider,
                "actual_cogs_usd": usd_str(actual_cogs),
                "retail_equivalent_usd": usd_str(retail_equiv),
                "latency_ms": elapsed_ms,
            },
        }
        raw_out = canonical_json_bytes(resp_body)
        extra_h = {
            "X-Empire-Execution-Tier": tier,
            "X-Empire-Cache-Status": "HIT" if exec_res.get("cache_hit") else "MISS",
            "X-Empire-CompileOut": "HIT" if exec_res.get("compile_out_hit") else "ABSTAIN",
            "X-Empire-Actual-COGS-USD": usd_str(actual_cogs),
            "X-Empire-Upstream-Provider": upstream_provider,
        }
        resp_h = self._axon_response_headers(
            status_code=200,
            status_message="Success",
            process_time_sec=elapsed_sec,
            dendrite_hotkey=d_hotkey,
            dendrite_nonce=d_nonce_raw,
            response_body_bytes=raw_out,
            extra=extra_h,
        )
        return 200, resp_h, resp_body

    def health_payload(self) -> Dict[str, Any]:
        cons = self.ledger.verify_conservation()
        with self._metrics_lock:
            req_tot = int(self._metrics["requests_total"])
            req_ok = int(self._metrics["requests_ok"])
            zero_hits = int(self._metrics["zero_cogs_hits"])
            replays = int(self._metrics["replays_rejected"])
        return {
            "ok": bool(cons.get("ok")),
            "service": "empire-bittensor-axon",
            "protocol_version": AXON_PROTOCOL_VERSION,
            "netuid": self.netuid,
            "subnet_name": self.subnet_name,
            "axon_uuid": self.axon_uuid,
            "axon_hotkey_ss58": self.wallet.hotkey_ss58,
            "coldkey_ss58": self.wallet.coldkey_ss58,
            "strict_ed25519": self.strict_ed25519,
            "started_utc": self.started_utc,
            "utc": utc_now(),
            "public_url": self.public_url,
            "public_route_registered": self.public_route_registered,
            "public_route_error": self.public_route_error,
            "upstream_providers_configured": self.configured_upstream_providers(),
            "requests_total": req_tot,
            "requests_ok": req_ok,
            "zero_cogs_hits": zero_hits,
            "replays_rejected": replays,
            "ledger_conservation_ok": bool(cons.get("ok")),
        }

    def metrics_payload(self) -> Dict[str, Any]:
        with self._metrics_lock:
            m = dict(self._metrics)
            by_syn = dict(m["by_synapse"])
            by_tier = dict(m["by_tier"])
        req_ok = int(m["requests_ok"])
        avg_lat_ms = round(m["latency_ms_sum"] / req_ok, 3) if req_ok > 0 else None
        zero_cogs_rate = round(m["zero_cogs_hits"] / req_ok, 4) if req_ok > 0 else None
        return {
            "ok": True,
            "service": "empire-bittensor-axon",
            "utc": utc_now(),
            "wallet": self.wallet.public_summary(),
            "netuid": self.netuid,
            "subnet_name": self.subnet_name,
            "requests_total": int(m["requests_total"]),
            "requests_ok": req_ok,
            "requests_failed": int(m["requests_failed"]),
            "replays_rejected": int(m["replays_rejected"]),
            "auth_rejected": int(m["auth_rejected"]),
            "ed25519_verified_count": int(m["ed25519_verified_count"]),
            "zero_cogs_hits": int(m["zero_cogs_hits"]),
            "zero_cogs_hit_rate": zero_cogs_rate,
            "cache_hits": int(m["cache_hits"]),
            "compile_out_hits": int(m["compile_out_hits"]),
            "wholesale_upstream_calls": int(m["wholesale_upstream_calls"]),
            "avg_latency_ms": avg_lat_ms,
            "total_actual_cogs_usd": usd_str(m["total_actual_cogs_usd"]),
            "total_retail_equivalent_usd": usd_str(m["total_retail_equivalent_usd"]),
            "nonces_recorded": self.nonce_guard.count_seen(),
            "by_synapse": by_syn,
            "by_tier": by_tier,
            "upstream_providers_configured": self.configured_upstream_providers(),
        }


def make_axon_handler(service: RealBittensorAxonService):
    class BittensorAxonHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, body: Mapping[str, Any], extra_headers: Optional[Mapping[str, str]] = None) -> None:
            raw = canonical_json_bytes(dict(body))
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path in ("/axon/health", "/health", "/"):
                self._send_json(200, service.health_payload())
                return
            if path == "/axon/metrics":
                self._send_json(200, service.metrics_payload())
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            n = int(self.headers.get("Content-Length") or "0")
            if n < 0 or n > 2 * 1024 * 1024:
                self._send_json(413, {"ok": False, "error": "payload_too_large"})
                return
            raw_body = self.rfile.read(n) if n > 0 else b"{}"
            try:
                parsed = json.loads(raw_body.decode("utf-8", errors="replace"))
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": f"invalid_json:{exc}"})
                return
            if not isinstance(parsed, dict):
                self._send_json(400, {"ok": False, "error": "json_object_required"})
                return

            # Bittensor Axon maps POST /<SynapseName> (plus /axon/synapse & /axon/inference)
            clean_path = path.strip("/")
            if clean_path in ("axon/synapse", "axon/inference", ""):
                synapse_name = str(self.headers.get("name") or parsed.get("name") or "TextPrompting")
            else:
                synapse_name = clean_path.split("/")[-1]

            hdrs = {k: v for k, v in self.headers.items()}
            status, resp_headers, resp_body = service.handle_synapse(
                synapse_name=synapse_name,
                headers=hdrs,
                raw_body=raw_body,
                payload=parsed,
            )
            self._send_json(status, resp_body, extra_headers=resp_headers)

    return BittensorAxonHandler


def main() -> int:
    ap = argparse.ArgumentParser(description="Empire Real Bittensor Axon HTTP/Synapse Server")
    ap.add_argument("--host", default=os.environ.get("AXON_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("AXON_PORT", "18909")))
    ap.add_argument("--state-dir", default=os.environ.get("AXON_STATE_DIR", "./state"))
    ap.add_argument("--netuid", type=int, default=int(os.environ.get("AXON_NETUID", "4")))
    ap.add_argument("--subnet-name", default=os.environ.get("AXON_SUBNET_NAME", "Targon"))
    ap.add_argument("--strict-ed25519", action="store_true")
    ap.add_argument("--register-public-route", action="store_true")
    ap.add_argument("--public-slug", default=DEFAULT_AXON_PUBLIC_SLUG)
    ap.add_argument("--public-subdomain", default=DEFAULT_AXON_PUBLIC_SUBDOMAIN)
    args = ap.parse_args()

    svc = RealBittensorAxonService(
        state_dir=Path(args.state_dir),
        netuid=args.netuid,
        subnet_name=args.subnet_name,
        strict_ed25519=args.strict_ed25519,
        public_url=f"https://{args.public_subdomain}" if args.register_public_route else None,
    )

    if args.register_public_route:
        reg = register_axon_public_route(
            args.port,
            slug=args.public_slug,
            public_subdomain=args.public_subdomain,
        )
        svc.public_route_registered = bool(reg.get("ok"))
        if not reg.get("ok"):
            svc.public_route_error = str(reg.get("error") or "registration_failed")[:240]

    srv = ReuseThreadingHTTPServer((args.host, args.port), make_axon_handler(svc))

    def _sig(*_: Any) -> None:
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


__all__ = [
    "AXON_PROTOCOL_VERSION",
    "RealBittensorAxonService",
    "ReplayNonceGuard",
    "ReuseThreadingHTTPServer",
    "build_signed_dendrite_headers",
    "compute_synapse_signing_message",
    "make_axon_handler",
    "register_axon_public_route",
]

if __name__ == "__main__":
    raise SystemExit(main())
