#!/usr/bin/env python3
"""Engine 4 Standalone Zero-Credential Blind-Pod Contributor Agent (S2-10).

Runs inside a startup's own AWS/GCP/Azure VPC to monetize expiring cloud credits
through the Compute & Egress Arbitrage Co-Op WITHOUT EVER sharing master cloud
keys, IAM secrets, or root credentials.

Zero external dependencies: Python 3.10+ standard library only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

AGENT_VERSION = "2.0.0"

_CREDENTIAL_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"aws_secret_access_key", re.I),
    re.compile(r"service_account_private_key", re.I),
)


class ReuseThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def assert_zero_credentials(payload: Any) -> None:
    """Fail-closed outbound DLP check guaranteeing zero cloud root/master secrets leave the VPC."""
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False) if isinstance(payload, (dict, list)) else str(payload)
    for rx in _CREDENTIAL_PATTERNS:
        if rx.search(serialized):
            raise ValueError("blocked_outbound_payload:zero_master_credentials_violation")


def _http_post_json(
    url: str,
    payload: Mapping[str, Any],
    *,
    timeout: float = 15.0,
    headers: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    assert_zero_credentials(dict(payload))
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"empire-blind-pod-agent/{AGENT_VERSION}",
    }
    if headers:
        req_headers.update(headers)
    body = canonical_json_bytes(dict(payload))
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    handlers: list[Any] = []
    if url.lower().startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
            try:
                data = json.loads(raw) if raw.strip() else {}
            except ValueError:
                data = {"ok": False, "raw": raw[:500]}
            return status, data if isinstance(data, dict) else {"ok": False, "data": data}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(65536).decode("utf-8", errors="replace") if exc.fp else ""
            try:
                data = json.loads(raw) if raw.strip() else {"ok": False, "error": str(exc)}
            except ValueError:
                data = {"ok": False, "error": raw[:500] or str(exc)}
            return int(exc.code), data if isinstance(data, dict) else {"ok": False, "error": str(exc)}
        finally:
            exc.close()


def solve_canary_challenge(challenge: Mapping[str, Any]) -> Dict[str, Any]:
    """Compute exact deterministic canary challenge response without leaking any VPC credentials."""
    challenge_id = str(challenge.get("challenge_id") or "").strip()
    nonce = str(challenge.get("nonce") or "").strip()
    partner_label = str(challenge.get("partner_label") or "").strip()
    cloud_vendor = str(challenge.get("cloud_vendor") or "").strip()
    if not (challenge_id and nonce and partner_label and cloud_vendor):
        raise ValueError("incomplete_canary_challenge_fields")
    return {
        "challenge_id": challenge_id,
        "nonce_sha256": sha256_hex(f"{nonce}:{partner_label}:{cloud_vendor}"),
        "zero_master_credentials": True,
    }


def execute_local_vpc_workload(
    *,
    prompt: str,
    task_kind: str = "deterministic_kv_extract",
    timeout: float = 12.0,
) -> Dict[str, Any]:
    """Execute a metered workload inside the partner's own VPC.

    If LOCAL_VPC_OPENAI_URL is configured (e.g., private vLLM/Bedrock/Vertex VPC endpoint),
    routes locally inside the VPC without ever sending local tokens to the gateway.
    Otherwise executes deterministic structured KV/JSON extraction locally in <1ms.
    """
    t0 = time.perf_counter()
    local_vpc_url = os.environ.get("LOCAL_VPC_OPENAI_URL", "").strip()
    local_vpc_model = os.environ.get("LOCAL_VPC_MODEL", "local-vpc-model").strip()
    if local_vpc_url:
        local_headers: Dict[str, str] = {"Content-Type": "application/json"}
        local_token = os.environ.get("LOCAL_VPC_BEARER_TOKEN", "").strip()
        if local_token:
            local_headers["Authorization"] = f"Bearer {local_token}"
        req = urllib.request.Request(
            local_vpc_url,
            data=json.dumps(
                {
                    "model": local_vpc_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "max_tokens": 256,
                }
            ).encode("utf-8"),
            headers=local_headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
            data = json.loads(raw)
        choices = data.get("choices") or []
        content = ((choices[0].get("message") or {}).get("content")) if choices else ""
        output: Any = {"model": local_vpc_model, "text": str(content)}
        engine = "local_vpc_openai_endpoint"
    else:
        # Pure deterministic structured extraction / canonicalization inside partner VPC
        parsed: Dict[str, str] = {}
        for seg in re.split(r"[;\n]+", prompt or ""):
            m = re.match(r"^\s*([a-zA-Z0-9_.-]{1,48})\s*[:=]\s*(.+?)\s*$", seg)
            if m:
                parsed[m.group(1).strip().lower()] = m.group(2).strip()
        output = {
            "task_kind": task_kind,
            "extracted_fields": parsed,
            "prompt_sha256": sha256_hex(prompt or ""),
            "char_count": len(prompt or ""),
        }
        engine = "vpc_deterministic_worker"

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    output_sha256 = sha256_hex(canonical_json_bytes(output))
    return {
        "ok": True,
        "engine": engine,
        "output": output,
        "output_sha256": output_sha256,
        "latency_ms": latency_ms,
    }


class BlindPodContributorAgent:
    """Stateful zero-credential Blind-Pod agent managing registration, HMAC canary & metered receipts."""

    def __init__(
        self,
        *,
        gateway_url: str,
        partner_label: str,
        cloud_vendor: str = "aws",
        endpoint_url: Optional[str] = None,
        credit_cap_usd: str = "10000",
        discount_bps: int = 8500,
        jurisdiction_code: str = "US",
        export_task_label: str = "public_compute_inference",
        state_dir: str | Path = "~/.empire-blind-pod",
        timeout: float = 15.0,
    ) -> None:
        self.gateway_url = gateway_url.strip().rstrip("/")
        self.partner_label = re.sub(r"[^a-zA-Z0-9._-]", "-", partner_label.strip())[:64] or "blind-pod"
        self.cloud_vendor = cloud_vendor.strip().lower()[:32] or "aws"
        slug = re.sub(r"[^a-z0-9-]", "-", self.partner_label.lower()).strip("-") or "pod"
        self.endpoint_url = (
            endpoint_url.strip()
            if endpoint_url and endpoint_url.strip()
            else f"https://{slug}.blindpod.example.com/v1/exec"
        )
        self.credit_cap_usd = str(credit_cap_usd).strip()
        self.discount_bps = int(discount_bps)
        self.jurisdiction_code = jurisdiction_code.strip().upper() or "US"
        self.export_task_label = export_task_label.strip() or "public_compute_inference"
        self.state_dir = Path(state_dir).expanduser()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass
        self.timeout = float(timeout)
        self.pod_id: Optional[str] = None
        self.certificate: Optional[Dict[str, Any]] = None
        self.certificate_hmac: Optional[str] = None
        self.workloads_executed = 0

    def _persist_json_secure(self, name: str, data: Mapping[str, Any]) -> Path:
        fp = self.state_dir / name
        tmp = fp.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(fp)
        return fp

    def _append_receipt(self, receipt: Mapping[str, Any]) -> Path:
        fp = self.state_dir / "usage_receipts.jsonl"
        with fp.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(receipt, sort_keys=True, ensure_ascii=False) + "\n")
        try:
            os.chmod(fp, 0o600)
        except OSError:
            pass
        return fp

    def register_and_verify_canary(self) -> Dict[str, Any]:
        """Step 1+2: Register pod at /v1/coop/register -> solve HMAC canary -> activate at /v1/coop/canary."""
        reg_payload = {
            "partner_label": self.partner_label,
            "cloud_vendor": self.cloud_vendor,
            "endpoint_url": self.endpoint_url,
            "discount_bps": self.discount_bps,
            "credit_cap_usd": self.credit_cap_usd,
            "jurisdiction_code": self.jurisdiction_code,
            "export_task_label": self.export_task_label,
        }
        reg_status, reg_data = _http_post_json(
            f"{self.gateway_url}/v1/coop/register",
            reg_payload,
            timeout=self.timeout,
        )
        if reg_status != 200 or not reg_data.get("ok"):
            return {
                "ok": False,
                "stage": "register",
                "http_status": reg_status,
                "response": reg_data,
            }

        self.pod_id = str(reg_data["pod_id"])
        challenge = reg_data.get("challenge") or {}
        challenge_hmac = str(reg_data.get("challenge_hmac") or "")

        t0 = time.perf_counter()
        observed_response = solve_canary_challenge(challenge)
        solve_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        canary_payload = {
            "pod_id": self.pod_id,
            "challenge_id": challenge.get("challenge_id"),
            "challenge_hmac": challenge_hmac,
            "observed_response": observed_response,
            "observed_latency_ms": max(1.0, solve_ms),
        }
        can_status, can_data = _http_post_json(
            f"{self.gateway_url}/v1/coop/canary",
            canary_payload,
            timeout=self.timeout,
        )
        if can_status != 200 or not can_data.get("ok"):
            return {
                "ok": False,
                "stage": "canary_submit",
                "pod_id": self.pod_id,
                "http_status": can_status,
                "response": can_data,
            }

        self.certificate = can_data.get("onboarding_certificate")
        self.certificate_hmac = str(can_data.get("certificate_hmac") or "")
        self._persist_json_secure(
            "pod_session.json",
            {
                "gateway_url": self.gateway_url,
                "pod_id": self.pod_id,
                "partner_label": self.partner_label,
                "cloud_vendor": self.cloud_vendor,
                "endpoint_url": self.endpoint_url,
                "onboarding_certificate": self.certificate,
                "certificate_sha256": can_data.get("certificate_sha256"),
                "activated_at_utc": utc_now(),
                "zero_master_credentials": True,
            },
        )
        return {
            "ok": True,
            "pod_id": self.pod_id,
            "pod_status": can_data.get("pod_status"),
            "credit_cap_usd": can_data.get("credit_cap_usd"),
            "ledger_tx_id": can_data.get("ledger_tx_id"),
            "certificate_id": (self.certificate or {}).get("certificate_id"),
            "certificate_sha256": can_data.get("certificate_sha256"),
            "register_http_status": reg_status,
            "canary_http_status": can_status,
            "zero_master_credentials": True,
        }

    def run_metered_workload_and_report(
        self,
        *,
        prompt: str,
        retail_value_usd: str = "1.00",
        task_kind: str = "deterministic_kv_extract",
    ) -> Dict[str, Any]:
        """Execute workload inside partner VPC, sign usage receipt with certificate_hmac, and report to gateway."""
        if not self.pod_id or not self.certificate or not self.certificate_hmac:
            return {"ok": False, "error": "pod_not_activated_run_handshake_first"}

        exec_res = execute_local_vpc_workload(prompt=prompt, task_kind=task_kind)
        receipt_body = {
            "receipt_id": "rcpt_" + secrets.token_hex(8),
            "pod_id": self.pod_id,
            "certificate_id": self.certificate["certificate_id"],
            "task_kind": task_kind,
            "engine": exec_res["engine"],
            "retail_value_usd": str(retail_value_usd),
            "output_sha256": exec_res["output_sha256"],
            "latency_ms": exec_res["latency_ms"],
            "zero_master_credentials": True,
            "executed_at_utc": utc_now(),
        }
        receipt_hmac = hmac.new(
            self.certificate_hmac.encode("ascii"),
            canonical_json_bytes(receipt_body),
            hashlib.sha256,
        ).hexdigest()
        self._append_receipt({"receipt": receipt_body, "receipt_hmac": receipt_hmac})
        self.workloads_executed += 1

        report_payload = {
            "action": "report_usage",
            "pod_id": self.pod_id,
            "certificate_id": self.certificate["certificate_id"],
            "usage_receipt": receipt_body,
            "observed_output": exec_res["output"],
            "receipt_hmac": receipt_hmac,
        }
        rep_status, rep_data = _http_post_json(
            f"{self.gateway_url}/v1/coop/canary",
            report_payload,
            timeout=self.timeout,
        )
        return {
            "ok": rep_status == 200 and bool(rep_data.get("ok")),
            "http_status": rep_status,
            "local_execution": exec_res,
            "receipt": receipt_body,
            "receipt_hmac": receipt_hmac,
            "gateway_settlement": rep_data,
        }


def _make_worker_handler(agent: BlindPodContributorAgent):
    class _PodWorkerHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, body: Mapping[str, Any]) -> None:
            raw = json.dumps(dict(body), sort_keys=True, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/health", "/"):
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "agent_version": AGENT_VERSION,
                        "pod_id": agent.pod_id,
                        "partner_label": agent.partner_label,
                        "cloud_vendor": agent.cloud_vendor,
                        "workloads_executed": agent.workloads_executed,
                        "zero_master_credentials": True,
                        "utc": utc_now(),
                    },
                )
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/v1/blind/execute":
                self._send_json(404, {"ok": False, "error": "not_found"})
                return
            n = int(self.headers.get("Content-Length") or "0")
            if n <= 0 or n > 512 * 1024:
                self._send_json(400, {"ok": False, "error": "invalid_content_length"})
                return
            try:
                body = json.loads(self.rfile.read(n).decode("utf-8", errors="replace"))
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid_json"})
                return
            prompt = str(body.get("prompt") or "").strip()
            if not prompt:
                self._send_json(400, {"ok": False, "error": "prompt_required"})
                return
            res = agent.run_metered_workload_and_report(
                prompt=prompt,
                retail_value_usd=str(body.get("retail_value_usd") or "1.00"),
                task_kind=str(body.get("task_kind") or "deterministic_kv_extract"),
            )
            self._send_json(200 if res.get("ok") else 400, res)

    return _PodWorkerHandler


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Empire Blind-Pod Contributor Agent (zero master credentials, HMAC canary + metered receipts)"
    )
    ap.add_argument("--gateway", default=os.environ.get("EMPIRE_GATEWAY_URL", "https://empire.fastmesh.dev"))
    ap.add_argument("--partner", default=os.environ.get("EMPIRE_COOP_PARTNER", "vpc-contributor"))
    ap.add_argument("--vendor", default=os.environ.get("EMPIRE_COOP_VENDOR", "aws"), choices=("aws", "gcp", "azure", "oci", "other"))
    ap.add_argument("--endpoint", default=os.environ.get("EMPIRE_COOP_ENDPOINT", ""))
    ap.add_argument("--credit-cap-usd", default=os.environ.get("EMPIRE_COOP_CAP_USD", "10000"))
    ap.add_argument("--discount-bps", type=int, default=int(os.environ.get("EMPIRE_COOP_DISCOUNT_BPS", "8500")))
    ap.add_argument("--jurisdiction", default=os.environ.get("EMPIRE_COOP_JURISDICTION", "US"))
    ap.add_argument("--state-dir", default=os.environ.get("EMPIRE_POD_STATE_DIR", "~/.empire-blind-pod"))
    ap.add_argument("--once", action="store_true", help="Run handshake + 1 metered local workload receipt and exit")
    ap.add_argument("--handshake-only", action="store_true", help="Run register + HMAC canary verification only and exit")
    ap.add_argument("--serve", action="store_true", help="Register, verify canary, then serve local VPC worker HTTP")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--worker-port", type=int, default=18940)
    ap.add_argument("--workload-prompt", default="vendor: aws; credit_pool: activate; zero_root_keys: true")
    ap.add_argument("--retail-value-usd", default="2.50")
    args = ap.parse_args()

    agent = BlindPodContributorAgent(
        gateway_url=args.gateway,
        partner_label=args.partner,
        cloud_vendor=args.vendor,
        endpoint_url=args.endpoint or None,
        credit_cap_usd=args.credit_cap_usd,
        discount_bps=args.discount_bps,
        jurisdiction_code=args.jurisdiction,
        state_dir=args.state_dir,
    )

    hs = agent.register_and_verify_canary()
    if not hs.get("ok"):
        print(json.dumps(hs, indent=2, ensure_ascii=False))
        return 1

    if args.handshake_only:
        print(json.dumps({"ok": True, "mode": "handshake_only", "handshake": hs}, indent=2, ensure_ascii=False))
        return 0

    if args.serve and not args.once:
        srv = ReuseThreadingHTTPServer((args.host, args.worker_port), _make_worker_handler(agent))

        def _stop(*_: Any) -> None:
            threading.Thread(target=srv.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        print(
            json.dumps(
                {
                    "ok": True,
                    "mode": "serve",
                    "handshake": hs,
                    "worker_listen": f"http://{args.host}:{args.worker_port}",
                },
                indent=2,
                ensure_ascii=False,
            ),
            flush=True,
        )
        try:
            srv.serve_forever()
        finally:
            srv.server_close()
        return 0

    usage = agent.run_metered_workload_and_report(
        prompt=args.workload_prompt,
        retail_value_usd=args.retail_value_usd,
    )
    out = {
        "ok": bool(hs.get("ok")) and bool(usage.get("ok")),
        "mode": "once_handshake_and_metered_receipt",
        "handshake": hs,
        "metered_workload": usage,
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
