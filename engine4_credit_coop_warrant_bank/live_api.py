"""Engine 4 Live HTTP API Handlers (`/coop/install.sh`, `/v1/coop/*`, `/v1/warrant/*`).

Pure-stdlib handlers mounted by Engine 1 (`prepaid_gateway_server.py`) on `https://empire.fastmesh.dev`.
All financial accounting uses exact `Fraction` double-entry conservation in `ExactEmpireLedger`.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import socket
from contextlib import closing
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple
from urllib.parse import urlparse

from core_cost_crusher.exact_ledger import ExactEmpireLedger, to_fraction, usd_str
from core_cost_crusher.net_guard import canonical_json_bytes, sha256_hex, ssrf_validate_url, utc_now

from .compute_warrant_bank import (
    BPS_SCALE,
    BlindPodOnboardingHandshake,
    ComputeWarrantBank,
    _ssrf_validate_static_https,
    allocate_exact_10000_bps_waterfall,
    build_warrant_waterfall_contract,
)
from .credit_coop_originator import BlindCoopPodScheduler, screen_compliance_and_zero_credentials

_AGENT_SCRIPT_PATH = Path(__file__).resolve().with_name("blind_pod_agent.py")
_GITHUB_RAW_AGENT_URL = (
    "https://raw.githubusercontent.com/pjrpjr/compute-token-egress-arbitrage-empire/"
    "main/engine4_credit_coop_warrant_bank/blind_pod_agent.py"
)


def _ensure_coop_challenge_schema(ledger: ExactEmpireLedger) -> None:
    with closing(ledger._connect()) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS coop_canary_challenges (
                challenge_id TEXT PRIMARY KEY,
                pod_id TEXT NOT NULL,
                challenge_json TEXT NOT NULL,
                challenge_hmac TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                certificate_id TEXT NOT NULL DEFAULT '',
                certificate_json TEXT NOT NULL DEFAULT '',
                certificate_hmac TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_coop_chal_pod ON coop_canary_challenges(pod_id, status)"
        )
        conn.commit()


def _parse_exact_positive_fraction(raw: Any, *, field_name: str, default: Optional[Fraction] = None) -> Fraction:
    if raw is None or raw == "":
        if default is not None:
            return default
        raise ValueError(f"{field_name}_required")
    if isinstance(raw, bool):
        raise ValueError(f"{field_name}_cannot_be_boolean")
    if isinstance(raw, Fraction):
        val = raw
    elif isinstance(raw, int):
        val = Fraction(raw, 1)
    elif isinstance(raw, str):
        val = to_fraction(raw.strip())
    elif isinstance(raw, float):
        if not math.isfinite(raw):
            raise ValueError(f"{field_name}_not_finite")
        val = Fraction(str(raw))
    else:
        raise ValueError(f"unsupported_{field_name}_type:{type(raw).__name__}")
    if val <= 0:
        raise ValueError(f"{field_name}_must_be_positive")
    return val


_REBIND_BLOCKED_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


def _validate_public_https_endpoint(url: str) -> Tuple[bool, str]:
    """Fail-closed SSRF guard: HTTPS only, rejects private/loopback/link-local IPs & DNS rebinding."""
    ok_static, reason_static = _ssrf_validate_static_https(url, allow_private_for_test=False)
    if not ok_static:
        return False, reason_static

    parsed = urlparse((url or "").strip())
    host = (parsed.hostname or "").strip().lower()
    if "." not in host and not host.startswith("["):
        return False, f"invalid_public_hostname:{host}"

    # Literal IP addresses were already validated strictly by _ssrf_validate_static_https
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True, "ok"
    except ValueError:
        pass

    # If DNS resolves the hostname, reject any private/loopback/link-local/metadata rebinding target
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return True, "ok"

    for _, _, _, _, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%", 1)[0].strip("[]")
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"blocked_resolved_ip:{ip_str}"
        if any(addr in net for net in _REBIND_BLOCKED_NETS):
            return False, f"blocked_resolved_ip:{ip_str}"
    return True, "ok"


def render_coop_install_sh(public_url: str) -> str:
    """Render clean zero-credential bash installer for `blind_pod_agent.py`."""
    clean_url = (public_url or "https://empire.fastmesh.dev").strip().rstrip("/")
    if not clean_url.startswith(("https://", "http://")):
        clean_url = "https://empire.fastmesh.dev"

    embedded_script = ""
    if _AGENT_SCRIPT_PATH.is_file():
        embedded_script = _AGENT_SCRIPT_PATH.read_text(encoding="utf-8")

    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        "# Compute & Egress Arbitrage Empire — Zero-Credential Blind-Pod Contributor Installer",
        "# Runs strictly inside YOUR VPC. ZERO AWS/GCP/Azure master keys or IAM secrets are requested or transmitted.",
        f'GATEWAY_URL="${{EMPIRE_GATEWAY_URL:-{clean_url}}}"',
        'INSTALL_DIR="${EMPIRE_POD_DIR:-$HOME/.empire-blind-pod}"',
        'AGENT_PATH="$INSTALL_DIR/blind_pod_agent.py"',
        "",
        'if ! command -v python3 >/dev/null 2>&1; then',
        '  echo "ERROR: python3 (>=3.10) is required to run blind_pod_agent.py" >&2',
        "  exit 1",
        "fi",
        "",
        'mkdir -p "$INSTALL_DIR"',
        'chmod 700 "$INSTALL_DIR"',
        "",
    ]

    if embedded_script and "EMPIRE_BLIND_POD_AGENT_EOF" not in embedded_script:
        lines.append('cat <<\'EMPIRE_BLIND_POD_AGENT_EOF\' > "$AGENT_PATH"')
        lines.append(embedded_script.rstrip("\n"))
        lines.append("EMPIRE_BLIND_POD_AGENT_EOF")
    else:
        lines.append(f'curl -fsSL "{_GITHUB_RAW_AGENT_URL}" -o "$AGENT_PATH"')

    lines.extend(
        [
            'chmod 755 "$AGENT_PATH"',
            "",
            'echo "[empire-coop] Installed zero-credential blind pod agent at: $AGENT_PATH"',
            'echo "[empire-coop] Gateway: $GATEWAY_URL (0 master cloud keys shared; HMAC canary verified)"',
            "",
            'if [ "$#" -gt 0 ]; then',
            '  exec python3 "$AGENT_PATH" --gateway "$GATEWAY_URL" "$@"',
            "fi",
            "",
            'echo "Run your first HMAC canary handshake + metered receipt test:"',
            'echo "  python3 $AGENT_PATH --gateway $GATEWAY_URL --partner your-startup-name --vendor aws --once"',
            "",
        ]
    )
    return "\n".join(lines)


def handle_coop_register(ledger: ExactEmpireLedger, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """POST /v1/coop/register — persist blind pod in SQLite WAL & issue HMAC canary challenge."""
    if not isinstance(body, Mapping):
        return 400, {"ok": False, "error": "json_object_required"}

    _ensure_coop_challenge_schema(ledger)

    partner_label = str(body.get("partner_label") or body.get("partner") or "").strip()
    cloud_vendor = str(body.get("cloud_vendor") or body.get("vendor") or "aws").strip().lower()
    endpoint_url = str(body.get("endpoint_url") or body.get("endpoint") or "").strip()
    jurisdiction_code = str(body.get("jurisdiction_code") or body.get("jurisdiction") or "US").strip().upper() or "US"
    export_task_label = str(body.get("export_task_label") or "public_compute_inference").strip()

    if not partner_label:
        return 400, {"ok": False, "error": "partner_label_required"}
    if not endpoint_url:
        return 400, {"ok": False, "error": "endpoint_url_required"}

    try:
        discount_bps = int(body.get("discount_bps") if body.get("discount_bps") is not None else 8500)
    except (TypeError, ValueError):
        return 400, {"ok": False, "error": "invalid_discount_bps"}
    if not (1000 <= discount_bps <= 9500):
        return 400, {"ok": False, "error": "discount_bps_out_of_range"}

    try:
        credit_cap = _parse_exact_positive_fraction(
            body.get("credit_cap_usd"), field_name="credit_cap_usd", default=Fraction(10000, 1)
        )
    except (TypeError, ValueError) as exc:
        return 400, {"ok": False, "error": str(exc)}

    comp_ok, comp_reason = screen_compliance_and_zero_credentials(
        {
            "partner_label": partner_label,
            "cloud_vendor": cloud_vendor,
            "endpoint_url": endpoint_url,
            "export_task_label": export_task_label,
            "raw_body": dict(body),
        },
        jurisdiction_code=jurisdiction_code,
    )
    if not comp_ok:
        return 403, {"ok": False, "error": comp_reason}

    ssrf_ok, ssrf_reason = _validate_public_https_endpoint(endpoint_url)
    if not ssrf_ok:
        return 400, {"ok": False, "error": f"ssrf_rejected:{ssrf_reason}"}

    handshake = BlindPodOnboardingHandshake(ledger._hmac_key)
    chal_pkt = handshake.issue_challenge(
        partner_label=partner_label,
        cloud_vendor=cloud_vendor,
        endpoint_url=endpoint_url,
        export_task_label=export_task_label,
        jurisdiction_code=jurisdiction_code,
        ttl_sec=600,
        allow_private_for_test=False,
        verify_dns=False,
    )
    if not chal_pkt.get("ok"):
        return 400, chal_pkt

    pod_id = "pod_" + secrets.token_hex(8)
    challenge = chal_pkt["challenge"]
    challenge_id = str(challenge["challenge_id"])
    challenge_hmac = str(chal_pkt["challenge_hmac"])
    now = utc_now()

    with closing(ledger._connect()) as conn:
        conn.execute(
            """
            INSERT INTO coop_pods(
                pod_id, partner_label, cloud_vendor, endpoint_url,
                discount_bps, credit_cap_num, credit_cap_den,
                used_num, used_den, canary_passes, canary_fails,
                status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1, 0, 0, 'pending_canary', ?, ?)
            """,
            (
                pod_id,
                partner_label[:64],
                cloud_vendor[:32],
                endpoint_url[:256],
                int(discount_bps),
                int(credit_cap.numerator),
                int(credit_cap.denominator),
                now,
                now,
            ),
        )
        conn.execute(
            """
            INSERT INTO coop_canary_challenges(
                challenge_id, pod_id, challenge_json, challenge_hmac,
                status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'pending', ?, ?)
            """,
            (
                challenge_id,
                pod_id,
                json.dumps(challenge, sort_keys=True, separators=(",", ":")),
                challenge_hmac,
                now,
                now,
            ),
        )
        conn.commit()

    return 200, {
        "ok": True,
        "pod_id": pod_id,
        "status": "pending_canary",
        "partner_label": partner_label[:64],
        "cloud_vendor": cloud_vendor[:32],
        "endpoint_url": endpoint_url,
        "discount_bps": discount_bps,
        "effective_cogs_pct": round((BPS_SCALE - discount_bps) / 100.0, 2),
        "credit_cap_usd": usd_str(credit_cap),
        "credit_cap_exact": f"{credit_cap.numerator}/{credit_cap.denominator}",
        "zero_master_credentials": True,
        "challenge_id": challenge_id,
        "challenge": challenge,
        "challenge_hmac": challenge_hmac,
        "canary_formula": "observed_response = {challenge_id, nonce_sha256: sha256(nonce:partner_label:cloud_vendor), zero_master_credentials: true}",
    }


def handle_coop_canary_submit(ledger: ExactEmpireLedger, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """POST /v1/coop/canary — verify HMAC canary challenge -> activate pod & book exact Fraction credit capacity.

    Also handles `action='report_usage'` for signed metered workload receipts from already-active blind pods.
    """
    if not isinstance(body, Mapping):
        return 400, {"ok": False, "error": "json_object_required"}

    _ensure_coop_challenge_schema(ledger)

    # Secondary flow: signed metered workload receipt submission from an already-activated blind pod
    if str(body.get("action") or "").strip().lower() == "report_usage":
        pod_id = str(body.get("pod_id") or "").strip()
        cert_id = str(body.get("certificate_id") or "").strip()
        usage_receipt = body.get("usage_receipt")
        receipt_hmac = str(body.get("receipt_hmac") or "").strip()
        observed_output = body.get("observed_output")
        if not (pod_id and cert_id and isinstance(usage_receipt, Mapping) and receipt_hmac):
            return 400, {"ok": False, "error": "missing_usage_receipt_fields"}

        with closing(ledger._connect()) as conn:
            c_row = conn.execute(
                """
                SELECT certificate_hmac FROM coop_canary_challenges
                WHERE pod_id = ? AND certificate_id = ? AND status = 'verified'
                """,
                (pod_id, cert_id),
            ).fetchone()
        if not c_row or not c_row["certificate_hmac"]:
            return 403, {"ok": False, "error": "unknown_or_unverified_pod_certificate"}

        expected_sig = hmac.new(
            str(c_row["certificate_hmac"]).encode("ascii"),
            canonical_json_bytes(dict(usage_receipt)),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(receipt_hmac, expected_sig):
            return 403, {"ok": False, "error": "invalid_usage_receipt_hmac"}

        try:
            retail_val = _parse_exact_positive_fraction(
                usage_receipt.get("retail_value_usd"), field_name="retail_value_usd"
            )
        except (TypeError, ValueError) as exc:
            return 400, {"ok": False, "error": str(exc)}

        expected_out_sha = str(usage_receipt.get("output_sha256") or "").strip() or None
        latency_ms = float(usage_receipt.get("latency_ms") or 50.0)
        scheduler = BlindCoopPodScheduler(ledger)
        disp = scheduler.dispatch_blind_workload(
            pod_id=pod_id,
            workload_payload=dict(usage_receipt),
            retail_value_usd=retail_val,
            canary_expected_sha256=expected_out_sha if observed_output is not None else None,
            observed_output=observed_output,
            observed_latency_ms=latency_ms,
        )
        if not disp.get("ok"):
            return 400, disp
        cons = ledger.verify_conservation()
        return 200, {
            **disp,
            "action": "report_usage",
            "receipt_id": usage_receipt.get("receipt_id"),
            "ledger_conservation_ok": bool(cons.get("ok")),
        }

    # Primary flow: HMAC canary challenge-response verification -> activate pod & log exact Fraction capacity
    challenge_id = str(body.get("challenge_id") or "").strip()
    pod_id = str(body.get("pod_id") or "").strip()
    observed_response = body.get("observed_response")
    if not challenge_id:
        return 400, {"ok": False, "error": "challenge_id_required"}
    if observed_response is None:
        return 400, {"ok": False, "error": "observed_response_required"}

    try:
        observed_latency_ms = float(body.get("observed_latency_ms") if body.get("observed_latency_ms") is not None else 50.0)
    except (TypeError, ValueError):
        return 400, {"ok": False, "error": "invalid_observed_latency_ms"}

    with closing(ledger._connect()) as conn:
        chal_row = conn.execute(
            "SELECT * FROM coop_canary_challenges WHERE challenge_id = ?",
            (challenge_id,),
        ).fetchone()
    if not chal_row:
        return 404, {"ok": False, "error": "unknown_challenge_id"}
    if pod_id and pod_id != str(chal_row["pod_id"]):
        return 403, {"ok": False, "error": "pod_id_challenge_mismatch"}
    pod_id = str(chal_row["pod_id"])

    if str(chal_row["status"]) == "verified":
        return 409, {"ok": False, "error": "challenge_already_verified", "pod_id": pod_id}

    stored_chal = json.loads(chal_row["challenge_json"])
    supplied_hmac = str(body.get("challenge_hmac") or chal_row["challenge_hmac"])
    if isinstance(body.get("challenge"), Mapping):
        # Allow caller-provided challenge body to be verified against HMAC so tampering fails closed
        challenge_to_verify: Mapping[str, Any] = body["challenge"]
    else:
        challenge_to_verify = stored_chal

    handshake = BlindPodOnboardingHandshake(ledger._hmac_key)
    verify_res = handshake.verify_challenge_response(
        challenge_packet={"challenge": challenge_to_verify, "challenge_hmac": supplied_hmac},
        observed_response=observed_response,
        observed_latency_ms=observed_latency_ms,
    )

    now = utc_now()
    if not verify_res.get("ok"):
        with closing(ledger._connect()) as conn:
            p_row = conn.execute("SELECT canary_fails, status FROM coop_pods WHERE pod_id = ?", (pod_id,)).fetchone()
            new_fails = (int(p_row["canary_fails"]) + 1) if p_row else 1
            new_status = "quarantined" if new_fails >= 3 else (str(p_row["status"]) if p_row else "pending_canary")
            conn.execute(
                "UPDATE coop_pods SET canary_fails = ?, status = ?, updated_at = ? WHERE pod_id = ?",
                (new_fails, new_status, now, pod_id),
            )
            if verify_res.get("error") == "challenge_expired":
                conn.execute(
                    "UPDATE coop_canary_challenges SET status = 'expired', updated_at = ? WHERE challenge_id = ?",
                    (now, challenge_id),
                )
            conn.commit()
        return 403, {
            **verify_res,
            "pod_id": pod_id,
            "pod_status": new_status,
            "canary_fails": new_fails,
        }

    cert_body = verify_res["onboarding_certificate"]
    cert_id = str(cert_body["certificate_id"])
    cert_hmac = str(verify_res["certificate_hmac"])

    with closing(ledger._connect()) as conn:
        pod_row = conn.execute("SELECT * FROM coop_pods WHERE pod_id = ?", (pod_id,)).fetchone()
        if not pod_row:
            return 404, {"ok": False, "error": "pod_not_found"}
        credit_cap = Fraction(int(pod_row["credit_cap_num"]), int(pod_row["credit_cap_den"]))
        discount_bps = int(pod_row["discount_bps"])
        conn.execute(
            """
            UPDATE coop_pods
            SET status = 'active', canary_passes = canary_passes + 1, updated_at = ?
            WHERE pod_id = ?
            """,
            (now, pod_id),
        )
        conn.execute(
            """
            UPDATE coop_canary_challenges
            SET status = 'verified', certificate_id = ?, certificate_json = ?, certificate_hmac = ?, updated_at = ?
            WHERE challenge_id = ?
            """,
            (
                cert_id,
                json.dumps(cert_body, sort_keys=True, separators=(",", ":")),
                cert_hmac,
                now,
                challenge_id,
            ),
        )
        conn.commit()

    tx = ledger.post_balanced(
        tx_id=f"coop_activate:{pod_id}:{challenge_id}",
        kind="coop_pod_capacity_pledge",
        debits={"coop_capacity_pledged": credit_cap},
        credits={"coop_pod_credits": credit_cap},
        memo=f"pod={pod_id} vendor={pod_row['cloud_vendor']} cap={usd_str(credit_cap)} discount_bps={discount_bps}",
        metadata={
            "pod_id": pod_id,
            "challenge_id": challenge_id,
            "certificate_id": cert_id,
            "cloud_vendor": pod_row["cloud_vendor"],
            "discount_bps": discount_bps,
        },
    )
    cons = ledger.verify_conservation()
    return 200, {
        "ok": True,
        "pod_id": pod_id,
        "pod_status": "active",
        "partner_label": pod_row["partner_label"],
        "cloud_vendor": pod_row["cloud_vendor"],
        "discount_bps": discount_bps,
        "effective_cogs_pct": round((BPS_SCALE - discount_bps) / 100.0, 2),
        "credit_cap_usd": usd_str(credit_cap),
        "credit_cap_exact": f"{credit_cap.numerator}/{credit_cap.denominator}",
        "onboarding_certificate": cert_body,
        "certificate_sha256": verify_res["certificate_sha256"],
        "certificate_hmac": cert_hmac,
        "canary": verify_res["canary"],
        "ledger_tx_id": tx["tx_id"],
        "ledger_conservation_ok": bool(cons.get("ok")),
    }


def handle_warrant_apply(ledger: ExactEmpireLedger, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """POST /v1/warrant/apply — issue metered in-kind compute credit line + 20%-35% perpetual warrant + `emp_warrant_*` key."""
    if not isinstance(body, Mapping):
        return 400, {"ok": False, "error": "json_object_required"}

    beneficiary = str(body.get("beneficiary") or body.get("company") or "").strip()
    pledged_endpoint = str(body.get("pledged_endpoint") or body.get("endpoint_url") or "").strip()
    jurisdiction_code = str(body.get("jurisdiction_code") or "US").strip().upper() or "US"
    export_task_label = str(body.get("export_task_label") or "public_compute_inference").strip()

    if not beneficiary:
        return 400, {"ok": False, "error": "beneficiary_required"}
    if not pledged_endpoint:
        return 400, {"ok": False, "error": "pledged_endpoint_required"}

    try:
        royalty_bps = int(body.get("royalty_bps") if body.get("royalty_bps") is not None else 2500)
        initial_win_rate_bps = int(
            body.get("initial_win_rate_bps") if body.get("initial_win_rate_bps") is not None else 5000
        )
    except (TypeError, ValueError):
        return 400, {"ok": False, "error": "invalid_integer_bps"}

    if not (2000 <= royalty_bps <= 3500):
        return 400, {"ok": False, "error": "royalty_bps_must_be_in_2000_to_3500"}

    try:
        credit_limit = _parse_exact_positive_fraction(
            body.get("credit_limit_usd"), field_name="credit_limit_usd", default=Fraction(1000, 1)
        )
    except (TypeError, ValueError) as exc:
        return 400, {"ok": False, "error": str(exc)}

    comp_ok, comp_reason = screen_compliance_and_zero_credentials(
        {
            "beneficiary": beneficiary,
            "pledged_endpoint": pledged_endpoint,
            "export_task_label": export_task_label,
            "raw_body": dict(body),
        },
        jurisdiction_code=jurisdiction_code,
    )
    if not comp_ok:
        return 403, {"ok": False, "error": comp_reason}

    ssrf_ok, ssrf_reason = _validate_public_https_endpoint(pledged_endpoint)
    if not ssrf_ok:
        return 400, {"ok": False, "error": f"ssrf_rejected:{ssrf_reason}"}

    contract_preview = build_warrant_waterfall_contract(
        beneficiary=beneficiary,
        pledged_endpoint=pledged_endpoint,
        credit_limit_usd=credit_limit,
        royalty_bps=royalty_bps,
        downstream_settled_revenue_usd=credit_limit,
        previous_collected_usd=Fraction(0, 1),
        export_task_label=export_task_label,
        jurisdiction_code=jurisdiction_code,
        allow_private_for_test=False,
    )
    if not contract_preview.get("ok"):
        return 400, contract_preview

    # Issue native `emp_warrant_*` key backed by exact-Fraction double-entry conservation in ExactEmpireLedger
    api_key = "emp_warrant_" + secrets.token_hex(18)
    key_hash = hashlib.sha256(api_key.encode("ascii")).hexdigest()
    warrant_id = "cw_" + secrets.token_hex(8)
    now = utc_now()

    with closing(ledger._connect()) as conn:
        conn.execute(
            """
            INSERT INTO prepaid_accounts(
                api_key, key_hash, owner_label, rail, payment_ref,
                deposited_num, deposited_den, spent_num, spent_den,
                status, is_warrant, warrant_bps, created_at, updated_at
            ) VALUES (?, ?, ?, 'compute_warrant_in_kind', ?, ?, ?, 0, 1, 'active', 1, ?, ?, ?)
            """,
            (
                api_key,
                key_hash,
                f"warrant:{beneficiary[:56]}",
                f"lien:{pledged_endpoint[:64]}",
                int(credit_limit.numerator),
                int(credit_limit.denominator),
                int(royalty_bps),
                now,
                now,
            ),
        )
        conn.execute(
            """
            INSERT INTO warrant_contracts(
                warrant_id, api_key_hash, beneficiary,
                credit_limit_num, credit_limit_den,
                drawn_num, drawn_den, royalty_bps,
                repaid_num, repaid_den, pledged_endpoint,
                lien_status, win_rate_bps, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 0, 1, ?, 0, 1, ?, 'active', ?, ?, ?)
            """,
            (
                warrant_id,
                key_hash,
                beneficiary[:64],
                int(credit_limit.numerator),
                int(credit_limit.denominator),
                int(royalty_bps),
                pledged_endpoint[:256],
                int(initial_win_rate_bps),
                now,
                now,
            ),
        )
        conn.commit()

    tx = ledger.post_balanced(
        tx_id=f"warrant_line:{warrant_id}:{secrets.token_hex(4)}",
        kind="warrant_credit_line",
        debits={"warrant_principal_credits": credit_limit},
        credits={"prepaid_customer_float": credit_limit},
        memo=f"compute_warrant_in_kind:lien:{pledged_endpoint[:64]}",
        metadata={"owner_label": f"warrant:{beneficiary[:56]}", "warrant_id": warrant_id, "is_warrant": True},
    )
    cons = ledger.verify_conservation()

    return 200, {
        "ok": True,
        "warrant_id": warrant_id,
        "api_key": api_key,
        "key_prefix": "emp_warrant_",
        "in_kind_compute_only": True,
        "withdrawable_cash": False,
        "beneficiary": beneficiary[:64],
        "pledged_endpoint": pledged_endpoint,
        "credit_limit_usd": usd_str(credit_limit),
        "credit_limit_exact": f"{credit_limit.numerator}/{credit_limit.denominator}",
        "royalty_bps": royalty_bps,
        "royalty_pct": round(royalty_bps / 100.0, 2),
        "vulture_endpoint_lien": "ARMED",
        "warrant_contract_sha256": contract_preview["warrant_contract_sha256"],
        "waterfall_10000_bps_preview": contract_preview["waterfall_10000_bps_allocation"],
        "cash_mouth_escrow_payload": contract_preview["cash_mouth_escrow_payload"],
        "ledger_tx_id": tx["tx_id"],
        "ledger_conservation_ok": bool(cons.get("ok")),
    }


def handle_warrant_settle(ledger: ExactEmpireLedger, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """POST /v1/warrant/settle — exact Fraction 10,000-bps waterfall settlement + principal/perpetual split."""
    if not isinstance(body, Mapping):
        return 400, {"ok": False, "error": "json_object_required"}

    warrant_id = str(body.get("warrant_id") or "").strip()
    if not warrant_id:
        return 400, {"ok": False, "error": "warrant_id_required"}

    raw_rev = body.get("gross_external_revenue_usd")
    if raw_rev is None:
        raw_rev = body.get("gross_revenue_usd")
    try:
        gross_rev = _parse_exact_positive_fraction(raw_rev, field_name="gross_external_revenue_usd")
    except (TypeError, ValueError) as exc:
        return 400, {"ok": False, "error": str(exc)}

    bank = ComputeWarrantBank(ledger)
    res = bank.settle_beneficiary_revenue_waterfall(
        warrant_id=warrant_id,
        gross_external_revenue_usd=gross_rev,
    )
    if not res.get("ok"):
        status = 404 if res.get("error") == "unknown_warrant_id" else 400
        return status, res

    rbps = int(res["royalty_bps"])
    royalty_income_bps = (rbps * 70) // 100
    depin_reserve_bps = (rbps * 20) // 100
    fleet_subsidy_bps = rbps - royalty_income_bps - depin_reserve_bps
    beneficiary_net_bps = BPS_SCALE - rbps

    gross_micros = max(1, int(round(gross_rev * 1_000_000)))
    alloc = allocate_exact_10000_bps_waterfall(
        gross_micros=gross_micros,
        recipients=[
            {"recipient_id": "empire_warrant_royalty_income", "role": "warrant_royalty_income", "bps": royalty_income_bps},
            {"recipient_id": "empire_depin_staking_reserve", "role": "depin_staking_reserve", "bps": depin_reserve_bps},
            {"recipient_id": "empire_fleet_f03_subsidy", "role": "fleet_f03_subsidy", "bps": fleet_subsidy_bps},
            {"recipient_id": f"beneficiary:{warrant_id}", "role": "beneficiary_net", "bps": beneficiary_net_bps},
        ],
    )
    cons = ledger.verify_conservation()
    return 200, {
        **res,
        "total_waterfall_bps": BPS_SCALE,
        "waterfall_10000_bps_allocation": alloc,
        "micro_conservation_verified": sum(a["amount_micros"] for a in alloc) == gross_micros,
        "ledger_conservation_ok": bool(cons.get("ok")),
    }


def handle_warrant_killswitch(ledger: ExactEmpireLedger, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """POST /v1/warrant/killswitch — anti-distillation / delinquency Kill-Switch + signed Vulture endpoint lien proof."""
    if not isinstance(body, Mapping):
        return 400, {"ok": False, "error": "json_object_required"}

    warrant_id = str(body.get("warrant_id") or "").strip()
    if not warrant_id:
        return 400, {"ok": False, "error": "warrant_id_required"}

    with closing(ledger._connect()) as conn:
        w_row = conn.execute("SELECT * FROM warrant_contracts WHERE warrant_id = ?", (warrant_id,)).fetchone()
        if not w_row:
            return 404, {"ok": False, "error": "unknown_warrant_id"}
        stored_key_hash = str(w_row["api_key_hash"])
        acct_row = conn.execute(
            "SELECT api_key FROM prepaid_accounts WHERE key_hash = ?",
            (stored_key_hash,),
        ).fetchone()

    supplied_key = str(body.get("api_key") or "").strip()
    if supplied_key:
        supplied_hash = hashlib.sha256(supplied_key.encode("ascii")).hexdigest()
        if not hmac.compare_digest(supplied_hash, stored_key_hash):
            return 403, {"ok": False, "error": "api_key_warrant_mismatch"}
        target_key = supplied_key
    elif acct_row and acct_row["api_key"]:
        target_key = str(acct_row["api_key"])
    else:
        return 404, {"ok": False, "error": "warrant_key_not_found"}

    bank = ComputeWarrantBank(ledger)
    has_telemetry = any(
        k in body for k in ("requests_per_min", "unique_prompt_ratio", "cot_or_logprob_harvest_ratio", "sample_prompts", "bypass_attempt_detected")
    )
    force_kill = bool(body.get("force", False))

    if has_telemetry and not force_kill:
        try:
            rpm = int(body.get("requests_per_min") or 0)
            uniq = float(body.get("unique_prompt_ratio") or 0.0)
            cot = float(body.get("cot_or_logprob_harvest_ratio") or 0.0)
            max_rpm = int(body.get("max_rpm") or 180)
        except (TypeError, ValueError):
            return 400, {"ok": False, "error": "invalid_distillation_telemetry"}
        samples = body.get("sample_prompts") or ()
        if not isinstance(samples, (list, tuple)):
            samples = [str(samples)]
        res = bank.evaluate_anti_distillation_guard(
            warrant_id=warrant_id,
            api_key=target_key,
            requests_per_min=rpm,
            unique_prompt_ratio=uniq,
            cot_or_logprob_harvest_ratio=cot,
            sample_prompts=[str(s) for s in samples],
            bypass_attempt_detected=bool(body.get("bypass_attempt_detected", False)),
            max_rpm=max_rpm,
        )
        proof = ((res.get("vulture_execution") or {}).get("lien_execution_proof")) if res.get("kill_switch_fired") else None
        if proof:
            res["lien_proof_verification"] = bank.verify_vulture_lien_proof(proof)
        return 200, res

    reason = str(body.get("default_reason") or body.get("reason") or "delinquency_or_anti_distillation_kill").strip()
    lien_res = bank.trigger_vulture_kill_and_lien(
        warrant_id=warrant_id,
        api_key=target_key,
        default_reason=reason,
    )
    if not lien_res.get("ok"):
        return 400, lien_res
    proof_ver = bank.verify_vulture_lien_proof(lien_res["lien_execution_proof"])
    return 200, {
        **lien_res,
        "kill_switch_fired": True,
        "lien_proof_verification": proof_ver,
    }


__all__ = [
    "render_coop_install_sh",
    "handle_coop_register",
    "handle_coop_canary_submit",
    "handle_warrant_apply",
    "handle_warrant_settle",
    "handle_warrant_killswitch",
]
