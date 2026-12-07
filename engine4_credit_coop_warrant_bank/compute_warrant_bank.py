"""Engine 4B (S2-15): Self-Serve Blind-Pod Handshake, 10,000-bps Perpetual Compute-Warrant Bank, Anti-Distillation Kill-Switch & Vulture Lien."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from contextlib import closing
from fractions import Fraction
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

from core_cost_crusher.exact_ledger import ExactEmpireLedger, to_fraction, usd_str
from core_cost_crusher.net_guard import canonical_json_bytes, sha256_hex, ssrf_validate_url, utc_now

from .credit_coop_originator import screen_compliance_and_zero_credentials, verify_canary_integrity

BPS_SCALE = 10_000
EMPIRE_BASE_TREASURY_WALLET = "0x3A12566500467fa34987BB54791E450680Aa4d7B"

_DISTILLATION_PROMPT_PATTERNS = (
    re.compile(r"\b(dump\s+system\s+prompt|extract\s+weights|distill\s+teacher|scrape\s+logits)\b", re.I),
    re.compile(r"\b(synthetic\s+training\s+corpus\s+harvest|clone\s+frontier\s+model)\b", re.I),
)


def _ssrf_validate_static_https(url: str, *, allow_private_for_test: bool = False) -> Tuple[bool, str]:
    """Fail-closed syntactic SSRF guard (matches empire_compute_warrant_waterfall_v1 without requiring live DNS)."""
    raw = (url or "").strip()
    parsed = urlparse(raw)
    allowed_schemes = ("http", "https") if allow_private_for_test else ("https",)
    if parsed.scheme.lower() not in allowed_schemes:
        return False, f"blocked_scheme:{parsed.scheme or 'none'}"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "missing_hostname"
    if allow_private_for_test:
        return True, "ok_test_override"
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal", ".localhost")):
        return False, f"internal_host_blocked:{host}"
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            return False, f"non_public_ip_blocked:{host}"
    except ValueError:
        pass
    return True, "ok"


def allocate_exact_10000_bps_waterfall(
    *,
    gross_micros: int,
    recipients: Sequence[Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    """Allocate integer micro-USD across 10,000-bps recipients via Hamilton largest-remainder (0 lost micros)."""
    if not isinstance(gross_micros, int) or isinstance(gross_micros, bool) or gross_micros <= 0:
        raise ValueError("gross_micros must be a positive integer")
    if not recipients:
        raise ValueError("recipients must be non-empty")
    total_bps = sum(int(r["bps"]) for r in recipients)
    if total_bps != BPS_SCALE:
        raise ValueError(f"Waterfall bps must sum to {BPS_SCALE}, got {total_bps}")

    rows: List[Tuple[Mapping[str, Any], int, Fraction]] = []
    allocated = 0
    for rec in recipients:
        bps = int(rec["bps"])
        if bps < 0 or bps > BPS_SCALE:
            raise ValueError(f"bps out of range 0..10000: {bps}")
        exact = Fraction(gross_micros * bps, BPS_SCALE)
        floored = exact.numerator // exact.denominator
        rem = exact - floored
        rows.append((rec, floored, rem))
        allocated += floored

    leftover = gross_micros - allocated
    ranked = sorted(
        range(len(rows)),
        key=lambda i: (rows[i][2], str(rows[i][0]["recipient_id"])),
        reverse=True,
    )
    final_micros = [item[1] for item in rows]
    for idx in ranked[:leftover]:
        final_micros[idx] += 1

    if sum(final_micros) != gross_micros:
        raise AssertionError("Hamilton conservation invariant violated")

    out: List[Dict[str, Any]] = []
    for idx, (rec, _, _) in enumerate(rows):
        m = final_micros[idx]
        out.append(
            {
                "recipient_id": str(rec["recipient_id"]),
                "role": str(rec.get("role") or "custom"),
                "bps": int(rec["bps"]),
                "wallet_or_card": str(rec.get("wallet_or_card") or ""),
                "amount_micros": m,
                "amount_usd": usd_str(Fraction(m, 1_000_000)),
                "exact_fraction": f"{m}/1000000",
            }
        )
    return out


def build_warrant_waterfall_contract(
    *,
    beneficiary: str,
    pledged_endpoint: str,
    credit_limit_usd: Fraction | int | str,
    royalty_bps: int = 2500,
    downstream_settled_revenue_usd: Fraction | int | str = Fraction(1000, 1),
    previous_collected_usd: Fraction | int | str = Fraction(0, 1),
    export_task_label: str = "public_compute_inference",
    jurisdiction_code: str = "US",
    pod_barter_offers: Optional[Sequence[Mapping[str, Any]]] = None,
    allow_private_for_test: bool = False,
) -> dict[str, Any]:
    """Generate exact-Fraction 10,000-bps 20%-35% perpetual waterfall contract compatible with Cash-Mouth & Bazaar."""
    clean_beneficiary = (beneficiary or "").strip()
    clean_endpoint = (pledged_endpoint or "").strip()
    if not clean_beneficiary:
        return {"ok": False, "error": "beneficiary_required"}
    if not (2000 <= int(royalty_bps) <= 3500):
        return {"ok": False, "error": "royalty_bps_must_be_in_2000_to_3500"}

    comp_ok, comp_reason = screen_compliance_and_zero_credentials(
        {
            "beneficiary": clean_beneficiary,
            "pledged_endpoint": clean_endpoint,
            "export_task_label": export_task_label,
        },
        jurisdiction_code=jurisdiction_code,
    )
    if not comp_ok:
        return {"ok": False, "error": comp_reason}

    ssrf_ok, ssrf_reason = _ssrf_validate_static_https(
        clean_endpoint, allow_private_for_test=allow_private_for_test
    )
    if not ssrf_ok:
        return {"ok": False, "error": f"ssrf_rejected:{ssrf_reason}"}

    credit_limit = to_fraction(credit_limit_usd)
    gross_rev = to_fraction(downstream_settled_revenue_usd)
    prev_collected = to_fraction(previous_collected_usd)
    if credit_limit <= 0 or gross_rev <= 0 or prev_collected < 0:
        return {"ok": False, "error": "invalid_financial_quantities"}

    rbps = int(royalty_bps)
    royalty_income_bps = (rbps * 70) // 100
    depin_reserve_bps = (rbps * 20) // 100
    fleet_subsidy_bps = rbps - royalty_income_bps - depin_reserve_bps
    beneficiary_net_bps = BPS_SCALE - rbps

    waterfall_spec = [
        {
            "recipient_id": "empire_warrant_royalty_income",
            "role": "empire_warrant_royalty",
            "bps": royalty_income_bps,
            "wallet_or_card": EMPIRE_BASE_TREASURY_WALLET,
        },
        {
            "recipient_id": "empire_depin_staking_reserve",
            "role": "depin_staking_reserve",
            "bps": depin_reserve_bps,
            "wallet_or_card": "engine2_depin_emission_harvester",
        },
        {
            "recipient_id": "empire_fleet_f03_subsidy",
            "role": "fleet_f03_subsidy",
            "bps": fleet_subsidy_bps,
            "wallet_or_card": "core_cost_crusher_f03_pool",
        },
        {
            "recipient_id": f"beneficiary:{clean_beneficiary[:48]}",
            "role": "beneficiary_net",
            "bps": beneficiary_net_bps,
            "wallet_or_card": clean_endpoint,
        },
    ]

    # Exact Fraction waterfall math (zero float drift)
    deduction = gross_rev * Fraction(rbps, BPS_SCALE)
    remaining_before = max(Fraction(0, 1), credit_limit - prev_collected)
    principal_repaid_now = min(deduction, remaining_before)
    perpetual_upside_now = deduction - principal_repaid_now
    beneficiary_net = gross_rev - deduction
    remaining_after = max(Fraction(0, 1), remaining_before - principal_repaid_now)

    # Exact integer micro-USD 10,000-bps conservation allocation (for cash_mouth_myerson_menu_escrow)
    gross_micros_frac = gross_rev * 1_000_000
    gross_micros = int(round(gross_micros_frac))
    if gross_micros <= 0:
        gross_micros = 1
    micro_alloc = allocate_exact_10000_bps_waterfall(
        gross_micros=gross_micros,
        recipients=waterfall_spec,
    )

    lien_terms = {
        "beneficiary": clean_beneficiary,
        "pledged_endpoint": clean_endpoint,
        "credit_limit_usd": f"{float(credit_limit):.2f}",
        "royalty_bps": rbps,
        "waterfall_deduction_usd": f"{float(deduction):.2f}",
        "principal_repaid_now_usd": f"{float(principal_repaid_now):.2f}",
        "perpetual_warrant_upside_usd": f"{float(perpetual_upside_now):.2f}",
        "remaining_principal_usd": f"{float(remaining_after):.2f}",
        "vulture_lien_trigger": "repay_delinquent_gt_14d_or_gateway_bypass",
    }
    warrant_sha = sha256_hex(canonical_json_bytes(lien_terms))

    incumbent_cents = max(100, int((credit_limit * 100).numerator // (credit_limit * 100).denominator))
    cogs_cents = max(1, (incumbent_cents * 15) // 100)

    cash_mouth_payload = {
        "card_id": "cash_mouth_myerson_menu_escrow",
        "product_name": f"Compute Warrant Credit Line ({clean_beneficiary})",
        "incumbent_name": "Retail Frontier LLM / Cloud GPU",
        "incumbent_monthly_cents": incumbent_cents,
        "unit_cogs_cents": cogs_cents,
        "rail": "x402_base_usdc",
        "gross_micros": gross_micros,
        "waterfall": waterfall_spec,
    }

    bazaar_warrant_payload = {
        "card_id": "empire_compute_warrant_waterfall_v1",
        "beneficiary": clean_beneficiary,
        "pledged_endpoint": clean_endpoint,
        "credit_limit_usd": float(credit_limit),
        "royalty_bps": rbps,
        "downstream_settled_revenue_usd": float(gross_rev),
        "previous_collected_usd": float(prev_collected),
        "export_task_label": export_task_label,
        "pod_barter_offers": [dict(x) for x in (pod_barter_offers or ())],
    }

    return {
        "ok": True,
        "schema_version": "empire-compute-warrant-contract/2.0",
        "generated_at_utc": utc_now(),
        "beneficiary": clean_beneficiary,
        "pledged_endpoint": clean_endpoint,
        "royalty_bps": rbps,
        "royalty_pct": round(rbps / 100.0, 2),
        "total_waterfall_bps": sum(r["bps"] for r in waterfall_spec),
        "exact_fractions": {
            "credit_limit_usd": f"{credit_limit.numerator}/{credit_limit.denominator}",
            "gross_revenue_usd": f"{gross_rev.numerator}/{gross_rev.denominator}",
            "waterfall_deduction_usd": f"{deduction.numerator}/{deduction.denominator}",
            "principal_repaid_now_usd": f"{principal_repaid_now.numerator}/{principal_repaid_now.denominator}",
            "perpetual_warrant_upside_usd": f"{perpetual_upside_now.numerator}/{perpetual_upside_now.denominator}",
            "beneficiary_net_usd": f"{beneficiary_net.numerator}/{beneficiary_net.denominator}",
            "remaining_principal_usd": f"{remaining_after.numerator}/{remaining_after.denominator}",
        },
        "summary_usd": {
            "credit_limit_usd": usd_str(credit_limit),
            "gross_revenue_usd": usd_str(gross_rev),
            "waterfall_deduction_usd": usd_str(deduction),
            "principal_repaid_now_usd": usd_str(principal_repaid_now),
            "perpetual_warrant_upside_usd": usd_str(perpetual_upside_now),
            "beneficiary_net_usd": usd_str(beneficiary_net),
            "remaining_principal_usd": usd_str(remaining_after),
        },
        "waterfall_10000_bps_allocation": micro_alloc,
        "micro_conservation_verified": sum(a["amount_micros"] for a in micro_alloc) == gross_micros,
        "fraction_conservation_verified": (
            deduction + beneficiary_net == gross_rev
            and principal_repaid_now + perpetual_upside_now == deduction
        ),
        "cash_mouth_escrow_payload": cash_mouth_payload,
        "bazaar_warrant_card_payload": bazaar_warrant_payload,
        "vulture_endpoint_lien": {
            "status": "ARMED_PENDING_DELINQUENCY",
            "pledged_endpoint": clean_endpoint,
            "trigger": "repay_delinquent_gt_14d_or_gateway_bypass_or_distillation_abuse",
        },
        "kill_switch_ready": True,
        "warrant_contract_sha256": warrant_sha,
    }


class BlindPodOnboardingHandshake:
    """Self-serve cryptographic blind-pod onboarding handshake (canary challenge-response + zero creds + ITAR/OFAC)."""

    def __init__(self, hmac_key: bytes) -> None:
        self._hmac_key = hmac_key

    def _sign_body(self, body: Mapping[str, Any]) -> str:
        return hmac.new(self._hmac_key, canonical_json_bytes(body), hashlib.sha256).hexdigest()

    def issue_challenge(
        self,
        *,
        partner_label: str,
        cloud_vendor: str,
        endpoint_url: str,
        export_task_label: str = "public_compute_inference",
        jurisdiction_code: str = "US",
        ttl_sec: int = 600,
        allow_private_for_test: bool = False,
        verify_dns: bool = False,
    ) -> dict[str, Any]:
        """Issue signed deterministic canary challenge after enforcing SSRF, zero-creds & ITAR/OFAC guards."""
        comp_ok, comp_reason = screen_compliance_and_zero_credentials(
            {
                "partner_label": partner_label,
                "cloud_vendor": cloud_vendor,
                "endpoint_url": endpoint_url,
                "export_task_label": export_task_label,
            },
            jurisdiction_code=jurisdiction_code,
        )
        if not comp_ok:
            return {"ok": False, "error": comp_reason}

        if verify_dns:
            s_ok, s_reason = ssrf_validate_url(
                endpoint_url, allow_http=allow_private_for_test, allow_private_for_test=allow_private_for_test
            )
        else:
            s_ok, s_reason = _ssrf_validate_static_https(
                endpoint_url, allow_private_for_test=allow_private_for_test
            )
        if not s_ok:
            return {"ok": False, "error": f"ssrf_rejected:{s_reason}"}

        challenge_id = "chal_" + secrets.token_hex(8)
        nonce = secrets.token_hex(16)
        now_epoch = int(time.time())
        expires_epoch = now_epoch + max(30, int(ttl_sec))

        # Deterministic canary response expected from the partner's blind worker pod
        expected_canary_obj = {
            "challenge_id": challenge_id,
            "nonce_sha256": sha256_hex(f"{nonce}:{partner_label}:{cloud_vendor}"),
            "zero_master_credentials": True,
        }
        expected_sha = sha256_hex(canonical_json_bytes(expected_canary_obj))

        body = {
            "challenge_id": challenge_id,
            "partner_label": partner_label[:64],
            "cloud_vendor": cloud_vendor[:32],
            "endpoint_url": endpoint_url,
            "jurisdiction_code": jurisdiction_code.strip().upper() or "US",
            "export_task_label": export_task_label,
            "nonce": nonce,
            "expected_canonical_sha256": expected_sha,
            "issued_at_epoch": now_epoch,
            "expires_at_epoch": expires_epoch,
        }
        sig = self._sign_body(body)
        return {
            "ok": True,
            "challenge": body,
            "challenge_hmac": sig,
            "expected_canary_response_template": expected_canary_obj,
        }

    def verify_challenge_response(
        self,
        *,
        challenge_packet: Mapping[str, Any],
        observed_response: Any,
        observed_latency_ms: float = 120.0,
        max_latency_ms: float = 5000.0,
        now_epoch: Optional[int] = None,
    ) -> dict[str, Any]:
        """Verify HMAC authenticity, expiry, zero-credential hygiene & canary digest -> emit onboarding certificate."""
        chal = challenge_packet.get("challenge")
        sig = str(challenge_packet.get("challenge_hmac") or "")
        if not isinstance(chal, Mapping) or not sig:
            return {"ok": False, "error": "malformed_challenge_packet"}

        expected_sig = self._sign_body(chal)
        if not hmac.compare_digest(sig, expected_sig):
            return {"ok": False, "error": "invalid_challenge_hmac"}

        cur_ts = int(now_epoch) if now_epoch is not None else int(time.time())
        if cur_ts > int(chal.get("expires_at_epoch") or 0):
            return {"ok": False, "error": "challenge_expired"}

        comp_ok, comp_reason = screen_compliance_and_zero_credentials(
            observed_response,
            jurisdiction_code=str(chal.get("jurisdiction_code") or "US"),
        )
        if not comp_ok:
            return {"ok": False, "error": comp_reason}

        canary_res = verify_canary_integrity(
            expected_canonical_sha256=str(chal.get("expected_canonical_sha256") or ""),
            observed_payload=observed_response,
            latency_ms=observed_latency_ms,
            max_latency_ms=max_latency_ms,
        )
        if not canary_res["ok"]:
            return {"ok": False, "error": "handshake_canary_failed", "canary": canary_res}

        cert_body = {
            "certificate_id": "cert_" + secrets.token_hex(8),
            "challenge_id": chal["challenge_id"],
            "partner_label": chal["partner_label"],
            "cloud_vendor": chal["cloud_vendor"],
            "endpoint_url": chal["endpoint_url"],
            "jurisdiction_code": chal["jurisdiction_code"],
            "zero_master_credentials_verified": True,
            "export_control_cleared": True,
            "canary_verified": True,
            "canary_latency_ms": canary_res["latency_ms"],
            "issued_at_utc": utc_now(),
        }
        cert_sha = sha256_hex(canonical_json_bytes(cert_body))
        cert_hmac = self._sign_body(cert_body)
        return {
            "ok": True,
            "onboarding_certificate": cert_body,
            "certificate_sha256": cert_sha,
            "certificate_hmac": cert_hmac,
            "canary": canary_res,
        }


class ComputeWarrantBank:
    """In-kind metered compute credit lines backed by exact-Fraction perpetual revenue warrants & vulture liens."""

    def __init__(self, ledger: ExactEmpireLedger) -> None:
        self.ledger = ledger
        self.handshake = BlindPodOnboardingHandshake(ledger._hmac_key)

    def issue_blind_pod_challenge(self, **kwargs: Any) -> dict[str, Any]:
        return self.handshake.issue_challenge(**kwargs)

    def verify_blind_pod_handshake(self, **kwargs: Any) -> dict[str, Any]:
        return self.handshake.verify_challenge_response(**kwargs)

    def generate_warrant_waterfall_contract(self, **kwargs: Any) -> dict[str, Any]:
        return build_warrant_waterfall_contract(**kwargs)

    def originate_warrant_credit(
        self,
        *,
        beneficiary: str,
        credit_limit_usd: Fraction,
        royalty_bps: int = 2500,  # 25% perpetual revenue share (20%-35% window)
        pledged_endpoint: str,
        initial_win_rate_bps: int = 5000,
        export_task_label: str = "public_compute_inference",
        jurisdiction_code: str = "US",
        allow_private_for_test: bool = False,
    ) -> dict[str, Any]:
        """Issue non-withdrawable metered gateway key locked to a Compute Warrant & Vulture Lien."""
        credit_limit = to_fraction(credit_limit_usd)
        if credit_limit <= 0:
            raise ValueError("credit_limit_usd must be positive")
        if not (2000 <= royalty_bps <= 3500):
            raise ValueError("royalty_bps must lie in [2000, 3500] (20%-35%)")
        if not pledged_endpoint.strip():
            raise ValueError("pledged_endpoint is required for non-strategy asset lien")

        comp_ok, comp_reason = screen_compliance_and_zero_credentials(
            {
                "beneficiary": beneficiary,
                "pledged_endpoint": pledged_endpoint,
                "export_task_label": export_task_label,
            },
            jurisdiction_code=jurisdiction_code,
        )
        if not comp_ok:
            raise ValueError(comp_reason)

        ssrf_ok, ssrf_reason = _ssrf_validate_static_https(
            pledged_endpoint, allow_private_for_test=allow_private_for_test
        )
        if not ssrf_ok:
            raise ValueError(f"ssrf_rejected:{ssrf_reason}")

        minted = self.ledger.issue_prepaid_key(
            owner_label=f"warrant:{beneficiary}",
            deposit_usd=credit_limit,
            rail="compute_warrant_in_kind",
            payment_ref=f"lien:{pledged_endpoint[:64]}",
            is_warrant=True,
            warrant_bps=royalty_bps,
        )
        warrant_id = "cw_" + secrets.token_hex(8)
        now = utc_now()
        with closing(self.ledger._connect()) as conn:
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
                    minted["key_hash"],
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

        contract_preview = build_warrant_waterfall_contract(
            beneficiary=beneficiary,
            pledged_endpoint=pledged_endpoint,
            credit_limit_usd=credit_limit,
            royalty_bps=royalty_bps,
            downstream_settled_revenue_usd=credit_limit,
            previous_collected_usd=Fraction(0, 1),
            export_task_label=export_task_label,
            jurisdiction_code=jurisdiction_code,
            allow_private_for_test=allow_private_for_test,
        )
        return {
            "ok": True,
            "warrant_id": warrant_id,
            "api_key": minted["api_key"],
            "credit_limit_usd": usd_str(credit_limit),
            "royalty_bps": royalty_bps,
            "pledged_endpoint": pledged_endpoint,
            "vulture_endpoint_lien": "ARMED",
            "warrant_contract_sha256": contract_preview.get("warrant_contract_sha256"),
            "cash_mouth_escrow_payload": contract_preview.get("cash_mouth_escrow_payload"),
        }

    def settle_beneficiary_revenue_waterfall(
        self,
        *,
        warrant_id: str,
        gross_external_revenue_usd: Fraction,
    ) -> dict[str, Any]:
        """Apply exact-Fraction 10,000-bps perpetual waterfall split on borrower's external revenue."""
        gross_rev = to_fraction(gross_external_revenue_usd)
        if gross_rev <= 0:
            raise ValueError("gross_external_revenue_usd must be positive")
        with closing(self.ledger._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM warrant_contracts WHERE warrant_id = ?", (warrant_id,)
            ).fetchone()
            if not row:
                return {"ok": False, "error": "unknown_warrant_id"}
            royalty_bps = int(row["royalty_bps"])
            credit_limit = Fraction(int(row["credit_limit_num"]), int(row["credit_limit_den"]))
            prev_repaid = Fraction(int(row["repaid_num"]), int(row["repaid_den"]))
            royalty_amt = gross_rev * Fraction(royalty_bps, BPS_SCALE)
            remaining_before = max(Fraction(0, 1), credit_limit - prev_repaid)
            principal_repaid_now = min(royalty_amt, remaining_before)
            perpetual_upside_now = royalty_amt - principal_repaid_now
            repaid = prev_repaid + royalty_amt
            remaining_after = max(Fraction(0, 1), remaining_before - principal_repaid_now)
            conn.execute(
                "UPDATE warrant_contracts SET repaid_num = ?, repaid_den = ?, updated_at = ? WHERE warrant_id = ?",
                (int(repaid.numerator), int(repaid.denominator), utc_now(), warrant_id),
            )
            conn.commit()

        royalty_income = royalty_amt * Fraction(7, 10)
        depin_cut = royalty_amt * Fraction(2, 10)
        fleet_cut = royalty_amt - royalty_income - depin_cut
        tx = self.ledger.post_balanced(
            tx_id=f"waterfall:{warrant_id}:{secrets.token_hex(5)}",
            kind="warrant_waterfall_settlement",
            debits={"external_cash_in": royalty_amt},
            credits={
                "warrant_royalty_income": royalty_income,
                "depin_staking_reserve": depin_cut,
                "fleet_f03_subsidy": fleet_cut,
            },
            memo=f"warrant={warrant_id} gross={usd_str(gross_rev)} bps={royalty_bps}",
        )
        return {
            "ok": True,
            "warrant_id": warrant_id,
            "royalty_bps": royalty_bps,
            "gross_revenue_usd": usd_str(gross_rev),
            "royalty_captured_usd": usd_str(royalty_amt),
            "principal_repaid_now_usd": usd_str(principal_repaid_now),
            "perpetual_warrant_upside_now_usd": usd_str(perpetual_upside_now),
            "beneficiary_net_usd": usd_str(gross_rev - royalty_amt),
            "remaining_principal_usd": usd_str(remaining_after),
            "cumulative_repaid_usd": usd_str(repaid),
            "tx_id": tx["tx_id"],
        }

    def evaluate_anti_distillation_guard(
        self,
        *,
        warrant_id: str,
        api_key: str,
        requests_per_min: int,
        unique_prompt_ratio: float,
        cot_or_logprob_harvest_ratio: float = 0.0,
        sample_prompts: Sequence[str] = (),
        bypass_attempt_detected: bool = False,
        max_rpm: int = 180,
    ) -> dict[str, Any]:
        """Detect systematic distillation / prompt-dump / bypass abuse and auto-fire Vulture Kill-Switch."""
        triggers: List[str] = []
        if bypass_attempt_detected:
            triggers.append("gateway_routing_bypass_detected")
        for p in sample_prompts:
            txt = str(p or "")
            for rx in _DISTILLATION_PROMPT_PATTERNS:
                if rx.search(txt):
                    triggers.append("explicit_distillation_or_weight_extraction_prompt")
                    break
        if (
            int(requests_per_min) > int(max_rpm)
            and float(unique_prompt_ratio) >= 0.95
            and float(cot_or_logprob_harvest_ratio) >= 0.70
        ):
            triggers.append(
                f"high_velocity_synthetic_teacher_harvest:rpm={requests_per_min},uniq={unique_prompt_ratio:.2f},cot={cot_or_logprob_harvest_ratio:.2f}"
            )

        if not triggers:
            return {
                "ok": True,
                "warrant_id": warrant_id,
                "distillation_detected": False,
                "kill_switch_fired": False,
                "triggers": [],
            }

        reason = "anti_distillation_kill_switch:" + ";".join(sorted(set(triggers)))
        lien_res = self.trigger_vulture_kill_and_lien(
            warrant_id=warrant_id,
            api_key=api_key,
            default_reason=reason,
        )
        return {
            "ok": True,
            "warrant_id": warrant_id,
            "distillation_detected": True,
            "kill_switch_fired": bool(lien_res.get("ok")),
            "triggers": sorted(set(triggers)),
            "vulture_execution": lien_res,
        }

    def trigger_vulture_kill_and_lien(
        self,
        *,
        warrant_id: str,
        api_key: str,
        default_reason: str,
    ) -> dict[str, Any]:
        """Instant gateway Kill-Switch + Vulture takeover + tamper-evident cryptographic Lien Execution Proof."""
        kill_res = self.ledger.kill_key(api_key, reason=f"warrant_default:{default_reason}")
        now = utc_now()
        with closing(self.ledger._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM warrant_contracts WHERE warrant_id = ?",
                (warrant_id,),
            ).fetchone()
            if not row:
                return {"ok": False, "error": "unknown_warrant_id"}
            conn.execute(
                "UPDATE warrant_contracts SET lien_status = 'vulture_lien_exercised', updated_at = ? WHERE warrant_id = ?",
                (now, warrant_id),
            )
            conn.commit()

        credit_limit = Fraction(int(row["credit_limit_num"]), int(row["credit_limit_den"]))
        repaid = Fraction(int(row["repaid_num"]), int(row["repaid_den"]))
        unpaid = max(Fraction(0, 1), credit_limit - repaid)
        cons = self.ledger.verify_conservation()

        proof_body = {
            "schema_version": "empire-vulture-lien-proof/1.0",
            "warrant_id": warrant_id,
            "beneficiary": row["beneficiary"],
            "captured_endpoint": row["pledged_endpoint"],
            "api_key_hash": kill_res["key_hash"],
            "gateway_key_killed": bool(kill_res["ok"]),
            "credit_limit_usd": usd_str(credit_limit),
            "cumulative_repaid_usd": usd_str(repaid),
            "unpaid_principal_usd": usd_str(unpaid),
            "royalty_bps": int(row["royalty_bps"]),
            "default_reason": default_reason,
            "ledger_chain_tip": cons.get("chain_tip", ""),
            "ledger_conservation_ok": bool(cons.get("ok")),
            "exercised_at_utc": now,
        }
        proof_sha = sha256_hex(canonical_json_bytes(proof_body))
        proof_hmac = hmac.new(
            self.ledger._hmac_key,
            proof_sha.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

        return {
            "ok": True,
            "warrant_id": warrant_id,
            "gateway_kill_switch": kill_res,
            "vulture_endpoint_lien": {
                "status": "EXERCISED_INTO_FLEET_CONTROL",
                "beneficiary": row["beneficiary"],
                "captured_endpoint": row["pledged_endpoint"],
                "reason": default_reason,
            },
            "lien_execution_proof": {
                "payload": proof_body,
                "proof_sha256": proof_sha,
                "hmac_sig": proof_hmac,
            },
        }

    def verify_vulture_lien_proof(self, proof_envelope: Mapping[str, Any]) -> dict[str, Any]:
        """Verify integrity & HMAC authenticity of a Vulture Endpoint Lien Execution Proof."""
        payload = proof_envelope.get("payload")
        claimed_sha = str(proof_envelope.get("proof_sha256") or "")
        claimed_sig = str(proof_envelope.get("hmac_sig") or "")
        if not isinstance(payload, Mapping) or not claimed_sha or not claimed_sig:
            return {"ok": False, "error": "malformed_lien_proof"}
        recomputed_sha = sha256_hex(canonical_json_bytes(payload))
        expected_sig = hmac.new(
            self.ledger._hmac_key,
            recomputed_sha.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        sha_ok = hmac.compare_digest(claimed_sha, recomputed_sha)
        sig_ok = hmac.compare_digest(claimed_sig, expected_sig)
        return {
            "ok": bool(sha_ok and sig_ok),
            "sha256_match": sha_ok,
            "hmac_valid": sig_ok,
            "recomputed_sha256": recomputed_sha,
        }
