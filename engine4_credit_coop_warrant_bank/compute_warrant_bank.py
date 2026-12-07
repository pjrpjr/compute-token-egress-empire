"""Engine 4B (S2-15): Compute-for-Warrant 20%-35% Waterfall VC Bank & Vulture Endpoint Lien Engine."""
from __future__ import annotations

import secrets
from contextlib import closing
from fractions import Fraction
from typing import Any, Dict, Optional

from core_cost_crusher.exact_ledger import ExactEmpireLedger, usd_str
from core_cost_crusher.net_guard import utc_now


class ComputeWarrantBank:
    """In-kind metered compute credit lines backed by exact-Fraction perpetual revenue warrants."""

    def __init__(self, ledger: ExactEmpireLedger) -> None:
        self.ledger = ledger

    def originate_warrant_credit(
        self,
        *,
        beneficiary: str,
        credit_limit_usd: Fraction,
        royalty_bps: int = 2500,  # 25% perpetual revenue share (20%-35% window)
        pledged_endpoint: str,
        initial_win_rate_bps: int = 5000,
    ) -> dict[str, Any]:
        """Issue non-withdrawable metered gateway key locked to a Compute Warrant & Vulture Lien."""
        if credit_limit_usd <= 0:
            raise ValueError("credit_limit_usd must be positive")
        if not (2000 <= royalty_bps <= 3500):
            raise ValueError("royalty_bps must lie in [2000, 3500] (20%-35%)")
        if not pledged_endpoint.strip():
            raise ValueError("pledged_endpoint is required for non-strategy asset lien")

        minted = self.ledger.issue_prepaid_key(
            owner_label=f"warrant:{beneficiary}",
            deposit_usd=credit_limit_usd,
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
                    int(credit_limit_usd.numerator),
                    int(credit_limit_usd.denominator),
                    int(royalty_bps),
                    pledged_endpoint[:256],
                    int(initial_win_rate_bps),
                    now,
                    now,
                ),
            )
            conn.commit()
        return {
            "ok": True,
            "warrant_id": warrant_id,
            "api_key": minted["api_key"],
            "credit_limit_usd": usd_str(credit_limit_usd),
            "royalty_bps": royalty_bps,
            "pledged_endpoint": pledged_endpoint,
            "vulture_endpoint_lien": "ARMED",
        }

    def settle_beneficiary_revenue_waterfall(
        self,
        *,
        warrant_id: str,
        gross_external_revenue_usd: Fraction,
    ) -> dict[str, Any]:
        """Apply exact-Fraction 10,000-bps waterfall split on borrower's external revenue."""
        if gross_external_revenue_usd <= 0:
            raise ValueError("gross_external_revenue_usd must be positive")
        with closing(self.ledger._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM warrant_contracts WHERE warrant_id = ?", (warrant_id,)
            ).fetchone()
            if not row:
                return {"ok": False, "error": "unknown_warrant_id"}
            royalty_bps = int(row["royalty_bps"])
            royalty_amt = gross_external_revenue_usd * Fraction(royalty_bps, 10000)
            repaid = Fraction(int(row["repaid_num"]), int(row["repaid_den"])) + royalty_amt
            conn.execute(
                "UPDATE warrant_contracts SET repaid_num = ?, repaid_den = ?, updated_at = ? WHERE warrant_id = ?",
                (int(repaid.numerator), int(repaid.denominator), utc_now(), warrant_id),
            )
            conn.commit()

        tx = self.ledger.post_balanced(
            tx_id=f"waterfall:{warrant_id}:{secrets.token_hex(5)}",
            kind="warrant_waterfall_settlement",
            debits={"external_cash_in": royalty_amt},
            credits={
                "warrant_royalty_income": royalty_amt * Fraction(7, 10),
                "depin_staking_reserve": royalty_amt * Fraction(2, 10),
                "fleet_f03_subsidy": royalty_amt - (royalty_amt * Fraction(7, 10)) - (royalty_amt * Fraction(2, 10)),
            },
            memo=f"warrant={warrant_id} gross={usd_str(gross_external_revenue_usd)} bps={royalty_bps}",
        )
        return {
            "ok": True,
            "warrant_id": warrant_id,
            "gross_revenue_usd": usd_str(gross_external_revenue_usd),
            "royalty_captured_usd": usd_str(royalty_amt),
            "cumulative_repaid_usd": usd_str(repaid),
            "tx_id": tx["tx_id"],
        }

    def trigger_vulture_kill_and_lien(
        self,
        *,
        warrant_id: str,
        api_key: str,
        default_reason: str,
    ) -> dict[str, Any]:
        """Instant gateway Kill-Switch + Vulture takeover of non-strategy-correlated endpoint lien."""
        kill_res = self.ledger.kill_key(api_key, reason=f"warrant_default:{default_reason}")
        with closing(self.ledger._connect()) as conn:
            row = conn.execute(
                "SELECT pledged_endpoint, beneficiary FROM warrant_contracts WHERE warrant_id = ?",
                (warrant_id,),
            ).fetchone()
            if not row:
                return {"ok": False, "error": "unknown_warrant_id"}
            conn.execute(
                "UPDATE warrant_contracts SET lien_status = 'vulture_lien_exercised', updated_at = ? WHERE warrant_id = ?",
                (utc_now(), warrant_id),
            )
            conn.commit()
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
        }
