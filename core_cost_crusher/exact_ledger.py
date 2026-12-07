"""Exact-Fraction Double-Entry Conservation Ledger & Prepaid/Warrant/Co-Op State."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
from contextlib import closing
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .net_guard import canonical_json_bytes, load_or_create_hmac_secret, utc_now

ACCOUNTS = (
    "external_cash_in",
    "prepaid_customer_float",
    "upstream_cogs",
    "gross_profit_vault",
    "depin_staking_reserve",
    "fleet_f03_subsidy",
    "warrant_principal_credits",
    "warrant_royalty_income",
    "whale_contingency_receivables",
    "coop_pod_credits",
)


def to_fraction(val: Fraction | int | str | Tuple[int, int]) -> Fraction:
    if isinstance(val, Fraction):
        return val
    if isinstance(val, int):
        return Fraction(val, 1)
    if isinstance(val, tuple) and len(val) == 2:
        return Fraction(int(val[0]), int(val[1]))
    if isinstance(val, str):
        return Fraction(val.strip())
    raise TypeError(f"Unsupported exact numeric value (floats forbidden): {type(val).__name__}")


def usd_str(frac: Fraction) -> str:
    micros = (frac * 1_000_000).limit_denominator(1)
    whole = float(frac)
    return f"{whole:.6f}"


def micro_fraction(micros: int) -> Fraction:
    return Fraction(int(micros), 1_000_000)


class ExactEmpireLedger:
    """SQLite WAL double-entry Fraction ledger with SHA-256 hash chaining.

    Invariant: for every committed journal entry, sum(debit_postings) == sum(credit_postings),
    represented as exact reduced rational integers (num, den) with zero IEEE-754 drift.
    """

    def __init__(self, db_path: str | Path, *, secret_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        sec = secret_path or (self.db_path.parent / ".empire_ledger_hmac.key")
        self._hmac_key = load_or_create_hmac_secret(sec)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS journal_entries (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    tx_id TEXT UNIQUE NOT NULL,
                    kind TEXT NOT NULL,
                    memo TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    hmac_sig TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS postings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tx_id TEXT NOT NULL REFERENCES journal_entries(tx_id),
                    account TEXT NOT NULL,
                    side TEXT NOT NULL CHECK(side IN ('debit','credit')),
                    num INTEGER NOT NULL,
                    den INTEGER NOT NULL CHECK(den > 0)
                );
                CREATE TABLE IF NOT EXISTS prepaid_accounts (
                    api_key TEXT PRIMARY KEY,
                    key_hash TEXT UNIQUE NOT NULL,
                    owner_label TEXT NOT NULL,
                    rail TEXT NOT NULL,
                    payment_ref TEXT NOT NULL,
                    deposited_num INTEGER NOT NULL,
                    deposited_den INTEGER NOT NULL,
                    spent_num INTEGER NOT NULL,
                    spent_den INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    is_warrant INTEGER NOT NULL DEFAULT 0,
                    warrant_bps INTEGER NOT NULL DEFAULT 0,
                    kill_reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS warrant_contracts (
                    warrant_id TEXT PRIMARY KEY,
                    api_key_hash TEXT NOT NULL,
                    beneficiary TEXT NOT NULL,
                    credit_limit_num INTEGER NOT NULL,
                    credit_limit_den INTEGER NOT NULL,
                    drawn_num INTEGER NOT NULL,
                    drawn_den INTEGER NOT NULL,
                    royalty_bps INTEGER NOT NULL,
                    repaid_num INTEGER NOT NULL,
                    repaid_den INTEGER NOT NULL,
                    pledged_endpoint TEXT NOT NULL,
                    lien_status TEXT NOT NULL DEFAULT 'active',
                    win_rate_bps INTEGER NOT NULL DEFAULT 5000,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS coop_pods (
                    pod_id TEXT PRIMARY KEY,
                    partner_label TEXT NOT NULL,
                    cloud_vendor TEXT NOT NULL,
                    endpoint_url TEXT NOT NULL,
                    discount_bps INTEGER NOT NULL,
                    credit_cap_num INTEGER NOT NULL,
                    credit_cap_den INTEGER NOT NULL,
                    used_num INTEGER NOT NULL,
                    used_den INTEGER NOT NULL,
                    canary_passes INTEGER NOT NULL DEFAULT 0,
                    canary_fails INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.commit()

    def post_balanced(
        self,
        *,
        tx_id: str,
        kind: str,
        debits: Mapping[str, Fraction | int | str],
        credits: Mapping[str, Fraction | int | str],
        memo: str = "",
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        """Atomically record a balanced double-entry journal transaction."""
        norm_debits = {k: to_fraction(v) for k, v in debits.items()}
        norm_credits = {k: to_fraction(v) for k, v in credits.items()}
        if not norm_debits or not norm_credits:
            raise ValueError("Both debits and credits must be non-empty")
        for acct, amt in list(norm_debits.items()) + list(norm_credits.items()):
            if amt <= 0:
                raise ValueError(f"Non-positive posting for {acct}: {amt}")
        sum_d = sum(norm_debits.values(), Fraction(0, 1))
        sum_c = sum(norm_credits.values(), Fraction(0, 1))
        if sum_d != sum_c:
            raise ValueError(f"Unbalanced posting: debits={sum_d} != credits={sum_c}")

        meta_json = json.dumps(dict(metadata or {}), sort_keys=True, separators=(",", ":"))
        now = utc_now()
        with closing(self._connect()) as conn:
            existing = conn.execute(
                "SELECT seq, entry_hash, hmac_sig FROM journal_entries WHERE tx_id = ?",
                (tx_id,),
            ).fetchone()
            if existing:
                return {
                    "ok": True,
                    "idempotent": True,
                    "tx_id": tx_id,
                    "entry_hash": existing["entry_hash"],
                    "hmac_sig": existing["hmac_sig"],
                }
            last = conn.execute(
                "SELECT entry_hash FROM journal_entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["entry_hash"] if last else ("0" * 64)
            body = {
                "tx_id": tx_id,
                "kind": kind,
                "memo": memo,
                "metadata": json.loads(meta_json),
                "debits": {k: [v.numerator, v.denominator] for k, v in sorted(norm_debits.items())},
                "credits": {k: [v.numerator, v.denominator] for k, v in sorted(norm_credits.items())},
                "prev_hash": prev_hash,
                "created_at": now,
            }
            entry_hash = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
            sig = hmac.new(self._hmac_key, entry_hash.encode("ascii"), hashlib.sha256).hexdigest()
            conn.execute(
                """
                INSERT INTO journal_entries(tx_id, kind, memo, metadata_json, prev_hash, entry_hash, hmac_sig, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (tx_id, kind, memo, meta_json, prev_hash, entry_hash, sig, now),
            )
            for acct, amt in norm_debits.items():
                conn.execute(
                    "INSERT INTO postings(tx_id, account, side, num, den) VALUES (?, ?, 'debit', ?, ?)",
                    (tx_id, acct, int(amt.numerator), int(amt.denominator)),
                )
            for acct, amt in norm_credits.items():
                conn.execute(
                    "INSERT INTO postings(tx_id, account, side, num, den) VALUES (?, ?, 'credit', ?, ?)",
                    (tx_id, acct, int(amt.numerator), int(amt.denominator)),
                )
            conn.commit()
        return {
            "ok": True,
            "idempotent": False,
            "tx_id": tx_id,
            "amount_usd": usd_str(sum_d),
            "entry_hash": entry_hash,
            "hmac_sig": sig,
        }

    def account_balances(self) -> dict[str, Fraction]:
        """Return exact Fraction net (credit - debit) for every account."""
        bals: dict[str, Fraction] = {a: Fraction(0, 1) for a in ACCOUNTS}
        with closing(self._connect()) as conn:
            for row in conn.execute("SELECT account, side, num, den FROM postings"):
                amt = Fraction(int(row["num"]), int(row["den"]))
                acct = str(row["account"])
                bals.setdefault(acct, Fraction(0, 1))
                if row["side"] == "credit":
                    bals[acct] += amt
                else:
                    bals[acct] -= amt
        return bals

    def verify_conservation(self) -> dict[str, Any]:
        """Verify global zero-sum across all accounts AND unbroken SHA-256 hash chain."""
        with closing(self._connect()) as conn:
            entries = conn.execute(
                "SELECT seq, tx_id, kind, memo, metadata_json, prev_hash, entry_hash, hmac_sig, created_at FROM journal_entries ORDER BY seq ASC"
            ).fetchall()
            prev = "0" * 64
            for row in entries:
                if row["prev_hash"] != prev:
                    return {"ok": False, "error": f"broken_prev_hash_at_seq_{row['seq']}"}
                postings = conn.execute(
                    "SELECT account, side, num, den FROM postings WHERE tx_id = ?",
                    (row["tx_id"],),
                ).fetchall()
                debits: dict[str, list[int]] = {}
                credits: dict[str, list[int]] = {}
                sum_d = Fraction(0, 1)
                sum_c = Fraction(0, 1)
                for p in postings:
                    f = Fraction(int(p["num"]), int(p["den"]))
                    if p["side"] == "debit":
                        sum_d += f
                        debits[str(p["account"])] = [f.numerator, f.denominator]
                    else:
                        sum_c += f
                        credits[str(p["account"])] = [f.numerator, f.denominator]
                if sum_d != sum_c:
                    return {"ok": False, "error": f"unbalanced_tx:{row['tx_id']}"}
                body = {
                    "tx_id": row["tx_id"],
                    "kind": row["kind"],
                    "memo": row["memo"],
                    "metadata": json.loads(row["metadata_json"]),
                    "debits": dict(sorted(debits.items())),
                    "credits": dict(sorted(credits.items())),
                    "prev_hash": row["prev_hash"],
                    "created_at": row["created_at"],
                }
                expected_hash = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
                if expected_hash != row["entry_hash"]:
                    return {"ok": False, "error": f"hash_mismatch:{row['tx_id']}"}
                prev = row["entry_hash"]

        bals = self.account_balances()
        net_sum = sum(bals.values(), Fraction(0, 1))
        return {
            "ok": net_sum == 0,
            "entries_verified": len(entries),
            "net_sum_exact": str(net_sum),
            "chain_tip": prev,
            "balances_usd": {k: usd_str(v) for k, v in sorted(bals.items()) if v != 0},
        }

    def issue_prepaid_key(
        self,
        *,
        owner_label: str,
        deposit_usd: Fraction,
        rail: str,
        payment_ref: str,
        is_warrant: bool = False,
        warrant_bps: int = 0,
    ) -> dict[str, Any]:
        """Mint a prepaid gateway key backed by an exact Fraction deposit entry."""
        if deposit_usd <= 0:
            raise ValueError("deposit_usd must be positive")
        prefix = "sk-empire-warrant-" if is_warrant else "sk-empire-"
        api_key = prefix + secrets.token_hex(18)
        key_hash = hashlib.sha256(api_key.encode("ascii")).hexdigest()
        now = utc_now()
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO prepaid_accounts(
                    api_key, key_hash, owner_label, rail, payment_ref,
                    deposited_num, deposited_den, spent_num, spent_den,
                    status, is_warrant, warrant_bps, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1, 'active', ?, ?, ?, ?)
                """,
                (
                    api_key,
                    key_hash,
                    owner_label,
                    rail,
                    payment_ref,
                    int(deposit_usd.numerator),
                    int(deposit_usd.denominator),
                    1 if is_warrant else 0,
                    int(warrant_bps),
                    now,
                    now,
                ),
            )
            conn.commit()
        debit_acct = "warrant_principal_credits" if is_warrant else "external_cash_in"
        self.post_balanced(
            tx_id=f"topup:{key_hash[:16]}:{secrets.token_hex(4)}",
            kind="prepaid_topup" if not is_warrant else "warrant_credit_line",
            debits={debit_acct: deposit_usd},
            credits={"prepaid_customer_float": deposit_usd},
            memo=f"{rail}:{payment_ref}",
            metadata={"owner_label": owner_label, "is_warrant": is_warrant},
        )
        return {
            "ok": True,
            "api_key": api_key,
            "key_hash": key_hash,
            "balance_usd": usd_str(deposit_usd),
            "rail": rail,
            "payment_ref": payment_ref,
        }

    def get_key_status(self, api_key: str) -> Optional[dict[str, Any]]:
        key_hash = hashlib.sha256((api_key or "").strip().encode("ascii")).hexdigest()
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM prepaid_accounts WHERE key_hash = ?", (key_hash,)
            ).fetchone()
        if not row:
            return None
        dep = Fraction(int(row["deposited_num"]), int(row["deposited_den"]))
        spent = Fraction(int(row["spent_num"]), int(row["spent_den"]))
        rem = dep - spent
        return {
            "key_hash": key_hash,
            "owner_label": row["owner_label"],
            "status": row["status"],
            "is_warrant": bool(row["is_warrant"]),
            "warrant_bps": int(row["warrant_bps"]),
            "deposited_fraction": dep,
            "spent_fraction": spent,
            "remaining_fraction": rem,
            "remaining_usd": usd_str(rem),
        }

    def charge_usage_and_record_margin(
        self,
        *,
        api_key: str,
        retail_price_usd: Fraction,
        billed_price_usd: Fraction,
        actual_cogs_usd: Fraction,
        route_label: str,
        depin_alloc_bps: int = 2500,
        fleet_alloc_bps: int = 1500,
    ) -> dict[str, Any]:
        """Atomically deduct prepaid balance, pay upstream COGS, and split profit to DePIN + F03 reserves."""
        if billed_price_usd <= 0:
            raise ValueError("billed_price_usd must be positive")
        if actual_cogs_usd < 0:
            raise ValueError("actual_cogs_usd cannot be negative")
        key_hash = hashlib.sha256((api_key or "").strip().encode("ascii")).hexdigest()
        now = utc_now()
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM prepaid_accounts WHERE key_hash = ?", (key_hash,)
            ).fetchone()
            if not row:
                return {"ok": False, "error": "invalid_api_key"}
            if row["status"] != "active":
                return {"ok": False, "error": f"key_not_active:{row['status']}"}
            dep = Fraction(int(row["deposited_num"]), int(row["deposited_den"]))
            spent = Fraction(int(row["spent_num"]), int(row["spent_den"]))
            if dep - spent < billed_price_usd:
                return {
                    "ok": False,
                    "error": "insufficient_prepaid_balance",
                    "remaining_usd": usd_str(dep - spent),
                    "required_usd": usd_str(billed_price_usd),
                }
            new_spent = spent + billed_price_usd
            conn.execute(
                "UPDATE prepaid_accounts SET spent_num = ?, spent_den = ?, updated_at = ? WHERE key_hash = ?",
                (int(new_spent.numerator), int(new_spent.denominator), now, key_hash),
            )
            conn.commit()

        credits_map: dict[str, Fraction] = {}
        debits_map: dict[str, Fraction] = {"prepaid_customer_float": billed_price_usd}
        if actual_cogs_usd > 0:
            if actual_cogs_usd <= billed_price_usd:
                credits_map["upstream_cogs"] = actual_cogs_usd
                profit = billed_price_usd - actual_cogs_usd
            else:
                deficit = actual_cogs_usd - billed_price_usd
                debits_map["gross_profit_vault"] = deficit
                credits_map["upstream_cogs"] = actual_cogs_usd
                profit = Fraction(0, 1)
        else:
            profit = billed_price_usd

        if profit > 0:
            depin_cut = profit * Fraction(depin_alloc_bps, 10000)
            fleet_cut = profit * Fraction(fleet_alloc_bps, 10000)
            vault_cut = profit - depin_cut - fleet_cut
            if depin_cut > 0:
                credits_map["depin_staking_reserve"] = depin_cut
            if fleet_cut > 0:
                credits_map["fleet_f03_subsidy"] = fleet_cut
            if vault_cut > 0:
                credits_map["gross_profit_vault"] = vault_cut

        tx = self.post_balanced(
            tx_id=f"usage:{key_hash[:12]}:{secrets.token_hex(6)}",
            kind="gateway_execution",
            debits=debits_map,
            credits=credits_map,
            memo=route_label,
            metadata={
                "retail_usd": usd_str(retail_price_usd),
                "billed_usd": usd_str(billed_price_usd),
                "cogs_usd": usd_str(actual_cogs_usd),
            },
        )
        margin_pct = (
            float((billed_price_usd - actual_cogs_usd) / billed_price_usd * 100)
            if billed_price_usd > 0
            else 0.0
        )
        return {
            "ok": True,
            "tx_id": tx["tx_id"],
            "entry_hash": tx["entry_hash"],
            "billed_usd": usd_str(billed_price_usd),
            "actual_cogs_usd": usd_str(actual_cogs_usd),
            "gross_margin_pct": round(margin_pct, 2),
            "remaining_usd": usd_str(dep - new_spent),
        }

    def kill_key(self, api_key: str, *, reason: str) -> dict[str, Any]:
        key_hash = hashlib.sha256((api_key or "").strip().encode("ascii")).hexdigest()
        with closing(self._connect()) as conn:
            cur = conn.execute(
                "UPDATE prepaid_accounts SET status = 'killed', kill_reason = ?, updated_at = ? WHERE key_hash = ?",
                (reason, utc_now(), key_hash),
            )
            conn.commit()
        return {"ok": cur.rowcount > 0, "key_hash": key_hash, "status": "killed", "reason": reason}
