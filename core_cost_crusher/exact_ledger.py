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
    "sandbox_trial_subsidy",
    "prepaid_customer_float",
    "upstream_cogs",
    "gross_profit_vault",
    "depin_staking_reserve",
    "fleet_f03_subsidy",
    "warrant_principal_credits",
    "warrant_royalty_income",
    "whale_contingency_receivables",
    "coop_pod_credits",
    "partner_commission_payable",
    "managed_egress_prepaid_reserve",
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
                CREATE TABLE IF NOT EXISTS x402_minted_txs (
                    tx_hash TEXT PRIMARY KEY,
                    api_key_hash TEXT NOT NULL,
                    owner_label TEXT NOT NULL,
                    amount_num INTEGER NOT NULL,
                    amount_den INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sandbox_issuances (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_ip_hash TEXT NOT NULL,
                    api_key_hash TEXT NOT NULL,
                    issued_at_epoch INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sandbox_ip_time
                    ON sandbox_issuances(client_ip_hash, issued_at_epoch);
                CREATE TABLE IF NOT EXISTS contingency_engagements (
                    engagement_id TEXT PRIMARY KEY,
                    domain TEXT NOT NULL,
                    contact_name TEXT NOT NULL,
                    contact_email TEXT NOT NULL,
                    company_name TEXT NOT NULL,
                    detected_cloud TEXT NOT NULL,
                    contingency_bps INTEGER NOT NULL,
                    monthly_egress_gb INTEGER,
                    monthly_cloud_bill_usd INTEGER,
                    evidence_sha256 TEXT NOT NULL,
                    agreement_sha256 TEXT NOT NULL,
                    signature_hmac TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'signed',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS channel_partners (
                    partner_id TEXT PRIMARY KEY,
                    partner_name TEXT NOT NULL,
                    company_name TEXT NOT NULL,
                    partner_domain TEXT NOT NULL,
                    contact_email TEXT NOT NULL,
                    partner_type TEXT NOT NULL,
                    rev_share_bps INTEGER NOT NULL DEFAULT 1500,
                    payout_rail TEXT NOT NULL DEFAULT 'base_usdc',
                    payout_address TEXT NOT NULL DEFAULT '',
                    managed_client_count INTEGER NOT NULL DEFAULT 1,
                    agreement_sha256 TEXT NOT NULL,
                    signature_hmac TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'signed_active',
                    referred_deals_count INTEGER NOT NULL DEFAULT 0,
                    referred_volume_num INTEGER NOT NULL DEFAULT 0,
                    referred_volume_den INTEGER NOT NULL DEFAULT 1,
                    commission_accrued_num INTEGER NOT NULL DEFAULT 0,
                    commission_accrued_den INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS managed_egress_contracts (
                    contract_id TEXT PRIMARY KEY,
                    domain TEXT NOT NULL,
                    company_name TEXT NOT NULL,
                    contact_name TEXT NOT NULL,
                    contact_email TEXT NOT NULL,
                    tier_id TEXT NOT NULL,
                    billing_cycle TEXT NOT NULL,
                    monthly_egress_gb INTEGER NOT NULL,
                    storage_gb INTEGER NOT NULL,
                    committed_usd_num INTEGER NOT NULL,
                    committed_usd_den INTEGER NOT NULL,
                    hard_spend_cap_usd INTEGER NOT NULL,
                    partner_id TEXT NOT NULL DEFAULT '',
                    partner_rev_share_bps INTEGER NOT NULL DEFAULT 0,
                    payment_rail TEXT NOT NULL DEFAULT 'base_usdc_x402',
                    tx_hash TEXT NOT NULL DEFAULT '',
                    agreement_sha256 TEXT NOT NULL,
                    signature_hmac TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'signed_pending_settlement',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_egress_partner ON managed_egress_contracts(partner_id);
                CREATE TABLE IF NOT EXISTS funnel_hits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    route_group TEXT NOT NULL,
                    path_sample TEXT NOT NULL,
                    ref_partner TEXT NOT NULL DEFAULT '',
                    ua_class TEXT NOT NULL DEFAULT 'browser',
                    hit_epoch INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_funnel_hits_time ON funnel_hits(hit_epoch, route_group);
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
        key_prefix: Optional[str] = None,
        debit_account: Optional[str] = None,
    ) -> dict[str, Any]:
        """Mint a prepaid gateway key backed by an exact Fraction deposit entry."""
        if deposit_usd <= 0:
            raise ValueError("deposit_usd must be positive")
        prefix = key_prefix if key_prefix is not None else ("sk-empire-warrant-" if is_warrant else "sk-empire-")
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
        debit_acct = debit_account or ("warrant_principal_credits" if is_warrant else "external_cash_in")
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

    def is_x402_tx_redeemed(self, tx_hash: str) -> bool:
        norm = (tx_hash or "").strip().lower()
        if not norm:
            return False
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT tx_hash FROM x402_minted_txs WHERE tx_hash = ?", (norm,)
            ).fetchone()
        return row is not None

    def mint_x402_key_once(
        self,
        *,
        tx_hash: str,
        owner_label: str,
        deposit_usd: Fraction,
        key_prefix: str = "emp_live_",
    ) -> dict[str, Any]:
        """Atomically redeem a verified Base USDC tx_hash ONCE (replay-proof via UNIQUE PRIMARY KEY)."""
        norm_tx = (tx_hash or "").strip().lower()
        if not norm_tx:
            return {"ok": False, "error": "missing_tx_hash"}
        if deposit_usd <= 0:
            return {"ok": False, "error": "deposit_usd_must_be_positive"}
        api_key = key_prefix + secrets.token_hex(18)
        key_hash = hashlib.sha256(api_key.encode("ascii")).hexdigest()
        now = utc_now()
        try:
            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT INTO x402_minted_txs(tx_hash, api_key_hash, owner_label, amount_num, amount_den, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (norm_tx, key_hash, owner_label, int(deposit_usd.numerator), int(deposit_usd.denominator), now),
                )
                conn.execute(
                    """
                    INSERT INTO prepaid_accounts(
                        api_key, key_hash, owner_label, rail, payment_ref,
                        deposited_num, deposited_den, spent_num, spent_den,
                        status, is_warrant, warrant_bps, created_at, updated_at
                    ) VALUES (?, ?, ?, 'usdc_base_x402', ?, ?, ?, 0, 1, 'active', 0, 0, ?, ?)
                    """,
                    (
                        api_key,
                        key_hash,
                        owner_label,
                        norm_tx,
                        int(deposit_usd.numerator),
                        int(deposit_usd.denominator),
                        now,
                        now,
                    ),
                )
                conn.commit()
        except sqlite3.IntegrityError:
            return {"ok": False, "error": "x402_tx_hash_already_redeemed", "tx_hash": norm_tx}
        self.post_balanced(
            tx_id=f"x402:{norm_tx[:24]}",
            kind="x402_usdc_mint",
            debits={"external_cash_in": deposit_usd},
            credits={"prepaid_customer_float": deposit_usd},
            memo=f"usdc_base_x402:{norm_tx}",
            metadata={"owner_label": owner_label, "tx_hash": norm_tx},
        )
        return {
            "ok": True,
            "api_key": api_key,
            "key_hash": key_hash,
            "balance_usd": usd_str(deposit_usd),
            "rail": "usdc_base_x402",
            "payment_ref": norm_tx,
            "tx_hash": norm_tx,
        }

    def issue_sandbox_trial_key(
        self,
        *,
        client_ip: str,
        owner_label: str = "sandbox_trial",
        deposit_usd: Fraction = Fraction(25, 100),
        max_per_ip_24h: int = 5,
        now_epoch: Optional[int] = None,
    ) -> dict[str, Any]:
        """Issue an IP-rate-limited $0.25 capped emp_trial_* sandbox key."""
        import time as _time

        epoch = int(now_epoch if now_epoch is not None else _time.time())
        window_start = epoch - 86400
        ip_norm = (client_ip or "unknown").strip().lower()
        ip_hash = hmac.new(self._hmac_key, ip_norm.encode("utf-8"), hashlib.sha256).hexdigest()
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM sandbox_issuances WHERE client_ip_hash = ? AND issued_at_epoch >= ?",
                (ip_hash, window_start),
            ).fetchone()
            recent_cnt = int(row["cnt"]) if row else 0
            if recent_cnt >= max(1, int(max_per_ip_24h)):
                return {
                    "ok": False,
                    "error": "sandbox_rate_limit_exceeded",
                    "limit_per_24h": int(max_per_ip_24h),
                    "used_in_window": recent_cnt,
                }
        minted = self.issue_prepaid_key(
            owner_label=owner_label,
            deposit_usd=deposit_usd,
            rail="sandbox_trial",
            payment_ref=f"sandbox:{ip_hash[:12]}:{epoch}",
            key_prefix="emp_trial_",
            debit_account="sandbox_trial_subsidy",
        )
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO sandbox_issuances(client_ip_hash, api_key_hash, issued_at_epoch, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (ip_hash, minted["key_hash"], epoch, utc_now()),
            )
            conn.commit()
        minted["remaining_issuances_24h"] = max(0, int(max_per_ip_24h) - (recent_cnt + 1))
        return minted

    def record_contingency_engagement(
        self,
        *,
        domain: str,
        contact_name: str,
        contact_email: str,
        company_name: str,
        detected_cloud: str,
        contingency_bps: int = 4000,
        monthly_egress_gb: Optional[int] = None,
        monthly_cloud_bill_usd: Optional[int] = None,
        evidence_sha256: str = "",
    ) -> dict[str, Any]:
        """Persist a signed SHA-256 zero-upfront contingency engagement in SQLite WAL."""
        engagement_id = "eng_" + secrets.token_hex(10)
        now = utc_now()
        agreement_doc = {
            "engagement_id": engagement_id,
            "domain": domain,
            "contact_name": contact_name,
            "contact_email": contact_email,
            "company_name": company_name,
            "detected_cloud": detected_cloud,
            "contingency_bps": int(contingency_bps),
            "upfront_fee_usd": 0,
            "monthly_egress_gb": monthly_egress_gb,
            "monthly_cloud_bill_usd": monthly_cloud_bill_usd,
            "evidence_sha256": evidence_sha256,
            "signed_at_utc": now,
        }
        agreement_sha = hashlib.sha256(canonical_json_bytes(agreement_doc)).hexdigest()
        sig_hmac = hmac.new(self._hmac_key, agreement_sha.encode("ascii"), hashlib.sha256).hexdigest()
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO contingency_engagements(
                    engagement_id, domain, contact_name, contact_email, company_name,
                    detected_cloud, contingency_bps, monthly_egress_gb, monthly_cloud_bill_usd,
                    evidence_sha256, agreement_sha256, signature_hmac, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'signed', ?)
                """,
                (
                    engagement_id,
                    domain,
                    contact_name,
                    contact_email,
                    company_name,
                    detected_cloud,
                    int(contingency_bps),
                    monthly_egress_gb,
                    monthly_cloud_bill_usd,
                    evidence_sha256,
                    agreement_sha,
                    sig_hmac,
                    now,
                ),
            )
            conn.commit()
        return {
            "ok": True,
            "engagement_id": engagement_id,
            "domain": domain,
            "company_name": company_name,
            "detected_cloud": detected_cloud,
            "upfront_fee_usd": 0,
            "contingency_bps": int(contingency_bps),
            "contingency_fee_pct": round(int(contingency_bps) / 100.0, 2),
            "evidence_sha256": evidence_sha256,
            "agreement_sha256": agreement_sha,
            "signature_hmac": sig_hmac,
            "status": "signed",
            "signed_at_utc": now,
        }

    def get_contingency_engagement(self, engagement_id: str) -> Optional[dict[str, Any]]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM contingency_engagements WHERE engagement_id = ?",
                ((engagement_id or "").strip(),),
            ).fetchone()
        return dict(row) if row else None

    def register_channel_partner(
        self,
        *,
        partner_name: str,
        company_name: str,
        partner_domain: str,
        contact_email: str,
        partner_type: str = "aws_msp",
        rev_share_bps: int = 1500,
        payout_rail: str = "base_usdc",
        payout_address: str = "",
        managed_client_count: int = 10,
    ) -> dict[str, Any]:
        """Persist a SHA-256 + HMAC signed 1-to-1,000 channel partner lifetime revenue-share agreement."""
        slug_raw = "".join(ch for ch in (company_name or partner_domain or "partner").lower() if ch.isalnum())[:12] or "partner"
        partner_id = f"emp_part_{slug_raw}_{secrets.token_hex(4)}"
        now = utc_now()
        agreement_doc = {
            "agreement_type": "option1_channel_partner_lifetime_rev_share",
            "partner_id": partner_id,
            "partner_name": partner_name,
            "company_name": company_name,
            "partner_domain": partner_domain,
            "contact_email": contact_email,
            "partner_type": partner_type,
            "rev_share_bps": int(rev_share_bps),
            "payout_rail": payout_rail,
            "payout_address": payout_address,
            "managed_client_count": int(managed_client_count),
            "covered_products": [
                "managed_zero_egress_tollbooth_30pct_aws",
                "contingency_egress_migration_and_sla_recovery",
                "prepaid_50pct_off_llm_gateway",
                "compute_warrant_and_blind_pod_coop",
            ],
            "signed_at_utc": now,
        }
        agreement_sha = hashlib.sha256(canonical_json_bytes(agreement_doc)).hexdigest()
        sig_hmac = hmac.new(self._hmac_key, agreement_sha.encode("ascii"), hashlib.sha256).hexdigest()
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO channel_partners(
                    partner_id, partner_name, company_name, partner_domain, contact_email,
                    partner_type, rev_share_bps, payout_rail, payout_address, managed_client_count,
                    agreement_sha256, signature_hmac, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'signed_active', ?, ?)
                """,
                (
                    partner_id,
                    partner_name,
                    company_name,
                    partner_domain,
                    contact_email,
                    partner_type,
                    int(rev_share_bps),
                    payout_rail,
                    payout_address,
                    int(managed_client_count),
                    agreement_sha,
                    sig_hmac,
                    now,
                    now,
                ),
            )
            conn.commit()
        return {
            "ok": True,
            "partner_id": partner_id,
            "partner_name": partner_name,
            "company_name": company_name,
            "partner_domain": partner_domain,
            "partner_type": partner_type,
            "rev_share_bps": int(rev_share_bps),
            "rev_share_pct": round(int(rev_share_bps) / 100.0, 2),
            "payout_rail": payout_rail,
            "managed_client_count": int(managed_client_count),
            "agreement_sha256": agreement_sha,
            "signature_hmac": sig_hmac,
            "status": "signed_active",
            "signed_at_utc": now,
        }

    def get_channel_partner(self, partner_id: str) -> Optional[dict[str, Any]]:
        pid = (partner_id or "").strip()
        if not pid:
            return None
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM channel_partners WHERE partner_id = ?", (pid,)).fetchone()
        if not row:
            return None
        vol = Fraction(int(row["referred_volume_num"]), int(row["referred_volume_den"]))
        comm = Fraction(int(row["commission_accrued_num"]), int(row["commission_accrued_den"]))
        return {
            "partner_id": row["partner_id"],
            "partner_name": row["partner_name"],
            "company_name": row["company_name"],
            "partner_domain": row["partner_domain"],
            "partner_type": row["partner_type"],
            "rev_share_bps": int(row["rev_share_bps"]),
            "rev_share_pct": round(int(row["rev_share_bps"]) / 100.0, 2),
            "payout_rail": row["payout_rail"],
            "managed_client_count": int(row["managed_client_count"]),
            "referred_deals_count": int(row["referred_deals_count"]),
            "referred_volume_usd": usd_str(vol),
            "commission_accrued_usd": usd_str(comm),
            "agreement_sha256": row["agreement_sha256"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def record_managed_egress_contract(
        self,
        *,
        domain: str,
        company_name: str,
        contact_name: str,
        contact_email: str,
        tier_id: str,
        billing_cycle: str,
        monthly_egress_gb: int,
        storage_gb: int,
        committed_usd: Fraction,
        hard_spend_cap_usd: int,
        partner_id: str = "",
        payment_rail: str = "base_usdc_x402",
        tx_hash: str = "",
    ) -> dict[str, Any]:
        """Persist signed 30%-of-AWS managed zero-egress package or spend-capped commitment with optional partner attribution."""
        contract_id = "egm_" + secrets.token_hex(8)
        now = utc_now()
        clean_pid = (partner_id or "").strip()
        partner_bps = 0
        if clean_pid:
            p_info = self.get_channel_partner(clean_pid)
            if p_info and p_info.get("status") == "signed_active":
                partner_bps = int(p_info["rev_share_bps"])
            else:
                clean_pid = ""
        est_partner_comm = (
            committed_usd * Fraction(partner_bps, 10000) if partner_bps > 0 and committed_usd > 0 else Fraction(0, 1)
        )
        agreement_doc = {
            "agreement_type": "managed_zero_egress_tollbooth_30pct_aws",
            "contract_id": contract_id,
            "domain": domain,
            "company_name": company_name,
            "contact_name": contact_name,
            "contact_email": contact_email,
            "tier_id": tier_id,
            "billing_cycle": billing_cycle,
            "monthly_egress_gb": int(monthly_egress_gb),
            "storage_gb": int(storage_gb),
            "committed_usd": usd_str(committed_usd),
            "hard_spend_cap_usd": int(hard_spend_cap_usd),
            "partner_id": clean_pid,
            "partner_rev_share_bps": partner_bps,
            "payment_rail": payment_rail,
            "signed_at_utc": now,
        }
        agreement_sha = hashlib.sha256(canonical_json_bytes(agreement_doc)).hexdigest()
        sig_hmac = hmac.new(self._hmac_key, agreement_sha.encode("ascii"), hashlib.sha256).hexdigest()
        status = "settled_active" if tx_hash else "signed_pending_settlement"
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO managed_egress_contracts(
                    contract_id, domain, company_name, contact_name, contact_email,
                    tier_id, billing_cycle, monthly_egress_gb, storage_gb,
                    committed_usd_num, committed_usd_den, hard_spend_cap_usd,
                    partner_id, partner_rev_share_bps, payment_rail, tx_hash,
                    agreement_sha256, signature_hmac, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    contract_id,
                    domain,
                    company_name,
                    contact_name,
                    contact_email,
                    tier_id,
                    billing_cycle,
                    int(monthly_egress_gb),
                    int(storage_gb),
                    int(committed_usd.numerator),
                    int(committed_usd.denominator),
                    int(hard_spend_cap_usd),
                    clean_pid,
                    partner_bps,
                    payment_rail,
                    tx_hash,
                    agreement_sha,
                    sig_hmac,
                    status,
                    now,
                    now,
                ),
            )
            if clean_pid:
                conn.execute(
                    "UPDATE channel_partners SET referred_deals_count = referred_deals_count + 1, updated_at = ? WHERE partner_id = ?",
                    (now, clean_pid),
                )
            conn.commit()
        return {
            "ok": True,
            "contract_id": contract_id,
            "domain": domain,
            "company_name": company_name,
            "tier_id": tier_id,
            "billing_cycle": billing_cycle,
            "monthly_egress_gb": int(monthly_egress_gb),
            "storage_gb": int(storage_gb),
            "committed_usd": usd_str(committed_usd),
            "hard_spend_cap_usd": int(hard_spend_cap_usd),
            "partner_id": clean_pid or None,
            "partner_rev_share_bps": partner_bps,
            "estimated_partner_commission_usd": usd_str(est_partner_comm),
            "payment_rail": payment_rail,
            "agreement_sha256": agreement_sha,
            "signature_hmac": sig_hmac,
            "status": status,
            "signed_at_utc": now,
        }

    def accrue_partner_commission(
        self, *, partner_id: str, gross_settled_usd: Fraction, tx_ref: str
    ) -> dict[str, Any]:
        """Book exact-Fraction partner commission when a referred client settles cash (zero float drift)."""
        pid = (partner_id or "").strip()
        if not pid or gross_settled_usd <= 0:
            return {"ok": False, "error": "invalid_partner_or_amount"}
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM channel_partners WHERE partner_id = ?", (pid,)).fetchone()
            if not row or row["status"] != "signed_active":
                return {"ok": False, "error": "unknown_or_inactive_partner"}
            bps = int(row["rev_share_bps"])
            comm = gross_settled_usd * Fraction(bps, 10000)
            new_vol = Fraction(int(row["referred_volume_num"]), int(row["referred_volume_den"])) + gross_settled_usd
            new_comm = Fraction(int(row["commission_accrued_num"]), int(row["commission_accrued_den"])) + comm
            now = utc_now()
            conn.execute(
                """
                UPDATE channel_partners
                SET referred_volume_num = ?, referred_volume_den = ?,
                    commission_accrued_num = ?, commission_accrued_den = ?,
                    updated_at = ?
                WHERE partner_id = ?
                """,
                (
                    int(new_vol.numerator),
                    int(new_vol.denominator),
                    int(new_comm.numerator),
                    int(new_comm.denominator),
                    now,
                    pid,
                ),
            )
            conn.commit()
        tx = self.post_balanced(
            tx_id=f"partner_comm:{pid}:{hashlib.sha256(tx_ref.encode('utf-8')).hexdigest()[:12]}",
            kind="partner_commission_accrual",
            debits={"gross_profit_vault": comm},
            credits={"partner_commission_payable": comm},
            memo=f"partner={pid} bps={bps} ref={tx_ref}",
            metadata={"partner_id": pid, "gross_settled_usd": usd_str(gross_settled_usd), "bps": bps},
        )
        return {
            "ok": True,
            "partner_id": pid,
            "rev_share_bps": bps,
            "commission_usd": usd_str(comm),
            "total_commission_accrued_usd": usd_str(new_comm),
            "ledger_tx_id": tx["tx_id"],
        }

    def record_funnel_hit(
        self, *, route_group: str, path_sample: str, ref_partner: str = "", ua_class: str = "browser"
    ) -> None:
        import time as _time

        try:
            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT INTO funnel_hits(route_group, path_sample, ref_partner, ua_class, hit_epoch, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (route_group[:48], path_sample[:120], ref_partner[:64], ua_class[:24], int(_time.time()), utc_now()),
                )
                conn.commit()
        except sqlite3.Error:
            return

    def funnel_hits_summary_24h(self) -> dict[str, Any]:
        import time as _time

        cutoff = int(_time.time()) - 86400
        by_route: dict[str, int] = {}
        total = 0
        try:
            with closing(self._connect()) as conn:
                for row in conn.execute(
                    "SELECT route_group, COUNT(*) AS c FROM funnel_hits WHERE hit_epoch >= ? GROUP BY route_group",
                    (cutoff,),
                ):
                    by_route[str(row["route_group"])] = int(row["c"])
                    total += int(row["c"])
                recent = [
                    {"route": r["route_group"], "path": r["path_sample"], "ref": r["ref_partner"], "ua": r["ua_class"], "at": r["created_at"]}
                    for r in conn.execute(
                        "SELECT route_group, path_sample, ref_partner, ua_class, created_at FROM funnel_hits ORDER BY id DESC LIMIT 10"
                    )
                ]
        except sqlite3.Error:
            recent = []
        return {"hits_24h_total": total, "by_route": by_route, "recent": recent}

    def channel_telemetry_counts(self) -> dict[str, int]:
        with closing(self._connect()) as conn:
            p_cnt = int(conn.execute("SELECT COUNT(*) AS c FROM channel_partners").fetchone()["c"])
            e_cnt = int(conn.execute("SELECT COUNT(*) AS c FROM managed_egress_contracts").fetchone()["c"])
            c_cnt = int(conn.execute("SELECT COUNT(*) AS c FROM contingency_engagements").fetchone()["c"])
        return {
            "channel_partners_signed": p_cnt,
            "managed_egress_contracts": e_cnt,
            "contingency_engagements": c_cnt,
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
