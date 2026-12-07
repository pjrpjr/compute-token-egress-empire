"""Engine 4A (S2-10): Lawful Expiring Cloud-Credit Blind Co-Op Pod Scheduler & Canary Verifier."""
from __future__ import annotations

import hashlib
import json
import secrets
from contextlib import closing
from fractions import Fraction
from typing import Any, Dict, List, Mapping, Optional, Sequence
from urllib.parse import quote

from core_cost_crusher.exact_ledger import ExactEmpireLedger, usd_str
from core_cost_crusher.net_guard import canonical_json_bytes, fetch_public_json, sha256_hex, ssrf_validate_url, utc_now

_EXPORT_BLOCKED_TERMS = ("export_controlled_weapon", "itar_restricted", "raw_customer_pii", "stolen_key")


def discover_credit_cohort_targets(*, limit: int = 10, timeout: float = 8.0) -> dict[str, Any]:
    """Query live HackerNews/Launch feeds for funded AI startups likely holding expiring cloud credits."""
    targets: List[Dict[str, Any]] = []
    seen: set[str] = set()
    shas: List[str] = []
    for query in ("Launch HN AI", "AWS credits", "Show HN AI"):
        url = f"https://hn.algolia.com/api/v1/search_by_date?query={quote(query)}&tags=story&hitsPerPage={max(2, min(15, limit))}"
        res = fetch_public_json(url, timeout=timeout)
        if not res["ok"] or not isinstance(res.get("data"), dict):
            continue
        shas.append(str(res.get("raw_sha256") or ""))
        for h in res["data"].get("hits") or []:
            if not isinstance(h, dict):
                continue
            title = str(h.get("title") or "").strip()
            site = str(h.get("url") or "").strip()
            oid = str(h.get("objectID") or "").strip()
            target_url = site or f"https://news.ycombinator.com/item?id={oid}"
            if not title or target_url in seen:
                continue
            seen.add(target_url)
            targets.append(
                {
                    "title": title[:160],
                    "url": target_url,
                    "hn_url": f"https://news.ycombinator.com/item?id={oid}",
                    "author": str(h.get("author") or ""),
                    "created_at": str(h.get("created_at") or ""),
                }
            )
    return {
        "ok": len(targets) > 0,
        "measured_at_utc": utc_now(),
        "count": len(targets[:limit]),
        "targets": targets[:limit],
        "evidence_sha256": sha256_hex("|".join(shas)) if shas else "",
    }


def verify_canary_integrity(
    *,
    expected_canonical_sha256: str,
    observed_payload: Any,
    latency_ms: float,
    max_latency_ms: float = 10000.0,
) -> dict[str, Any]:
    """Defeat S2-10 lemon-market cheap-model substitution with deterministic canary verification."""
    obs_sha = sha256_hex(canonical_json_bytes(observed_payload))
    digest_match = obs_sha == expected_canonical_sha256
    sla_ok = 0.0 <= latency_ms <= max_latency_ms
    passed = bool(digest_match and sla_ok)
    return {
        "ok": passed,
        "digest_match": digest_match,
        "sla_ok": sla_ok,
        "observed_sha256": obs_sha,
        "expected_sha256": expected_canonical_sha256,
        "latency_ms": round(latency_ms, 2),
    }


class BlindCoopPodScheduler:
    """Zero-credential co-hosted compute pod & N-hop non-cash capacity barter engine (S2-10).

    Strictly prohibits storing partner master AWS/GCP/API keys or direct cash resale: partners
    host a stateless blind execution worker in their own cloud account and receive CCU credits
    verified by exact Fraction conservation and canary checks.
    """

    def __init__(self, ledger: ExactEmpireLedger) -> None:
        self.ledger = ledger

    def register_coop_pod(
        self,
        *,
        partner_label: str,
        cloud_vendor: str,
        endpoint_url: str,
        discount_bps: int = 8500,  # 85% off retail -> 1.5折 effective COGS
        credit_cap_usd: Fraction = Fraction(1000, 1),
        allow_private_for_test: bool = False,
    ) -> dict[str, Any]:
        ok, reason = ssrf_validate_url(
            endpoint_url, allow_http=allow_private_for_test, allow_private_for_test=allow_private_for_test
        )
        if not ok:
            return {"ok": False, "error": f"ssrf_rejected:{reason}"}
        if not (1000 <= discount_bps <= 9500):
            return {"ok": False, "error": "discount_bps_out_of_range"}
        if credit_cap_usd <= 0:
            return {"ok": False, "error": "credit_cap_usd_must_be_positive"}

        pod_id = "pod_" + secrets.token_hex(8)
        now = utc_now()
        with closing(self.ledger._connect()) as conn:
            conn.execute(
                """
                INSERT INTO coop_pods(
                    pod_id, partner_label, cloud_vendor, endpoint_url,
                    discount_bps, credit_cap_num, credit_cap_den,
                    used_num, used_den, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1, 'active', ?, ?)
                """,
                (
                    pod_id,
                    partner_label[:64],
                    cloud_vendor[:32],
                    endpoint_url,
                    int(discount_bps),
                    int(credit_cap_usd.numerator),
                    int(credit_cap_usd.denominator),
                    now,
                    now,
                ),
            )
            conn.commit()
        return {
            "ok": True,
            "pod_id": pod_id,
            "partner_label": partner_label,
            "cloud_vendor": cloud_vendor,
            "effective_cogs_pct": round((10000 - discount_bps) / 100.0, 2),
            "credit_cap_usd": usd_str(credit_cap_usd),
        }

    def dispatch_blind_workload(
        self,
        *,
        pod_id: str,
        workload_payload: Mapping[str, Any],
        retail_value_usd: Fraction,
        canary_expected_sha256: Optional[str] = None,
        observed_output: Optional[Any] = None,
        observed_latency_ms: float = 120.0,
    ) -> dict[str, Any]:
        """Screen workload against DLP/ITAR blocks, verify canary if present, and settle CCU."""
        blob = json.dumps(dict(workload_payload), sort_keys=True).lower()
        for bad in _EXPORT_BLOCKED_TERMS:
            if bad in blob:
                return {"ok": False, "error": f"compliance_blocked:{bad}"}
        if retail_value_usd <= 0:
            return {"ok": False, "error": "retail_value_usd_must_be_positive"}

        with closing(self.ledger._connect()) as conn:
            row = conn.execute("SELECT * FROM coop_pods WHERE pod_id = ?", (pod_id,)).fetchone()
            if not row or row["status"] != "active":
                return {"ok": False, "error": "pod_not_active_or_missing"}

            if canary_expected_sha256 is not None:
                c_res = verify_canary_integrity(
                    expected_canonical_sha256=canary_expected_sha256,
                    observed_payload=observed_output,
                    latency_ms=observed_latency_ms,
                )
                if not c_res["ok"]:
                    conn.execute(
                        "UPDATE coop_pods SET canary_fails = canary_fails + 1, status = CASE WHEN canary_fails + 1 >= 3 THEN 'quarantined' ELSE status END, updated_at = ? WHERE pod_id = ?",
                        (utc_now(), pod_id),
                    )
                    conn.commit()
                    return {"ok": False, "error": "canary_verification_failed", "canary": c_res}
                conn.execute(
                    "UPDATE coop_pods SET canary_passes = canary_passes + 1, updated_at = ? WHERE pod_id = ?",
                    (utc_now(), pod_id),
                )

            cap = Fraction(int(row["credit_cap_num"]), int(row["credit_cap_den"]))
            used = Fraction(int(row["used_num"]), int(row["used_den"]))
            effective_cost = retail_value_usd * Fraction(10000 - int(row["discount_bps"]), 10000)
            seigniorage = retail_value_usd - effective_cost
            if used + retail_value_usd > cap:
                return {"ok": False, "error": "pod_credit_cap_exceeded"}
            new_used = used + retail_value_usd
            conn.execute(
                "UPDATE coop_pods SET used_num = ?, used_den = ?, updated_at = ? WHERE pod_id = ?",
                (int(new_used.numerator), int(new_used.denominator), utc_now(), pod_id),
            )
            conn.commit()

        tx = self.ledger.post_balanced(
            tx_id=f"coop:{pod_id}:{secrets.token_hex(5)}",
            kind="coop_blind_execution",
            debits={"coop_pod_credits": retail_value_usd},
            credits={
                "upstream_cogs": effective_cost,
                "fleet_f03_subsidy": seigniorage * Fraction(1, 2),
                "gross_profit_vault": seigniorage - (seigniorage * Fraction(1, 2)),
            },
            memo=f"pod={pod_id} retail={usd_str(retail_value_usd)} effective={usd_str(effective_cost)}",
        )
        return {
            "ok": True,
            "pod_id": pod_id,
            "retail_value_usd": usd_str(retail_value_usd),
            "effective_cogs_usd": usd_str(effective_cost),
            "seigniorage_captured_usd": usd_str(seigniorage),
            "tx_id": tx["tx_id"],
        }

    def solve_nhop_barter_cycle(self, offers: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        """Match directed Coincidence-of-Wants barter cycles across heterogeneous capacity nodes."""
        adj: Dict[str, List[Mapping[str, Any]]] = {}
        for off in offers:
            give = str(off.get("offers_asset") or "").strip().lower()
            want = str(off.get("wants_asset") or "").strip().lower()
            if give and want and give != want:
                adj.setdefault(give, []).append(off)

        cycles: List[List[str]] = []
        for start_asset, first_edges in adj.items():
            for e1 in first_edges:
                a2 = str(e1["wants_asset"]).lower()
                for e2 in adj.get(a2, ()):
                    a3 = str(e2["wants_asset"]).lower()
                    if a3 == start_asset:
                        cycles.append([str(e1["node_id"]), str(e2["node_id"])])
                    else:
                        for e3 in adj.get(a3, ()):
                            if str(e3["wants_asset"]).lower() == start_asset:
                                cycles.append([str(e1["node_id"]), str(e2["node_id"]), str(e3["node_id"])])
        return {"ok": True, "cycles_found": len(cycles), "matched_cycles": cycles[:20]}
