"""Engine 4A (S2-10): Live SEC Form D / HN / GitHub Cloud-Credit Cohort Discovery, Blind Co-Op Pod Scheduler & Canary Verifier."""
from __future__ import annotations

import datetime as dt
import json
import re
import secrets
import xml.etree.ElementTree as ET
from contextlib import closing
from fractions import Fraction
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote

from core_cost_crusher.exact_ledger import ExactEmpireLedger, usd_str
from core_cost_crusher.net_guard import (
    canonical_json_bytes,
    fetch_public_bytes,
    fetch_public_json,
    sha256_hex,
    ssrf_validate_url,
    utc_now,
)

_SEC_HEADERS = {
    "User-Agent": "ComputeEgressEmpireResearch/1.0 (research@fastmesh.dev)",
    "Accept": "application/json",
}
_GITHUB_HEADERS = {
    "User-Agent": "compute-empire/1.0",
    "Accept": "application/vnd.github+json",
}

_EXPORT_BLOCKED_TERMS = (
    "export_controlled_weapon",
    "itar_restricted",
    "itar",
    "ofac",
    "sanctioned",
    "bioweapon",
    "missile_guidance",
    "exploit_0day",
    "raw_customer_pii",
    "stolen_key",
    "resell_aws_root_key",
    "aws_secret_access_key",
    "master_root_key",
)

_CREDENTIAL_LEAK_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"aws_secret_access_key", re.I),
    re.compile(r"service_account_private_key", re.I),
)

_SANCTIONED_JURISDICTIONS = frozenset({"KP", "IR", "SY", "CU", "RU", "BY"})

_SEC_EXCLUDED_INDUSTRIES = frozenset(
    {
        "pooled investment fund",
        "banking and financial services",
        "real estate",
        "reits and finance",
        "residential",
        "commercial",
        "construction",
        "oil and gas",
    }
)
_SEC_EXCLUDED_NAME_RE = re.compile(
    r"(?:\bL\.?P\.?\b|\bFund\b|\bPartners\b|\bCapital\b|\bVentures\b|\bHoldings\b|\bTrust\b|\bREIT\b|\bOffshore\b|\bFeeder\b)",
    re.I,
)


def screen_compliance_and_zero_credentials(
    payload: Any,
    *,
    jurisdiction_code: str = "",
) -> Tuple[bool, str]:
    """Fail-closed ITAR/OFAC export-control & zero-master-credential scanner."""
    jur = (jurisdiction_code or "").strip().upper()
    if jur and jur in _SANCTIONED_JURISDICTIONS:
        return False, f"ofac_sanctioned_jurisdiction:{jur}"

    if isinstance(payload, (dict, list, tuple)):
        raw_str = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    else:
        raw_str = str(payload or "")
    lower = raw_str.lower()

    for rx in _CREDENTIAL_LEAK_PATTERNS:
        if rx.search(raw_str):
            return False, "zero_master_credentials_violation"

    for term in _EXPORT_BLOCKED_TERMS:
        if term in lower:
            return False, f"compliance_blocked:{term}"

    return True, "ok"


def _parse_optional_int(text: Optional[str]) -> Optional[int]:
    if not text:
        return None
    clean = text.strip().replace(",", "")
    if not clean or clean.lower() == "indefinite":
        return None
    try:
        return int(clean)
    except ValueError:
        try:
            return int(float(clean))
        except ValueError:
            return None


def parse_sec_form_d_xml(
    xml_bytes: bytes | str,
    *,
    cik: str,
    adsh: str,
    file_date: str,
    sec_filing_url: str,
) -> Optional[Dict[str, Any]]:
    """Parse real operating-company fields from an SEC EDGAR Form D primary_doc.xml (strict TG-032)."""
    raw_bytes = xml_bytes.encode("utf-8") if isinstance(xml_bytes, str) else xml_bytes
    xml_sha = sha256_hex(raw_bytes)
    try:
        root = ET.fromstring(raw_bytes.decode("utf-8", errors="replace"))
    except ET.ParseError:
        return None

    entity_name = (root.findtext("primaryIssuer/entityName") or "").strip()
    if not entity_name:
        return None
    industry = (root.findtext("offeringData/industryGroup/industryGroupType") or "").strip()
    entity_type = (root.findtext("primaryIssuer/entityType") or "").strip()

    if industry.lower() in _SEC_EXCLUDED_INDUSTRIES or _SEC_EXCLUDED_NAME_RE.search(entity_name):
        return None
    if entity_type and entity_type.lower() in ("limited partnership", "business trust"):
        return None

    inc_year = _parse_optional_int(root.findtext("primaryIssuer/yearOfInc/value"))
    within_5y_raw = (root.findtext("primaryIssuer/yearOfInc/withinFiveYears") or "").strip().lower()
    within_five_years: Optional[bool] = (
        True if within_5y_raw == "true" else (False if within_5y_raw == "false" else None)
    )
    city = (root.findtext("primaryIssuer/issuerAddress/city") or "").strip()
    state = (root.findtext("primaryIssuer/issuerAddress/stateOrCountry") or "").strip()
    jurisdiction = (root.findtext("primaryIssuer/jurisdictionOfInc") or "").strip()
    first_sale = (root.findtext("offeringData/typeOfFiling/dateOfFirstSale/value") or "").strip() or None

    total_offering_usd = _parse_optional_int(
        root.findtext("offeringData/offeringSalesAmounts/totalOfferingAmount")
    )
    total_sold_usd = _parse_optional_int(
        root.findtext("offeringData/offeringSalesAmounts/totalAmountSold")
    )
    total_remaining_usd = _parse_optional_int(
        root.findtext("offeringData/offeringSalesAmounts/totalRemaining")
    )
    investors_count = _parse_optional_int(
        root.findtext("offeringData/investors/totalNumberAlreadyInvested")
    )

    executives: List[str] = []
    for rp in root.findall("relatedPersonsList/relatedPersonInfo")[:4]:
        fn = (rp.findtext("relatedPersonName/firstName") or "").strip()
        ln = (rp.findtext("relatedPersonName/lastName") or "").strip()
        full = f"{fn} {ln}".strip()
        if full and full not in executives:
            executives.append(full)

    programs = [
        "AWS Activate ($100k-$300k class)",
        "Google Cloud for Startups ($200k-$350k class)",
        "Microsoft for Startups Founders Hub ($150k class)",
    ]

    return {
        "source": "sec_edgar_form_d",
        "cik": str(cik).zfill(10),
        "adsh": adsh,
        "entity_name": entity_name,
        "title": f"{entity_name} (Form D {file_date})",
        "entity_type": entity_type or None,
        "industry_group": industry or None,
        "incorporated_year": inc_year,
        "within_five_years": within_five_years,
        "location": f"{city}, {state}".strip(", "),
        "jurisdiction_of_inc": jurisdiction or None,
        "file_date": file_date,
        "date_of_first_sale": first_sale,
        "total_offering_amount_usd": total_offering_usd,
        "total_amount_sold_usd": total_sold_usd,
        "total_remaining_usd": total_remaining_usd,
        "investors_count": investors_count,
        "executives": executives,
        "url": sec_filing_url,
        "xml_sha256": xml_sha,
        "eligible_credit_programs": programs,
    }


def fetch_sec_form_d_cohorts(
    *,
    limit: int = 12,
    timeout: float = 8.0,
    start_date: str = "2025-10-01",
    end_date: Optional[str] = None,
    max_xml_fetches: int = 18,
) -> dict[str, Any]:
    """Query live SEC EDGAR EFTS Form D + primary_doc.xml for funded operating AI/Cloud startups."""
    end_dt = end_date or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    cohorts: List[Dict[str, Any]] = []
    seen_ciks: set[str] = set()
    shas: List[str] = []
    xml_fetches = 0
    queries = (
        '"Other Technology" "AI"',
        '"Other Technology" "Cloud"',
        '"Other Technology" "Compute"',
    )

    for q in queries:
        if len(cohorts) >= limit or xml_fetches >= max_xml_fetches:
            break
        url = (
            f"https://efts.sec.gov/LATEST/search-index?q={quote(q)}"
            f"&forms=D&dateRange=custom&startdt={quote(start_date)}&enddt={quote(end_dt)}&from=0&size=25"
        )
        try:
            res = fetch_public_json(url, headers=_SEC_HEADERS, timeout=timeout)
        except Exception:
            continue
        if not res.get("ok") or not isinstance(res.get("data"), dict):
            continue
        shas.append(str(res.get("raw_sha256") or ""))
        hits = ((res["data"].get("hits") or {}).get("hits")) or []
        for h in hits:
            if len(cohorts) >= limit or xml_fetches >= max_xml_fetches:
                break
            src = h.get("_source") if isinstance(h, dict) else None
            if not isinstance(src, dict):
                continue
            ciks = src.get("ciks") or []
            adsh = str(src.get("adsh") or "").strip()
            file_date = str(src.get("file_date") or "").strip()
            display_names = src.get("display_names") or []
            if not ciks or not adsh:
                continue
            cik_norm = str(ciks[0]).zfill(10)
            if cik_norm in seen_ciks:
                continue
            if display_names and _SEC_EXCLUDED_NAME_RE.search(str(display_names[0])):
                continue
            seen_ciks.add(cik_norm)
            cik_int = str(int(cik_norm))
            adsh_nodash = adsh.replace("-", "")
            xml_url = f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{adsh_nodash}/primary_doc.xml"
            xml_fetches += 1
            try:
                status, _, raw_xml, _ = fetch_public_bytes(
                    xml_url,
                    headers={"User-Agent": _SEC_HEADERS["User-Agent"]},
                    timeout=timeout,
                    max_bytes=512 * 1024,
                )
            except Exception:
                continue
            if status != 200 or not raw_xml:
                continue
            rec = parse_sec_form_d_xml(
                raw_xml,
                cik=cik_norm,
                adsh=adsh,
                file_date=file_date,
                sec_filing_url=xml_url,
            )
            if rec is not None:
                cohorts.append(rec)

    return {
        "ok": len(cohorts) > 0,
        "source": "sec_edgar_form_d",
        "measured_at_utc": utc_now(),
        "count": len(cohorts),
        "xml_fetches_attempted": xml_fetches,
        "cohorts": cohorts,
        "evidence_sha256": sha256_hex("|".join(shas)) if shas else "",
    }


def fetch_hn_credit_cohorts(*, limit: int = 10, timeout: float = 8.0) -> dict[str, Any]:
    """Query live HackerNews Algolia feeds for YC Launch HN / AI startups & expiring cloud-credit threads."""
    targets: List[Dict[str, Any]] = []
    seen: set[str] = set()
    shas: List[str] = []
    for query in ("Launch HN AI", "AWS credits", "GCP credits", "Show HN AI"):
        if len(targets) >= limit:
            break
        url = (
            f"https://hn.algolia.com/api/v1/search_by_date?query={quote(query)}"
            f"&tags=story&hitsPerPage={max(2, min(15, limit))}"
        )
        try:
            res = fetch_public_json(url, timeout=timeout)
        except Exception:
            continue
        if not res.get("ok") or not isinstance(res.get("data"), dict):
            continue
        shas.append(str(res.get("raw_sha256") or ""))
        for h in res["data"].get("hits") or []:
            if len(targets) >= limit:
                break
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
                    "source": "hn_algolia",
                    "query": query,
                    "title": title[:160],
                    "url": target_url,
                    "hn_url": f"https://news.ycombinator.com/item?id={oid}",
                    "author": str(h.get("author") or ""),
                    "points": _parse_optional_int(str(h.get("points"))) if h.get("points") is not None else None,
                    "num_comments": (
                        _parse_optional_int(str(h.get("num_comments")))
                        if h.get("num_comments") is not None
                        else None
                    ),
                    "created_at": str(h.get("created_at") or ""),
                }
            )
    return {
        "ok": len(targets) > 0,
        "source": "hn_algolia",
        "measured_at_utc": utc_now(),
        "count": len(targets),
        "cohorts": targets,
        "evidence_sha256": sha256_hex("|".join(shas)) if shas else "",
    }


def fetch_github_startup_cohorts(*, limit: int = 8, timeout: float = 8.0) -> dict[str, Any]:
    """Query live GitHub Search API for active AI/LLM startup org repositories with public product homepages."""
    cohorts: List[Dict[str, Any]] = []
    seen_orgs: set[str] = set()
    shas: List[str] = []
    queries = (
        "topic:llm stars:>200 fork:false",
        "topic:ai-agents stars:>200 fork:false",
    )
    for q in queries:
        if len(cohorts) >= limit:
            break
        url = (
            f"https://api.github.com/search/repositories?q={quote(q)}"
            f"&sort=updated&order=desc&per_page={max(5, min(20, limit * 2))}"
        )
        try:
            res = fetch_public_json(url, headers=_GITHUB_HEADERS, timeout=timeout)
        except Exception:
            continue
        if not res.get("ok") or not isinstance(res.get("data"), dict):
            continue
        shas.append(str(res.get("raw_sha256") or ""))
        for item in res["data"].get("items") or []:
            if len(cohorts) >= limit:
                break
            if not isinstance(item, dict):
                continue
            owner = item.get("owner") or {}
            org_login = str(owner.get("login") or "").strip()
            owner_type = str(owner.get("type") or "")
            homepage = str(item.get("homepage") or "").strip()
            repo_url = str(item.get("html_url") or "").strip()
            if not org_login or org_login.lower() in seen_orgs:
                continue
            if owner_type != "Organization" and not homepage.startswith("https://"):
                continue
            seen_orgs.add(org_login.lower())
            cohorts.append(
                {
                    "source": "github_search",
                    "entity_name": org_login,
                    "title": str(item.get("full_name") or org_login),
                    "owner_type": owner_type,
                    "url": homepage if homepage.startswith("http") else repo_url,
                    "repo_url": repo_url,
                    "description": str(item.get("description") or "")[:200],
                    "stars": _parse_optional_int(str(item.get("stargazers_count"))),
                    "forks": _parse_optional_int(str(item.get("forks_count"))),
                    "language": item.get("language"),
                    "pushed_at": str(item.get("pushed_at") or ""),
                }
            )
    return {
        "ok": len(cohorts) > 0,
        "source": "github_search",
        "measured_at_utc": utc_now(),
        "count": len(cohorts),
        "cohorts": cohorts,
        "evidence_sha256": sha256_hex("|".join(shas)) if shas else "",
    }


def discover_credit_cohort_targets(
    *,
    limit: int = 15,
    timeout: float = 8.0,
    include_sec_form_d: bool = True,
    include_hn: bool = True,
    include_github: bool = True,
    max_sec_xml_fetches: Optional[int] = None,
) -> dict[str, Any]:
    """Discover real funded startup cohorts via live SEC EDGAR Form D + HN Algolia + GitHub (strict TG-032)."""
    sec_lim = max(3, min(limit, 15))
    hn_lim = max(3, min(limit, 10))
    gh_lim = max(3, min(limit, 8))
    xml_cap = max_sec_xml_fetches if max_sec_xml_fetches is not None else min(sec_lim + 6, 22)

    sec_res = (
        fetch_sec_form_d_cohorts(limit=sec_lim, timeout=timeout, max_xml_fetches=xml_cap)
        if include_sec_form_d
        else {"ok": False, "count": 0, "cohorts": [], "evidence_sha256": ""}
    )
    hn_res = (
        fetch_hn_credit_cohorts(limit=hn_lim, timeout=timeout)
        if include_hn
        else {"ok": False, "count": 0, "cohorts": [], "evidence_sha256": ""}
    )
    gh_res = (
        fetch_github_startup_cohorts(limit=gh_lim, timeout=timeout)
        if include_github
        else {"ok": False, "count": 0, "cohorts": [], "evidence_sha256": ""}
    )

    combined: List[Dict[str, Any]] = []
    seen_urls: set[str] = set()
    for bucket in (sec_res["cohorts"], hn_res["cohorts"], gh_res["cohorts"]):
        for rec in bucket:
            u = str(rec.get("url") or "")
            if u and u in seen_urls:
                continue
            if u:
                seen_urls.add(u)
            combined.append(rec)

    shas = [
        s
        for s in (
            sec_res.get("evidence_sha256"),
            hn_res.get("evidence_sha256"),
            gh_res.get("evidence_sha256"),
        )
        if s
    ]

    out = {
        "ok": len(combined) > 0,
        "measured_at_utc": utc_now(),
        "count": len(combined),
        "sources_summary": {
            "sec_edgar_form_d": {"ok": bool(sec_res.get("ok")), "count": int(sec_res.get("count") or 0)},
            "hn_algolia": {"ok": bool(hn_res.get("ok")), "count": int(hn_res.get("count") or 0)},
            "github_search": {"ok": bool(gh_res.get("ok")), "count": int(gh_res.get("count") or 0)},
        },
        "sec_form_d_cohorts": sec_res["cohorts"],
        "hn_launch_cohorts": hn_res["cohorts"],
        "github_startup_cohorts": gh_res["cohorts"],
        "targets": combined[: max(limit, len(combined))],
        "evidence_sha256": sha256_hex("|".join(shas)) if shas else "",
    }
    return out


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
        jurisdiction_code: str = "US",
        allow_private_for_test: bool = False,
    ) -> dict[str, Any]:
        comp_ok, comp_reason = screen_compliance_and_zero_credentials(
            {"partner_label": partner_label, "cloud_vendor": cloud_vendor, "endpoint_url": endpoint_url},
            jurisdiction_code=jurisdiction_code,
        )
        if not comp_ok:
            return {"ok": False, "error": comp_reason}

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
            "zero_master_credentials": True,
        }

    def get_pod_status(self, pod_id: str) -> Optional[dict[str, Any]]:
        with closing(self.ledger._connect()) as conn:
            row = conn.execute("SELECT * FROM coop_pods WHERE pod_id = ?", (pod_id,)).fetchone()
        if not row:
            return None
        cap = Fraction(int(row["credit_cap_num"]), int(row["credit_cap_den"]))
        used = Fraction(int(row["used_num"]), int(row["used_den"]))
        return {
            "pod_id": row["pod_id"],
            "partner_label": row["partner_label"],
            "cloud_vendor": row["cloud_vendor"],
            "endpoint_url": row["endpoint_url"],
            "discount_bps": int(row["discount_bps"]),
            "credit_cap_usd": usd_str(cap),
            "used_usd": usd_str(used),
            "remaining_cap_usd": usd_str(cap - used),
            "canary_passes": int(row["canary_passes"]),
            "canary_fails": int(row["canary_fails"]),
            "status": row["status"],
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
        jurisdiction_code: str = "US",
    ) -> dict[str, Any]:
        """Screen workload against DLP/ITAR/OFAC/credential blocks, verify canary if present, and settle CCU."""
        comp_ok, comp_reason = screen_compliance_and_zero_credentials(
            dict(workload_payload), jurisdiction_code=jurisdiction_code
        )
        if not comp_ok:
            return {"ok": False, "error": comp_reason}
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
                    new_fails = int(row["canary_fails"]) + 1
                    new_status = "quarantined" if new_fails >= 3 else str(row["status"])
                    conn.execute(
                        "UPDATE coop_pods SET canary_fails = ?, status = ?, updated_at = ? WHERE pod_id = ?",
                        (new_fails, new_status, utc_now(), pod_id),
                    )
                    conn.commit()
                    return {
                        "ok": False,
                        "error": "canary_verification_failed",
                        "canary": c_res,
                        "canary_fails": new_fails,
                        "pod_status": new_status,
                    }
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
        """Match canonical directed 2-hop and 3-hop 0-cash Coincidence-of-Wants barter rings."""
        adj: Dict[str, List[Mapping[str, Any]]] = {}
        for off in offers:
            give = str(off.get("offers_asset") or "").strip().lower()
            want = str(off.get("wants_asset") or "").strip().lower()
            nid = str(off.get("node_id") or "").strip()
            if nid and give and want and give != want:
                adj.setdefault(give, []).append(off)

        cycles: List[List[str]] = []
        cycle_details: List[Dict[str, Any]] = []
        seen_sigs: set[Tuple[str, ...]] = set()

        def _record(edges: List[Mapping[str, Any]]) -> None:
            node_ids = [str(e["node_id"]).strip() for e in edges]
            if len(set(node_ids)) != len(node_ids):
                return
            # Canonical rotation signature so [n1,n2,n3], [n2,n3,n1], [n3,n1,n2] deduplicate cleanly
            min_idx = min(range(len(node_ids)), key=lambda i: node_ids[i])
            sig = tuple(node_ids[min_idx:] + node_ids[:min_idx])
            if sig in seen_sigs:
                return
            seen_sigs.add(sig)
            cycles.append(list(sig))
            cycle_details.append(
                {
                    "hop_count": len(edges),
                    "nodes": list(sig),
                    "net_cash_required_usd": "0.000000",
                    "legs": [
                        {
                            "node_id": str(e["node_id"]),
                            "gives": str(e["offers_asset"]).strip().lower(),
                            "receives": str(e["wants_asset"]).strip().lower(),
                        }
                        for e in edges
                    ],
                }
            )

        for start_asset, first_edges in adj.items():
            for e1 in first_edges:
                a2 = str(e1["wants_asset"]).strip().lower()
                for e2 in adj.get(a2, ()):
                    a3 = str(e2["wants_asset"]).strip().lower()
                    if a3 == start_asset:
                        _record([e1, e2])
                    else:
                        for e3 in adj.get(a3, ()):
                            if str(e3["wants_asset"]).strip().lower() == start_asset:
                                _record([e1, e2, e3])

        return {
            "ok": True,
            "cycles_found": len(cycles),
            "matched_cycles": cycles[:20],
            "cycle_details": cycle_details[:20],
            "net_cash_settlement_usd": "0.000000",
        }
