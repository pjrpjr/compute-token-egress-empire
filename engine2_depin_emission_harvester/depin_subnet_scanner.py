"""Engine 2: Live Bittensor(TAO) & DePIN Subnet Emission/ROI Scanner (Zero Mock, Fail-Closed)."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from core_cost_crusher.net_guard import canonical_json_bytes, fetch_public_bytes, fetch_public_json, sha256_hex, utc_now


def _fetch_coingecko_depin_prices(timeout: float = 8.0) -> dict[str, Any]:
    url = (
        "https://api.coingecko.com/api/v3/simple/price"
        "?ids=bittensor,akash-network,render-token,io-net&vs_currencies=usd&include_24hr_vol=true"
    )
    return fetch_public_json(url, timeout=timeout)


def _fetch_taostats_subnets_html(timeout: float = 10.0) -> dict[str, Any]:
    """Fetch https://taostats.io/subnets Next.js RSC flight chunks (0-auth public explorer)."""
    try:
        status, _, raw, raw_sha = fetch_public_bytes(
            "https://taostats.io/subnets",
            headers={"User-Agent": "Mozilla/5.0 (compatible; compute-empire/1.0)"},
            timeout=timeout,
            max_bytes=6 * 1024 * 1024,
        )
    except Exception as exc:
        return {"ok": False, "status": 0, "error": str(exc), "subnets": {}, "raw_sha256": ""}
    if status != 200:
        return {"ok": False, "status": status, "subnets": {}, "raw_sha256": raw_sha}

    unesc = raw.decode("utf-8", errors="replace").replace('\\"', '"')
    subnets: Dict[int, Dict[str, Any]] = {}

    # 1) Subnet metadata (netuid, subnet_name, subnet_url)
    for m in re.finditer(
        r'\{"netuid":(\d+),"subnet_name":"([^"]+)","github_repo":("[^"]*"|null),"subnet_contact":("[^"]*"|null),"subnet_url":("[^"]*"|null)',
        unesc,
    ):
        nid = int(m.group(1))
        entry = subnets.setdefault(nid, {"netuid": nid})
        entry["subnet_name"] = m.group(2)
        if m.group(5) != "null":
            entry["subnet_url"] = m.group(5).strip('"')

    # 2) Registration cost & active miners
    for m in re.finditer(
        r'"netuid":(\d+),"owner":\{[^}]+\},"owner_hotkey":\{[^}]+\}.*?"neuron_registration_cost":"(\d+)".*?"active_keys":(\d+).*?"active_miners":(\d+)',
        unesc,
    ):
        nid = int(m.group(1))
        entry = subnets.setdefault(nid, {"netuid": nid})
        entry["reg_cost_rao"] = int(m.group(2))
        entry["active_keys"] = int(m.group(3))
        entry["active_miners"] = max(1, int(m.group(4)))

    # 3) Latest emission series (last/most recent timestamp entry per netuid)
    for m in re.finditer(
        r'\{"netuid":(\d+),"timestamp":"([^"]+)","excess_tao":"(\d+)","emission":"(\d+)","block_number":(\d+)\}',
        unesc,
    ):
        nid = int(m.group(1))
        em_rao = int(m.group(4))
        blk = int(m.group(5))
        entry = subnets.setdefault(nid, {"netuid": nid})
        if blk >= int(entry.get("latest_block") or 0):
            entry["latest_block"] = blk
            entry["emission_rao_per_block"] = em_rao

    # 4) Fallback emission from single-record blocks
    for m in re.finditer(
        r'"netuid":(\d+).*?"subnet_name":"([^"]+)".*?"emission":"(\d+)","excess_tao":"(\d+)","neuron_registration_cost":"(\d+)"',
        unesc,
    ):
        nid = int(m.group(1))
        entry = subnets.setdefault(nid, {"netuid": nid})
        entry.setdefault("subnet_name", m.group(2))
        entry.setdefault("emission_rao_per_block", int(m.group(3)))
        entry.setdefault("reg_cost_rao", int(m.group(5)))

    return {"ok": True, "status": status, "subnets": subnets, "raw_sha256": raw_sha}


def _fetch_akash_stats(timeout: float = 8.0) -> dict[str, Any]:
    return fetch_public_json("https://console-api.akash.network/v1/network-capacity", timeout=timeout)


def _fetch_vast_spot_floor(timeout: float = 8.0) -> dict[str, Any]:
    return fetch_public_json(
        "https://cloud.vast.ai/api/v0/bundles/?q=%7B%22rentable%22%3A%7B%22eq%22%3Atrue%7D%2C%22num_gpus%22%3A%7B%22eq%22%3A1%7D%2C%22order%22%3A%5B%5B%22dph_total%22%2C%22asc%22%5D%5D%2C%22limit%22%3A20%7D",
        timeout=timeout,
    )


def scan_live_depin_subnets(
    *,
    empire_cogs_discount_pct: float = 85.0,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Scan live Bittensor/Akash/Vast spot metrics and compute net ROI under crushed COGS."""
    cg = _fetch_coingecko_depin_prices(timeout=timeout)
    ts = _fetch_taostats_subnets_html(timeout=max(timeout, 10.0))
    ak = _fetch_akash_stats(timeout=timeout)
    vast = _fetch_vast_spot_floor(timeout=timeout)

    prices = cg["data"] if cg["ok"] and isinstance(cg.get("data"), dict) else {}
    tao_usd = float((prices.get("bittensor") or {}).get("usd") or 0.0)
    akt_usd = float((prices.get("akash-network") or {}).get("usd") or 0.0)

    cheapest_gpu_dph = None
    cheapest_gpu_name = ""
    if vast["ok"] and isinstance(vast.get("data"), dict):
        for off in vast["data"].get("offers") or []:
            if isinstance(off, dict) and float(off.get("dph_total") or 0) > 0:
                dph = float(off["dph_total"])
                if cheapest_gpu_dph is None or dph < cheapest_gpu_dph:
                    cheapest_gpu_dph = dph
                    cheapest_gpu_name = str(off.get("gpu_name") or "unknown_gpu")

    discount_mult = max(0.05, 1.0 - (empire_cogs_discount_pct / 100.0))
    daily_retail_gpu_usd = round(cheapest_gpu_dph * 24.0, 2) if cheapest_gpu_dph is not None else None
    daily_empire_crushed_usd = (
        round(daily_retail_gpu_usd * discount_mult, 2)
        if daily_retail_gpu_usd is not None
        else None
    )

    candidates: List[Dict[str, Any]] = []
    for nid, info in sorted((ts.get("subnets") or {}).items()):
        if nid == 0:
            continue
        em_rao = int(info.get("emission_rao_per_block") or 0)
        if em_rao <= 0 or tao_usd <= 0:
            continue
        # Bittensor produces ~7,200 blocks/day; 1 TAO = 1e9 rao; protocol allocates 41% of emissions to miners
        daily_tao = (em_rao / 1e9) * 7200.0
        subnet_daily_usd = daily_tao * tao_usd
        raw_miners = info.get("active_miners")
        raw_keys = info.get("active_keys")
        miners_est = (
            int(raw_miners)
            if raw_miners is not None and int(raw_miners) > 0
            else (int(raw_keys) if raw_keys is not None and int(raw_keys) > 0 else None)
        )
        est_miner_gross_usd = (subnet_daily_usd * 0.41) / miners_est if miners_est else None
        net_daily_usd = (
            est_miner_gross_usd - daily_empire_crushed_usd
            if (est_miner_gross_usd is not None and daily_empire_crushed_usd is not None)
            else None
        )
        raw_reg = info.get("reg_cost_rao")
        reg_usd = (int(raw_reg) / 1e9) * tao_usd if raw_reg is not None else None
        payback_days = (
            round(reg_usd / net_daily_usd, 2)
            if (reg_usd is not None and net_daily_usd is not None and net_daily_usd > 0)
            else None
        )
        candidates.append(
            {
                "network": "bittensor",
                "netuid": nid,
                "subnet_name": str(info.get("subnet_name") or f"SN{nid}"),
                "subnet_url": str(info.get("subnet_url") or ""),
                "active_miners": miners_est,
                "daily_emission_tao": round(daily_tao, 2),
                "daily_emission_usd": round(subnet_daily_usd, 2),
                "est_miner_gross_daily_usd": round(est_miner_gross_usd, 2) if est_miner_gross_usd is not None else None,
                "empire_daily_cogs_usd": daily_empire_crushed_usd,
                "est_net_daily_usd": round(net_daily_usd, 2) if net_daily_usd is not None else None,
                "registration_burn_usd": round(reg_usd, 2) if reg_usd is not None else None,
                "payback_days": payback_days,
            }
        )
    candidates.sort(
        key=lambda c: (c.get("est_net_daily_usd") is not None, c.get("est_net_daily_usd") or -9999.0),
        reverse=True,
    )

    akash_summary: Dict[str, Any] = {"ok": ak["ok"], "status": ak["status"], "akt_usd": akt_usd}
    if ak["ok"] and isinstance(ak.get("data"), dict):
        res = ak["data"].get("resources") or {}
        gpu_blk = res.get("gpu") or {}
        cpu_blk = res.get("cpu") or {}
        akash_summary.update(
            {
                "active_gpu": gpu_blk.get("active"),
                "available_gpu": gpu_blk.get("available"),
                "total_gpu": gpu_blk.get("total"),
                "active_mcpu": cpu_blk.get("active"),
            }
        )

    out = {
        "ok": any([cg["ok"], ts["ok"], ak["ok"], vast["ok"]]),
        "measured_at_utc": utc_now(),
        "token_spot_usd": {"TAO": tao_usd, "AKT": akt_usd, "source_ok": cg["ok"], "source_status": cg["status"]},
        "vast_spot_floor": {
            "ok": vast["ok"],
            "cheapest_gpu": cheapest_gpu_name,
            "hourly_usd": cheapest_gpu_dph,
            "daily_retail_usd": daily_retail_gpu_usd,
            "daily_empire_crushed_usd": daily_empire_crushed_usd,
        },
        "taostats_feed": {"ok": ts["ok"], "status": ts["status"], "parsed_subnets": len(candidates)},
        "akash_capacity": akash_summary,
        "top_profitable_subnets": candidates[:12],
        "wave2_min_stake_threshold_usd": (
            candidates[0]["registration_burn_usd"] if candidates else None
        ),
    }
    out["evidence_sha256"] = sha256_hex(canonical_json_bytes(out))
    return out
