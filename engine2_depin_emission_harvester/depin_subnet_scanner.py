"""Engine 2: Live Bittensor(TAO) & DePIN Subnet Emission/ROI Scanner (Zero Mock, Fail-Closed, TG-032)."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from core_cost_crusher.net_guard import canonical_json_bytes, fetch_public_bytes, fetch_public_json, sha256_hex, utc_now

_SUBTENSOR_FINNEY_RPC = "https://entrypoint-finney.opentensor.ai:443"
_TAOSTATS_SUBNETS_URL = "https://taostats.io/subnets"
_AKASH_CAPACITY_URL = "https://console-api.akash.network/v1/network-capacity"
_VAST_SPOT_URL = (
    "https://cloud.vast.ai/api/v0/bundles/"
    "?q=%7B%22rentable%22%3A%7B%22eq%22%3Atrue%7D%2C%22num_gpus%22%3A%7B%22eq%22%3A1%7D%2C"
    "%22order%22%3A%5B%5B%22dph_total%22%2C%22asc%22%5D%5D%2C%22limit%22%3A20%7D"
)
_COINGECKO_PRICE_URL = (
    "https://api.coingecko.com/api/v3/simple/price"
    "?ids=bittensor,akash-network,render-token,io-net&vs_currencies=usd&include_24hr_vol=true"
)
_KRAKEN_TAO_URL = "https://api.kraken.com/0/public/Ticker?pair=TAOUSD"
_KRAKEN_AKT_URL = "https://api.kraken.com/0/public/Ticker?pair=AKTUSD"


def _opt_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(str(val).strip())
    except (TypeError, ValueError):
        return None


def _opt_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        f = float(str(val).strip())
        return f if f == f else None  # reject NaN
    except (TypeError, ValueError):
        return None


def _fetch_coingecko_depin_prices(timeout: float = 8.0) -> dict[str, Any]:
    """Fetch live DePIN token USD spot prices from CoinGecko with live Kraken fallback (zero hardcoded prices)."""
    try:
        cg = fetch_public_json(_COINGECKO_PRICE_URL, timeout=timeout)
    except Exception as exc:
        cg = {"ok": False, "status": 0, "data": None, "error": str(exc), "raw_sha256": ""}

    tao_usd: Optional[float] = None
    akt_usd: Optional[float] = None
    rndr_usd: Optional[float] = None
    source = "coingecko"
    status = int(cg.get("status") or 0)
    raw_sha = str(cg.get("raw_sha256") or "")

    if cg.get("ok") and isinstance(cg.get("data"), dict):
        d = cg["data"]
        tao_usd = _opt_float((d.get("bittensor") or {}).get("usd"))
        akt_usd = _opt_float((d.get("akash-network") or {}).get("usd"))
        rndr_usd = _opt_float((d.get("render-token") or {}).get("usd"))

    # Live Kraken public spot fallback ONLY if CoinGecko rate-limited or omitted TAO/AKT
    if tao_usd is None:
        try:
            kr = fetch_public_json(_KRAKEN_TAO_URL, timeout=timeout)
            if kr.get("ok") and isinstance(kr.get("data"), dict):
                res = kr["data"].get("result") or {}
                for pair_obj in res.values():
                    if isinstance(pair_obj, dict) and isinstance(pair_obj.get("c"), list) and pair_obj["c"]:
                        tao_usd = _opt_float(pair_obj["c"][0])
                        if tao_usd is not None:
                            source = "kraken_spot_fallback"
                            status = int(kr.get("status") or 200)
                            raw_sha = str(kr.get("raw_sha256") or raw_sha)
                            break
        except Exception:
            pass

    if akt_usd is None:
        try:
            kr_a = fetch_public_json(_KRAKEN_AKT_URL, timeout=timeout)
            if kr_a.get("ok") and isinstance(kr_a.get("data"), dict):
                res = kr_a["data"].get("result") or {}
                for pair_obj in res.values():
                    if isinstance(pair_obj, dict) and isinstance(pair_obj.get("c"), list) and pair_obj["c"]:
                        akt_usd = _opt_float(pair_obj["c"][0])
                        break
        except Exception:
            pass

    return {
        "ok": tao_usd is not None or akt_usd is not None,
        "status": status,
        "source": source,
        "TAO": tao_usd,
        "AKT": akt_usd,
        "RENDER": rndr_usd,
        "raw_sha256": raw_sha,
    }


def _fetch_subtensor_finney_telemetry(timeout: float = 8.0) -> dict[str, Any]:
    """Query live Bittensor Subtensor Finney JSON-RPC for chain head, runtime spec, and dynamic subnet state witness."""
    out: Dict[str, Any] = {
        "ok": False,
        "endpoint": _SUBTENSOR_FINNEY_RPC,
        "chain": None,
        "head_block": None,
        "head_parent_hash": None,
        "spec_version": None,
        "dynamic_info_hex_len": None,
        "dynamic_info_sha256": None,
        "error": None,
    }
    try:
        r_chain = fetch_public_json(
            _SUBTENSOR_FINNEY_RPC,
            method="POST",
            payload={"jsonrpc": "2.0", "id": 1, "method": "system_chain", "params": []},
            timeout=timeout,
        )
        if not r_chain.get("ok") or not isinstance(r_chain.get("data"), dict):
            out["error"] = f"system_chain_http_{r_chain.get('status')}"
            return out
        out["chain"] = r_chain["data"].get("result")

        r_hdr = fetch_public_json(
            _SUBTENSOR_FINNEY_RPC,
            method="POST",
            payload={"jsonrpc": "2.0", "id": 2, "method": "chain_getHeader", "params": []},
            timeout=timeout,
        )
        if r_hdr.get("ok") and isinstance(r_hdr.get("data"), dict):
            hdr = r_hdr["data"].get("result") or {}
            num_hex = str(hdr.get("number") or "")
            if num_hex.startswith("0x"):
                out["head_block"] = int(num_hex, 16)
            out["head_parent_hash"] = hdr.get("parentHash")

        r_rt = fetch_public_json(
            _SUBTENSOR_FINNEY_RPC,
            method="POST",
            payload={"jsonrpc": "2.0", "id": 3, "method": "state_getRuntimeVersion", "params": []},
            timeout=timeout,
        )
        if r_rt.get("ok") and isinstance(r_rt.get("data"), dict):
            rt = r_rt["data"].get("result") or {}
            out["spec_version"] = _opt_int(rt.get("specVersion"))

        r_dyn = fetch_public_json(
            _SUBTENSOR_FINNEY_RPC,
            method="POST",
            payload={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "state_call",
                "params": ["SubnetInfoRuntimeApi_get_all_dynamic_info", "0x"],
            },
            timeout=max(timeout, 10.0),
        )
        if r_dyn.get("ok") and isinstance(r_dyn.get("data"), dict):
            dyn_hex = r_dyn["data"].get("result")
            if isinstance(dyn_hex, str) and dyn_hex.startswith("0x") and len(dyn_hex) > 100:
                out["dynamic_info_hex_len"] = len(dyn_hex)
                out["dynamic_info_sha256"] = sha256_hex(dyn_hex)

        out["ok"] = bool(out["chain"] and out["head_block"] is not None)
    except Exception as exc:
        out["error"] = str(exc)
    return out


def parse_taostats_rsc_html(raw_html: bytes | str) -> Dict[int, Dict[str, Any]]:
    """Deterministically decode per-subnet JSON objects from TaoStats Next.js RSC payload (zero cross-object bleed)."""
    text = raw_html.decode("utf-8", errors="replace") if isinstance(raw_html, bytes) else str(raw_html)
    unesc = text.replace('\\"', '"')
    decoder = json.JSONDecoder()

    subnets: Dict[int, Dict[str, Any]] = {}

    def _entry(nid: int) -> Dict[str, Any]:
        return subnets.setdefault(nid, {"netuid": nid})

    # 1) Authoritative on-chain subnet state records (block_number + owner object)
    for m in re.finditer(r'\{"block_number":\d+,"timestamp":"[^"]+","netuid":(\d+),"owner":\{', unesc):
        try:
            obj, _ = decoder.raw_decode(unesc, m.start())
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        nid = _opt_int(obj.get("netuid"))
        if nid is None:
            continue
        ent = _entry(nid)
        blk = _opt_int(obj.get("block_number"))
        if blk is not None and blk >= (_opt_int(ent.get("state_block")) or 0):
            ent["state_block"] = blk
            ent["state_timestamp"] = obj.get("timestamp")
            ent["active_miners"] = _opt_int(obj.get("active_miners"))
            ent["active_keys"] = _opt_int(obj.get("active_keys"))
            ent["active_validators"] = _opt_int(obj.get("active_validators"))
            ent["max_neurons"] = _opt_int(obj.get("max_neurons"))
            ent["reg_cost_rao"] = _opt_int(obj.get("neuron_registration_cost"))
            ent["emission_rao_per_block"] = _opt_int(obj.get("emission"))
            ent["miner_share"] = _opt_float(obj.get("miner_share"))
            ent["owner_share"] = _opt_float(obj.get("owner_share"))
            ent["validator_share"] = _opt_float(obj.get("validator_share"))
            ent["incentive_burn"] = _opt_float(obj.get("incentive_burn"))
            ent["tempo"] = _opt_int(obj.get("tempo"))
            ent["immunity_period"] = _opt_int(obj.get("immunity_period"))
            if isinstance(obj.get("registration_allowed"), bool):
                ent["registration_allowed"] = obj["registration_allowed"]
            if isinstance(obj.get("pow_registration_allowed"), bool):
                ent["pow_registration_allowed"] = obj["pow_registration_allowed"]

    # 2) Live dTAO pool / market records (last_price, 24h tao volume, incentive_burn, rank, subnet_name)
    for m in re.finditer(r'\{"netuid":(\d+),"block_number":\d+,"timestamp":"[^"]+","sentiment_index":', unesc):
        try:
            obj, _ = decoder.raw_decode(unesc, m.start())
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        nid = _opt_int(obj.get("netuid"))
        if nid is None:
            continue
        ent = _entry(nid)
        if obj.get("subnet_name"):
            ent.setdefault("subnet_name", str(obj["subnet_name"]))
        if obj.get("subnet_url"):
            ent.setdefault("subnet_url", str(obj["subnet_url"]))
        if obj.get("github"):
            ent.setdefault("github_repo", str(obj["github"]))
        ent["alpha_price_tao"] = _opt_float(obj.get("last_price") or obj.get("price"))
        ent["tao_volume_24h_rao"] = _opt_int(obj.get("tao_volume_24_hr"))
        ent["market_rank"] = _opt_int(obj.get("rank"))
        if ent.get("reg_cost_rao") is None:
            ent["reg_cost_rao"] = _opt_int(obj.get("neuron_registration_cost"))
        if ent.get("emission_rao_per_block") is None:
            ent["emission_rao_per_block"] = _opt_int(obj.get("emission"))
        if ent.get("active_keys") is None:
            ent["active_keys"] = _opt_int(obj.get("active_keys"))
        if ent.get("max_neurons") is None:
            ent["max_neurons"] = _opt_int(obj.get("max_neurons"))
        if ent.get("incentive_burn") is None:
            ent["incentive_burn"] = _opt_float(obj.get("incentive_burn"))

    # 3) Subnet metadata records (subnet_name, github_repo, subnet_url, description)
    for m in re.finditer(r'\{"netuid":(\d+),"subnet_name":"[^"]+","github_repo":', unesc):
        try:
            obj, _ = decoder.raw_decode(unesc, m.start())
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        nid = _opt_int(obj.get("netuid"))
        if nid is None:
            continue
        ent = _entry(nid)
        if obj.get("subnet_name"):
            ent["subnet_name"] = str(obj["subnet_name"])
        if obj.get("subnet_url"):
            ent["subnet_url"] = str(obj["subnet_url"])
        if obj.get("github_repo"):
            ent["github_repo"] = str(obj["github_repo"])

    return subnets


def _fetch_taostats_subnets_html(timeout: float = 12.0) -> dict[str, Any]:
    """Fetch https://taostats.io/subnets Next.js RSC flight chunks (0-auth public explorer)."""
    try:
        status, _, raw, raw_sha = fetch_public_bytes(
            _TAOSTATS_SUBNETS_URL,
            headers={"User-Agent": "Mozilla/5.0 (compatible; compute-empire/1.0)"},
            timeout=timeout,
            max_bytes=8 * 1024 * 1024,
        )
    except Exception as exc:
        return {"ok": False, "status": 0, "error": str(exc), "subnets": {}, "raw_sha256": ""}
    if status != 200:
        return {"ok": False, "status": status, "subnets": {}, "raw_sha256": raw_sha}

    subnets = parse_taostats_rsc_html(raw)
    return {
        "ok": len(subnets) > 0,
        "status": status,
        "subnets": subnets,
        "raw_len": len(raw),
        "raw_sha256": raw_sha,
    }


def _fetch_akash_stats(timeout: float = 8.0) -> dict[str, Any]:
    try:
        return fetch_public_json(_AKASH_CAPACITY_URL, timeout=timeout)
    except Exception as exc:
        return {"ok": False, "status": 0, "data": None, "error": str(exc), "raw_sha256": ""}


def _fetch_vast_spot_floor(timeout: float = 8.0) -> dict[str, Any]:
    try:
        return fetch_public_json(_VAST_SPOT_URL, timeout=timeout)
    except Exception as exc:
        return {"ok": False, "status": 0, "data": None, "error": str(exc), "raw_sha256": ""}


def compute_subnet_roi_rows(
    *,
    subnets_raw: Dict[int, Dict[str, Any]],
    tao_usd: Optional[float],
    daily_empire_crushed_usd: Optional[float],
) -> List[Dict[str, Any]]:
    """Compute TG-032 None-safe per-subnet ROI rows from live parsed upstream fields only."""
    candidates: List[Dict[str, Any]] = []
    for nid, info in sorted(subnets_raw.items()):
        if nid == 0:
            continue
        em_rao = _opt_int(info.get("emission_rao_per_block"))
        if em_rao is None or em_rao <= 0:
            continue

        # Bittensor produces 7,200 blocks/day (12s block cadence); 1 TAO = 1e9 rao
        daily_tao = (em_rao / 1e9) * 7200.0
        subnet_daily_usd = (daily_tao * tao_usd) if (tao_usd is not None and tao_usd > 0) else None

        active_miners = _opt_int(info.get("active_miners"))
        active_keys = _opt_int(info.get("active_keys"))
        active_validators = _opt_int(info.get("active_validators"))
        max_neurons = _opt_int(info.get("max_neurons"))
        registered_miner_slots = (
            max(0, active_keys - active_validators)
            if (active_keys is not None and active_validators is not None)
            else None
        )

        miner_share = _opt_float(info.get("miner_share"))
        incentive_burn = _opt_float(info.get("incentive_burn"))
        burn_mult = (1.0 - incentive_burn) if (incentive_burn is not None and 0.0 <= incentive_burn <= 1.0) else (
            1.0 if incentive_burn is None else None
        )
        effective_miner_share = (
            miner_share * burn_mult
            if (miner_share is not None and burn_mult is not None and miner_share >= 0.0)
            else None
        )

        est_miner_gross_usd = (
            (subnet_daily_usd * effective_miner_share) / active_miners
            if (
                subnet_daily_usd is not None
                and effective_miner_share is not None
                and active_miners is not None
                and active_miners > 0
            )
            else None
        )
        est_slot_diluted_gross_usd = (
            (subnet_daily_usd * effective_miner_share) / registered_miner_slots
            if (
                subnet_daily_usd is not None
                and effective_miner_share is not None
                and registered_miner_slots is not None
                and registered_miner_slots > 0
            )
            else None
        )
        net_daily_usd = (
            est_miner_gross_usd - daily_empire_crushed_usd
            if (est_miner_gross_usd is not None and daily_empire_crushed_usd is not None)
            else None
        )

        reg_cost_rao = _opt_int(info.get("reg_cost_rao"))
        reg_burn_tao = (reg_cost_rao / 1e9) if (reg_cost_rao is not None and reg_cost_rao >= 0) else None
        reg_usd = (
            reg_burn_tao * tao_usd
            if (reg_burn_tao is not None and tao_usd is not None and tao_usd > 0)
            else None
        )
        payback_days = (
            round(reg_usd / net_daily_usd, 4)
            if (reg_usd is not None and net_daily_usd is not None and net_daily_usd > 0)
            else None
        )
        roi_30d_mult = (
            round((net_daily_usd * 30.0) / reg_usd, 2)
            if (reg_usd is not None and reg_usd > 0 and net_daily_usd is not None and net_daily_usd > 0)
            else None
        )
        tao_vol_rao = _opt_int(info.get("tao_volume_24h_rao"))
        tao_vol_24h = round(tao_vol_rao / 1e9, 2) if tao_vol_rao is not None else None

        candidates.append(
            {
                "network": "bittensor",
                "netuid": nid,
                "subnet_name": str(info.get("subnet_name") or f"SN{nid}"),
                "subnet_url": str(info.get("subnet_url") or ""),
                "github_repo": str(info.get("github_repo") or ""),
                "state_block": _opt_int(info.get("state_block")),
                "registration_allowed": info.get("registration_allowed"),
                "active_miners": active_miners,
                "active_keys": active_keys,
                "active_validators": active_validators,
                "max_neurons": max_neurons,
                "registered_miner_slots": registered_miner_slots,
                "miner_share": round(miner_share, 6) if miner_share is not None else None,
                "incentive_burn": round(incentive_burn, 6) if incentive_burn is not None else None,
                "effective_miner_share": round(effective_miner_share, 6) if effective_miner_share is not None else None,
                "emission_rao_per_block": em_rao,
                "daily_emission_tao": round(daily_tao, 4),
                "daily_emission_usd": round(subnet_daily_usd, 2) if subnet_daily_usd is not None else None,
                "alpha_price_tao": _opt_float(info.get("alpha_price_tao")),
                "tao_volume_24h": tao_vol_24h,
                "est_miner_gross_daily_usd": round(est_miner_gross_usd, 2) if est_miner_gross_usd is not None else None,
                "est_slot_diluted_gross_daily_usd": (
                    round(est_slot_diluted_gross_usd, 2) if est_slot_diluted_gross_usd is not None else None
                ),
                "empire_daily_cogs_usd": daily_empire_crushed_usd,
                "est_net_daily_usd": round(net_daily_usd, 2) if net_daily_usd is not None else None,
                "reg_cost_rao": reg_cost_rao,
                "registration_burn_tao": round(reg_burn_tao, 6) if reg_burn_tao is not None else None,
                "registration_burn_usd": round(reg_usd, 4) if reg_usd is not None else None,
                "payback_days": payback_days,
                "roi_30d_multiple": roi_30d_mult,
            }
        )

    candidates.sort(
        key=lambda c: (
            c.get("est_net_daily_usd") is not None,
            c.get("est_net_daily_usd") if c.get("est_net_daily_usd") is not None else -1e18,
        ),
        reverse=True,
    )
    return candidates


def scan_live_depin_subnets(
    *,
    empire_cogs_discount_pct: float = 85.0,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Scan live Bittensor (TaoStats + Subtensor Finney RPC), Akash, and Vast spot metrics (strict TG-032)."""
    prices = _fetch_coingecko_depin_prices(timeout=timeout)
    finney = _fetch_subtensor_finney_telemetry(timeout=timeout)
    ts = _fetch_taostats_subnets_html(timeout=max(timeout, 12.0))
    ak = _fetch_akash_stats(timeout=timeout)
    vast = _fetch_vast_spot_floor(timeout=timeout)

    tao_usd = prices.get("TAO")
    akt_usd = prices.get("AKT")

    cheapest_gpu_dph: Optional[float] = None
    cheapest_gpu_name: Optional[str] = None
    vast_offer_count = 0
    if vast.get("ok") and isinstance(vast.get("data"), dict):
        offers = vast["data"].get("offers") or []
        vast_offer_count = len(offers)
        for off in offers:
            if not isinstance(off, dict):
                continue
            dph = _opt_float(off.get("dph_total"))
            if dph is not None and dph > 0:
                if cheapest_gpu_dph is None or dph < cheapest_gpu_dph:
                    cheapest_gpu_dph = dph
                    cheapest_gpu_name = str(off.get("gpu_name") or "unknown_gpu")

    discount_mult = max(0.05, 1.0 - (empire_cogs_discount_pct / 100.0))
    daily_retail_gpu_usd = round(cheapest_gpu_dph * 24.0, 4) if cheapest_gpu_dph is not None else None
    daily_empire_crushed_usd = (
        round(daily_retail_gpu_usd * discount_mult, 4)
        if daily_retail_gpu_usd is not None
        else None
    )

    candidates = compute_subnet_roi_rows(
        subnets_raw=ts.get("subnets") or {},
        tao_usd=tao_usd,
        daily_empire_crushed_usd=daily_empire_crushed_usd,
    )

    competitive = [
        c
        for c in candidates
        if c.get("registration_allowed") is True
        and (c.get("active_miners") or 0) >= 5
        and c.get("est_net_daily_usd") is not None
        and c["est_net_daily_usd"] > 0
    ]

    low_burn_open = [
        c
        for c in candidates
        if c.get("registration_allowed") is True
        and c.get("registration_burn_usd") is not None
        and c.get("est_net_daily_usd") is not None
        and c["est_net_daily_usd"] > 0
    ]
    low_burn_open.sort(
        key=lambda c: (c["registration_burn_usd"], -(c["est_net_daily_usd"] or 0.0))
    )

    akash_summary: Dict[str, Any] = {
        "ok": bool(ak.get("ok")),
        "status": int(ak.get("status") or 0),
        "akt_usd": akt_usd,
    }
    if ak.get("ok") and isinstance(ak.get("data"), dict):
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

    top_subnet = candidates[0] if candidates else None
    top_comp = competitive[0] if competitive else None
    cheapest_open = low_burn_open[0] if low_burn_open else None

    top_burn_tao = top_subnet["registration_burn_tao"] if top_subnet else None
    top_burn_usd = top_subnet["registration_burn_usd"] if top_subnet else None
    comp_burn_tao = top_comp["registration_burn_tao"] if top_comp else None
    comp_burn_usd = top_comp["registration_burn_usd"] if top_comp else None

    out = {
        "ok": any([prices.get("ok"), finney.get("ok"), ts.get("ok"), ak.get("ok"), vast.get("ok")]),
        "measured_at_utc": utc_now(),
        "token_spot_usd": {
            "TAO": tao_usd,
            "AKT": akt_usd,
            "RENDER": prices.get("RENDER"),
            "source": prices.get("source"),
            "source_ok": bool(prices.get("ok")),
            "source_status": int(prices.get("status") or 0),
        },
        "subtensor_finney_rpc": finney,
        "vast_spot_floor": {
            "ok": bool(vast.get("ok")),
            "offers_sampled": vast_offer_count,
            "cheapest_gpu": cheapest_gpu_name,
            "hourly_usd": cheapest_gpu_dph,
            "daily_retail_usd": daily_retail_gpu_usd,
            "daily_empire_crushed_usd": daily_empire_crushed_usd,
        },
        "taostats_feed": {
            "ok": bool(ts.get("ok")),
            "status": int(ts.get("status") or 0),
            "parsed_subnets": len(candidates),
            "raw_sha256": str(ts.get("raw_sha256") or ""),
        },
        "akash_capacity": akash_summary,
        "top_profitable_subnets": candidates[:15],
        "top_competitive_multi_miner_subnets": competitive[:10],
        "wave2_min_stake_threshold_usd": top_burn_usd,
        "wave2_capital_gate": {
            "top_net_roi_subnet": (
                {
                    "netuid": top_subnet["netuid"],
                    "subnet_name": top_subnet["subnet_name"],
                    "active_miners": top_subnet["active_miners"],
                    "reg_cost_rao": top_subnet["reg_cost_rao"],
                    "registration_burn_tao": top_burn_tao,
                    "registration_burn_usd": top_burn_usd,
                    "est_net_daily_usd": top_subnet["est_net_daily_usd"],
                    "payback_days": top_subnet["payback_days"],
                }
                if top_subnet
                else None
            ),
            "top_competitive_subnet": (
                {
                    "netuid": top_comp["netuid"],
                    "subnet_name": top_comp["subnet_name"],
                    "active_miners": top_comp["active_miners"],
                    "reg_cost_rao": top_comp["reg_cost_rao"],
                    "registration_burn_tao": comp_burn_tao,
                    "registration_burn_usd": comp_burn_usd,
                    "est_net_daily_usd": top_comp["est_net_daily_usd"],
                    "payback_days": top_comp["payback_days"],
                }
                if top_comp
                else None
            ),
            "cheapest_open_registration_subnet": (
                {
                    "netuid": cheapest_open["netuid"],
                    "subnet_name": cheapest_open["subnet_name"],
                    "active_miners": cheapest_open["active_miners"],
                    "reg_cost_rao": cheapest_open["reg_cost_rao"],
                    "registration_burn_tao": cheapest_open["registration_burn_tao"],
                    "registration_burn_usd": cheapest_open["registration_burn_usd"],
                    "est_net_daily_usd": cheapest_open["est_net_daily_usd"],
                    "payback_days": cheapest_open["payback_days"],
                }
                if cheapest_open
                else None
            ),
        },
    }
    out["evidence_sha256"] = sha256_hex(canonical_json_bytes(out))
    return out
