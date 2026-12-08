"""Engine 2: Real Bittensor SS58 Ed25519 Wallet, Live Subtensor Finney+Testnet RPC & Live TAO->USDC Liquidation Bridge.

Pure Python standard library (zero heavy third-party crypto/substrate deps).
Strict TG-032: ZERO synthetic prices, balances, or fallback constants (emits None if an API/RPC is unreachable).
Strict security: Private keys stored ONLY with 0600 permissions inside gitignored state/, NEVER returned or logged.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import struct
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from core_cost_crusher.net_guard import canonical_json_bytes, fetch_public_json, sha256_hex, utc_now

from .depin_subnet_scanner import scan_live_depin_subnets

# Bittensor Subtensor public RPC endpoints (HTTPS JSON-RPC + WSS reference)
SUBTENSOR_FINNEY_HTTPS = "https://entrypoint-finney.opentensor.ai:443"
SUBTENSOR_FINNEY_WSS = "wss://entrypoint-finney.opentensor.ai:443"
SUBTENSOR_TESTNET_HTTPS = "https://test.finney.opentensor.ai:443"
SUBTENSOR_TESTNET_WSS = "wss://test.finney.opentensor.ai:443"

# Live public TAO -> USDC / USD / USDT orderbook & ticker feeds
COINGECKO_TAO_URL = (
    "https://api.coingecko.com/api/v3/simple/price"
    "?ids=bittensor&vs_currencies=usd&include_24hr_vol=true"
)
KRAKEN_TAO_DEPTH_URL = "https://api.kraken.com/0/public/Depth?pair=TAOUSD&count=10"
MEXC_TAO_USDC_DEPTH_URL = "https://api.mexc.com/api/v3/depth?symbol=TAOUSDC&limit=10"
MEXC_TAO_USDT_DEPTH_URL = "https://api.mexc.com/api/v3/depth?symbol=TAOUSDT&limit=10"
GATE_TAO_USDT_DEPTH_URL = "https://api.gateio.ws/api/v4/spot/order_book?currency_pair=TAO_USDT&limit=10"

BITTENSOR_SS58_PREFIX = 42
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (32-byte seed -> 32-byte pubkey, 64-byte sig)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_xrecover(y: int) -> int:
    xx = ((y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _ed_xrecover(_BY)
_B_PT = (_BX, _BY, 1, (_BX * _BY) % _P)
_ID_PT = (0, 1, 1, 0)


def _ed_add(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_scalarmult(pt: Tuple[int, int, int, int], scalar: int) -> Tuple[int, int, int, int]:
    res = _ID_PT
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            res = _ed_add(res, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return res


def _ed_encode_point(pt: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xn = (x * zi) % _P
    yn = (y * zi) % _P
    val = yn | ((xn & 1) << 255)
    return val.to_bytes(32, "little")


def _ed_decode_point(raw: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x2 = (u * pow(v, _P - 2, _P)) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def ed25519_public_from_seed(seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from 32-byte private seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_encode_point(_ed_scalarmult(_B_PT, a))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign message using RFC 8032 Ed25519, returning 64-byte signature."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub = _ed_encode_point(_ed_scalarmult(_B_PT, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _ed_encode_point(_ed_scalarmult(_B_PT, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify 64-byte RFC 8032 Ed25519 signature against 32-byte public key."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_pt = _ed_decode_point(public_key)
    r_pt = _ed_decode_point(signature[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    lhs = _ed_encode_point(_ed_scalarmult(_B_PT, s))
    rhs = _ed_encode_point(_ed_add(r_pt, _ed_scalarmult(a_pt, k)))
    return lhs == rhs


# ---------------------------------------------------------------------------
# Substrate / Bittensor SS58 Encoding & Storage Key Hashing (TwoX128 + Blake2b)
# ---------------------------------------------------------------------------
def base58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    chars: List[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_B58_ALPHABET[rem])
    pad = 0
    for b in data:
        if b == 0:
            pad += 1
        else:
            break
    return ("1" * pad) + "".join(reversed(chars))


def base58_decode(text: str) -> bytes:
    s = (text or "").strip()
    if not s:
        raise ValueError("empty_base58")
    n = 0
    for ch in s:
        val = _B58_MAP.get(ch)
        if val is None:
            raise ValueError(f"invalid_base58_char:{ch!r}")
        n = n * 58 + val
    pad = 0
    for ch in s:
        if ch == "1":
            pad += 1
        else:
            break
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    return (b"\x00" * pad) + raw


def encode_ss58_address(public_key: bytes, *, ss58_format: int = BITTENSOR_SS58_PREFIX) -> str:
    """Encode 32-byte Substrate/Bittensor public key into valid SS58 address (prefix 42 -> '5...')."""
    if len(public_key) != 32:
        raise ValueError("public_key must be 32 bytes")
    if not (0 <= ss58_format < 16384):
        raise ValueError("ss58_format out of range")
    if ss58_format < 64:
        ident = bytes([ss58_format])
    else:
        first = ((ss58_format & 0x00FC) >> 2) | 0x40
        second = (ss58_format >> 8) | ((ss58_format & 0x0003) << 6)
        ident = bytes([first, second])
    payload = ident + public_key
    checksum = hashlib.blake2b(b"SS58PRE" + payload, digest_size=64).digest()[:2]
    return base58_encode(payload + checksum)


def decode_ss58_address(address: str) -> Tuple[int, bytes]:
    """Decode & checksum-verify a Substrate/Bittensor SS58 address -> (ss58_format, 32-byte pubkey)."""
    raw = base58_decode(address)
    if len(raw) not in (35, 36):
        raise ValueError(f"invalid_ss58_decoded_length:{len(raw)}")
    if raw[0] < 64:
        if len(raw) != 35:
            raise ValueError("invalid_ss58_1byte_prefix_length")
        ss58_format = raw[0]
        payload = raw[:33]
        pubkey = raw[1:33]
        checksum = raw[33:35]
    else:
        if len(raw) != 36:
            raise ValueError("invalid_ss58_2byte_prefix_length")
        lower = ((raw[0] & 0x3F) << 2) | (raw[1] >> 6)
        upper = raw[1] & 0x3F
        ss58_format = lower | (upper << 8)
        payload = raw[:34]
        pubkey = raw[2:34]
        checksum = raw[34:36]
    expected = hashlib.blake2b(b"SS58PRE" + payload, digest_size=64).digest()[:2]
    if checksum != expected:
        raise ValueError("invalid_ss58_checksum")
    return ss58_format, pubkey


def is_valid_ss58_address(address: str) -> bool:
    try:
        decode_ss58_address(address)
        return True
    except ValueError:
        return False


def _xxhash64_seed(data: bytes, seed: int) -> int:
    p1 = 11400714785074694791
    p2 = 14029467366897019727
    p3 = 1609587929392839161
    p4 = 9650029242287828579
    p5 = 2870177450012600261
    mask = (1 << 64) - 1

    def rotl(x: int, r: int) -> int:
        return ((x << r) | (x >> (64 - r))) & mask

    n = len(data)
    idx = 0
    if n >= 32:
        v1 = (seed + p1 + p2) & mask
        v2 = (seed + p2) & mask
        v3 = seed & mask
        v4 = (seed - p1) & mask
        while idx <= n - 32:
            l1, l2, l3, l4 = struct.unpack_from("<4Q", data, idx)
            v1 = (rotl((v1 + l1 * p2) & mask, 31) * p1) & mask
            v2 = (rotl((v2 + l2 * p2) & mask, 31) * p1) & mask
            v3 = (rotl((v3 + l3 * p2) & mask, 31) * p1) & mask
            v4 = (rotl((v4 + l4 * p2) & mask, 31) * p1) & mask
            idx += 32
        h = (rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18)) & mask
        for v in (v1, v2, v3, v4):
            v = (rotl((v * p2) & mask, 31) * p1) & mask
            h = ((h ^ v) * p1 + p4) & mask
    else:
        h = (seed + p5) & mask
    h = (h + n) & mask
    while idx <= n - 8:
        k1 = struct.unpack_from("<Q", data, idx)[0]
        k1 = (rotl((k1 * p2) & mask, 31) * p1) & mask
        h = (rotl(h ^ k1, 27) * p1 + p4) & mask
        idx += 8
    if idx <= n - 4:
        k1 = struct.unpack_from("<I", data, idx)[0]
        h = (rotl(h ^ ((k1 * p1) & mask), 23) * p2 + p3) & mask
        idx += 4
    while idx < n:
        h = (rotl(h ^ ((data[idx] * p5) & mask), 11) * p1) & mask
        idx += 1
    h ^= h >> 33
    h = (h * p2) & mask
    h ^= h >> 29
    h = (h * p3) & mask
    h ^= h >> 32
    return h


def twox128(label: bytes) -> bytes:
    return struct.pack("<QQ", _xxhash64_seed(label, 0), _xxhash64_seed(label, 1))


def system_account_storage_key(ss58_address: str) -> str:
    """Compute exact Substrate System.Account storage key for an SS58 address."""
    _, pubkey = decode_ss58_address(ss58_address)
    prefix = twox128(b"System") + twox128(b"Account")
    h128 = hashlib.blake2b(pubkey, digest_size=16).digest()
    return "0x" + (prefix + h128 + pubkey).hex()


def subtensor_burn_storage_key(netuid: int) -> str:
    """Compute exact Bittensor SubtensorModule.Burn(netuid) storage key."""
    prefix = twox128(b"SubtensorModule") + twox128(b"Burn")
    return "0x" + (prefix + struct.pack("<H", int(netuid))).hex()


def decode_subtensor_account_info(storage_hex: Optional[str]) -> Dict[str, Any]:
    """Decode Substrate System.Account SCALE bytes (auto-handles Bittensor u64 and generic u128 balances)."""
    if storage_hex is None:
        return {"exists_on_chain": False, "nonce": 0, "free_rao": 0, "free_tao": 0.0, "reserved_rao": 0}
    clean = str(storage_hex).strip()
    if not clean.startswith("0x"):
        return {"exists_on_chain": False, "nonce": None, "free_rao": None, "free_tao": None, "reserved_rao": None}
    raw = bytes.fromhex(clean[2:])
    if len(raw) < 40:
        return {"exists_on_chain": False, "nonce": None, "free_rao": None, "free_tao": None, "reserved_rao": None}
    nonce = struct.unpack_from("<I", raw, 0)[0]
    if len(raw) >= 80:
        free_rao = int.from_bytes(raw[16:32], "little")
        reserved_rao = int.from_bytes(raw[32:48], "little")
    else:
        # Bittensor Subtensor runtime uses u64 Balance (56-byte AccountInfo)
        free_rao = struct.unpack_from("<Q", raw, 16)[0]
        reserved_rao = struct.unpack_from("<Q", raw, 24)[0]
    return {
        "exists_on_chain": True,
        "nonce": nonce,
        "free_rao": free_rao,
        "free_tao": round(free_rao / 1e9, 9),
        "reserved_rao": reserved_rao,
    }


def decode_subtensor_burn_rao(storage_hex: Optional[str]) -> Optional[int]:
    if not storage_hex or not str(storage_hex).startswith("0x"):
        return None
    raw = bytes.fromhex(str(storage_hex)[2:])
    if len(raw) < 8:
        return None
    return int(struct.unpack_from("<Q", raw, 0)[0])


# ---------------------------------------------------------------------------
# 0600 Gitignored Wallet Storage (NEVER committed or echoed)
# ---------------------------------------------------------------------------
class BittensorSS58Wallet:
    """Manages real Ed25519 Bittensor coldkey + hotkey keypairs inside 0600 gitignored state/."""

    def __init__(self, wallet_path: str | Path) -> None:
        self.wallet_path = Path(wallet_path)
        self.wallet_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.wallet_path.parent, 0o700)
        except OSError:
            pass
        self._coldkey_seed: bytes
        self._hotkey_seed: bytes
        self.coldkey_pub: bytes
        self.hotkey_pub: bytes
        self.coldkey_ss58: str
        self.hotkey_ss58: str
        self.created_at_utc: str
        self._load_or_create()

    def _load_or_create(self) -> None:
        if self.wallet_path.is_file():
            doc = json.loads(self.wallet_path.read_text(encoding="utf-8"))
            self._coldkey_seed = bytes.fromhex(doc["coldkey_seed_hex"])
            self._hotkey_seed = bytes.fromhex(doc["hotkey_seed_hex"])
            self.coldkey_pub = ed25519_public_from_seed(self._coldkey_seed)
            self.hotkey_pub = ed25519_public_from_seed(self._hotkey_seed)
            self.coldkey_ss58 = encode_ss58_address(self.coldkey_pub)
            self.hotkey_ss58 = encode_ss58_address(self.hotkey_pub)
            self.created_at_utc = str(doc.get("created_at_utc") or utc_now())
            try:
                os.chmod(self.wallet_path, 0o600)
            except OSError:
                pass
            return

        self._coldkey_seed = secrets.token_bytes(32)
        self._hotkey_seed = secrets.token_bytes(32)
        self.coldkey_pub = ed25519_public_from_seed(self._coldkey_seed)
        self.hotkey_pub = ed25519_public_from_seed(self._hotkey_seed)
        self.coldkey_ss58 = encode_ss58_address(self.coldkey_pub)
        self.hotkey_ss58 = encode_ss58_address(self.hotkey_pub)
        self.created_at_utc = utc_now()

        payload = {
            "schema_version": "empire-bittensor-wallet/1.0",
            "key_type": "ed25519",
            "ss58_format": BITTENSOR_SS58_PREFIX,
            "coldkey_ss58": self.coldkey_ss58,
            "coldkey_pub_hex": self.coldkey_pub.hex(),
            "coldkey_seed_hex": self._coldkey_seed.hex(),
            "hotkey_ss58": self.hotkey_ss58,
            "hotkey_pub_hex": self.hotkey_pub.hex(),
            "hotkey_seed_hex": self._hotkey_seed.hex(),
            "created_at_utc": self.created_at_utc,
        }
        fd = os.open(str(self.wallet_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2) + "\n")
        try:
            os.chmod(self.wallet_path, 0o600)
        except OSError:
            pass

    def sign_with_hotkey(self, message: bytes) -> bytes:
        return ed25519_sign(self._hotkey_seed, message)

    def sign_with_coldkey(self, message: bytes) -> bytes:
        return ed25519_sign(self._coldkey_seed, message)

    def public_summary(self) -> Dict[str, Any]:
        """Return strictly public SS58/hex identity metadata (ZERO private key material)."""
        st_mode = oct(self.wallet_path.stat().st_mode & 0o777) if self.wallet_path.is_file() else None
        return {
            "key_type": "ed25519",
            "ss58_format": BITTENSOR_SS58_PREFIX,
            "coldkey_ss58": self.coldkey_ss58,
            "coldkey_pub_hex": "0x" + self.coldkey_pub.hex(),
            "hotkey_ss58": self.hotkey_ss58,
            "hotkey_pub_hex": "0x" + self.hotkey_pub.hex(),
            "ss58_valid": is_valid_ss58_address(self.coldkey_ss58) and is_valid_ss58_address(self.hotkey_ss58),
            "wallet_file_mode": st_mode,
            "created_at_utc": self.created_at_utc,
        }


# ---------------------------------------------------------------------------
# Live Subtensor Finney & Testnet RPC Verifier + TAO -> USDC Orderbooks
# ---------------------------------------------------------------------------
def query_subtensor_network(
    *,
    network_name: str,
    rpc_url: str,
    wss_url: str,
    coldkey_ss58: str,
    hotkey_ss58: str,
    sample_netuids: Sequence[int] = (1, 4, 18, 64, 113),
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Query live Subtensor RPC for chain head, wallet balances, and on-chain subnet burn costs (TG-032)."""
    out: Dict[str, Any] = {
        "ok": False,
        "network": network_name,
        "rpc_https_url": rpc_url,
        "rpc_wss_url": wss_url,
        "chain": None,
        "head_block": None,
        "head_parent_hash": None,
        "spec_version": None,
        "coldkey_balance": None,
        "hotkey_balance": None,
        "subnet_registration_burns": {},
        "error": None,
    }

    def _rpc(method: str, params: list[Any], req_id: int) -> Dict[str, Any]:
        return fetch_public_json(
            rpc_url,
            method="POST",
            payload={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
            timeout=timeout,
        )

    r_chain = _rpc("system_chain", [], 1)
    if not r_chain.get("ok") or not isinstance(r_chain.get("data"), dict):
        out["error"] = f"system_chain_failed:{r_chain.get('status') or r_chain.get('error')}"
        return out
    out["chain"] = r_chain["data"].get("result")

    r_hdr = _rpc("chain_getHeader", [], 2)
    if r_hdr.get("ok") and isinstance(r_hdr.get("data"), dict):
        hdr = r_hdr["data"].get("result") or {}
        num_hex = str(hdr.get("number") or "")
        if num_hex.startswith("0x"):
            out["head_block"] = int(num_hex, 16)
        out["head_parent_hash"] = hdr.get("parentHash")

    r_rt = _rpc("state_getRuntimeVersion", [], 3)
    if r_rt.get("ok") and isinstance(r_rt.get("data"), dict):
        rt = r_rt["data"].get("result") or {}
        sv = rt.get("specVersion")
        out["spec_version"] = int(sv) if isinstance(sv, int) else None

    # Live wallet balances via System.Account storage
    for idx, (label, addr) in enumerate((("coldkey_balance", coldkey_ss58), ("hotkey_balance", hotkey_ss58)), start=4):
        try:
            skey = system_account_storage_key(addr)
        except ValueError:
            continue
        r_bal = _rpc("state_getStorage", [skey], idx)
        if r_bal.get("ok") and isinstance(r_bal.get("data"), dict):
            decoded = decode_subtensor_account_info(r_bal["data"].get("result"))
            out[label] = {"ss58": addr, **decoded}

    # Live on-chain subnet registration burn costs via SubtensorModule.Burn(netuid)
    burns: Dict[str, Dict[str, Any]] = {}
    for offset, nid in enumerate(sample_netuids, start=10):
        bkey = subtensor_burn_storage_key(nid)
        r_burn = _rpc("state_getStorage", [bkey], offset)
        if r_burn.get("ok") and isinstance(r_burn.get("data"), dict):
            rao = decode_subtensor_burn_rao(r_burn["data"].get("result"))
            if rao is not None:
                burns[f"sn{int(nid)}"] = {
                    "netuid": int(nid),
                    "burn_rao": rao,
                    "burn_tao": round(rao / 1e9, 9),
                }
    out["subnet_registration_burns"] = burns
    out["ok"] = bool(out["chain"] and out["head_block"] is not None)
    return out


def _simulate_orderbook_sell(bids: Sequence[Sequence[Any]], sell_tao: float) -> Optional[Dict[str, Any]]:
    """Simulate live market sell of `sell_tao` TAO walking real bid levels (returns None if insufficient depth)."""
    if not bids or sell_tao <= 0:
        return None
    rem = float(sell_tao)
    proceeds = 0.0
    levels_used = 0
    for lvl in bids:
        if len(lvl) < 2:
            continue
        try:
            px = float(lvl[0])
            qty = float(lvl[1])
        except (TypeError, ValueError):
            continue
        if px <= 0 or qty <= 0:
            continue
        take = min(rem, qty)
        proceeds += take * px
        rem -= take
        levels_used += 1
        if rem <= 1e-12:
            break
    if rem > 1e-9:
        return None
    return {
        "sell_tao": sell_tao,
        "gross_proceeds_usd": round(proceeds, 4),
        "avg_fill_price": round(proceeds / sell_tao, 4),
        "levels_walked": levels_used,
    }


def _summarize_orderbook(
    *,
    venue: str,
    pair: str,
    quote_asset: str,
    bids: Sequence[Sequence[Any]],
    asks: Sequence[Sequence[Any]],
    raw_sha256: str,
) -> Dict[str, Any]:
    parsed_bids: List[Tuple[float, float]] = []
    parsed_asks: List[Tuple[float, float]] = []
    for row in bids:
        if len(row) >= 2:
            try:
                p, q = float(row[0]), float(row[1])
                if p > 0 and q > 0:
                    parsed_bids.append((p, q))
            except (TypeError, ValueError):
                continue
    for row in asks:
        if len(row) >= 2:
            try:
                p, q = float(row[0]), float(row[1])
                if p > 0 and q > 0:
                    parsed_asks.append((p, q))
            except (TypeError, ValueError):
                continue

    best_bid = parsed_bids[0][0] if parsed_bids else None
    best_ask = parsed_asks[0][0] if parsed_asks else None
    spread_bps = (
        round(((best_ask - best_bid) / best_bid) * 10000.0, 2)
        if (best_bid is not None and best_ask is not None and best_bid > 0)
        else None
    )
    top5_bid_tao = round(sum(q for _, q in parsed_bids[:5]), 4) if parsed_bids else None
    top5_bid_usd = round(sum(p * q for p, q in parsed_bids[:5]), 2) if parsed_bids else None

    return {
        "ok": best_bid is not None and best_ask is not None,
        "venue": venue,
        "pair": pair,
        "quote_asset": quote_asset,
        "best_bid": best_bid,
        "best_ask": best_ask,
        "spread_bps": spread_bps,
        "top5_bid_depth_tao": top5_bid_tao,
        "top5_bid_depth_usd": top5_bid_usd,
        "sim_sell_1_tao": _simulate_orderbook_sell(parsed_bids, 1.0),
        "sim_sell_5_tao": _simulate_orderbook_sell(parsed_bids, 5.0),
        "raw_sha256": raw_sha256,
    }


def fetch_live_tao_liquidation_routes(timeout: float = 8.0) -> Dict[str, Any]:
    """Query live TAO -> USDC/USD/USDT liquidation orderbooks (CoinGecko + Kraken + MEXC + Gate, strict TG-032)."""
    venues: List[Dict[str, Any]] = []

    # 1) CoinGecko reference spot + 24h volume
    cg_ref: Dict[str, Any] = {"ok": False, "spot_usd": None, "vol_24h_usd": None, "raw_sha256": None}
    cg = fetch_public_json(COINGECKO_TAO_URL, timeout=timeout)
    if cg.get("ok") and isinstance(cg.get("data"), dict):
        bt = cg["data"].get("bittensor") or {}
        spot = bt.get("usd")
        vol = bt.get("usd_24h_vol")
        cg_ref = {
            "ok": isinstance(spot, (int, float)) and spot > 0,
            "spot_usd": float(spot) if isinstance(spot, (int, float)) else None,
            "vol_24h_usd": round(float(vol), 2) if isinstance(vol, (int, float)) else None,
            "raw_sha256": cg.get("raw_sha256"),
        }

    # 2) MEXC TAOUSDC (Direct TAO -> USDC spot orderbook)
    mexc_usdc = fetch_public_json(MEXC_TAO_USDC_DEPTH_URL, timeout=timeout)
    if mexc_usdc.get("ok") and isinstance(mexc_usdc.get("data"), dict):
        d = mexc_usdc["data"]
        venues.append(
            _summarize_orderbook(
                venue="mexc",
                pair="TAOUSDC",
                quote_asset="USDC",
                bids=d.get("bids") or [],
                asks=d.get("asks") or [],
                raw_sha256=str(mexc_usdc.get("raw_sha256") or ""),
            )
        )
    else:
        venues.append({"ok": False, "venue": "mexc", "pair": "TAOUSDC", "quote_asset": "USDC", "best_bid": None, "best_ask": None, "error": f"http_{mexc_usdc.get('status') or mexc_usdc.get('error')}"})

    # 3) Kraken TAOUSD (Direct TAO -> USD fiat/USDC orderbook)
    kr = fetch_public_json(KRAKEN_TAO_DEPTH_URL, timeout=timeout)
    kr_added = False
    if kr.get("ok") and isinstance(kr.get("data"), dict):
        res = kr["data"].get("result") or {}
        for pair_key, book in res.items():
            if isinstance(book, dict) and (book.get("bids") or book.get("asks")):
                venues.append(
                    _summarize_orderbook(
                        venue="kraken",
                        pair=str(pair_key),
                        quote_asset="USD",
                        bids=book.get("bids") or [],
                        asks=book.get("asks") or [],
                        raw_sha256=str(kr.get("raw_sha256") or ""),
                    )
                )
                kr_added = True
                break
    if not kr_added:
        venues.append({"ok": False, "venue": "kraken", "pair": "TAOUSD", "quote_asset": "USD", "best_bid": None, "best_ask": None, "error": f"http_{kr.get('status') or kr.get('error')}"})

    # 4) MEXC TAOUSDT
    mexc_usdt = fetch_public_json(MEXC_TAO_USDT_DEPTH_URL, timeout=timeout)
    if mexc_usdt.get("ok") and isinstance(mexc_usdt.get("data"), dict):
        d = mexc_usdt["data"]
        venues.append(
            _summarize_orderbook(
                venue="mexc",
                pair="TAOUSDT",
                quote_asset="USDT",
                bids=d.get("bids") or [],
                asks=d.get("asks") or [],
                raw_sha256=str(mexc_usdt.get("raw_sha256") or ""),
            )
        )

    # 5) Gate.io TAO_USDT
    gate = fetch_public_json(GATE_TAO_USDT_DEPTH_URL, timeout=timeout)
    if gate.get("ok") and isinstance(gate.get("data"), dict):
        d = gate["data"]
        venues.append(
            _summarize_orderbook(
                venue="gateio",
                pair="TAO_USDT",
                quote_asset="USDT",
                bids=d.get("bids") or [],
                asks=d.get("asks") or [],
                raw_sha256=str(gate.get("raw_sha256") or ""),
            )
        )
    else:
        venues.append({"ok": False, "venue": "gateio", "pair": "TAO_USDT", "quote_asset": "USDT", "best_bid": None, "best_ask": None, "error": f"http_{gate.get('status') or gate.get('error')}"})

    live_venues = [v for v in venues if v.get("ok") and v.get("best_bid") is not None]
    live_venues.sort(key=lambda v: float(v["best_bid"]), reverse=True)
    best_route = live_venues[0] if live_venues else None
    direct_usdc_routes = [v for v in live_venues if v.get("quote_asset") == "USDC"]
    best_direct_usdc = direct_usdc_routes[0] if direct_usdc_routes else None

    return {
        "ok": len(live_venues) > 0 or bool(cg_ref.get("ok")),
        "measured_at_utc": utc_now(),
        "coingecko_reference": cg_ref,
        "live_orderbook_count": len(live_venues),
        "best_bid_route": best_route,
        "best_direct_usdc_route": best_direct_usdc,
        "venues": venues,
        "treasury_settlement_rail": "TAO -> MEXC TAOUSDC / Kraken TAOUSD -> Base Mainnet USDC (0x3A12566500467fa34987BB54791E450680Aa4d7B)",
    }


def audit_zero_upfront_depin_rails(
    *,
    wallet: BittensorSS58Wallet,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Audit live Bittensor Finney/Testnet, SN4 Targon micro-burn, Akash, Vast, OpenRouter & TAO->USDC liquidation."""
    finney = query_subtensor_network(
        network_name="bittensor_finney_mainnet",
        rpc_url=SUBTENSOR_FINNEY_HTTPS,
        wss_url=SUBTENSOR_FINNEY_WSS,
        coldkey_ss58=wallet.coldkey_ss58,
        hotkey_ss58=wallet.hotkey_ss58,
        sample_netuids=(1, 4, 18, 64, 113),
        timeout=timeout,
    )
    testnet = query_subtensor_network(
        network_name="bittensor_testnet",
        rpc_url=SUBTENSOR_TESTNET_HTTPS,
        wss_url=SUBTENSOR_TESTNET_WSS,
        coldkey_ss58=wallet.coldkey_ss58,
        hotkey_ss58=wallet.hotkey_ss58,
        sample_netuids=(1, 4, 18),
        timeout=timeout,
    )
    liq = fetch_live_tao_liquidation_routes(timeout=timeout)
    scan = scan_live_depin_subnets(timeout=timeout)

    # Derive live TAO spot strictly from live feeds (None if unreachable)
    tao_spot: Optional[float] = None
    if (liq.get("best_direct_usdc_route") or {}).get("best_bid") is not None:
        tao_spot = float(liq["best_direct_usdc_route"]["best_bid"])
    elif (liq.get("best_bid_route") or {}).get("best_bid") is not None:
        tao_spot = float(liq["best_bid_route"]["best_bid"])
    elif (liq.get("coingecko_reference") or {}).get("spot_usd") is not None:
        tao_spot = float(liq["coingecko_reference"]["spot_usd"])
    elif (scan.get("token_spot_usd") or {}).get("TAO") is not None:
        tao_spot = float(scan["token_spot_usd"]["TAO"])

    # SN4 Targon on-chain burn directly from Finney RPC
    sn4_rpc = (finney.get("subnet_registration_burns") or {}).get("sn4")
    sn4_burn_tao = sn4_rpc.get("burn_tao") if isinstance(sn4_rpc, dict) else None
    sn4_burn_usd = round(sn4_burn_tao * tao_spot, 4) if (sn4_burn_tao is not None and tao_spot is not None) else None

    # OpenRouter live catalog check (0-upfront provider onboarding availability)
    or_probe = fetch_public_json("https://openrouter.ai/api/v1/models", timeout=timeout)
    or_models_count = (
        len((or_probe.get("data") or {}).get("data") or [])
        if or_probe.get("ok") and isinstance(or_probe.get("data"), dict)
        else None
    )

    # Honest readiness classification
    finney_free_tao = ((finney.get("coldkey_balance") or {}).get("free_tao"))
    testnet_free_tao = ((testnet.get("coldkey_balance") or {}).get("free_tao"))

    rails = {
        "bittensor_sn4_targon_micro_burn": {
            "rail_type": "micro_burn_mainnet",
            "netuid": 4,
            "subnet_name": "Targon",
            "on_chain_burn_tao": sn4_burn_tao,
            "on_chain_burn_usd": sn4_burn_usd,
            "wallet_coldkey_free_tao": finney_free_tao,
            "funded_for_registration": bool(
                finney_free_tao is not None and sn4_burn_tao is not None and finney_free_tao >= sn4_burn_tao
            ),
            "honest_gate": (
                None
                if (finney_free_tao is not None and sn4_burn_tao is not None and finney_free_tao >= sn4_burn_tao)
                else f"Needs >= {sn4_burn_tao} TAO (~${sn4_burn_usd}) on Finney coldkey {wallet.coldkey_ss58} for SN4 burn registration (auto-funded once Wave-1 cash arrives)"
            ),
        },
        "bittensor_testnet_free_faucet": {
            "rail_type": "zero_cost_testnet",
            "rpc_ok": bool(testnet.get("ok")),
            "head_block": testnet.get("head_block"),
            "wallet_coldkey_free_tao": testnet_free_tao,
            "sn4_testnet_burn_tao": ((testnet.get("subnet_registration_burns") or {}).get("sn4") or {}).get("burn_tao"),
            "faucet_mechanism": "Bittensor official Discord #testnet-faucet or btcli wallet faucet (PoW / Discord auth required; zero-cost test TAO)",
            "funded_for_testnet_registration": bool(testnet_free_tao is not None and testnet_free_tao > 0),
        },
        "akash_network_provider": {
            "rail_type": "decentralized_cloud_provider",
            "live_telemetry_ok": bool((scan.get("akash_capacity") or {}).get("ok")),
            "akt_usd": (scan.get("akash_capacity") or {}).get("akt_usd"),
            "available_gpu": (scan.get("akash_capacity") or {}).get("available_gpu"),
            "total_gpu": (scan.get("akash_capacity") or {}).get("total_gpu"),
            "onboarding_requirement": "Dedicated Kubernetes GPU host + small AKT provider deposit (~5 AKT)",
        },
        "vast_ai_host_provider": {
            "rail_type": "spot_gpu_host_marketplace",
            "live_telemetry_ok": bool((scan.get("vast_spot_floor") or {}).get("ok")),
            "spot_floor_gpu": (scan.get("vast_spot_floor") or {}).get("cheapest_gpu"),
            "spot_floor_hourly_usd": (scan.get("vast_spot_floor") or {}).get("hourly_usd"),
            "onboarding_requirement": "Physical NVIDIA GPU bare-metal host ($0 deposit, payout in USD/USDC via Stripe/crypto)",
        },
        "openrouter_provider_rail": {
            "rail_type": "zero_upfront_api_inference_marketplace",
            "live_catalog_ok": bool(or_probe.get("ok")),
            "catalog_model_count": or_models_count,
            "onboarding_requirement": "$0 upfront deposit; requires HTTPS OpenAI-compatible inference endpoint (already live at https://empire.fastmesh.dev/v1) + OpenRouter provider review",
        },
    }

    report: Dict[str, Any] = {
        "ok": bool(finney.get("ok")) and bool(testnet.get("ok")) and bool(liq.get("ok")),
        "schema_version": "empire-depin-wallet-liquidation-audit/1.0",
        "audited_at_utc": utc_now(),
        "wallet": wallet.public_summary(),
        "subtensor_finney_mainnet": finney,
        "subtensor_testnet": testnet,
        "tao_to_usdc_liquidation": liq,
        "zero_upfront_and_micro_burn_rails": rails,
        "cheapest_open_mainnet_subnet": (scan.get("wave2_capital_gate") or {}).get("cheapest_open_registration_subnet"),
        "top_net_roi_mainnet_subnet": (scan.get("wave2_capital_gate") or {}).get("top_net_roi_subnet"),
    }
    report["evidence_sha256"] = sha256_hex(canonical_json_bytes(report))
    return report


__all__ = [
    "BITTENSOR_SS58_PREFIX",
    "SUBTENSOR_FINNEY_HTTPS",
    "SUBTENSOR_FINNEY_WSS",
    "SUBTENSOR_TESTNET_HTTPS",
    "SUBTENSOR_TESTNET_WSS",
    "BittensorSS58Wallet",
    "audit_zero_upfront_depin_rails",
    "base58_decode",
    "base58_encode",
    "decode_ss58_address",
    "decode_subtensor_account_info",
    "decode_subtensor_burn_rao",
    "ed25519_public_from_seed",
    "ed25519_sign",
    "ed25519_verify",
    "encode_ss58_address",
    "fetch_live_tao_liquidation_routes",
    "is_valid_ss58_address",
    "query_subtensor_network",
    "subtensor_burn_storage_key",
    "system_account_storage_key",
    "twox128",
]
