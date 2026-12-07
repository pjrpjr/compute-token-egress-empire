"""Shared SSRF-hardened HTTPS transport, canonical hashing & RFC-3161 TSA witnesses."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Mapping, Sequence, Tuple

_BLOCKED_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

_TSA_ENDPOINTS: Tuple[Tuple[str, str], ...] = (
    ("digicert", "https://timestamp.digicert.com"),
    ("sectigo", "https://timestamp.sectigo.com"),
    ("freetsa", "https://freetsa.org/tsr"),
)

_MAX_BYTES = 1024 * 1024


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _ip_blocked(ip_str: str) -> bool:
    clean = ip_str.split("%", 1)[0].strip("[]")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return True
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    return any(addr in net for net in _BLOCKED_NETS)


def ssrf_validate_url(
    url: str,
    *,
    allow_http: bool = False,
    allow_private_for_test: bool = False,
) -> Tuple[bool, str]:
    """Fail-closed SSRF guard verifying scheme + public DNS/IP reachability."""
    raw = (url or "").strip()
    try:
        parsed = urllib.parse.urlparse(raw)
    except ValueError as exc:
        return False, f"invalid_url:{exc}"
    allowed = ("http", "https") if allow_http else ("https",)
    if parsed.scheme.lower() not in allowed:
        return False, f"blocked_scheme:{parsed.scheme or 'none'}"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "missing_hostname"
    if allow_private_for_test:
        return True, "ok_test_override"
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal", ".localhost")):
        return False, f"blocked_host:{host}"
    try:
        ipaddress.ip_address(host.strip("[]"))
        return (False, f"blocked_ip:{host}") if _ip_blocked(host) else (True, "ok")
    except ValueError:
        pass
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"dns_resolution_failed:{exc}"
    if not infos:
        return False, "dns_empty"
    for _, _, _, _, sockaddr in infos:
        if _ip_blocked(str(sockaddr[0])):
            return False, f"blocked_resolved_ip:{sockaddr[0]}"
    return True, "ok"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        ok, reason = ssrf_validate_url(newurl, allow_http=False)
        if not ok:
            raise urllib.error.HTTPError(newurl, code, f"blocked_redirect:{reason}", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_public_bytes(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
    max_bytes: int = _MAX_BYTES,
    allow_http: bool = False,
    allow_private_for_test: bool = False,
) -> Tuple[int, dict[str, str], bytes, str]:
    """Perform SSRF-validated HTTP(S) request returning (status, headers_lower, raw_bytes, raw_sha256)."""
    ok, reason = ssrf_validate_url(
        url, allow_http=allow_http, allow_private_for_test=allow_private_for_test
    )
    if not ok:
        raise ValueError(f"ssrf_rejected:{reason}")
    req_headers = {"User-Agent": "compute-empire/1.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method.upper())
    handlers: list[Any] = [_NoRedirectHandler()]
    if url.lower().startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(max_bytes + 1)[:max_bytes]
            return status, hdrs, raw, sha256_hex(raw)
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(max_bytes) if exc.fp else b""
            hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return int(exc.code), hdrs, raw, sha256_hex(raw)
        finally:
            exc.close()


def fetch_public_json(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    payload: Any = None,
    timeout: float = 10.0,
    allow_http: bool = False,
    allow_private_for_test: bool = False,
) -> dict[str, Any]:
    body = None
    hdrs = dict(headers or {})
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    try:
        status, resp_hdrs, raw, digest = fetch_public_bytes(
            url,
            method=method,
            headers=hdrs,
            body=body,
            timeout=timeout,
            allow_http=allow_http,
            allow_private_for_test=allow_private_for_test,
        )
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        return {
            "ok": False,
            "status": 0,
            "headers": {},
            "data": None,
            "error": str(exc),
            "raw_sha256": sha256_hex(b""),
            "raw_len": 0,
        }
    parsed = None
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        parsed = None
    return {
        "ok": 200 <= status < 300 and parsed is not None,
        "status": status,
        "headers": resp_hdrs,
        "data": parsed,
        "raw_sha256": digest,
        "raw_len": len(raw),
    }


def _build_rfc3161_tsq(digest_hex: str) -> bytes:
    """Create RFC-3161 TSQ DER query via openssl (fallback to minimal DER builder)."""
    clean = digest_hex.strip().lower()
    if len(clean) != 64:
        raise ValueError("digest_hex must be 64 hex chars")
    with tempfile.NamedTemporaryFile(suffix=".tsq", delete=False) as tf:
        tsq_path = Path(tf.name)
    try:
        proc = subprocess.run(
            ["openssl", "ts", "-query", "-digest", clean, "-sha256", "-cert", "-out", str(tsq_path)],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and tsq_path.is_file() and tsq_path.stat().st_size > 16:
            return tsq_path.read_bytes()
    except OSError:
        pass
    finally:
        tsq_path.unlink(missing_ok=True)
    # Minimal RFC-3161 TimeStampReq ASN.1 DER for SHA-256 (OID 2.16.840.1.101.3.4.2.1)
    digest_bytes = bytes.fromhex(clean)
    alg_id = bytes.fromhex("300d06096086480165030402010500")
    msg_imprint = b"\x30" + bytes([len(alg_id) + 2 + len(digest_bytes)]) + alg_id + b"\x04\x20" + digest_bytes
    ver = b"\x02\x01\x01"
    cert_req = b"\x01\x01\xff"
    body = ver + msg_imprint + cert_req
    return b"\x30" + bytes([len(body)]) + body


def rfc3161_timestamp_sha256(
    digest_hex: str,
    *,
    timeout: float = 6.0,
    endpoints: Sequence[Tuple[str, str]] = _TSA_ENDPOINTS,
) -> dict[str, Any]:
    """Request live RFC-3161 DER timestamp response across DigiCert/Sectigo/FreeTSA failover."""
    tsq = _build_rfc3161_tsq(digest_hex)
    tsq_sha = sha256_hex(tsq)
    errors: list[str] = []
    for name, url in endpoints:
        try:
            status, _, raw, raw_sha = fetch_public_bytes(
                url,
                method="POST",
                headers={"Content-Type": "application/timestamp-query"},
                body=tsq,
                timeout=timeout,
            )
            if status == 200 and len(raw) >= 64 and raw[0] == 0x30:
                return {
                    "ok": True,
                    "provider": name,
                    "endpoint": url,
                    "digest_sha256": digest_hex,
                    "tsq_sha256": tsq_sha,
                    "tsr_sha256": raw_sha,
                    "tsr_b64": base64.b64encode(raw).decode("ascii"),
                    "issued_at_utc": utc_now(),
                }
            errors.append(f"{name}:http_{status}")
        except Exception as exc:
            errors.append(f"{name}:{exc}")
    return {
        "ok": False,
        "provider": "none",
        "digest_sha256": digest_hex,
        "tsq_sha256": tsq_sha,
        "tsr_sha256": "",
        "tsr_b64": "",
        "errors": errors,
        "issued_at_utc": utc_now(),
    }


def load_or_create_hmac_secret(secret_path: Path) -> bytes:
    """Load or create 0600 local HMAC-SHA256 signing key."""
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    if secret_path.is_file():
        data = secret_path.read_bytes().strip()
        if len(data) >= 32:
            return data
    token = os.urandom(32).hex().encode("ascii")
    fd = os.open(str(secret_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, token + b"\n")
    finally:
        os.close(fd)
    return token
