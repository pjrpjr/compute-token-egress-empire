"""V5-083 Real Zero-Egress Data-Plane Streaming & Content-Addressed Edge Object Proxy."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import os
import sqlite3
import urllib.error
import urllib.request
from contextlib import closing
from fractions import Fraction
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

from .cost_collapse_engine import _read_dotenv_file_in_memory
from .exact_ledger import ExactEmpireLedger, usd_str
from .net_guard import fetch_public_bytes, sha256_hex, ssrf_validate_url, utc_now

AWS_EGRESS_USD_PER_GB = Fraction(9, 100)       # $0.090/GB published AWS S3/CloudFront retail
EMPIRE_PROXY_USD_PER_GB = Fraction(15, 1000)   # $0.015/GB (83.33% discount vs AWS)
MISS_ORIGIN_COGS_PER_GB = Fraction(5, 10000)   # $0.0005/GB VPS fetch overhead on cache MISS
BYTES_PER_GB = 1_000_000_000                   # Decimal GB matching AWS S3/CloudFront billing
DEFAULT_MAX_OBJECT_BYTES = 16 * 1024 * 1024    # 16 MB object safety cap


def _sigv4_sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _r2_put_object(
    *,
    account_id: str,
    bucket: str,
    access_key_id: str,
    secret_access_key: str,
    object_key: str,
    data: bytes,
    content_type: str,
    timeout: float = 10.0,
) -> bool:
    """Zero-dependency stdlib AWS SigV4 PUT into Cloudflare R2 zero-egress bucket."""
    host = f"{account_id}.r2.cloudflarestorage.com"
    canonical_uri = f"/{bucket}/{object_key}"
    now = dt.datetime.now(dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    region = "auto"
    service = "s3"
    payload_hash = hashlib.sha256(data).hexdigest()

    canonical_headers = (
        f"content-type:{content_type}\n"
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date"
    canonical_request = "\n".join(
        ["PUT", canonical_uri, "", canonical_headers, signed_headers, payload_hash]
    )
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    k_date = _sigv4_sign(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _sigv4_sign(k_date, region)
    k_service = _sigv4_sign(k_region, service)
    k_signing = _sigv4_sign(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    url = f"https://{host}{canonical_uri}"
    req = urllib.request.Request(
        url,
        data=data,
        method="PUT",
        headers={
            "Content-Type": content_type,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
            "Authorization": auth_header,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= int(getattr(resp, "status", 0)) < 300
    except (urllib.error.URLError, OSError, TimeoutError):
        return False


class ZeroEgressObjectProxy:
    """SSRF-guarded content-addressed SHA-256 zero-egress edge caching proxy with exact Fraction billing.

    Fetches any public S3 / CloudFront / GCS / HTTPS object ONCE on cache MISS into content-addressed
    disk storage (with optional Cloudflare R2 mirror when configured), serves all repeat reads at
    $0 upstream egress, and meters exact Fraction $0.015/GB (83.33% below AWS $0.09/GB).
    """

    def __init__(
        self,
        *,
        cache_dir: str | Path,
        ledger: ExactEmpireLedger,
        secret_file_paths: Sequence[Path] = (),
        max_object_bytes: int = DEFAULT_MAX_OBJECT_BYTES,
        fetch_bytes_fn: Optional[Callable[..., Tuple[int, dict[str, str], bytes, str]]] = None,
        allow_private_for_test: bool = False,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.blobs_dir = self.cache_dir / "blobs"
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.cache_dir / "egress_cache.sqlite3"
        self.ledger = ledger
        self._secret_files = tuple(Path(p) for p in secret_file_paths)
        self.max_object_bytes = int(max_object_bytes)
        self._fetch_bytes = fetch_bytes_fn or fetch_public_bytes
        self._allow_private_for_test = bool(allow_private_for_test)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cached_objects (
                    url_sha256 TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    object_sha256 TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    byte_len INTEGER NOT NULL,
                    r2_mirror_status TEXT NOT NULL DEFAULT 'local_edge_cache',
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    last_hit_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cached_obj_sha ON cached_objects(object_sha256);
                """
            )
            conn.commit()

    def _resolve_r2_config(self) -> Optional[Dict[str, str]]:
        file_env: Dict[str, str] = {}
        for fp in self._secret_files:
            file_env.update(_read_dotenv_file_in_memory(fp))
        acct = (os.environ.get("R2_ACCOUNT_ID") or file_env.get("R2_ACCOUNT_ID") or "").strip()
        ak = (os.environ.get("R2_ACCESS_KEY_ID") or file_env.get("R2_ACCESS_KEY_ID") or "").strip()
        sk = (os.environ.get("R2_SECRET_ACCESS_KEY") or file_env.get("R2_SECRET_ACCESS_KEY") or "").strip()
        bucket = (os.environ.get("R2_BUCKET") or file_env.get("R2_BUCKET") or "").strip()
        if acct and ak and sk and bucket:
            return {
                "account_id": acct,
                "access_key_id": ak,
                "secret_access_key": sk,
                "bucket": bucket,
            }
        return None

    def _blob_path(self, object_sha256: str) -> Path:
        sub = self.blobs_dir / object_sha256[:2]
        sub.mkdir(parents=True, exist_ok=True)
        return sub / f"{object_sha256}.bin"

    def cache_stats(self) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS obj_cnt, COALESCE(SUM(byte_len), 0) AS total_bytes, COALESCE(SUM(hit_count), 0) AS total_hits FROM cached_objects"
            ).fetchone()
        return {
            "cached_objects": int(row["obj_cnt"]) if row else 0,
            "cached_bytes": int(row["total_bytes"]) if row else 0,
            "zero_egress_cache_hits": int(row["total_hits"]) if row else 0,
            "r2_mirror_configured": self._resolve_r2_config() is not None,
        }

    def fetch_and_meter(
        self,
        *,
        api_key: str,
        url: str,
        timeout: float = 12.0,
    ) -> Tuple[int, dict[str, str], dict[str, Any], bytes]:
        """Fetch public URL through zero-egress edge cache, bill exact Fraction $0.015/GB, return headers + payload."""
        key_info = self.ledger.get_key_status(api_key)
        if not key_info:
            return 401, {}, {"ok": False, "error": "invalid_prepaid_key"}, b""
        if key_info["status"] != "active":
            return 403, {}, {"ok": False, "error": f"key_status:{key_info['status']}"}, b""

        clean_url = (url or "").strip()
        if not clean_url:
            return 400, {}, {"ok": False, "error": "missing_url"}, b""

        ok_ssrf, ssrf_reason = ssrf_validate_url(
            clean_url,
            allow_http=self._allow_private_for_test,
            allow_private_for_test=self._allow_private_for_test,
        )
        if not ok_ssrf:
            return 400, {}, {"ok": False, "error": f"ssrf_rejected:{ssrf_reason}", "charged_usd": "0.000000"}, b""

        url_key = sha256_hex(clean_url)
        now = utc_now()
        cache_status = "MISS"
        upstream_bytes = 0
        r2_status = "local_edge_cache"
        content_type = "application/octet-stream"
        obj_sha = ""
        raw_bytes = b""

        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT object_sha256, content_type, byte_len, r2_mirror_status FROM cached_objects WHERE url_sha256 = ?",
                (url_key,),
            ).fetchone()
            if row:
                bp = self._blob_path(str(row["object_sha256"]))
                if bp.is_file():
                    raw_bytes = bp.read_bytes()
                    obj_sha = str(row["object_sha256"])
                    content_type = str(row["content_type"] or "application/octet-stream")
                    r2_status = str(row["r2_mirror_status"] or "local_edge_cache")
                    cache_status = "HIT"
                    upstream_bytes = 0
                    conn.execute(
                        "UPDATE cached_objects SET hit_count = hit_count + 1, last_hit_at = ? WHERE url_sha256 = ?",
                        (now, url_key),
                    )
                    conn.commit()

        if cache_status == "MISS":
            try:
                status, resp_hdrs, fetched, digest = self._fetch_bytes(
                    clean_url,
                    method="GET",
                    timeout=timeout,
                    max_bytes=self.max_object_bytes,
                    allow_http=self._allow_private_for_test,
                    allow_private_for_test=self._allow_private_for_test,
                )
            except ValueError as exc:
                return 400, {}, {"ok": False, "error": str(exc), "charged_usd": "0.000000"}, b""
            except Exception as exc:
                return 502, {}, {"ok": False, "error": f"upstream_fetch_failed:{exc}", "charged_usd": "0.000000"}, b""

            if status < 200 or status >= 300:
                return 502, {}, {"ok": False, "error": f"upstream_http_{status}", "charged_usd": "0.000000"}, b""

            raw_bytes = fetched
            obj_sha = digest
            upstream_bytes = len(raw_bytes)
            content_type = str(resp_hdrs.get("content-type") or "application/octet-stream").split(";")[0].strip() or "application/octet-stream"

            bp = self._blob_path(obj_sha)
            if not bp.is_file():
                tmp = bp.with_suffix(f".{os.getpid()}.tmp")
                tmp.write_bytes(raw_bytes)
                tmp.replace(bp)

            r2_cfg = self._resolve_r2_config()
            if r2_cfg is not None:
                mirrored = _r2_put_object(
                    account_id=r2_cfg["account_id"],
                    bucket=r2_cfg["bucket"],
                    access_key_id=r2_cfg["access_key_id"],
                    secret_access_key=r2_cfg["secret_access_key"],
                    object_key=f"egress-cache/{obj_sha}",
                    data=raw_bytes,
                    content_type=content_type,
                )
                r2_status = "r2_synced" if mirrored else "r2_mirror_failed_local_cached"

            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT INTO cached_objects(
                        url_sha256, url, object_sha256, content_type, byte_len,
                        r2_mirror_status, hit_count, created_at, last_hit_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                    ON CONFLICT(url_sha256) DO UPDATE SET
                        object_sha256=excluded.object_sha256,
                        content_type=excluded.content_type,
                        byte_len=excluded.byte_len,
                        r2_mirror_status=excluded.r2_mirror_status,
                        last_hit_at=excluded.last_hit_at
                    """,
                    (url_key, clean_url, obj_sha, content_type, len(raw_bytes), r2_status, now, now),
                )
                conn.commit()

        bytes_served = len(raw_bytes)
        gb_exact = Fraction(max(1, bytes_served), BYTES_PER_GB)
        # Exact Fraction $0.015/GB retail vs $0.090/GB AWS (6:1 = 83.33% discount) with $0.000001 ledger floor
        billed_usd = gb_exact * EMPIRE_PROXY_USD_PER_GB
        aws_baseline_usd = gb_exact * AWS_EGRESS_USD_PER_GB
        if billed_usd < Fraction(1, 1_000_000):
            billed_usd = Fraction(1, 1_000_000)
            aws_baseline_usd = Fraction(6, 1_000_000)
        aws_saved_usd = aws_baseline_usd - billed_usd
        actual_cogs_usd = Fraction(0, 1) if cache_status == "HIT" else (gb_exact * MISS_ORIGIN_COGS_PER_GB)

        charge = self.ledger.charge_usage_and_record_margin(
            api_key=api_key,
            retail_price_usd=aws_baseline_usd,
            billed_price_usd=billed_usd,
            actual_cogs_usd=actual_cogs_usd,
            route_label=f"v5083_egress_proxy:{cache_status.lower()}",
        )
        if not charge.get("ok"):
            return 402, {}, charge, b""

        hdrs = {
            "X-Empire-Egress-Cache": cache_status,
            "X-Empire-Bytes-Served": str(bytes_served),
            "X-Empire-Upstream-Bytes": str(upstream_bytes),
            "X-Empire-Object-Sha256": obj_sha,
            "X-Empire-Billed-USD": usd_str(billed_usd),
            "X-Empire-AWS-Saved-USD": usd_str(aws_saved_usd),
            "X-Empire-Savings-Pct": "83.33",
            "X-Empire-R2-Mirror": r2_status,
        }
        meta = {
            "ok": True,
            "url": clean_url,
            "cache_status": cache_status,
            "content_type": content_type,
            "bytes_served": bytes_served,
            "upstream_bytes_fetched": upstream_bytes,
            "object_sha256": obj_sha,
            "rate_usd_per_gb": "0.015",
            "aws_baseline_usd_per_gb": "0.090",
            "billed_usd": usd_str(billed_usd),
            "aws_baseline_usd": usd_str(aws_baseline_usd),
            "aws_saved_usd": usd_str(aws_saved_usd),
            "savings_pct": 83.33,
            "r2_mirror": r2_status,
            "clearing": charge,
        }
        return 200, hdrs, meta, raw_bytes
