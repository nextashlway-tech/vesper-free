"""VESPER License API.

A stand-alone licence verification service compatible with the VESPER iOS SDK
Signature V3 request / Signature V4 response contract, with stronger defaults:

- Requests are authenticated with HMAC-SHA256 Signature V3 over the exact body.
- Responses are signed with Ed25519 (Signature V4) and bound to the request
  nonce, body hash, licence key and device identifier.
- Nonce replay protection, timestamp window, body hash check, rate limits,
  device slots, expiry, ban/revoke and an audit log.
- Legacy HMAC responses (sig_v2) are opt-in only (``legacy_v2_enabled``).

Run with: gunicorn -b 127.0.0.1:8787 server:app
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from flask import Flask, jsonify, make_response, request, send_from_directory

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("LICENSE_API_DATA", str(ROOT / "data")))
DB = DATA / "license-api.sqlite3"
ADMIN_TOKEN = os.environ.get("LICENSE_API_ADMIN_TOKEN", "")
MAX_SKEW = int(os.environ.get("LICENSE_API_MAX_SKEW", "300"))
MAX_BODY = int(os.environ.get("LICENSE_API_MAX_BODY", str(16 * 1024)))
REQUIRE_HTTPS = os.environ.get("LICENSE_API_REQUIRE_HTTPS", "0") == "1"
# Server-only secret shared with VesperDash. When set, sig_v2 (the content-session
# proof) is signed with this value instead of the package HMAC secret that ships
# inside the IPA, so a leaked app secret cannot forge content sessions.
CONTENT_PROOF_SECRET = os.environ.get("LICENSE_API_CONTENT_PROOF_SECRET", "")

RATE_WINDOW = 60
RATE_LIMITS = {
    "verify_ip": int(os.environ.get("LICENSE_API_RATE_VERIFY_IP", "120")),
    "verify_key": int(os.environ.get("LICENSE_API_RATE_VERIFY_KEY", "30")),
    "verify_device": int(os.environ.get("LICENSE_API_RATE_VERIFY_DEVICE", "30")),
    "check_ip": int(os.environ.get("LICENSE_API_RATE_CHECK_IP", "300")),
    "check_key": int(os.environ.get("LICENSE_API_RATE_CHECK_KEY", "120")),
    "check_device": int(os.environ.get("LICENSE_API_RATE_CHECK_DEVICE", "120")),
}

RESPONSE_FIELDS = (
    "valid", "status", "license", "device_hash", "expires_at",
    "devices_left", "allow_inject", "ts",
)
KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
VPN_DEFAULT_SIGNING_KEY_ID = "rs1"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BODY
app.config["JSON_SORT_KEYS"] = False

_DB_INIT_LOCK = threading.Lock()
_DB_INITIALIZED = set()


class APIError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = int(status)
        self.code = str(code)
        self.message = str(message)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value):
    if not isinstance(value, str):
        raise ValueError("base64url value must be a string")
    raw = value.replace("-", "+").replace("_", "/")
    raw += "=" * ((4 - len(raw) % 4) % 4)
    return base64.b64decode(raw, validate=True)


def _sha256_hex(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def _iso(timestamp):
    return datetime.fromtimestamp(int(timestamp), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _signature_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else str(value)
    if isinstance(value, int):
        return str(value)
    return str(value)


def canonical_payload(payload):
    parts = []
    for field in RESPONSE_FIELDS:
        value = payload.get(field)
        parts.append(f"{field}=" if value is None else f"{field}={_signature_value(value)}")
    return "&".join(parts)


def _request_canonical(method, path, timestamp, nonce, body_hash, token, key, device_id):
    return "\n".join((
        "VESPER-API-SIGNATURE-V3", method.upper(), path, timestamp, nonce,
        body_hash, token, key, device_id,
    ))


def _response_v4_canonical(payload, method, path, body_hash, nonce, token, key, device_id, key_id):
    return "\n".join((
        "VESPER-API-RESPONSE-SIGNATURE-V4", key_id, method.upper(), path, body_hash,
        nonce, token, key, device_id, canonical_payload(payload),
    ))


def _response_v4_bound_canonical(payload, method, path, body_hash, nonce, token, key, device_id, key_id):
    """Canonical for a V4 statement that the bridge can verify against an activation ticket.

    This binds the signed payload to the exact SDK request (body_hash, nonce, token, key,
    device_id) so a captured result cannot be replayed for a different request or device.
    """
    return "\n".join((
        "VESPER-API-RESPONSE-SIGNATURE-V4-BOUND", key_id, method.upper(), path,
        body_hash, nonce, token, key, device_id, canonical_payload(payload),
    ))


def _json_response(payload, status=200):
    response = make_response(jsonify(payload), status)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _error_response(exc):
    return _json_response({"valid": False, "status": exc.code, "message": exc.message}, exc.status)


def _audit_dict(row):
    return {
        "id": row["id"],
        "at": _iso(row["at"]),
        "ip": row["ip"],
        "package": row["package_name"],
        "license_key": row["license_key"],
        "device_id": row["device_id"],
        "action": row["action"],
        "detail": row["detail"],
    }


def _client_ip():
    # Never trust X-Forwarded-For blindly: anyone can forge it to rotate
    # the rate-limit bucket and brute-force keys. Only honour it when
    # TRUST_PROXY_HEADERS=1 (i.e. a trusted reverse proxy strips/sets it),
    # and even then take the LAST hop (closest to us), not the first.
    if os.environ.get("TRUST_PROXY_HEADERS") == "1":
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[-1].strip() or "unknown"
    return request.remote_addr or "unknown"


def _request_is_https():
    if request.is_secure:
        return True
    # Same rule as X-Forwarded-For: only honour X-Forwarded-Proto when a
    # trusted proxy is in front (TRUST_PROXY_HEADERS=1). Otherwise anyone
    # reaching the app directly could spoof it and bypass REQUIRE_HTTPS.
    if os.environ.get("TRUST_PROXY_HEADERS") != "1":
        return False
    return request.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower() == "https"


def _coerce_bool(value, field):
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off"):
            return False
    raise APIError(400, "invalid_request", f"{field} must be a boolean.")


def _parse_optional_int(value, field, minimum, maximum):
    if isinstance(value, bool):
        raise APIError(400, "invalid_request", f"{field} must be an integer.")
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise APIError(400, "invalid_request", f"{field} must be an integer.")
    if not minimum <= parsed <= maximum:
        raise APIError(400, "invalid_request", f"{field} must be between {minimum} and {maximum}.")
    return parsed


def _parse_timestamp(value, field):
    if value is None:
        return None
    if isinstance(value, bool):
        raise APIError(400, "invalid_request", f"{field} is invalid.")
    if isinstance(value, (int, float)):
        timestamp = float(value)
        if timestamp > 10_000_000_000:
            timestamp /= 1000.0
        if timestamp <= 0:
            raise APIError(400, "invalid_request", f"{field} is invalid.")
        return int(timestamp)
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        if re.fullmatch(r"\d+", raw):
            return _parse_timestamp(int(raw), field)
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            raise APIError(400, "invalid_request", f"{field} must be a Unix timestamp or ISO-8601 date.")
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        timestamp = int(parsed.timestamp())
        if timestamp <= 0:
            raise APIError(400, "invalid_request", f"{field} is invalid.")
        return timestamp
    raise APIError(400, "invalid_request", f"{field} must be a Unix timestamp or ISO-8601 date.")


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

def _initialize_database(conn):
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""CREATE TABLE IF NOT EXISTS packages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        token TEXT NOT NULL UNIQUE,
        hmac_secret TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        legacy_v2_enabled INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS licenses (
        key TEXT PRIMARY KEY,
        package_id INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        duration_days INTEGER,
        expires_at INTEGER,
        activated_at INTEGER,
        device_limit INTEGER NOT NULL DEFAULT 1,
        allow_inject INTEGER NOT NULL DEFAULT 1,
        note TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_licenses_package ON licenses(package_id)")
    conn.execute("""CREATE TABLE IF NOT EXISTS devices (
        license_key TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_hash TEXT NOT NULL,
        device_name TEXT NOT NULL DEFAULT '',
        model TEXT NOT NULL DEFAULT '',
        os_info TEXT NOT NULL DEFAULT '',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        checks INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (license_key, device_id)
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS nonces (
        nonce_hash TEXT PRIMARY KEY,
        seen_at INTEGER NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS rate_limits (
        bucket TEXT NOT NULL,
        subject_hash TEXT NOT NULL,
        window_start INTEGER NOT NULL,
        hits INTEGER NOT NULL,
        PRIMARY KEY (bucket, subject_hash, window_start)
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS signing_keys (
        key_id TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        private_seed TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        active INTEGER NOT NULL DEFAULT 1
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        at INTEGER NOT NULL,
        ip TEXT,
        package_name TEXT,
        license_key TEXT,
        device_id TEXT,
        action TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT ''
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at)")


def _connect():
    DATA.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB), timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=8000")
    conn.execute("PRAGMA foreign_keys=ON")
    key = str(DB)
    if key not in _DB_INITIALIZED:
        with _DB_INIT_LOCK:
            if key not in _DB_INITIALIZED:
                _initialize_database(conn)
                _DB_INITIALIZED.add(key)
    return conn


def _active_signing_key(conn):
    row = conn.execute(
        "SELECT key_id, public_key, private_seed FROM signing_keys "
        "WHERE active=1 ORDER BY created_at DESC, rowid DESC LIMIT 1"
    ).fetchone()
    if row is not None:
        return row

    key_id = os.environ.get("LICENSE_API_SIGNING_KEY_ID", VPN_DEFAULT_SIGNING_KEY_ID).strip() or VPN_DEFAULT_SIGNING_KEY_ID
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", key_id):
        raise RuntimeError("LICENSE_API_SIGNING_KEY_ID is invalid")
    seed_b64 = os.environ.get("LICENSE_API_SIGNING_SEED", "").strip()
    if seed_b64:
        seed = _b64url_decode(seed_b64)
        if len(seed) != 32:
            raise RuntimeError("LICENSE_API_SIGNING_SEED must be a 32-byte base64url Ed25519 seed")
    else:
        seed = os.urandom(32)
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_b64 = _b64url_encode(
        private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    )
    now = int(time.time())
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "INSERT OR IGNORE INTO signing_keys(key_id, public_key, private_seed, created_at, active) "
            "VALUES(?,?,?,?,1)",
            (key_id, public_b64, _b64url_encode(seed), now),
        )
        row = conn.execute(
            "SELECT key_id, public_key, private_seed FROM signing_keys "
            "WHERE active=1 ORDER BY created_at DESC, rowid DESC LIMIT 1"
        ).fetchone()
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    if row is None:
        raise RuntimeError("signing key could not be initialized")
    return row


def _audit(conn, *, now, ip, package_name, license_key, device_id, action, detail=""):
    try:
        conn.execute(
            "INSERT INTO audit(at, ip, package_name, license_key, device_id, action, detail) "
            "VALUES(?,?,?,?,?,?,?)",
            (int(now), ip, package_name, license_key, device_id, action, str(detail)[:300]),
        )
    except sqlite3.Error:
        pass


def _audit_standalone(*, ip=None, package_name=None, license_key=None, device_id=None, action, detail=""):
    conn = _connect()
    try:
        _audit(
            conn, now=int(time.time()), ip=ip, package_name=package_name,
            license_key=license_key, device_id=device_id, action=action, detail=detail,
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Request authentication (Signature V3) and replay protection
# ---------------------------------------------------------------------------

def _read_sdk_request(path, now):
    if REQUIRE_HTTPS and not _request_is_https():
        raise APIError(403, "https_required", "HTTPS is required.")
    raw = request.get_data(cache=False)
    if len(raw) > MAX_BODY:
        raise APIError(413, "request_too_large", "Request body is too large.")
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise APIError(400, "invalid_json", "Request body must be valid JSON.")
    if not isinstance(body, dict):
        raise APIError(400, "invalid_request", "Request body must be a JSON object.")

    token = body.get("token")
    key = body.get("key")
    device_id = body.get("device_id")
    if not all(isinstance(value, str) and value for value in (token, key, device_id)):
        raise APIError(400, "invalid_request", "token, key and device_id are required.")
    if not 4 <= len(key) <= 128 or not 4 <= len(device_id) <= 128 or len(token) > 256:
        raise APIError(400, "invalid_request", "token, key or device_id has an invalid length.")

    if request.headers.get("X-VESPER-Signature-Version", "") != "3":
        raise APIError(401, "signature_v3_required", "Signature version 3 is required.")

    timestamp_raw = request.headers.get("X-VESPER-Timestamp", "")
    try:
        timestamp = int(timestamp_raw)
    except ValueError:
        raise APIError(401, "signature_invalid", "Request signature is not valid.")
    if abs(now - timestamp) > MAX_SKEW:
        raise APIError(401, "signature_expired", "Signature timestamp is outside the allowed window.")

    nonce = request.headers.get("X-VESPER-Nonce", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", nonce):
        raise APIError(401, "signature_invalid", "Request signature is not valid.")

    body_hash = request.headers.get("X-VESPER-Body-SHA256", "").lower()
    if not hmac.compare_digest(body_hash, hashlib.sha256(raw).hexdigest()):
        raise APIError(401, "body_hash_mismatch", "Request body hash does not match.")

    conn = _connect()
    try:
        package = conn.execute("SELECT * FROM packages WHERE token=?", (token,)).fetchone()
    finally:
        conn.close()
    if package is None:
        raise APIError(401, "invalid_token", "Package token is not valid.")
    if not package["active"]:
        raise APIError(403, "invalid_package", "Package is not active.")

    canonical = _request_canonical("POST", path, timestamp_raw, nonce, body_hash, token, key, device_id)
    expected = hmac.new(
        package["hmac_secret"].encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    provided = request.headers.get("X-VESPER-Signature", "").lower()
    if len(provided) != len(expected) or not hmac.compare_digest(expected, provided):
        raise APIError(401, "invalid_signature", "Request signature is not valid.")

    nonce_hash = hashlib.sha256(f"{package['id']}:{nonce}".encode("utf-8")).hexdigest()
    conn = _connect()
    replayed = False
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM nonces WHERE seen_at < ?", (now - 2 * MAX_SKEW - 60,))
            cursor = conn.execute(
                "INSERT OR IGNORE INTO nonces(nonce_hash, seen_at) VALUES(?,?)",
                (nonce_hash, now),
            )
            replayed = cursor.rowcount != 1
            conn.execute("ROLLBACK" if replayed else "COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    if replayed:
        raise APIError(409, "replay", "Request nonce has already been used.")

    return {
        "pkg": package,
        "body": body,
        "key": key,
        "device_id": device_id,
        "token": token,
        "nonce": nonce,
        "body_hash": body_hash,
        "ip": _client_ip(),
    }


def _rate_limited(conn, buckets, now):
    window = now // RATE_WINDOW
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM rate_limits WHERE window_start < ?", (window - 1,))
        for bucket, subject in buckets:
            limit = RATE_LIMITS.get(bucket, 60)
            digest = _sha256_hex(f"{bucket}:{subject}")
            row = conn.execute(
                "SELECT hits FROM rate_limits WHERE bucket=? AND subject_hash=? AND window_start=?",
                (bucket, digest, window),
            ).fetchone()
            if row is not None and row["hits"] >= limit:
                conn.execute("ROLLBACK")
                return True
        for bucket, subject in buckets:
            digest = _sha256_hex(f"{bucket}:{subject}")
            conn.execute(
                "INSERT INTO rate_limits(bucket, subject_hash, window_start, hits) VALUES(?,?,?,1) "
                "ON CONFLICT(bucket, subject_hash, window_start) DO UPDATE SET hits=hits+1",
                (bucket, digest, window),
            )
        conn.execute("COMMIT")
        return False
    except Exception:
        conn.execute("ROLLBACK")
        raise


# ---------------------------------------------------------------------------
# Response signing (Signature V4, Ed25519)
# ---------------------------------------------------------------------------

def _sign_response(conn, package, payload, *, path, body_hash, nonce, token, key, device_id):
    signing_key = _active_signing_key(conn)
    key_id = signing_key["key_id"]
    seed = _b64url_decode(signing_key["private_seed"])
    v4_canonical = _response_v4_canonical(
        payload, "POST", path, body_hash, nonce, token, key, device_id, key_id
    )
    v4_signature = Ed25519PrivateKey.from_private_bytes(seed).sign(v4_canonical.encode("utf-8"))
    bound_canonical = _response_v4_bound_canonical(
        payload, "POST", path, body_hash, nonce, token, key, device_id, key_id
    )
    bound_signature = Ed25519PrivateKey.from_private_bytes(seed).sign(bound_canonical.encode("utf-8"))
    request_block = {
        "method": "POST",
        "path": path,
        "timestamp": int(payload["ts"]) if isinstance(payload.get("ts"), (int, float)) else int(time.time()),
        "nonce": nonce,
        "body_hash": body_hash,
        "package_token": token,
        "key": key,
        "device_id": device_id,
    }
    signed = dict(payload)
    signed["response_signature_version"] = 4
    signed["response_key_id"] = key_id
    signed["key_id"] = key_id
    signed["request"] = request_block
    signed["response_signature"] = _b64url_encode(v4_signature)
    signed["response_signature_v4_bound"] = _b64url_encode(bound_signature)
    if package["legacy_v2_enabled"]:
        proof_secret = CONTENT_PROOF_SECRET or package["hmac_secret"]
        signed["sig_v2"] = hmac.new(
            proof_secret.encode("utf-8"),
            canonical_payload(payload).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
    return signed


# ---------------------------------------------------------------------------
# Licence logic
# ---------------------------------------------------------------------------

def _device_metadata(body):
    device_name = str(body.get("device_name") or "")[:100]
    model = str(body.get("model_identifier") or "")[:64]
    os_info = str(body.get("os_info") or body.get("system_info") or "")[:64]
    return device_name, model, os_info


def _license_response(package, license_row, key, device_id, now, *,
                      valid, status, message, expires_at, devices_left, allow_inject):
    duration_days = None
    if license_row is not None and license_row["duration_days"] is not None:
        duration_days = int(license_row["duration_days"])
    return {
        "valid": bool(valid),
        "status": status,
        "package": package["name"],
        "license": key,
        "expires_at": _iso(expires_at) if expires_at is not None else None,
        "duration_days": duration_days,
        "device_hash": _sha256_hex(device_id),
        "devices_left": max(0, int(devices_left)),
        "allow_inject": bool(allow_inject),
        "ts": int(now),
        "message": message,
    }


def _evaluate_verify(package, key, device_id, body, now):
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT * FROM licenses WHERE key=? AND package_id=?",
                (key, package["id"]),
            ).fetchone()
            if row is None:
                payload = _license_response(
                    package, None, key, device_id, now, valid=False,
                    status="invalid_license", message="License key not found.",
                    expires_at=None, devices_left=0, allow_inject=False,
                )
                _audit(conn, now=now, ip=_client_ip(), package_name=package["name"],
                       license_key=key, device_id=device_id, action="verify_denied",
                       detail="invalid_license")
                conn.execute("COMMIT")
                return payload

            expires_at = row["expires_at"]
            limit = max(1, int(row["device_limit"]))
            stored_status = str(row["status"]).lower()
            if stored_status in ("banned", "revoked"):
                message = "License is banned." if stored_status == "banned" else "License has been revoked."
                payload = _license_response(
                    package, row, key, device_id, now, valid=False, status=stored_status,
                    message=message, expires_at=expires_at, devices_left=0, allow_inject=False,
                )
                _audit(conn, now=now, ip=_client_ip(), package_name=package["name"],
                       license_key=key, device_id=device_id, action="verify_denied",
                       detail=stored_status)
                conn.execute("COMMIT")
                return payload

            if expires_at is not None and int(expires_at) <= now:
                payload = _license_response(
                    package, row, key, device_id, now, valid=False, status="expired",
                    message="License expired.", expires_at=expires_at,
                    devices_left=0, allow_inject=False,
                )
                _audit(conn, now=now, ip=_client_ip(), package_name=package["name"],
                       license_key=key, device_id=device_id, action="verify_denied",
                       detail="expired")
                conn.execute("COMMIT")
                return payload

            device_name, model, os_info = _device_metadata(body)
            device = conn.execute(
                "SELECT device_id FROM devices WHERE license_key=? AND device_id=?",
                (key, device_id),
            ).fetchone()
            if device is not None:
                conn.execute(
                    "UPDATE devices SET last_seen=?, checks=checks+1, device_name=?, model=?, os_info=? "
                    "WHERE license_key=? AND device_id=?",
                    (now, device_name, model, os_info, key, device_id),
                )
            else:
                active_count = conn.execute(
                    "SELECT COUNT(*) AS c FROM devices WHERE license_key=?", (key,)
                ).fetchone()["c"]
                if active_count >= limit:
                    payload = _license_response(
                        package, row, key, device_id, now, valid=False, status="device_limit",
                        message=f"Device limit reached ({limit} devices).",
                        expires_at=expires_at, devices_left=0, allow_inject=False,
                    )
                    _audit(conn, now=now, ip=_client_ip(), package_name=package["name"],
                           license_key=key, device_id=device_id, action="verify_denied",
                           detail="device_limit")
                    conn.execute("COMMIT")
                    return payload
                conn.execute(
                    "INSERT INTO devices(license_key, device_id, device_hash, device_name, model, os_info, "
                    "first_seen, last_seen, checks) VALUES(?,?,?,?,?,?,?,?,1)",
                    (key, device_id, _sha256_hex(device_id), device_name, model, os_info, now, now),
                )

            # A time-limited licence without a fixed expiry starts when it is first activated.
            if expires_at is None and row["duration_days"] is not None:
                expires_at = now + int(row["duration_days"]) * 86400
            activated_at = row["activated_at"] if row["activated_at"] is not None else now
            conn.execute(
                "UPDATE licenses SET activated_at=?, expires_at=?, updated_at=? WHERE key=?",
                (activated_at, expires_at, now, key),
            )
            device_count = conn.execute(
                "SELECT COUNT(*) AS c FROM devices WHERE license_key=?", (key,)
            ).fetchone()["c"]
            payload = _license_response(
                package, row, key, device_id, now, valid=True, status="active",
                message="Activated successfully", expires_at=expires_at,
                devices_left=limit - device_count, allow_inject=bool(row["allow_inject"]),
            )
            _audit(conn, now=now, ip=_client_ip(), package_name=package["name"],
                   license_key=key, device_id=device_id, action="verify_ok", detail="")
            conn.execute("COMMIT")
            return payload
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def _evaluate_check(package, key, device_id, now):
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT * FROM licenses WHERE key=? AND package_id=?",
                (key, package["id"]),
            ).fetchone()
            if row is None:
                payload = _license_response(
                    package, None, key, device_id, now, valid=False,
                    status="invalid_license", message="License key not found.",
                    expires_at=None, devices_left=0, allow_inject=False,
                )
                _audit(conn, now=now, ip=_client_ip(), package_name=package["name"],
                       license_key=key, device_id=device_id, action="check_denied",
                       detail="invalid_license")
                conn.execute("COMMIT")
                return payload

            expires_at = row["expires_at"]
            limit = max(1, int(row["device_limit"]))
            stored_status = str(row["status"]).lower()
            if stored_status in ("banned", "revoked"):
                payload = _license_response(
                    package, row, key, device_id, now, valid=False, status=stored_status,
                    message="License is not active.", expires_at=expires_at,
                    devices_left=0, allow_inject=False,
                )
                _audit(conn, now=now, ip=_client_ip(), package_name=package["name"],
                       license_key=key, device_id=device_id, action="check_denied",
                       detail=stored_status)
                conn.execute("COMMIT")
                return payload

            if expires_at is not None and int(expires_at) <= now:
                payload = _license_response(
                    package, row, key, device_id, now, valid=False, status="expired",
                    message="License expired.", expires_at=expires_at,
                    devices_left=0, allow_inject=False,
                )
                _audit(conn, now=now, ip=_client_ip(), package_name=package["name"],
                       license_key=key, device_id=device_id, action="check_denied",
                       detail="expired")
                conn.execute("COMMIT")
                return payload

            device = conn.execute(
                "SELECT device_id FROM devices WHERE license_key=? AND device_id=?",
                (key, device_id),
            ).fetchone()
            if device is None:
                payload = _license_response(
                    package, row, key, device_id, now, valid=False,
                    status="device_not_registered",
                    message="This device is not activated for this license.",
                    expires_at=expires_at, devices_left=0, allow_inject=False,
                )
                _audit(conn, now=now, ip=_client_ip(), package_name=package["name"],
                       license_key=key, device_id=device_id, action="check_denied",
                       detail="device_not_registered")
                conn.execute("COMMIT")
                return payload

            conn.execute(
                "UPDATE devices SET last_seen=?, checks=checks+1 WHERE license_key=? AND device_id=?",
                (now, key, device_id),
            )
            device_count = conn.execute(
                "SELECT COUNT(*) AS c FROM devices WHERE license_key=?", (key,)
            ).fetchone()["c"]
            payload = _license_response(
                package, row, key, device_id, now, valid=True, status="active",
                message="Active", expires_at=expires_at,
                devices_left=limit - device_count, allow_inject=bool(row["allow_inject"]),
            )
            _audit(conn, now=now, ip=_client_ip(), package_name=package["name"],
                   license_key=key, device_id=device_id, action="check_ok", detail="")
            conn.execute("COMMIT")
            return payload
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def _sdk_endpoint(path):
    now = int(time.time())
    try:
        context = _read_sdk_request(path, now)
    except APIError as exc:
        return _error_response(exc)

    prefix = "verify" if path.endswith("/verify") else "check"
    conn = _connect()
    try:
        limited = _rate_limited(
            conn,
            [
                (f"{prefix}_ip", context["ip"]),
                (f"{prefix}_key", context["key"]),
                (f"{prefix}_device", context["device_id"]),
            ],
            now,
        )
        if limited:
            _audit(conn, now=now, ip=context["ip"], package_name=context["pkg"]["name"],
                   license_key=context["key"], device_id=context["device_id"],
                   action=f"{prefix}_denied", detail="rate_limited")
    finally:
        conn.close()
    if limited:
        return _error_response(APIError(429, "rate_limited", "Too many attempts. Try again shortly."))

    try:
        if prefix == "verify":
            payload = _evaluate_verify(
                context["pkg"], context["key"], context["device_id"], context["body"], now
            )
        else:
            payload = _evaluate_check(
                context["pkg"], context["key"], context["device_id"], now
            )
    except sqlite3.Error:
        return _error_response(APIError(500, "server_error", "A server error occurred."))

    conn = _connect()
    try:
        signed = _sign_response(
            conn, context["pkg"], payload, path=path,
            body_hash=context["body_hash"], nonce=context["nonce"],
            token=context["token"], key=context["key"], device_id=context["device_id"],
        )
    finally:
        conn.close()
    return _json_response(signed, 200)


# ---------------------------------------------------------------------------
# SDK endpoints
# ---------------------------------------------------------------------------

@app.get("/")
@app.get("/admin")
def dashboard_index():
    return send_from_directory(str(ROOT / "static"), "index.html")


@app.get("/healthz")
def healthz():
    return _json_response({"ok": True, "service": "vesper-license-api"})


@app.get("/api/public-keys")
def public_keys():
    conn = _connect()
    try:
        _active_signing_key(conn)
        rows = conn.execute(
            "SELECT key_id, public_key, active FROM signing_keys ORDER BY created_at, rowid"
        ).fetchall()
    finally:
        conn.close()
    return _json_response({
        "keys": [
            {
                "key_id": row["key_id"],
                "public_key": row["public_key"],
                "active": bool(row["active"]),
            }
            for row in rows
        ]
    })


@app.post("/api/sdk/verify")
def sdk_verify():
    return _sdk_endpoint("/api/sdk/verify")


@app.post("/api/sdk/check")
def sdk_check():
    return _sdk_endpoint("/api/sdk/check")


# ---------------------------------------------------------------------------
# Admin API
# ---------------------------------------------------------------------------

def _admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not ADMIN_TOKEN:
            return _error_response(APIError(503, "admin_disabled", "Admin API is not configured."))
        provided = request.headers.get("X-Admin-Token", "")
        if not provided or not hmac.compare_digest(provided, ADMIN_TOKEN):
            return _error_response(APIError(401, "unauthorized", "Admin token is not valid."))
        if REQUIRE_HTTPS and not _request_is_https():
            return _error_response(APIError(403, "https_required", "HTTPS is required."))
        return function(*args, **kwargs)
    return wrapper


def _package_dict(row, include_secrets=False):
    result = {
        "id": row["id"],
        "name": row["name"],
        "active": bool(row["active"]),
        "legacy_v2_enabled": bool(row["legacy_v2_enabled"]),
        "token_preview": row["token"][:10] + "...",
        "created_at": _iso(row["created_at"]),
    }
    if include_secrets:
        result["token"] = row["token"]
        result["hmac_secret"] = row["hmac_secret"]
    return result


def _effective_status(row, now):
    status = str(row["status"]).lower()
    if status == "active" and row["expires_at"] is not None and int(row["expires_at"]) <= now:
        return "expired"
    return status


def _license_dict(row, now):
    keys = row.keys()
    return {
        "key": row["key"],
        "package": row["package_name"] if "package_name" in keys else None,
        "status": row["status"],
        "effective_status": _effective_status(row, now),
        "duration_days": row["duration_days"],
        "expires_at": _iso(row["expires_at"]) if row["expires_at"] is not None else None,
        "activated_at": _iso(row["activated_at"]) if row["activated_at"] is not None else None,
        "device_limit": row["device_limit"],
        "device_count": row["device_count"] if "device_count" in keys else None,
        "allow_inject": bool(row["allow_inject"]),
        "note": row["note"],
        "created_at": _iso(row["created_at"]),
        "updated_at": _iso(row["updated_at"]),
    }


def _device_dict(row):
    return {
        "device_id": row["device_id"],
        "device_hash": row["device_hash"],
        "device_name": row["device_name"],
        "model": row["model"],
        "os_info": row["os_info"],
        "first_seen": _iso(row["first_seen"]),
        "last_seen": _iso(row["last_seen"]),
        "checks": row["checks"],
    }


def _license_query(where_clause):
    return (
        "SELECT l.*, p.name AS package_name, "
        "(SELECT COUNT(*) FROM devices d WHERE d.license_key=l.key) AS device_count "
        "FROM licenses l JOIN packages p ON p.id=l.package_id " + where_clause
    )


@app.post("/api/admin/packages")
@_admin_required
def admin_create_package():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error_response(APIError(400, "invalid_request", "Request body must be a JSON object."))
    name = str(body.get("name", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name):
        return _error_response(APIError(400, "invalid_request", "name must be 1-64 safe characters."))
    try:
        legacy_v2 = 1 if _coerce_bool(body.get("legacy_v2_enabled", True), "legacy_v2_enabled") else 0
    except APIError as exc:
        return _error_response(exc)
    token = "pkg_" + secrets.token_hex(24)
    secret = secrets.token_hex(32)
    now = int(time.time())
    conn = _connect()
    try:
        try:
            conn.execute(
                "INSERT INTO packages(name, token, hmac_secret, active, legacy_v2_enabled, created_at) "
                "VALUES(?,?,?,1,?,?)",
                (name, token, secret, legacy_v2, now),
            )
        except sqlite3.IntegrityError:
            return _error_response(APIError(409, "package_exists", "A package with this name already exists."))
        row = conn.execute("SELECT * FROM packages WHERE name=?", (name,)).fetchone()
    finally:
        conn.close()
    _audit_standalone(ip=_client_ip(), package_name=name, action="admin_package_created")
    return _json_response({"package": _package_dict(row, include_secrets=True)}, 201)


@app.get("/api/admin/packages")
@_admin_required
def admin_list_packages():
    conn = _connect()
    try:
        rows = conn.execute("SELECT * FROM packages ORDER BY id").fetchall()
    finally:
        conn.close()
    return _json_response({"packages": [_package_dict(row) for row in rows]})


@app.get("/api/admin/overview")
@_admin_required
def admin_overview():
    now = int(time.time())
    conn = _connect()
    try:
        packages_total = conn.execute("SELECT COUNT(*) AS c FROM packages").fetchone()["c"]
        packages_active = conn.execute("SELECT COUNT(*) AS c FROM packages WHERE active=1").fetchone()["c"]
        licenses_total = conn.execute("SELECT COUNT(*) AS c FROM licenses").fetchone()["c"]
        active_count = conn.execute(
            "SELECT COUNT(*) AS c FROM licenses WHERE status='active' AND (expires_at IS NULL OR expires_at > ?)",
            (now,),
        ).fetchone()["c"]
        expired_count = conn.execute(
            "SELECT COUNT(*) AS c FROM licenses WHERE status='active' AND expires_at IS NOT NULL AND expires_at <= ?",
            (now,),
        ).fetchone()["c"]
        banned_count = conn.execute("SELECT COUNT(*) AS c FROM licenses WHERE status='banned'").fetchone()["c"]
        revoked_count = conn.execute("SELECT COUNT(*) AS c FROM licenses WHERE status='revoked'").fetchone()["c"]
        devices_total = conn.execute("SELECT COUNT(*) AS c FROM devices").fetchone()["c"]
        audit_rows = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 8").fetchall()
        key_rows = conn.execute(
            "SELECT key_id, public_key, active FROM signing_keys ORDER BY created_at, rowid"
        ).fetchall()
    finally:
        conn.close()
    return _json_response({
        "now": now,
        "packages": {"total": packages_total, "active": packages_active},
        "licenses": {
            "total": licenses_total,
            "active": active_count,
            "expired": expired_count,
            "banned": banned_count,
            "revoked": revoked_count,
        },
        "devices": {"total": devices_total},
        "signing_keys": [
            {
                "key_id": row["key_id"],
                "public_key": row["public_key"],
                "active": bool(row["active"]),
            }
            for row in key_rows
        ],
        "recent_audit": [_audit_dict(row) for row in audit_rows],
    })


@app.patch("/api/admin/packages/<int:package_id>")
@_admin_required
def admin_update_package(package_id):
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error_response(APIError(400, "invalid_request", "Request body must be a JSON object."))
    sets = []
    params = []
    try:
        if "active" in body:
            sets.append("active=?")
            params.append(1 if _coerce_bool(body["active"], "active") else 0)
        if "legacy_v2_enabled" in body:
            sets.append("legacy_v2_enabled=?")
            params.append(1 if _coerce_bool(body["legacy_v2_enabled"], "legacy_v2_enabled") else 0)
    except APIError as exc:
        return _error_response(exc)
    if not sets:
        return _error_response(APIError(400, "invalid_request", "No supported fields were provided."))
    conn = _connect()
    try:
        existing = conn.execute("SELECT * FROM packages WHERE id=?", (package_id,)).fetchone()
        if existing is None:
            return _error_response(APIError(404, "not_found", "Package not found."))
        conn.execute(f"UPDATE packages SET {', '.join(sets)} WHERE id=?", (*params, package_id))
        row = conn.execute("SELECT * FROM packages WHERE id=?", (package_id,)).fetchone()
    finally:
        conn.close()
    _audit_standalone(ip=_client_ip(), package_name=row["name"], action="admin_package_updated")
    return _json_response({"package": _package_dict(row)})


@app.post("/api/admin/packages/<int:package_id>/rotate-secret")
@_admin_required
def admin_rotate_package_secret(package_id):
    conn = _connect()
    try:
        existing = conn.execute("SELECT * FROM packages WHERE id=?", (package_id,)).fetchone()
        if existing is None:
            return _error_response(APIError(404, "not_found", "Package not found."))
        secret = secrets.token_hex(32)
        conn.execute("UPDATE packages SET hmac_secret=? WHERE id=?", (secret, package_id))
        row = conn.execute("SELECT * FROM packages WHERE id=?", (package_id,)).fetchone()
    finally:
        conn.close()
    _audit_standalone(ip=_client_ip(), package_name=row["name"], action="admin_package_secret_rotated")
    return _json_response({"package": _package_dict(row, include_secrets=True)})


def _generate_license_key():
    groups = ["".join(secrets.choice(KEY_ALPHABET) for _ in range(4)) for _ in range(4)]
    return "VSP-" + "-".join(groups)


@app.post("/api/admin/licenses")
@_admin_required
def admin_create_licenses():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error_response(APIError(400, "invalid_request", "Request body must be a JSON object."))
    package_name = str(body.get("package", "")).strip()
    if not package_name:
        return _error_response(APIError(400, "invalid_request", "package is required."))
    try:
        count = _parse_optional_int(body.get("count", 1), "count", 1, 100000)
        device_limit = _parse_optional_int(body.get("device_limit", 1), "device_limit", 1, 1000)
        duration_days = None
        if body.get("duration_days") is not None:
            duration_days = _parse_optional_int(body["duration_days"], "duration_days", 1, 36500)
        allow_inject = _coerce_bool(body.get("allow_inject", True), "allow_inject")
        expires_at = _parse_timestamp(body.get("expires_at"), "expires_at") if "expires_at" in body else None
    except APIError as exc:
        return _error_response(exc)
    note = str(body.get("note", ""))[:200]
    now = int(time.time())

    conn = _connect()
    try:
        package = conn.execute("SELECT * FROM packages WHERE name=?", (package_name,)).fetchone()
        if package is None:
            return _error_response(APIError(404, "not_found", "Package not found."))
        created = []
        conn.execute("BEGIN IMMEDIATE")
        try:
            for _ in range(count):
                for _attempt in range(12):
                    key = _generate_license_key()
                    try:
                        conn.execute(
                            "INSERT INTO licenses(key, package_id, status, duration_days, expires_at, "
                            "activated_at, device_limit, allow_inject, note, created_at, updated_at) "
                            "VALUES(?,?,'active',?,?,NULL,?,?,?,?,?)",
                            (key, package["id"], duration_days, expires_at, device_limit,
                             1 if allow_inject else 0, note, now, now),
                        )
                        created.append(key)
                        break
                    except sqlite3.IntegrityError:
                        continue
                else:
                    raise RuntimeError("could not generate a unique license key")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        rows = [
            conn.execute(_license_query("WHERE l.key=?"), (key,)).fetchone()
            for key in created
        ]
    finally:
        conn.close()
    _audit_standalone(ip=_client_ip(), package_name=package_name, action="admin_licenses_created",
                      detail=f"count={len(created)}")
    return _json_response({
        "licenses": [_license_dict(row, now) for row in rows],
        "keys": created,
    }, 201)


@app.get("/api/admin/licenses")
@_admin_required
def admin_list_licenses():
    try:
        limit = _parse_optional_int(request.args.get("limit", 200), "limit", 1, 100000)
        offset = _parse_optional_int(request.args.get("offset", 0), "offset", 0, 1_000_000)
    except APIError as exc:
        return _error_response(exc)
    package_name = request.args.get("package")
    where = "WHERE p.name=?" if package_name else ""
    params = [package_name] if package_name else []
    now = int(time.time())
    conn = _connect()
    try:
        rows = conn.execute(
            _license_query(where) + " ORDER BY l.created_at DESC, l.key LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
    finally:
        conn.close()
    return _json_response({
        "licenses": [_license_dict(row, now) for row in rows],
        "limit": limit,
        "offset": offset,
    })


@app.get("/api/admin/licenses/export")
@_admin_required
def admin_export_licenses():
    now = int(time.time())
    package_name = (request.args.get("package") or "").strip()
    status_filter = (request.args.get("status") or "").strip().lower()
    q = (request.args.get("q") or "").strip().lower()
    where = []
    params = []
    if package_name:
        where.append("p.name=?")
        params.append(package_name)
    if status_filter:
        if status_filter not in ("active", "expired", "banned", "revoked"):
            return _error_response(APIError(400, "invalid_request", "status filter is invalid."))
        if status_filter == "active":
            where.append("l.status='active' AND (l.expires_at IS NULL OR l.expires_at > ?)")
            params.append(now)
        elif status_filter == "expired":
            where.append("l.status='active' AND l.expires_at IS NOT NULL AND l.expires_at <= ?")
            params.append(now)
        else:
            where.append("l.status=?")
            params.append(status_filter)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append(
            "(LOWER(l.key) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(l.note,'')) LIKE ? ESCAPE '\\' "
            "OR LOWER(p.name) LIKE ? ESCAPE '\\')"
        )
        params.extend([like, like, like])
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    conn = _connect()
    try:
        rows = conn.execute(
            _license_query(clause) + " ORDER BY p.name, l.created_at, l.key", params
        ).fetchall()
    finally:
        conn.close()
    lines = [row["key"] for row in rows]
    filename = "vesper-keys-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + ".txt"
    response = app.response_class("\n".join(lines) + "\n", status=200, mimetype="text/plain")
    response.headers["Content-Type"] = "text/plain; charset=utf-8"
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Cache-Control"] = "no-store"
    _audit_standalone(ip=_client_ip(), package_name=package_name or None,
                      action="admin_keys_exported", detail=f"count={len(rows)}")
    return response


def _load_license_detail(conn, key, now):
    row = conn.execute(_license_query("WHERE l.key=?"), (key,)).fetchone()
    if row is None:
        return None
    devices = conn.execute(
        "SELECT * FROM devices WHERE license_key=? ORDER BY first_seen", (key,)
    ).fetchall()
    result = _license_dict(row, now)
    result["devices"] = [_device_dict(device) for device in devices]
    return result


@app.get("/api/admin/licenses/<license_key>")
@_admin_required
def admin_get_license(license_key):
    now = int(time.time())
    conn = _connect()
    try:
        detail = _load_license_detail(conn, license_key, now)
    finally:
        conn.close()
    if detail is None:
        return _error_response(APIError(404, "not_found", "License not found."))
    return _json_response({"license": detail})


@app.patch("/api/admin/licenses/<license_key>")
@_admin_required
def admin_update_license(license_key):
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error_response(APIError(400, "invalid_request", "Request body must be a JSON object."))
    sets = []
    params = []
    try:
        if "status" in body:
            status = str(body["status"]).strip().lower()
            if status not in ("active", "banned", "revoked"):
                raise APIError(400, "invalid_request", "status must be active, banned or revoked.")
            sets.append("status=?")
            params.append(status)
        if "expires_at" in body:
            sets.append("expires_at=?")
            params.append(_parse_timestamp(body["expires_at"], "expires_at"))
        if "duration_days" in body:
            value = body["duration_days"]
            sets.append("duration_days=?")
            params.append(None if value is None else _parse_optional_int(value, "duration_days", 1, 36500))
        if "device_limit" in body:
            sets.append("device_limit=?")
            params.append(_parse_optional_int(body["device_limit"], "device_limit", 1, 1000))
        if "allow_inject" in body:
            sets.append("allow_inject=?")
            params.append(1 if _coerce_bool(body["allow_inject"], "allow_inject") else 0)
        if "note" in body:
            sets.append("note=?")
            params.append(str(body["note"])[:200])
    except APIError as exc:
        return _error_response(exc)
    if not sets:
        return _error_response(APIError(400, "invalid_request", "No supported fields were provided."))
    now = int(time.time())
    sets.append("updated_at=?")
    params.append(now)
    conn = _connect()
    try:
        existing = conn.execute("SELECT key FROM licenses WHERE key=?", (license_key,)).fetchone()
        if existing is None:
            return _error_response(APIError(404, "not_found", "License not found."))
        conn.execute(
            f"UPDATE licenses SET {', '.join(sets)} WHERE key=?",
            (*params, license_key),
        )
        detail = _load_license_detail(conn, license_key, now)
    finally:
        conn.close()
    _audit_standalone(ip=_client_ip(), license_key=license_key, action="admin_license_updated")
    return _json_response({"license": detail})


@app.post("/api/admin/licenses/<license_key>/reset-devices")
@_admin_required
def admin_reset_license_devices(license_key):
    body = request.get_json(silent=True)
    if body is None:
        body = {}
    if not isinstance(body, dict):
        return _error_response(APIError(400, "invalid_request", "Request body must be a JSON object."))
    device_id = body.get("device_id")
    if device_id is not None and (not isinstance(device_id, str) or not device_id):
        return _error_response(APIError(400, "invalid_request", "device_id must be a non-empty string."))
    conn = _connect()
    try:
        existing = conn.execute("SELECT key FROM licenses WHERE key=?", (license_key,)).fetchone()
        if existing is None:
            return _error_response(APIError(404, "not_found", "License not found."))
        conn.execute("BEGIN IMMEDIATE")
        try:
            if device_id is not None:
                cursor = conn.execute(
                    "DELETE FROM devices WHERE license_key=? AND device_id=?",
                    (license_key, device_id),
                )
            else:
                cursor = conn.execute("DELETE FROM devices WHERE license_key=?", (license_key,))
            removed = cursor.rowcount
            conn.execute("UPDATE licenses SET updated_at=? WHERE key=?", (int(time.time()), license_key))
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    _audit_standalone(ip=_client_ip(), license_key=license_key, action="admin_devices_reset",
                      detail=f"removed={removed}")
    return _json_response({"ok": True, "removed": int(removed)})


@app.delete("/api/admin/licenses/<license_key>")
@_admin_required
def admin_delete_license(license_key):
    conn = _connect()
    try:
        existing = conn.execute("SELECT key FROM licenses WHERE key=?", (license_key,)).fetchone()
        if existing is None:
            return _error_response(APIError(404, "not_found", "License not found."))
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM devices WHERE license_key=?", (license_key,))
            conn.execute("DELETE FROM licenses WHERE key=?", (license_key,))
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    _audit_standalone(ip=_client_ip(), license_key=license_key, action="admin_license_deleted")
    return _json_response({"ok": True})


@app.post("/api/admin/licenses/bulk-delete")
@_admin_required
def admin_bulk_delete_licenses():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error_response(APIError(400, "invalid_request", "Request body must be a JSON object."))
    raw_keys = body.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        return _error_response(APIError(400, "invalid_request", "keys must be a non-empty list."))
    keys = []
    seen = set()
    for value in raw_keys:
        if not isinstance(value, str) or not value.strip():
            return _error_response(APIError(400, "invalid_request", "keys must contain non-empty strings."))
        key = value.strip()
        if key not in seen:
            seen.add(key)
            keys.append(key)
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            deleted = 0
            for start in range(0, len(keys), 400):
                chunk = keys[start:start + 400]
                placeholders = ",".join("?" for _ in chunk)
                conn.execute(f"DELETE FROM devices WHERE license_key IN ({placeholders})", chunk)
                cursor = conn.execute(f"DELETE FROM licenses WHERE key IN ({placeholders})", chunk)
                deleted += cursor.rowcount
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    _audit_standalone(ip=_client_ip(), action="admin_licenses_bulk_deleted",
                      detail=f"count={deleted}")
    return _json_response({"ok": True, "deleted": int(deleted)})


@app.post("/api/admin/licenses/delete-expired")
@_admin_required
def admin_delete_expired_licenses():
    now = int(time.time())
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            rows = conn.execute(
                "SELECT key FROM licenses WHERE status='active' AND expires_at IS NOT NULL "
                "AND expires_at <= ?",
                (now,),
            ).fetchall()
            keys = [row["key"] for row in rows]
            for start in range(0, len(keys), 400):
                chunk = keys[start:start + 400]
                placeholders = ",".join("?" for _ in chunk)
                conn.execute(f"DELETE FROM devices WHERE license_key IN ({placeholders})", chunk)
                conn.execute(f"DELETE FROM licenses WHERE key IN ({placeholders})", chunk)
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    _audit_standalone(ip=_client_ip(), action="admin_expired_licenses_deleted",
                      detail=f"count={len(keys)}")
    return _json_response({"ok": True, "deleted": len(keys)})


def _sdk_directory():
    configured = os.environ.get("LICENSE_API_SDK_DIR", "").strip()
    candidates = [Path(configured)] if configured else []
    candidates.extend((ROOT / "sdk", ROOT.parent / "sdk"))
    for candidate in candidates:
        if candidate.is_dir():
            return candidate.resolve()
    return (ROOT / "sdk").resolve()


@app.get("/api/admin/sdk/files")
@_admin_required
def admin_list_sdk_files():
    sdk_dir = _sdk_directory()
    if not sdk_dir.is_dir():
        return _json_response({"files": []})
    files = []
    for child in sorted(sdk_dir.iterdir(), key=lambda item: item.name.lower()):
        if not child.is_file() or child.is_symlink() or child.name.startswith("."):
            continue
        stat = child.stat()
        files.append({
            "name": child.name,
            "size": stat.st_size,
            "updated_at": _iso(stat.st_mtime),
        })
    return _json_response({"files": files})


@app.get("/api/admin/sdk/files/<filename>")
@_admin_required
def admin_download_sdk_file(filename):
    if Path(filename).name != filename or filename.startswith("."):
        return _error_response(APIError(404, "not_found", "SDK file not found."))
    sdk_dir = _sdk_directory()
    target = sdk_dir / filename
    if not sdk_dir.is_dir() or not target.is_file() or target.is_symlink():
        return _error_response(APIError(404, "not_found", "SDK file not found."))
    return send_from_directory(str(sdk_dir), filename, as_attachment=True, mimetype="text/plain")


@app.get("/api/admin/signing-keys")
@_admin_required
def admin_list_signing_keys():
    conn = _connect()
    try:
        _active_signing_key(conn)
        rows = conn.execute(
            "SELECT key_id, public_key, active, created_at FROM signing_keys ORDER BY created_at, rowid"
        ).fetchall()
    finally:
        conn.close()
    return _json_response({
        "keys": [
            {
                "key_id": row["key_id"],
                "public_key": row["public_key"],
                "active": bool(row["active"]),
                "created_at": _iso(row["created_at"]),
            }
            for row in rows
        ]
    })


@app.post("/api/admin/signing-keys")
@_admin_required
def admin_create_signing_key():
    body = request.get_json(silent=True)
    if body is None:
        body = {}
    if not isinstance(body, dict):
        return _error_response(APIError(400, "invalid_request", "Request body must be a JSON object."))
    key_id = str(body.get("key_id", "")).strip()
    if not key_id:
        key_id = "k" + secrets.token_hex(4)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", key_id):
        return _error_response(APIError(400, "invalid_request", "key_id must be 1-32 safe characters."))
    private_key = Ed25519PrivateKey.generate()
    seed = private_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    public_b64 = _b64url_encode(
        private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    )
    now = int(time.time())
    conn = _connect()
    try:
        _active_signing_key(conn)
        conn.execute("BEGIN IMMEDIATE")
        try:
            if conn.execute("SELECT key_id FROM signing_keys WHERE key_id=?", (key_id,)).fetchone() is not None:
                conn.execute("ROLLBACK")
                return _error_response(APIError(409, "key_exists", "A signing key with this key_id already exists."))
            conn.execute("UPDATE signing_keys SET active=0")
            conn.execute(
                "INSERT INTO signing_keys(key_id, public_key, private_seed, created_at, active) "
                "VALUES(?,?,?,?,1)",
                (key_id, public_b64, _b64url_encode(seed), now),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    _audit_standalone(ip=_client_ip(), action="admin_signing_key_created", detail=key_id)
    return _json_response({
        "key_id": key_id,
        "public_key": public_b64,
        "active": True,
        "created_at": _iso(now),
    }, 201)


@app.get("/api/admin/audit")
@_admin_required
def admin_list_audit():
    try:
        limit = _parse_optional_int(request.args.get("limit", 100), "limit", 1, 500)
    except APIError as exc:
        return _error_response(exc)
    conn = _connect()
    try:
        rows = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    finally:
        conn.close()
    return _json_response({"audit": [_audit_dict(row) for row in rows]})


@app.after_request
def _security_headers(response):
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("LICENSE_API_PORT", "8787")))
