"""Tests for the VESPER License API."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TEST_ROOT = Path(tempfile.mkdtemp(prefix="license-api-test-"))
os.environ["LICENSE_API_DATA"] = str(TEST_ROOT / "data")
os.environ["LICENSE_API_ADMIN_TOKEN"] = "test-admin-token"
os.environ["LICENSE_API_SIGNING_SEED"] = ""
sys.path.insert(0, str(Path(__file__).resolve().parent))
import server  # noqa: E402

server.app.config.update(TESTING=True)
ADMIN_HEADERS = {"X-Admin-Token": "test-admin-token"}

FIELDS = (
    "valid", "status", "license", "device_hash", "expires_at",
    "devices_left", "allow_inject", "ts",
)


def b64url_decode(value):
    raw = value.replace("-", "+").replace("_", "/")
    raw += "=" * ((4 - len(raw) % 4) % 4)
    return base64.b64decode(raw)


def signature_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else str(value)
    return str(value)


def canonical_payload(payload):
    parts = []
    for field in FIELDS:
        value = payload.get(field)
        parts.append(f"{field}=" if value is None else f"{field}={signature_value(value)}")
    return "&".join(parts)


class LicenseAPITestBase(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(TEST_ROOT / "data", ignore_errors=True)
        server._DB_INITIALIZED.clear()
        token_patcher = patch.object(server, "ADMIN_TOKEN", "test-admin-token")
        token_patcher.start()
        self.addCleanup(token_patcher.stop)
        self.client = server.app.test_client()
        self.package = self.create_package("test")
        self.device_id = "00000000-0000-4000-8000-000000000001"

    # -- helpers ----------------------------------------------------------

    def create_package(self, name, legacy_v2_enabled=False):
        response = self.client.post(
            "/api/admin/packages",
            json={"name": name, "legacy_v2_enabled": legacy_v2_enabled},
            headers=ADMIN_HEADERS,
        )
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        return response.get_json()["package"]

    def create_license(self, package_name="test", **fields):
        body = {"package": package_name}
        body.update(fields)
        response = self.client.post("/api/admin/licenses", json=body, headers=ADMIN_HEADERS)
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        return response.get_json()["licenses"][0]["key"]

    def sdk_body(self, package, key, device_id, **extra):
        body = {
            "token": package["token"],
            "key": key,
            "device_id": device_id,
            "udid": hashlib.sha256(device_id.encode()).hexdigest(),
            "device_name": "Test iPhone",
            "system_info": "iOS 26.5",
            "os_info": "26.5",
            "model_identifier": "iPhone17,1",
            "dylibs": "0",
            "dylib_names": [],
        }
        body.update(extra)
        return body

    def signed_post(self, path, body, package, key, device_id, *,
                    timestamp=None, nonce=None, tamper_signature=False, send_raw=None):
        raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        body_hash = hashlib.sha256(raw).hexdigest()
        ts = int(time.time()) if timestamp is None else int(timestamp)
        nonce_value = nonce or secrets.token_urlsafe(18)
        canonical = "\n".join((
            "VESPER-API-SIGNATURE-V3", "POST", path, str(ts), nonce_value,
            body_hash, package["token"], key, device_id,
        ))
        signature = hmac.new(
            package["hmac_secret"].encode(), canonical.encode(), hashlib.sha256
        ).hexdigest()
        if tamper_signature:
            signature = ("0" if signature[0] != "0" else "1") + signature[1:]
        headers = {
            "Content-Type": "application/json",
            "X-VESPER-Signature-Version": "3",
            "X-VESPER-Timestamp": str(ts),
            "X-VESPER-Nonce": nonce_value,
            "X-VESPER-Body-SHA256": body_hash,
            "X-VESPER-Signature": signature,
        }
        payload_bytes = raw if send_raw is None else send_raw
        response = self.client.post(path, data=payload_bytes, headers=headers)
        meta = {
            "body_hash": body_hash,
            "nonce": nonce_value,
            "timestamp": ts,
            "token": package["token"],
            "key": key,
            "device_id": device_id,
        }
        return response, meta

    def verify(self, package, key, device_id, **kwargs):
        path = "/api/sdk/verify"
        body = self.sdk_body(package, key, device_id)
        return self.signed_post(path, body, package, key, device_id, **kwargs)

    def check(self, package, key, device_id, **kwargs):
        path = "/api/sdk/check"
        body = self.sdk_body(package, key, device_id)
        return self.signed_post(path, body, package, key, device_id, **kwargs)

    def assert_v4(self, payload, meta, path):
        self.assertEqual(payload.get("response_signature_version"), 4, payload)
        key_id = payload.get("response_key_id")
        self.assertIsInstance(key_id, str)
        public_keys = {
            row["key_id"]: row["public_key"]
            for row in self.client.get("/api/public-keys").get_json()["keys"]
        }
        self.assertIn(key_id, public_keys)
        canonical = "\n".join((
            "VESPER-API-RESPONSE-SIGNATURE-V4", key_id, "POST", path,
            meta["body_hash"], meta["nonce"], meta["token"], meta["key"],
            meta["device_id"], canonical_payload(payload),
        ))
        signature = b64url_decode(payload["response_signature"])
        Ed25519PublicKey.from_public_bytes(
            b64url_decode(public_keys[key_id])
        ).verify(signature, canonical.encode())

    def assert_v4_bound(self, payload, meta, path):
        """Verify the V4 bound statement that the bridge can check against a ticket."""
        key_id = payload.get("response_key_id")
        bound = payload.get("response_signature_v4_bound")
        self.assertIsNotNone(bound, "response_signature_v4_bound is missing")
        self.assertIsInstance(bound, str)
        public_keys = {
            row["key_id"]: row["public_key"]
            for row in self.client.get("/api/public-keys").get_json()["keys"]
        }
        self.assertIn(key_id, public_keys)
        request_block = {
            "method": "POST",
            "path": path,
            "timestamp": meta["timestamp"],
            "nonce": meta["nonce"],
            "body_hash": meta["body_hash"],
            "package_token": meta["token"],
            "key": meta["key"],
            "device_id": meta["device_id"],
        }
        bound_canonical = "\n".join((
            "VESPER-API-RESPONSE-SIGNATURE-V4-BOUND", key_id,
            request_block["method"], request_block["path"],
            request_block["body_hash"], request_block["nonce"],
            request_block["package_token"], request_block["key"],
            request_block["device_id"], canonical_payload(payload),
        ))
        Ed25519PublicKey.from_public_bytes(
            b64url_decode(public_keys[key_id])
        ).verify(b64url_decode(bound), bound_canonical.encode())


class VerifyTests(LicenseAPITestBase):
    def test_verify_success_is_signed_v4_and_bound_to_request(self):
        key = self.create_license(device_limit=2)
        response, meta = self.verify(self.package, key, self.device_id)
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["valid"])
        self.assertEqual(payload["status"], "active")
        self.assertEqual(payload["license"], key)
        self.assertEqual(payload["device_hash"], hashlib.sha256(self.device_id.encode()).hexdigest())
        self.assertEqual(payload["devices_left"], 1)
        self.assertTrue(payload["allow_inject"])
        self.assertNotIn("sig_v2", payload)
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        self.assert_v4(payload, meta, "/api/sdk/verify")
        self.assert_v4_bound(payload, meta, "/api/sdk/verify")

    def test_verify_v4_bound_includes_request_fingerprint(self):
        """The V4 bound signature must be computable only from the real request fields."""
        key = self.create_license()
        response, meta = self.verify(self.package, key, self.device_id)
        payload = response.get_json()
        self.assertTrue(payload["valid"])
        self.assert_v4_bound(payload, meta, "/api/sdk/verify")
        # A bound statement built with a different nonce must NOT verify with the
        # stored signature (this is what the bridge checks against the ticket).
        wrong_nonce = "different-nonce-value"
        key_id = payload["response_key_id"]
        public_keys = {
            row["key_id"]: row["public_key"]
            for row in self.client.get("/api/public-keys").get_json()["keys"]
        }
        wrong_canonical = "\n".join((
            "VESPER-API-RESPONSE-SIGNATURE-V4-BOUND", key_id,
            "POST", "/api/sdk/verify",
            meta["body_hash"], wrong_nonce,
            meta["token"], meta["key"], meta["device_id"],
            canonical_payload(payload),
        ))
        with self.assertRaises(Exception):
            Ed25519PublicKey.from_public_bytes(b64url_decode(public_keys[key_id])).verify(
                b64url_decode(payload["response_signature_v4_bound"]), wrong_canonical.encode()
            )

    def test_verify_rejects_bad_signature(self):
        key = self.create_license()
        response, _ = self.verify(self.package, key, self.device_id, tamper_signature=True)
        self.assertEqual(response.status_code, 401)
        payload = response.get_json()
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["status"], "invalid_signature")

    def test_verify_rejects_tampered_body(self):
        key = self.create_license()
        path = "/api/sdk/verify"
        body = self.sdk_body(self.package, key, self.device_id)
        other = self.sdk_body(self.package, key, self.device_id, device_name="Other")
        tampered_raw = json.dumps(other, separators=(",", ":"), sort_keys=True).encode()
        response, _ = self.signed_post(
            path, body, self.package, key, self.device_id, send_raw=tampered_raw
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["status"], "body_hash_mismatch")

    def test_verify_rejects_stale_timestamp(self):
        key = self.create_license()
        response, _ = self.verify(self.package, key, self.device_id, timestamp=int(time.time()) - 301)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["status"], "signature_expired")

    def test_verify_rejects_replayed_nonce(self):
        key = self.create_license()
        nonce = secrets.token_urlsafe(18)
        first, _ = self.verify(self.package, key, self.device_id, nonce=nonce)
        self.assertEqual(first.status_code, 200)
        second, _ = self.verify(self.package, key, self.device_id, nonce=nonce)
        self.assertEqual(second.status_code, 409)
        self.assertEqual(second.get_json()["status"], "replay")

    def test_verify_rejects_wrong_package_token(self):
        key = self.create_license()
        other = self.create_package("other")
        response, _ = self.verify(other, key, self.device_id)
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["status"], "invalid_license")

    def test_verify_unknown_license_returns_signed_denial(self):
        response, meta = self.verify(self.package, "VSP-AAAA-BBBB-CCCC-DDDD", self.device_id)
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["status"], "invalid_license")
        self.assert_v4(payload, meta, "/api/sdk/verify")

    def test_verify_denies_expired_license(self):
        key = self.create_license()
        patch_response = self.client.patch(
            f"/api/admin/licenses/{key}",
            json={"expires_at": int(time.time()) - 10},
            headers=ADMIN_HEADERS,
        )
        self.assertEqual(patch_response.status_code, 200)
        response, meta = self.verify(self.package, key, self.device_id)
        payload = response.get_json()
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["status"], "expired")
        self.assert_v4(payload, meta, "/api/sdk/verify")

    def test_verify_denies_banned_and_revoked_license(self):
        key = self.create_license()
        for status_value in ("banned", "revoked"):
            self.client.patch(
                f"/api/admin/licenses/{key}",
                json={"status": status_value},
                headers=ADMIN_HEADERS,
            )
            response, meta = self.verify(self.package, key, self.device_id)
            payload = response.get_json()
            self.assertFalse(payload["valid"])
            self.assertEqual(payload["status"], status_value)
            self.assert_v4(payload, meta, "/api/sdk/verify")

    def test_verify_enforces_device_limit_and_reset_allows_new_device(self):
        key = self.create_license(device_limit=1)
        first, _ = self.verify(self.package, key, self.device_id)
        self.assertTrue(first.get_json()["valid"])
        self.assertEqual(first.get_json()["devices_left"], 0)

        second_device = "00000000-0000-4000-8000-000000000002"
        second, meta = self.verify(self.package, key, second_device)
        payload = second.get_json()
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["status"], "device_limit")
        self.assert_v4(payload, meta, "/api/sdk/verify")

        reset = self.client.post(
            f"/api/admin/licenses/{key}/reset-devices", json={}, headers=ADMIN_HEADERS
        )
        self.assertEqual(reset.status_code, 200)
        self.assertEqual(reset.get_json()["removed"], 1)

        third, _ = self.verify(self.package, key, second_device)
        self.assertTrue(third.get_json()["valid"])

    def test_verify_starts_duration_on_first_activation(self):
        key = self.create_license(duration_days=2)
        before = self.client.get(f"/api/admin/licenses/{key}", headers=ADMIN_HEADERS).get_json()["license"]
        self.assertIsNone(before["expires_at"])

        response, _ = self.verify(self.package, key, self.device_id)
        payload = response.get_json()
        self.assertTrue(payload["valid"])
        self.assertIsNotNone(payload["expires_at"])
        expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        self.assertAlmostEqual(
            expires.timestamp(), time.time() + 2 * 86400, delta=60
        )

        again, _ = self.verify(self.package, key, self.device_id)
        self.assertEqual(again.get_json()["expires_at"], payload["expires_at"])

    def test_verify_rejects_disabled_package(self):
        key = self.create_license()
        self.client.patch(
            f"/api/admin/packages/{self.package['id']}",
            json={"active": False},
            headers=ADMIN_HEADERS,
        )
        response, _ = self.verify(self.package, key, self.device_id)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["status"], "invalid_package")

    def test_verify_rate_limit(self):
        key = self.create_license()
        saved = dict(server.RATE_LIMITS)
        server.RATE_LIMITS["verify_key"] = 2
        try:
            first, _ = self.verify(self.package, key, self.device_id)
            second, _ = self.verify(self.package, key, self.device_id)
            third, _ = self.verify(self.package, key, self.device_id)
        finally:
            server.RATE_LIMITS.clear()
            server.RATE_LIMITS.update(saved)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(third.status_code, 429)
        self.assertEqual(third.get_json()["status"], "rate_limited")

    def test_legacy_sig_v2_only_when_enabled(self):
        legacy_package = self.create_package("legacy", legacy_v2_enabled=True)
        key = self.create_license(package_name="legacy")
        response, _ = self.verify(legacy_package, key, self.device_id)
        payload = response.get_json()
        self.assertTrue(payload["valid"])
        expected = hmac.new(
            legacy_package["hmac_secret"].encode(),
            canonical_payload(payload).encode(),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(payload["sig_v2"], expected)

    def test_sig_v2_uses_content_proof_secret_when_configured(self):
        legacy_package = self.create_package("legacy-proof", legacy_v2_enabled=True)
        key = self.create_license(package_name="legacy-proof")
        with patch.object(server, "CONTENT_PROOF_SECRET", "server-only-content-proof"):
            response, _ = self.verify(legacy_package, key, self.device_id)
        payload = response.get_json()
        self.assertTrue(payload["valid"])
        expected = hmac.new(
            b"server-only-content-proof",
            canonical_payload(payload).encode(),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(payload["sig_v2"], expected)
        leaked = hmac.new(
            legacy_package["hmac_secret"].encode(),
            canonical_payload(payload).encode(),
            hashlib.sha256,
        ).hexdigest()
        self.assertNotEqual(payload["sig_v2"], leaked)

    def test_check_ok_and_unregistered_device(self):
        key = self.create_license()
        unregistered, meta = self.check(self.package, key, self.device_id)
        payload = unregistered.get_json()
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["status"], "device_not_registered")
        self.assert_v4(payload, meta, "/api/sdk/check")

        ok, _ = self.verify(self.package, key, self.device_id)
        self.assertTrue(ok.get_json()["valid"])
        checked, meta = self.check(self.package, key, self.device_id)
        payload = checked.get_json()
        self.assertTrue(payload["valid"])
        self.assertEqual(payload["status"], "active")
        self.assert_v4(payload, meta, "/api/sdk/check")

    def test_check_rejects_bad_signature(self):
        key = self.create_license()
        response, _ = self.check(self.package, key, self.device_id, tamper_signature=True)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["status"], "invalid_signature")


class AdminAndKeyTests(LicenseAPITestBase):
    def test_admin_requires_token(self):
        self.assertEqual(self.client.get("/api/admin/packages").status_code, 401)
        response = self.client.get(
            "/api/admin/packages", headers={"X-Admin-Token": "wrong"}
        )
        self.assertEqual(response.status_code, 401)
        response = self.client.get("/api/admin/packages", headers=ADMIN_HEADERS)
        self.assertEqual(response.status_code, 200)
        listed = response.get_json()["packages"]
        self.assertEqual(len(listed), 1)
        self.assertNotIn("hmac_secret", listed[0])
        self.assertNotIn("token", listed[0])

    def test_package_creation_returns_secrets_once_and_name_is_unique(self):
        self.assertEqual(len(self.package["token"]), 52)
        self.assertEqual(len(self.package["hmac_secret"]), 64)
        duplicate = self.client.post(
            "/api/admin/packages", json={"name": "test"}, headers=ADMIN_HEADERS
        )
        self.assertEqual(duplicate.status_code, 409)

    def test_rotate_secret_invalidates_old_secret(self):
        key = self.create_license()
        rotated = self.client.post(
            f"/api/admin/packages/{self.package['id']}/rotate-secret", headers=ADMIN_HEADERS
        )
        self.assertEqual(rotated.status_code, 200)
        new_package = rotated.get_json()["package"]
        self.assertNotEqual(new_package["hmac_secret"], self.package["hmac_secret"])
        old_response, _ = self.verify(self.package, key, self.device_id)
        self.assertEqual(old_response.status_code, 401)
        new_response, _ = self.verify(new_package, key, self.device_id)
        self.assertEqual(new_response.status_code, 200)
        self.assertTrue(new_response.get_json()["valid"])

    def test_signing_key_rotation(self):
        key = self.create_license()
        rotated = self.client.post(
            "/api/admin/signing-keys", json={"key_id": "rs2"}, headers=ADMIN_HEADERS
        )
        self.assertEqual(rotated.status_code, 201, rotated.get_data(as_text=True))
        new_public = rotated.get_json()["public_key"]
        response, meta = self.verify(self.package, key, self.device_id)
        payload = response.get_json()
        self.assertEqual(payload["response_key_id"], "rs2")
        self.assert_v4(payload, meta, "/api/sdk/verify")
        keys = {
            row["key_id"]: row
            for row in self.client.get("/api/public-keys").get_json()["keys"]
        }
        self.assertEqual(keys["rs2"]["public_key"], new_public)
        self.assertFalse(keys["rs1"]["active"])
        self.assertTrue(keys["rs2"]["active"])

    def test_license_patch_and_delete(self):
        key = self.create_license(device_limit=1)
        patched = self.client.patch(
            f"/api/admin/licenses/{key}",
            json={"device_limit": 5, "allow_inject": False, "note": "vip"},
            headers=ADMIN_HEADERS,
        )
        self.assertEqual(patched.status_code, 200)
        detail = patched.get_json()["license"]
        self.assertEqual(detail["device_limit"], 5)
        self.assertFalse(detail["allow_inject"])
        self.assertEqual(detail["note"], "vip")

        deleted = self.client.delete(f"/api/admin/licenses/{key}", headers=ADMIN_HEADERS)
        self.assertEqual(deleted.status_code, 200)
        missing = self.client.get(f"/api/admin/licenses/{key}", headers=ADMIN_HEADERS)
        self.assertEqual(missing.status_code, 404)

    def test_delete_expired_keys(self):
        expired_key = self.create_license(device_limit=1)
        lifetime_key = self.create_license()
        banned_expired_key = self.create_license()
        activated, _ = self.verify(self.package, expired_key, self.device_id)
        self.assertTrue(activated.get_json()["valid"])
        self.client.patch(
            f"/api/admin/licenses/{expired_key}",
            json={"expires_at": int(time.time()) - 10},
            headers=ADMIN_HEADERS,
        )
        self.client.patch(
            f"/api/admin/licenses/{banned_expired_key}",
            json={"status": "banned", "expires_at": int(time.time()) - 10},
            headers=ADMIN_HEADERS,
        )
        response = self.client.post(
            "/api/admin/licenses/delete-expired", json={}, headers=ADMIN_HEADERS
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["deleted"], 1)
        self.assertEqual(
            self.client.get(f"/api/admin/licenses/{expired_key}", headers=ADMIN_HEADERS).status_code,
            404,
        )
        self.assertEqual(
            self.client.get(f"/api/admin/licenses/{lifetime_key}", headers=ADMIN_HEADERS).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(f"/api/admin/licenses/{banned_expired_key}", headers=ADMIN_HEADERS).status_code,
            200,
        )
        overview = self.client.get("/api/admin/overview", headers=ADMIN_HEADERS).get_json()
        self.assertEqual(overview["devices"]["total"], 0)
        audit = self.client.get("/api/admin/audit?limit=20", headers=ADMIN_HEADERS).get_json()["audit"]
        self.assertIn("admin_expired_licenses_deleted", [row["action"] for row in audit])
        self.assertEqual(
            self.client.post("/api/admin/licenses/delete-expired", json={}).status_code, 401
        )

    def test_bulk_delete_selected_keys(self):
        kept_key = self.create_license()
        first_key = self.create_license(device_limit=1)
        second_key = self.create_license()
        activated, _ = self.verify(self.package, first_key, self.device_id)
        self.assertTrue(activated.get_json()["valid"])
        response = self.client.post(
            "/api/admin/licenses/bulk-delete",
            json={"keys": [first_key, second_key, "VSP-NOPE-NOPE-NOPE-NOPE"]},
            headers=ADMIN_HEADERS,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["deleted"], 2)
        self.assertEqual(
            self.client.get(f"/api/admin/licenses/{first_key}", headers=ADMIN_HEADERS).status_code, 404
        )
        self.assertEqual(
            self.client.get(f"/api/admin/licenses/{second_key}", headers=ADMIN_HEADERS).status_code, 404
        )
        self.assertEqual(
            self.client.get(f"/api/admin/licenses/{kept_key}", headers=ADMIN_HEADERS).status_code, 200
        )
        overview = self.client.get("/api/admin/overview", headers=ADMIN_HEADERS).get_json()
        self.assertEqual(overview["devices"]["total"], 0)
        empty = self.client.post(
            "/api/admin/licenses/bulk-delete", json={"keys": []}, headers=ADMIN_HEADERS
        )
        self.assertEqual(empty.status_code, 400)
        invalid = self.client.post(
            "/api/admin/licenses/bulk-delete", json={"keys": [""]}, headers=ADMIN_HEADERS
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(
            self.client.post("/api/admin/licenses/bulk-delete", json={"keys": [kept_key]}).status_code,
            401,
        )

    def test_admin_sdk_files_and_download(self):
        listing = self.client.get("/api/admin/sdk/files", headers=ADMIN_HEADERS)
        self.assertEqual(listing.status_code, 200)
        names = [row["name"] for row in listing.get_json()["files"]]
        self.assertIn("VesperLicenseSDK.swift", names)
        self.assertIn("README.md", names)
        download = self.client.get(
            "/api/admin/sdk/files/VesperLicenseSDK.swift", headers=ADMIN_HEADERS
        )
        self.assertEqual(download.status_code, 200)
        self.assertIn("text/plain", download.headers.get("Content-Type", ""))
        self.assertIn("attachment", download.headers.get("Content-Disposition", ""))
        self.assertIn("VesperLicenseSDK", download.get_data(as_text=True))
        self.assertEqual(self.client.get("/api/admin/sdk/files").status_code, 401)
        missing = self.client.get("/api/admin/sdk/files/agent.py", headers=ADMIN_HEADERS)
        self.assertEqual(missing.status_code, 404)
        traversal = self.client.get(
            "/api/admin/sdk/files/..%2Fserver.py", headers=ADMIN_HEADERS
        )
        self.assertEqual(traversal.status_code, 404)

    def test_export_keys_as_txt(self):
        active_key = self.create_license(device_limit=2, note="vip batch")
        banned_key = self.create_license()
        self.client.patch(
            f"/api/admin/licenses/{banned_key}", json={"status": "banned"}, headers=ADMIN_HEADERS
        )
        response = self.client.get(
            "/api/admin/licenses/export?package=test&status=active", headers=ADMIN_HEADERS
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/plain", response.headers.get("Content-Type", ""))
        self.assertIn('attachment; filename="vesper-keys-', response.headers.get("Content-Disposition", ""))
        self.assertIn(".txt", response.headers.get("Content-Disposition", ""))
        lines = response.get_data(as_text=True).splitlines()
        self.assertEqual(lines[0], active_key)
        self.assertFalse(any(line.startswith("#") for line in lines))
        self.assertIn(active_key, lines)
        self.assertNotIn(banned_key, lines)

        search = self.client.get("/api/admin/licenses/export?q=vip%20batch", headers=ADMIN_HEADERS)
        self.assertIn(active_key, search.get_data(as_text=True))
        self.assertNotIn(banned_key, search.get_data(as_text=True))

        full = self.client.get("/api/admin/licenses/export", headers=ADMIN_HEADERS)
        self.assertIn(banned_key, full.get_data(as_text=True))

        self.assertEqual(self.client.get("/api/admin/licenses/export").status_code, 401)
        bad = self.client.get("/api/admin/licenses/export?status=nope", headers=ADMIN_HEADERS)
        self.assertEqual(bad.status_code, 400)

    def test_create_and_bulk_delete_over_500_keys(self):
        response = self.client.post(
            "/api/admin/licenses",
            json={"package": "test", "count": 600},
            headers=ADMIN_HEADERS,
        )
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        keys = response.get_json()["keys"]
        self.assertEqual(len(keys), 600)
        self.assertEqual(len(set(keys)), 600)

        deleted = self.client.post(
            "/api/admin/licenses/bulk-delete",
            json={"keys": keys},
            headers=ADMIN_HEADERS,
        )
        self.assertEqual(deleted.status_code, 200, deleted.get_data(as_text=True))
        self.assertEqual(deleted.get_json()["deleted"], 600)

    def test_audit_log_records_verify(self):
        key = self.create_license()
        self.verify(self.package, key, self.device_id)
        audit = self.client.get("/api/admin/audit?limit=20", headers=ADMIN_HEADERS).get_json()["audit"]
        actions = [row["action"] for row in audit]
        self.assertIn("verify_ok", actions)
        self.assertIn("admin_licenses_created", actions)
        verify_rows = [row for row in audit if row["action"] == "verify_ok"]
        self.assertEqual(verify_rows[0]["license_key"], key)

    def test_overview_and_dashboard_page(self):
        key = self.create_license(device_limit=2)
        self.verify(self.package, key, self.device_id)
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        page_html = page.get_data(as_text=True)
        self.assertIn("VESPER", page_html)
        self.assertIn("delete-expired-btn", page_html)
        self.assertIn("select-all-btn", page_html)
        self.assertIn("view-sdk", page_html)
        self.assertEqual(self.client.get("/static/app.js").status_code, 200)
        self.assertEqual(self.client.get("/static/styles.css").status_code, 200)
        self.assertEqual(self.client.get("/api/admin/overview").status_code, 401)
        response = self.client.get("/api/admin/overview", headers=ADMIN_HEADERS)
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["packages"]["total"], 1)
        self.assertEqual(data["licenses"]["total"], 1)
        self.assertEqual(data["licenses"]["active"], 1)
        self.assertEqual(data["devices"]["total"], 1)
        self.assertEqual(len(data["signing_keys"]), 1)
        self.assertTrue(any(row["action"] == "verify_ok" for row in data["recent_audit"]))

    def test_https_can_be_required(self):
        key = self.create_license()
        with patch.object(server, "REQUIRE_HTTPS", True):
            response, _ = self.verify(self.package, key, self.device_id)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["status"], "https_required")


if __name__ == "__main__":
    unittest.main()
