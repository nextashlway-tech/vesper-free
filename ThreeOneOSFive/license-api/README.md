# VESPER License API

A self-hosted licence verification API for VESPER. It speaks the VESPER
protocol (Signature V3 requests, Signature V4 Ed25519 responses) with the VESPER
SDK (`VesperLicenseSDK.swift`) and replaces the old third-party licensing provider.

## What is better than the old provider setup

- **Asymmetric licence responses only.** Every response is signed with Ed25519
  (V4) and bound to the request nonce, request body hash, licence key and
  device id. Extracting the package HMAC secret from the IPA can no longer
  create a valid licence.
- **Trust anchors are pinned in the app.** `VesperLicenseSDK.swift` never reads
  a public key from `Info.plist`, and it rejects any HMAC (`sig_v2`) response
  fallback: only pinned Ed25519 V4 responses are accepted.
- **Double server (failover).** The app tries `VesperLicenseServerURL` first and
  `VesperLicenseServerFallbackURL` only on transport errors, 408/429 or 5xx.
- **Bulk key export to TXT.** The panel has an **Export .txt** button and the API
  exposes `GET /api/admin/licenses/export?package=&status=&q=` (text/plain
  attachment with one key per line).
- **Request hardening.** Requests must carry the exact body hash, a fresh
  timestamp (default 300 s window) and an unused nonce. Replays are rejected.
- **Rate limits** per IP, licence and device (per minute, configurable).
- **Device slots.** Device limit per licence, device list per licence, admin
  device reset.
- **Lifecycle.** Ban, revoke, delete, fixed expiry, or duration that starts on
  first activation; package on/off switch; `allow_inject` policy.
- **Key rotation.** Multiple Ed25519 signing keys with `response_key_id`.
  The private seed never leaves the server.
- **Audit log** for verify/check/admin actions.
- **Legacy `sig_v2` is opt-in.** `legacy_v2_enabled` is `true` by default only
  so the existing VesperDash bridge keeps working. Set it to `false` after the
  bridge is moved to V4 verification.

## Quick start

```bash
cd license-api
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

export LICENSE_API_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
# First boot only: seed for the key that is pinned in the app as "rs1".
export LICENSE_API_SIGNING_SEED="$(cat .secrets/rs1.seed)"
export LICENSE_API_DATA="$PWD/data"
gunicorn -b 127.0.0.1:8787 --workers 2 --threads 4 server:app
```

The public key for `rs1` is already pinned in
`ThreeOneOSFive/helpers/VesperLicenseSDK.swift`:
`VB1ox2VDrpHJVweQUpeE6WpT2Jrnof8161WJaMDmN2A`.
Keep `.secrets/rs1.seed` private and back up the data directory. After the
first boot the seed is stored in the database, so the environment variable is
optional.

Put the API behind an HTTPS reverse proxy (nginx, Caddy) and set
`LICENSE_API_REQUIRE_HTTPS=1`.

## Create a package and licence keys

```bash
API=https://license.example.com
ADMIN="X-Admin-Token: $LICENSE_API_ADMIN_TOKEN"

# 1. Package (token + hmac_secret are shown here only)
curl -sS -X POST "$API/api/admin/packages" -H "$ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"vesper","legacy_v2_enabled":true}'

# 2. Licence keys (30 days, 2 devices)
curl -sS -X POST "$API/api/admin/licenses" -H "$ADMIN" -H 'Content-Type: application/json' \
  -d '{"package":"vesper","count":5,"duration_days":30,"device_limit":2}'
```

Use the package `token` and `hmac_secret` as the build secrets
`VESPER_PACKAGE_TOKEN` and `VESPER_HMAC_SECRET`, and set
`VESPER_LICENSE_URL=$API`. The build injects them into `Info.plist`.

## Web panel

The same server serves the dark VESPER admin panel at `/` (and `/admin`).
It works fully with this API: sign in with the admin token, then manage
packages, licence keys, devices, signing keys, SDK downloads and the audit log
from the browser. Use **Select all** / **Delete selected** for bulk license
deletion, and **Delete expired** to remove every expired key. There is no
separate build step; the files are in `static/`.

See `DEPLOY.md` for the full VPS guide (systemd, nginx, HTTPS, backups).

## SDK endpoints

Both accept `POST` JSON signed with VESPER Signature V3 headers:
`X-Vesper-Signature-Version: 3`, `X-Vesper-Timestamp`, `X-Vesper-Nonce`,
`X-Vesper-Body-SHA256`, `X-Vesper-Signature`.

| Endpoint | Purpose |
| --- | --- |
| `POST /api/sdk/verify` | Full licence check; activates a device slot. |
| `POST /api/sdk/check` | Lightweight check; device must already be activated. |
| `GET /api/public-keys` | Active/inactive Ed25519 public keys. |
| `GET /healthz` | Liveness probe. |

Responses always carry `valid`, `status`, `license`, `device_hash`,
`expires_at`, `devices_left`, `allow_inject`, `ts`,
`response_signature_version: 4`, `response_key_id`, `response_signature`.
Denials for valid requests are signed too (`valid:false`, `status` such as
`invalid_license`, `expired`, `banned`, `revoked`, `device_limit`).

Request failures return HTTP 4xx with `{ "valid": false, "status": "...",
"message": "..." }`: `signature_v3_required`, `signature_expired`,
`body_hash_mismatch`, `invalid_signature`, `replay`, `invalid_token`,
`invalid_package`, `rate_limited`, `https_required`.

## Admin endpoints

All admin calls require `X-Admin-Token: <LICENSE_API_ADMIN_TOKEN>`.

| Method | Path | Action |
| --- | --- | --- |
| POST | `/api/admin/packages` | Create package; returns `token` and `hmac_secret`. |
| GET | `/api/admin/packages` | List packages (secrets hidden). |
| PATCH | `/api/admin/packages/<id>` | `active`, `legacy_v2_enabled`. |
| POST | `/api/admin/packages/<id>/rotate-secret` | New `hmac_secret`. |
| POST | `/api/admin/licenses` | Create keys: `package`, `count`, `duration_days`, `device_limit`, `allow_inject`, `expires_at`, `note`. |
| GET | `/api/admin/licenses?package=...` | List licences. |
| GET | `/api/admin/licenses/<key>` | Licence detail + devices. |
| PATCH | `/api/admin/licenses/<key>` | `status` (`active`/`banned`/`revoked`), `expires_at`, `duration_days`, `device_limit`, `allow_inject`, `note`. |
| POST | `/api/admin/licenses/<key>/reset-devices` | Remove all devices, or one with `{"device_id":"..."}`. |
| DELETE | `/api/admin/licenses/<key>` | Delete licence and its devices. |
| POST | `/api/admin/licenses/bulk-delete` | Delete selected keys: `{"keys":["VSP-..."]}` (max 500). |
| POST | `/api/admin/licenses/delete-expired` | Delete every expired licence and its devices. |
| GET | `/api/admin/licenses/export` | Download filtered keys as a `.txt` file (`package`, `status`, `q`). |
| GET | `/api/admin/sdk/files` | List SDK files on the server. |
| GET | `/api/admin/sdk/files/<name>` | Download one SDK file. |
| GET | `/api/admin/signing-keys` | List signing keys. |
| POST | `/api/admin/signing-keys` | Generate a new key (`{"key_id":"rs2"}`), then pin its `public_key` in the app. |
| GET | `/api/admin/audit?limit=100` | Recent audit events. |

Key rotation: call `POST /api/admin/signing-keys`, copy `public_key` into
`VesperSDKConfig.responsePublicKeys` in the app, rebuild and publish. The
server signs with the newest active key.

## SDK

The standalone SDK source and integration guide are in `sdk/`
(`sdk/VesperLicenseSDK.swift`, `sdk/README.md`); the app copy lives at
`ThreeOneOSFive/helpers/VesperLicenseSDK.swift`. The panel **SDK** page lists
and downloads these files. On the server, keep them in `/opt/vesper-license/sdk/`
(the deploy guide copies them) or set `LICENSE_API_SDK_DIR`.

## Tests

```bash
cd license-api
python -m unittest test_server -v
```

## Notes

- The API is compatible with the VESPER iOS client. The app's `sig_v2` is still
  needed by the VesperDash bridge until that bridge verifies V4; keep
  `legacy_v2_enabled: true` for now.
- Store package secrets and `.secrets/rs1.seed` outside git and rotate them if
  they leak.
