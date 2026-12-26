# VESPER License SDK

Standalone copy of `VesperLicenseSDK.swift` (the app uses
`ThreeOneOSFive/helpers/VesperLicenseSDK.swift`). It talks only to the
**VESPER License API** (`license-api/`).

## Files

- `VesperLicenseSDK.swift` — drop into your app target. Requires `CryptoKit`,
  `CommonCrypto`, `Security`, `CFNetwork` (all system frameworks on iOS).
- `README.md` — this guide.

The VESPER panel has an **SDK** page that lists these files and downloads them
(admin token required). On the server, copy this `sdk/` folder to
`/opt/vesper-license/sdk/` or set `LICENSE_API_SDK_DIR`.

## Configuration

Add these keys to `Info.plist` (the build script injects them automatically):

| Key | Meaning |
| --- | --- |
| `VesperLicenseServerURL` | Primary HTTPS base URL, e.g. `https://license.yourdomain.com` |
| `VesperLicenseServerFallbackURL` | Optional backup HTTPS base URL (double server) |
| `VesperPackageToken` | Package token from the panel (`pkg_...`) |
| `VesperHMACSecret` | Package HMAC secret from the panel |

Response trust anchors are **pinned in code** (`VesperSDKConfig.responsePublicKeys`);
never move them to `Info.plist`. The default key id `rs1` is pinned to the
public key printed by the API (`/api/public-keys`). If you rotate to a new
signing key, copy the new public key into `responsePublicKeys` and rebuild.

## Swift usage

```swift
VesperLicenseSDK.verify(licenseKey: key) { result in
    switch result {
    case .success(let state):
        // state.isActive, state.expiresAt, state.message, state.devicesLeft...
        // state.sigV2 is an optional legacy HMAC proof for VesperDash content sessions.
    case .failure(let error):
        // error.localizedDescription
    }
}

VesperLicenseSDK.check(licenseKey: key) { valid in
    // true only when the server returns a valid, Ed25519-signed V4 response.
}
```

## Objective-C usage

```objc
[VesperSDKBridge configureWithToken:token hmacSecret:secret]; // or serverURL:
[VesperSDKBridge verifyWithLicenseKey:key completion:^(VesperSDKResult *result, NSError *error) {
    // result.isActive, result.expiresAt, result.message
}];
```

## Protocol (VESPER)

Request (`POST /api/sdk/verify` or `/api/sdk/check`):

- Headers: `X-Vesper-Client: VESPER API/3.0 (iOS)`,
  `X-Vesper-Signature-Version: 3`, `X-Vesper-Timestamp`,
  `X-Vesper-Nonce`, `X-Vesper-Body-SHA256`, `X-Vesper-Signature`.
- Canonical string:
  `VESPER-API-SIGNATURE-V3\nPOST\n{path}\n{ts}\n{nonce}\n{bodyHash}\n{token}\n{key}\n{deviceID}`
  signed with HMAC-SHA256 using the package HMAC secret.
- Body JSON keys are sent with sorted keys and no escaped slashes so the
  server's body hash matches the SDK hash.

Response trust:

- Only `response_signature_version == 4` with Ed25519 signature over
  `VESPER-API-RESPONSE-SIGNATURE-V4\n{keyId}\nPOST\n{path}\n{bodyHash}\n{nonce}\n{token}\n{key}\n{deviceID}\n{canonicalPayload}`
  is accepted.
- `canonicalPayload` fields in order: `valid,status,license,device_hash,expires_at,devices_left,allow_inject,ts`.
- The response must be bound to the same `license` key, `device_hash`
  (`sha256(deviceID)`) and a fresh `ts` (±300 s).
- The HMAC secret is never used as a response trust anchor.

## Double server failover

`verify` and `check` try `VesperLicenseServerURL` first, then
`VesperLicenseServerFallbackURL` only when the first server has a transport
error, empty/invalid body, HTTP 408/429 or HTTP 5xx. A signed answer is
returned as-is; an unsigned or bad-signature answer is never accepted from
either server.

## Bulk keys export

In the admin panel (`/admin` → Licenses) the **Export .txt** button downloads
the filtered license keys as `vesper-keys-YYYYMMDD-HHMMSS.txt`. The API route
is:

```http
GET /api/admin/licenses/export?package=NAME&status=active&q=search
X-Admin-Token: <admin token>
```

The response is `text/plain` with `Content-Disposition: attachment` and a
header block (`# VESPER license keys`, `# count: N`) followed by one key per
line.
