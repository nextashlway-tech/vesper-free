# VesperDash

Flask API used by the VESPER iOS client and admin dashboard. Patch files, database state and runtime secrets are kept outside the replaceable application directory.

## Activation and patch-download flow

- License verification is performed directly by the iOS VESPER SDK. A successful SDK response is verified locally before the app marks the license active.
- Separately, the app may exchange that provider proof through `/api/client/session/sign` and `/api/client/session/bridge` to obtain a short-lived session for patch catalog and download routes. The server checks the provider `sig_v2`, freshness, key/device identity, ticket binding and one-time proof use. Failure to issue this content session does not undo SDK activation; it only prevents remote patch catalog/download access.
- Patch manifests, package passwords and `.3105` downloads require `Authorization: Bearer <client_session>`. Logging out revokes the session.
- The package token and HMAC secret are present in the IPA for direct SDK verification and can be extracted by reverse engineering. Short-lived content sessions, rate limits and replay checks reduce abuse but do not make client credentials secret. Keep CI and server values aligned, rotate exposed values, and never store them in source control or chat.

## Credentials

Keep values out of source files and chat. Configure `VESPERDASH_PACKAGE_TOKEN` and `VESPERDASH_HMAC_SECRET` in the root-owned `/etc/vesperdash.env` on the API server. For direct SDK verification, the iOS build also needs GitHub Actions secrets `VESPER_PACKAGE_TOKEN` and `VESPER_HMAC_SECRET`. The HMAC values used by the app and server must match so the server can validate the provider proof for patch sessions. Also configure:

- `VESPERDASH_LICENSE_API_URL` — HTTPS VESPER API base URL.
- `VESPERDASH_PACKAGE_PASSWORDS` — optional JSON array of `.3105` package passwords. Omit it if you no longer serve packages; deployment still works, clients receive no package passwords, and existing package files/catalog entries are left untouched.
- `VESPERDASH_DATA=/opt/vesperdash/data` — persistent database and uploaded files.

Earlier IPA artifacts contained recoverable provider credentials. Rotate/revoke those values at the provider and update both `/etc/vesperdash.env` and GitHub Actions secrets; removing old artifacts cannot invalidate values already copied from them. Any HMAC secret embedded in an IPA is extractable, so rotate it if exposed and do not claim it is protected by obfuscation.

## Deploying the server update and rotating the dashboard password

This repository is private, so anonymous `curl | sudo bash` instructions do not work and must not be used. On the VPS, configure a read-only GitHub Deploy Key (or another non-interactive Git credential) for the normal VPS account, then clone the repository once:

```bash
git clone git@github.com:bilalslaoui2098-hub/extrenal.git ~/extrenal
cd ~/extrenal
bash vesperdash/deploy_from_vps.sh
```

Run the script as the normal VPS user, without `sudo`; it fetches and fast-forwards `main` using that user's GitHub authentication, then invokes the protected deployment steps with `sudo`. The script requires a clean checkout on `main`, runs the server security/catalog tests, backs up the current application, preserves `/opt/vesperdash/data` and `/etc/vesperdash.env`, restarts the service, and verifies health plus protected routes. If deployment checks fail, it rolls back the application.

By default it preserves the existing VESPER API credentials and asks you to type `KEEP-EXPOSED-SECRETS` and `DEPLOY`. Earlier IPA artifacts contained recoverable VESPER credentials; rotating the dashboard admin password does **not** rotate those API credentials. If you have separately updated/revoked both VESPER values in `/etc/vesperdash.env`, run `bash vesperdash/deploy_from_vps.sh --rotate-credentials` and confirm the rotation prompt.

After a successful site deployment, the script creates a strong random dashboard username and password, verifies the login, clears old Vesper admin sessions, and prints the new credentials once in the VPS terminal. Save them securely. The standalone `reset_dashboard_admin.sh` can also be run with `sudo` after the site has already been updated; it uses the installed dashboard file and makes no external download.

## Building the iOS IPA

GitHub Actions builds an unsigned Build 49 IPA on `main` with `VESPER_PACKAGE_TOKEN` and `VESPER_HMAC_SECRET`. The HMAC secret is embedded for direct SDK verification and is extractable from the IPA; never treat it as secret after distribution. Build 42 stores downloaded and imported `.3105` packages and their workspaces in hidden app-private `Library/Application Support/.7c91e4a2/.p` and `.w` subdirectories with iOS file protection. On first launch, existing packages/workspaces are moved from `Documents`, `Documents/Patches`, and `Application Support/PatchProjects`; collisions receive a suffix and source data is not discarded. App-wide Files/Finder sharing is disabled, while in-app import/export remains available. Release builds strip standard debug symbols. These steps deter casual copying but cannot prevent extraction from a jailbroken device or reverse engineering of code/resources shipped in an IPA. The app opens immediately and fetches catalog metadata only. A package downloads only on the first `INJECT`; after SHA-256 verification it is stored in one AES-GCM-encrypted binary cache at `.7c91e4a2/.v/.cache`, with its 256-bit key in Keychain. No standalone `.3105` file remains. Later Inject operations read the package from the vault and decode it into memory; the cache entry is replaced only when its manifest SHA-256 changes or pruned when removed from the catalog. The app executable is not modified because iOS code signing makes post-install changes invalid. After VESPER verifies the license directly, the app optionally exchanges the signed provider proof with VesperDash for a short-lived patch-content session; failure does not undo activation. The token and HMAC secret are extractable, and the HMAC secret must match the VPS setting for provider-proof validation. Rotate exposed values and keep current settings aligned across GitHub Actions and the VPS. These measures raise the cost of casual tampering but do not make a client impossible to reverse engineer. The `INJECT` action uses a compact rounded rectangular button with the same font style as function labels, no download icon, and no separate Inject Status banner; it shows `INJECTING…` while processing. Restore shows an animated `RESTORING…` indicator with a smooth background sweep. On success, the row immediately becomes `ON` without a second tap; the decoded package is released, while only the protected restore receipt/backups remain until `OFF`, when a successful restore discards them. A first catalog sync removes matching remote package caches left by older builds. The SAK executable receives 400 MiB of zero padding during the build, followed by an appended resource payload containing both audio files and reference copies of the two standard app-icon PNGs. The audio files are removed from the app bundle and read from the executable. Release launch checks the `VESPER` display name, bundle folder name and VESPER executable name, and icon PNG contents. On mismatch, a buttonless `Security Alert` appears for 3 seconds and the app then terminates. It does not enforce a fixed `CFBundleIdentifier`, because re-signing tools can rewrite that value automatically; this avoids false positives for users who did not manually modify the app. Unrelated bundle-file changes do not trigger this alert. The IPA is compressed using ZIP level 9. Localization tables are embedded in Swift instead of copied `.lproj` folders. The compressed size depends on app assets and is not guaranteed to be exactly 2 MB.

After a successful workflow, download `VESPER-Build-49-unsigned.ipa` and sign it using the usual process. VESPER directly decides license validity; VesperDash `/api/client/session/sign` and `/bridge` are only used afterward to mint a short-lived session for protected remote patch content.

## API routes

- `GET /health` — service health.
- `POST /api/client/session` — retired; server-to-provider verification is intentionally not exposed because VPS egress is rejected.
- `POST /api/client/session/sign` — rate-limited, short-lived VESPER request signing ticket.
- `POST /api/client/session/bridge` — verify the provider-signed result, consume ticket/proof once and issue a client session.
- `POST /api/client/session/logout` — revoke the authenticated client session.
- `GET /api/patches` and `GET /api/patches/:id/download` — require a valid client Bearer session.
- `GET /api/patches/:id/image`, `/api/settings`, and `/api/resellers` — public display metadata only.
- `POST /api/auth/login` and `/api/admin/*` — existing dashboard authentication and management.

Run server tests locally with:

```bash
python3 -m unittest discover -s vesperdash -v
```
