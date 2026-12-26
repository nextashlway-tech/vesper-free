import Combine
import Foundation
import Security
import UIKit

@MainActor
final class LicenseManager: ObservableObject {
    @Published private(set) var expirationDate: Date?
    @Published private(set) var hasExpiryInformation = false
    @Published private(set) var expiryDateWasProvided = false
    @Published private(set) var lastCheckAttemptAt: Date?
    @Published private(set) var isActive = false
    @Published private(set) var isBusy = false
    @Published private(set) var isLoadingScreen = true
    @Published private(set) var clientSessionRevision = 0
    @Published private(set) var message: String?
    @Published private(set) var contactOwner: String?
    @Published private(set) var securityLocked = false

    private let service = "com.vesper.external-ios.activation"
    private let keyAccount = "license-key"
    private let clientSessionAccount = "vesperdash-client-session"
    private let expirationAccount = "license-expiration"
    private let expiryKnownAccount = "license-expiry-known"
    private let expiryPresentAccount = "license-expiry-present"
    private let lastCheckAccount = "license-last-check-expiry-v2"
    private let legacyDeviceService = "com.vesper.api.instance.v1"
    private let legacyDeviceAccount = "default"
    private var lastAttemptAt: Date?
    private var silentCheckWorkItem: DispatchWorkItem?
    private var silentCheckID: UUID?
    private var activeVerificationID: UUID?
    private var activeContentSessionID: UUID?
    private var integrityTimer: Timer?
    // A single transient integrity hit (flaky sysctl, a system framework
    // path that happens to contain a short tool needle, a proxy toggled
    // by a VPN app) must not permanently lock an innocent user. The dead
    // man switch only fires after the SAME violation is seen on two
    // separate checks at least 2 seconds apart; a clean check in between
    // resets the counter. Real instrumentation stays loaded, so it still
    // triggers within a few seconds.
    private var pendingIntegrityReason: String?
    private var pendingIntegrityFirstSeenAt: Date?
    private var pendingIntegrityStrikes = 0

    private func noteIntegrityViolation(_ reason: String) {
        let now = Date()
        if pendingIntegrityReason == reason,
           let firstSeen = pendingIntegrityFirstSeenAt,
           now.timeIntervalSince(firstSeen) >= 2 {
            pendingIntegrityStrikes += 1
        } else if pendingIntegrityReason != reason {
            pendingIntegrityReason = reason
            pendingIntegrityFirstSeenAt = now
            pendingIntegrityStrikes = 1
        }
        if pendingIntegrityStrikes >= 2 {
            triggerDeadManSwitch(reason: reason)
        } else {
            log("security: integrity hit \(pendingIntegrityStrikes)/2 (\(reason))")
        }
    }

    private func clearPendingIntegrityViolation() {
        pendingIntegrityReason = nil
        pendingIntegrityFirstSeenAt = nil
        pendingIntegrityStrikes = 0
    }

    init() {
        // Never trust a stored key before the server verifies it again.
        isActive = false
        clearLockAfterReinstallIfNeeded()
        securityLocked = string(for: VesperSecurity.securityLockAccount) != nil
        hasExpiryInformation = string(for: expiryKnownAccount) == "true"
        expiryDateWasProvided = string(for: expiryPresentAccount) == "true"
        if let value = string(for: expirationAccount), let timestamp = Double(value) {
            expirationDate = Date(timeIntervalSince1970: timestamp)
        }
        if let value = string(for: lastCheckAccount), let timestamp = Double(value) {
            lastCheckAttemptAt = Date(timeIntervalSince1970: timestamp)
        }
        if string(for: clientSessionAccount) != nil { clientSessionRevision = 1 }
        isLoadingScreen = false
        enforceInstallBinding()
        if securityLocked {
            isActive = false
            message = "Security lock active — reinstall the app"
        } else if let reason = VesperSecurity.integrityViolation() {
            noteIntegrityViolation(reason)
        }
        startIntegrityWatch()
    }

    // MARK: - Runtime integrity & dead man switch

    /// iOS keeps keychain items after the app is deleted. A lock written by a
    /// previous install must not survive a reinstall, so clear it on first launch.
    private func clearLockAfterReinstallIfNeeded() {
        let markerKey = "vesper-install-marker"
        // UserDefaults can survive reinstalls for sideloaded apps (and the
        // marker used to be written even when a lock was present), which
        // leaked locks across installs. Use the install binding token as
        // the marker instead: a fresh install has a different container,
        // so a missing marker reliably means "new install".
        let binding = VesperSecurity.installBindingToken()
        let defaults = UserDefaults.standard
        if defaults.string(forKey: markerKey) == binding {
            return // same install, keep any lock
        }
        if string(for: VesperSecurity.securityLockAccount) != nil {
            delete(VesperSecurity.securityLockAccount)
            log("security: install marker mismatch; cleared stale security lock")
        }
        defaults.set(binding, forKey: markerKey)
    }

    private func startIntegrityWatch() {
        integrityTimer?.invalidate()
        let timer = Timer(timeInterval: 1.5, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.enforceRuntimeIntegrity()
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        integrityTimer = timer
    }

    private func enforceRuntimeIntegrity() {
        guard !securityLocked else { return }
        if let reason = VesperSecurity.integrityViolation() {
            noteIntegrityViolation(reason)
        } else {
            clearPendingIntegrityViolation()
        }
    }

    /// Dead man switch: after a crack/debug/proxy/instrumentation detection all
    /// activation material is destroyed and activation stays disabled.
    func triggerDeadManSwitch(reason: String) {
        securityLocked = true
        save(reason, for: VesperSecurity.securityLockAccount)
        cancelPendingSilentCheck()
        activeVerificationID = nil
        activeContentSessionID = nil
        isBusy = false
        isLoadingScreen = false
        delete(keyAccount)
        delete(clientSessionAccount)
        delete(expirationAccount)
        delete(expiryKnownAccount)
        delete(expiryPresentAccount)
        delete(lastCheckAccount)
        delete(VesperSecurity.bindingAccount)
        expirationDate = nil
        hasExpiryInformation = false
        expiryDateWasProvided = false
        lastCheckAttemptAt = nil
        contactOwner = nil
        clientSessionRevision += 1
        isActive = false
        message = "Security lock active — reinstall the app"
        log("security: dead man switch triggered (\(reason))")
    }

    /// A stored license is valid only for the app identity that activated it.
    private func enforceInstallBinding() {
        let current = VesperSecurity.installBindingToken()
        if let stored = string(for: VesperSecurity.bindingAccount) {
            guard stored == current else {
                log("integrity: install binding mismatch")
                delete(keyAccount)
                delete(clientSessionAccount)
                delete(expirationAccount)
                delete(expiryKnownAccount)
                delete(expiryPresentAccount)
                delete(lastCheckAccount)
                delete(VesperSecurity.bindingAccount)
                expirationDate = nil
                hasExpiryInformation = false
                expiryDateWasProvided = false
                lastCheckAttemptAt = nil
                clientSessionRevision = 0
                isActive = false
                message = "This copy is not valid on this device"
                return
            }
        } else if string(for: keyAccount) != nil {
            save(current, for: VesperSecurity.bindingAccount)
        }
    }

    var hasRememberedKey: Bool { string(for: keyAccount) != nil }

    /// Legacy VesperDash session, retained only for previously issued remote-content sessions.
    func clientSessionToken() -> String? { string(for: clientSessionAccount) }

    func beginLaunchSession() {
        guard !securityLocked else {
            isActive = false
            isLoadingScreen = false
            message = "Security lock active — reinstall the app"
            return
        }
        guard !isBusy else { return }
        guard let key = string(for: keyAccount) else {
            isActive = false
            isLoadingScreen = false
            message = "Key required — enter your access key"
            return
        }
        // Cold launch only: the app has never been activated in this process,
        // so showing the loading/activation screen while we verify is correct.
        // On a warm foreground return we must NOT do this — flipping
        // isActive to false tears down ContentView (SwiftUI destroys its
        // @State, tab selection and scroll position) and rebuilds it from
        // scratch, which looks like the app restarted. Foreground resumes go
        // through revalidateInBackground() instead, which keeps the UI alive.
        guard !isActive else { return }
        cancelPendingSilentCheck()
        activeContentSessionID = nil
        delete(clientSessionAccount)
        clientSessionRevision += 1
        isActive = false
        isLoadingScreen = true
        message = "Checking access key…"
        recordCheckAttempt()
        isBusy = true
        let verificationID = UUID()
        activeVerificationID = verificationID
        verify(key: key, silent: true, verificationID: verificationID)
    }

    /// Foreground-resume revalidation. Unlike beginLaunchSession() this never
    /// flips isActive/isLoadingScreen, never deletes the content session and
    /// never bumps clientSessionRevision up front, so ContentView (and its
    /// tab/navigation state) survives the trip to the background untouched.
    /// A network hiccup keeps the cached activation; only a definitive
    /// server rejection (invalid/expired/banned/not-found) ends the session.
    func revalidateInBackground() {
        guard !securityLocked, !isBusy, isActive else { return }
        guard let key = string(for: keyAccount) else { return }
        isBusy = true
        let verificationID = UUID()
        activeVerificationID = verificationID
        verify(key: key, silent: true, verificationID: verificationID)
    }

    func cancelPendingSilentCheck() {
        silentCheckID = nil
        silentCheckWorkItem?.cancel()
        silentCheckWorkItem = nil
    }

    func activate(key: String) {
        guard !securityLocked else {
            isActive = false
            message = "Security lock active — reinstall the app"
            return
        }
        let trimmed = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isBusy else { return }
        cancelPendingSilentCheck()
        if let lastAttemptAt, Date().timeIntervalSince(lastAttemptAt) < 1 {
            message = "Please wait a moment before trying again"
            return
        }
        lastAttemptAt = Date()
        isBusy = true
        isLoadingScreen = true
        message = "Checking access key…"
        recordCheckAttempt()
        let verificationID = UUID()
        activeVerificationID = verificationID
        verify(key: trimmed, silent: false, verificationID: verificationID)
    }

    func rememberedKey() -> String? { string(for: keyAccount) }

    func refresh() {
        // Already active: silent revalidation without tearing down the UI.
        // Not active yet (cold launch): full launch-session verification.
        if isActive {
            revalidateInBackground()
        } else {
            beginLaunchSession()
        }
    }

    func deactivate() {
        cancelPendingSilentCheck()
        activeVerificationID = nil
        activeContentSessionID = nil
        isBusy = false
        delete(keyAccount)
        delete(clientSessionAccount)
        delete(expirationAccount)
        delete(expiryKnownAccount)
        delete(expiryPresentAccount)
        delete(lastCheckAccount)
        delete(VesperSecurity.bindingAccount)
        expirationDate = nil
        hasExpiryInformation = false
        expiryDateWasProvided = false
        lastCheckAttemptAt = nil
        clientSessionRevision += 1
        isActive = false
        isLoadingScreen = false
        message = "Activation removed from this device"
    }

    private func recordCheckAttempt() {
        let now = Date()
        lastCheckAttemptAt = now
        save(String(now.timeIntervalSince1970), for: lastCheckAccount)
    }

    private func string(for account: String) -> String? {
        string(for: account, service: service)
    }

    private func string(for account: String, service: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func save(_ value: String, for account: String) {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(base as CFDictionary)
        var item = base
        item[kSecValueData as String] = Data(value.utf8)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(item as CFDictionary, nil)
    }

    private func delete(_ account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }

    private func verify(key: String, silent: Bool, verificationID: UUID) {
        if securityLocked { return }
        if let reason = VesperSecurity.integrityViolation() {
            noteIntegrityViolation(reason)
            if securityLocked { return }
            // First strike only: do not block this login attempt, the
            // watcher will confirm or clear it within seconds.
            return
        }
        // Preserve the prior device binding where possible to avoid consuming a new device slot.
        if VesperDeviceID.load() == nil,
           let legacyDeviceID = string(for: legacyDeviceAccount, service: legacyDeviceService) {
            VesperDeviceID.save(legacyDeviceID)
        }

        VesperLicenseSDK.verify(licenseKey: key) { [weak self] result in
            DispatchQueue.main.async {
                guard let self, self.activeVerificationID == verificationID else { return }
                switch result {
                case .success(let sdkState):
                    self.finishVerification(
                        .success(APIState(sdkState: sdkState)),
                        key: key,
                        silent: silent,
                        verificationID: verificationID
                    )
                    self.requestVesperDashContentSession(key: key, sdkState: sdkState)
                case .failure(let error):
                    self.finishVerification(
                        .failure(.sdk(error)),
                        key: key,
                        silent: silent,
                        verificationID: verificationID
                    )
                }
            }
        }
    }

    /// Transient failures (offline, timeout, 5xx/429 after retries) must not
    /// destroy a previously verified activation. Only a definitive server
    /// rejection ends the session. This matters most on foreground resume,
    /// where the radio may still be reconnecting when the check fires.
    private func isTransient(_ error: Error) -> Bool {
        guard let sdkError = error as? VesperSDKError else { return false }
        switch sdkError {
        case .network, .rateLimited:
            return true
        default:
            return false
        }
    }

    private func finishVerification(_ result: Result<APIState, APIError>, key: String, silent: Bool, verificationID: UUID) {
        guard activeVerificationID == verificationID else { return }
        activeVerificationID = nil
        isBusy = false
        isLoadingScreen = false
        switch result {
        case .success(let state):
            expirationDate = state.expiresAt
            hasExpiryInformation = true
            save("true", for: expiryKnownAccount)
            expiryDateWasProvided = state.hasExpiryField
            save(state.hasExpiryField ? "true" : "false", for: expiryPresentAccount)
            if let expirationDate = state.expiresAt {
                save(String(expirationDate.timeIntervalSince1970), for: expirationAccount)
            } else {
                delete(expirationAccount)
            }
            contactOwner = state.contactOwner
            let normalizedStatus = state.status?.lowercased()
            let hasNotExpired = state.expiresAt.map { $0 > Date() } ?? true
            guard state.valid, normalizedStatus != "expired", normalizedStatus != "banned", hasNotExpired else {
                isActive = false
                delete(keyAccount)
                delete(clientSessionAccount)
                delete(expirationAccount)
                delete(expiryKnownAccount)
                delete(expiryPresentAccount)
                delete(VesperSecurity.bindingAccount)
                expirationDate = nil
                hasExpiryInformation = false
                expiryDateWasProvided = false
                clientSessionRevision += 1
                message = state.message ?? "License is not active"
                return
            }
            let wasSameStoredKey = string(for: keyAccount) == key
            save(key, for: keyAccount)
            save(VesperSecurity.installBindingToken(), for: VesperSecurity.bindingAccount)
            // The VESPER SDK validates the license directly but does not issue VesperDash sessions.
            // Keep an existing short-lived session only for its remaining lifetime.
            if let sessionToken = state.sessionToken {
                save(sessionToken, for: clientSessionAccount)
            } else if !wasSameStoredKey {
                delete(clientSessionAccount)
            }
            if let reason = VesperSecurity.integrityViolation() {
                noteIntegrityViolation(reason)
                if securityLocked { return }
                return
            }
            clientSessionRevision += 1
            isActive = true
            if !silent { message = state.message ?? "Activated successfully" }
        case .failure(.sdk(let error)) where isTransient(error):
            // Silent/foreground check hit a temporary network problem:
            // keep the cached activation and content session untouched.
            // On a cold launch there is no cached activation yet, so fall
            // through to the definitive-failure path below.
            if isActive {
                isLoadingScreen = false
                log("license: transient check failure (\(error.localizedDescription)); keeping cached activation")
                return
            }
            isActive = false
            delete(clientSessionAccount)
            clientSessionRevision += 1
            message = error.localizedDescription
            log("license: transient check failure on cold launch; no cached activation to keep")
        case .failure(.sdk(let error)):
            isActive = false
            delete(clientSessionAccount)
            clientSessionRevision += 1
            message = error.localizedDescription
            log("license: direct verification failed; cached activation and content session cleared")
        }
    }

    /// Optional content-only exchange. Failure here never changes VESPER activation state.
    private func requestVesperDashContentSession(key: String, sdkState: VesperLicenseState) {
        guard isActive,
              sdkState.valid,
              let signature = sdkState.sigV2, !signature.isEmpty,
              let license = sdkState.license, license == key,
              let deviceHash = sdkState.deviceHash, deviceHash == VesperDeviceID.hash,
              sdkState.ts != nil,
              let baseURL = URL(string: VesperStringVault.vesperDashClientSessionURL) else { return }

        let requestID = UUID()
        activeContentSessionID = requestID
        let deviceID = VesperDeviceID.current
        let signURL = baseURL.appendingPathComponent("sign")
        let bridgeURL = baseURL.appendingPathComponent("bridge")
        let providerResult: [String: Any] = [
            "valid": sdkState.valid,
            "status": (sdkState.status as Any?) ?? NSNull(),
            "license": license,
            "device_hash": deviceHash,
            "expires_at": (sdkState.expiresAt as Any?) ?? NSNull(),
            "devices_left": (sdkState.devicesLeft as Any?) ?? NSNull(),
            "allow_inject": sdkState.allowInject,
            "ts": (sdkState.ts as Any?) ?? NSNull(),
            "sig_v2": signature
        ]

        var signRequest = URLRequest(url: signURL)
        signRequest.httpMethod = "POST"
        signRequest.timeoutInterval = 10
        signRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        signRequest.httpBody = try? JSONSerialization.data(withJSONObject: [
            "key": key,
            "device_id": deviceID
        ], options: [.sortedKeys, .withoutEscapingSlashes])

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let (signData, signResponse) = try await VesperPinnedSession.shared.data(for: signRequest)
                guard let signHTTP = signResponse as? HTTPURLResponse,
                      (200..<300).contains(signHTTP.statusCode),
                      let signJSON = try JSONSerialization.jsonObject(with: signData) as? [String: Any],
                      let ticket = signJSON["ticket"] as? String,
                      (32...128).contains(ticket.count) else {
                    throw URLError(.badServerResponse)
                }

                var bridgeRequest = URLRequest(url: bridgeURL)
                bridgeRequest.httpMethod = "POST"
                bridgeRequest.timeoutInterval = 10
                bridgeRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
                bridgeRequest.httpBody = try JSONSerialization.data(withJSONObject: [
                    "key": key,
                    "device_id": deviceID,
                    "ticket": ticket,
                    "provider_result": providerResult
                ], options: [.sortedKeys, .withoutEscapingSlashes])

                let (bridgeData, bridgeResponse) = try await VesperPinnedSession.shared.data(for: bridgeRequest)
                guard let bridgeHTTP = bridgeResponse as? HTTPURLResponse,
                      (200..<300).contains(bridgeHTTP.statusCode),
                      let bridgeJSON = try JSONSerialization.jsonObject(with: bridgeData) as? [String: Any],
                      bridgeJSON["valid"] as? Bool == true,
                      let token = bridgeJSON["client_session"] as? String, !token.isEmpty,
                      self.activeContentSessionID == requestID,
                      self.isActive,
                      self.string(for: self.keyAccount) == key else {
                    throw URLError(.badServerResponse)
                }

                self.save(token, for: self.clientSessionAccount)
                self.activeContentSessionID = nil
                self.clientSessionRevision += 1
            } catch {
                guard self.activeContentSessionID == requestID else { return }
                self.activeContentSessionID = nil
                log("patch: content session unavailable; activation remains active")
            }
        }
    }
}

private enum APIError: Error {
    case sdk(VesperSDKError)
}

private struct APIState {
    let valid: Bool
    let status: String?
    let expiresAt: Date?
    let hasExpiryField: Bool
    let contactOwner: String?
    let message: String?
    let sessionToken: String?

    init(sdkState: VesperLicenseState) {
        valid = sdkState.valid
        status = sdkState.status
        contactOwner = nil
        message = sdkState.message
        sessionToken = nil
        let raw = sdkState.expiresAt?.trimmingCharacters(in: .whitespacesAndNewlines)
        hasExpiryField = !(raw?.isEmpty ?? true)
        expiresAt = Self.parseExpiry(raw)
    }

    private static func parseExpiry(_ value: String?) -> Date? {
        guard let value, !value.isEmpty else { return nil }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        var parsed = formatter.date(from: value)
        if parsed == nil {
            formatter.formatOptions = [.withInternetDateTime]
            parsed = formatter.date(from: value)
        }
        if parsed == nil {
            let dateFormatter = DateFormatter()
            dateFormatter.locale = Locale(identifier: "en_US_POSIX")
            dateFormatter.timeZone = TimeZone.current
            for format in ["yyyy-MM-dd'T'HH:mm:ss.SSSZ", "yyyy-MM-dd'T'HH:mm:ssZ", "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd'T'HH:mm:ss.SSS", "yyyy-MM-dd'T'HH:mm:ss", "yyyy-MM-dd"] {
                dateFormatter.dateFormat = format
                if let date = dateFormatter.date(from: value) {
                    parsed = date
                    break
                }
            }
        }
        return parsed
    }
}
