import UIKit
import Darwin
import MachO
import CryptoKit
import Security
import CommonCrypto

public final class VesperSDKConfig {

    /// Returns a clean HTTPS base URL, or nil when the candidate is missing/unsafe.
    static func validHTTPSBase(_ raw: String?) -> String? {
        guard let value = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty,
              let url = URL(string: value),
              url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil else { return nil }
        return value.hasSuffix("/") ? String(value.dropLast()) : value
    }

    /// Primary server first, backup server second (double server failover).
    /// Only transport errors, rate limits and 5xx responses fail over; a signed
    /// answer from either server is never replaced by an unsigned answer.
    public static var serverURLs: [String] = {
        var result: [String] = []
        for key in ["VesperLicenseServerURL", "VesperLicenseServerFallbackURL"] {
            if let raw = Bundle.main.object(forInfoDictionaryKey: key) as? String,
               let base = validHTTPSBase(raw), !result.contains(base) {
                result.append(base)
            }
        }
        return result
    }()

    public static var token: String = {
        Bundle.main.object(forInfoDictionaryKey: "VesperPackageToken") as? String ?? ""
    }()

    public static var hmacSecret: String = {
        Bundle.main.object(forInfoDictionaryKey: "VesperHMACSecret") as? String ?? ""
    }()

    public static var heartbeatSeconds: Int = 300

    // Response signing keys are pinned in code. Never load trust anchors from Info.plist:
    // anyone who repackages the IPA controls that file and could swap in their own key.
    public static let responsePublicKeys: [String: String] = [
        "rs1": "VB1ox2VDrpHJVweQUpeE6WpT2Jrnof8161WJaMDmN2A"
    ]
}

public struct VesperLicenseState: Decodable {
    public let valid: Bool
    public let status: String?
    public let package: String?
    public let license: String?
    public let expiresAt: String?
    public let durationDays: Int?
    public let deviceHash: String?
    public let checksLeft: Int?
    public let devicesLeft: Int?
    public let allowInject: Bool
    public let signature: String?
    public let sigV2: String?
    public let responseSignatureVersion: Int?
    public let responseKeyId: String?
    public let responseSignature: String?
    public let ts: Int?
    public let message: String?

    public var isActive: Bool { valid && status != "expired" && status != "banned" }
    public var expiresDate: Date? {
        guard let s = expiresAt else { return nil }
        let f = ISO8601DateFormatter()
        return f.date(from: s)
    }
}

public enum VesperSDKError: LocalizedError {
    case noCredentials
    case unsignedResponse
    case missingSignature
    case badSignature
    case keyNotFound
    case banned(String?)
    case expired
    case deviceLimit(Int)
    case invalidPackage
    case rateLimited
    case ipBanned
    case network(String)
    case serverMessage(String)

    public var errorDescription: String? {
        switch self {
        case .noCredentials:            return "SDK not configured — ask the owner for your token + HMAC secret."
        case .unsignedResponse:         return "VESPER response signature could not be verified — check API signing/version configuration."
        case .missingSignature:         return "Missing HMAC signature."
        case .badSignature:             return "Invalid HMAC signature — wrong secret."
        case .keyNotFound:              return "License key not found."
        case .banned(let r):            return "License banned." + (r.map { " " + $0 } ?? "")
        case .expired:                  return "License expired."
        case .deviceLimit(let n):       return "Device limit reached (\(n) devices)."
        case .invalidPackage:           return "Unknown or inactive package."
        case .rateLimited:              return "Too many attempts. Try later."
        case .ipBanned:                 return "Your network is blocked."
        case .network(let m):           return "Connection failed: \(m)"
        case .serverMessage(let m):     return m
        }
    }
}

private enum VesperRuntimeDylibs {
    static func names() -> [String] {
        let trusted = ["/system/library/", "/usr/lib/", "/private/preboot/", "/system/applications/"]
        let appBundle = Bundle.main.bundlePath.lowercased()
        var result = [String]()
        for i in 0..<_dyld_image_count() {
            guard let c = _dyld_get_image_name(i) else { continue }
            let path = String(cString: c).lowercased()
            guard path.hasSuffix(".dylib") && !trusted.contains(where: { path.hasPrefix($0) }) else { continue }
            let name = URL(fileURLWithPath: path).lastPathComponent
            // IPA-embedded frameworks are not external injected dylibs.
            if !appBundle.isEmpty && path.hasPrefix(appBundle) { continue }
            if !name.isEmpty && !result.contains(name) { result.append(name) }
        }
        return result
    }
}

enum VesperDeviceID {
    static let service = "com.vesper.deviceid"
    static let account = "main"

    static var current: String {
        if let existing = load() { return existing }
        let id = UUID().uuidString
        save(id)
        return id
    }

    static func load() -> String? {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data,
              let str = String(data: data, encoding: .utf8) else { return nil }
        return str
    }

    static func save(_ id: String) {
        SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ] as CFDictionary)
        let data = id.data(using: .utf8)!
        SecItemAdd([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data
        ] as CFDictionary, nil)
    }

    static var hash: String { VesperSDKCrypto.sha256(current) }
}

enum VesperSDKCrypto {
    static func hmacSha256(_ message: String, secret: String) -> String {
        let key = secret.data(using: .utf8)!
        let messageData = Data(message.utf8)
        var mac = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        key.withUnsafeBytes { kPtr in
            messageData.withUnsafeBytes { mPtr in
                CCHmac(UInt32(kCCHmacAlgSHA256), kPtr.baseAddress!, key.count, mPtr.baseAddress!, messageData.count, &mac)
            }
        }
        return mac.map { String(format: "%02x", $0) }.joined()
    }

    static func sha256(_ s: String) -> String {
        let data = Data(s.utf8)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    static func v3Headers(method: String, path: String, body: [String: Any], token: String, key: String, deviceID: String, secret: String) -> [String: String] {
        let now = String(Int(Date().timeIntervalSince1970))
        var random = [UInt8](repeating: 0, count: 18)
        _ = SecRandomCopyBytes(kSecRandomDefault, random.count, &random)
        let nonce = Data(random).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let bodyData = (try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data()
        let bodyHash = SHA256.hash(data: bodyData).map { String(format: "%02x", $0) }.joined()
        let canonical = ["VESPER-API-SIGNATURE-V3", method.uppercased(), path, now, nonce, bodyHash, token, key, deviceID].joined(separator: "\n")
        return ["X-Vesper-Signature-Version": "3", "X-Vesper-Timestamp": now, "X-Vesper-Nonce": nonce, "X-Vesper-Body-SHA256": bodyHash, "X-Vesper-Signature": hmacSha256(canonical, secret: secret)]
    }

    static let responseFields = ["valid", "status", "license", "device_hash",
                                "expires_at", "devices_left", "allow_inject", "ts"]

    static func canonicalPayload(_ json: [String: Any]) -> String {
        responseFields.map { field -> String in
            guard let v = json[field], !(v is NSNull) else { return "\(field)=" }

            if CFGetTypeID(v as CFTypeRef) == CFBooleanGetTypeID() {
                return "\(field)=\(((v as? Bool) ?? false) ? "true" : "false")"
            }
            if let n = v as? NSNumber { return "\(field)=\(n.stringValue)" }
            return "\(field)=\(v)"
        }.joined(separator: "&")
    }

    static func base64URLData(_ value: String) -> Data? {
        var raw = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        raw += String(repeating: "=", count: (4 - raw.count % 4) % 4)
        return Data(base64Encoded: raw)
    }

    static func responseV4Canonical(json: [String: Any], method: String, path: String, bodyHash: String, nonce: String, token: String, key: String, deviceID: String, keyId: String) -> String {
        ["VESPER-API-RESPONSE-SIGNATURE-V4", keyId, method.uppercased(), path, bodyHash, nonce, token, key, deviceID, canonicalPayload(json)].joined(separator: "\n")
    }

    static func verifyResponseV4(json: [String: Any], method: String, path: String, bodyHash: String, nonce: String, token: String, key: String, deviceID: String) -> Bool {
        guard let version = json["response_signature_version"] as? Int, version == 4,
              let keyId = json["response_key_id"] as? String,
              let configuredKey = VesperSDKConfig.responsePublicKeys[keyId],
              let signature = json["response_signature"] as? String,
              let signatureData = base64URLData(signature),
              let publicKeyData = base64URLData(configuredKey),
              let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyData),
              json["license"] as? String == key,
              json["device_hash"] as? String == sha256(deviceID),
              let rawTimestamp = json["ts"] as? NSNumber,
              CFGetTypeID(rawTimestamp) != CFBooleanGetTypeID() else { return false }
        var timestamp = rawTimestamp.doubleValue
        if timestamp > 10_000_000_000 { timestamp /= 1000.0 }
        guard abs(Date().timeIntervalSince1970 - timestamp) <= 300 else { return false }
        let canonical = responseV4Canonical(json: json, method: method, path: path, bodyHash: bodyHash, nonce: nonce, token: token, key: key, deviceID: deviceID, keyId: keyId)
        return publicKey.isValidSignature(signatureData, for: Data(canonical.utf8))
    }
}

private func VesperHardwareModelIdentifier() -> String {
    var info = utsname()
    uname(&info)
    let machineSize = MemoryLayout.size(ofValue: info.machine)
    return withUnsafePointer(to: &info.machine) {
        $0.withMemoryRebound(to: CChar.self, capacity: machineSize) {
            String(cString: $0)
        }
    }
}

// MARK: - TLS certificate pinning (SPKI SHA-256)

/// Pins the SubjectPublicKeyInfo of api.vesperdash.com so a rogue or
/// compromised CA certificate cannot MITM the license/content servers.
/// Only that host is enforced; every other host keeps the system trust.
/// Rotation safety: leaf pin + current intermediate pin + backup root pin.
/// When the server certificate rotates, update the leaf pin in the next
/// app build BEFORE the old leaf expires (see cert expiry Feb 2027).
enum VesperPinnedSession {
    static let pinnedHost = "api.vesperdash.com"
    static let spkiPinsBase64: Set<String> = [
        "nDnJUy+JYUxFk4ltkSQioWZyfUbvseBz84Z0AFfhYl0=",   // leaf vesperdash.com (P-256)
        "s/tdAOmUzd8syaTuqfgGvFcn6DzA5Cmb+Vby1ST+U3Y=",   // intermediate YE2 (P-384)
        "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=",   // ISRG Root X1 (backup)
    ]

    private static func derLength(_ length: Int) -> Data {
        if length < 128 { return Data([UInt8(length)]) }
        var value = length
        var bytes: [UInt8] = []
        while value > 0 { bytes.insert(UInt8(value & 0xFF), at: 0); value >>= 8 }
        return Data([UInt8(0x80 | bytes.count)] + bytes)
    }

    private static func rsaSPKI(fromPKCS1 pkcs1: Data) -> Data {
        let algorithm = Data([0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00])
        var bitString = Data([0x03])
        bitString.append(derLength(pkcs1.count + 1))
        bitString.append(0x00)
        bitString.append(pkcs1)
        var body = algorithm
        body.append(bitString)
        var spki = Data([0x30])
        spki.append(derLength(body.count))
        spki.append(body)
        return spki
    }

    private static func spkiPrefix(forKey key: SecKey) -> Data? {
        let attributes = SecKeyCopyAttributes(key) as? [CFString: Any]
        let keyTypeDescription = attributes?[kSecAttrKeyType].map { String(describing: $0) } ?? ""
        let keySize = (attributes?[kSecAttrKeySizeInBits] as? NSNumber)?.intValue ?? 0
        let ecPrefixByBits: [Int: [UInt8]] = [
            256: [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00],
            384: [0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00],
            521: [0x30, 0x81, 0x9B, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23, 0x03, 0x81, 0x86, 0x00],
        ]
        if keyTypeDescription == String(describing: kSecAttrKeyTypeEC), let prefix = ecPrefixByBits[keySize] {
            return Data(prefix)
        }
        if keyTypeDescription == String(describing: kSecAttrKeyTypeEC) {
            return nil // unknown EC curve: fail closed for the pinned host
        }
        if keyTypeDescription == String(describing: kSecAttrKeyTypeRSA) {
            return Data() // marker: build RSA SPKI from the PKCS#1 blob
        }
        // Ed25519 keys report their type differently across OS versions;
        // detect them by the fixed 32-byte external representation instead.
        if keySize == 0 {
            return Data([0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00])
        }
        return nil
    }

    static func spkiSHA256Base64(forCertificate certificate: SecCertificate) -> String? {
        guard let key = SecCertificateCopyKey(certificate) else { return nil }
        guard let prefix = spkiPrefix(forKey: key) else { return nil }
        var error: Unmanaged<CFError>?
        guard let raw = SecKeyCopyExternalRepresentation(key, &error) as Data? else { return nil }
        let spki = prefix.isEmpty ? rsaSPKI(fromPKCS1: raw) : prefix + raw
        return Data(SHA256.hash(data: spki)).base64EncodedString()
    }

    static func isPinnedTrustValid(_ trust: SecTrust, host: String) -> Bool {
        var evaluationError: CFError?
        guard SecTrustEvaluateWithError(trust, &evaluationError) else { return false }
        guard host.lowercased() == pinnedHost else { return true }
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] else { return false }
        for certificate in chain {
            if let pin = spkiSHA256Base64(forCertificate: certificate), spkiPinsBase64.contains(pin) {
                return true
            }
        }
        return false
    }

    private final class PinningDelegate: NSObject, URLSessionDelegate {
        func urlSession(_ session: URLSession,
                        didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
                  let trust = challenge.protectionSpace.serverTrust,
                  !challenge.protectionSpace.host.isEmpty else {
                completionHandler(.performDefaultHandling, nil)
                return
            }
            if VesperPinnedSession.isPinnedTrustValid(trust, host: challenge.protectionSpace.host) {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
        }
    }

    private static let delegate = PinningDelegate()

    /// Shared session with pinning enforced for api.vesperdash.com.
    static let shared: URLSession = {
        let configuration = URLSessionConfiguration.default
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }()

    /// Ephemeral session with pinning, for package downloads.
    static func ephemeral() -> URLSession {
        URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
    }

    /// Attaches pinning to an existing ephemeral configuration.
    static func pinned(_ configuration: URLSessionConfiguration) -> URLSession {
        URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }
}

public enum VesperLicenseSDK {

    @discardableResult
    public static func verify(licenseKey key: String,
                              completion: @escaping (Result<VesperLicenseState, VesperSDKError>) -> Void) -> URLSessionTask?
    {
        guard !VesperSDKConfig.token.isEmpty, !VesperSDKConfig.hmacSecret.isEmpty else {
            completion(.failure(.noCredentials)); return nil
        }
        let urls = VesperSDKConfig.serverURLs
        guard !urls.isEmpty else {
            completion(.failure(.network("license server is not configured"))); return nil
        }
        return attemptVerify(key: key, urls: urls, urlIndex: 0, completion: completion)
    }

    private static func attemptVerify(key: String, urls: [String], urlIndex: Int,
                                      completion: @escaping (Result<VesperLicenseState, VesperSDKError>) -> Void) -> URLSessionTask?
    {
        let deviceID = VesperDeviceID.current
        let dylibs = VesperRuntimeDylibs.names()
        let body: [String: Any] = [
            "token": VesperSDKConfig.token,
            "key": key,
            "device_id": deviceID,
            "udid": VesperDeviceID.hash,
            "device_name": UIDevice.current.name,
            "system_info": "\(UIDevice.current.systemName) \(UIDevice.current.systemVersion)",
            "os_info": UIDevice.current.systemVersion,
            "model_identifier": VesperHardwareModelIdentifier(),
            "dylibs": String(dylibs.count),
            "dylib_names": dylibs,
        ]
        let path = "/api/sdk/verify"
        guard let url = URL(string: urls[urlIndex] + path) else {
            return advanceVerify(key: key, urls: urls, nextIndex: urlIndex + 1, error: .network("bad url"), completion: completion)
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("VESPER API/3.0 (iOS)", forHTTPHeaderField: "X-Vesper-Client")
        let headers = VesperSDKCrypto.v3Headers(method: "POST", path: path, body: body, token: VesperSDKConfig.token, key: key, deviceID: deviceID, secret: VesperSDKConfig.hmacSecret)
        for (name, value) in headers { req.setValue(value, forHTTPHeaderField: name) }
        req.httpBody = try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes])
        req.timeoutInterval = 20
        let bodyHash = req.value(forHTTPHeaderField: "X-Vesper-Body-SHA256") ?? ""
        let nonce = req.value(forHTTPHeaderField: "X-Vesper-Nonce") ?? ""

        let task = VesperPinnedSession.shared.dataTask(with: req) { data, response, err in
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            let failoverEligible = err != nil || response == nil || status >= 500 || status == 429 || status == 408
            if let err = err {
                _ = advanceVerify(key: key, urls: urls, nextIndex: urlIndex + 1, error: .network(err.localizedDescription), completion: completion)
                return
            }
            guard let data = data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                _ = advanceVerify(key: key, urls: urls, nextIndex: urlIndex + 1, error: .network("empty response"), completion: completion)
                return
            }
            let state = VesperLicenseSDK.decode(json)

            // Only asymmetric Signature V4 responses are trusted. The HMAC secret
            // ships inside the app and must never be a licence trust anchor.
            guard VesperSDKCrypto.verifyResponseV4(json: json,
                                                    method: "POST",
                                                    path: path,
                                                    bodyHash: bodyHash,
                                                    nonce: nonce,
                                                    token: VesperSDKConfig.token,
                                                    key: key,
                                                    deviceID: deviceID) else {
                if failoverEligible {
                    _ = advanceVerify(key: key, urls: urls, nextIndex: urlIndex + 1, error: .unsignedResponse, completion: completion)
                } else {
                    completion(.failure(.unsignedResponse))
                }
                return
            }
            completion(.success(state))
        }
        task.resume()
        return task
    }

    @discardableResult
    private static func advanceVerify(key: String, urls: [String], nextIndex: Int, error: VesperSDKError,
                                      completion: @escaping (Result<VesperLicenseState, VesperSDKError>) -> Void) -> URLSessionTask? {
        guard nextIndex < urls.count else {
            completion(.failure(error)); return nil
        }
        return attemptVerify(key: key, urls: urls, urlIndex: nextIndex, completion: completion)
    }

    @discardableResult
    public static func check(licenseKey key: String,
                             completion: @escaping (Bool) -> Void) -> URLSessionTask?
    {
        guard !VesperSDKConfig.token.isEmpty, !VesperSDKConfig.hmacSecret.isEmpty else {
            completion(false); return nil
        }
        let urls = VesperSDKConfig.serverURLs
        guard !urls.isEmpty else { completion(false); return nil }
        return attemptCheck(key: key, urls: urls, urlIndex: 0, completion: completion)
    }

    private static func attemptCheck(key: String, urls: [String], urlIndex: Int,
                                     completion: @escaping (Bool) -> Void) -> URLSessionTask?
    {
        let deviceID = VesperDeviceID.current
        let dylibs = VesperRuntimeDylibs.names()
        let body: [String: Any] = [
            "token": VesperSDKConfig.token,
            "key": key,
            "device_id": deviceID,
            "dylibs": String(dylibs.count),
            "dylib_names": dylibs,
        ]
        let path = "/api/sdk/check"
        guard let url = URL(string: urls[urlIndex] + path) else {
            return advanceCheck(key: key, urls: urls, nextIndex: urlIndex + 1, completion: completion)
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("VESPER API/3.0 (iOS)", forHTTPHeaderField: "X-Vesper-Client")
        let headers = VesperSDKCrypto.v3Headers(method: "POST", path: path, body: body, token: VesperSDKConfig.token, key: key, deviceID: deviceID, secret: VesperSDKConfig.hmacSecret)
        for (name, value) in headers { req.setValue(value, forHTTPHeaderField: name) }
        req.httpBody = try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes])
        req.timeoutInterval = 15
        let bodyHash = req.value(forHTTPHeaderField: "X-Vesper-Body-SHA256") ?? ""
        let nonce = req.value(forHTTPHeaderField: "X-Vesper-Nonce") ?? ""
        let task = VesperPinnedSession.shared.dataTask(with: req) { data, response, err in
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            if err != nil || response == nil || !(200..<300).contains(status) {
                _ = advanceCheck(key: key, urls: urls, nextIndex: urlIndex + 1, completion: completion)
                return
            }
            guard let data = data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                _ = advanceCheck(key: key, urls: urls, nextIndex: urlIndex + 1, completion: completion)
                return
            }
            guard json["valid"] as? Bool == true else { completion(false); return }
            guard VesperSDKCrypto.verifyResponseV4(json: json,
                                                    method: "POST",
                                                    path: path,
                                                    bodyHash: bodyHash,
                                                    nonce: nonce,
                                                    token: VesperSDKConfig.token,
                                                    key: key,
                                                    deviceID: deviceID) else {
                completion(false); return
            }
            completion(true)
        }
        task.resume()
        return task
    }

    @discardableResult
    private static func advanceCheck(key: String, urls: [String], nextIndex: Int,
                                     completion: @escaping (Bool) -> Void) -> URLSessionTask? {
        guard nextIndex < urls.count else { completion(false); return nil }
        return attemptCheck(key: key, urls: urls, urlIndex: nextIndex, completion: completion)
    }

    static func decode(_ json: [String: Any]) -> VesperLicenseState {
        let s = { (k: String) -> String? in json[k] as? String }
        return VesperLicenseState(
            valid: json["valid"] as? Bool ?? false,
            status: s("status"),
            package: s("package"),
            license: s("license"),
            expiresAt: s("expires_at"),
            durationDays: json["duration_days"] as? Int,
            deviceHash: s("device_hash"),
            checksLeft: json["checks_left"] as? Int,
            devicesLeft: json["devices_left"] as? Int,
            allowInject: json["allow_inject"] as? Bool ?? false,
            signature: s("signature"),
            sigV2: s("sig_v2"),
            responseSignatureVersion: json["response_signature_version"] as? Int,
            responseKeyId: s("response_key_id"),
            responseSignature: s("response_signature"),
            ts: json["ts"] as? Int,
            message: s("message")
        )
    }
}

@objc(VesperSDKResult)
public final class VesperSDKResult: NSObject {
    @objc public let valid: Bool
    @objc public let status: String?
    @objc public let packageName: String?
    @objc public let licenseKey: String?
    @objc public let expiresAt: String?
    @objc public let durationDays: Int
    @objc public let deviceHash: String?
    @objc public let checksLeft: Int
    @objc public let allowInject: Bool
    @objc public let message: String?
    @objc public var isActive: Bool { valid && status != "expired" && status != "banned" }

    init(_ state: VesperLicenseState) {
        valid = state.valid
        status = state.status
        packageName = state.package
        licenseKey = state.license
        expiresAt = state.expiresAt
        durationDays = state.durationDays ?? 0
        deviceHash = state.deviceHash
        checksLeft = state.checksLeft ?? 0
        allowInject = state.allowInject
        message = state.message
    }
}

@objc(VesperSDKBridge)
public final class VesperSDKBridge: NSObject {
    @objc public static func configure(withToken token: String, hmacSecret secret: String) {
        VesperSDKConfig.token = token
        VesperSDKConfig.hmacSecret = secret
    }

    @objc public static func configure(withToken token: String, hmacSecret secret: String, serverURL url: String) {
        configure(withToken: token, hmacSecret: secret)
        if let base = VesperSDKConfig.validHTTPSBase(url) {
            VesperSDKConfig.serverURLs = [base]
        }
    }

    @objc public static func verify(withLicenseKey key: String, completion: @escaping (VesperSDKResult?, Error?) -> Void) -> URLSessionTask? {
        VesperLicenseSDK.verify(licenseKey: key) { result in
            switch result {
            case .success(let s): completion(VesperSDKResult(s), nil)
            case .failure(let e): completion(nil, e as Error)
            }
        }
    }

    @objc public static func check(withLicenseKey key: String, completion: @escaping (Bool) -> Void) -> URLSessionTask? {
        VesperLicenseSDK.check(licenseKey: key, completion: completion)
    }

    @objc public static func deviceIDHash() -> String { VesperDeviceID.hash }
}
