import Foundation
import Darwin
import MachO
import UIKit
import CryptoKit
import CFNetwork

// Darwin does not expose ptrace through the Swift overlay on iOS; bind the C symbol directly.
@_silgen_name("ptrace")
private func vesperRawPtrace(_ request: Int32, _ pid: Int32, _ addr: UnsafeMutableRawPointer?, _ data: Int32) -> Int32

/// Runtime hardening for VESPER (anti-crack).
/// - Anti-debug: PT_DENY_ATTACH, P_TRACED, parent-process name (debugserver/lldb/IDA/Frida), dyld env.
/// - Anti-proxy / anti-MITM: system HTTP/HTTPS/SOCKS proxy settings and proxy environment variables.
/// - Anti-IDA / anti-Frida / anti-Cycript / anti-SSL-Kill-Switch: loaded images and tool paths.
/// - Anti-clone: binds the stored license to the running app identity.
/// - Dead man switch is triggered by LicenseManager when `integrityViolation()` is non-nil.
enum VesperSecurity {
    private static let stateLock = NSLock()
    private static var installed = false
    private static var installedParentNameSubstrings: [String] = []
    private static let keychainService = "com.vesper.external-ios.activation"
    static let bindingAccount = "vesper-install-binding"
    static let securityLockAccount = "vesper-dead-man-lock"

    static func install() {
        stateLock.lock()
        if installed {
            stateLock.unlock()
            return
        }
        installed = true
        stateLock.unlock()

        // Touch decoy material so the linker keeps it in the release binary.
        _ = VesperCredentialCache.checksum()

        #if !DEBUG && !targetEnvironment(simulator)
        denyDebuggerAttachment()
        #endif
    }

    /// Install the server-provided parent-process name substrings used by the
    /// anti-debug parent check. Empty server values fall back to the built-in
    /// defaults below, so the check is never silently disabled just because
    /// the release policy could not be fetched (or was never configured).
    static func installInstrumentationConfiguration(signatures: [String], toolPaths: [String], parentNameSubstrings: [String] = []) {
        stateLock.lock()
        installedSignatures = signatures.isEmpty ? defaultSignatures : signatures
        installedToolPaths = toolPaths.isEmpty ? defaultToolPaths : toolPaths
        installedParentNameSubstrings = parentNameSubstrings.isEmpty ? defaultParentSubstrings : parentNameSubstrings
        stateLock.unlock()
    }

    // MARK: - Unified integrity state

    /// Returns a short reason when the runtime looks tampered with, otherwise nil.
    static func integrityViolation() -> String? {
        if debuggerViolation() != nil { return "debugger" }
        if proxyConfigured() { return "proxy" }
        if instrumentationViolation() != nil { return "instrumentation" }
        return nil
    }

    static var isCompromised: Bool { integrityViolation() != nil }

    // MARK: - Anti debug

    #if !targetEnvironment(simulator)
    private static func denyDebuggerAttachment() {
        // PT_DENY_ATTACH == 31 on Darwin.
        _ = vesperRawPtrace(31, 0, nil, 0)
    }
    #endif

    private static func debuggerViolation() -> String? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        let result = mib.withUnsafeMutableBufferPointer { pointer in
            sysctl(pointer.baseAddress, UInt32(pointer.count), &info, &size, nil, 0)
        }
        if result == 0 && (info.kp_proc.p_flag & P_TRACED) != 0 {
            return "debugger"
        }

        // Parent process name: checked against the server-provided list.
        // When the list is empty this check is skipped; PT_DENY_ATTACH and
        // P_TRACED remain the primary anti-debug controls.
        let ppid = getppid()
        if ppid > 1 {
            stateLock.lock()
            let parentSubstrings = installedParentNameSubstrings
            stateLock.unlock()
            if !parentSubstrings.isEmpty {
                var parentInfo = kinfo_proc()
                var parentSize = MemoryLayout<kinfo_proc>.stride
                var parentMib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, ppid]
                let parentResult = parentMib.withUnsafeMutableBufferPointer { pointer in
                    sysctl(pointer.baseAddress, UInt32(pointer.count), &parentInfo, &parentSize, nil, 0)
                }
                if parentResult == 0 {
                    var parentComm = parentInfo.kp_proc.p_comm
                    let parentCommSize = MemoryLayout.size(ofValue: parentComm)
                    let name = withUnsafePointer(to: &parentComm) { pointer in
                        pointer.withMemoryRebound(to: CChar.self, capacity: parentCommSize) {
                            String(cString: $0)
                        }
                    }.lowercased()
                    for needle in parentSubstrings where Self.processNameMatchesTool(name: name, needle: needle) {
                        return "debugger-parent"
                    }
                }
            }
        }

        // DYLD environment tampering check (no tool-name strings).
        for (name, value) in ProcessInfo.processInfo.environment {
            let lowerName = name.lowercased()
            if lowerName.hasPrefix("dyld_") || lowerName == "ld_preload" || lowerName == "ld_library_path" {
                if !value.isEmpty { return "dyld-environment" }
            }
        }
        return nil
    }

    // MARK: - Anti proxy / anti MITM

    private static func proxyConfigured() -> Bool {
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
            if let value = ProcessInfo.processInfo.environment[key], !value.isEmpty { return true }
        }
        guard let rawSettings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
            return false
        }
        for key in ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "FTPEnable", "RTSPEnable", "GopherEnable"] {
            if (rawSettings[key] as? NSNumber)?.intValue ?? 0 != 0 { return true }
        }
        for key in ["HTTPProxy", "HTTPSProxy", "SOCKSProxy"] {
            if let host = rawSettings[key] as? String, !host.isEmpty { return true }
        }
        if let scoped = rawSettings["__SCOPED__"] as? [String: Any] {
            for (_, value) in scoped {
                guard let perInterface = value as? [String: Any] else { continue }
                for key in ["HTTPEnable", "HTTPSEnable", "SOCKSEnable"] {
                    if (perInterface[key] as? NSNumber)?.intValue ?? 0 != 0 { return true }
                }
                for key in ["HTTPProxy", "HTTPSProxy", "SOCKSProxy"] {
                    if let host = perInterface[key] as? String, !host.isEmpty { return true }
                }
            }
        }
        return false
    }

    // MARK: - Anti instrumentation / anti IDA / anti Frida (server-driven)

    private static var installedSignatures: [String] = []
    private static var installedToolPaths: [String] = []

    // Built-in fallbacks (XOR-obfuscated like bindingSalt so the plain tool
    // names do not appear in `strings` output). These make anti-Frida /
    // anti-debugserver / anti-IDA protection active from the first launch,
    // before any server release policy arrives. The server can still
    // override them with its own lists via installInstrumentationConfiguration.
    private static let defaultSignatures: [String] = [
        _decode([60, 40, 51, 62, 59]),
        _decode([61, 59, 62, 61, 63, 46]),
        _decode([57, 35, 57, 40, 51, 42, 46]),
        _decode([41, 47, 56, 41, 46, 40, 59, 46, 63]),
        _decode([63, 54, 54, 63, 49, 51, 46]),
        _decode([54, 51, 56, 50, 53, 53, 49, 63, 40]),
        _decode([41, 47, 56, 41, 46, 51, 46, 47, 46, 63]),
        _decode([46, 45, 63, 59, 49, 51, 52, 48, 63, 57, 46]),
        _decode([40, 53, 57, 49, 63, 46, 56, 53, 53, 46, 41, 46, 40, 59, 42]),
        _decode([62, 63, 56, 47, 61, 41, 63, 40, 44, 63, 40]),
        _decode([54, 54, 62, 56])
    ]

    private static let defaultToolPaths: [String] = [
        _decode([117, 47, 41, 40, 117, 41, 56, 51, 52, 117, 60, 40, 51, 62, 59, 119, 41, 63, 40, 44, 63, 40]),
        _decode([117, 47, 41, 40, 117, 56, 51, 52, 117, 60, 40, 51, 62, 59, 119, 41, 63, 40, 44, 63, 40]),
        _decode([117, 47, 41, 40, 117, 54, 53, 57, 59, 54, 117, 56, 51, 52, 117, 60, 40, 51, 62, 59, 119, 41, 63, 40, 44, 63, 40]),
        _decode([117, 44, 59, 40, 117, 48, 56, 117, 47, 41, 40, 117, 56, 51, 52, 117, 60, 40, 51, 62, 59, 119, 41, 63, 40, 44, 63, 40]),
        _decode([117, 44, 59, 40, 117, 48, 56, 117, 47, 41, 40, 117, 56, 51, 52, 117, 62, 63, 56, 47, 61, 41, 63, 40, 44, 63, 40]),
        _decode([117, 47, 41, 40, 117, 56, 51, 52, 117, 62, 63, 56, 47, 61, 41, 63, 40, 44, 63, 40])
    ]

    private static let defaultParentSubstrings: [String] = [
        _decode([62, 63, 56, 47, 61, 41, 63, 40, 44, 63, 40]),
        _decode([54, 54, 62, 56]),
        _decode([60, 40, 51, 62, 59]),
        _decode([61, 62, 56]),
        _decode([57, 35, 57, 40, 51, 42, 46]),
        _decode([51, 62, 59, 42, 40, 53]),
        _decode([61, 50, 51, 62, 40, 59])
    ]

    private static func instrumentationViolation() -> String? {
        stateLock.lock()
        let signatures = installedSignatures
        let toolPaths = installedToolPaths
        stateLock.unlock()
        // Fall back to built-ins even if install() was never called with a
        // server configuration (e.g. policy fetch failed on first launch).
        let effectiveSignatures = signatures.isEmpty ? defaultSignatures : signatures
        let effectiveToolPaths = toolPaths.isEmpty ? defaultToolPaths : toolPaths
        let loaded = _dyld_image_count()
        for index in 0..<loaded {
            guard let rawName = _dyld_get_image_name(index) else { continue }
            let path = String(cString: rawName).lowercased()
            for needle in effectiveSignatures where Self.pathMatchesTool(path: path, needle: needle.lowercased()) {
                return "instrumentation"
            }
        }
        for path in effectiveToolPaths where FileManager.default.fileExists(atPath: path) {
            return "instrumentation-tool"
        }
        return nil
    }

    /// Boundary-aware tool matching. Plain `contains` on short needles like
    /// "lldb" fires on legitimate system paths such as
    /// /System/Library/PrivateFrameworks/LLDB.framework/... on some devices,
    /// permanently locking innocent users out. A needle only counts when it
    /// appears as a whole path component or as the basename (with an
    /// optional extension / lib prefix), never glued inside a longer name.
    static func pathMatchesTool(path: String, needle: String) -> Bool {
        let trimmed = needle.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return false }
        let loweredPath = path.lowercased()
        // Legitimate Apple frameworks live under these prefixes and may
        // share names with tools (LLDB.framework ships with iOS). Never
        // flag a path that is genuinely inside a system framework dir;
        // a real debugger/tweak library is injected from app/container
        // paths, not from /System/Library.
        let trustedPrefixes = [
            "/system/library/frameworks/",
            "/system/library/privateframeworks/",
            "/system/library/coreservices/",
            "/usr/lib/",
            "/private/preboot/",
        ]
        if trustedPrefixes.contains(where: { loweredPath.hasPrefix($0) }) {
            // Still flag clearly non-Apple tool libraries that merely sit
            // under /usr/lib on a jailbroken device (Frida/CydiaSubstrate).
            let clearTools = ["frida", "substrate", "cycript", "ellekit", "libhooker", "substitute", "tweakinject", "rocketbootstrap", "gadget"]
            if !clearTools.contains(trimmed) {
                return false
            }
        }
        if loweredPath == trimmed { return true }
        // Whole path component: /lldb/ , /frida-.../ , _frida.dylib handled below
        let components = loweredPath.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        for component in components {
            if component == trimmed { return true }
            // basename with extension: frida-gadget.dylib, libfrida-gadget.dylib
            let base = component.hasPrefix("lib") ? String(component.dropFirst(3)) : component
            if base == trimmed { return true }
            if base.hasPrefix(trimmed + ".") || base.hasPrefix(trimmed + "-") || base.hasPrefix(trimmed + "_") { return true }
            if base.hasSuffix("_" + trimmed) || base.hasSuffix("-" + trimmed) { return true }
            // CamelCase basenames such as FridaGadget.dylib: the needle is
            // the whole prefix before the extension, with no separator.
            let stem = base.split(separator: ".", omittingEmptySubsequences: true).first.map(String.init) ?? base
            if stem.hasPrefix(trimmed), stem.count > trimmed.count {
                let next = stem[stem.index(stem.startIndex, offsetBy: trimmed.count)]
                if next.isUppercase || next.isNumber { return true }
            }
        }
        // Fallback for long, distinctive needles that cannot be substrings of
        // ordinary system paths (e.g. "libfrida-gadget", "rocketbootstrap").
        if trimmed.count >= 8 && loweredPath.contains(trimmed) { return true }
        return false
    }

    /// Same boundary rule for parent-process names: the whole comm string
    /// must equal the needle, or start with it followed by a separator.
    static func processNameMatchesTool(name: String, needle: String) -> Bool {
        let trimmed = needle.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return false }
        let lowered = name.lowercased()
        if lowered == trimmed { return true }
        if lowered.hasPrefix(trimmed + "-") || lowered.hasPrefix(trimmed + "_") || lowered.hasPrefix(trimmed + " ") { return true }
        if trimmed.count >= 8 && lowered.contains(trimmed) { return true }
        return false
    }

    // MARK: - Anti clone

    static var bindingSalt: String {
        _decode([44, 63, 41, 42, 63, 40, 116, 57, 53, 40, 63, 116, 56, 51, 52, 62, 51, 52, 61, 116, 44, 107, 116, 109, 60, 105, 59, 99, 57, 104, 62, 111, 63, 98, 107, 56, 108, 110, 106])
    }

    static func installBindingToken() -> String {
        let bundleID = Bundle.main.bundleIdentifier ?? ""
        let executable = Bundle.main.object(forInfoDictionaryKey: "CFBundleExecutable") as? String ?? ""
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        let raw = [bundleID, executable, version, build, bindingSalt].joined(separator: "|")
        let digest = SHA256.hash(data: Data(raw.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - String decoding

    private static func _decode(_ bytes: [UInt8]) -> String {
        String(decoding: bytes.map { $0 ^ 0x5A }, as: UTF8.self)
    }
}
