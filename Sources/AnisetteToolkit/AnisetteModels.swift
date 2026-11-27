import Foundation
import CommonCrypto

/// Runtime source for obtaining the Mach-O ARM64 `adid` and `akd` binaries on first launch
/// so no proprietary Apple binaries are committed to source control or bundled in an IPA.
public enum AnisetteBinarySource: Equatable, Sendable {
    /// Official Apple CDN IPSW URL (iOS 16.7.16 / 20H392) used for zero-DMCA on-device
    /// HTTP Range extraction of `adid` and `akd` (~10 MB downloaded out of 6.15 GB).
    public static let defaultAppleIOS16IPSWURL = URL(
        string: "https://updates.cdn-apple.com/2025FallFCS/fullrestores/122-76738/B6C604B4-548E-401F-BBFF-916E3FFDF235/iPhone_5.5_P3_16.7.16_20H392_Restore.ipsw"
    )!

    /// Extract `/usr/libexec/adid` and `/System/Library/PrivateFrameworks/AuthKit.framework/akd`
    /// directly from Apple's official CDN IPSW via HTTP Range requests (~10 MB total).
    /// Also supports local `file://` IPSW URLs. Zero third-party re-hosting and zero DMCA risk.
    case appleOfficialIPSW(
        url: URL = AnisetteBinarySource.defaultAppleIOS16IPSWURL,
        adidSHA256: String? = nil,
        akdSHA256: String? = nil
    )
    /// Download `adid` and `akd` directly from app/user-configured URLs on first launch.
    case directURLs(
        adidURL: URL,
        akdURL: URL,
        adidSHA256: String? = nil,
        akdSHA256: String? = nil
    )
    /// Download a `.zip` archive containing `adid` and `akd` and extract both on-device.
    case zipArchiveURL(
        URL,
        adidEntry: String = "adid",
        akdEntry: String = "akd",
        adidSHA256: String? = nil,
        akdSHA256: String? = nil
    )
    /// Use explicit local file URLs (e.g. imported via Files / Document Picker).
    case localFiles(adidURL: URL, akdURL: URL)
    /// Use a local directory containing `adid` and `akd`.
    case localDirectory(URL)
}

/// Configuration for `AnisetteClient`.
public struct AnisetteClientConfig: Equatable, Sendable {
    public var binariesDirectory: URL
    public var storageDirectory: URL
    public var deviceID: String
    public var localUserID: String
    public var clientInfo: String
    public var userAgent: String
    public var appName: String
    public var lookupURL: URL
    public var serialNumber: String
    public var locale: String
    public var timeZone: String
    public var defaultRoutingInfo: UInt64
    public var requestTimeout: TimeInterval

    public static let defaultIOSClientInfo =
        "<iPhone10,2> <iPhone OS;16.7.16;20H358> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    public static let defaultIOSUserAgent =
        "akd/1.0 CFNetwork/1410.0.3 Darwin/22.6.0"
    public static let defaultLookupURL =
        URL(string: "https://gsa.apple.com/grandslam/GsService2/lookup")!
    public static let defaultStartProvisioningURL =
        URL(string: "https://gsa.apple.com/grandslam/MidService/startMachineProvisioning")!
    public static let defaultFinishProvisioningURL =
        URL(string: "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning")!
    public static let defaultRoutingInfo: UInt64 = 17106176
    public static let anonymousMachineDSID: UInt64 = UInt64(bitPattern: -2)

    public init(
        binariesDirectory: URL = AnisetteClientConfig.defaultBinariesDirectory(),
        storageDirectory: URL = AnisetteClientConfig.defaultStorageDirectory(),
        deviceID: String? = nil,
        localUserID: String? = nil,
        clientInfo: String? = nil,
        userAgent: String? = nil,
        appName: String = "com.apple.akd",
        lookupURL: URL = AnisetteClientConfig.defaultLookupURL,
        serialNumber: String = "0",
        locale: String? = nil,
        timeZone: String? = nil,
        defaultRoutingInfo: UInt64 = AnisetteClientConfig.defaultRoutingInfo,
        requestTimeout: TimeInterval = 20
    ) {
        let detected = AnisetteDeviceIdentity.current(storageDirectory: storageDirectory)
        let resolvedDeviceID = deviceID ?? detected.deviceID
        self.binariesDirectory = binariesDirectory
        self.storageDirectory = storageDirectory
        self.deviceID = resolvedDeviceID
        self.localUserID = localUserID ?? (deviceID == nil ? detected.localUserID : AnisetteClientConfig.sha256HexUpper(resolvedDeviceID))
        self.clientInfo = clientInfo ?? detected.clientInfo
        self.userAgent = userAgent ?? detected.userAgent
        self.appName = appName
        self.lookupURL = lookupURL
        self.serialNumber = serialNumber
        self.locale = locale ?? detected.locale
        self.timeZone = timeZone ?? detected.timeZone
        self.defaultRoutingInfo = defaultRoutingInfo
        self.requestTimeout = requestTimeout
    }

    public static func defaultBaseDirectory() -> URL {
        let fm = FileManager.default
        if let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            return appSupport.appendingPathComponent("AnisetteToolkit", isDirectory: true)
        }
        return fm.temporaryDirectory.appendingPathComponent("AnisetteToolkit", isDirectory: true)
    }

    public static func defaultBinariesDirectory() -> URL {
        defaultBaseDirectory().appendingPathComponent("bins", isDirectory: true)
    }

    public static func defaultStorageDirectory() -> URL {
        defaultBaseDirectory().appendingPathComponent("adi", isDirectory: true)
    }

    public static func generateRandomUDID() -> String {
        let a = UUID().uuidString.replacingOccurrences(of: "-", with: "")
        let b = UUID().uuidString.replacingOccurrences(of: "-", with: "")
        return String((a + b).prefix(40)).uppercased()
    }

    public static func sha256HexUpper(_ value: String) -> String {
        let data = Data(value.utf8)
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { raw in
            _ = CC_SHA256(raw.baseAddress, CC_LONG(data.count), &digest)
        }
        return digest.map { String(format: "%02X", $0) }.joined()
    }
}

/// Complete Apple Anisette header payload compatible with SideStore, AltStore, and sideload apps.
public struct AnisetteData: Codable, Equatable, Sendable {
    public let machineID: String
    public let oneTimePassword: String
    public let routingInfo: UInt64
    public let deviceUniqueIdentifier: String
    public let deviceSerialNumber: String
    public let deviceDescription: String
    public let localUserID: String
    public let date: Date
    public let locale: String
    public let timeZone: String

    public init(
        machineID: String,
        oneTimePassword: String,
        routingInfo: UInt64 = AnisetteClientConfig.defaultRoutingInfo,
        deviceUniqueIdentifier: String,
        deviceSerialNumber: String = "0",
        deviceDescription: String = AnisetteClientConfig.defaultIOSClientInfo,
        localUserID: String,
        date: Date = Date(),
        locale: String = "en_US",
        timeZone: String = "UTC"
    ) {
        self.machineID = machineID
        self.oneTimePassword = oneTimePassword
        self.routingInfo = routingInfo
        self.deviceUniqueIdentifier = deviceUniqueIdentifier
        self.deviceSerialNumber = deviceSerialNumber
        self.deviceDescription = deviceDescription
        self.localUserID = localUserID
        self.date = date
        self.locale = locale
        self.timeZone = timeZone
    }

    public var clientTimeString: String {
        Self.formatISO8601UTC(date)
    }

    /// Standard 10-header dictionary expected by Apple GrandSlam, SideStore, and AltStore.
    public var httpHeaders: [String: String] {
        [
            "X-Apple-I-MD": oneTimePassword,
            "X-Apple-I-MD-M": machineID,
            "X-Apple-I-MD-RINFO": String(routingInfo),
            "X-Apple-I-MD-LU": localUserID,
            "X-Apple-I-SRL-NO": deviceSerialNumber,
            "X-Apple-I-Client-Time": clientTimeString,
            "X-Apple-I-TimeZone": timeZone,
            "X-Apple-Locale": locale,
            "X-Mme-Client-Info": deviceDescription,
            "X-Mme-Device-Id": deviceUniqueIdentifier
        ]
    }

    public func apply(to request: inout URLRequest) {
        for (k, v) in httpHeaders {
            request.setValue(v, forHTTPHeaderField: k)
        }
    }

    public func jsonData(prettyPrinted: Bool = false) throws -> Data {
        var opts: JSONSerialization.WritingOptions = [.sortedKeys]
        if prettyPrinted { opts.insert(.prettyPrinted) }
        return try JSONSerialization.data(withJSONObject: httpHeaders, options: opts)
    }

    public static func formatISO8601UTC(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }
}

/// Strongly-typed errors returned by `AnisetteToolkit`.
public enum AnisetteError: Error, LocalizedError, Equatable {
    case binariesMissing(URL)
    case invalidMachOBinary(String)
    case downloadFailed(String)
    case checksumMismatch(file: String, expected: String, actual: String)
    case archiveExtractFailed(String)
    case notInitialized
    case coreFailed(code: Int32, message: String)
    case httpError(statusCode: Int, message: String)
    case invalidResponse(String)
    case serverBindFailed(Int32)
    case serverAlreadyRunning

    public var errorDescription: String? {
        switch self {
        case .binariesMissing(let dir):
            return "Required Mach-O binaries (adid & akd) not found in \(dir.path)"
        case .invalidMachOBinary(let name):
            return "File '\(name)' is not a valid 64-bit Mach-O binary"
        case .downloadFailed(let msg):
            return "Failed to download binaries: \(msg)"
        case .checksumMismatch(let file, let expected, let actual):
            return "SHA-256 mismatch for \(file): expected \(expected), got \(actual)"
        case .archiveExtractFailed(let msg):
            return "Failed extracting archive entry: \(msg)"
        case .notInitialized:
            return "AnisetteClient is not initialized. Call initialize() or prepareAndInitialize(from:) first."
        case .coreFailed(let code, let message):
            return "CoreADI Unicorn TCI failed (code \(code)): \(message)"
        case .httpError(let status, let msg):
            return "HTTP \(status): \(msg)"
        case .invalidResponse(let msg):
            return "Invalid Apple GrandSlam response: \(msg)"
        case .serverBindFailed(let err):
            return "Failed to bind local Anisette HTTP server (errno=\(err))"
        case .serverAlreadyRunning:
            return "AnisetteLocalServer is already running"
        }
    }
}
