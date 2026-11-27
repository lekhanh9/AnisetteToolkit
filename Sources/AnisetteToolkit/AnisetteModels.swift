import Foundation
import CoreADISwift

/// Preferred execution mode for the underlying `CoreADIEngine`.
public enum AnisetteEnginePreference: String, Codable, Equatable, Sendable {
    /// Try native in-process execution first, then fall back to Unicorn ARM64 emulation.
    case auto
    /// Force native in-process `adid`/`akd` execution.
    case native
    /// Force Unicorn ARM64 emulation.
    case unicorn
}

/// Errors thrown by `AnisetteToolkit`, `AnisetteProvisioner`, and `AnisetteLocalServer`.
public enum AnisetteToolkitError: Error, LocalizedError, Equatable {
    case notInitialized
    case engineInitFailed(String)
    case notProvisioned(Int32)
    case otpRequestFailed(Int32)
    case provisioningStartFailed(Int32)
    case provisioningEndFailed(Int32)
    case provisioningNetworkFailed(String)
    case provisioningServerRejected(code: Int, message: String)
    case invalidProvisioningResponse(String)
    case synchronizeFailed(Int32)
    case eraseFailed(Int32)
    case serverBindFailed(Int32)
    case serverAlreadyRunning

    public var errorDescription: String? {
        switch self {
        case .notInitialized:
            return "AnisetteToolkit is not initialized. Call initialize() first."
        case .engineInitFailed(let detail):
            return "Failed to initialize CoreADIEngine: \(detail)"
        case .notProvisioned(let status):
            return "Device is not provisioned (ADI status \(status))."
        case .otpRequestFailed(let status):
            return "Failed to request OTP from CoreADI (status \(status))."
        case .provisioningStartFailed(let status):
            return "CoreADI startProvisioning failed (status \(status))."
        case .provisioningEndFailed(let status):
            return "CoreADI endProvisioning failed (status \(status))."
        case .provisioningNetworkFailed(let detail):
            return "GrandSlam provisioning network request failed: \(detail)"
        case .provisioningServerRejected(let code, let message):
            return "Apple GrandSlam rejected provisioning (ec=\(code)): \(message)"
        case .invalidProvisioningResponse(let detail):
            return "Invalid Apple GrandSlam provisioning response: \(detail)"
        case .synchronizeFailed(let status):
            return "CoreADI synchronize failed (status \(status))."
        case .eraseFailed(let status):
            return "CoreADI eraseProvisioning failed (status \(status))."
        case .serverBindFailed(let err):
            return "Failed to bind local Anisette HTTP server (errno=\(err))."
        case .serverAlreadyRunning:
            return "AnisetteLocalServer is already running."
        }
    }
}

/// Device fingerprint & client identity profile persisted alongside `adi.pb`.
public struct AnisetteDeviceProfile: Codable, Equatable, Sendable {
    public var deviceID: String
    public var localUserID: String
    public var serialNumber: String
    public var clientInfo: String
    public var userAgent: String
    public var appName: String
    public var locale: String
    public var timeZone: String
    public var routingInfo: UInt64

    public init(
        deviceID: String = UUID().uuidString.uppercased(),
        localUserID: String = AnisetteDeviceProfile.generateRandomLocalUserID(),
        serialNumber: String = "0",
        clientInfo: String = AnisetteDeviceProfile.defaultIOSClientInfo,
        userAgent: String = AnisetteDeviceProfile.defaultIOSUserAgent,
        appName: String = "com.apple.akd",
        locale: String = "en_US",
        timeZone: String = "UTC",
        routingInfo: UInt64 = 17106176
    ) {
        self.deviceID = deviceID
        self.localUserID = localUserID
        self.serialNumber = serialNumber
        self.clientInfo = clientInfo
        self.userAgent = userAgent
        self.appName = appName
        self.locale = locale
        self.timeZone = timeZone
        self.routingInfo = routingInfo
    }

    public static let defaultIOSClientInfo =
        "<iPhone10,2><iOS;16.7.16;20H358><com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    public static let defaultIOSUserAgent =
        "akd/1.0 CFNetwork/1410.0.3 Darwin/22.6.0"

    public static let defaultMacClientInfo =
        "<MacBookPro18,3> <macOS;14.5;23F79> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"
    public static let defaultMacUserAgent =
        "AuthKit/1 (Macintosh; OS X 14.5) (com.apple.akd/1.0)"

    /// Standard iOS 16 device profile matching on-device CoreADI.
    public static func iosDefault(
        deviceID: String = UUID().uuidString.uppercased(),
        localUserID: String = generateRandomLocalUserID()
    ) -> AnisetteDeviceProfile {
        AnisetteDeviceProfile(
            deviceID: deviceID,
            localUserID: localUserID,
            serialNumber: "0",
            clientInfo: defaultIOSClientInfo,
            userAgent: defaultIOSUserAgent,
            appName: "com.apple.akd",
            locale: "en_US",
            timeZone: "UTC",
            routingInfo: 17106176
        )
    }

    /// macOS / Xcode profile compatible with AltStore & SideStore workflows.
    public static func macXcodeDefault(
        deviceID: String = UUID().uuidString.uppercased(),
        localUserID: String = generateRandomLocalUserID()
    ) -> AnisetteDeviceProfile {
        AnisetteDeviceProfile(
            deviceID: deviceID,
            localUserID: localUserID,
            serialNumber: "0",
            clientInfo: defaultMacClientInfo,
            userAgent: defaultMacUserAgent,
            appName: "com.apple.akd",
            locale: "en_US",
            timeZone: "UTC",
            routingInfo: 17106176
        )
    }

    /// Generates a 40-hex-char uppercase identifier suitable for `X-Apple-I-MD-LU` / UDID isolation.
    public static func generateRandomLocalUserID() -> String {
        let a = UUID().uuidString.replacingOccurrences(of: "-", with: "")
        let b = UUID().uuidString.replacingOccurrences(of: "-", with: "")
        return String((a + b).prefix(40)).uppercased()
    }
}

/// Configuration for initializing an `AnisetteToolkit` instance.
public struct AnisetteToolkitConfiguration: Equatable, Sendable {
    /// Directory where `adi.pb` and `device_profile.json` are stored.
    public var storageDirectory: URL
    /// Optional explicit device profile; when `nil`, loads existing `device_profile.json` or creates a new one.
    public var profile: AnisetteDeviceProfile?
    /// Preferred CoreADI engine execution mode (`.auto`, `.native`, or `.unicorn`).
    public var enginePreference: AnisetteEnginePreference
    /// Automatically run Apple GrandSlam provisioning when `adi.pb` is missing or invalid (`-45061`).
    public var autoProvision: Bool
    /// Network timeout in seconds for Apple GrandSlam requests.
    public var provisioningTimeout: TimeInterval

    public init(
        storageDirectory: URL = AnisetteToolkitConfiguration.defaultStorageDirectory(),
        profile: AnisetteDeviceProfile? = nil,
        enginePreference: AnisetteEnginePreference = .auto,
        autoProvision: Bool = true,
        provisioningTimeout: TimeInterval = 20
    ) {
        self.storageDirectory = storageDirectory
        self.profile = profile
        self.enginePreference = enginePreference
        self.autoProvision = autoProvision
        self.provisioningTimeout = provisioningTimeout
    }

    public static func defaultStorageDirectory() -> URL {
        let fm = FileManager.default
        if let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            return appSupport.appendingPathComponent("AnisetteToolkit", isDirectory: true)
        }
        return fm.temporaryDirectory.appendingPathComponent("AnisetteToolkit", isDirectory: true)
    }
}

/// Complete Apple Anisette payload compatible with SideStore, AltStore, and direct sideload apps.
public struct AnisetteData: Codable, Equatable, Sendable {
    /// Base64-encoded Machine ID (`X-Apple-I-MD-M`).
    public let machineID: String
    /// Base64-encoded One-Time Password (`X-Apple-I-MD`).
    public let oneTimePassword: String
    /// ADI Routing Info (`X-Apple-I-MD-RINFO`).
    public let routingInfo: UInt64
    /// Device unique identifier (`X-Mme-Device-Id`).
    public let deviceUniqueIdentifier: String
    /// Hardware serial number (`X-Apple-I-SRL-NO`).
    public let deviceSerialNumber: String
    /// Client description string (`X-Mme-Client-Info`).
    public let deviceDescription: String
    /// Local user identifier (`X-Apple-I-MD-LU`).
    public let localUserID: String
    /// Generation timestamp (`X-Apple-I-Client-Time` in ISO-8601 UTC).
    public let date: Date
    /// Locale identifier (`X-Apple-Locale`).
    public let locale: String
    /// TimeZone abbreviation (`X-Apple-I-TimeZone`).
    public let timeZone: String

    public init(
        machineID: String,
        oneTimePassword: String,
        routingInfo: UInt64,
        deviceUniqueIdentifier: String,
        deviceSerialNumber: String = "0",
        deviceDescription: String = AnisetteDeviceProfile.defaultIOSClientInfo,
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

    /// ISO-8601 UTC string formatted for `X-Apple-I-Client-Time`.
    public var clientTimeString: String {
        Self.formatClientTime(date)
    }

    /// Standard Apple / SideStore / AltStore HTTP header dictionary.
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

    /// Injects all Anisette headers directly into a `URLRequest`.
    public func apply(to request: inout URLRequest) {
        for (key, value) in httpHeaders {
            request.setValue(value, forHTTPHeaderField: key)
        }
    }

    /// Serializes to Anisette v1/v3 JSON payload (SideStore / AltStore wire format).
    public func jsonData(prettyPrinted: Bool = false) throws -> Data {
        var options: JSONSerialization.WritingOptions = [.sortedKeys]
        if prettyPrinted {
            options.insert(.prettyPrinted)
        }
        return try JSONSerialization.data(withJSONObject: httpHeaders, options: options)
    }

    /// Formats a `Date` as `yyyy-MM-dd'T'HH:mm:ss'Z'` in UTC.
    public static func formatClientTime(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }
}

/// Snapshot of runtime status exposed to host apps and `/status` HTTP clients.
public struct AnisetteStatus: Codable, Equatable, Sendable {
    public let ready: Bool
    public let engineMode: String
    public let provisioned: Bool
    public let deviceID: String
    public let localUserID: String
    public let routingInfo: UInt64
    public let storagePath: String

    public init(
        ready: Bool,
        engineMode: CoreADIEngineMode,
        provisioned: Bool,
        profile: AnisetteDeviceProfile,
        storagePath: String
    ) {
        self.ready = ready
        self.engineMode = engineMode.rawValue
        self.provisioned = provisioned
        self.deviceID = profile.deviceID
        self.localUserID = profile.localUserID
        self.routingInfo = profile.routingInfo
        self.storagePath = storagePath
    }
}
