import Foundation
import CAnisetteCore

/// Automatically detected per-device identity and hardware profile for `AnisetteToolkit`.
///
/// Works on stock non-jailbroken iOS 14.0+ without private entitlements:
/// - Reads the host device's real model (`hw.machine`), iOS version (`kern.osproductversion`),
///   build (`kern.osversion`), Darwin kernel version (`kern.osrelease`), CFNetwork version,
///   current locale, and timezone.
/// - Persists a stable per-device 40-char uppercase hex UDID inside `storageDirectory/device_id.txt`
///   (using the hardware UDID when readable, or a freshly generated per-install ID otherwise) so
///   `adi.pb` and Apple's `X-Mme-Device-Id` / `X-Apple-I-MD-LU` stay consistent across app launches.
public struct AnisetteDeviceIdentity: Equatable, Sendable {
    public let model: String
    public let osName: String
    public let osVersion: String
    public let buildVersion: String
    public let darwinVersion: String
    public let cfNetworkVersion: String
    public let deviceID: String
    public let localUserID: String
    public let clientInfo: String
    public let userAgent: String
    public let locale: String
    public let timeZone: String

    /// Detects the host device profile and loads/persists its stable `deviceID` inside `storageDirectory`.
    public static func current(storageDirectory: URL = AnisetteClientConfig.defaultStorageDirectory()) -> AnisetteDeviceIdentity {
        var raw = atk_device_info_t()
        _ = storageDirectory.path.withCString { cDir in
            atk_detect_device_info(cDir, &raw)
        }

        let model = cTupleToString(raw.model)
        let osName = cTupleToString(raw.os_name)
        let osVersion = cTupleToString(raw.os_version)
        let buildVersion = cTupleToString(raw.build_version)
        let darwinVersion = cTupleToString(raw.darwin_version)
        let cfNetworkVersion = cTupleToString(raw.cfnetwork_ver)
        let deviceID = cTupleToString(raw.device_id)
        let localUserID = cTupleToString(raw.local_user_id)
        let clientInfo = cTupleToString(raw.client_info)
        let userAgent = cTupleToString(raw.user_agent)

        let rawLocale = Locale.current.identifier
        let locale = rawLocale.isEmpty ? "en_US" : rawLocale.replacingOccurrences(of: "-", with: "_")
        let tz = TimeZone.current.abbreviation() ?? "UTC"

        return AnisetteDeviceIdentity(
            model: model,
            osName: osName,
            osVersion: osVersion,
            buildVersion: buildVersion,
            darwinVersion: darwinVersion,
            cfNetworkVersion: cfNetworkVersion,
            deviceID: deviceID,
            localUserID: localUserID,
            clientInfo: clientInfo,
            userAgent: userAgent,
            locale: locale,
            timeZone: tz
        )
    }

    private static func cTupleToString<T>(_ tuple: T) -> String {
        withUnsafePointer(to: tuple) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: MemoryLayout<T>.size) { cstr in
                String(cString: cstr)
            }
        }
    }
}
