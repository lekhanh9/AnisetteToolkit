import Foundation
import Darwin
import CoreADISwift

/// High-level Anisette facade for SideStore, AltStore, and direct iOS sideload apps.
///
/// Wraps `CoreADIEngine` (dual-mode Native In-Process + Unicorn ARM64 Emulation),
/// manages isolated `adi.pb` & `device_profile.json` storage, automates Apple GrandSlam
/// provisioning, and optionally exposes a local SideStore-compatible HTTP server.
public final class AnisetteToolkit {
    public static let shared = AnisetteToolkit()

    private static let profileFileName = "device_profile.json"
    private static let adiNotProvisionedCode: Int32 = -45061
    private static let adiNeedsSyncCode: Int32 = -45044

    private let lock = NSLock()
    private let engine = CoreADIEngine()
    private var provisioner: AnisetteProvisioner
    private var configuration: AnisetteToolkitConfiguration
    private var activeProfile: AnisetteDeviceProfile
    private var localServer: AnisetteLocalServer?

    public private(set) var isInitialized: Bool = false

    /// Active CoreADI engine execution mode (`.native`, `.unicorn`, or `.unloaded`).
    public var engineMode: CoreADIEngineMode {
        lock.lock()
        defer { lock.unlock() }
        return engine.mode
    }

    /// Current persisted device profile (`deviceID`, `localUserID`, `clientInfo`, `routingInfo`, ...).
    public var profile: AnisetteDeviceProfile {
        lock.lock()
        defer { lock.unlock() }
        return activeProfile
    }

    /// Active storage directory holding `adi.pb` and `device_profile.json`.
    public var storageDirectory: URL {
        lock.lock()
        defer { lock.unlock() }
        return configuration.storageDirectory
    }

    public init(configuration: AnisetteToolkitConfiguration = AnisetteToolkitConfiguration()) {
        self.configuration = configuration
        self.provisioner = AnisetteProvisioner(timeout: configuration.provisioningTimeout)
        self.activeProfile = configuration.profile ?? AnisetteDeviceProfile.iosDefault()
    }

    deinit {
        stopLocalServer()
    }

    // MARK: - Lifecycle

    /// Initializes storage, loads/persists `device_profile.json`, and boots `CoreADIEngine`.
    public func initialize(configuration: AnisetteToolkitConfiguration? = nil) throws {
        lock.lock()
        defer { lock.unlock() }

        if let cfg = configuration {
            self.configuration = cfg
            self.provisioner = AnisetteProvisioner(timeout: cfg.provisioningTimeout)
        }

        let dir = self.configuration.storageDirectory
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let loadedProfile = try loadOrCreateProfileUnlocked(
            in: dir,
            explicitProfile: self.configuration.profile
        )
        self.activeProfile = loadedProfile

        // Apply engine mode preference safely around CoreADIEngine.initialize(...)
        let prevEnv = getenv("ANISETTE_ENGINE_MODE").map { String(cString: $0) }
        switch self.configuration.enginePreference {
        case .auto:
            unsetenv("ANISETTE_ENGINE_MODE")
        case .native:
            setenv("ANISETTE_ENGINE_MODE", "native", 1)
        case .unicorn:
            setenv("ANISETTE_ENGINE_MODE", "unicorn", 1)
        }
        defer {
            if let prev = prevEnv {
                setenv("ANISETTE_ENGINE_MODE", prev, 1)
            } else {
                unsetenv("ANISETTE_ENGINE_MODE")
            }
        }

        do {
            try engine.initialize(
                storagePath: dir.path,
                customUDID: loadedProfile.localUserID
            )
            isInitialized = true
        } catch {
            isInitialized = false
            throw AnisetteToolkitError.engineInitFailed(error.localizedDescription)
        }
    }

    /// Returns a snapshot of current runtime & provisioning state.
    public func status(dsid: UInt64 = 0) -> AnisetteStatus {
        lock.lock()
        defer { lock.unlock() }
        let prov = isInitialized && (engine.isMachineProvisioned(dsid: dsid) == 0)
        return AnisetteStatus(
            ready: isInitialized && engine.isReady,
            engineMode: engine.mode,
            provisioned: prov,
            profile: activeProfile,
            storagePath: configuration.storageDirectory.path
        )
    }

    /// Returns whether `adi.pb` is currently provisioned for `dsid` (default `0`).
    public func isProvisioned(dsid: UInt64 = 0) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard isInitialized, engine.isReady else { return false }
        return engine.isMachineProvisioned(dsid: dsid) == 0
    }

    // MARK: - Provisioning & Maintenance

    /// Runs Apple GrandSlam machine provisioning if not yet provisioned (or when `force == true`).
    @discardableResult
    public func provisionIfNeeded(dsid: UInt64 = 0, force: Bool = false) throws -> AnisetteProvisioner.ProvisioningResult? {
        lock.lock()
        defer { lock.unlock() }
        try requireInitializedUnlocked()

        if !force && engine.isMachineProvisioned(dsid: dsid) == 0 {
            return nil
        }

        let result = try provisioner.provision(engine: engine, profile: activeProfile, dsid: dsid)
        if result.routingInfo != 0 && result.routingInfo != activeProfile.routingInfo {
            activeProfile.routingInfo = result.routingInfo
            try? saveProfileUnlocked(activeProfile, in: configuration.storageDirectory)
        }
        return result
    }

    /// Low-level provisioning start (for external v1/v3 provisioning controllers).
    public func startProvisioningSession(dsid: UInt64 = 0, spim: Data) throws -> (cpim: Data, session: UInt32) {
        lock.lock()
        defer { lock.unlock() }
        try requireInitializedUnlocked()

        let res = engine.startProvisioning(dsid: dsid, spim: spim)
        guard res.status == 0 else {
            throw AnisetteToolkitError.provisioningStartFailed(res.status)
        }
        return (res.cpim, res.session)
    }

    /// Low-level provisioning end (for external v1/v3 provisioning controllers).
    public func endProvisioningSession(
        session: UInt32,
        ptm: Data,
        tk: Data,
        dsid: UInt64 = 0,
        routingInfo: UInt64? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        try requireInitializedUnlocked()

        let status = engine.endProvisioning(session: session, ptm: ptm, tk: tk)
        guard status == 0 else {
            throw AnisetteToolkitError.provisioningEndFailed(status)
        }
        if let rinfo = routingInfo, rinfo != 0 {
            _ = engine.setRoutingInfo(dsid: dsid, routingInfo: rinfo)
            activeProfile.routingInfo = rinfo
            try? saveProfileUnlocked(activeProfile, in: configuration.storageDirectory)
        }
    }

    /// Destroys an in-flight provisioning session.
    public func cancelProvisioningSession(_ session: UInt32) {
        lock.lock()
        defer { lock.unlock() }
        guard isInitialized else { return }
        _ = engine.destroySession(session)
    }

    /// Synchronizes CoreADI state with a server-provided SIM blob (`mid` + `srm`).
    public func synchronize(dsid: UInt64 = 0, sim: Data) throws -> (mid: Data, srm: Data) {
        lock.lock()
        defer { lock.unlock() }
        try requireInitializedUnlocked()

        let res = engine.synchronize(dsid: dsid, sim: sim)
        guard res.status == 0 else {
            throw AnisetteToolkitError.synchronizeFailed(res.status)
        }
        return (res.mid, res.srm)
    }

    /// Erases provisioning data for `dsid`.
    public func eraseProvisioning(dsid: UInt64 = 0) throws {
        lock.lock()
        defer { lock.unlock() }
        try requireInitializedUnlocked()

        let status = engine.eraseProvisioning(dsid: dsid)
        guard status == 0 else {
            throw AnisetteToolkitError.eraseFailed(status)
        }
    }

    // MARK: - Direct Anisette Data & Headers Generation

    /// Generates fresh `AnisetteData` synchronously (auto-provisioning via GrandSlam if enabled).
    public func fetchAnisetteData(
        dsid: UInt64 = 0,
        autoProvision: Bool? = nil
    ) throws -> AnisetteData {
        lock.lock()
        defer { lock.unlock() }
        try requireInitializedUnlocked()

        let shouldAutoProvision = autoProvision ?? configuration.autoProvision
        var effectiveDsid = dsid

        var otpResult = engine.requestOTP(dsid: effectiveDsid)

        // If a specific non-zero DSID isn't provisioned yet, fall back to anonymous DSID 0
        if otpResult.status != 0 && effectiveDsid != 0 {
            let anonResult = engine.requestOTP(dsid: 0)
            if anonResult.status == 0 {
                otpResult = anonResult
                effectiveDsid = 0
            }
        }

        // Trigger automatic GrandSlam provisioning on not-provisioned (-45061) or sync error (-45044)
        if otpResult.status != 0 && shouldAutoProvision &&
            (otpResult.status == Self.adiNotProvisionedCode ||
             otpResult.status == Self.adiNeedsSyncCode ||
             engine.isMachineProvisioned(dsid: 0) != 0) {
            let provRes = try provisioner.provision(engine: engine, profile: activeProfile, dsid: 0)
            if provRes.routingInfo != 0 {
                activeProfile.routingInfo = provRes.routingInfo
                try? saveProfileUnlocked(activeProfile, in: configuration.storageDirectory)
            }
            effectiveDsid = 0
            otpResult = engine.requestOTP(dsid: 0)
        }

        guard otpResult.status == 0, !otpResult.mid.isEmpty, !otpResult.otp.isEmpty else {
            if otpResult.status == Self.adiNotProvisionedCode {
                throw AnisetteToolkitError.notProvisioned(otpResult.status)
            }
            throw AnisetteToolkitError.otpRequestFailed(otpResult.status)
        }

        let rinfoQuery = engine.getRoutingInfo(dsid: effectiveDsid)
        let routingInfo: UInt64
        if rinfoQuery.status == 0 && rinfoQuery.routingInfo != 0 {
            routingInfo = rinfoQuery.routingInfo
        } else {
            routingInfo = activeProfile.routingInfo
        }

        return AnisetteData(
            machineID: otpResult.mid.base64EncodedString(),
            oneTimePassword: otpResult.otp.base64EncodedString(),
            routingInfo: routingInfo,
            deviceUniqueIdentifier: activeProfile.deviceID,
            deviceSerialNumber: activeProfile.serialNumber,
            deviceDescription: activeProfile.clientInfo,
            localUserID: activeProfile.localUserID,
            date: Date(),
            locale: activeProfile.locale,
            timeZone: activeProfile.timeZone
        )
    }

    /// Async/await wrapper around `fetchAnisetteData(dsid:autoProvision:)` off the main thread.
    @available(iOS 14.0, macOS 12.0, *)
    public func fetchAnisetteDataAsync(
        dsid: UInt64 = 0,
        autoProvision: Bool? = nil
    ) async throws -> AnisetteData {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let data = try self.fetchAnisetteData(dsid: dsid, autoProvision: autoProvision)
                    continuation.resume(returning: data)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// Convenience helper returning ready-to-send Apple HTTP headers.
    public func fetchHeaders(dsid: UInt64 = 0, autoProvision: Bool? = nil) throws -> [String: String] {
        try fetchAnisetteData(dsid: dsid, autoProvision: autoProvision).httpHeaders
    }

    /// Convenience helper injecting Anisette headers directly into a `URLRequest`.
    public func applyHeaders(
        to request: inout URLRequest,
        dsid: UInt64 = 0,
        autoProvision: Bool? = nil
    ) throws {
        let data = try fetchAnisetteData(dsid: dsid, autoProvision: autoProvision)
        data.apply(to: &request)
    }

    /// Returns Anisette v3 `/v3/client_info` payload expected by SideStore.
    public func clientInfoDictionary() -> [String: String] {
        lock.lock()
        defer { lock.unlock() }
        return [
            "client_info": activeProfile.clientInfo,
            "user_agent": activeProfile.userAgent
        ]
    }

    // MARK: - Local HTTP Bridge Server (for SideStore / AltStore / External Sideload Apps)

    /// Starts an embedded HTTP/1.1 Anisette server (default `http://127.0.0.1:6969`).
    @discardableResult
    public func startLocalServer(host: String = "127.0.0.1", port: UInt16 = 6969) throws -> AnisetteLocalServer {
        lock.lock()
        if localServer != nil {
            lock.unlock()
            throw AnisetteToolkitError.serverAlreadyRunning
        }
        let server = AnisetteLocalServer(toolkit: self, host: host, port: port)
        localServer = server
        lock.unlock()

        do {
            try server.start()
            return server
        } catch {
            lock.lock()
            localServer = nil
            lock.unlock()
            throw error
        }
    }

    /// Stops the embedded HTTP/1.1 Anisette server if running.
    public func stopLocalServer() {
        lock.lock()
        let server = localServer
        localServer = nil
        lock.unlock()
        server?.stop()
    }

    // MARK: - Private Profile Persistence Helpers

    private func requireInitializedUnlocked() throws {
        guard isInitialized, engine.isReady else {
            throw AnisetteToolkitError.notInitialized
        }
    }

    private func loadOrCreateProfileUnlocked(
        in directory: URL,
        explicitProfile: AnisetteDeviceProfile?
    ) throws -> AnisetteDeviceProfile {
        let fileURL = directory.appendingPathComponent(Self.profileFileName)

        if let explicit = explicitProfile {
            try saveProfileUnlocked(explicit, in: directory)
            return explicit
        }

        if let data = try? Data(contentsOf: fileURL),
           let decoded = try? JSONDecoder().decode(AnisetteDeviceProfile.self, from: data) {
            return decoded
        }

        let created = AnisetteDeviceProfile.iosDefault()
        try saveProfileUnlocked(created, in: directory)
        return created
    }

    private func saveProfileUnlocked(_ profile: AnisetteDeviceProfile, in directory: URL) throws {
        let fileURL = directory.appendingPathComponent(Self.profileFileName)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(profile)
        try data.write(to: fileURL, options: .atomic)
    }
}
