import Foundation
import CAnisetteCore

/// High-level non-jailbreak iOS Anisette client running genuine iOS `adid` + `akd`
/// inside Unicorn ARM64 TCI (ZERO JIT, ZERO jailbreak, ZERO Apple binaries bundled).
public final class AnisetteClient: @unchecked Sendable {
    public let config: AnisetteClientConfig

    private let stateLock = NSLock()
    private var cachedRoutingInfo: UInt64
    private let urlSession: URLSession

    public var isReady: Bool {
        atk_is_ready() != 0
    }

    public init(config: AnisetteClientConfig = AnisetteClientConfig(), urlSession: URLSession? = nil) {
        self.config = config
        self.cachedRoutingInfo = config.defaultRoutingInfo
        if let urlSession = urlSession {
            self.urlSession = urlSession
        } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForRequest = config.requestTimeout
            cfg.timeoutIntervalForResource = max(config.requestTimeout, 60)
            cfg.httpCookieAcceptPolicy = .always
            cfg.httpShouldSetCookies = true
            self.urlSession = URLSession(configuration: cfg)
        }
    }

    public static func setLogging(_ enabled: Bool) {
        atk_set_logging(enabled ? 1 : 0)
    }

    /// First-launch one-liner: extracts/caches `adid` & `akd` from `source` (defaults to Apple's
    /// official CDN IPSW via ~10 MB HTTP Range requests) if missing, then boots Unicorn ARM64 TCI.
    public func prepareAndInitialize(
        from source: AnisetteBinarySource = .appleOfficialIPSW(),
        forceRedownload: Bool = false
    ) async throws {
        let (adidURL, akdURL) = try await AnisetteBinaryManager.ensureBinaries(
            from: source,
            destinationDirectory: config.binariesDirectory,
            forceRedownload: forceRedownload,
            urlSession: urlSession
        )
        try await initialize(adidURL: adidURL, akdURL: akdURL)
    }

    /// Initializes the Unicorn ARM64 TCI CoreADI runtime using already-cached `adid` and `akd` binaries.
    public func initialize(adidURL: URL? = nil, akdURL: URL? = nil) async throws {
        let adid = adidURL ?? config.binariesDirectory.appendingPathComponent(AnisetteBinaryManager.adidFileName)
        let akd = akdURL ?? config.binariesDirectory.appendingPathComponent(AnisetteBinaryManager.akdFileName)
        guard AnisetteBinaryManager.isValidMachO64(at: adid),
              AnisetteBinaryManager.isValidMachO64(at: akd) else {
            throw AnisetteError.binariesMissing(config.binariesDirectory)
        }

        try FileManager.default.createDirectory(at: config.storageDirectory, withIntermediateDirectories: true)

        try await runBlocking {
            var errPtr: UnsafeMutablePointer<CChar>? = nil
            let rc = atk_init(
                adid.path,
                akd.path,
                self.config.storageDirectory.path,
                self.config.deviceID,
                &errPtr
            )
            defer { if let p = errPtr { atk_free_string(p) } }
            guard rc == ATK_OK.rawValue else {
                let msg = errPtr.map { String(cString: $0) } ?? "atk_init failed (\(rc))"
                throw AnisetteError.coreFailed(code: rc, message: msg)
            }
        }
    }

    public func isMachineProvisioned(dsid: UInt64 = 0) -> Bool {
        let target = (dsid == 0) ? AnisetteClientConfig.anonymousMachineDSID : dsid
        return AnisetteLargeStackWorker.shared.runSync {
            if atk_is_machine_provisioned(target) == 0 { return true }
            return dsid == 0 && atk_is_machine_provisioned(0) == 0
        }
    }

    /// Generates fresh `AnisetteData` (auto-provisioning with Apple GrandSlam on first run if needed).
    public func getAnisetteData(
        dsid: UInt64 = 0,
        autoProvision: Bool = true,
        customHeaders: [String: String] = [:]
    ) async throws -> AnisetteData {
        guard isReady else { throw AnisetteError.notInitialized }

        let targetDsid = (dsid == 0) ? AnisetteClientConfig.anonymousMachineDSID : dsid
        do {
            let (mid, otp) = try await requestOTP(dsid: targetDsid)
            return buildAnisetteData(dsid: targetDsid, mid: mid, otp: otp, customHeaders: customHeaders)
        } catch let AnisetteError.coreFailed(code, _) {
            if dsid == 0 {
                if let (mid, otp) = try? await requestOTP(dsid: 0) {
                    return buildAnisetteData(dsid: 0, mid: mid, otp: otp, customHeaders: customHeaders)
                }
            }
            guard autoProvision &&
                    (code == ATK_ADI_NOT_PROVISIONED.rawValue ||
                     code == ATK_ADI_NEEDS_SYNC.rawValue ||
                     code == -45050 ||
                     !isMachineProvisioned(dsid: targetDsid)) else {
                throw AnisetteError.coreFailed(code: code, message: "CoreADI OTP request failed (\(code))")
            }
            if code == -45050 {
                clearLocalProvisioningFiles(dsid: targetDsid)
            }
        }

        try await runGrandSlamProvisioning(dsid: targetDsid, customHeaders: customHeaders)
        let (mid, otp) = try await requestOTP(dsid: targetDsid)
        return buildAnisetteData(dsid: targetDsid, mid: mid, otp: otp, customHeaders: customHeaders)
    }

    /// Executes Apple GrandSlam machine provisioning and writes genuine `adi.pb` into `config.storageDirectory`.
    public func provision(dsid: UInt64 = 0, force: Bool = false) async throws {
        guard isReady else { throw AnisetteError.notInitialized }
        let target = (dsid == 0) ? AnisetteClientConfig.anonymousMachineDSID : dsid
        if !force && isMachineProvisioned(dsid: target) { return }
        try await runGrandSlamProvisioning(dsid: target, customHeaders: [:])
    }

    public func requestOTP(dsid: UInt64 = 0) async throws -> (mid: Data, otp: Data) {
        guard isReady else { throw AnisetteError.notInitialized }
        return try await runBlocking {
            var midBuf = atk_buffer_t(data: nil, length: 0)
            var otpBuf = atk_buffer_t(data: nil, length: 0)
            var errPtr: UnsafeMutablePointer<CChar>? = nil
            let rc = atk_request_otp(dsid, &midBuf, &otpBuf, &errPtr)
            defer {
                atk_free_buffer(&midBuf)
                atk_free_buffer(&otpBuf)
                if let p = errPtr { atk_free_string(p) }
            }
            guard rc == ATK_OK.rawValue, let m = midBuf.data, let o = otpBuf.data else {
                let msg = errPtr.map { String(cString: $0) } ?? "requestOTP failed (\(rc))"
                throw AnisetteError.coreFailed(code: rc, message: msg)
            }
            return (Data(bytes: m, count: midBuf.length), Data(bytes: o, count: otpBuf.length))
        }
    }

    public func startProvisioningSession(dsid: UInt64 = 0, spim: Data) async throws -> (cpim: Data, session: UInt32) {
        guard isReady else { throw AnisetteError.notInitialized }
        return try await runBlocking {
            var cpimBuf = atk_buffer_t(data: nil, length: 0)
            var session: UInt32 = 0
            var errPtr: UnsafeMutablePointer<CChar>? = nil
            let rc: Int32 = spim.withUnsafeBytes { raw in
                atk_start_provisioning(
                    dsid,
                    raw.bindMemory(to: UInt8.self).baseAddress,
                    spim.count,
                    &cpimBuf,
                    &session,
                    &errPtr
                )
            }
            defer {
                atk_free_buffer(&cpimBuf)
                if let p = errPtr { atk_free_string(p) }
            }
            guard rc == ATK_OK.rawValue, let c = cpimBuf.data else {
                let msg = errPtr.map { String(cString: $0) } ?? "startProvisioning failed (\(rc))"
                throw AnisetteError.coreFailed(code: rc, message: msg)
            }
            return (Data(bytes: c, count: cpimBuf.length), session)
        }
    }

    public func endProvisioningSession(session: UInt32, ptm: Data, tk: Data) async throws {
        guard isReady else { throw AnisetteError.notInitialized }
        try await runBlocking {
            var errPtr: UnsafeMutablePointer<CChar>? = nil
            let rc: Int32 = ptm.withUnsafeBytes { ptmRaw in
                tk.withUnsafeBytes { tkRaw in
                    atk_end_provisioning(
                        session,
                        ptmRaw.bindMemory(to: UInt8.self).baseAddress,
                        ptm.count,
                        tkRaw.bindMemory(to: UInt8.self).baseAddress,
                        tk.count,
                        &errPtr
                    )
                }
            }
            defer { if let p = errPtr { atk_free_string(p) } }
            guard rc == ATK_OK.rawValue else {
                let msg = errPtr.map { String(cString: $0) } ?? "endProvisioning failed (\(rc))"
                throw AnisetteError.coreFailed(code: rc, message: msg)
            }
        }
    }

    public func destroyProvisioningSession(_ session: UInt32) {
        AnisetteLargeStackWorker.shared.runSync {
            _ = atk_destroy_session(session)
        }
    }

    public func eraseProvisioning(dsid: UInt64 = 0) {
        AnisetteLargeStackWorker.shared.runSync {
            _ = atk_erase_provisioning(dsid)
        }
    }

    public func clientInfoDictionary() -> [String: String] {
        [
            "client_info": config.clientInfo,
            "user_agent": config.userAgent
        ]
    }

    // MARK: - Apple GrandSlam Provisioning Flow

    private func runGrandSlamProvisioning(dsid: UInt64, customHeaders: [String: String]) async throws {
        // Resolve dynamic URLs from GsService2/lookup (with standard MidService fallbacks)
        var startURL = AnisetteClientConfig.defaultStartProvisioningURL
        var finishURL = AnisetteClientConfig.defaultFinishProvisioningURL
        var discoveredRinfo: UInt64?

        let lookupReq = makeGrandSlamRequest(url: config.lookupURL, method: "GET", customHeaders: customHeaders)
        if let (lookupData, lookupResp) = try? await sendGrandSlam(lookupReq, label: "lookup") {
            if let r = extractRoutingInfo(from: lookupResp, plistData: lookupData) { discoveredRinfo = r }
            if let plist = try? PropertyListSerialization.propertyList(from: lookupData, options: [], format: nil) as? [String: Any],
               let urls = plist["urls"] as? [String: String] {
                if let s = urls["midStartProvisioning"], let u = URL(string: s) { startURL = u }
                if let f = urls["midFinishProvisioning"], let u = URL(string: f) { finishURL = u }
            }
        }

        // Step 1: Request SPIM
        var startReq = makeGrandSlamRequest(url: startURL, method: "POST", customHeaders: customHeaders)
        startReq.httpBody = try PropertyListSerialization.data(
            fromPropertyList: ["Header": [String: Any](), "Request": [String: Any]()],
            format: .xml,
            options: 0
        )
        let (startData, startResp) = try await sendGrandSlam(startReq, label: "startMachineProvisioning")
        if let r = extractRoutingInfo(from: startResp, plistData: startData) { discoveredRinfo = r }

        guard let startPlist = try PropertyListSerialization.propertyList(from: startData, options: [], format: nil) as? [String: Any],
              let startResponse = startPlist["Response"] as? [String: Any],
              let spimB64 = startResponse["spim"] as? String,
              let spim = Data(base64Encoded: spimB64), !spim.isEmpty else {
            throw AnisetteError.invalidResponse("Missing 'spim' in startMachineProvisioning response")
        }

        // Step 2: Generate CPIM inside Unicorn ARM64 TCI CoreADI.
        // If an incompatible/corrupted adi.pb (e.g. from a macOS remote server) is on disk,
        // CoreADI returns -45050: wipe the local adi.pb and retry once cleanly.
        let cpim: Data
        let session: UInt32
        do {
            let started = try await startProvisioningSession(dsid: dsid, spim: spim)
            cpim = started.cpim
            session = started.session
        } catch let AnisetteError.coreFailed(code, _) where code == -45050 || code == -45061 {
            clearLocalProvisioningFiles(dsid: dsid)
            let started = try await startProvisioningSession(dsid: dsid, spim: spim)
            cpim = started.cpim
            session = started.session
        }
        var sessionConsumed = false
        defer {
            if !sessionConsumed && session != 0 {
                destroyProvisioningSession(session)
            }
        }

        // Step 3: Post CPIM -> receive PTM + TK + Routing Info
        var finishReq = makeGrandSlamRequest(url: finishURL, method: "POST", customHeaders: customHeaders)
        finishReq.httpBody = try PropertyListSerialization.data(
            fromPropertyList: [
                "Header": [String: Any](),
                "Request": ["cpim": cpim.base64EncodedString()]
            ],
            format: .xml,
            options: 0
        )
        let (finishData, finishResp) = try await sendGrandSlam(finishReq, label: "finishMachineProvisioning")
        if let r = extractRoutingInfo(from: finishResp, plistData: finishData) { discoveredRinfo = r }

        guard let finishPlist = try PropertyListSerialization.propertyList(from: finishData, options: [], format: nil) as? [String: Any],
              let finishResponse = finishPlist["Response"] as? [String: Any] else {
            throw AnisetteError.invalidResponse("Malformed finishMachineProvisioning plist")
        }
        if let statusDict = finishResponse["Status"] as? [String: Any],
           let ec = (statusDict["ec"] as? NSNumber)?.intValue, ec != 0 {
            let em = (statusDict["em"] as? String) ?? "Apple rejected provisioning"
            throw AnisetteError.invalidResponse("GrandSlam ec=\(ec): \(em)")
        }
        guard let ptmB64 = finishResponse["ptm"] as? String, let ptm = Data(base64Encoded: ptmB64),
              let tkB64 = finishResponse["tk"] as? String, let tk = Data(base64Encoded: tkB64) else {
            throw AnisetteError.invalidResponse("Missing 'ptm' or 'tk' in finishMachineProvisioning response")
        }

        // Step 4: Finalize CoreADI provisioning (writes adi.pb)
        try await endProvisioningSession(session: session, ptm: ptm, tk: tk)
        sessionConsumed = true

        let resolvedRinfo: UInt64? = AnisetteLargeStackWorker.shared.runSync {
            var nativeRinfo: UInt64 = 0
            if atk_get_routing_info(dsid, &nativeRinfo) == 0 && nativeRinfo != 0 {
                return nativeRinfo
            }
            if let rinfo = discoveredRinfo, rinfo != 0 {
                _ = atk_set_routing_info(dsid, rinfo)
                return rinfo
            }
            return nil
        }
        if let rinfo = resolvedRinfo {
            stateLock.lock()
            cachedRoutingInfo = rinfo
            stateLock.unlock()
        }
    }

    // MARK: - Private Helpers

    private func buildAnisetteData(
        dsid: UInt64,
        mid: Data,
        otp: Data,
        customHeaders: [String: String]
    ) -> AnisetteData {
        var rinfo: UInt64 = AnisetteLargeStackWorker.shared.runSync {
            var nativeRinfo: UInt64 = 0
            return (atk_get_routing_info(dsid, &nativeRinfo) == 0 && nativeRinfo != 0) ? nativeRinfo : 0
        }
        if rinfo == 0 {
            stateLock.lock()
            rinfo = cachedRoutingInfo
            stateLock.unlock()
        }
        if let overrideStr = customHeaders["X-Apple-I-MD-RINFO"], let parsed = UInt64(overrideStr), parsed != 0 {
            rinfo = parsed
        }

        let resolvedClientInfo = customHeaders["X-MMe-Client-Info"] ?? customHeaders["X-Mme-Client-Info"] ?? config.clientInfo
        return AnisetteData(
            machineID: mid.base64EncodedString(),
            oneTimePassword: otp.base64EncodedString(),
            routingInfo: rinfo,
            deviceUniqueIdentifier: customHeaders["X-Mme-Device-Id"] ?? config.deviceID,
            deviceSerialNumber: customHeaders["X-Apple-I-SRL-NO"] ?? config.serialNumber,
            deviceDescription: resolvedClientInfo,
            localUserID: customHeaders["X-Apple-I-MD-LU"] ?? config.localUserID,
            date: Date(),
            locale: customHeaders["X-Apple-Locale"] ?? config.locale,
            timeZone: customHeaders["X-Apple-I-TimeZone"] ?? config.timeZone
        )
    }

    private func clearLocalProvisioningFiles(dsid: UInt64) {
        let fm = FileManager.default
        let libraryAdi = config.storageDirectory.appendingPathComponent("Library", isDirectory: true).appendingPathComponent("adi.pb")
        let rootAdi = config.storageDirectory.appendingPathComponent("adi.pb")
        try? fm.removeItem(at: libraryAdi)
        try? fm.removeItem(at: rootAdi)
        eraseProvisioning(dsid: dsid)
        if dsid != 0 { eraseProvisioning(dsid: 0) }
    }

    private func makeGrandSlamRequest(url: URL, method: String, customHeaders: [String: String]) -> URLRequest {
        // MidService machine provisioning (start/finishMachineProvisioning) MUST match the
        // native iOS `adid` binary's platform identity (config.clientInfo / config.userAgent /
        // config.deviceID / config.localUserID); sending a macOS ClientInfo with an iOS `cpim`
        // causes Apple's finishMachineProvisioning to reject with HTTP 401.
        var req = URLRequest(url: url, timeoutInterval: config.requestTimeout)
        req.httpMethod = method
        req.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        req.setValue("*/*", forHTTPHeaderField: "Accept")
        req.setValue(config.userAgent, forHTTPHeaderField: "User-Agent")
        req.setValue(config.deviceID, forHTTPHeaderField: "X-Mme-Device-Id")
        req.setValue(config.clientInfo, forHTTPHeaderField: "X-MMe-Client-Info")
        req.setValue(config.localUserID, forHTTPHeaderField: "X-Apple-I-MD-LU")
        req.setValue(config.serialNumber, forHTTPHeaderField: "X-Apple-I-SRL-NO")
        req.setValue(config.locale, forHTTPHeaderField: "X-Apple-Locale")
        req.setValue(config.timeZone, forHTTPHeaderField: "X-Apple-I-TimeZone")
        req.setValue(AnisetteData.formatISO8601UTC(Date()), forHTTPHeaderField: "X-Apple-I-Client-Time")
        return req
    }

    private func sendGrandSlam(_ req: URLRequest, label: String) async throws -> (Data, URLResponse) {
        let (data, resp): (Data, URLResponse) = try await withCheckedThrowingContinuation { continuation in
            let task = urlSession.dataTask(with: req) { data, response, error in
                if let error = error {
                    continuation.resume(throwing: error)
                    return
                }
                guard let response = response else {
                    continuation.resume(throwing: AnisetteError.invalidResponse("Empty response for GrandSlam \(label)"))
                    return
                }
                continuation.resume(returning: (data ?? Data(), response))
            }
            task.resume()
        }
        let code = (resp as? HTTPURLResponse)?.statusCode ?? -1
        guard (200...299).contains(code) else {
            throw AnisetteError.httpError(statusCode: code, message: "GrandSlam \(label) failed")
        }
        return (data, resp)
    }

    private func extractRoutingInfo(from response: URLResponse, plistData: Data) -> UInt64? {
        if let http = response as? HTTPURLResponse {
            for (k, v) in http.allHeaderFields {
                if String(describing: k).caseInsensitiveCompare("X-Apple-I-MD-RINFO") == .orderedSame,
                   let s = v as? String, let parsed = UInt64(s) {
                    return parsed
                }
            }
        }
        if let plist = try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil) as? [String: Any] {
            for containerKey in ["Response", "Header"] {
                if let dict = plist[containerKey] as? [String: Any] {
                    for key in ["X-Apple-I-MD-RINFO", "rinfo", "routing-info", "routingInfo"] {
                        if let s = dict[key] as? String, let parsed = UInt64(s), parsed != 0 { return parsed }
                        if let n = dict[key] as? NSNumber, n.uint64Value != 0 { return n.uint64Value }
                    }
                }
            }
        }
        return nil
    }

    private func runBlocking<T>(_ work: @escaping () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            AnisetteLargeStackWorker.shared.enqueue {
                do {
                    continuation.resume(returning: try work())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}

/// Dedicated serial worker thread with an 8 MiB stack (GCD worker threads on iOS only get
/// 512 KiB, which overflows inside Unicorn ARM64 TCI + nested CoreADI Mach IPC frames).
internal final class AnisetteLargeStackWorker: @unchecked Sendable {
    static let shared = AnisetteLargeStackWorker()

    private let condition = NSCondition()
    private var queue: [() -> Void] = []
    private let thread: WorkerThread

    private init() {
        let workerThread = WorkerThread()
        workerThread.name = "AnisetteToolkit.CoreADIWorker"
        workerThread.qualityOfService = .userInitiated
        workerThread.stackSize = 8 * 1024 * 1024
        self.thread = workerThread
        workerThread.owner = self
        workerThread.start()
    }

    func enqueue(_ block: @escaping () -> Void) {
        condition.lock()
        queue.append(block)
        condition.signal()
        condition.unlock()
    }

    func runSync<T>(_ work: @escaping () -> T) -> T {
        if Thread.current === thread {
            return work()
        }
        let sem = DispatchSemaphore(value: 0)
        var result: T?
        enqueue {
            result = work()
            sem.signal()
        }
        sem.wait()
        return result!
    }

    fileprivate func runLoop() {
        while true {
            condition.lock()
            while queue.isEmpty {
                condition.wait()
            }
            let work = queue.removeFirst()
            condition.unlock()
            autoreleasepool {
                work()
            }
        }
    }

    private final class WorkerThread: Thread {
        weak var owner: AnisetteLargeStackWorker?
        override func main() {
            owner?.runLoop()
        }
    }
}
