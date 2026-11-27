import Foundation
import CoreADISwift

/// Pure-Swift client for Apple's GrandSlam Machine Provisioning (`MidService`) protocol.
///
/// Drives `CoreADIEngine` through the 2-round-trip handshake:
/// 1. `POST startMachineProvisioning` -> receives `spim`
/// 2. `CoreADIEngine.startProvisioning(dsid:spim:)` -> generates `cpim` + `session`
/// 3. `POST finishMachineProvisioning` with `cpim` -> receives `ptm`, `tk`, `X-Apple-I-MD-RINFO`
/// 4. `CoreADIEngine.endProvisioning(session:ptm:tk:)` + `setRoutingInfo(dsid:routingInfo:)` -> writes `adi.pb`
public final class AnisetteProvisioner {
    public static let startProvisioningURL = URL(
        string: "https://gsa.apple.com/grandslam/MidService/startMachineProvisioning"
    )!
    public static let finishProvisioningURL = URL(
        string: "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning"
    )!

    public struct ProvisioningResult: Equatable, Sendable {
        public let routingInfo: UInt64
        public let ptxid: String?
    }

    private let session: URLSession
    private let timeout: TimeInterval

    public init(timeout: TimeInterval = 20, urlSession: URLSession? = nil) {
        self.timeout = timeout
        if let urlSession = urlSession {
            self.session = urlSession
        } else {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = timeout
            config.timeoutIntervalForResource = timeout
            config.httpCookieAcceptPolicy = .always
            config.httpShouldSetCookies = true
            self.session = URLSession(configuration: config)
        }
    }

    /// Executes full synchronous provisioning against Apple GrandSlam and persists `adi.pb`.
    @discardableResult
    public func provision(
        engine: CoreADIEngine,
        profile: AnisetteDeviceProfile,
        dsid: UInt64 = 0
    ) throws -> ProvisioningResult {
        // Step 1: Request SPIM from Apple GrandSlam
        let startBody = try Self.buildStartRequestPlist()
        let startRespData = try performRequest(
            url: Self.startProvisioningURL,
            body: startBody,
            profile: profile
        )
        let (spim, ptxid) = try Self.parseStartResponsePlist(startRespData)

        // Step 2: Generate CPIM via CoreADI
        let startRes = engine.startProvisioning(dsid: dsid, spim: spim)
        guard startRes.status == 0, !startRes.cpim.isEmpty else {
            if startRes.session != 0 {
                _ = engine.destroySession(startRes.session)
            }
            throw AnisetteToolkitError.provisioningStartFailed(startRes.status)
        }

        var sessionConsumed = false
        defer {
            if !sessionConsumed && startRes.session != 0 {
                _ = engine.destroySession(startRes.session)
            }
        }

        // Step 3: Send CPIM to Apple GrandSlam and receive PTM + TK + Routing Info
        let finishBody = try Self.buildFinishRequestPlist(cpim: startRes.cpim)
        let finishRespData = try performRequest(
            url: Self.finishProvisioningURL,
            body: finishBody,
            profile: profile
        )
        let (ptm, tk, routingInfo) = try Self.parseFinishResponsePlist(
            finishRespData,
            defaultRoutingInfo: profile.routingInfo
        )

        // Step 4: Finalize provisioning in CoreADI (writes adi.pb)
        let endStatus = engine.endProvisioning(session: startRes.session, ptm: ptm, tk: tk)
        sessionConsumed = true
        guard endStatus == 0 else {
            throw AnisetteToolkitError.provisioningEndFailed(endStatus)
        }

        if routingInfo != 0 {
            _ = engine.setRoutingInfo(dsid: dsid, routingInfo: routingInfo)
        }

        return ProvisioningResult(routingInfo: routingInfo, ptxid: ptxid)
    }

    // MARK: - XML Plist Builders & Parsers (internal/public for testability)

    public static func buildStartRequestPlist() throws -> Data {
        let payload: [String: Any] = [
            "Header": [String: Any](),
            "Request": [String: Any]()
        ]
        return try PropertyListSerialization.data(fromPropertyList: payload, format: .xml, options: 0)
    }

    public static func buildFinishRequestPlist(cpim: Data) throws -> Data {
        let payload: [String: Any] = [
            "Header": [String: Any](),
            "Request": [
                "cpim": cpim.base64EncodedString()
            ]
        ]
        return try PropertyListSerialization.data(fromPropertyList: payload, format: .xml, options: 0)
    }

    public static func parseStartResponsePlist(_ data: Data) throws -> (spim: Data, ptxid: String?) {
        let response = try extractResponseDictionary(from: data)
        try validateStatusIfPresent(in: response)

        guard let spimB64 = response["spim"] as? String,
              let spim = Data(base64Encoded: spimB64),
              !spim.isEmpty else {
            throw AnisetteToolkitError.invalidProvisioningResponse("Missing or invalid 'spim' field")
        }
        let ptxid = response["ptxid"] as? String
        return (spim, ptxid)
    }

    public static func parseFinishResponsePlist(
        _ data: Data,
        defaultRoutingInfo: UInt64 = 17106176
    ) throws -> (ptm: Data, tk: Data, routingInfo: UInt64) {
        let response = try extractResponseDictionary(from: data)
        try validateStatusIfPresent(in: response)

        guard let ptmB64 = response["ptm"] as? String,
              let ptm = Data(base64Encoded: ptmB64),
              !ptm.isEmpty else {
            throw AnisetteToolkitError.invalidProvisioningResponse("Missing or invalid 'ptm' field")
        }
        guard let tkB64 = response["tk"] as? String,
              let tk = Data(base64Encoded: tkB64),
              !tk.isEmpty else {
            throw AnisetteToolkitError.invalidProvisioningResponse("Missing or invalid 'tk' field")
        }

        let routingInfo: UInt64
        if let rStr = response["X-Apple-I-MD-RINFO"] as? String, let parsed = UInt64(rStr) {
            routingInfo = parsed
        } else if let rNum = response["X-Apple-I-MD-RINFO"] as? NSNumber {
            routingInfo = rNum.uint64Value
        } else {
            routingInfo = defaultRoutingInfo
        }

        return (ptm, tk, routingInfo)
    }

    // MARK: - Private HTTP & Plist Helpers

    private static func extractResponseDictionary(from data: Data) throws -> [String: Any] {
        let rawObj: Any
        do {
            rawObj = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
        } catch {
            throw AnisetteToolkitError.invalidProvisioningResponse("Malformed XML plist: \(error.localizedDescription)")
        }
        guard let root = rawObj as? [String: Any],
              let response = root["Response"] as? [String: Any] else {
            throw AnisetteToolkitError.invalidProvisioningResponse("Missing 'Response' dictionary")
        }
        return response
    }

    private static func validateStatusIfPresent(in response: [String: Any]) throws {
        guard let status = response["Status"] as? [String: Any] else { return }
        if let ec = (status["ec"] as? NSNumber)?.intValue, ec != 0 {
            let em = (status["em"] as? String) ?? "Unknown error"
            throw AnisetteToolkitError.provisioningServerRejected(code: ec, message: em)
        }
    }

    private func performRequest(
        url: URL,
        body: Data,
        profile: AnisetteDeviceProfile
    ) throws -> Data {
        var req = URLRequest(url: url, timeoutInterval: timeout)
        req.httpMethod = "POST"
        req.httpBody = body
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.setValue(profile.userAgent, forHTTPHeaderField: "User-Agent")
        req.setValue(profile.deviceID, forHTTPHeaderField: "X-Mme-Device-Id")
        req.setValue(profile.clientInfo, forHTTPHeaderField: "X-Mme-Client-Info")
        req.setValue(profile.clientInfo, forHTTPHeaderField: "X-MMe-Client-Info")
        req.setValue(profile.localUserID, forHTTPHeaderField: "X-Apple-I-MD-LU")
        req.setValue(profile.appName, forHTTPHeaderField: "X-Apple-Client-App-Name")
        req.setValue(AnisetteData.formatClientTime(Date()), forHTTPHeaderField: "X-Apple-I-Client-Time")

        let sem = DispatchSemaphore(value: 0)
        var resultData: Data?
        var resultResp: URLResponse?
        var resultErr: Error?

        let task = session.dataTask(with: req) { data, response, error in
            resultData = data
            resultResp = response
            resultErr = error
            sem.signal()
        }
        task.resume()

        if sem.wait(timeout: .now() + timeout + 5) == .timedOut {
            task.cancel()
            throw AnisetteToolkitError.provisioningNetworkFailed("Request timed out")
        }

        if let err = resultErr {
            throw AnisetteToolkitError.provisioningNetworkFailed(err.localizedDescription)
        }
        if let http = resultResp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw AnisetteToolkitError.provisioningNetworkFailed("HTTP \(http.statusCode)")
        }
        guard let data = resultData, !data.isEmpty else {
            throw AnisetteToolkitError.invalidProvisioningResponse("Empty HTTP response body")
        }
        return data
    }
}
