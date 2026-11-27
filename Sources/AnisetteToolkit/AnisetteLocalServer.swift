import Foundation
import Darwin

/// Parsed HTTP/1.1 request handled by `AnisetteLocalServer`.
public struct AnisetteHTTPRequest: Equatable {
    public let method: String
    public let path: String
    public let query: [String: String]
    public let headers: [String: String]
    public let body: Data

    /// Parses raw HTTP/1.1 request bytes (headers + body).
    public static func parse(from rawData: Data) -> AnisetteHTTPRequest? {
        let separator = Data([0x0D, 0x0A, 0x0D, 0x0A]) // \r\n\r\n
        guard let sepRange = rawData.range(of: separator) else { return nil }

        let headerData = rawData[..<sepRange.lowerBound]
        let bodyData = rawData[sepRange.upperBound...]
        guard let headerText = String(data: headerData, encoding: .utf8) else { return nil }

        let lines = headerText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let parts = requestLine.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2 else { return nil }

        let method = String(parts[0]).uppercased()
        let rawTarget = String(parts[1])

        let path: String
        var query: [String: String] = [:]
        if let qIdx = rawTarget.firstIndex(of: "?") {
            path = String(rawTarget[..<qIdx])
            let queryStr = String(rawTarget[rawTarget.index(after: qIdx)...])
            for pair in queryStr.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1)
                if kv.count == 2 {
                    let k = String(kv[0]).removingPercentEncoding ?? String(kv[0])
                    let v = String(kv[1]).removingPercentEncoding ?? String(kv[1])
                    query[k] = v
                }
            }
        } else {
            path = rawTarget
        }

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }

        return AnisetteHTTPRequest(
            method: method,
            path: path,
            query: query,
            headers: headers,
            body: Data(bodyData)
        )
    }
}

/// Lightweight HTTP/1.1 response formatted by `AnisetteLocalServer`.
public struct AnisetteHTTPResponse: Equatable {
    public let statusCode: Int
    public let statusText: String
    public let contentType: String
    public let body: Data

    public init(
        statusCode: Int,
        statusText: String = "OK",
        contentType: String = "application/json; charset=utf-8",
        body: Data
    ) {
        self.statusCode = statusCode
        self.statusText = statusText
        self.contentType = contentType
        self.body = body
    }

    public static func json(_ object: Any, statusCode: Int = 200, statusText: String = "OK") -> AnisetteHTTPResponse {
        let data = (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
        return AnisetteHTTPResponse(statusCode: statusCode, statusText: statusText, body: data)
    }

    public static func error(_ message: String, statusCode: Int = 500, statusText: String = "Error") -> AnisetteHTTPResponse {
        return .json(["error": message], statusCode: statusCode, statusText: statusText)
    }

    public func serialize() -> Data {
        var header = "HTTP/1.1 \(statusCode) \(statusText)\r\n"
        header += "Content-Type: \(contentType)\r\n"
        header += "Content-Length: \(body.count)\r\n"
        header += "Access-Control-Allow-Origin: *\r\n"
        header += "Connection: close\r\n"
        header += "\r\n"

        var out = Data(header.utf8)
        out.append(body)
        return out
    }
}

/// Zero-dependency POSIX loopback HTTP/1.1 server compatible with SideStore, AltStore, and Anisette v1/v3 clients.
///
/// Exposed endpoints:
/// - `GET /`                    -> Anisette v1/SideStore JSON headers (default SideStore Anisette URL)
/// - `GET /v1/headers`          -> Anisette headers JSON (optional `?dsid=<UInt64>`)
/// - `GET /headers`             -> Alias for `/v1/headers`
/// - `GET /v3/client_info`      -> SideStore Anisette v3 client info (`client_info`, `user_agent`)
/// - `POST /v3/get_headers`     -> SideStore Anisette v3 headers JSON
/// - `POST /v1/provision`       -> Manual or automatic provisioning (`action`: `auto` | `start` | `end` | `cancel`)
/// - `POST /provision`          -> Alias for `/v1/provision`
/// - `GET /status`, `/health`   -> JSON runtime status (engine mode, provisioned state, device ID)
public final class AnisetteLocalServer {
    public let host: String
    public let port: UInt16

    private unowned let toolkit: AnisetteToolkit
    private let stateLock = NSLock()
    private let acceptQueue = DispatchQueue(label: "com.anisettetoolkit.server.accept", qos: .userInitiated)
    private let workerQueue = DispatchQueue(label: "com.anisettetoolkit.server.worker", qos: .userInitiated, attributes: .concurrent)

    private var listenFD: Int32 = -1
    private var running: Bool = false

    public var isRunning: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return running
    }

    public init(toolkit: AnisetteToolkit, host: String = "127.0.0.1", port: UInt16 = 6969) {
        self.toolkit = toolkit
        self.host = host
        self.port = port
    }

    deinit {
        stop()
    }

    /// Binds the TCP listening socket and begins accepting requests in the background.
    public func start() throws {
        stateLock.lock()
        if running {
            stateLock.unlock()
            throw AnisetteToolkitError.serverAlreadyRunning
        }

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            let err = errno
            stateLock.unlock()
            throw AnisetteToolkitError.serverBindFailed(err)
        }

        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        if host == "0.0.0.0" || host.isEmpty {
            addr.sin_addr.s_addr = INADDR_ANY.bigEndian
        } else if inet_pton(AF_INET, host, &addr.sin_addr) != 1 {
            Darwin.close(fd)
            stateLock.unlock()
            throw AnisetteToolkitError.serverBindFailed(EINVAL)
        }

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            stateLock.unlock()
            throw AnisetteToolkitError.serverBindFailed(err)
        }

        guard Darwin.listen(fd, 32) == 0 else {
            let err = errno
            Darwin.close(fd)
            stateLock.unlock()
            throw AnisetteToolkitError.serverBindFailed(err)
        }

        listenFD = fd
        running = true
        stateLock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop(fd: fd)
        }
    }

    /// Stops listening and closes the server socket cleanly.
    public func stop() {
        stateLock.lock()
        let fd = listenFD
        listenFD = -1
        running = false
        stateLock.unlock()

        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }

    /// Routes an already-parsed HTTP request (exposed publicly for direct testing & in-memory adapters).
    public func handleRequest(_ request: AnisetteHTTPRequest) -> AnisetteHTTPResponse {
        if request.method == "OPTIONS" {
            return AnisetteHTTPResponse(statusCode: 204, statusText: "No Content", body: Data())
        }

        switch (request.method, request.path) {
        case ("GET", "/status"), ("GET", "/health"):
            let st = toolkit.status()
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            let data = (try? encoder.encode(st)) ?? Data("{}".utf8)
            return AnisetteHTTPResponse(statusCode: 200, statusText: "OK", body: data)

        case ("GET", "/v3/client_info"):
            return .json(toolkit.clientInfoDictionary(), statusCode: 200)

        case ("GET", "/"), ("GET", "/v1/headers"), ("GET", "/headers"), ("GET", "/v1/provisioning"):
            let dsid = request.query["dsid"].flatMap { UInt64($0) } ?? 0
            return buildHeadersResponse(dsid: dsid)

        case ("POST", "/v3/get_headers"):
            var dsid: UInt64 = 0
            if !request.body.isEmpty,
               let json = (try? JSONSerialization.jsonObject(with: request.body)) as? [String: Any],
               let rawDsid = json["dsid"] as? NSNumber {
                dsid = rawDsid.uint64Value
            }
            return buildHeadersResponse(dsid: dsid)

        case ("POST", "/v1/provision"), ("POST", "/provision"):
            return handleProvisionRequest(request)

        default:
            return .error("Not Found: \(request.method) \(request.path)", statusCode: 404, statusText: "Not Found")
        }
    }

    // MARK: - Private Route Handlers

    private func buildHeadersResponse(dsid: UInt64) -> AnisetteHTTPResponse {
        do {
            let data = try toolkit.fetchAnisetteData(dsid: dsid)
            let json = try data.jsonData(prettyPrinted: false)
            return AnisetteHTTPResponse(statusCode: 200, statusText: "OK", body: json)
        } catch {
            return .error(error.localizedDescription, statusCode: 500, statusText: "Internal Server Error")
        }
    }

    private func handleProvisionRequest(_ request: AnisetteHTTPRequest) -> AnisetteHTTPResponse {
        guard !request.body.isEmpty,
              let json = (try? JSONSerialization.jsonObject(with: request.body)) as? [String: Any] else {
            return .error("Invalid or empty JSON payload", statusCode: 400, statusText: "Bad Request")
        }

        let action = (json["action"] as? String) ?? ""
        let dsid = (json["dsid"] as? NSNumber)?.uint64Value ?? 0

        if action == "auto" {
            let force = (json["force"] as? Bool) ?? false
            do {
                let res = try toolkit.provisionIfNeeded(dsid: dsid, force: force)
                return .json([
                    "status": "ok",
                    "provisioned": true,
                    "routing_info": res?.routingInfo ?? toolkit.profile.routingInfo
                ])
            } catch {
                return .error(error.localizedDescription, statusCode: 500, statusText: "Internal Server Error")
            }
        }

        if action == "start" || json["spki"] != nil || json["spim"] != nil {
            let b64 = (json["spim"] as? String) ?? (json["spki"] as? String) ?? ""
            guard let spim = Data(base64Encoded: b64), !spim.isEmpty else {
                return .error("Missing or invalid base64 'spim'/'spki'", statusCode: 400, statusText: "Bad Request")
            }
            do {
                let res = try toolkit.startProvisioningSession(dsid: dsid, spim: spim)
                return .json([
                    "status": "ok",
                    "session_id": res.session,
                    "request": res.cpim.base64EncodedString(),
                    "cpim": res.cpim.base64EncodedString()
                ])
            } catch {
                return .error(error.localizedDescription, statusCode: 500, statusText: "Internal Server Error")
            }
        }

        if action == "end" || json["ptm"] != nil || json["pkey"] != nil {
            let sessionId = (json["session_id"] as? NSNumber)?.uint32Value ?? 0
            let ptmB64 = (json["ptm"] as? String) ?? (json["pkey"] as? String) ?? ""
            let tkB64 = (json["tk"] as? String) ?? (json["routing_info"] as? String) ?? ""
            guard let ptm = Data(base64Encoded: ptmB64),
                  let tk = Data(base64Encoded: tkB64) else {
                return .error("Missing or invalid base64 'ptm'/'tk'", statusCode: 400, statusText: "Bad Request")
            }
            let rinfo = (json["X-Apple-I-MD-RINFO"] as? String).flatMap { UInt64($0) }
                ?? (json["rinfo"] as? NSNumber)?.uint64Value
            do {
                try toolkit.endProvisioningSession(
                    session: sessionId,
                    ptm: ptm,
                    tk: tk,
                    dsid: dsid,
                    routingInfo: rinfo
                )
                return .json(["status": "ok", "message": "Provisioning completed"])
            } catch {
                return .error(error.localizedDescription, statusCode: 500, statusText: "Internal Server Error")
            }
        }

        if action == "cancel" {
            let sessionId = (json["session_id"] as? NSNumber)?.uint32Value ?? 0
            toolkit.cancelProvisioningSession(sessionId)
            return .json(["status": "ok", "message": "Session cancelled"])
        }

        return .error("Unsupported action '\(action)'", statusCode: 400, statusText: "Bad Request")
    }

    // MARK: - Socket I/O

    private func acceptLoop(fd: Int32) {
        while isRunning {
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(fd, sockPtr, &clientLen)
                }
            }
            if clientFD < 0 {
                if errno == EINTR { continue }
                break
            }

            workerQueue.async { [weak self] in
                self?.serveClient(fd: clientFD)
            }
        }
    }

    private func serveClient(fd: Int32) {
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 10, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
        var expectedTotal: Int? = nil

        while buffer.count < 131_072 {
            let n = Darwin.recv(fd, &chunk, chunk.count, 0)
            if n <= 0 { break }
            buffer.append(chunk, count: n)

            if expectedTotal == nil, let range = buffer.range(of: sep) {
                let hdrStr = String(data: buffer[..<range.lowerBound], encoding: .utf8) ?? ""
                var contentLength = 0
                for line in hdrStr.components(separatedBy: "\r\n") {
                    if line.lowercased().hasPrefix("content-length:") {
                        let val = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                        contentLength = Int(val) ?? 0
                        break
                    }
                }
                expectedTotal = range.upperBound + max(0, contentLength)
            }

            if let total = expectedTotal, buffer.count >= total {
                break
            }
        }

        let response: AnisetteHTTPResponse
        if let req = AnisetteHTTPRequest.parse(from: buffer) {
            response = handleRequest(req)
        } else {
            response = .error("Malformed HTTP request", statusCode: 400, statusText: "Bad Request")
        }

        let wire = response.serialize()
        wire.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < wire.count {
                let n = Darwin.send(fd, base.advanced(by: sent), wire.count - sent, 0)
                if n <= 0 { break }
                sent += n
            }
        }
    }
}
