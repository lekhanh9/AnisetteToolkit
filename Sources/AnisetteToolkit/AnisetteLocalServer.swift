import Foundation
import Darwin

/// Parsed HTTP/1.1 request for `AnisetteLocalServer`.
public struct AnisetteHTTPRequest: Equatable, Sendable {
    public let method: String
    public let path: String
    public let query: [String: String]
    public let headers: [String: String]
    public let body: Data

    public static func parse(from rawData: Data) -> AnisetteHTTPRequest? {
        let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
        guard let range = rawData.range(of: sep),
              let headerText = String(data: rawData[..<range.lowerBound], encoding: .utf8) else {
            return nil
        }
        let lines = headerText.components(separatedBy: "\r\n")
        guard let first = lines.first else { return nil }
        let parts = first.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2 else { return nil }

        let method = String(parts[0]).uppercased()
        let rawTarget = String(parts[1])
        let path: String
        var query: [String: String] = [:]
        if let qIdx = rawTarget.firstIndex(of: "?") {
            path = String(rawTarget[..<qIdx])
            for pair in rawTarget[rawTarget.index(after: qIdx)...].split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1)
                if kv.count == 2 {
                    query[String(kv[0])] = String(kv[1]).removingPercentEncoding ?? String(kv[1])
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
            body: Data(rawData[range.upperBound...])
        )
    }
}

/// HTTP/1.1 response formatted by `AnisetteLocalServer`.
public struct AnisetteHTTPResponse: Equatable, Sendable {
    public let statusCode: Int
    public let statusText: String
    public let body: Data

    public init(statusCode: Int, statusText: String = "OK", body: Data) {
        self.statusCode = statusCode
        self.statusText = statusText
        self.body = body
    }

    public static func json(_ obj: Any, statusCode: Int = 200, statusText: String = "OK") -> AnisetteHTTPResponse {
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data("{}".utf8)
        return AnisetteHTTPResponse(statusCode: statusCode, statusText: statusText, body: data)
    }

    public static func error(_ message: String, statusCode: Int = 500, statusText: String = "Error") -> AnisetteHTTPResponse {
        .json(["error": message], statusCode: statusCode, statusText: statusText)
    }

    public func serialize() -> Data {
        var hdr = "HTTP/1.1 \(statusCode) \(statusText)\r\n"
        hdr += "Content-Type: application/json; charset=utf-8\r\n"
        hdr += "Content-Length: \(body.count)\r\n"
        hdr += "Access-Control-Allow-Origin: *\r\n"
        hdr += "Connection: close\r\n\r\n"
        var out = Data(hdr.utf8)
        out.append(body)
        return out
    }
}

/// Optional zero-dependency POSIX HTTP/1.1 loopback server (`http://127.0.0.1:6969`)
/// allowing SideStore / AltStore / external sideload apps to fetch Anisette headers locally.
public final class AnisetteLocalServer: @unchecked Sendable {
    public let host: String
    public let port: UInt16

    private let client: AnisetteClient
    private let stateLock = NSLock()
    private let acceptQueue = DispatchQueue(label: "com.anisettetoolkit.http.accept", qos: .userInitiated)
    private let workerQueue = DispatchQueue(label: "com.anisettetoolkit.http.worker", qos: .userInitiated, attributes: .concurrent)

    private var listenFD: Int32 = -1
    private var running: Bool = false

    public var isRunning: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return running
    }

    public init(client: AnisetteClient, host: String = "127.0.0.1", port: UInt16 = 6969) {
        self.client = client
        self.host = host
        self.port = port
    }

    deinit {
        stop()
    }

    public func start() throws {
        stateLock.lock()
        if running {
            stateLock.unlock()
            throw AnisetteError.serverAlreadyRunning
        }

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            let err = errno
            stateLock.unlock()
            throw AnisetteError.serverBindFailed(err)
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
            throw AnisetteError.serverBindFailed(EINVAL)
        }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sptr in
                Darwin.bind(fd, sptr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0, Darwin.listen(fd, 32) == 0 else {
            let err = errno
            Darwin.close(fd)
            stateLock.unlock()
            throw AnisetteError.serverBindFailed(err)
        }

        listenFD = fd
        running = true
        stateLock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop(fd: fd)
        }
    }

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

    public func handleRequest(_ req: AnisetteHTTPRequest) -> AnisetteHTTPResponse {
        if req.method == "OPTIONS" {
            return AnisetteHTTPResponse(statusCode: 204, statusText: "No Content", body: Data())
        }

        switch (req.method, req.path) {
        case ("GET", "/status"), ("GET", "/health"):
            return .json([
                "status": "ok",
                "ready": client.isReady,
                "binaries_ready": AnisetteBinaryManager.areBinariesReady(in: client.config.binariesDirectory),
                "provisioned": client.isReady && client.isMachineProvisioned(dsid: 0),
                "engine": "unicorn-arm64-tci-adid-akd"
            ])

        case ("GET", "/v3/client_info"):
            return .json(client.clientInfoDictionary())

        case ("GET", "/"), ("GET", "/v1/headers"), ("GET", "/headers"):
            let dsid = req.query["dsid"].flatMap(UInt64.init) ?? 0
            return fetchHeadersSync(dsid: dsid)

        case ("POST", "/v3/get_headers"):
            var dsid: UInt64 = 0
            if !req.body.isEmpty,
               let json = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
               let raw = json["dsid"] as? NSNumber {
                dsid = raw.uint64Value
            }
            return fetchHeadersSync(dsid: dsid)

        default:
            return .error("Not Found: \(req.method) \(req.path)", statusCode: 404, statusText: "Not Found")
        }
    }

    private func fetchHeadersSync(dsid: UInt64) -> AnisetteHTTPResponse {
        let sem = DispatchSemaphore(value: 0)
        var result: Result<AnisetteData, Error> = .failure(AnisetteError.invalidResponse("Cancelled"))
        Task {
            do {
                let data = try await client.getAnisetteData(dsid: dsid)
                result = .success(data)
            } catch {
                result = .failure(error)
            }
            sem.signal()
        }
        sem.wait()

        switch result {
        case .success(let data):
            if let bytes = try? data.jsonData() {
                return AnisetteHTTPResponse(statusCode: 200, statusText: "OK", body: bytes)
            }
            return .error("JSON encoding failed", statusCode: 500)
        case .failure(let err):
            return .error(err.localizedDescription, statusCode: 500, statusText: "Internal Server Error")
        }
    }

    private func acceptLoop(fd: Int32) {
        while isRunning {
            var caddr = sockaddr_in()
            var clen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let cfd = withUnsafeMutablePointer(to: &caddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sptr in
                    Darwin.accept(fd, sptr, &clen)
                }
            }
            if cfd < 0 {
                if errno == EINTR { continue }
                break
            }
            workerQueue.async { [weak self] in
                self?.serveClient(fd: cfd)
            }
        }
    }

    private func serveClient(fd: Int32) {
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 10, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var buf = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
        var expected: Int?

        while buf.count < 131_072 {
            let n = Darwin.recv(fd, &chunk, chunk.count, 0)
            if n <= 0 { break }
            buf.append(chunk, count: n)
            if expected == nil, let r = buf.range(of: sep) {
                let hdr = String(data: buf[..<r.lowerBound], encoding: .utf8) ?? ""
                var cl = 0
                for line in hdr.components(separatedBy: "\r\n") {
                    if line.lowercased().hasPrefix("content-length:") {
                        cl = Int(line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)) ?? 0
                        break
                    }
                }
                expected = r.upperBound + max(0, cl)
            }
            if let exp = expected, buf.count >= exp { break }
        }

        let resp = AnisetteHTTPRequest.parse(from: buf).map(handleRequest)
            ?? .error("Malformed HTTP request", statusCode: 400, statusText: "Bad Request")
        let wire = resp.serialize()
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
