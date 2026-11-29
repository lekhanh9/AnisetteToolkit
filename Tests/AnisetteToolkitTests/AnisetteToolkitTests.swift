import XCTest
import CAnisetteCore
@testable import AnisetteToolkit

final class AnisetteToolkitTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("AnisetteToolkitTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir = tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    func testAnisetteDataFormatting() throws {
        let fixed = Date(timeIntervalSince1970: 1_700_000_000)
        let data = AnisetteData(
            machineID: "TUlEX1RFU1Q=",
            oneTimePassword: "T1RQX1RFU1Q=",
            routingInfo: 17106176,
            deviceUniqueIdentifier: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            localUserID: "0123456789ABCDEF0123456789ABCDEF01234567",
            date: fixed
        )
        let headers = data.httpHeaders
        XCTAssertEqual(headers["X-Apple-I-MD"], "T1RQX1RFU1Q=")
        XCTAssertEqual(headers["X-Apple-I-MD-M"], "TUlEX1RFU1Q=")
        XCTAssertEqual(headers["X-Apple-I-MD-RINFO"], "17106176")
        XCTAssertEqual(headers["X-Apple-I-Client-Time"], "2023-11-14T22:13:20Z")
        XCTAssertEqual(headers["X-Mme-Device-Id"], "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")

        let jsonBytes = try data.jsonData()
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: jsonBytes) as? [String: String])
        XCTAssertEqual(obj["X-Apple-I-MD"], "T1RQX1RFU1Q=")
    }

    func testUninitializedClientAndMissingBinaries() async {
        let cfg = AnisetteClientConfig(
            binariesDirectory: tempDir.appendingPathComponent("bins"),
            storageDirectory: tempDir.appendingPathComponent("adi")
        )
        XCTAssertFalse(AnisetteBinaryManager.areBinariesReady(in: cfg.binariesDirectory))

        let client = AnisetteClient(config: cfg)
        do {
            try await client.initialize()
            XCTFail("Expected binariesMissing error")
        } catch let err as AnisetteError {
            XCTAssertEqual(err, .binariesMissing(cfg.binariesDirectory))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        do {
            _ = try await client.getAnisetteData()
            XCTFail("Expected notInitialized error")
        } catch let err as AnisetteError {
            XCTAssertEqual(err, .notInitialized)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testLocalServerStatusAndClientInfoRoutes() throws {
        let cfg = AnisetteClientConfig(
            binariesDirectory: tempDir.appendingPathComponent("bins"),
            storageDirectory: tempDir.appendingPathComponent("adi")
        )
        let client = AnisetteClient(config: cfg)
        let server = AnisetteLocalServer(client: client)

        let statusReq = try XCTUnwrap(
            AnisetteHTTPRequest.parse(from: Data("GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8))
        )
        let statusResp = server.handleRequest(statusReq)
        XCTAssertEqual(statusResp.statusCode, 200)

        let infoReq = try XCTUnwrap(
            AnisetteHTTPRequest.parse(from: Data("GET /v3/client_info HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8))
        )
        let infoResp = server.handleRequest(infoReq)
        XCTAssertEqual(infoResp.statusCode, 200)
        let dict = try XCTUnwrap(JSONSerialization.jsonObject(with: infoResp.body) as? [String: String])
        XCTAssertEqual(dict["client_info"], cfg.clientInfo)
        XCTAssertTrue(cfg.clientInfo.contains("com.apple.AuthKit/1"))
        XCTAssertEqual(cfg.localUserID.count, 64)

        // Confirm deviceID persists cleanly across subsequent AnisetteClientConfig creations
        let cfg2 = AnisetteClientConfig(
            binariesDirectory: tempDir.appendingPathComponent("bins"),
            storageDirectory: tempDir.appendingPathComponent("adi")
        )
        XCTAssertEqual(cfg.deviceID, cfg2.deviceID)
        XCTAssertEqual(cfg.localUserID, cfg2.localUserID)

        // Confirm default official Apple CDN IPSW URL is valid HTTPS
        XCTAssertEqual(AnisetteBinarySource.defaultAppleIOS16IPSWURL.scheme, "https")
        XCTAssertEqual(AnisetteBinarySource.defaultAppleIOS16IPSWURL.host, "updates.cdn-apple.com")
    }

    func testNormalizeADIUDID() {
        func normalize(_ input: String) -> String {
            var buf = [CChar](repeating: 0, count: 64)
            input.withCString { ptr in
                atk_normalize_adi_udid(ptr, &buf, buf.count)
            }
            return String(cString: buf)
        }

        let hex40 = "281D3B75EBCD27058D123E072F50DE4C8B881F42"
        XCTAssertEqual(normalize(hex40), hex40)

        let hex40Lower = "281d3b75ebcd27058d123e072f50de4c8b881f42"
        XCTAssertEqual(normalize(hex40Lower), hex40Lower)

        let udid25 = "00008110-001234567890001E"
        XCTAssertEqual(normalize(udid25), udid25)

        let uuid = "EA77863D-AF58-44E5-9105-06903F216950"
        let normalizedUUID = normalize(uuid)
        XCTAssertEqual(normalizedUUID.count, 40)
        XCTAssertTrue(normalizedUUID.allSatisfy { ("0"..."9").contains($0) || ("A"..."F").contains($0) })
        XCTAssertEqual(normalizedUUID, normalize("  " + uuid + "\n"))

        XCTAssertEqual(normalize("").count, 0)
    }
}
