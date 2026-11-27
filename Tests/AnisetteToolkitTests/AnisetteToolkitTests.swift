import XCTest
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
}
