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

    func testAnisetteDataHeadersAndSideStoreJSON() throws {
        let fixedDate = Date(timeIntervalSince1970: 1_700_000_000) // 2023-11-14T22:13:20Z
        let data = AnisetteData(
            machineID: "TUlEX1RFU1Q=",
            oneTimePassword: "T1RQX1RFU1Q=",
            routingInfo: 17106176,
            deviceUniqueIdentifier: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            deviceSerialNumber: "0",
            deviceDescription: AnisetteDeviceProfile.defaultIOSClientInfo,
            localUserID: "0123456789ABCDEF0123456789ABCDEF01234567",
            date: fixedDate,
            locale: "en_US",
            timeZone: "UTC"
        )

        let headers = data.httpHeaders
        XCTAssertEqual(headers["X-Apple-I-MD"], "T1RQX1RFU1Q=")
        XCTAssertEqual(headers["X-Apple-I-MD-M"], "TUlEX1RFU1Q=")
        XCTAssertEqual(headers["X-Apple-I-MD-RINFO"], "17106176")
        XCTAssertEqual(headers["X-Apple-I-MD-LU"], "0123456789ABCDEF0123456789ABCDEF01234567")
        XCTAssertEqual(headers["X-Apple-I-SRL-NO"], "0")
        XCTAssertEqual(headers["X-Apple-I-Client-Time"], "2023-11-14T22:13:20Z")
        XCTAssertEqual(headers["X-Apple-I-TimeZone"], "UTC")
        XCTAssertEqual(headers["X-Apple-Locale"], "en_US")
        XCTAssertEqual(headers["X-Mme-Device-Id"], "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
        XCTAssertEqual(headers["X-Mme-Client-Info"], AnisetteDeviceProfile.defaultIOSClientInfo)

        var req = URLRequest(url: URL(string: "https://gsa.apple.com/grandslam/GsService2")!)
        data.apply(to: &req)
        XCTAssertEqual(req.value(forHTTPHeaderField: "X-Apple-I-MD"), "T1RQX1RFU1Q=")
        XCTAssertEqual(req.value(forHTTPHeaderField: "X-Mme-Device-Id"), "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")

        let jsonBytes = try data.jsonData()
        let decoded = try XCTUnwrap(JSONSerialization.jsonObject(with: jsonBytes) as? [String: String])
        XCTAssertEqual(decoded["X-Apple-I-MD-M"], "TUlEX1RFU1Q=")
        XCTAssertEqual(decoded["X-Apple-I-MD-RINFO"], "17106176")
    }

    func testProvisionerPlistBuildersAndParsers() throws {
        let startReq = try AnisetteProvisioner.buildStartRequestPlist()
        XCTAssertFalse(startReq.isEmpty)

        let cpim = Data([0xDE, 0xAD, 0xBE, 0xEF])
        let finishReq = try AnisetteProvisioner.buildFinishRequestPlist(cpim: cpim)
        let parsedFinish = try XCTUnwrap(
            PropertyListSerialization.propertyList(from: finishReq, options: [], format: nil) as? [String: Any]
        )
        let reqDict = try XCTUnwrap(parsedFinish["Request"] as? [String: Any])
        XCTAssertEqual(reqDict["cpim"] as? String, cpim.base64EncodedString())

        let spimRaw = Data([0x01, 0x02, 0x03, 0x04])
        let startRespDict: [String: Any] = [
            "Response": [
                "spim": spimRaw.base64EncodedString(),
                "ptxid": "tx-123"
            ]
        ]
        let startRespData = try PropertyListSerialization.data(fromPropertyList: startRespDict, format: .xml, options: 0)
        let (spim, ptxid) = try AnisetteProvisioner.parseStartResponsePlist(startRespData)
        XCTAssertEqual(spim, spimRaw)
        XCTAssertEqual(ptxid, "tx-123")

        let ptmRaw = Data([0x10, 0x20])
        let tkRaw = Data([0x30, 0x40])
        let finishRespDict: [String: Any] = [
            "Response": [
                "Status": ["ec": 0, "em": ""],
                "ptm": ptmRaw.base64EncodedString(),
                "tk": tkRaw.base64EncodedString(),
                "X-Apple-I-MD-RINFO": "50660608"
            ]
        ]
        let finishRespData = try PropertyListSerialization.data(fromPropertyList: finishRespDict, format: .xml, options: 0)
        let (ptm, tk, rinfo) = try AnisetteProvisioner.parseFinishResponsePlist(finishRespData)
        XCTAssertEqual(ptm, ptmRaw)
        XCTAssertEqual(tk, tkRaw)
        XCTAssertEqual(rinfo, 50660608)

        let errorRespDict: [String: Any] = [
            "Response": [
                "Status": ["ec": -22421, "em": "Rejected"]
            ]
        ]
        let errorRespData = try PropertyListSerialization.data(fromPropertyList: errorRespDict, format: .xml, options: 0)
        XCTAssertThrowsError(try AnisetteProvisioner.parseFinishResponsePlist(errorRespData)) { error in
            XCTAssertEqual(
                error as? AnisetteToolkitError,
                .provisioningServerRejected(code: -22421, message: "Rejected")
            )
        }
    }

    func testUninitializedToolkitErrorsAndLocalServerRoutes() throws {
        let cfg = AnisetteToolkitConfiguration(storageDirectory: tempDir, autoProvision: false)
        let toolkit = AnisetteToolkit(configuration: cfg)

        XCTAssertFalse(toolkit.isInitialized)
        XCTAssertThrowsError(try toolkit.fetchAnisetteData()) { error in
            XCTAssertEqual(error as? AnisetteToolkitError, .notInitialized)
        }

        let server = AnisetteLocalServer(toolkit: toolkit)

        let statusRaw = Data("GET /status HTTP/1.1\r\nHost: 127.0.0.1:6969\r\n\r\n".utf8)
        let statusReq = try XCTUnwrap(AnisetteHTTPRequest.parse(from: statusRaw))
        let statusResp = server.handleRequest(statusReq)
        XCTAssertEqual(statusResp.statusCode, 200)

        let clientInfoRaw = Data("GET /v3/client_info HTTP/1.1\r\nHost: 127.0.0.1:6969\r\n\r\n".utf8)
        let clientInfoReq = try XCTUnwrap(AnisetteHTTPRequest.parse(from: clientInfoRaw))
        let clientInfoResp = server.handleRequest(clientInfoReq)
        XCTAssertEqual(clientInfoResp.statusCode, 200)
        let clientInfoJSON = try XCTUnwrap(
            JSONSerialization.jsonObject(with: clientInfoResp.body) as? [String: String]
        )
        XCTAssertEqual(clientInfoJSON["client_info"], AnisetteDeviceProfile.defaultIOSClientInfo)

        let notFoundRaw = Data("GET /unknown HTTP/1.1\r\nHost: 127.0.0.1:6969\r\n\r\n".utf8)
        let notFoundReq = try XCTUnwrap(AnisetteHTTPRequest.parse(from: notFoundRaw))
        let notFoundResp = server.handleRequest(notFoundReq)
        XCTAssertEqual(notFoundResp.statusCode, 404)
    }
}
