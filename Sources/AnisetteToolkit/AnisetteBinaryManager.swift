import Foundation
import CommonCrypto
import CAnisetteCore

/// Downloads, validates (Mach-O 64-bit + SHA-256), extracts, and caches `adid` and `akd`
/// inside the app's sandbox on first launch so zero Apple binaries are ever bundled in the repo or IPA.
public enum AnisetteBinaryManager {
    public static let adidFileName = "adid"
    public static let akdFileName = "akd"

    /// Checks whether valid 64-bit Mach-O `adid` and `akd` files exist in `directory`.
    public static func areBinariesReady(in directory: URL) -> Bool {
        let adidURL = directory.appendingPathComponent(adidFileName)
        let akdURL = directory.appendingPathComponent(akdFileName)
        return isValidMachO64(at: adidURL) && isValidMachO64(at: akdURL)
    }

    /// Ensures `adid` and `akd` are present in `destinationDirectory`, downloading/extracting once on first launch.
    @discardableResult
    public static func ensureBinaries(
        from source: AnisetteBinarySource,
        destinationDirectory: URL = AnisetteClientConfig.defaultBinariesDirectory(),
        forceRedownload: Bool = false,
        urlSession: URLSession = .shared
    ) async throws -> (adidURL: URL, akdURL: URL) {
        let fm = FileManager.default
        try fm.createDirectory(at: destinationDirectory, withIntermediateDirectories: true)

        let adidDest = destinationDirectory.appendingPathComponent(adidFileName)
        let akdDest = destinationDirectory.appendingPathComponent(akdFileName)

        if !forceRedownload && areBinariesReady(in: destinationDirectory) {
            return (adidDest, akdDest)
        }

        switch source {
        case .localDirectory(let dir):
            let srcAdid = dir.appendingPathComponent(adidFileName)
            let srcAkd = dir.appendingPathComponent(akdFileName)
            return try importLocalFiles(adidURL: srcAdid, akdURL: srcAkd, destinationDirectory: destinationDirectory)

        case .localFiles(let srcAdid, let srcAkd):
            return try importLocalFiles(adidURL: srcAdid, akdURL: srcAkd, destinationDirectory: destinationDirectory)

        case .directURLs(let adidURL, let akdURL, let adidSha, let akdSha):
            try await downloadBinary(from: adidURL, to: adidDest, expectedSHA256: adidSha, urlSession: urlSession)
            try await downloadBinary(from: akdURL, to: akdDest, expectedSHA256: akdSha, urlSession: urlSession)
            return (adidDest, akdDest)

        case .zipArchiveURL(let zipURL, let adidEntry, let akdEntry, let adidSha, let akdSha):
            let tmpZip = fm.temporaryDirectory.appendingPathComponent("anisette-bins-\(UUID().uuidString).zip")
            defer { try? fm.removeItem(at: tmpZip) }

            try await downloadRawFile(from: zipURL, to: tmpZip, urlSession: urlSession)
            return try importFromZIP(
                at: tmpZip,
                destinationDirectory: destinationDirectory,
                adidEntry: adidEntry,
                akdEntry: akdEntry,
                adidSHA256: adidSha,
                akdSHA256: akdSha
            )
        }
    }

    /// Extracts `adid` and `akd` from a local `.zip` file (e.g. picked from Files app).
    @discardableResult
    public static func importFromZIP(
        at zipURL: URL,
        destinationDirectory: URL = AnisetteClientConfig.defaultBinariesDirectory(),
        adidEntry: String = "adid",
        akdEntry: String = "akd",
        adidSHA256: String? = nil,
        akdSHA256: String? = nil
    ) throws -> (adidURL: URL, akdURL: URL) {
        let fm = FileManager.default
        try fm.createDirectory(at: destinationDirectory, withIntermediateDirectories: true)

        let adidDest = destinationDirectory.appendingPathComponent(adidFileName)
        let akdDest = destinationDirectory.appendingPathComponent(akdFileName)
        let adidTmp = destinationDirectory.appendingPathComponent(adidFileName + ".tmp")
        let akdTmp = destinationDirectory.appendingPathComponent(akdFileName + ".tmp")
        defer {
            try? fm.removeItem(at: adidTmp)
            try? fm.removeItem(at: akdTmp)
        }

        try extractZipEntry(zipURL: zipURL, entryName: adidEntry, destURL: adidTmp)
        try extractZipEntry(zipURL: zipURL, entryName: akdEntry, destURL: akdTmp)

        guard isValidMachO64(at: adidTmp) else { throw AnisetteError.invalidMachOBinary(adidFileName) }
        guard isValidMachO64(at: akdTmp) else { throw AnisetteError.invalidMachOBinary(akdFileName) }

        if let expected = adidSHA256 { try verifySHA256(of: adidTmp, expectedHex: expected, displayName: adidFileName) }
        if let expected = akdSHA256 { try verifySHA256(of: akdTmp, expectedHex: expected, displayName: akdFileName) }

        try replaceAtomically(src: adidTmp, dst: adidDest)
        try replaceAtomically(src: akdTmp, dst: akdDest)
        return (adidDest, akdDest)
    }

    /// Validates that a file starts with the 64-bit Mach-O little-endian magic (`0xFEEDFACF`).
    public static func isValidMachO64(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 4), header.count == 4 else { return false }
        let magic = UInt32(header[0])
            | (UInt32(header[1]) << 8)
            | (UInt32(header[2]) << 16)
            | (UInt32(header[3]) << 24)
        return magic == 0xFEEDFACF
    }

    /// Computes lowercase hex SHA-256 digest of a file on disk.
    public static func sha256Hex(of fileURL: URL) throws -> String {
        let data = try Data(contentsOf: fileURL)
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { raw in
            _ = CC_SHA256(raw.baseAddress, CC_LONG(data.count), &digest)
        }
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Private Helpers

    private static func importLocalFiles(
        adidURL: URL,
        akdURL: URL,
        destinationDirectory: URL
    ) throws -> (adidURL: URL, akdURL: URL) {
        guard isValidMachO64(at: adidURL), isValidMachO64(at: akdURL) else {
            throw AnisetteError.binariesMissing(adidURL.deletingLastPathComponent())
        }
        let adidDest = destinationDirectory.appendingPathComponent(adidFileName)
        let akdDest = destinationDirectory.appendingPathComponent(akdFileName)

        if adidURL.standardizedFileURL != adidDest.standardizedFileURL {
            try copyAtomically(from: adidURL, to: adidDest)
        }
        if akdURL.standardizedFileURL != akdDest.standardizedFileURL {
            try copyAtomically(from: akdURL, to: akdDest)
        }
        return (adidDest, akdDest)
    }

    private static func downloadBinary(
        from url: URL,
        to destURL: URL,
        expectedSHA256: String?,
        urlSession: URLSession
    ) async throws {
        let tmp = destURL.appendingPathExtension("dl-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmp) }

        try await downloadRawFile(from: url, to: tmp, urlSession: urlSession)
        guard isValidMachO64(at: tmp) else {
            throw AnisetteError.invalidMachOBinary(destURL.lastPathComponent)
        }
        if let expected = expectedSHA256 {
            try verifySHA256(of: tmp, expectedHex: expected, displayName: destURL.lastPathComponent)
        }
        try replaceAtomically(src: tmp, dst: destURL)
    }

    private static func downloadRawFile(from url: URL, to destURL: URL, urlSession: URLSession) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let task = urlSession.downloadTask(with: url) { tempLoc, response, error in
                if let error = error {
                    continuation.resume(throwing: AnisetteError.downloadFailed(error.localizedDescription))
                    return
                }
                if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                    continuation.resume(throwing: AnisetteError.httpError(
                        statusCode: http.statusCode,
                        message: "Download failed for \(url.lastPathComponent)"
                    ))
                    return
                }
                guard let tempLoc = tempLoc else {
                    continuation.resume(throwing: AnisetteError.downloadFailed("Empty download location for \(url.lastPathComponent)"))
                    return
                }
                do {
                    let fm = FileManager.default
                    if fm.fileExists(atPath: destURL.path) {
                        try fm.removeItem(at: destURL)
                    }
                    try fm.moveItem(at: tempLoc, to: destURL)
                    continuation.resume()
                } catch {
                    continuation.resume(throwing: error)
                }
            }
            task.resume()
        }
    }

    private static func extractZipEntry(zipURL: URL, entryName: String, destURL: URL) throws {
        var errPtr: UnsafeMutablePointer<CChar>? = nil
        let rc = zipURL.path.withCString { cZip in
            entryName.withCString { cEntry in
                destURL.path.withCString { cDest in
                    atk_zip_extract_entry(cZip, cEntry, cDest, &errPtr)
                }
            }
        }
        defer { if let p = errPtr { atk_free_string(p) } }
        guard rc == ATK_OK.rawValue else {
            let msg = errPtr.map { String(cString: $0) } ?? "code \(rc)"
            throw AnisetteError.archiveExtractFailed(msg)
        }
    }

    private static func verifySHA256(of fileURL: URL, expectedHex: String, displayName: String) throws {
        let actual = try sha256Hex(of: fileURL)
        let norm = expectedHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard actual == norm else {
            throw AnisetteError.checksumMismatch(file: displayName, expected: norm, actual: actual)
        }
    }

    private static func copyAtomically(from src: URL, to dst: URL) throws {
        let tmp = dst.appendingPathExtension("tmp-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmp) }
        try FileManager.default.copyItem(at: src, to: tmp)
        try replaceAtomically(src: tmp, dst: dst)
    }

    private static func replaceAtomically(src: URL, dst: URL) throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: dst.path) {
            _ = try fm.replaceItemAt(dst, withItemAt: src)
        } else {
            try fm.moveItem(at: src, to: dst)
        }
    }
}
