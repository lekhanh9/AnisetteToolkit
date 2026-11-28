# AnisetteToolkit

On-device iOS Anisette toolkit built on Apple's iOS CoreADI (`adid` and `akd`) running inside [unicorn-ios](https://github.com/lekhanh9/unicorn-ios) in software TCI mode (no JIT, no jailbreak, no private entitlements).

## Overview

`AnisetteToolkit` lets sideloaded iOS 14.0+ apps generate Anisette headers locally on-device without relying on external Anisette servers or JIT compilation:

- **Unicorn ARM64 TCI (`UnicornTCI.xcframework`)**: Runs unmodified ARM64 Mach-O code in read-write memory only (`PROT_READ | PROT_WRITE`), without `MAP_JIT` or `PROT_EXEC`.
- **Native Core (`Native/` / `CAnisetteCore`)**:
  - `MachOUnicornEngine`: Loads ARM64 Mach-O `adid` and `akd`, resolves `LC_MAIN` and `LC_DYLD_CHAINED_FIXUPS`, hooks `FairPlayIOKit` storage encryption/decryption using CommonCrypto AES-128-CBC, and bridges Mach MIG and XPC calls in-process.
  - `ADISandboxHooks`: Redirects `adi.pb` storage into the app sandbox and handles `MGCopyAnswer`, `SecTask`, `ptrace`, and bootstrap calls.
  - `AppleIPSWExtractor` / `AnisetteCore`: C API (`CAnisetteCore.h`) plus streaming ZIP64 / UDIF (LZFSE) / APFS extraction for pulling `adid` and `akd` directly from an IPSW via HTTP Range requests.
- **Swift API (`Sources/AnisetteToolkit/`)**:
  - `AnisetteDeviceIdentity`: Reads the host device's hardware model, OS version, build, CFNetwork/Darwin versions, locale, and timezone via standard system APIs.
  - `AnisetteBinaryManager`: Extracts and caches `/usr/libexec/adid` and `/System/Library/PrivateFrameworks/AuthKit.framework/akd` on first launch directly from Apple's CDN IPSW (~10 MB downloaded via range requests), or from a custom URL, `.zip`, or local path.
  - `AnisetteClient`: Async provisioning (`GsService2/lookup`, `midStartProvisioning`, `midFinishProvisioning`) and OTP generation (`AnisetteData`).
  - `AnisetteLocalServer`: Optional local HTTP/1.1 loopback server (`127.0.0.1:6969`) compatible with SideStore and AltStore v1/v3 Anisette endpoints.

## Requirements

- iOS 14.0+ or macOS 12.0+
- Swift 5.7+

## Installation (Swift Package Manager)

Add `AnisetteToolkit` to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/lekhanh9/AnisetteToolkit.git", branch: "master")
]
```

`Package.swift` pulls the prebuilt `UnicornTCI.xcframework` from [lekhanh9/unicorn-ios](https://github.com/lekhanh9/unicorn-ios) automatically.

## Usage

```swift
import Foundation
import AnisetteToolkit

let client = AnisetteClient()

// Extract and cache `adid` + `akd` on first launch from Apple's CDN IPSW
try await client.prepareAndInitialize()

// Provision if needed and generate Anisette headers
let anisette = try await client.getAnisetteData()

var request = URLRequest(url: URL(string: "https://gsa.apple.com/grandslam/GsService2/")!)
anisette.apply(to: &request)
```

Custom binary sources are also supported via `.appleOfficialIPSW(url:)`, `.directURLs(...)`, `.zipArchiveURL(...)`, and `.localFiles(...)`.

### Optional Local Loopback Server

```swift
let server = AnisetteLocalServer(client: client, host: "127.0.0.1", port: 6969)
try server.start()
```

## License & Notice

`AnisetteToolkit` is licensed under the **GNU General Public License v2.0 or later** (`GPL-2.0-or-later`). See [LICENSE](LICENSE) for full terms.

This repository does not contain or redistribute any Apple proprietary binaries. Required runtime components are fetched directly from Apple's official servers on the user's own device at runtime.
