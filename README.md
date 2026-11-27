# AnisetteToolkit

On-device iOS Apple CoreADI (`adid` + `akd`) toolkit for **non-jailbroken iOS 14.0+ sideload apps** (SideStore, AltStore, Feather, custom signers), backed by **`unicorn-ios` in pure-C TCI mode (ZERO JIT, ZERO jailbreak, ZERO Apple binaries bundled in git/IPA)**.

## Architecture

- **`../unicorn-ios`**: Pure-C Unicorn Engine compiled with `-DUNICORN_ENABLE_TCI=ON` (Tiny Code Interpreter) for iOS 14.0+ ARM64. Allocates only `PROT_READ | PROT_WRITE` pages — never calls `MAP_JIT` or `mprotect(PROT_EXEC)`.
- **`Native/` (`CAnisetteCore`, C++17)**:
  - `MachOUnicornEngine`: Maps genuine iOS ARM64 Mach-O `adid` & `akd` into RW memory 1:1 and executes them inside Unicorn ARM64 TCI with dynamic `LC_MAIN` entry discovery, `LC_DYLD_CHAINED_FIXUPS` resolution, dynamic ObjC `AKADIProxy` method resolution, dynamic FairPlayIOKit storage crypto SVC hooks (pure-software AES-128-CBC via CommonCrypto — **ZERO `FairPlayIOKitUserClient` private entitlement**), SVC host thunks, reentrant `GuestCallFrame` stack, in-VM MIG RPC loopback, and synchronous XPC loopback.
  - `ADISandboxHooks`: Isolates `adi.pb` storage inside the app sandbox, overrides `UniqueDeviceID` via `MGCopyAnswer`, and satisfies `SecTask` / `ptrace` / `bootstrap` checks.
  - `AnisetteCore`: Minimal pure-C ABI (`CAnisetteCore.h`) + pure-zlib `.zip` extractor (`atk_zip_extract_entry`).
- **`Sources/AnisetteToolkit/` (Swift)**:
  - `AnisetteDeviceIdentity`: Automatically detects the user's real iOS hardware model (`hw.machine`), iOS version, build number, CFNetwork/Darwin versions, locale, timezone, and persists a stable per-device UDID (`device_id.txt`) so every user's iPhone/iPad generates matching Anisette headers automatically.
  - `AnisetteBinaryManager`: On first app launch, downloads `adid` and `akd` from app/user-configured URLs (direct links or a `.zip` bundle) or imports local files, verifies Mach-O 64-bit magic + optional SHA-256, and caches them inside `Application Support/AnisetteToolkit/bins/`. **Zero Apple binaries are committed to the repo or bundled in the IPA.**
  - `AnisetteClient`: Async Swift API + automatic Apple GrandSlam provisioning (`GsService2/lookup` → `midStartProvisioning` → `midFinishProvisioning`) + OTP generation (`AnisetteData`).
  - `AnisetteLocalServer`: Optional zero-dependency POSIX HTTP/1.1 loopback server (`http://127.0.0.1:6969`) compatible with SideStore & AltStore v1/v3 Anisette Server URLs.

## Build Prerequisite

Build the static iOS 14+ ARM64 TCI Unicorn library inside `../unicorn-ios`:

```sh
cd ../unicorn-ios
sh scripts/build_ios.sh
```

## Quick Start (Inside a Sideloaded iOS App)

```swift
import Foundation
import AnisetteToolkit

let client = AnisetteClient()

// 1. On first launch, download & cache `adid` + `akd` (from direct URLs or a .zip bundle)
try await client.prepareAndInitialize(
    from: .directURLs(
        adidURL: adidDownloadURL,
        akdURL: akdDownloadURL,
        adidSHA256: expectedAdidSha256,
        akdSHA256: expectedAkdSha256
    )
)
// Or from a single .zip archive containing "adid" and "akd":
// try await client.prepareAndInitialize(from: .zipArchiveURL(bundleZipURL))

// 2. Generate genuine iOS Anisette headers on-device (auto-provisions on first run)
let anisette = try await client.getAnisetteData()

var request = URLRequest(url: URL(string: "https://gsa.apple.com/grandslam/GsService2")!)
anisette.apply(to: &request)
```

## Optional Local Server for SideStore / AltStore

```swift
let server = AnisetteLocalServer(client: client, host: "127.0.0.1", port: 6969)
try server.start()
// Point SideStore / AltStore Anisette Server URL to: http://127.0.0.1:6969
```
