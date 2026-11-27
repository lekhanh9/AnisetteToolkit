# AnisetteToolkit

Standalone SwiftPM toolkit built on top of `unicorn-ios` (`CoreADISwift` + `UnicornSwift`) for direct Anisette communication with **SideStore**, **AltStore**, **Feather**, and sideloaded iOS apps.

## Features

- **Dual-Mode CoreADI Backend**: Inherits `CoreADIEngine` from `../unicorn-ios` — runs in-process **Native** mode first and falls back seamlessly to **Unicorn ARM64 Emulation**.
- **Built-in Apple GrandSlam Provisioning**: Pure-Swift `AnisetteProvisioner` handles `startMachineProvisioning` → `CoreADIEngine.startProvisioning` → `finishMachineProvisioning` → `CoreADIEngine.endProvisioning` to generate and persist `adi.pb` automatically.
- **Direct In-Process Swift API**: Drop-in `AnisetteData` & `URLRequest` header injection for sideloaded apps linking `AnisetteToolkit` directly (zero external server needed).
- **Embedded Local HTTP Server (`AnisetteLocalServer`)**: Zero-dependency POSIX loopback server (`http://127.0.0.1:6969`) compatible with SideStore / AltStore Anisette v1 & v3 endpoints.

## Prerequisites

Build the static Unicorn iOS core library inside `../unicorn-ios` first:

```sh
cd ../unicorn-ios
sh scripts/build_ios.sh
```

This creates `../unicorn-ios/build-ios/out/lib/libunicorn.a` which `AnisetteToolkit` links transitively via `Package.swift`.

## SwiftPM Integration

Add `AnisetteToolkit` to your app's `Package.swift` (or via Xcode **Add Package Dependencies → Add Local...**):

```swift
dependencies: [
    .package(path: "../AnisetteToolkit")
],
targets: [
    .target(
        name: "YourSideloadApp",
        dependencies: [
            .product(name: "AnisetteToolkit", package: "AnisetteToolkit")
        ]
    )
]
```

## Usage

### 1. Direct Swift API (Inside a Sideload App / SideStore Fork)

```swift
import Foundation
import AnisetteToolkit

let toolkit = AnisetteToolkit.shared
try toolkit.initialize() // loads/creates isolated storage + boots CoreADIEngine

// Sync or async/await (auto-provisions with Apple GrandSlam if adi.pb is missing)
let anisette = try await toolkit.fetchAnisetteDataAsync()

var request = URLRequest(url: URL(string: "https://gsa.apple.com/grandslam/GsService2")!)
anisette.apply(to: &request)
```

### 2. Local Loopback HTTP Server (For SideStore / AltStore Anisette URL)

```swift
import AnisetteToolkit

let toolkit = AnisetteToolkit.shared
try toolkit.initialize()
try toolkit.startLocalServer(host: "127.0.0.1", port: 6969)
```

Then configure SideStore / AltStore's **Anisette Server URL** to:

```text
http://127.0.0.1:6969
```

### Supported Local HTTP Endpoints

| Method & Path | Purpose |
| --- | --- |
| `GET /` | SideStore / AltStore Anisette v1 JSON headers (`X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`, `X-Mme-Device-Id`, `X-Mme-Client-Info`, ...) |
| `GET /v1/headers`, `GET /headers` | Same as `GET /` (supports optional `?dsid=<UInt64>`) |
| `GET /v3/client_info` | SideStore Anisette v3 client info (`client_info`, `user_agent`) |
| `POST /v3/get_headers` | SideStore Anisette v3 headers JSON |
| `POST /v1/provision`, `POST /provision` | Provisioning actions: `auto`, `start`, `end`, `cancel` |
| `GET /status`, `GET /health` | Engine mode (`native` / `unicorn`), provisioning state, device ID, storage path |
