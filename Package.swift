// swift-tools-version: 5.7
import Foundation
import PackageDescription

let packageRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let unicornRoot = URL(fileURLWithPath: packageRoot)
    .deletingLastPathComponent()
    .appendingPathComponent("unicorn-ios")
    .path
let unicornStaticLib = "\(unicornRoot)/build-ios/out/lib/libunicorn.a"

let package = Package(
    name: "AnisetteToolkit",
    platforms: [
        .iOS(.v14),
        .macOS(.v12)
    ],
    products: [
        .library(
            name: "AnisetteToolkit",
            targets: ["AnisetteToolkit"]
        )
    ],
    dependencies: [],
    targets: [
        .target(
            name: "CAnisetteCore",
            path: "Native",
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("."),
                .headerSearchPath("../../unicorn-ios/include"),
                .headerSearchPath("../../unicorn-ios/build-ios/out/include")
            ],
            cxxSettings: [
                .headerSearchPath("."),
                .headerSearchPath("../../unicorn-ios/include"),
                .headerSearchPath("../../unicorn-ios/build-ios/out/include")
            ],
            linkerSettings: [
                .unsafeFlags([unicornStaticLib]),
                .linkedLibrary("z"),
                .linkedLibrary("compression"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("Security")
            ]
        ),
        .target(
            name: "AnisetteToolkit",
            dependencies: ["CAnisetteCore"],
            path: "Sources/AnisetteToolkit"
        ),
        .testTarget(
            name: "AnisetteToolkitTests",
            dependencies: ["AnisetteToolkit"],
            path: "Tests/AnisetteToolkitTests"
        )
    ],
    cxxLanguageStandard: .cxx17
)
