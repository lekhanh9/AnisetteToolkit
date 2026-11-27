// swift-tools-version: 5.7
import PackageDescription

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
        .binaryTarget(
            name: "Unicorn",
            url: "https://github.com/lekhanh9/unicorn-ios/releases/download/v2.1.4-tci/UnicornTCI.xcframework.zip",
            checksum: "ad9fc4ffee190a0a368793fb6347380e2db513c87fa1f41c58dad07d07ae8dc0"
        ),
        .target(
            name: "CAnisetteCore",
            dependencies: ["Unicorn"],
            path: "Native",
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath(".")
            ],
            cxxSettings: [
                .headerSearchPath(".")
            ],
            linkerSettings: [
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
