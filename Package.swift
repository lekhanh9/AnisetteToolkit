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
        ),
        .executable(
            name: "anisette-cli",
            targets: ["AnisetteCLI"]
        )
    ],
    dependencies: [],
    targets: [
        .binaryTarget(
            name: "Unicorn",
            url: "https://github.com/lekhanh9/unicorn-ios/releases/download/v2.1.4-tci.2/UnicornTCI.xcframework.zip",
            checksum: "2b446d736f327bfa3f1f5bf891dc752acb188d3f57c8c7ae38b7891b1c58e0ac"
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
        .executableTarget(
            name: "AnisetteCLI",
            dependencies: ["AnisetteToolkit"],
            path: "Sources/AnisetteCLI"
        ),
        .testTarget(
            name: "AnisetteToolkitTests",
            dependencies: ["AnisetteToolkit"],
            path: "Tests/AnisetteToolkitTests"
        )
    ],
    cxxLanguageStandard: .cxx17
)
