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
    dependencies: [
        .package(path: "../unicorn-ios")
    ],
    targets: [
        .target(
            name: "AnisetteToolkit",
            dependencies: [
                .product(name: "CoreADISwift", package: "unicorn-ios"),
                .product(name: "UnicornSwift", package: "unicorn-ios")
            ],
            path: "Sources/AnisetteToolkit"
        ),
        .testTarget(
            name: "AnisetteToolkitTests",
            dependencies: ["AnisetteToolkit"],
            path: "Tests/AnisetteToolkitTests"
        )
    ]
)
