// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ALEFID",
    platforms: [
        .iOS(.v15)
    ],
    products: [
        .library(name: "ALEFID", targets: ["ALEFID"])
    ],
    dependencies: [
        .package(
            url: "https://github.com/openid/AppAuth-iOS.git",
            .upToNextMajor(from: "3.0.0")
        )
    ],
    targets: [
        .target(
            name: "ALEFID",
            dependencies: [
                .product(name: "AppAuth", package: "AppAuth-iOS")
            ],
            path: "Sources/ALEFID"
        ),
        .testTarget(
            name: "ALEFIDTests",
            dependencies: [
                "ALEFID",
                .product(name: "AppAuth", package: "AppAuth-iOS")
            ],
            path: "Tests/ALEFIDTests"
        )
    ],
    swiftLanguageModes: [.v6]
)
