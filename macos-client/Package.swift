// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ClaudeEnvMacClient",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "ClaudeEnvMacClient", targets: ["ClaudeEnvMacClient"]),
        .executable(name: "claudeenv-mac", targets: ["ClaudeEnvMacCLI"])
    ],
    targets: [
        .target(
            name: "ClaudeEnvMacClient",
            linkerSettings: [
                .linkedFramework("NetworkExtension", .when(platforms: [.macOS]))
            ]),
        .executableTarget(name: "ClaudeEnvMacCLI", dependencies: ["ClaudeEnvMacClient"]),
        .testTarget(name: "ClaudeEnvMacClientTests", dependencies: ["ClaudeEnvMacClient"])
    ],
    swiftLanguageVersions: [.v5]
)
