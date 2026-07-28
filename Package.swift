// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "BandiX",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(
            name: "BandiX",
            targets: ["BandiX"]
        )
    ],
    dependencies: [],
    targets: [
        .executableTarget(
            name: "BandiX",
            dependencies: [],
            path: ".",
            exclude: [
                "CLAUDE.md",
                "QUICKSTART.md",
                "README.md",
                "Package.swift",
                "Tests",
                "mock-api"
            ],
            sources: [
                "BandiX.swift",
                "ContentView.swift",
                "Models/Finding.swift",
                "Models/NativeSystemProbe.swift",
                "Models/SystemScanner.swift",
                "Views/FindingDetailView.swift",
                "Views/InvestigationSheet.swift",
                "Views/SettingsView.swift",
                "ThreatIntel/ThreatIntelligence.swift"
            ]
        ),
        .testTarget(
            name: "BandiXTests",
            dependencies: ["BandiX"],
            path: "Tests"
        )
    ]
)
