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
                "README.md",
                "Package.swift"
            ],
            sources: [
                "BandiX.swift",
                "ContentView.swift",
                "Models/Finding.swift",
                "Models/SystemScanner.swift",
                "Views/FindingDetailView.swift",
                "Views/InvestigationSheet.swift",
                "Views/SettingsView.swift",
                "ThreatIntel/ThreatIntelligence.swift"
            ]
        )
    ]
)
