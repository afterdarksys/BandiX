import Foundation
import SwiftUI

struct Finding: Identifiable, Hashable {
    let id = UUID()
    let number: Int
    let type: FindingType
    let severity: Severity
    let title: String
    let summary: String
    let details: [String: String]
    let processID: pid_t?
    let processName: String?
    let port: UInt16?
    let remoteAddress: String?

    // Threat Intelligence
    var threatIntel: ThreatIntel?

    struct ThreatIntel: Hashable {
        let threatScore: Double
        let classification: String
        let confidence: String
        let similarThreats: [String]
        let recommendation: String
        let cached: Bool
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }

    static func == (lhs: Finding, rhs: Finding) -> Bool {
        lhs.id == rhs.id
    }
}

enum FindingType {
    case openPort
    case tcpConnection
    case webSocket
    case suspiciousProcess
    case hiddenService
    case questionableConfig

    var icon: String {
        switch self {
        case .openPort: return "network"
        case .tcpConnection: return "arrow.left.arrow.right"
        case .webSocket: return "bubble.left.and.bubble.right"
        case .suspiciousProcess: return "exclamationmark.triangle"
        case .hiddenService: return "eye.slash"
        case .questionableConfig: return "gearshape.badge.questionmark"
        }
    }

    var displayName: String {
        switch self {
        case .openPort: return "Open Port"
        case .tcpConnection: return "TCP Connection"
        case .webSocket: return "WebSocket"
        case .suspiciousProcess: return "Suspicious Process"
        case .hiddenService: return "Hidden Service"
        case .questionableConfig: return "Questionable Configuration"
        }
    }
}

enum Severity: String {
    case low = "low"
    case medium = "medium"
    case high = "high"
    case critical = "critical"

    var color: Color {
        switch self {
        case .low: return .green
        case .medium: return .yellow
        case .high: return .orange
        case .critical: return .red
        }
    }
}
