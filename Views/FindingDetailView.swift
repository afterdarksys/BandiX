import SwiftUI

struct FindingDetailView: View {
    let finding: Finding
    @State private var selectedAction: InvestigationAction?
    @State private var isMonitoring = false

    var body: some View {
        VStack(spacing: 0) {
            // Header
            VStack(spacing: 12) {
                HStack {
                    Image(systemName: finding.type.icon)
                        .font(.system(size: 40))
                        .foregroundColor(finding.severity.color)

                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text("#\(finding.number)")
                                .font(.system(.title3, design: .monospaced))
                                .foregroundColor(.secondary)
                            Text(finding.title)
                                .font(.title2)
                                .fontWeight(.semibold)
                        }
                        Text(finding.type.displayName)
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                    }

                    Spacer()

                    SeverityBadge(severity: finding.severity)
                }
                .padding()

                Divider()

                // Summary
                Text(finding.summary)
                    .font(.body)
                    .foregroundColor(.secondary)
                    .padding(.horizontal)
            }
            .background(Color(.controlBackgroundColor))

            // Details
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    // Details Section
                    GroupBox {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(Array(finding.details.sorted(by: { $0.key < $1.key })), id: \.key) { key, value in
                                HStack(alignment: .top) {
                                    Text(key + ":")
                                        .fontWeight(.semibold)
                                        .frame(width: 120, alignment: .trailing)
                                    Text(value)
                                        .textSelection(.enabled)
                                    Spacer()
                                }
                                .font(.system(.body, design: .monospaced))
                            }
                        }
                        .padding(.vertical, 4)
                    } label: {
                        Label("Details", systemImage: "info.circle")
                            .font(.headline)
                    }

                    // Threat Intelligence Section
                    if let threatIntel = finding.threatIntel {
                        ThreatIntelView(threatIntel: threatIntel)
                    }

                    // Investigation Actions
                    if finding.processID != nil {
                        GroupBox {
                            VStack(spacing: 12) {
                                InvestigationButton(
                                    number: 1,
                                    title: "Investigate Process",
                                    description: "Trace system calls and activity",
                                    icon: "magnifyingglass.circle",
                                    color: .blue,
                                    action: { selectedAction = .trace }
                                )

                                Divider()

                                InvestigationButton(
                                    number: 2,
                                    title: "Watch Traffic",
                                    description: "Monitor network activity",
                                    icon: "antenna.radiowaves.left.and.right",
                                    color: .purple,
                                    action: { selectedAction = .traffic }
                                )

                                Divider()

                                InvestigationButton(
                                    number: 3,
                                    title: "View Process Info",
                                    description: "Show detailed process information",
                                    icon: "list.bullet.rectangle",
                                    color: .green,
                                    action: { selectedAction = .info }
                                )

                                Divider()

                                InvestigationButton(
                                    number: 4,
                                    title: "Kill Process",
                                    description: "Terminate this process",
                                    icon: "xmark.octagon",
                                    color: .red,
                                    action: { selectedAction = .kill }
                                )
                            }
                            .padding(.vertical, 4)
                        } label: {
                            Label("Investigation Actions", systemImage: "wrench.and.screwdriver")
                                .font(.headline)
                        }
                    }
                }
                .padding()
            }
        }
        .sheet(item: $selectedAction) { action in
            InvestigationSheet(finding: finding, action: action)
        }
    }
}

struct ThreatIntelView: View {
    let threatIntel: Finding.ThreatIntel

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 16) {
                // Threat Score Gauge
                HStack(spacing: 16) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Threat Score")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        HStack(spacing: 8) {
                            Text(String(format: "%.1f%%", threatIntel.threatScore * 100))
                                .font(.system(.title, design: .monospaced))
                                .fontWeight(.bold)
                                .foregroundColor(colorForThreatScore(threatIntel.threatScore))

                            if threatIntel.cached {
                                Image(systemName: "arrow.clockwise.circle.fill")
                                    .foregroundColor(.secondary)
                                    .help("Cached result")
                            }
                        }
                    }

                    Spacer()

                    // Confidence Badge
                    VStack(alignment: .trailing, spacing: 4) {
                        Text("Confidence")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Text(threatIntel.confidence.uppercased())
                            .font(.caption)
                            .fontWeight(.semibold)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(colorForConfidence(threatIntel.confidence).opacity(0.2))
                            .foregroundColor(colorForConfidence(threatIntel.confidence))
                            .cornerRadius(6)
                    }
                }

                Divider()

                // Classification
                VStack(alignment: .leading, spacing: 4) {
                    Text("Classification")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Text(threatIntel.classification)
                        .font(.headline)
                }

                // Similar Threats
                if !threatIntel.similarThreats.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Similar Threats")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        FlowLayout(spacing: 6) {
                            ForEach(threatIntel.similarThreats, id: \.self) { threat in
                                Text(threat)
                                    .font(.caption2)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(Color.orange.opacity(0.2))
                                    .foregroundColor(.orange)
                                    .cornerRadius(4)
                            }
                        }
                    }
                }

                // Recommendation
                VStack(alignment: .leading, spacing: 4) {
                    Label("Recommendation", systemImage: "lightbulb.fill")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Text(threatIntel.recommendation)
                        .font(.body)
                        .padding()
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.blue.opacity(0.1))
                        .cornerRadius(8)
                }
            }
            .padding(.vertical, 4)
        } label: {
            HStack {
                Label("Threat Intelligence", systemImage: "shield.lefthalf.filled")
                    .font(.headline)
                if threatIntel.threatScore > 0.7 {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundColor(.red)
                }
            }
        }
    }

    private func colorForThreatScore(_ score: Double) -> Color {
        switch score {
        case 0..<0.3: return .green
        case 0.3..<0.6: return .yellow
        case 0.6..<0.8: return .orange
        default: return .red
        }
    }

    private func colorForConfidence(_ confidence: String) -> Color {
        switch confidence.lowercased() {
        case "low": return .gray
        case "medium": return .blue
        case "high": return .purple
        case "critical": return .red
        default: return .gray
        }
    }
}

// Simple flow layout for tags
struct FlowLayout: Layout {
    var spacing: CGFloat = 8

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let sizes = subviews.map { $0.sizeThatFits(.unspecified) }
        var totalHeight: CGFloat = 0
        var totalWidth: CGFloat = 0
        var lineWidth: CGFloat = 0
        var lineHeight: CGFloat = 0

        for size in sizes {
            if lineWidth + size.width > proposal.width ?? 0 {
                totalHeight += lineHeight + spacing
                lineWidth = size.width
                lineHeight = size.height
            } else {
                lineWidth += size.width + spacing
                lineHeight = max(lineHeight, size.height)
            }
            totalWidth = max(totalWidth, lineWidth)
        }
        totalHeight += lineHeight

        return CGSize(width: totalWidth, height: totalHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var lineX = bounds.minX
        var lineY = bounds.minY
        var lineHeight: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)

            if lineX + size.width > bounds.maxX && lineX > bounds.minX {
                lineY += lineHeight + spacing
                lineHeight = 0
                lineX = bounds.minX
            }

            subview.place(
                at: CGPoint(x: lineX, y: lineY),
                proposal: ProposedViewSize(size)
            )

            lineHeight = max(lineHeight, size.height)
            lineX += size.width + spacing
        }
    }
}

struct InvestigationButton: View {
    let number: Int
    let title: String
    let description: String
    let icon: String
    let color: Color
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Text("\(number)")
                    .font(.system(.title2, design: .monospaced))
                    .fontWeight(.bold)
                    .foregroundColor(.white)
                    .frame(width: 36, height: 36)
                    .background(color.gradient)
                    .clipShape(Circle())

                Image(systemName: icon)
                    .font(.title3)
                    .foregroundColor(color)
                    .frame(width: 24)

                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.headline)
                        .foregroundColor(.primary)
                    Text(description)
                        .font(.caption)
                        .foregroundColor(.secondary)
                }

                Spacer()

                Image(systemName: "chevron.right")
                    .foregroundColor(.secondary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

enum InvestigationAction: Identifiable {
    case trace
    case traffic
    case info
    case kill

    var id: String {
        switch self {
        case .trace: return "trace"
        case .traffic: return "traffic"
        case .info: return "info"
        case .kill: return "kill"
        }
    }

    var title: String {
        switch self {
        case .trace: return "Process Trace"
        case .traffic: return "Traffic Monitor"
        case .info: return "Process Information"
        case .kill: return "Terminate Process"
        }
    }
}
