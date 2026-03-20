import SwiftUI

struct ContentView: View {
    @StateObject private var scanner = SystemScanner()
    @State private var isScanning = false
    @State private var selectedFinding: Finding?

    var body: some View {
        NavigationSplitView {
            VStack(spacing: 0) {
                // Header
                VStack(spacing: 8) {
                    Image(systemName: "eye.trianglebadge.exclamationmark")
                        .font(.system(size: 48))
                        .foregroundStyle(.purple.gradient)

                    Text("BandiX")
                        .font(.system(size: 32, weight: .bold))

                    Text("See what's running through BandiX's Eyes")
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                }
                .padding(.vertical, 24)

                Divider()

                // Summary Stats
                if !scanner.findings.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        SummaryRow(icon: "network",
                                 text: "\(scanner.openPortsCount) open ports",
                                 color: .blue)
                        SummaryRow(icon: "arrow.left.arrow.right",
                                 text: "\(scanner.tcpConnectionsCount) TCP connections",
                                 color: scanner.questionableTCPCount > 0 ? .orange : .green)
                        SummaryRow(icon: "bubble.left.and.bubble.right",
                                 text: "\(scanner.webSocketsCount) WebSockets",
                                 color: .cyan)
                        SummaryRow(icon: "app.badge",
                                 text: "\(scanner.suspiciousProcessesCount) suspicious processes",
                                 color: scanner.suspiciousProcessesCount > 0 ? .red : .green)
                    }
                    .padding()
                    .background(Color(.controlBackgroundColor))

                    Divider()
                }

                // Findings List
                List(scanner.findings, selection: $selectedFinding) { finding in
                    FindingRow(finding: finding)
                        .tag(finding)
                }
                .listStyle(.sidebar)

                Spacer()

                // Scan Button
                Button(action: performScan) {
                    HStack {
                        if isScanning {
                            ProgressView()
                                .scaleEffect(0.7)
                                .padding(.trailing, 4)
                        } else {
                            Image(systemName: "magnifyingglass")
                        }
                        Text(isScanning ? "Scanning..." : "Scan System")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(isScanning)
                .padding()
            }
            .frame(minWidth: 300)
        } detail: {
            if let finding = selectedFinding {
                FindingDetailView(finding: finding)
            } else {
                VStack(spacing: 16) {
                    Image(systemName: "arrow.left.circle")
                        .font(.system(size: 64))
                        .foregroundColor(.secondary)
                    Text("Select a finding to investigate")
                        .font(.title2)
                        .foregroundColor(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private func performScan() {
        isScanning = true
        Task {
            await scanner.scan()
            isScanning = false
        }
    }
}

struct SummaryRow: View {
    let icon: String
    let text: String
    let color: Color

    var body: some View {
        HStack {
            Image(systemName: icon)
                .foregroundColor(color)
                .frame(width: 20)
            Text(text)
                .font(.subheadline)
        }
    }
}

struct FindingRow: View {
    let finding: Finding

    var body: some View {
        HStack(spacing: 12) {
            Text("#\(finding.number)")
                .font(.system(.body, design: .monospaced))
                .foregroundColor(.secondary)
                .frame(width: 40, alignment: .trailing)

            Image(systemName: finding.type.icon)
                .foregroundColor(finding.severity.color)
                .frame(width: 20)

            VStack(alignment: .leading, spacing: 2) {
                Text(finding.title)
                    .font(.headline)
                Text(finding.summary)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }

            Spacer()

            SeverityBadge(severity: finding.severity)
        }
        .padding(.vertical, 4)
    }
}

struct SeverityBadge: View {
    let severity: Severity

    var body: some View {
        Text(severity.rawValue.uppercased())
            .font(.caption2)
            .fontWeight(.semibold)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(severity.color.opacity(0.2))
            .foregroundColor(severity.color)
            .cornerRadius(4)
    }
}
