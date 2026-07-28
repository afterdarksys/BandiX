import Foundation
import Combine

@MainActor
final class SystemScanner: ObservableObject {
    @Published var findings: [Finding] = []

    var openPortsCount: Int {
        findings.filter { $0.type == .openPort }.count
    }

    var tcpConnectionsCount: Int {
        findings.filter { $0.type == .tcpConnection }.count
    }

    var questionableTCPCount: Int {
        findings.filter { $0.type == .tcpConnection && $0.severity != .low }.count
    }

    var webSocketsCount: Int {
        findings.filter { $0.type == .webSocket }.count
    }

    var suspiciousProcessesCount: Int {
        findings.filter { $0.type == .suspiciousProcess }.count
    }

    func scan() async {
        findings = []

        // libproc calls can take noticeable time on a busy host. Keep them off the
        // main actor while preserving a single, internally consistent snapshot.
        async let nativeSnapshot = Task.detached(priority: .userInitiated) {
            NativeSystemProbe.snapshot()
        }.value
        async let serviceFiles = Task.detached(priority: .userInitiated) {
            Self.serviceFiles()
        }.value

        let snapshot = await nativeSnapshot
        let services = await serviceFiles

        var nextNumber = 1
        var allFindings: [Finding] = []
        allFindings += openPortFindings(snapshot.tcpSockets, nextNumber: &nextNumber)
        allFindings += connectionFindings(snapshot.tcpSockets, nextNumber: &nextNumber)
        allFindings += suspiciousProcessFindings(snapshot.processes, nextNumber: &nextNumber)
        allFindings += serviceFindings(services, nextNumber: &nextNumber)

        findings = await enrichWithThreatIntel(findings: allFindings)
    }

    private func enrichWithThreatIntel(findings: [Finding]) async -> [Finding] {
        guard !findings.isEmpty else {
            return []
        }

        let client = ThreatIntelClient.shared
        return await withTaskGroup(of: (Int, Finding).self) { group in
            for (index, finding) in findings.enumerated() {
                group.addTask {
                    var enrichedFinding = finding
                    if finding.severity == .high || finding.severity == .critical ||
                        finding.type == .suspiciousProcess || finding.type == .hiddenService,
                       let response = await client.analyze(finding: finding) {
                        enrichedFinding.threatIntel = Finding.ThreatIntel(
                            threatScore: response.threatScore,
                            classification: response.classification,
                            confidence: response.confidence.rawValue,
                            similarThreats: response.similarThreats,
                            recommendation: response.recommendation,
                            cached: response.cached
                        )
                    }
                    return (index, enrichedFinding)
                }
            }

            var results = findings
            for await (index, finding) in group {
                results[index] = finding
            }
            return results
        }
    }

    private func openPortFindings(
        _ sockets: [NativeTCPSocket],
        nextNumber: inout Int
    ) -> [Finding] {
        sockets
            .filter { $0.state == .listen }
            .map { socket in
                defer { nextNumber += 1 }
                return Finding(
                    number: nextNumber,
                    type: .openPort,
                    severity: evaluatePortSeverity(port: socket.localPort, process: socket.processName),
                    title: "Port \(socket.localPort) listening",
                    summary: "\(socket.processName) (PID: \(socket.pid))",
                    details: [
                        "Data Source": "Darwin libproc",
                        "Process": socket.processName,
                        "PID": "\(socket.pid)",
                        "Port": "\(socket.localPort)",
                        "Local Address": socket.localAddress,
                        "State": socket.state.displayName
                    ],
                    processID: socket.pid,
                    processName: socket.processName,
                    port: socket.localPort,
                    remoteAddress: nil
                )
            }
    }

    private func connectionFindings(
        _ sockets: [NativeTCPSocket],
        nextNumber: inout Int
    ) -> [Finding] {
        sockets
            .filter { $0.state == .established }
            .map { socket in
                defer { nextNumber += 1 }
                let remote = socket.remoteEndpoint
                return Finding(
                    number: nextNumber,
                    type: .tcpConnection,
                    severity: evaluateConnectionSeverity(
                        remotePort: socket.remotePort,
                        process: socket.processName
                    ),
                    title: "Active TCP connection",
                    summary: "\(socket.processName) → \(remote)",
                    details: [
                        "Data Source": "Darwin libproc",
                        "Process": socket.processName,
                        "PID": "\(socket.pid)",
                        "Local": socket.localEndpoint,
                        "Remote": remote,
                        "State": socket.state.displayName
                    ],
                    processID: socket.pid,
                    processName: socket.processName,
                    port: socket.localPort,
                    remoteAddress: remote
                )
            }
    }

    private func suspiciousProcessFindings(
        _ processes: [NativeProcessSnapshot],
        nextNumber: inout Int
    ) -> [Finding] {
        let suspiciousNames = ["nc", "netcat", "ncat", "socat", "shell", "backdoor"]

        return processes.compactMap { process in
            let lowercasedName = process.name.lowercased()
            let executableName = process.executablePath
                .map { URL(fileURLWithPath: $0).lastPathComponent.lowercased() } ?? ""

            let reason: String
            let severity: Severity
            if suspiciousNames.contains(where: {
                lowercasedName.contains($0) || executableName.contains($0)
            }) {
                reason = "Suspicious process name"
                severity = .high
            } else if process.name.hasPrefix(".") || executableName.hasPrefix(".") {
                reason = "Hidden process name"
                severity = .medium
            } else {
                return nil
            }

            defer { nextNumber += 1 }
            return Finding(
                number: nextNumber,
                type: .suspiciousProcess,
                severity: severity,
                title: "Suspicious process: \(process.name)",
                summary: reason,
                details: [
                    "Data Source": "Darwin libproc",
                    "Process": process.name,
                    "PID": "\(process.pid)",
                    "Parent PID": "\(process.parentPID)",
                    "User ID": "\(process.userID)",
                    "Executable": process.executablePath ?? "Unavailable",
                    "Resident Memory": ByteCountFormatter.string(
                        fromByteCount: Int64(process.residentBytes),
                        countStyle: .memory
                    ),
                    "Running Time": Self.duration(process.runningTime),
                    "Reason": reason
                ],
                processID: process.pid,
                processName: process.name,
                port: nil,
                remoteAddress: nil
            )
        }
    }

    private func evaluatePortSeverity(port: UInt16, process: String) -> Severity {
        let knownPorts: Set<UInt16> = [80, 443, 22, 5432, 3306, 6379, 8080, 3000, 5000, 8000]
        let suspiciousKeywords = ["nc", "netcat", "socat", "backdoor", "reverse", "shell"]

        if suspiciousKeywords.contains(where: { process.lowercased().contains($0) }) {
            return .critical
        }
        return !knownPorts.contains(port) && port > 1024 ? .medium : .low
    }

    private func evaluateConnectionSeverity(remotePort: UInt16, process: String) -> Severity {
        let suspiciousKeywords = ["nc", "netcat", "socat", "backdoor", "reverse", "shell"]
        if suspiciousKeywords.contains(where: { process.lowercased().contains($0) }) {
            return .high
        }
        return [22, 23, 3389].contains(remotePort) ? .medium : .low
    }

    private struct ServiceFile: Sendable {
        let path: String
        let name: String
    }

    nonisolated private static func serviceFiles() -> [ServiceFile] {
        let launchPaths = [
            "/Library/LaunchDaemons",
            "/Library/LaunchAgents",
            "/System/Library/LaunchDaemons",
            "/System/Library/LaunchAgents",
            FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/LaunchAgents").path
        ]

        return launchPaths.flatMap { directory in
            (try? FileManager.default.contentsOfDirectory(atPath: directory))?
                .filter { $0.hasSuffix(".plist") }
                .map { ServiceFile(path: "\(directory)/\($0)", name: $0) } ?? []
        }
    }

    private func serviceFindings(
        _ files: [ServiceFile],
        nextNumber: inout Int
    ) -> [Finding] {
        files.compactMap { file in
            guard let severity = evaluateServiceFile(path: file.path, name: file.name) else {
                return nil
            }

            defer { nextNumber += 1 }
            return Finding(
                number: nextNumber,
                type: .hiddenService,
                severity: severity,
                title: "Service: \(file.name)",
                summary: "Found in \(URL(fileURLWithPath: file.path).deletingLastPathComponent().path)",
                details: [
                    "Data Source": "Foundation filesystem API",
                    "Service": file.name,
                    "Path": file.path
                ],
                processID: nil,
                processName: file.name,
                port: nil,
                remoteAddress: nil
            )
        }
    }

    private func evaluateServiceFile(path: String, name: String) -> Severity? {
        if name.hasPrefix("com.apple.") {
            return nil
        }
        if ["backdoor", "hidden", "reverse", "shell", "update", "agent"]
            .contains(where: { name.lowercased().contains($0) }) {
            return .high
        }
        return path.contains("/System/Library/") ? .medium : nil
    }

    private static func duration(_ interval: TimeInterval) -> String {
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = [.day, .hour, .minute, .second]
        formatter.unitsStyle = .abbreviated
        return formatter.string(from: interval) ?? "0s"
    }
}
