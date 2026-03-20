import Foundation
import Combine

@MainActor
class SystemScanner: ObservableObject {
    @Published var findings: [Finding] = []

    private var findingCounter = 0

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
        findingCounter = 0

        // Run all scans concurrently
        async let openPorts = scanOpenPorts()
        async let tcpConnections = scanTCPConnections()
        async let processes = scanProcesses()
        async let services = scanServices()

        var allFindings = await openPorts + tcpConnections + processes + services
        allFindings = allFindings.sorted { $0.number < $1.number }

        // Enrich with threat intelligence
        allFindings = await enrichWithThreatIntel(findings: allFindings)

        findings = allFindings
    }

    private func enrichWithThreatIntel(findings: [Finding]) async -> [Finding] {
        let client = ThreatIntelClient.shared

        // Enrich findings in parallel
        await withTaskGroup(of: (Int, Finding).self) { group in
            for (index, finding) in findings.enumerated() {
                group.addTask {
                    var enrichedFinding = finding

                    // Only analyze high-value findings to reduce API calls
                    if finding.severity == .high || finding.severity == .critical ||
                       finding.type == .suspiciousProcess || finding.type == .hiddenService {

                        if let response = await client.analyze(finding: finding) {
                            enrichedFinding.threatIntel = Finding.ThreatIntel(
                                threatScore: response.threatScore,
                                classification: response.classification,
                                confidence: response.confidence.rawValue,
                                similarThreats: response.similarThreats,
                                recommendation: response.recommendation,
                                cached: response.cached
                            )
                        }
                    }

                    return (index, enrichedFinding)
                }
            }

            var results = Array(repeating: findings[0], count: findings.count)
            for await (index, finding) in group {
                results[index] = finding
            }
            return results
        }
    }

    private func scanOpenPorts() async -> [Finding] {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        task.arguments = ["-iTCP", "-sTCP:LISTEN", "-n", "-P"]

        let pipe = Pipe()
        task.standardOutput = pipe

        var results: [Finding] = []

        do {
            try task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            if let output = String(data: data, encoding: .utf8) {
                results = parseOpenPorts(output)
            }
        } catch {
            print("Error scanning open ports: \(error)")
        }

        return results
    }

    private func parseOpenPorts(_ output: String) -> [Finding] {
        var findings: [Finding] = []
        let lines = output.components(separatedBy: .newlines).dropFirst()

        for line in lines {
            guard !line.isEmpty else { continue }
            let components = line.split(separator: " ", omittingEmptySubsequences: true)
            guard components.count >= 9 else { continue }

            let processName = String(components[0])
            let pid = pid_t(components[1]) ?? 0
            let address = String(components[8])

            // Extract port
            let port = address.split(separator: ":").last.flatMap { UInt16($0) } ?? 0

            // Determine severity based on port and process
            let severity = evaluatePortSeverity(port: port, process: processName)

            findingCounter += 1
            findings.append(Finding(
                number: findingCounter,
                type: .openPort,
                severity: severity,
                title: "Port \(port) listening",
                summary: "\(processName) (PID: \(pid))",
                details: [
                    "Process": processName,
                    "PID": "\(pid)",
                    "Port": "\(port)",
                    "Address": address
                ],
                processID: pid,
                processName: processName,
                port: port,
                remoteAddress: nil
            ))
        }

        return findings
    }

    private func evaluatePortSeverity(port: UInt16, process: String) -> Severity {
        // Common suspicious ports or unusual bindings
        let knownPorts: Set<UInt16> = [80, 443, 22, 5432, 3306, 6379, 8080, 3000, 5000, 8000]

        if !knownPorts.contains(port) && port > 1024 {
            return .medium
        }

        // Check for suspicious process names
        let suspiciousKeywords = ["nc", "netcat", "socat", "backdoor", "reverse", "shell"]
        if suspiciousKeywords.contains(where: { process.lowercased().contains($0) }) {
            return .critical
        }

        return .low
    }

    private func scanTCPConnections() async -> [Finding] {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        task.arguments = ["-iTCP", "-sTCP:ESTABLISHED", "-n", "-P"]

        let pipe = Pipe()
        task.standardOutput = pipe

        var results: [Finding] = []

        do {
            try task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            if let output = String(data: data, encoding: .utf8) {
                results = parseTCPConnections(output)
            }
        } catch {
            print("Error scanning TCP connections: \(error)")
        }

        return results
    }

    private func parseTCPConnections(_ output: String) -> [Finding] {
        var findings: [Finding] = []
        let lines = output.components(separatedBy: .newlines).dropFirst()

        for line in lines {
            guard !line.isEmpty else { continue }
            let components = line.split(separator: " ", omittingEmptySubsequences: true)
            guard components.count >= 9 else { continue }

            let processName = String(components[0])
            let pid = pid_t(components[1]) ?? 0
            let connection = String(components[8])

            // Parse connection string: "local->remote"
            let parts = connection.split(separator: ">")
            let remoteAddress = parts.count > 1 ? String(parts[1]) : ""

            let severity = evaluateConnectionSeverity(remote: remoteAddress, process: processName)

            findingCounter += 1
            findings.append(Finding(
                number: findingCounter,
                type: .tcpConnection,
                severity: severity,
                title: "Active TCP connection",
                summary: "\(processName) → \(remoteAddress)",
                details: [
                    "Process": processName,
                    "PID": "\(pid)",
                    "Connection": connection,
                    "Remote": remoteAddress
                ],
                processID: pid,
                processName: processName,
                port: nil,
                remoteAddress: remoteAddress
            ))
        }

        return findings
    }

    private func evaluateConnectionSeverity(remote: String, process: String) -> Severity {
        // Check for connections to unusual ports or IPs
        if remote.contains(":22") || remote.contains(":23") || remote.contains(":3389") {
            return .medium // Remote access ports
        }

        // Check for suspicious process names
        let suspiciousKeywords = ["nc", "netcat", "socat", "backdoor", "reverse", "shell"]
        if suspiciousKeywords.contains(where: { process.lowercased().contains($0) }) {
            return .high
        }

        return .low
    }

    private func scanProcesses() async -> [Finding] {
        var findings: [Finding] = []

        // Look for processes with suspicious characteristics
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/ps")
        task.arguments = ["-eo", "pid,comm,%cpu,%mem,etime"]

        let pipe = Pipe()
        task.standardOutput = pipe

        do {
            try task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            if let output = String(data: data, encoding: .utf8) {
                findings = parseSuspiciousProcesses(output)
            }
        } catch {
            print("Error scanning processes: \(error)")
        }

        return findings
    }

    private func parseSuspiciousProcesses(_ output: String) -> [Finding] {
        var findings: [Finding] = []
        let lines = output.components(separatedBy: .newlines).dropFirst()

        let suspiciousNames = ["nc", "netcat", "ncat", "socat", "shell", "backdoor", "daemon"]
        let hiddenPrefixes = [".", ".."]

        for line in lines {
            guard !line.isEmpty else { continue }
            let components = line.split(separator: " ", omittingEmptySubsequences: true)
            guard components.count >= 5 else { continue }

            let pid = pid_t(components[0]) ?? 0
            let comm = String(components[1])
            let cpu = String(components[2])
            let mem = String(components[3])
            let etime = String(components[4])

            var isSuspicious = false
            var severity = Severity.medium
            var reason = ""

            // Check for suspicious names
            if suspiciousNames.contains(where: { comm.lowercased().contains($0) }) {
                isSuspicious = true
                severity = .high
                reason = "Suspicious process name"
            }

            // Check for hidden processes (starting with .)
            if hiddenPrefixes.contains(where: { comm.hasPrefix($0) }) {
                isSuspicious = true
                severity = .medium
                reason = "Hidden process name"
            }

            if isSuspicious {
                findingCounter += 1
                findings.append(Finding(
                    number: findingCounter,
                    type: .suspiciousProcess,
                    severity: severity,
                    title: "Suspicious process: \(comm)",
                    summary: reason,
                    details: [
                        "Process": comm,
                        "PID": "\(pid)",
                        "CPU": cpu + "%",
                        "Memory": mem + "%",
                        "Running Time": etime,
                        "Reason": reason
                    ],
                    processID: pid,
                    processName: comm,
                    port: nil,
                    remoteAddress: nil
                ))
            }
        }

        return findings
    }

    private func scanServices() async -> [Finding] {
        // Scan for LaunchDaemons and LaunchAgents
        var findings: [Finding] = []

        let launchPaths = [
            "/Library/LaunchDaemons",
            "/Library/LaunchAgents",
            "/System/Library/LaunchDaemons",
            "/System/Library/LaunchAgents",
            NSHomeDirectory() + "/Library/LaunchAgents"
        ]

        for path in launchPaths {
            if let files = try? FileManager.default.contentsOfDirectory(atPath: path) {
                for file in files where file.hasSuffix(".plist") {
                    let fullPath = "\(path)/\(file)"
                    if let severity = evaluateServiceFile(path: fullPath, name: file) {
                        findingCounter += 1
                        findings.append(Finding(
                            number: findingCounter,
                            type: .hiddenService,
                            severity: severity,
                            title: "Service: \(file)",
                            summary: "Found in \(path)",
                            details: [
                                "Service": file,
                                "Path": fullPath,
                                "Location": path
                            ],
                            processID: nil,
                            processName: file,
                            port: nil,
                            remoteAddress: nil
                        ))
                    }
                }
            }
        }

        return findings
    }

    private func evaluateServiceFile(path: String, name: String) -> Severity? {
        // Only flag unusual or suspicious service names
        let suspiciousKeywords = ["backdoor", "hidden", "reverse", "shell", "update", "agent"]

        // Skip well-known Apple services
        if name.hasPrefix("com.apple.") {
            return nil
        }

        for keyword in suspiciousKeywords {
            if name.lowercased().contains(keyword) {
                return .high
            }
        }

        // Flag third-party services in system directories
        if path.contains("/System/Library/") {
            return .medium
        }

        return nil
    }
}
