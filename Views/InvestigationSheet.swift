import SwiftUI
import Darwin

struct InvestigationSheet: View {
    let finding: Finding
    let action: InvestigationAction
    @Environment(\.dismiss) private var dismiss
    @State private var output = ""
    @State private var isRunning = false

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: iconForAction)
                    .font(.title2)
                Text(action.title)
                    .font(.title2)
                    .fontWeight(.semibold)
                Spacer()
                Button("Done") {
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
            }
            .padding()
            .background(Color(.controlBackgroundColor))

            Divider()

            switch action {
            case .trace:
                ProcessTraceView(finding: finding, output: $output, isRunning: $isRunning)
            case .traffic:
                TrafficMonitorView(finding: finding, output: $output, isRunning: $isRunning)
            case .info:
                ProcessInfoView(finding: finding)
            case .kill:
                KillProcessView(finding: finding, onKilled: { dismiss() })
            }
        }
        .frame(width: 800, height: 600)
    }

    private var iconForAction: String {
        switch action {
        case .trace: return "magnifyingglass.circle"
        case .traffic: return "antenna.radiowaves.left.and.right"
        case .info: return "list.bullet.rectangle"
        case .kill: return "xmark.octagon"
        }
    }
}

// MARK: - Native process telemetry

struct ProcessTraceView: View {
    let finding: Finding
    @Binding var output: String
    @Binding var isRunning: Bool
    @State private var monitorTask: Task<Void, Never>?

    var body: some View {
        NativeMonitorLayout(
            emptyMessage: "Start monitoring PID \(finding.processID ?? 0) using Darwin libproc.",
            output: $output,
            isRunning: isRunning,
            start: startTrace,
            stop: stopTrace
        )
        .onDisappear(perform: stopTrace)
    }

    private func startTrace() {
        guard let pid = finding.processID else {
            output = "No process is associated with this finding."
            return
        }

        output = "Native process telemetry for PID \(pid)\nSource: Darwin libproc (no child processes)\n\n"
        isRunning = true
        monitorTask = Task {
            var previous: NativeProcessSnapshot?
            while !Task.isCancelled {
                let sample = await Task.detached(priority: .userInitiated) {
                    NativeSystemProbe.process(pid)
                }.value

                guard let sample else {
                    output += "\(Self.timestamp())  Process exited or is no longer accessible.\n"
                    break
                }

                let memory = ByteCountFormatter.string(
                    fromByteCount: Int64(sample.residentBytes),
                    countStyle: .memory
                )
                var line = "\(Self.timestamp())  resident=\(memory) threads=\(sample.threadCount)"
                if let previous {
                    let delta = Int64(sample.residentBytes) - Int64(previous.residentBytes)
                    line += " memory-delta=\(ByteCountFormatter.string(fromByteCount: delta, countStyle: .memory))"
                }
                output += line + "\n"
                previous = sample

                try? await Task.sleep(for: .seconds(1))
            }
            isRunning = false
        }
    }

    private func stopTrace() {
        monitorTask?.cancel()
        monitorTask = nil
        isRunning = false
    }

    private static func timestamp() -> String {
        Date.now.formatted(date: .omitted, time: .standard)
    }
}

// MARK: - Native connection monitor

struct TrafficMonitorView: View {
    let finding: Finding
    @Binding var output: String
    @Binding var isRunning: Bool
    @State private var monitorTask: Task<Void, Never>?

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "checkmark.shield")
                    .foregroundColor(.green)
                Text("Reads socket ownership and TCP state directly from Darwin libproc.")
                    .font(.callout)
                Spacer()
            }
            .padding()
            .background(Color(.controlBackgroundColor))

            Divider()

            NativeMonitorLayout(
                emptyMessage: "Start monitoring native TCP state changes.",
                output: $output,
                isRunning: isRunning,
                start: startCapture,
                stop: stopCapture
            )
        }
        .onDisappear(perform: stopCapture)
    }

    private func startCapture() {
        let targetPID = finding.processID
        output = "Native TCP monitor"
        if let targetPID {
            output += " for PID \(targetPID)"
        }
        output += "\nSource: Darwin libproc (connection metadata, not packet contents)\n\n"
        isRunning = true

        monitorTask = Task {
            var previous = Set<NativeTCPSocket>()
            while !Task.isCancelled {
                let sockets = await Task.detached(priority: .userInitiated) {
                    if let targetPID {
                        return NativeSystemProbe.tcpSockets(pid: targetPID)
                    }
                    return NativeSystemProbe.tcpSockets()
                }.value
                let current = Set(sockets)

                for socket in current.subtracting(previous).sorted(by: Self.socketOrder) {
                    output += "\(Self.timestamp())  OPEN  \(Self.describe(socket))\n"
                }
                for socket in previous.subtracting(current).sorted(by: Self.socketOrder) {
                    output += "\(Self.timestamp())  CLOSE \(Self.describe(socket))\n"
                }
                previous = current

                try? await Task.sleep(for: .seconds(1))
            }
            isRunning = false
        }
    }

    private func stopCapture() {
        monitorTask?.cancel()
        monitorTask = nil
        isRunning = false
    }

    private static func describe(_ socket: NativeTCPSocket) -> String {
        "\(socket.state.displayName) \(socket.processName)[\(socket.pid)] \(socket.localEndpoint) → \(socket.remoteEndpoint)"
    }

    private static func socketOrder(_ lhs: NativeTCPSocket, _ rhs: NativeTCPSocket) -> Bool {
        if lhs.pid != rhs.pid { return lhs.pid < rhs.pid }
        if lhs.localPort != rhs.localPort { return lhs.localPort < rhs.localPort }
        return lhs.remoteEndpoint < rhs.remoteEndpoint
    }

    private static func timestamp() -> String {
        Date.now.formatted(date: .omitted, time: .standard)
    }
}

private struct NativeMonitorLayout: View {
    let emptyMessage: String
    @Binding var output: String
    let isRunning: Bool
    let start: () -> Void
    let stop: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button(action: isRunning ? stop : start) {
                    Label(
                        isRunning ? "Stop Monitor" : "Start Monitor",
                        systemImage: isRunning ? "stop.circle" : "play.circle"
                    )
                }
                .buttonStyle(.borderedProminent)
                .tint(isRunning ? .red : .blue)

                Spacer()

                Button("Clear") {
                    output = ""
                }
                .disabled(output.isEmpty)
            }
            .padding()

            Divider()

            ScrollView {
                Text(output.isEmpty ? emptyMessage : output)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
            .background(Color(.textBackgroundColor))
        }
    }
}

// MARK: - Native process information

struct ProcessInfoView: View {
    let finding: Finding
    @State private var processInfo: [(String, String)] = []
    @State private var errorMessage: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let errorMessage {
                    VStack(spacing: 12) {
                        Image(systemName: "exclamationmark.triangle")
                            .font(.largeTitle)
                            .foregroundColor(.orange)
                        Text("Process Information Unavailable")
                            .font(.headline)
                        Text(errorMessage)
                            .foregroundColor(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding()
                } else if processInfo.isEmpty {
                    ProgressView("Loading native process information...")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ForEach(Array(processInfo.enumerated()), id: \.offset) { _, item in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(item.0)
                                .font(.caption)
                                .foregroundColor(.secondary)
                            Text(item.1)
                                .font(.system(.body, design: .monospaced))
                                .textSelection(.enabled)
                        }
                        .padding()
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(.controlBackgroundColor))
                        .cornerRadius(8)
                    }
                }
            }
            .padding()
        }
        .task {
            await loadProcessInfo()
        }
    }

    private func loadProcessInfo() async {
        guard let pid = finding.processID else {
            errorMessage = "No process is associated with this finding."
            return
        }

        let result = await Task.detached(priority: .userInitiated) {
            (
                NativeSystemProbe.process(pid),
                NativeSystemProbe.openFilePaths(pid: pid),
                NativeSystemProbe.tcpSockets(pid: pid)
            )
        }.value

        guard let process = result.0 else {
            errorMessage = "The process exited or macOS denied access."
            return
        }

        let files = result.1.isEmpty ? "None visible" : result.1.joined(separator: "\n")
        let sockets = result.2.isEmpty
            ? "None visible"
            : result.2.map {
                "\($0.state.displayName) \($0.localEndpoint) → \($0.remoteEndpoint)"
            }.joined(separator: "\n")

        processInfo = [
            ("Data Source", "Darwin libproc (no CLI tools)"),
            ("Process", process.name),
            ("PID / Parent PID", "\(process.pid) / \(process.parentPID)"),
            ("User ID", "\(process.userID)"),
            ("Executable", process.executablePath ?? "Unavailable"),
            ("Started", process.startedAt.formatted()),
            ("Running Time", Self.duration(process.runningTime)),
            ("Resident Memory", ByteCountFormatter.string(
                fromByteCount: Int64(process.residentBytes),
                countStyle: .memory
            )),
            ("Virtual Memory", ByteCountFormatter.string(
                fromByteCount: Int64(process.virtualBytes),
                countStyle: .memory
            )),
            ("Threads", "\(process.threadCount)"),
            ("TCP Sockets", sockets),
            ("Open Files (first \(result.1.count))", files)
        ]
    }

    private static func duration(_ interval: TimeInterval) -> String {
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = [.day, .hour, .minute, .second]
        formatter.unitsStyle = .abbreviated
        return formatter.string(from: interval) ?? "0s"
    }
}

// MARK: - Direct process termination

struct KillProcessView: View {
    let finding: Finding
    let onKilled: () -> Void
    @State private var showConfirmation = false
    @State private var killResult = ""

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "exclamationmark.triangle")
                .font(.system(size: 60))
                .foregroundColor(.red)

            Text("Terminate Process")
                .font(.title)
                .fontWeight(.bold)

            VStack(alignment: .leading, spacing: 8) {
                InvestigationInfoRow(label: "Process", value: finding.processName ?? "Unknown")
                InvestigationInfoRow(label: "PID", value: "\(finding.processID ?? 0)")
                InvestigationInfoRow(label: "Method", value: "Darwin kill(2)")
            }
            .padding()
            .background(Color(.controlBackgroundColor))
            .cornerRadius(8)

            if !killResult.isEmpty {
                Text(killResult)
                    .font(.system(.body, design: .monospaced))
                    .foregroundColor(killResult.contains("successfully") ? .green : .red)
                    .padding()
                    .frame(maxWidth: .infinity)
                    .background(Color(.controlBackgroundColor))
                    .cornerRadius(8)
            }

            Spacer()

            Button(role: .destructive, action: { showConfirmation = true }) {
                Label("Terminate Process", systemImage: "xmark.circle.fill")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(!killResult.isEmpty)
        }
        .padding()
        .alert("Are you sure?", isPresented: $showConfirmation) {
            Button("Cancel", role: .cancel) {}
            Button("Terminate", role: .destructive, action: killProcess)
        } message: {
            Text("This sends SIGKILL directly through Darwin. This action cannot be undone.")
        }
    }

    private func killProcess() {
        guard let pid = finding.processID else {
            killResult = "No process ID is available."
            return
        }

        if Darwin.kill(pid, SIGKILL) == 0 {
            killResult = "Process terminated successfully"
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                onKilled()
            }
        } else {
            killResult = "Failed to terminate process: \(String(cString: strerror(errno)))"
        }
    }
}

private struct InvestigationInfoRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack {
            Text(label + ":")
                .fontWeight(.semibold)
                .frame(width: 100, alignment: .trailing)
            Text(value)
                .font(.system(.body, design: .monospaced))
            Spacer()
        }
    }
}
