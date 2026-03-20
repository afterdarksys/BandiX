import SwiftUI

struct InvestigationSheet: View {
    let finding: Finding
    let action: InvestigationAction
    @Environment(\.dismiss) var dismiss
    @State private var output: String = ""
    @State private var isRunning = false
    @State private var showFilterBuilder = false
    @State private var filterMode: FilterMode = .visual
    @State private var bpfFilter = ""

    var body: some View {
        VStack(spacing: 0) {
            // Header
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

            // Content based on action
            switch action {
            case .trace:
                ProcessTraceView(finding: finding, output: $output, isRunning: $isRunning)
            case .traffic:
                TrafficMonitorView(
                    finding: finding,
                    output: $output,
                    isRunning: $isRunning,
                    filterMode: $filterMode,
                    bpfFilter: $bpfFilter
                )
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

// MARK: - Process Trace View
struct ProcessTraceView: View {
    let finding: Finding
    @Binding var output: String
    @Binding var isRunning: Bool
    @State private var process: Process?

    var body: some View {
        VStack(spacing: 0) {
            // Controls
            HStack {
                Button(action: isRunning ? stopTrace : startTrace) {
                    Label(isRunning ? "Stop Trace" : "Start Trace",
                          systemImage: isRunning ? "stop.circle" : "play.circle")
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

            // Output
            ScrollView {
                Text(output.isEmpty ? "Click 'Start Trace' to begin monitoring process \(finding.processID ?? 0)..." : output)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
            .background(Color(.textBackgroundColor))
        }
    }

    private func startTrace() {
        guard let pid = finding.processID else { return }

        output = "Starting trace on PID \(pid)...\n\n"
        isRunning = true

        // Use dtruss on macOS (requires sudo)
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        task.arguments = ["dtruss", "-p", "\(pid)"]

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = pipe // dtruss outputs to stderr

        pipe.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if let text = String(data: data, encoding: .utf8), !text.isEmpty {
                DispatchQueue.main.async {
                    output += text
                }
            }
        }

        do {
            try task.run()
            process = task

            Task {
                task.waitUntilExit()
                DispatchQueue.main.async {
                    isRunning = false
                    output += "\n\nTrace stopped."
                }
            }
        } catch {
            output += "Error: \(error.localizedDescription)\n"
            output += "Note: Process tracing requires root privileges.\n"
            isRunning = false
        }
    }

    private func stopTrace() {
        process?.terminate()
        process = nil
        isRunning = false
    }
}

// MARK: - Traffic Monitor View
struct TrafficMonitorView: View {
    let finding: Finding
    @Binding var output: String
    @Binding var isRunning: Bool
    @Binding var filterMode: FilterMode
    @Binding var bpfFilter: String
    @State private var process: Process?
    @State private var visualFilter = VisualFilter()

    var body: some View {
        VStack(spacing: 0) {
            // Filter Mode Picker
            Picker("Filter Mode", selection: $filterMode) {
                Text("Visual Builder").tag(FilterMode.visual)
                Text("BPF/tcpdump").tag(FilterMode.raw)
            }
            .pickerStyle(.segmented)
            .padding()
            .background(Color(.controlBackgroundColor))

            Divider()

            // Filter Configuration
            Group {
                if filterMode == .visual {
                    VisualFilterBuilder(filter: $visualFilter)
                } else {
                    RawFilterEditor(bpfFilter: $bpfFilter, finding: finding)
                }
            }
            .padding()
            .background(Color(.controlBackgroundColor))

            Divider()

            // Controls
            HStack {
                Button(action: isRunning ? stopCapture : startCapture) {
                    Label(isRunning ? "Stop Capture" : "Start Capture",
                          systemImage: isRunning ? "stop.circle" : "play.circle")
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

            // Output
            ScrollView {
                Text(output.isEmpty ? "Configure your filter and click 'Start Capture'..." : output)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
            .background(Color(.textBackgroundColor))
        }
    }

    private func startCapture() {
        output = "Starting packet capture...\n\n"
        isRunning = true

        let filter = filterMode == .visual ? visualFilter.toBPF(finding: finding) : bpfFilter

        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/sbin/tcpdump")
        var args = ["-i", "any", "-n", "-l"]
        if !filter.isEmpty {
            args.append(contentsOf: ["-s", "0", filter])
        }
        task.arguments = args

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = pipe

        pipe.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if let text = String(data: data, encoding: .utf8), !text.isEmpty {
                DispatchQueue.main.async {
                    output += text
                }
            }
        }

        do {
            try task.run()
            process = task

            Task {
                task.waitUntilExit()
                DispatchQueue.main.async {
                    isRunning = false
                    output += "\n\nCapture stopped."
                }
            }
        } catch {
            output += "Error: \(error.localizedDescription)\n"
            output += "Note: Packet capture may require root privileges.\n"
            isRunning = false
        }
    }

    private func stopCapture() {
        process?.terminate()
        process = nil
        isRunning = false
    }
}

enum FilterMode {
    case visual
    case raw
}

struct VisualFilter {
    var protocol: String = "any"
    var port: String = ""
    var host: String = ""
    var direction: String = "any"

    func toBPF(finding: Finding) -> String {
        var parts: [String] = []

        if `protocol` != "any" {
            parts.append(`protocol`)
        }

        if !port.isEmpty {
            parts.append("port \(port)")
        } else if let findingPort = finding.port {
            parts.append("port \(findingPort)")
        }

        if !host.isEmpty {
            parts.append("host \(host)")
        }

        return parts.joined(separator: " and ")
    }
}

struct VisualFilterBuilder: View {
    @Binding var filter: VisualFilter

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Visual Filter Builder")
                .font(.headline)

            HStack {
                Text("Protocol:")
                    .frame(width: 80, alignment: .trailing)
                Picker("", selection: $filter.protocol) {
                    Text("Any").tag("any")
                    Text("TCP").tag("tcp")
                    Text("UDP").tag("udp")
                    Text("ICMP").tag("icmp")
                }
                .frame(width: 150)

                Spacer()
            }

            HStack {
                Text("Port:")
                    .frame(width: 80, alignment: .trailing)
                TextField("e.g., 443", text: $filter.port)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 150)

                Spacer()
            }

            HStack {
                Text("Host:")
                    .frame(width: 80, alignment: .trailing)
                TextField("e.g., 192.168.1.1", text: $filter.host)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 200)

                Spacer()
            }
        }
    }
}

struct RawFilterEditor: View {
    @Binding var bpfFilter: String
    let finding: Finding

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("BPF Filter Expression")
                .font(.headline)

            TextEditor(text: $bpfFilter)
                .font(.system(.body, design: .monospaced))
                .frame(height: 80)
                .border(Color.secondary.opacity(0.2))

            Text("Examples:")
                .font(.caption)
                .foregroundColor(.secondary)

            VStack(alignment: .leading, spacing: 4) {
                if let port = finding.port {
                    FilterExample(text: "port \(port)")
                }
                FilterExample(text: "tcp and port 443")
                FilterExample(text: "host 192.168.1.1")
                FilterExample(text: "dst port 80 or dst port 443")
            }
            .font(.caption)
            .foregroundColor(.secondary)
        }
    }
}

struct FilterExample: View {
    let text: String

    var body: some View {
        Text("• \(text)")
            .font(.system(.caption, design: .monospaced))
    }
}

// MARK: - Process Info View
struct ProcessInfoView: View {
    let finding: Finding
    @State private var processInfo: [String: String] = [:]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if processInfo.isEmpty {
                    ProgressView("Loading process information...")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ForEach(Array(processInfo.sorted(by: { $0.key < $1.key })), id: \.key) { key, value in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(key)
                                .font(.caption)
                                .foregroundColor(.secondary)
                            Text(value)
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
        .onAppear(perform: loadProcessInfo)
    }

    private func loadProcessInfo() {
        guard let pid = finding.processID else { return }

        Task {
            var info: [String: String] = [:]

            // Get detailed ps info
            let task = Process()
            task.executableURL = URL(fileURLWithPath: "/bin/ps")
            task.arguments = ["-p", "\(pid)", "-o", "pid,ppid,user,%cpu,%mem,vsz,rss,tt,stat,started,time,command"]

            let pipe = Pipe()
            task.standardOutput = pipe

            try? task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            if let output = String(data: data, encoding: .utf8) {
                info["Process List"] = output
            }

            // Get open files
            let lsofTask = Process()
            lsofTask.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
            lsofTask.arguments = ["-p", "\(pid)"]

            let lsofPipe = Pipe()
            lsofTask.standardOutput = lsofPipe

            try? lsofTask.run()
            lsofTask.waitUntilExit()

            let lsofData = lsofPipe.fileHandleForReading.readDataToEndOfFile()
            if let lsofOutput = String(data: lsofData, encoding: .utf8) {
                info["Open Files & Connections"] = lsofOutput
            }

            DispatchQueue.main.async {
                processInfo = info
            }
        }
    }
}

// MARK: - Kill Process View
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
                InfoRow(label: "Process", value: finding.processName ?? "Unknown")
                InfoRow(label: "PID", value: "\(finding.processID ?? 0)")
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
            Button("Cancel", role: .cancel) { }
            Button("Terminate", role: .destructive, action: killProcess)
        } message: {
            Text("This will forcefully terminate the process. This action cannot be undone.")
        }
    }

    private func killProcess() {
        guard let pid = finding.processID else { return }

        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/kill")
        task.arguments = ["-9", "\(pid)"]

        do {
            try task.run()
            task.waitUntilExit()

            if task.terminationStatus == 0 {
                killResult = "Process terminated successfully"
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                    onKilled()
                }
            } else {
                killResult = "Failed to terminate process (exit code: \(task.terminationStatus))"
            }
        } catch {
            killResult = "Error: \(error.localizedDescription)"
        }
    }
}

struct InfoRow: View {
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
