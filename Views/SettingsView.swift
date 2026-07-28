import SwiftUI

struct SettingsView: View {
    @ObservedObject var threatIntelClient = ThreatIntelClient.shared
    @State private var tempEndpoint: String = ""
    @State private var showingSaved = false

    var body: some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Text("BandiX Settings")
                        .font(.title)
                        .fontWeight(.bold)
                    Text("Configure threat intelligence and scanning options")
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                }
                .padding(.vertical, 8)
            }

            Section {
                Toggle("Enable Threat Intelligence", isOn: $threatIntelClient.isEnabled)
                    .toggleStyle(.switch)

                VStack(alignment: .leading, spacing: 4) {
                    Text("API Endpoint")
                        .font(.headline)
                    TextField("https://api.bandix.security/v1/analyze", text: $tempEndpoint)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.body, design: .monospaced))
                        .disabled(!threatIntelClient.isEnabled)

                    HStack {
                        Button("Use Production") {
                            tempEndpoint = "https://api.bandix.security/v1/analyze"
                        }
                        .buttonStyle(.bordered)
                        .disabled(!threatIntelClient.isEnabled)

                        Button("Use Local Mock") {
                            tempEndpoint = "http://localhost:5000/v1/analyze"
                        }
                        .buttonStyle(.bordered)
                        .disabled(!threatIntelClient.isEnabled)

                        Spacer()

                        Button("Save") {
                            threatIntelClient.apiEndpoint = tempEndpoint
                            showingSaved = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
                                showingSaved = false
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!threatIntelClient.isEnabled || tempEndpoint.isEmpty)
                    }
                    .padding(.top, 4)

                    if showingSaved {
                        Label("Saved", systemImage: "checkmark.circle.fill")
                            .font(.caption)
                            .foregroundColor(.green)
                            .transition(.opacity)
                    }
                }
                .padding(.vertical, 4)

                if let lastSync = threatIntelClient.lastSyncTime {
                    HStack {
                        Text("Last API sync:")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Text(lastSync, style: .relative)
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Text("ago")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
            } header: {
                Label("Threat Intelligence", systemImage: "shield.lefthalf.filled")
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("The threat intelligence API analyzes findings and provides threat scores based on known malware signatures and behavioral patterns.")
                        .font(.caption)
                        .foregroundColor(.secondary)

                    Text("For testing, use the local mock API at http://localhost:5000")
                        .font(.caption)
                        .foregroundColor(.blue)
                }
            }

            Section {
                VStack(alignment: .leading, spacing: 12) {
                    SettingsInfoRow(title: "Privacy", icon: "lock.shield", description: "Process hashes and behavioral patterns are sent to the API. No personal data is transmitted.")

                    Divider()

                    SettingsInfoRow(title: "Caching", icon: "arrow.clockwise", description: "Threat analysis results are cached locally for 24 hours to improve performance and reduce API calls.")

                    Divider()

                    SettingsInfoRow(title: "Offline Mode", icon: "wifi.slash", description: "If the API is unavailable, BandiX will use local heuristics and cached results.")
                }
            } header: {
                Label("Information", systemImage: "info.circle")
            }

            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Current endpoint:")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Text(threatIntelClient.apiEndpoint)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(.controlBackgroundColor))
                        .cornerRadius(4)

                    Button("Test Connection") {
                        Task {
                            await testConnection()
                        }
                    }
                    .buttonStyle(.bordered)
                }
            } header: {
                Label("Diagnostics", systemImage: "stethoscope")
            }
        }
        .formStyle(.grouped)
        .frame(width: 600, height: 600)
        .onAppear {
            tempEndpoint = threatIntelClient.apiEndpoint
        }
    }

    private func testConnection() async {
        // Test API connectivity
        guard let url = URL(string: threatIntelClient.apiEndpoint.replacingOccurrences(of: "/analyze", with: "/health")) else {
            return
        }

        do {
            let (_, response) = try await URLSession.shared.data(from: url)
            if let httpResponse = response as? HTTPURLResponse, httpResponse.statusCode == 200 {
                showAlert(title: "Connection Successful", message: "API endpoint is reachable")
            } else {
                showAlert(title: "Connection Failed", message: "Unable to reach API endpoint")
            }
        } catch {
            showAlert(title: "Connection Error", message: error.localizedDescription)
        }
    }

    private func showAlert(title: String, message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.alertStyle = .informational
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }
}

struct SettingsInfoRow: View {
    let title: String
    let icon: String
    let description: String

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundColor(.blue)
                .frame(width: 24)

            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.headline)
                Text(description)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
    }
}

#Preview {
    SettingsView()
}
