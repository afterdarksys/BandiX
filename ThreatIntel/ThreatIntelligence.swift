import Foundation
import CryptoKit

// MARK: - API Models

struct ThreatAnalysisRequest: Codable {
    let processHash: String?
    let processName: String
    let networkPattern: String?
    let behaviors: [String]
    let openPorts: [UInt16]
    let remoteConnections: [String]
    let timestamp: Date
    let systemInfo: SystemInfo

    struct SystemInfo: Codable {
        let osVersion: String
        let architecture: String
        let hostname: String
    }
}

struct ThreatAnalysisResponse: Codable {
    let threatScore: Double  // 0.0 - 1.0
    let classification: String
    let confidence: ThreatConfidence
    let similarThreats: [String]
    let indicators: [ThreatIndicator]
    let recommendation: String
    let cached: Bool

    enum ThreatConfidence: String, Codable {
        case low, medium, high, critical
    }

    struct ThreatIndicator: Codable {
        let type: String
        let description: String
        let severity: String
    }
}

// MARK: - Signature Generator

class SignatureGenerator {
    static let shared = SignatureGenerator()

    private init() {}

    /// Generate SHA256 hash of a binary at given path
    func hashBinary(path: String) -> String? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
            return nil
        }
        let hash = SHA256.hash(data: data)
        return hash.compactMap { String(format: "%02x", $0) }.joined()
    }

    /// Generate a network pattern signature
    func generateNetworkSignature(
        port: UInt16?,
        remoteAddress: String?,
        protocol: String = "tcp"
    ) -> String {
        var parts: [String] = []

        if let port = port {
            parts.append("port:\(port)")
        }

        if let remote = remoteAddress {
            // Normalize IP addresses, extract host part
            let normalized = normalizeAddress(remote)
            parts.append("remote:\(normalized)")
        }

        parts.append("proto:\(`protocol`)")

        return parts.joined(separator: "|")
    }

    /// Generate behavior signature from finding characteristics
    func generateBehaviorSignature(
        processName: String,
        port: UInt16?,
        isHidden: Bool,
        hasSuspiciousKeywords: Bool,
        connectionCount: Int
    ) -> [String] {
        var behaviors: [String] = []

        // Check for hidden process indicators
        if isHidden || processName.hasPrefix(".") {
            behaviors.append("hidden_process")
        }

        // Check for suspicious naming patterns
        if hasSuspiciousKeywords {
            behaviors.append("suspicious_naming")
        }

        // Check for unusual port usage
        if let port = port {
            if port < 1024 {
                behaviors.append("privileged_port")
            } else if port > 49152 {
                behaviors.append("ephemeral_port_binding")
            }
        }

        // Check for high connection count
        if connectionCount > 10 {
            behaviors.append("high_connection_count")
        }

        // Check for common backdoor patterns
        let backdoorKeywords = ["nc", "netcat", "shell", "backdoor", "reverse", "bind"]
        if backdoorKeywords.contains(where: { processName.lowercased().contains($0) }) {
            behaviors.append("backdoor_indicator")
        }

        return behaviors
    }

    private func normalizeAddress(_ address: String) -> String {
        // Remove port from address
        let parts = address.split(separator: ":")
        guard parts.count >= 1 else { return address }

        let host = String(parts[0])

        // For privacy, we might want to hash IPs or only send network prefix
        // For now, return as-is, but this could be configurable
        return host
    }
}

// MARK: - Threat Intelligence Client

@MainActor
class ThreatIntelClient: ObservableObject {
    static let shared = ThreatIntelClient()

    @Published var isEnabled = true
    @Published var apiEndpoint = "https://api.bandix.security/v1/analyze"
    @Published var lastSyncTime: Date?

    private let cache: ThreatCache
    private let session: URLSession

    private init() {
        self.cache = ThreatCache()

        let config = URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 30
        self.session = URLSession(configuration: config)
    }

    /// Analyze a finding and get threat intelligence
    func analyze(finding: Finding) async -> ThreatAnalysisResponse? {
        // Generate signatures
        let signatureGen = SignatureGenerator.shared

        var processHash: String? = nil
        if let processName = finding.processName {
            // Try to find binary path and hash it
            processHash = await hashProcessBinary(processName: processName, pid: finding.processID)
        }

        let networkPattern = signatureGen.generateNetworkSignature(
            port: finding.port,
            remoteAddress: finding.remoteAddress
        )

        let behaviors = signatureGen.generateBehaviorSignature(
            processName: finding.processName ?? "unknown",
            port: finding.port,
            isHidden: finding.type == .hiddenService,
            hasSuspiciousKeywords: finding.severity != .low,
            connectionCount: 1
        )

        // Create cache key
        let cacheKey = generateCacheKey(
            hash: processHash,
            pattern: networkPattern,
            behaviors: behaviors
        )

        // Check cache first
        if let cached = cache.get(key: cacheKey) {
            var response = cached
            response.cached = true
            return response
        }

        // If offline mode or disabled, return nil
        guard isEnabled else {
            return nil
        }

        // Build request
        let request = ThreatAnalysisRequest(
            processHash: processHash,
            processName: finding.processName ?? "unknown",
            networkPattern: networkPattern,
            behaviors: behaviors,
            openPorts: finding.port.map { [$0] } ?? [],
            remoteConnections: finding.remoteAddress.map { [$0] } ?? [],
            timestamp: Date(),
            systemInfo: .init(
                osVersion: ProcessInfo.processInfo.operatingSystemVersionString,
                architecture: getMachineArchitecture(),
                hostname: ProcessInfo.processInfo.hostName
            )
        )

        // Make API call
        if let response = await callAPI(request: request) {
            // Cache the response
            cache.set(key: cacheKey, value: response)
            lastSyncTime = Date()
            return response
        }

        return nil
    }

    private func callAPI(request: ThreatAnalysisRequest) async -> ThreatAnalysisResponse? {
        guard let url = URL(string: apiEndpoint) else {
            return nil
        }

        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = "POST"
        urlRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        urlRequest.setValue("BandiX/1.0", forHTTPHeaderField: "User-Agent")

        do {
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            urlRequest.httpBody = try encoder.encode(request)

            let (data, response) = try await session.data(for: urlRequest)

            guard let httpResponse = response as? HTTPURLResponse,
                  httpResponse.statusCode == 200 else {
                print("API error: Invalid response")
                return nil
            }

            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            var result = try decoder.decode(ThreatAnalysisResponse.self, from: data)
            result.cached = false

            return result
        } catch {
            print("API error: \(error)")
            return nil
        }
    }

    private func hashProcessBinary(processName: String, pid: pid_t?) async -> String? {
        // Try to get binary path from process
        guard let pid = pid else { return nil }

        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/ps")
        task.arguments = ["-p", "\(pid)", "-o", "comm="]

        let pipe = Pipe()
        task.standardOutput = pipe

        do {
            try task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            guard let path = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !path.isEmpty else {
                return nil
            }

            return SignatureGenerator.shared.hashBinary(path: path)
        } catch {
            return nil
        }
    }

    private func generateCacheKey(hash: String?, pattern: String, behaviors: [String]) -> String {
        var components = [pattern, behaviors.sorted().joined(separator: ",")]
        if let hash = hash {
            components.insert(hash, at: 0)
        }
        let combined = components.joined(separator: "|")
        return SHA256.hash(data: Data(combined.utf8))
            .compactMap { String(format: "%02x", $0) }
            .joined()
    }

    private func getMachineArchitecture() -> String {
        var size = 0
        sysctlbyname("hw.machine", nil, &size, nil, 0)
        var machine = [CChar](repeating: 0, count: size)
        sysctlbyname("hw.machine", &machine, &size, nil, 0)
        return String(cString: machine)
    }
}

// MARK: - Threat Cache

class ThreatCache {
    private var cache: [String: CachedThreat] = [:]
    private let maxAge: TimeInterval = 24 * 60 * 60 // 24 hours
    private let queue = DispatchQueue(label: "com.bandix.threatcache")

    struct CachedThreat {
        let response: ThreatAnalysisResponse
        let timestamp: Date
    }

    func get(key: String) -> ThreatAnalysisResponse? {
        queue.sync {
            guard let cached = cache[key] else { return nil }

            // Check if expired
            if Date().timeIntervalSince(cached.timestamp) > maxAge {
                cache.removeValue(forKey: key)
                return nil
            }

            return cached.response
        }
    }

    func set(key: String, value: ThreatAnalysisResponse) {
        queue.async {
            self.cache[key] = CachedThreat(response: value, timestamp: Date())
            self.pruneExpired()
        }
    }

    private func pruneExpired() {
        let now = Date()
        cache = cache.filter { now.timeIntervalSince($0.value.timestamp) <= maxAge }
    }

    func clear() {
        queue.async {
            self.cache.removeAll()
        }
    }
}
