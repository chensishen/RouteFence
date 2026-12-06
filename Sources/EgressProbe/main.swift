import Foundation
import Darwin

private struct ProbeOutput: Encodable {
    let ip: String?
    let endpoint: String
    let latencyMs: Int
    let error: String?

    enum CodingKeys: String, CodingKey {
        case ip
        case endpoint
        case latencyMs
        case error
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        if let ip {
            try container.encode(ip, forKey: .ip)
        } else {
            try container.encodeNil(forKey: .ip)
        }
        try container.encode(endpoint, forKey: .endpoint)
        try container.encode(latencyMs, forKey: .latencyMs)
        if let error {
            try container.encode(error, forKey: .error)
        } else {
            try container.encodeNil(forKey: .error)
        }
    }
}

private struct IPifyResponse: Decodable {
    let ip: String
}

private enum EgressProbeCLI {
    static let defaultEndpoints: [String] = [
        "https://api.ipify.org?format=json",
        "https://ifconfig.me/ip",
        "https://icanhazip.com"
    ]

    static func parseArguments(_ args: [String]) -> (endpoints: [String], timeout: TimeInterval) {
        var customEndpoints: [String] = []
        var timeout: TimeInterval = 5.0
        var i = 1
        while i < args.count {
            let arg = args[i]
            if arg == "--endpoint", i + 1 < args.count {
                let value = args[i + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                if !value.isEmpty {
                    customEndpoints.append(value)
                }
                i += 2
            } else if arg.hasPrefix("--endpoint=") {
                let value = String(arg.dropFirst("--endpoint=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !value.isEmpty {
                    customEndpoints.append(value)
                }
                i += 1
            } else if arg == "--timeout", i + 1 < args.count {
                if let parsed = Double(args[i + 1]), parsed.isFinite, parsed > 0 {
                    timeout = min(max(parsed, 0.5), 60.0)
                }
                i += 2
            } else if arg.hasPrefix("--timeout=") {
                let raw = String(arg.dropFirst("--timeout=".count))
                if let parsed = Double(raw), parsed.isFinite, parsed > 0 {
                    timeout = min(max(parsed, 0.5), 60.0)
                }
                i += 1
            } else {
                i += 1
            }
        }
        return (customEndpoints.isEmpty ? defaultEndpoints : customEndpoints, timeout)
    }

    static func isValidIPAddress(_ candidate: String) -> Bool {
        var ipv4 = in_addr()
        if candidate.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 {
            return true
        }
        var ipv6 = in6_addr()
        if candidate.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 {
            return true
        }
        return false
    }

    static func extractIP(from data: Data) -> String? {
        if let decoded = try? JSONDecoder().decode(IPifyResponse.self, from: data) {
            let trimmed = decoded.ip.trimmingCharacters(in: .whitespacesAndNewlines)
            if isValidIPAddress(trimmed) {
                return trimmed
            }
        }
        if let text = String(data: data, encoding: .utf8) {
            for line in text.components(separatedBy: .newlines) {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty && isValidIPAddress(trimmed) {
                    return trimmed
                }
            }
        }
        return nil
    }

    static func probe(endpoint: String, timeout: TimeInterval) async -> Result<(ip: String, latencyMs: Int), Error> {
        guard let url = URL(string: endpoint),
              let scheme = url.scheme?.lowercased(),
              (scheme == "https" || scheme == "http") else {
            return .failure(NSError(domain: "EgressProbe", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Invalid endpoint URL: \(endpoint)"
            ]))
        }

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout
        config.waitsForConnectivity = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.urlCache = nil
        config.httpCookieStorage = nil

        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
        request.httpMethod = "GET"
        request.setValue("application/json, text/plain", forHTTPHeaderField: "Accept")
        request.setValue("RouteFence-EgressProbe/1.0", forHTTPHeaderField: "User-Agent")

        let started = Date()
        do {
            let (data, response) = try await session.data(for: request)
            let latencyMs = max(0, Int(Date().timeIntervalSince(started) * 1000.0))
            guard let http = response as? HTTPURLResponse else {
                return .failure(NSError(domain: "EgressProbe", code: 3, userInfo: [
                    NSLocalizedDescriptionKey: "Non-HTTP response"
                ]))
            }
            guard (200...299).contains(http.statusCode) else {
                return .failure(NSError(domain: "EgressProbe", code: http.statusCode, userInfo: [
                    NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"
                ]))
            }
            guard let ip = extractIP(from: data) else {
                return .failure(NSError(domain: "EgressProbe", code: 4, userInfo: [
                    NSLocalizedDescriptionKey: "Response did not contain a valid IP address"
                ]))
            }
            return .success((ip, latencyMs))
        } catch {
            return .failure(error)
        }
    }

    static func printJSON(_ output: ProbeOutput) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        if let data = try? encoder.encode(output),
           let json = String(data: data, encoding: .utf8) {
            print(json)
        } else {
            print("{\"ip\":null,\"endpoint\":\"\",\"latencyMs\":0,\"error\":\"Failed to encode probe output\"}")
        }
    }
}

@main
struct EgressProbeMain {
    static func main() async {
        let (endpoints, timeout) = EgressProbeCLI.parseArguments(CommandLine.arguments)
        let overallStart = Date()
        var lastError = "No endpoints configured"
        var lastEndpoint = endpoints.last ?? ""

        for endpoint in endpoints {
            lastEndpoint = endpoint
            let result = await EgressProbeCLI.probe(endpoint: endpoint, timeout: timeout)
            switch result {
            case .success(let info):
                EgressProbeCLI.printJSON(ProbeOutput(
                    ip: info.ip,
                    endpoint: endpoint,
                    latencyMs: info.latencyMs,
                    error: nil
                ))
                Darwin.exit(0)
            case .failure(let error):
                lastError = error.localizedDescription
            }
        }

        let elapsedMs = max(0, Int(Date().timeIntervalSince(overallStart) * 1000.0))
        EgressProbeCLI.printJSON(ProbeOutput(
            ip: nil,
            endpoint: lastEndpoint,
            latencyMs: elapsedMs,
            error: lastError
        ))
        Darwin.exit(1)
    }
}
