import Foundation

public struct ProbeProcessOutput: Equatable, Sendable {
    public var exitCode: Int32
    public var stdout: String
    public var stderr: String

    public init(exitCode: Int32, stdout: String, stderr: String = "") {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }
}

/// 独立出口 IP 探针（`EgressProbe`）执行器，解析 JSON 并与预期出口 IP 比对、按需落库 `egress_mismatch` 告警。
public struct EgressProbeRunner: Sendable {
    public typealias CommandRunner = @Sendable (URL, [String], TimeInterval) async throws -> ProbeProcessOutput

    private struct RawProbePayload: Decodable {
        let ip: String?
        let endpoint: String?
        let latencyMs: Int?
        let error: String?
    }

    private let executableURLOverride: URL?
    private let environment: AppBundleEnvironment
    private let commandRunner: CommandRunner
    private let usesCustomRunner: Bool

    public init(
        executableURL: URL? = nil,
        environment: AppBundleEnvironment = AppBundleEnvironment(),
        commandRunner: CommandRunner? = nil
    ) {
        self.executableURLOverride = executableURL
        self.environment = environment
        self.usesCustomRunner = (commandRunner != nil)
        self.commandRunner = commandRunner ?? Self.defaultRunProcess
    }

    public func resolvedExecutableURL() -> URL? {
        if let override = executableURLOverride {
            if usesCustomRunner {
                return override
            }
            return FileManager.default.fileExists(atPath: override.path) ? override : nil
        }
        if let bundled = environment.bundledEgressProbeURL {
            return bundled
        }
        return usesCustomRunner ? URL(fileURLWithPath: "/mock/EgressProbe") : nil
    }

    public func runProbe(
        expectedEgressIP: String = "",
        endpoint: String? = nil,
        timeoutSeconds: TimeInterval = 5.0,
        database: DatabaseManager? = nil,
        now: Date = Date()
    ) async -> EgressProbeResult {
        guard let executableURL = resolvedExecutableURL() else {
            return EgressProbeResult(
                ip: nil,
                endpoint: endpoint ?? "",
                matchesExpected: false,
                latencyMs: 0,
                error: "未找到 EgressProbe 可执行文件",
                checkedAt: now
            )
        }

        let clampedTimeout = min(max(timeoutSeconds, 0.5), 60.0)
        var arguments = ["--timeout", String(format: "%.1f", clampedTimeout)]
        if let endpoint {
            let trimmedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedEndpoint.isEmpty {
                arguments.append(contentsOf: ["--endpoint", trimmedEndpoint])
            }
        }

        let processTimeout = clampedTimeout * 3.0 + 2.0
        let output: ProbeProcessOutput
        do {
            output = try await commandRunner(executableURL, arguments, processTimeout)
        } catch {
            return EgressProbeResult(
                ip: nil,
                endpoint: endpoint ?? "",
                matchesExpected: false,
                latencyMs: 0,
                error: "执行 EgressProbe 失败：\(error.localizedDescription)",
                checkedAt: now
            )
        }

        return await evaluateOutput(
            output,
            expectedEgressIP: expectedEgressIP,
            fallbackEndpoint: endpoint ?? "",
            database: database,
            now: now
        )
    }

    internal func evaluateOutput(
        _ output: ProbeProcessOutput,
        expectedEgressIP: String,
        fallbackEndpoint: String,
        database: DatabaseManager?,
        now: Date
    ) async -> EgressProbeResult {
        let trimmedStdout = output.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedStdout.isEmpty else {
            let errMsg = output.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return EgressProbeResult(
                ip: nil,
                endpoint: fallbackEndpoint,
                matchesExpected: false,
                latencyMs: 0,
                error: errMsg.isEmpty ? "EgressProbe 未返回有效输出（退出码 \(output.exitCode)）" : errMsg,
                checkedAt: now
            )
        }

        let payload: RawProbePayload
        do {
            payload = try JSONDecoder().decode(RawProbePayload.self, from: Data(trimmedStdout.utf8))
        } catch {
            return EgressProbeResult(
                ip: nil,
                endpoint: fallbackEndpoint,
                matchesExpected: false,
                latencyMs: 0,
                error: "无法解析 EgressProbe 输出 JSON：\(error.localizedDescription)",
                checkedAt: now
            )
        }

        let trimmedIP = payload.ip?.trimmingCharacters(in: .whitespacesAndNewlines)
        let validIP = (trimmedIP?.isEmpty == false) ? trimmedIP : nil
        let trimmedExpected = expectedEgressIP.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedEndpoint = (payload.endpoint?.isEmpty == false) ? (payload.endpoint ?? fallbackEndpoint) : fallbackEndpoint
        let latencyMs = max(0, payload.latencyMs ?? 0)

        let matchesExpected: Bool
        if let validIP {
            if trimmedExpected.isEmpty {
                matchesExpected = true
            } else {
                matchesExpected = (validIP == trimmedExpected)
            }
        } else {
            matchesExpected = false
        }

        if let database,
           let validIP,
           !trimmedExpected.isEmpty,
           !matchesExpected {
            let detail = "预期出口 IP 为 \(trimmedExpected)，实际探测为 \(validIP)（端点：\(resolvedEndpoint)）"
            _ = try? await database.insertAlert(AlertRecord(
                timestamp: now,
                appID: nil,
                type: .egressMismatch,
                detail: detail
            ))
        }

        return EgressProbeResult(
            ip: validIP,
            endpoint: resolvedEndpoint,
            matchesExpected: matchesExpected,
            latencyMs: latencyMs,
            error: payload.error,
            checkedAt: now
        )
    }

    private static func defaultRunProcess(
        executableURL: URL,
        arguments: [String],
        timeout: TimeInterval
    ) async throws -> ProbeProcessOutput {
        let process = Process()
        process.executableURL = executableURL
        process.arguments = arguments

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        try process.run()

        let timeoutTask = Task.detached {
            let nanos = UInt64(max(0.5, timeout) * 1_000_000_000)
            try? await Task.sleep(nanoseconds: nanos)
            if !Task.isCancelled && process.isRunning {
                process.terminate()
            }
        }
        defer { timeoutTask.cancel() }

        let stdoutHandle = stdoutPipe.fileHandleForReading
        let stderrHandle = stderrPipe.fileHandleForReading

        async let stdoutData: Data = Task.detached {
            stdoutHandle.readDataToEndOfFile()
        }.value

        async let stderrData: Data = Task.detached {
            stderrHandle.readDataToEndOfFile()
        }.value

        let (outData, errData) = await (stdoutData, stderrData)
        await Task.detached {
            process.waitUntilExit()
        }.value

        let stdout = String(decoding: outData, as: UTF8.self)
        let stderr = String(decoding: errData, as: UTF8.self)
        return ProbeProcessOutput(
            exitCode: process.terminationStatus,
            stdout: stdout,
            stderr: stderr
        )
    }
}
