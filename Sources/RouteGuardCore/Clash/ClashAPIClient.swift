import Foundation
import Darwin

/// Clash / Mihomo REST & Unix Domain Socket 控制接口客户端
/// 安全边界：仅允许本机回环（127.0.0.1 / localhost / ::1）或合法本地 Unix Socket；
/// 绝不在错误信息或描述中输出 API Secret。
public struct ClashAPIClient: ClashAPIControlling, CustomStringConvertible, CustomDebugStringConvertible, Sendable {
    public let endpoint: ClashEndpoint
    private let secret: String
    public let timeoutInterval: TimeInterval
    private let session: URLSession

    private static let defaultSession: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        // 显式关闭 HTTP / HTTPS / SOCKS / PAC 系统代理，确保本机回环控制口永不被系统代理劫持
        config.connectionProxyDictionary = [
            "HTTPEnable": 0,
            "HTTPSEnable": 0,
            "SOCKSEnable": 0,
            "ProxyAutoConfigEnable": 0,
            "ProxyAutoDiscoveryEnable": 0
        ]
        return URLSession(configuration: config)
    }()

    private static let maxHeaderBytes = 64 * 1024
    private static let maxBodyBytes = 64 * 1024 * 1024

    public init(
        endpoint: ClashEndpoint,
        secret: String = "",
        timeoutInterval: TimeInterval = 5.0,
        session: URLSession? = nil
    ) throws {
        // 再次强制校验，防止调用方绕过 ClashEndpoint.parse 直接构造非回环 URL
        let validated = try ClashEndpoint.parse(endpoint.rawString)
        self.endpoint = validated
        self.secret = secret
        self.timeoutInterval = max(0.5, timeoutInterval)
        self.session = session ?? Self.defaultSession
    }

    public init(
        urlString: String,
        secret: String = "",
        timeoutInterval: TimeInterval = 5.0,
        session: URLSession? = nil
    ) throws {
        let parsed = try ClashEndpoint.parse(urlString)
        try self.init(endpoint: parsed, secret: secret, timeoutInterval: timeoutInterval, session: session)
    }

    public var description: String {
        "ClashAPIClient(endpoint: \(endpoint.rawString), auth: \(secret.isEmpty ? "none" : "bearer"))"
    }

    public var debugDescription: String {
        description
    }

    // MARK: - ClashAPIControlling

    public func getConfig() async throws -> ClashConfig {
        let data = try await send(method: "GET", path: "/configs")
        return try decodeJSON(ClashConfig.self, from: data)
    }

    public func reloadConfig(path: String, force: Bool) async throws {
        struct ReloadPathBody: Encodable {
            let path: String
        }
        let body = try JSONEncoder().encode(ReloadPathBody(path: path))
        try await putConfigs(body: body, force: force)
    }

    public func reloadConfig(payload: String, force: Bool) async throws {
        struct ReloadPayloadBody: Encodable {
            let payload: String
        }
        let body = try JSONEncoder().encode(ReloadPayloadBody(payload: payload))
        try await putConfigs(body: body, force: force)
    }

    private func putConfigs(body: Data, force: Bool) async throws {
        let query = [URLQueryItem(name: "force", value: force ? "true" : "false")]
        _ = try await send(
            method: "PUT",
            path: "/configs",
            queryItems: query,
            body: body,
            timeoutOverride: max(timeoutInterval, 10.0)
        )
    }

    public func patchConfig(_ body: [String: AnyCodableValue]) async throws {
        let data = try JSONEncoder().encode(body)
        _ = try await send(method: "PATCH", path: "/configs", body: data)
    }

    public func getRules() async throws -> ClashRulesResponse {
        let data = try await send(method: "GET", path: "/rules")
        return try decodeJSON(ClashRulesResponse.self, from: data)
    }

    public func getRuleProviders() async throws -> ClashRuleProvidersResponse {
        let data = try await send(method: "GET", path: "/providers/rules")
        return try decodeJSON(ClashRuleProvidersResponse.self, from: data)
    }

    public func updateRuleProvider(name: String) async throws {
        let encoded = Self.encodePathSegment(name)
        _ = try await send(
            method: "PUT",
            path: "/providers/rules/\(encoded)",
            timeoutOverride: max(timeoutInterval, 10.0)
        )
    }

    public func getProxies() async throws -> ClashProxiesResponse {
        let data = try await send(method: "GET", path: "/proxies")
        return try decodeJSON(ClashProxiesResponse.self, from: data)
    }

    public func getProxyProviders() async throws -> ClashProxyProvidersResponse {
        let data = try await send(method: "GET", path: "/providers/proxies")
        return try decodeJSON(ClashProxyProvidersResponse.self, from: data)
    }

    public func measureProxyDelay(name: String, testURL: String, timeoutMs: Int) async throws -> Int {
        let encodedName = Self.encodePathSegment(name)
        let clampedMs = max(500, timeoutMs)
        let query = [
            URLQueryItem(name: "timeout", value: String(clampedMs)),
            URLQueryItem(name: "url", value: testURL)
        ]
        let reqTimeout = max(timeoutInterval, TimeInterval(clampedMs) / 1000.0 + 2.0)
        let data = try await send(
            method: "GET",
            path: "/proxies/\(encodedName)/delay",
            queryItems: query,
            timeoutOverride: reqTimeout
        )
        let response = try decodeJSON(ClashDelayResponse.self, from: data)
        if let delay = response.delay {
            return delay
        }
        throw ClashAPIError.networkError(sanitize(response.message ?? "测速未返回延迟"))
    }

    public func getConnections() async throws -> ClashConnectionsSnapshot {
        let data = try await send(method: "GET", path: "/connections")
        return try decodeJSON(ClashConnectionsSnapshot.self, from: data)
    }

    public func closeConnection(id: String) async throws {
        let encoded = Self.encodePathSegment(id)
        _ = try await send(method: "DELETE", path: "/connections/\(encoded)")
    }

    public func closeAllConnections() async throws {
        _ = try await send(method: "DELETE", path: "/connections")
    }

    // MARK: - Transport Dispatch

    private func send(
        method: String,
        path: String,
        queryItems: [URLQueryItem] = [],
        body: Data? = nil,
        timeoutOverride: TimeInterval? = nil
    ) async throws -> Data {
        let effectiveTimeout = timeoutOverride ?? timeoutInterval
        let (statusCode, responseData): (Int, Data)

        switch endpoint {
        case .http(let baseURL):
            (statusCode, responseData) = try await performHTTPRequest(
                baseURL: baseURL,
                method: method,
                path: path,
                queryItems: queryItems,
                body: body,
                timeout: effectiveTimeout
            )
        case .unixSocket(let socketPath):
            (statusCode, responseData) = try await performUnixSocketRequest(
                socketPath: socketPath,
                method: method,
                path: path,
                queryItems: queryItems,
                body: body,
                timeout: effectiveTimeout
            )
        }

        guard (200..<300).contains(statusCode) else {
            let bodyText = String(data: responseData.prefix(512), encoding: .utf8) ?? ""
            throw ClashAPIError.httpError(
                statusCode: statusCode,
                body: sanitize(bodyText.trimmingCharacters(in: .whitespacesAndNewlines))
            )
        }
        return responseData
    }

    private func performHTTPRequest(
        baseURL: URL,
        method: String,
        path: String,
        queryItems: [URLQueryItem],
        body: Data?,
        timeout: TimeInterval
    ) async throws -> (Int, Data) {
        let requestTarget = Self.buildPathAndQuery(path: path, queryItems: queryItems)
        var baseString = baseURL.absoluteString
        while baseString.hasSuffix("/") {
            baseString.removeLast()
        }
        guard let url = URL(string: baseString + requestTarget) else {
            throw ClashAPIError.invalidEndpoint(baseURL.absoluteString)
        }

        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = timeout
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if !secret.isEmpty {
            request.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        }
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }

        do {
            let (data, response) = try await session.data(for: request)
            guard let httpResponse = response as? HTTPURLResponse else {
                throw ClashAPIError.networkError("非 HTTP 响应")
            }
            return (httpResponse.statusCode, data)
        } catch let error as ClashAPIError {
            throw error
        } catch let urlError as URLError {
            if urlError.code == .timedOut {
                throw ClashAPIError.timeout
            }
            throw ClashAPIError.networkError(sanitize(urlError.localizedDescription))
        } catch {
            throw ClashAPIError.networkError(sanitize(error.localizedDescription))
        }
    }

    private func performUnixSocketRequest(
        socketPath: String,
        method: String,
        path: String,
        queryItems: [URLQueryItem],
        body: Data?,
        timeout: TimeInterval
    ) async throws -> (Int, Data) {
        let target = Self.buildPathAndQuery(path: path, queryItems: queryItems)
        let capturedSecret = self.secret
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let result = try Self.executeUnixSocketHTTP(
                        socketPath: socketPath,
                        method: method,
                        target: target,
                        secret: capturedSecret,
                        body: body,
                        timeout: timeout
                    )
                    continuation.resume(returning: result)
                } catch let error as ClashAPIError {
                    continuation.resume(throwing: error)
                } catch {
                    let message = Self.redact(error.localizedDescription, secret: capturedSecret)
                    continuation.resume(throwing: ClashAPIError.networkError(message))
                }
            }
        }
    }

    // MARK: - POSIX Unix Domain Socket HTTP/1.1

    private static func executeUnixSocketHTTP(
        socketPath: String,
        method: String,
        target: String,
        secret: String,
        body: Data?,
        timeout: TimeInterval
    ) throws -> (Int, Data) {
        guard !socketPath.contains("\0"), !socketPath.contains("\r"), !socketPath.contains("\n") else {
            throw ClashAPIError.invalidEndpoint(socketPath)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw ClashAPIError.networkError("创建 Unix Socket 失败 (errno=\(errno))")
        }
        defer { _ = Darwin.close(fd) }

        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)

        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        let clampedTimeout = max(0.2, timeout)
        let sec = Int(clampedTimeout)
        let usec = Int32((clampedTimeout - Double(sec)) * 1_000_000)
        var tv = timeval(tv_sec: sec, tv_usec: usec)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        let maxSunPath = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < maxSunPath else {
            throw ClashAPIError.invalidEndpoint("Unix Socket 路径过长")
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuffer in
            rawBuffer.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in pathBytes.enumerated() {
                rawBuffer[index] = byte
            }
        }

        let connectRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if connectRC != 0 {
            let err = errno
            if err == EAGAIN || err == EWOULDBLOCK || err == ETIMEDOUT {
                throw ClashAPIError.timeout
            }
            throw ClashAPIError.networkError("连接 Unix Socket 失败 (errno=\(err))")
        }

        // 构造 HTTP/1.1 请求报文
        var headerLines = [
            "\(method) \(target) HTTP/1.1",
            "Host: localhost",
            "User-Agent: RouteGuard",
            "Accept: application/json",
            "Connection: close"
        ]
        if !secret.isEmpty {
            headerLines.append("Authorization: Bearer \(secret)")
        }
        if let body {
            headerLines.append("Content-Type: application/json")
            headerLines.append("Content-Length: \(body.count)")
        } else if method == "PUT" || method == "POST" || method == "PATCH" {
            headerLines.append("Content-Length: 0")
        }
        var requestData = Data((headerLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        if let body {
            requestData.append(body)
        }

        try sendAll(fd: fd, data: requestData)

        var reader = SocketBufferReader(fd: fd)
        return try readHTTPResponse(from: &reader, method: method)
    }

    private static func sendAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let basePtr = rawBuffer.baseAddress else { return }
            var totalSent = 0
            while totalSent < data.count {
                let sent = Darwin.send(fd, basePtr.advanced(by: totalSent), data.count - totalSent, 0)
                if sent > 0 {
                    totalSent += sent
                } else if sent < 0 {
                    let err = errno
                    if err == EINTR { continue }
                    if err == EAGAIN || err == EWOULDBLOCK || err == ETIMEDOUT {
                        throw ClashAPIError.timeout
                    }
                    throw ClashAPIError.networkError("发送 Unix Socket 请求失败 (errno=\(err))")
                } else {
                    throw ClashAPIError.networkError("Unix Socket 对端提前关闭连接")
                }
            }
        }
    }

    private struct SocketBufferReader {
        let fd: Int32
        var buffer = Data()

        mutating func fillOnce() throws -> Int {
            var temp = [UInt8](repeating: 0, count: 16 * 1024)
            while true {
                let n = Darwin.recv(fd, &temp, temp.count, 0)
                if n > 0 {
                    buffer.append(contentsOf: temp[0..<n])
                    return n
                } else if n == 0 {
                    return 0
                } else {
                    let err = errno
                    if err == EINTR { continue }
                    if err == EAGAIN || err == EWOULDBLOCK || err == ETIMEDOUT {
                        throw ClashAPIError.timeout
                    }
                    throw ClashAPIError.networkError("读取 Unix Socket 响应失败 (errno=\(err))")
                }
            }
        }

        mutating func readUntil(_ delimiter: Data, maxBytes: Int) throws -> Data {
            while true {
                if let range = buffer.range(of: delimiter) {
                    let slice = Data(buffer[buffer.startIndex..<range.lowerBound])
                    buffer.removeSubrange(buffer.startIndex..<range.upperBound)
                    return slice
                }
                if buffer.count > maxBytes {
                    throw ClashAPIError.decodingError("HTTP 响应头超出最大限制")
                }
                let n = try fillOnce()
                if n == 0 {
                    throw ClashAPIError.networkError("HTTP 响应提前结束")
                }
            }
        }

        mutating func readExact(_ count: Int) throws -> Data {
            guard count >= 0, count <= ClashAPIClient.maxBodyBytes else {
                throw ClashAPIError.decodingError("HTTP 响应体大小非法: \(count)")
            }
            while buffer.count < count {
                let n = try fillOnce()
                if n == 0 {
                    throw ClashAPIError.networkError("HTTP 响应体不完整")
                }
            }
            let slice = Data(buffer.prefix(count))
            buffer.removeFirst(count)
            return slice
        }

        mutating func readToEOF(maxBytes: Int) throws -> Data {
            while true {
                if buffer.count > maxBytes {
                    throw ClashAPIError.decodingError("HTTP 响应体超出最大限制")
                }
                let n = try fillOnce()
                if n == 0 { break }
            }
            let result = buffer
            buffer.removeAll(keepingCapacity: false)
            return result
        }
    }

    private static func readHTTPResponse(from reader: inout SocketBufferReader, method: String) throws -> (Int, Data) {
        let crlf = Data([0x0D, 0x0A])
        let headerEnd = Data([0x0D, 0x0A, 0x0D, 0x0A])

        while true {
            let headerData = try reader.readUntil(headerEnd, maxBytes: maxHeaderBytes)
            guard let headerString = String(data: headerData, encoding: .utf8)
                    ?? String(data: headerData, encoding: .isoLatin1) else {
                throw ClashAPIError.decodingError("无法解码 HTTP 响应头")
            }

            let lines = headerString.components(separatedBy: "\r\n")
            guard let statusLine = lines.first, !statusLine.isEmpty else {
                throw ClashAPIError.decodingError("缺少 HTTP 状态行")
            }

            let parts = statusLine.split(separator: " ", maxSplits: 2)
            guard parts.count >= 2, let statusCode = Int(parts[1]) else {
                throw ClashAPIError.decodingError("无效 HTTP 状态行: \(statusLine)")
            }

            // 跳过 100 Continue 中间响应
            if statusCode == 100 {
                continue
            }

            var headers: [String: String] = [:]
            for line in lines.dropFirst() {
                guard let colon = line.firstIndex(of: ":") else { continue }
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if let existing = headers[key] {
                    headers[key] = "\(existing), \(value)"
                } else {
                    headers[key] = value
                }
            }

            if method == "HEAD" || statusCode == 204 || statusCode == 304 || (100..<200).contains(statusCode) {
                return (statusCode, Data())
            }

            if let te = headers["transfer-encoding"], te.lowercased().contains("chunked") {
                var body = Data()
                while true {
                    let sizeLineData = try reader.readUntil(crlf, maxBytes: 4096)
                    guard let sizeLine = String(data: sizeLineData, encoding: .ascii) else {
                        throw ClashAPIError.decodingError("无效 chunked 长度行")
                    }
                    let hexPart = sizeLine.split(separator: ";", maxSplits: 1).first?
                        .trimmingCharacters(in: .whitespaces) ?? ""
                    guard let chunkSize = Int(hexPart, radix: 16), chunkSize >= 0 else {
                        throw ClashAPIError.decodingError("无法解析 chunked 长度: \(sizeLine)")
                    }
                    if chunkSize == 0 {
                        // 读取可能存在的 trailer 直到空行
                        while true {
                            let trailerLine = try reader.readUntil(crlf, maxBytes: 4096)
                            if trailerLine.isEmpty { break }
                        }
                        break
                    }
                    if body.count + chunkSize > maxBodyBytes {
                        throw ClashAPIError.decodingError("chunked 响应体超出最大限制")
                    }
                    let chunk = try reader.readExact(chunkSize)
                    body.append(chunk)
                    let trailingCRLF = try reader.readExact(2)
                    guard trailingCRLF == crlf else {
                        throw ClashAPIError.decodingError("chunked 数据块缺少 CRLF 结尾")
                    }
                }
                return (statusCode, body)
            }

            if let clValue = headers["content-length"], let contentLength = Int(clValue.trimmingCharacters(in: .whitespaces)) {
                let body = try reader.readExact(contentLength)
                return (statusCode, body)
            }

            let body = try reader.readToEOF(maxBytes: maxBodyBytes)
            return (statusCode, body)
        }
    }

    // MARK: - Helpers

    /// 解码完整 chunked 传输编码体（供单元测试与内部校验使用）
    public static func decodeChunkedBody(_ raw: Data) throws -> Data {
        let crlf = Data([0x0D, 0x0A])
        var cursor = raw.startIndex
        var output = Data()

        while cursor < raw.endIndex {
            guard let lineEnd = raw[cursor...].range(of: crlf) else {
                throw ClashAPIError.decodingError("chunked 数据缺少行结束符")
            }
            let sizeLineData = raw[cursor..<lineEnd.lowerBound]
            guard let sizeLine = String(data: sizeLineData, encoding: .ascii) else {
                throw ClashAPIError.decodingError("无效 chunked 长度行")
            }
            let hexPart = sizeLine.split(separator: ";", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard let chunkSize = Int(hexPart, radix: 16), chunkSize >= 0 else {
                throw ClashAPIError.decodingError("无效 chunked 十六进制长度")
            }
            cursor = lineEnd.upperBound
            if chunkSize == 0 {
                return output
            }
            guard cursor + chunkSize + 2 <= raw.endIndex else {
                throw ClashAPIError.decodingError("chunked 数据块被截断")
            }
            output.append(raw[cursor..<(cursor + chunkSize)])
            cursor += chunkSize
            guard raw[cursor..<(cursor + 2)] == crlf else {
                throw ClashAPIError.decodingError("chunked 块尾缺少 CRLF")
            }
            cursor += 2
        }

        throw ClashAPIError.decodingError("chunked 数据缺少终止块 0")
    }

    private func decodeJSON<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            throw ClashAPIError.decodingError(sanitize(error.localizedDescription))
        }
    }

    private func sanitize(_ text: String) -> String {
        Self.redact(text, secret: secret)
    }

    private static func redact(_ text: String, secret: String) -> String {
        guard !secret.isEmpty else { return text }
        return text.replacingOccurrences(of: secret, with: "[REDACTED]")
    }

    private static let rfc3986Unreserved: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~")
        return set
    }()

    public static func encodePathSegment(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: rfc3986Unreserved) ?? value
    }

    private static func buildPathAndQuery(path: String, queryItems: [URLQueryItem]) -> String {
        let normalizedPath = path.hasPrefix("/") ? path : "/\(path)"
        guard !queryItems.isEmpty else { return normalizedPath }
        let query = queryItems.map { item in
            let k = encodePathSegment(item.name)
            let v = encodePathSegment(item.value ?? "")
            return "\(k)=\(v)"
        }.joined(separator: "&")
        return "\(normalizedPath)?\(query)"
    }
}
