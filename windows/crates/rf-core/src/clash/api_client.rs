//! mihomo 外部控制器（External Controller）客户端。
//!
//! 移植自 `Sources/RouteGuardCore/Clash/ClashAPIClient.swift`。
//!
//! # 用途
//! 通过回环 HTTP 或 Windows 命名管道与 mihomo 的 REST 控制接口通信：读取运行时配置、
//! 规则、规则集 provider、代理节点与连接快照，热重载配置，以及对单个节点测速。
//!
//! # 公开接口
//! - [`ClashAPIClient`]：`new` 构造真实传输层客户端，`with_transport` 注入自定义传输层。
//!   各 `get_*` / `reload_*` / `close_*` 方法对应 Swift `ClashAPIControlling` 协议。
//! - [`ClashTransport`]：一次 HTTP 请求的传输抽象（请求 → 状态码与响应体）。
//! - [`RecordingTransport`]：内存传输层，记录请求并按方法与路径返回预置响应，对应
//!   Swift 测试里的 `MockClashController`。
//! - [`HttpTransport`]：回环 HTTP(S) 传输层；[`NamedPipeTransport`]（仅 Windows）：命名管道
//!   传输层。
//! - [`decode_chunked_body`]、[`encode_path_segment`]：与 Swift 版同名静态方法一致。
//!
//! # 设计取舍
//! - **同步 API**：Swift 版是 `async` + actor。守护进程在固定线程上轮询，同步接口配合
//!   逐请求超时更简单，`rf-core` 也不必引入 async 运行时。
//! - **传输层可替换**：所有请求都经过 [`ClashTransport::send`]，测试不连接 mihomo。
//! - **Unix Socket 明确报错**：Windows 没有 BSD Unix Socket。遇到
//!   [`ClashEndpoint::UnixSocket`] 时返回 [`ClashAPIError::NetworkError`] 并说明原因，
//!   不回退到 HTTP，避免把带 Secret 的请求发到错误端口。
//! - **不走系统代理**：对应 Swift 版关闭 `HTTPEnable` 等代理设置。`ureq` 默认读取
//!   `HTTP_PROXY` 等环境变量，因此 [`HttpTransport`] 用 `no_proxy` 构造 agent。
//! - **Secret 不泄漏**：错误消息中的 Secret 被替换为 `[REDACTED]`；`Debug` 输出只写
//!   `auth: bearer` 或 `auth: none`。Swift 版的 `CustomStringConvertible` 对应
//!   [`std::fmt::Debug`]。

#[cfg(any(windows, test))]
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Mutex;
use std::time::Duration;

use crate::models::{
    ClashAPIError, ClashConfig, ClashConnectionsSnapshot, ClashDelayResponse, ClashEndpoint,
    ClashProxiesResponse, ClashProxyProvidersResponse, ClashRuleProvidersResponse,
    ClashRulesResponse,
};

/// 响应头上限（与 Swift `maxHeaderBytes` 一致）。
#[cfg(any(windows, test))]
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// 响应体上限（与 Swift `maxBodyBytes` 一致）。
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Unix Socket 端点在 Windows 上不可用时的错误。
pub fn unix_socket_unsupported_error() -> ClashAPIError {
    ClashAPIError::NetworkError(String::from(
        "Windows 不支持 Unix Socket 控制接口，请改用回环 HTTP 或命名管道地址",
    ))
}

/// 把文本中出现的 Secret 替换为 `[REDACTED]`（对应 Swift `ClashAPIClient.redact`）。
pub fn redact(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_string();
    }
    text.replace(secret, "[REDACTED]")
}

/// 把传输层错误转成 `ClashAPIError`，超时映射为 [`ClashAPIError::Timeout`]。
#[cfg(any(windows, test))]
fn transport_error(error: &std::io::Error) -> ClashAPIError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => ClashAPIError::Timeout,
        _ => ClashAPIError::NetworkError(error.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Transport abstraction
// ---------------------------------------------------------------------------

/// 一次控制接口请求（方法、路径、查询串、JSON 请求体与超时）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashRequest {
    pub method: &'static str,
    /// 以 `/` 开头的路径，路径段已做百分号编码。
    pub path: String,
    /// 已编码并以 `&` 连接的查询串，不含前导 `?`；可为空。
    pub query: String,
    pub body: Option<Vec<u8>>,
    /// 本次请求的超时。
    pub timeout: Duration,
}

impl ClashRequest {
    /// HTTP 请求行中的 request-target（路径加查询串）。
    pub fn request_target(&self) -> String {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{}", self.path, self.query)
        }
    }
}

/// 一次控制接口响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
}

/// 构造 JSON 响应体。
pub fn json_response(status_code: u16, body: &serde_json::Value) -> ClashResponse {
    ClashResponse {
        status_code,
        body: serde_json::to_vec(body).unwrap_or_default(),
    }
}

/// 构造空响应体（如 `204 No Content`）。
pub fn empty_response(status_code: u16) -> ClashResponse {
    ClashResponse {
        status_code,
        body: Vec::new(),
    }
}

/// 控制接口传输层。
///
/// 实现方把请求发到 `endpoint`，并带上 `Authorization: Bearer <secret>`（`secret` 非空时）。
/// 非 2xx 响应作为正常的 [`ClashResponse`] 返回，由 [`ClashAPIClient`] 生成 `HttpError`。
pub trait ClashTransport: Send + Sync {
    fn send(
        &self,
        endpoint: &ClashEndpoint,
        secret: &str,
        request: &ClashRequest,
    ) -> Result<ClashResponse, ClashAPIError>;
}

#[derive(Clone)]
struct ResponseRule {
    method: Option<&'static str>,
    path: Option<&'static str>,
    response: Result<ClashResponse, ClashAPIError>,
    /// 为真时规则不消耗，对所有匹配的请求一直生效。
    always: bool,
}

/// 内存传输层：按序记录请求，并返回预置响应。
///
/// 规则按 [`RecordingTransport::push_response`] 的调用顺序排列，每条规则只响应**第一个**
/// 与之匹配的请求，之后即被消耗；后续请求使用下一条匹配的规则。方法或路径传 `None`
/// 表示通配。没有规则匹配时返回 `404`。
///
/// 每条规则只使用一次，因此可以为同一个接口依次设置「先失败、后成功」的响应，用来测试
/// 重试与回退逻辑；需要某个响应一直生效时，用 [`RecordingTransport::push_always`]。
///
/// [`Clone`] 返回的是共享同一份记录与响应规则的句柄，不是独立的副本；多个客户端可以
/// 共用同一个 mock，断言时读取的是全部请求。
#[derive(Clone, Default)]
pub struct RecordingTransport {
    inner: std::sync::Arc<RecordingTransportInner>,
}

#[derive(Default)]
struct RecordingTransportInner {
    requests: Mutex<Vec<ClashRequest>>,
    rules: Mutex<Vec<ResponseRule>>,
}

impl RecordingTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// 追加一条响应规则。`Ok` 值须能转成 [`ClashResponse`]，`Err` 值须能转成
    /// [`ClashAPIError`]。
    pub fn push_response<R, E>(&mut self, method: Option<&'static str>, path: Option<&'static str>, response: Result<R, E>) -> &mut Self
    where
        R: Into<ClashResponse>,
        E: Into<ClashAPIError>,
    {
        let mapped = response.map(Into::into).map_err(Into::into);
        self.inner.rules.lock().unwrap().push(ResponseRule {
            method,
            path,
            response: mapped,
            always: false,
        });
        self
    }

    /// 追加一条对全部匹配请求一直生效的响应规则（不会被消耗）。
    pub fn push_always<R, E>(
        &mut self,
        method: Option<&'static str>,
        path: Option<&'static str>,
        response: Result<R, E>,
    ) -> &mut Self
    where
        R: Into<ClashResponse>,
        E: Into<ClashAPIError>,
    {
        let mapped = response.map(Into::into).map_err(Into::into);
        self.inner.rules.lock().unwrap().push(ResponseRule {
            method,
            path,
            response: mapped,
            always: true,
        });
        self
    }

    /// 追加一条成功响应规则（[`push_response`] 的便捷形式）。
    pub fn push_ok(
        &mut self,
        method: Option<&'static str>,
        path: Option<&'static str>,
        response: impl Into<ClashResponse>,
    ) -> &mut Self {
        self.inner.rules.lock().unwrap().push(ResponseRule {
            method,
            path,
            response: Ok(response.into()),
            always: false,
        });
        self
    }

    /// 追加一条失败响应规则（[`push_response`] 的便捷形式）：匹配的请求返回该错误。
    pub fn push_err(
        &mut self,
        method: Option<&'static str>,
        path: Option<&'static str>,
        error: impl Into<ClashAPIError>,
    ) -> &mut Self {
        self.push_response::<ClashResponse, _>(method, path, Err(error.into()))
    }

    /// 把已有的全部一次性规则改为一直生效（之后匹配到的请求都能得到响应）。
    ///
    /// 调用方会多次执行同一条流程时用它，避免第二次执行时规则已被消耗而得到 `404`。
    pub fn keep_rules_forever(&self) {
        let mut rules = self.inner.rules.lock().unwrap();
        for rule in rules.iter_mut() {
            rule.always = true;
        }
    }

    /// 在规则列表最前面加入一条成功响应规则（[`push_ok`] 的形式，优先于已有规则匹配）。
    ///
    /// 已有的规则被设为一直生效、而又需要让某个接口改用新的响应时使用。
    pub fn prepend_ok(
        &mut self,
        method: Option<&'static str>,
        path: Option<&'static str>,
        response: impl Into<ClashResponse>,
    ) -> &mut Self {
        self.inner.rules.lock().unwrap().insert(
            0,
            ResponseRule {
                method,
                path,
                response: Ok(response.into()),
                always: true,
            },
        );
        self
    }

    /// 已记录的请求快照。
    pub fn requests(&self) -> Vec<ClashRequest> {
        self.inner.requests.lock().unwrap().clone()
    }

    /// 清空已记录的请求（对应 Swift `resetHistory`）。
    pub fn reset(&self) {
        self.inner.requests.lock().unwrap().clear();
    }
}

impl ClashTransport for RecordingTransport {
    fn send(
        &self,
        _endpoint: &ClashEndpoint,
        _secret: &str,
        request: &ClashRequest,
    ) -> Result<ClashResponse, ClashAPIError> {
        self.inner.requests.lock().unwrap().push(request.clone());
        let mut rules = self.inner.rules.lock().unwrap();
        let position = rules.iter().position(|rule| {
            rule.method.is_none_or(|m| m == request.method)
                && rule.path.is_none_or(|p| p == request.path)
        });
        let Some(position) = position else {
            return Ok(empty_response(404));
        };
        // 每条规则只响应一次；一次性规则在匹配后即被消耗。
        let rule = if rules[position].always {
            rules[position].clone()
        } else {
            rules.remove(position)
        };
        rule.response
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 message assembly (shared by the loopback and named-pipe transports)
// HTTP/1.1 编解码只依赖 `impl Read`，是可移植逻辑，不放进 `cfg(windows)`。
// ---------------------------------------------------------------------------

/// 按 [`ClashRequest`] 生成 HTTP/1.1 请求报文。`Connection: close` 让客户端读到 EOF 即可
/// 结束，不必做连接复用。
///
/// 供没有 HTTP 栈的传输层使用：Windows 上的 [`NamedPipeTransport`]。
#[cfg(any(windows, test))]
pub(crate) fn build_http_request(
    secret: &str,
    request: &ClashRequest,
    host_header: &str,
    user_agent: &str,
) -> Vec<u8> {
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: application/json\r\nConnection: close\r\n",
        request.method,
        request.request_target(),
        host_header,
        user_agent
    );
    if !secret.is_empty() {
        head.push_str(&format!("Authorization: Bearer {secret}\r\n"));
    }
    match request.body.as_deref() {
        Some(body) => {
            head.push_str("Content-Type: application/json\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        None => {
            if matches!(request.method, "PUT" | "POST" | "PATCH") {
                head.push_str("Content-Length: 0\r\n");
            }
        }
    }
    head.push_str("\r\n");
    let mut message = head.into_bytes();
    if let Some(body) = request.body.as_deref() {
        message.extend_from_slice(body);
    }
    message
}

/// 从流中读取一份完整 HTTP 响应。
///
/// 依次处理 `100 Continue`、chunked 传输编码、`Content-Length` 与读到 EOF 四种情况。
///
/// 响应体受 [`MAX_BODY_BYTES`] 限制。响应头的 [`MAX_HEADER_BYTES`] 上限与 Swift 版一致，
/// 只在分隔符始终不出现时生效：`read_until` 先查找分隔符、后检查大小，所以一次到达的
/// 超长响应头（包含结束空行）会被接受。这是 Swift 版原有的行为，照原样移植。
///
/// 供 [`NamedPipeTransport`] 使用。
#[cfg(any(windows, test))]
pub(crate) fn read_http_response(reader: &mut impl Read) -> Result<ClashResponse, ClashAPIError> {
    let mut buffered = Buffered::new(reader);
    loop {
        let header_bytes = buffered.read_until(b"\r\n\r\n", MAX_HEADER_BYTES)?;
        let header = String::from_utf8_lossy(&header_bytes).to_string();
        let mut lines = header.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status_code = parse_status_code(status_line)?;
        if status_code == 100 {
            continue;
        }
        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        for line in lines {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim().to_lowercase();
            let value = value.trim();
            headers
                .entry(key)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(value);
                })
                .or_insert_with(|| value.to_string());
        }
        if status_code == 204 || status_code == 304 || (100..200).contains(&status_code) {
            return Ok(ClashResponse {
                status_code,
                body: Vec::new(),
            });
        }
        if headers
            .get("transfer-encoding")
            .is_some_and(|te| te.to_lowercase().contains("chunked"))
        {
            let body = read_chunked_from(&mut buffered)?;
            return Ok(ClashResponse {
                status_code,
                body,
            });
        }
        if let Some(length) = headers
            .get("content-length")
            .and_then(|v| v.trim().parse::<usize>().ok())
        {
            if length > MAX_BODY_BYTES {
                return Err(ClashAPIError::DecodingError(format!(
                    "HTTP 响应体大小非法: {length}"
                )));
            }
            let body = buffered.read_exact(length)?;
            return Ok(ClashResponse { status_code, body });
        }
        let body = buffered.read_to_end(MAX_BODY_BYTES)?;
        return Ok(ClashResponse {
            status_code,
            body,
        });
    }
}

/// 解析状态行 `HTTP/1.1 200 OK`，取出状态码。
///
/// 对应 Swift 的 `statusLine.split(separator: " ", maxSplits: 2)` 再取 `parts[1]`：
/// `maxSplits: 2` 表示最多切成三段（版本、状态码、原因短语），所以这里是 `splitn(3, ..)`。
#[cfg(any(windows, test))]
fn parse_status_code(status_line: &str) -> Result<u16, ClashAPIError> {
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next();
    parts
        .next()
        .and_then(|code| code.trim().parse::<u16>().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| ClashAPIError::DecodingError(format!("无效 HTTP 状态行: {status_line}")))
}

#[cfg(any(windows, test))]
struct Buffered<'a> {
    reader: &'a mut dyn Read,
    buffer: Vec<u8>,
    cursor: usize,
}

#[cfg(any(windows, test))]
impl<'a> Buffered<'a> {
    fn new(reader: &'a mut dyn Read) -> Self {
        Self {
            reader,
            buffer: Vec::new(),
            cursor: 0,
    }
    }

    /// 读入更多数据；返回本次读到的字节数，`0` 表示对端已关闭。
    fn fill(&mut self) -> Result<usize, ClashAPIError> {
        let mut chunk = [0u8; 16 * 1024];
        let n = self.reader.read(&mut chunk).map_err(|error| transport_error(&error))?;
        if n > 0 {
            if self.cursor > 0 && self.cursor == self.buffer.len() {
                self.buffer.clear();
                self.cursor = 0;
            }
            self.buffer.extend_from_slice(&chunk[..n]);
        }
        Ok(n)
    }

    fn pending(&self) -> &[u8] {
        &self.buffer[self.cursor..]
    }

    fn read_until(&mut self, delimiter: &[u8], max_bytes: usize) -> Result<Vec<u8>, ClashAPIError> {
        loop {
            if let Some(at) = find(self.pending(), delimiter) {
                let end = self.cursor + at;
                let out = self.buffer[self.cursor..end].to_vec();
                self.cursor = end + delimiter.len();
                return Ok(out);
            }
            if self.pending().len() > max_bytes {
                return Err(ClashAPIError::DecodingError(String::from(
                    "HTTP 响应头超出最大限制",
                )));
            }
            if self.fill()? == 0 {
                return Err(ClashAPIError::NetworkError(String::from(
                    "HTTP 响应提前结束",
                )));
            }
        }
    }

    fn read_exact(&mut self, count: usize) -> Result<Vec<u8>, ClashAPIError> {
        while self.pending().len() < count {
            if self.fill()? == 0 {
                return Err(ClashAPIError::NetworkError(String::from(
                    "HTTP 响应体不完整",
                )));
            }
        }
        let out = self.buffer[self.cursor..self.cursor + count].to_vec();
        self.cursor += count;
        Ok(out)
    }

    fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, ClashAPIError> {
        loop {
            if self.pending().len() > max_bytes {
                return Err(ClashAPIError::DecodingError(String::from(
                    "HTTP 响应体超出最大限制",
                )));
            }
            if self.fill()? == 0 {
                return Ok(self.pending().to_vec());
            }
        }
    }
}

#[cfg(any(windows, test))]
fn read_chunked_from(reader: &mut Buffered<'_>) -> Result<Vec<u8>, ClashAPIError> {
    let mut body = Vec::new();
    loop {
        let size_line = reader.read_until(b"\r\n", 4096)?;
        let size_text = String::from_utf8_lossy(&size_line).to_string();
        let hex = size_text
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size = parse_chunk_size(hex)?;
        if size == 0 {
            // 跳到 chunked 的 trailer 之后的空行。
            while !reader.read_until(b"\r\n", 4096)?.is_empty() {}
            return Ok(body);
        }
        if body.len() + size > MAX_BODY_BYTES {
            return Err(ClashAPIError::DecodingError(String::from(
                "chunked 响应体超出最大限制",
            )));
        }
        body.extend_from_slice(&reader.read_exact(size)?);
        if reader.read_exact(2)? != b"\r\n" {
            return Err(ClashAPIError::DecodingError(String::from(
                "chunked 数据块缺少 CRLF 结尾",
            )));
        }
    }
}

fn parse_chunk_size(hex: &str) -> Result<usize, ClashAPIError> {
    if hex.is_empty() {
        return Err(ClashAPIError::DecodingError(String::from(
            "无效 chunked 长度行",
        )));
    }
    usize::from_str_radix(hex, 16)
        .map_err(|_| ClashAPIError::DecodingError(format!("无法解析 chunked 长度: {hex}")))
}

/// 返回 `needle` 在 `haystack` 中首次出现的下标。
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// 解码完整的 chunked 传输编码体（对应 Swift `ClashAPIClient.decodeChunkedBody`）。
pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, ClashAPIError> {
    let mut cursor = 0;
    let mut output = Vec::new();
    while cursor < raw.len() {
        let line_end = find(&raw[cursor..], b"\r\n").ok_or(ClashAPIError::DecodingError(String::from(
            "chunked 数据缺少行结束符",
        )))? + cursor;
        let size_line = &raw[cursor..line_end];
        let text = std::str::from_utf8(size_line)
            .map_err(|_| ClashAPIError::DecodingError(String::from("无效 chunked 长度行")))?;
        let hex = text.split(';').next().unwrap_or_default().trim();
        let size = parse_chunk_size(hex)?;
        cursor = line_end + 2;
        if size == 0 {
            return Ok(output);
        }
        if cursor + size + 2 > raw.len() {
            return Err(ClashAPIError::DecodingError(String::from(
                "chunked 数据块被截断",
            )));
        }
        output.extend_from_slice(&raw[cursor..cursor + size]);
        cursor += size;
        if &raw[cursor..cursor + 2] != b"\r\n" {
            return Err(ClashAPIError::DecodingError(String::from(
                "chunked 块尾缺少 CRLF",
            )));
        }
        cursor += 2;
    }
    Err(ClashAPIError::DecodingError(String::from(
        "chunked 数据缺少终止块 0",
    )))
}

// ---------------------------------------------------------------------------
// Loopback HTTP transport (ureq, no system proxy)
// ---------------------------------------------------------------------------

/// 回环 HTTP(S) 传输层。
///
/// 设置连接与读写超时。本 crate 未启用 `ureq` 的 `proxy-from-env` 与 `tls` 特性：
/// 前者保证 `HTTP_PROXY` 等环境变量不会被读取，回环控制口不会被系统代理劫持；
/// 后者意味着 `https` 端点会以「不支持的协议」连接错误失败。
pub struct HttpTransport;

impl ClashTransport for HttpTransport {
    fn send(
        &self,
        endpoint: &ClashEndpoint,
        secret: &str,
        request: &ClashRequest,
    ) -> Result<ClashResponse, ClashAPIError> {
        let ClashEndpoint::Http { url } = endpoint else {
            return Err(unix_socket_unsupported_error());
        };
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(request.timeout)
            .timeout(request.timeout)
            .build();
        let base = url.trim_end_matches('/');
        let target = request.request_target();
        let mut outgoing = agent
            .request(request.method, &format!("{base}{target}"))
            .set("Accept", "application/json");
        if !secret.is_empty() {
            outgoing = outgoing.set("Authorization", &format!("Bearer {secret}"));
        }
        if request.body.is_some() {
            outgoing = outgoing.set("Content-Type", "application/json");
        }
        // ureq 把 4xx/5xx 作为 `Err(Status)` 返回；这里还原为「状态码 + 响应体」，
        // 与命名管道传输层保持同一约定。
        let response = match request.body.as_deref() {
            Some(body) => outgoing.send_bytes(body),
            None => outgoing.call(),
        };
        let (status_code, reader) = match response {
            Ok(response) => (response.status(), response.into_reader()),
            Err(ureq::Error::Status(status, response)) => (status, response.into_reader()),
            Err(ureq::Error::Transport(transport)) => {
                return Err(map_ureq_transport(&transport, secret));
            }
        };
        let body = read_limited(reader, secret)?;
        Ok(ClashResponse { status_code, body })
    }
}

/// 把 `ureq::Transport` 映射为 `ClashAPIError`：I/O 错误或超时映射为
/// [`ClashAPIError::Timeout`] 或 [`ClashAPIError::NetworkError`]，其余保留脱敏后的描述。
fn map_ureq_transport(transport: &ureq::Transport, secret: &str) -> ClashAPIError {
    let timed_out = matches!(
        transport.kind(),
        ureq::ErrorKind::Io | ureq::ErrorKind::ConnectionFailed
    ) && transport
        .message()
        .is_some_and(|message| message.contains("timed out"));
    if timed_out {
        return ClashAPIError::Timeout;
    }
    ClashAPIError::NetworkError(redact(&transport.to_string(), secret))
}

/// 读取响应体，超过 [`MAX_BODY_BYTES`] 时报错。
fn read_limited(mut reader: impl Read, secret: &str) -> Result<Vec<u8>, ClashAPIError> {
    let mut body = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let n = reader
            .read(&mut buffer)
            .map_err(|error| transport_error_with_secret(&error, secret))?;
        if n == 0 {
            return Ok(body);
        }
        body.extend_from_slice(&buffer[..n]);
        if body.len() > MAX_BODY_BYTES {
            return Err(ClashAPIError::DecodingError(String::from(
                "HTTP 响应体超出最大限制",
            )));
        }
    }
}

/// 对任意 [`ClashAPIError`] 脱敏：其文本字段中出现的 Secret 被替换为 `[REDACTED]`。
fn redact_error(error: ClashAPIError, secret: &str) -> ClashAPIError {
    match error {
        ClashAPIError::InvalidEndpoint(raw) => ClashAPIError::InvalidEndpoint(redact(&raw, secret)),
        ClashAPIError::NonLoopbackRejected(host) => ClashAPIError::NonLoopbackRejected(redact(&host, secret)),
        ClashAPIError::HttpError { status_code, body } => ClashAPIError::HttpError {
            status_code,
            body: redact(&body, secret),
        },
        ClashAPIError::NetworkError(message) => ClashAPIError::NetworkError(redact(&message, secret)),
        ClashAPIError::DecodingError(message) => ClashAPIError::DecodingError(redact(&message, secret)),
        ClashAPIError::Timeout => ClashAPIError::Timeout,
    }
}

/// [`transport_error`] 的带 Secret 版本：非超时错误先脱敏再返回。
fn transport_error_with_secret(error: &std::io::Error, secret: &str) -> ClashAPIError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => ClashAPIError::Timeout,
        _ => ClashAPIError::NetworkError(redact(&error.to_string(), secret)),
    }
}

// ---------------------------------------------------------------------------
// Windows named-pipe transport
// ---------------------------------------------------------------------------

/// Windows 命名管道传输层（仅 `cfg(windows)`）。
///
/// mihomo 在 Windows 上可通过 `external-controller-pipe` 把外部控制器暴露为命名管道，
/// 管道里传输的内容仍是 HTTP/1.1。Clash Verge Rev 的 Service 模式与 Sidecar 模式都使用它，
/// 管道名由 [`crate::clash::config_discovery`] 按当前用户推导。
///
/// # 端点约定
/// 传输层按端点 URL 的主机名选择管道：主机名是 `localhost`、`127.0.0.1` 或 `::1` 时使用
/// [`NamedPipeTransport::new`] 传入的管道；其他主机名不会出现在这里，因为
/// [`ClashEndpoint::parse`] 只放行回环主机。这样 [`ClashEndpoint`] 无需新增变体，
/// 调用方使用 `http://127.0.0.1:9097` 一类的回环 URL 即可走命名管道。
///
/// # 超时
/// `interprocess` 的命名管道不支持读写超时，因此 `request.timeout` 只约束建立连接；
/// 请求发出后会一直阻塞到 mihomo 返回或关闭管道。调用方如需防御无响应的内核，
/// 应在独立线程上调用并自行处理超时。
#[cfg(windows)]
pub struct NamedPipeTransport {
    pipe: String,
}

#[cfg(windows)]
impl NamedPipeTransport {
    /// `pipe` 为完整的管道名，例如 `\\.\pipe\verge-mihomo-production-<owner_key>`。
    pub fn new(pipe: impl Into<String>) -> Self {
        Self { pipe: pipe.into() }
    }

    /// 当前使用的管道名。
    pub fn pipe(&self) -> &str {
        &self.pipe
    }
}

#[cfg(windows)]
impl ClashTransport for NamedPipeTransport {
    fn send(
        &self,
        endpoint: &ClashEndpoint,
        secret: &str,
        request: &ClashRequest,
    ) -> Result<ClashResponse, ClashAPIError> {
        use interprocess::local_socket::{GenericNamespaced, ToNsName};

        if !matches!(endpoint, ClashEndpoint::Http { .. }) {
            return Err(unix_socket_unsupported_error());
        }
        let host_header = host_of(endpoint).unwrap_or("localhost");
        let message = build_http_request(secret, request, &host_header, "RouteFence");
        let name = self
            .pipe
            .as_str()
            .to_ns_name::<GenericNamespaced>()
            .map_err(|error| transport_error(&error))?;
        // 连接等待上限取请求超时；已存在的管道会立即连上。
        let mut stream = interprocess::local_socket::ConnectOptions::new()
            .name(name)
            .wait_mode(interprocess::ConnectWaitMode::Timeout(request.timeout))
            .connect_sync()
            .map_err(|error| transport_error(&error))?;
        use std::io::Write;
        stream
            .write_all(&message)
            .map_err(|error| transport_error(&error))?;
        stream.flush().map_err(|error| transport_error(&error))?;
        read_http_response(&mut stream)
    }
}

/// 取端点 URL 的主机名，用于 HTTP `Host` 请求头。
///
/// 端点已通过 [`ClashEndpoint::parse`] 校验，主机名只会是 `127.0.0.1`、`localhost` 或
/// `[::1]`（去掉方括号后为 `::1`）。带方括号的 IPv6 字面量须按字面量处理，不能按 `:` 切分。
#[cfg(windows)]
fn host_of(endpoint: &ClashEndpoint) -> Option<&str> {
    let ClashEndpoint::Http { url } = endpoint else {
        return None;
    };
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    if let Some(bracketed) = host_port.strip_prefix('[') {
        return bracketed.split_once(']').map(|(host, _)| host);
    }
    match host_port.rsplit_once(':') {
        Some((host, _)) if host.contains(':') => None,
        Some((host, _)) => Some(host),
        None => Some(host_port),
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// mihomo 外部控制器客户端（对应 Swift `ClashAPIClient`）。
///
/// # 安全边界
/// - 构造时重新调用 [`ClashEndpoint::parse`]，调用方无法绕过校验传入非回环地址。
/// - Secret 只出现在 `Authorization` 请求头中，不出现在 `Debug` 输出与错误消息里。
#[derive(Clone)]
pub struct ClashAPIClient {
    pub endpoint: ClashEndpoint,
    secret: String,
    pub timeout_interval: Duration,
    transport: std::sync::Arc<dyn ClashTransport>,
}

impl std::fmt::Debug for ClashAPIClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ClashAPIClient(endpoint: {}, auth: {})",
            self.endpoint.raw_string(),
            if self.secret.is_empty() { "none" } else { "bearer" }
        )
    }
}

impl ClashAPIClient {
    /// 默认超时（对应 Swift `timeoutInterval: TimeInterval = 5.0`）。
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

    /// 超时下限：短于 0.5 秒的取值一律提升到 0.5 秒（对应 Swift `max(0.5, timeoutInterval)`）。
    pub const MIN_TIMEOUT: Duration = Duration::from_millis(500);

    /// 用回环 HTTP 传输层构造。
    pub fn new(
        endpoint: &ClashEndpoint,
        secret: &str,
        timeout: Duration,
    ) -> Result<Self, ClashAPIError> {
        Self::with_transport(endpoint, secret, timeout, std::sync::Arc::new(HttpTransport))
    }

    /// 用自定义传输层构造（测试注入 mock，或 Windows 上使用命名管道）。
    pub fn with_transport(
        endpoint: &ClashEndpoint,
        secret: &str,
        timeout: Duration,
        transport: std::sync::Arc<dyn ClashTransport>,
    ) -> Result<Self, ClashAPIError> {
        // 重新校验，防止调用方绕过 ClashEndpoint::parse 构造非回环端点。
        let validated = ClashEndpoint::parse(&endpoint.raw_string())?;
        Ok(Self {
            endpoint: validated,
            secret: secret.to_string(),
            timeout_interval: timeout.max(Self::MIN_TIMEOUT),
            transport,
        })
    }

    /// 解析地址字符串并构造（对应 Swift `init(urlString:secret:timeoutInterval:)`）。
    pub fn from_url(url: &str, secret: &str, timeout: Duration) -> Result<Self, ClashAPIError> {
        let endpoint = ClashEndpoint::parse(url)?;
        Self::new(&endpoint, secret, timeout)
    }

    /// 是否配置了 API Secret。
    pub fn has_secret(&self) -> bool {
        !self.secret.is_empty()
    }

    fn send(
        &self,
        method: &'static str,
        path: &str,
        query: Vec<(&str, String)>,
        body: Option<Vec<u8>>,
        timeout_override: Option<Duration>,
    ) -> Result<Vec<u8>, ClashAPIError> {
        if matches!(self.endpoint, ClashEndpoint::UnixSocket { .. }) {
            return Err(unix_socket_unsupported_error());
        }
        let query = query
            .iter()
            .map(|(key, value)| {
                format!(
                    "{}={}",
                    encode_path_segment(key),
                    encode_path_segment(value)
                )
            })
            .collect::<Vec<_>>()
            .join("&");
        let request = ClashRequest {
            method,
            path: path.to_string(),
            query,
            body,
            timeout: timeout_override.unwrap_or(self.timeout_interval),
        };
        // 统一脱敏：无论错误由传输层直接返回，还是由响应状态码生成，Secret 都不会泄漏。
        let response = self
            .transport
            .send(&self.endpoint, &self.secret, &request)
            .map_err(|error| redact_error(error, &self.secret))?;
        if !(200..300).contains(&response.status_code) {
            let prefix: Vec<u8> = response.body.iter().take(512).copied().collect();
            let body_text = String::from_utf8_lossy(&prefix).trim().to_string();
            return Err(ClashAPIError::HttpError {
                status_code: response.status_code,
                body: redact(&body_text, &self.secret),
            });
        }
        Ok(response.body)
    }

    fn decode<T: serde::de::DeserializeOwned>(&self, data: &[u8]) -> Result<T, ClashAPIError> {
        serde_json::from_slice(data)
            .map_err(|error| ClashAPIError::DecodingError(redact(&error.to_string(), &self.secret)))
    }
}

// 读取接口（对应 Swift `ClashAPIControlling` 的各个 `get` 方法）。
impl ClashAPIClient {
    /// `GET /configs`
    pub fn get_config(&self) -> Result<ClashConfig, ClashAPIError> {
        self.decode(&self.send("GET", "/configs", Vec::new(), None, None)?)
    }

    /// `GET /rules`
    pub fn get_rules(&self) -> Result<ClashRulesResponse, ClashAPIError> {
        self.decode(&self.send("GET", "/rules", Vec::new(), None, None)?)
    }

    /// `GET /providers/rules`
    pub fn get_rule_providers(&self) -> Result<ClashRuleProvidersResponse, ClashAPIError> {
        self.decode(&self.send("GET", "/providers/rules", Vec::new(), None, None)?)
    }

    /// `PUT /providers/rules/<name>`：刷新规则集 provider。
    pub fn update_rule_provider(&self, name: &str) -> Result<(), ClashAPIError> {
        let path = format!("/providers/rules/{}", encode_path_segment(name));
        let timeout = self.timeout_interval.max(Duration::from_secs(10));
        self.send("PUT", &path, Vec::new(), None, Some(timeout))?;
        Ok(())
    }

    /// `GET /proxies`
    pub fn get_proxies(&self) -> Result<ClashProxiesResponse, ClashAPIError> {
        self.decode(&self.send("GET", "/proxies", Vec::new(), None, None)?)
    }

    /// `GET /providers/proxies`
    pub fn get_proxy_providers(&self) -> Result<ClashProxyProvidersResponse, ClashAPIError> {
        self.decode(&self.send("GET", "/providers/proxies", Vec::new(), None, None)?)
    }

    /// `GET /proxies/<name>/delay`，返回延迟毫秒数。
    ///
    /// `timeout_ms` 小于 500 时按 500 处理；请求超时为「测速超时 + 2 秒」与默认超时的较大者。
    pub fn measure_proxy_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: i64,
    ) -> Result<i64, ClashAPIError> {
        let clamped_ms = timeout_ms.max(500);
        let path = format!("/proxies/{}/delay", encode_path_segment(name));
        let query = vec![
            ("timeout", clamped_ms.to_string()),
            ("url", test_url.to_string()),
        ];
        let timeout = self
            .timeout_interval
            .max(Duration::from_millis(clamped_ms as u64) + Duration::from_secs(2));
        let data = self.send("GET", &path, query, None, Some(timeout))?;
        let response: ClashDelayResponse = self.decode(&data)?;
        match response.delay {
            Some(delay) => Ok(delay),
            None => Err(ClashAPIError::NetworkError(redact(
                response.message.as_deref().unwrap_or("测速未返回延迟"),
                &self.secret,
            ))),
        }
    }

    /// `GET /connections`
    pub fn get_connections(&self) -> Result<ClashConnectionsSnapshot, ClashAPIError> {
        self.decode(&self.send("GET", "/connections", Vec::new(), None, None)?)
    }

    /// `DELETE /connections/<id>`
    pub fn close_connection(&self, id: &str) -> Result<(), ClashAPIError> {
        let path = format!("/connections/{}", encode_path_segment(id));
        self.send("DELETE", &path, Vec::new(), None, None)?;
        Ok(())
    }

    /// `DELETE /connections`
    pub fn close_all_connections(&self) -> Result<(), ClashAPIError> {
        self.send("DELETE", "/connections", Vec::new(), None, None)?;
        Ok(())
    }
}

// 写入接口。
impl ClashAPIClient {
    fn put_configs(&self, body: serde_json::Value, force: bool) -> Result<(), ClashAPIError> {
        let query = vec![("force", if force { "true" } else { "false" }.to_string())];
        let encoded = serde_json::to_vec(&body)
            .map_err(|error| ClashAPIError::DecodingError(error.to_string()))?;
        let timeout = self.timeout_interval.max(Duration::from_secs(10));
        self.send("PUT", "/configs", query, Some(encoded), Some(timeout))?;
        Ok(())
    }

    /// `PUT /configs?force=<force>`，请求体为 `{"path": <path>}`。
    pub fn reload_config_with_path(&self, path: &str, force: bool) -> Result<(), ClashAPIError> {
        self.put_configs(serde_json::json!({ "path": path }), force)
    }

    /// `PUT /configs?force=<force>`，请求体为 `{"payload": <yaml>}`。
    pub fn reload_config_with_payload(&self, payload: &str, force: bool) -> Result<(), ClashAPIError> {
        self.put_configs(serde_json::json!({ "payload": payload }), force)
    }

    /// `PATCH /configs`
    pub fn patch_config(&self, body: &serde_json::Value) -> Result<(), ClashAPIError> {
        let encoded = serde_json::to_vec(body)
            .map_err(|error| ClashAPIError::DecodingError(error.to_string()))?;
        self.send("PATCH", "/configs", Vec::new(), Some(encoded), None)?;
        Ok(())
    }
}

/// 对路径段与查询参数值做 RFC 3986 百分号编码，只保留非保留字符
/// `A-Z a-z 0-9 - . _ ~`（对应 Swift `encodePathSegment`）。
pub fn encode_path_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn request(method: &'static str, path: &str, query: &str, body: Option<Vec<u8>>) -> ClashRequest {
        ClashRequest {
            method,
            path: path.to_string(),
            query: query.to_string(),
            body,
            timeout: Duration::from_secs(1),
        }
    }

    fn read(response: &[u8]) -> Result<ClashResponse, ClashAPIError> {
        read_http_response(&mut std::io::Cursor::new(response.to_vec()))
    }

    #[test]
    fn builds_request_line_headers_and_body() {
        let message = build_http_request(
            "s3cret",
            &request("PUT", "/configs", "force=false", Some(br#"{"payload":"xy"}"#.to_vec())),
            "127.0.0.1:9097",
            "RouteFence",
        );
        let text = String::from_utf8(message).expect("utf8");
        let mut lines = text.split("\r\n");
        assert_eq!(lines.next(), Some("PUT /configs?force=false HTTP/1.1"));
        let headers: Vec<&str> = lines.take_while(|l| !l.is_empty()).collect();
        assert!(headers.contains(&"Host: 127.0.0.1:9097"));
        assert!(headers.contains(&"Authorization: Bearer s3cret"));
        assert!(headers.contains(&"Content-Type: application/json"));
        // `{"payload":"xy"}` 是 16 字节。
        assert!(headers.contains(&"Content-Length: 16"));
        assert!(headers.contains(&"Connection: close"));
        assert!(text.ends_with("\r\n\r\n{\"payload\":\"xy\"}"));
    }

    #[test]
    fn request_omits_authorization_without_secret_and_sets_length_for_empty_bodies() {
        // 第一个参数是 Secret：传空字符串时不发送 Authorization。
        let no_secret = build_http_request("", &request("GET", "/rules", "", None), "localhost", "RouteFence");
        let no_secret = String::from_utf8(no_secret).expect("utf8");
        assert!(!no_secret.contains("Authorization"));
        assert!(!no_secret.contains("Content-Length"));

        // PUT / POST / PATCH 即使没有请求体也带 Content-Length: 0（与 Swift 版一致）；DELETE 不带。
        let empty_put = build_http_request("", &request("PUT", "/providers/rules/a", "", None), "localhost", "RouteFence");
        let empty_put = String::from_utf8(empty_put).expect("utf8");
        assert!(empty_put.contains("Content-Length: 0\r\n"));
        let delete = build_http_request("", &request("DELETE", "/connections", "", None), "localhost", "RouteFence");
        let delete = String::from_utf8(delete).expect("utf8");
        assert!(delete.starts_with("DELETE /connections HTTP/1.1\r\n"));
        assert!(!delete.contains("Content-Length"));
    }

    #[test]
    fn reads_content_length_response() {
        // `{"mode":"rule"}` 是 15 字节；读取在 Content-Length 处停止，其后的数据不属于响应体。
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"mode\":\"rule\"}extra";
        let parsed = read(response).expect("response");
        assert_eq!(parsed.status_code, 200);
        assert_eq!(parsed.body, b"{\"mode\":\"rule\"}");
    }

    #[test]
    fn reads_chunked_response_with_extensions_and_trailers() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{\"mode\":\r\n7;foo=bar\r\n\"rule\"}\r\n0\r\nX-Trailer: 1\r\n\r\n";
        let parsed = read(response).expect("response");
        assert_eq!(parsed.status_code, 200);
        assert_eq!(parsed.body, b"{\"mode\":\"rule\"}");
    }

    #[test]
    fn skips_informational_responses() {
        let response = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        let parsed = read(response).expect("response");
        assert_eq!(parsed.status_code, 204);
        assert!(parsed.body.is_empty());
    }

    #[test]
    fn reads_response_without_length_until_eof() {
        let response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody-until-eof";
        let parsed = read(response).expect("response");
        assert_eq!(parsed.status_code, 200);
        assert_eq!(parsed.body, b"body-until-eof");
    }

    #[test]
    fn rejects_malformed_and_truncated_responses() {
        // 缺少状态行。
        assert!(read(b"\r\n\r\n").is_err());
        // 状态码非法。
        assert!(read(b"HTTP/1.1 not-a-status\r\n\r\n").is_err());
        // 响应头没有结束。
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n").is_err());
        // 响应体比 Content-Length 短。
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort").is_err());
        // chunked 长度行非法。
        assert!(read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nx\r\n0\r\n\r\n").is_err());
        // chunked 数据块缺少结尾的 CRLF。
        assert!(read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX0\r\n\r\n").is_err());
    }

    #[test]
    fn enforces_header_and_body_size_limits() {
        // 响应头上限只在分隔符始终不出现时生效（与 Swift 版一致）：先查找分隔符，后检查大小。
        let unterminated = format!("HTTP/1.1 200 OK\r\nX-Long: {}", "a".repeat(MAX_HEADER_BYTES + 1));
        assert!(read(unterminated.as_bytes()).is_err());
        // 包含结束空行的超长响应头会被接受，这是 Swift 版原有的行为。
        let terminated = format!("HTTP/1.1 200 OK\r\nX-Long: {}\r\n\r\n", "a".repeat(MAX_HEADER_BYTES + 1));
        assert_eq!(read(terminated.as_bytes()).map(|r| r.status_code), Ok(200));

        let declared_too_large = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert!(read(declared_too_large.as_bytes()).is_err());
    }

    #[test]
    fn chunk_size_parsing_accepts_hex_and_rejects_invalid() {
        assert_eq!(parse_chunk_size("1A").ok(), Some(26));
        assert_eq!(parse_chunk_size("0").ok(), Some(0));
        assert!(parse_chunk_size("").is_err());
        assert!(parse_chunk_size("xyz").is_err());
    }

    #[test]
    fn io_timeouts_map_to_timeout_error() {
        let timeout = std::io::Error::new(std::io::ErrorKind::WouldBlock, "timed out");
        assert!(matches!(transport_error(&timeout), ClashAPIError::Timeout));
        let other = std::io::Error::other("pipe closed");
        assert!(matches!(transport_error(&other), ClashAPIError::NetworkError(_)));
    }

    /// 分多次读取的读取器：每次只交出一小段数据，验证解析不依赖一次读完整。
    struct Trickle<'a>(&'a [u8]);

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            let n = buf.len().min(3).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn parses_responses_arriving_in_small_pieces() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut trickle = Trickle(response);
        let parsed = read_http_response(&mut trickle).expect("response");
        assert_eq!(parsed.body, b"hello world");
    }
}
