//! 守护进程命名管道 IPC 客户端（类型化）。
//!
//! 移植自 `Sources/RouteGuardCore/Guardian/GuardianIPCClient.swift`，但传输层改用 rf-proto 的
//! **长度前缀 JSON 帧**（Windows 守护 `rf-proto::pipe_win` 的线上格式），而不是 macOS 版的
//! NDJSON over Unix Socket。超时沿用 Swift 的 10 秒；帧上限 1 MiB 由 `rf_proto::frame` 保证。
//!
//! 由于 `rf-proto` 依赖 `rf-core`（反向依赖会成环），本模块放在界面集成层：它同时依赖
//! `rf-proto`（协议类型）与 `rf-core`（版本常量）。传输层抽象为 [`GuardianExchange`]，可在
//! macOS 上用内存实现测试帧编解码、请求/响应匹配、超时与错误路径；Windows 上由
//! [`WindowsPipeExchange`] 调用 `rf_proto::pipe_client_win::round_trip`。

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rf_proto::frame::{encode_request, FrameDecoder};
#[cfg(windows)]
use rf_proto::frame::{decode_request, encode_response};
use rf_proto::{GuardianConfig, GuardianIPCCommand, GuardianIPCRequest, GuardianIPCResponse, GuardianStatus};

/// 与 Swift `GuardianIPCClient.defaultIOTimeoutSeconds` 一致的单次 IPC 超时。
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// 一次 IPC 交换的错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardianIpcError {
    /// 通信超时。
    Timeout,
    /// 传输层错误（连接失败、管道不存在、对端拒绝等）。
    Transport(String),
    /// 响应帧或 JSON 非法。
    InvalidResponse(String),
    /// 响应的 `requestID` 与请求不一致。
    RequestIdMismatch { expected: String, actual: String },
    /// 守护进程返回 `ok=false`。
    DaemonError(String),
    /// 守护进程二进制版本与应用预期不一致。
    VersionMismatch { expected: String, actual: String },
}

impl std::fmt::Display for GuardianIpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GuardianIpcError::Timeout => f.write_str("守护进程 IPC 通信超时"),
            GuardianIpcError::Transport(detail) => write!(f, "守护进程 IPC 传输失败：{detail}"),
            GuardianIpcError::InvalidResponse(detail) => write!(f, "守护进程返回无效响应：{detail}"),
            GuardianIpcError::RequestIdMismatch { expected, actual } => {
                write!(f, "守护进程响应 requestID 不匹配（期望 {expected}，实际 {actual}）")
            }
            GuardianIpcError::DaemonError(detail) => write!(f, "守护进程执行失败：{detail}"),
            GuardianIpcError::VersionMismatch { expected, actual } => {
                write!(f, "守护进程二进制版本不匹配（期望 {expected}，实际 {actual}）")
            }
        }
    }
}

impl std::error::Error for GuardianIpcError {}

/// 可注入的 IPC 传输层：发送一帧请求字节，返回从管道读到的原始响应字节流（可能不足一帧）。
pub trait GuardianExchange: Send + Sync {
    fn exchange(&self, request_frame: &[u8], timeout: Duration) -> Result<Vec<u8>, GuardianIpcError>;
}

/// 类型化守护 IPC 客户端。
pub struct GuardianIpcClient<E: GuardianExchange> {
    exchange: E,
    timeout: Duration,
    /// 期望的守护二进制版本（`None` 表示不校验）。
    expected_binary_version: Option<String>,
}

impl<E: GuardianExchange> GuardianIpcClient<E> {
    pub fn new(exchange: E) -> Self {
        Self {
            exchange,
            timeout: DEFAULT_IO_TIMEOUT,
            expected_binary_version: None,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// 设置期望的守护二进制版本；收到 `GuardianStatus` 时若版本不一致返回
    /// [`GuardianIpcError::VersionMismatch`]（Swift 版 IPC 客户端未做此校验，此处为增强）。
    pub fn with_expected_version(mut self, version: impl Into<String>) -> Self {
        self.expected_binary_version = Some(version.into());
        self
    }

    /// 发送一条命令并返回原始响应（已校验 requestID 与 ok）。
    pub fn send(&self, command: GuardianIPCCommand) -> Result<GuardianIPCResponse, GuardianIpcError> {
        let request_id = next_request_id();
        let request = GuardianIPCRequest::new(request_id.clone(), command);
        let frame = encode_request(&request)
            .map_err(|error| GuardianIpcError::InvalidResponse(format!("编码请求失败：{error}")))?;

        let response_bytes = self.exchange.exchange(&frame, self.timeout)?;

        let mut decoder = FrameDecoder::new();
        decoder.push(&response_bytes);
        let payload = decoder
            .next_frame()
            .map_err(|error| GuardianIpcError::InvalidResponse(format!("解析响应帧失败：{error}")))?
            .ok_or_else(|| GuardianIpcError::InvalidResponse(String::from("响应不含完整帧")))?;

        let response: GuardianIPCResponse = serde_json::from_slice(&payload)
            .map_err(|error| GuardianIpcError::InvalidResponse(format!("解析响应 JSON 失败：{error}")))?;

        // 服务端会回填 requestID；为空时宽容接受（与 Swift 版无匹配的旧行为兼容）。
        if !response.request_id.is_empty() && response.request_id != request_id {
            return Err(GuardianIpcError::RequestIdMismatch {
                expected: request_id,
                actual: response.request_id,
            });
        }
        if !response.ok {
            return Err(GuardianIpcError::DaemonError(
                response.error.unwrap_or_else(|| String::from("守护进程拒绝该请求")),
            ));
        }
        Ok(response)
    }

    /// 同步配置并返回守护进程最新状态（先按 IPC 边界消毒配置，与 Swift 一致）。
    pub fn sync_config(&self, config: &GuardianConfig) -> Result<GuardianStatus, GuardianIpcError> {
        let response = self.send(GuardianIPCCommand::SyncConfig(config.sanitized()))?;
        self.require_status(response, "syncConfig")
    }

    pub fn status(&self) -> Result<GuardianStatus, GuardianIpcError> {
        let response = self.send(GuardianIPCCommand::Status)?;
        self.require_status(response, "status")
    }

    pub fn flush_dns(&self) -> Result<GuardianStatus, GuardianIpcError> {
        let response = self.send(GuardianIPCCommand::FlushDNS)?;
        self.require_status(response, "flushDNS")
    }

    pub fn shutdown(&self) -> Result<(), GuardianIpcError> {
        self.send(GuardianIPCCommand::Shutdown)?;
        Ok(())
    }

    fn require_status(
        &self,
        response: GuardianIPCResponse,
        label: &str,
    ) -> Result<GuardianStatus, GuardianIpcError> {
        let status = response
            .status
            .ok_or_else(|| GuardianIpcError::InvalidResponse(format!("{label} 响应缺少 status 字段")))?;
        if let Some(expected) = &self.expected_binary_version {
            if !expected.is_empty() && status.binary_version != *expected {
                return Err(GuardianIpcError::VersionMismatch {
                    expected: expected.clone(),
                    actual: status.binary_version.clone(),
                });
            }
        }
        Ok(status)
    }
}

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_request_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let counter = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("req-{nanos:x}-{counter:x}")
}

/// Windows 命名管道传输：解码请求帧 → 调用 `rf_proto::pipe_client_win::round_trip` → 编码响应帧。
#[cfg(windows)]
pub struct WindowsPipeExchange;

#[cfg(windows)]
impl GuardianExchange for WindowsPipeExchange {
    fn exchange(&self, request_frame: &[u8], _timeout: Duration) -> Result<Vec<u8>, GuardianIpcError> {
        let request = decode_request(request_frame)
            .map_err(|error| GuardianIpcError::Transport(format!("解码请求帧失败：{error}")))?;
        let response = rf_proto::pipe_client_win::round_trip(&request).map_err(map_pipe_error)?;
        encode_response(&response)
            .map_err(|error| GuardianIpcError::Transport(format!("编码响应帧失败：{error}")))
    }
}

#[cfg(windows)]
fn map_pipe_error(error: rf_proto::pipe_win::PipeError) -> GuardianIpcError {
    use rf_proto::pipe_win::PipeError;
    match error {
        PipeError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => {
            GuardianIpcError::Timeout
        }
        PipeError::Io(error) => GuardianIpcError::Transport(format!("命名管道通信失败：{error}")),
        PipeError::Unauthorized(reason) => {
            GuardianIpcError::Transport(format!("守护进程拒绝连接：{reason:?}"))
        }
        PipeError::IdentityUnavailable(detail) => {
            GuardianIpcError::Transport(format!("无法取得守护进程身份：{detail}"))
        }
        PipeError::Frame(error) => GuardianIpcError::InvalidResponse(format!("IPC 帧错误：{error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use rf_proto::frame::{decode_request, encode_response};
    use rf_proto::GuardianState;

    type Responder = Box<dyn Fn(&GuardianIPCRequest) -> Result<Vec<u8>, GuardianIpcError> + Send + Sync>;

    /// 内存传输：按请求构造一条响应帧；可配置 requestID 回填、ok/error、版本与超时。
    struct MemoryExchange {
        respond: Responder,
        last_request: Mutex<Option<GuardianIPCRequest>>,
    }

    impl GuardianExchange for MemoryExchange {
        fn exchange(&self, request_frame: &[u8], _timeout: Duration) -> Result<Vec<u8>, GuardianIpcError> {
            let request = decode_request(request_frame)
                .map_err(|error| GuardianIpcError::InvalidResponse(error.to_string()))?;
            *self.last_request.lock().unwrap() = Some(request.clone());
            (self.respond)(&request)
        }
    }

    fn status(version: &str) -> GuardianStatus {
        GuardianStatus {
            binary_version: version.to_string(),
            ..GuardianStatus::new()
        }
    }

    fn encode_response_frame(response: &GuardianIPCResponse) -> Vec<u8> {
        encode_response(response).expect("encode response")
    }

    fn ok_responder(version: &'static str) -> MemoryExchange {
        MemoryExchange {
            respond: Box::new(move |request| {
                let response = GuardianIPCResponse::new(
                    request.request_id.clone(),
                    true,
                    Some(status(version)),
                    None,
                );
                Ok(encode_response_frame(&response))
            }),
            last_request: Mutex::new(None),
        }
    }

    #[test]
    fn status_round_trip_matches_request_id_and_version() {
        let client = GuardianIpcClient::new(ok_responder("0.2.0")).with_expected_version("0.2.0");
        let status = client.status().expect("status");
        assert_eq!(status.binary_version, "0.2.0");
    }

    #[test]
    fn sync_config_round_trip() {
        let client = GuardianIpcClient::new(ok_responder("0.2.0"));
        let config = GuardianConfig::default();
        let status = client.sync_config(&config).expect("sync");
        assert_eq!(status.state, GuardianState::Paused);
    }

    #[test]
    fn version_mismatch_is_reported() {
        let client = GuardianIpcClient::new(ok_responder("9.9.9")).with_expected_version("0.2.0");
        match client.status() {
            Err(GuardianIpcError::VersionMismatch { expected, actual }) => {
                assert_eq!(expected, "0.2.0");
                assert_eq!(actual, "9.9.9");
            }
            other => panic!("期望版本不匹配错误，实际：{other:?}"),
        }
    }

    #[test]
    fn request_id_mismatch_is_reported() {
        let exchange = MemoryExchange {
            respond: Box::new(|_request| {
                let response = GuardianIPCResponse::new("other-id", true, Some(status("0.2.0")), None);
                Ok(encode_response_frame(&response))
            }),
            last_request: Mutex::new(None),
        };
        let client = GuardianIpcClient::new(exchange);
        assert!(matches!(client.status(), Err(GuardianIpcError::RequestIdMismatch { .. })));
    }

    #[test]
    fn daemon_error_is_reported() {
        let exchange = MemoryExchange {
            respond: Box::new(|request| {
                let response = GuardianIPCResponse::new(
                    request.request_id.clone(),
                    false,
                    None,
                    Some(String::from("拒绝")),
                );
                Ok(encode_response_frame(&response))
            }),
            last_request: Mutex::new(None),
        };
        let client = GuardianIpcClient::new(exchange);
        assert!(matches!(client.status(), Err(GuardianIpcError::DaemonError(_))));
    }

    #[test]
    fn missing_status_field_is_reported() {
        let exchange = MemoryExchange {
            respond: Box::new(|request| {
                let response = GuardianIPCResponse::new(request.request_id.clone(), true, None, None);
                Ok(encode_response_frame(&response))
            }),
            last_request: Mutex::new(None),
        };
        let client = GuardianIpcClient::new(exchange);
        assert!(matches!(client.status(), Err(GuardianIpcError::InvalidResponse(_))));
    }

    #[test]
    fn timeout_is_propagated() {
        let exchange = MemoryExchange {
            respond: Box::new(|_request| Err(GuardianIpcError::Timeout)),
            last_request: Mutex::new(None),
        };
        let client = GuardianIpcClient::new(exchange);
        assert_eq!(client.status(), Err(GuardianIpcError::Timeout));
    }

    #[test]
    fn empty_stream_is_invalid_response() {
        let exchange = MemoryExchange {
            respond: Box::new(|_request| Ok(Vec::new())),
            last_request: Mutex::new(None),
        };
        let client = GuardianIpcClient::new(exchange);
        assert!(matches!(client.status(), Err(GuardianIpcError::InvalidResponse(_))));
    }
}
