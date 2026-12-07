//! 独立出口探针（`rf-probe`）执行器（对应 Swift `EgressProbeRunner`）。
//!
//! 拉起独立的 `rf-probe` 子进程，解析其标准输出中的 JSON，与期望出口 IP 比对；不符时按需向
//! 数据库写入一条 `egress_mismatch` 告警。命令行参数与 JSON 输出格式见
//! [`crate::probe_protocol`]。
//!
//! 设计取舍：
//! - 真正的进程拉起通过 [`ProbeCommandRunner`] 抽象，测试可注入确定性 mock（对应 Swift 的
//!   `CommandRunner` 闭包）。[`SystemProbeCommandRunner`] 用标准库 `std::process` 实现，
//!   跨平台可用（不含任何 Windows 专有 API）。
//! - 输出解析与比对是纯函数 [`EgressProbeRunner::evaluate_output`]，与 Swift 版逐条对齐，
//!   便于在 macOS 主机上完整测试。
//!
//! 与 Swift 版差异：`run_probe` / `evaluate_output` 为同步函数（Rust 版的 `DatabaseManager`
//! 与进程执行均为同步），Swift 版因 actor 与异步 `Process` 而为 `async`。
//!
//! 公开接口：
//! - [`EgressProbeRunner`]、[`ProbeProcessOutput`]、[`ProbeCommandRunner`]、[`ProbeRunError`]
//! - [`SystemProbeCommandRunner`]
//! - [`EgressProbeRunner::run_probe`]、[`EgressProbeRunner::evaluate_output`]、
//!   [`EgressProbeRunner::resolved_executable`]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::environment::app_bundle_environment::AppBundleEnvironment;
use crate::models::{AlertRecord, AlertType, EgressProbeResult};
use crate::probe_protocol::{
    ProbeArgs, ProbeOutput, MAX_TIMEOUT_SECONDS, MIN_TIMEOUT_SECONDS,
};
use crate::storage::database::DatabaseManager;

/// 探针进程输出（对应 Swift `ProbeProcessOutput`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeProcessOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl ProbeProcessOutput {
    pub fn new(exit_code: i32, stdout: impl Into<String>, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }
}

/// 拉起探针进程时的错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeRunError {
    /// 无法启动进程。
    Spawn(String),
    /// 进程超时并被终止。
    Timeout,
    /// 其他 I/O 错误。
    Io(String),
}

impl std::fmt::Display for ProbeRunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(message) => write!(f, "无法启动探针进程：{message}"),
            Self::Timeout => f.write_str("探针进程超时"),
            Self::Io(message) => write!(f, "探针进程 I/O 错误：{message}"),
        }
    }
}

impl std::error::Error for ProbeRunError {}

/// 探针进程执行能力（可注入的系统接口，对应 Swift `CommandRunner`）。
pub trait ProbeCommandRunner: Send + Sync {
    /// 运行探针可执行文件，`timeout` 为整个进程的运行上限。
    fn run(
        &self,
        executable: &Path,
        args: &[String],
        timeout: Duration,
    ) -> Result<ProbeProcessOutput, ProbeRunError>;
}

/// 基于标准库的默认进程执行器。
pub struct SystemProbeCommandRunner;

impl ProbeCommandRunner for SystemProbeCommandRunner {
    fn run(
        &self,
        executable: &Path,
        args: &[String],
        timeout: Duration,
    ) -> Result<ProbeProcessOutput, ProbeRunError> {
        use std::process::{Command, Stdio};

        let mut child = Command::new(executable)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| ProbeRunError::Spawn(err.to_string()))?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let stdout_handle = std::thread::spawn(move || read_all(stdout));
        let stderr_handle = std::thread::spawn(move || read_all(stderr));

        let start = Instant::now();
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {}
                Err(err) => return Err(ProbeRunError::Io(err.to_string())),
            }
            if start.elapsed() >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                timed_out = true;
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };

        let stdout = stdout_handle.join().unwrap_or_default();
        let stderr = stderr_handle.join().unwrap_or_default();

        if timed_out {
            return Err(ProbeRunError::Timeout);
        }
        let exit_code = status.and_then(|status| status.code()).unwrap_or(-1);
        Ok(ProbeProcessOutput::new(exit_code, stdout, stderr))
    }
}

/// 把读句柄全部读出为 UTF-8 文本（无效字节按替换字符处理）。
fn read_all<R: Read>(handle: Option<R>) -> String {
    let Some(mut handle) = handle else {
        return String::new();
    };
    let mut buffer = Vec::new();
    let _ = handle.read_to_end(&mut buffer);
    String::from_utf8_lossy(&buffer).into_owned()
}

/// 出口探针执行器（对应 Swift `EgressProbeRunner`）。
pub struct EgressProbeRunner {
    executable_override: Option<PathBuf>,
    environment: AppBundleEnvironment,
    command_runner: Arc<dyn ProbeCommandRunner>,
    uses_custom_runner: bool,
}

impl EgressProbeRunner {
    /// 使用默认系统执行器构造。
    pub fn new(executable_override: Option<PathBuf>, environment: AppBundleEnvironment) -> Self {
        Self {
            executable_override,
            environment,
            command_runner: Arc::new(SystemProbeCommandRunner),
            uses_custom_runner: false,
        }
    }

    /// 使用默认环境构造，不带可执行文件覆盖。
    pub fn default_env() -> Self {
        Self::new(None, AppBundleEnvironment::from_current_exe())
    }

    /// 使用自定义执行器构造（测试注入；此时即使没有真实可执行文件也可运行）。
    pub fn with_runner(
        executable_override: Option<PathBuf>,
        environment: AppBundleEnvironment,
        command_runner: Arc<dyn ProbeCommandRunner>,
    ) -> Self {
        Self {
            executable_override,
            environment,
            command_runner,
            uses_custom_runner: true,
        }
    }

    /// 解析实际使用的探针可执行文件路径（对应 Swift `resolvedExecutableURL`）。
    ///
    /// - 有覆盖路径：自定义执行器时直接采用；否则要求文件存在。
    /// - 无覆盖：优先随附的 `rf-probe`；自定义执行器时退回一个占位路径 `"/mock/rf-probe"`。
    pub fn resolved_executable(&self) -> Option<PathBuf> {
        if let Some(explicit) = &self.executable_override {
            if self.uses_custom_runner {
                return Some(explicit.clone());
            }
            return if explicit.is_file() { Some(explicit.clone()) } else { None };
        }
        if let Some(bundled) = self.environment.bundled_egress_probe_path() {
            return Some(bundled);
        }
        if self.uses_custom_runner {
            return Some(PathBuf::from("/mock/rf-probe"));
        }
        None
    }

    /// 运行一次出口探测。
    ///
    /// `endpoint` 为 `None` 时由探针自选默认端点；`database` 为 `Some` 时，IP 不符会写入
    /// `egress_mismatch` 告警。
    pub fn run_probe(
        &self,
        expected_egress_ip: &str,
        endpoint: Option<&str>,
        timeout_seconds: f64,
        database: Option<&DatabaseManager>,
        now: i64,
    ) -> EgressProbeResult {
        let Some(executable) = self.resolved_executable() else {
            return EgressProbeResult {
                ip: None,
                endpoint: endpoint.unwrap_or("").to_string(),
                matches_expected: false,
                latency_ms: 0,
                error: Some(String::from("未找到 rf-probe 可执行文件")),
                checked_at: now,
            };
        };

        let clamped = timeout_seconds.clamp(MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS);
        let probe_args = ProbeArgs::new(clamped, endpoint.map(str::to_string));
        let args = probe_args.to_cli_args();
        let process_timeout = Duration::from_secs_f64(clamped * 3.0 + 2.0);

        let output = match self.command_runner.run(&executable, &args, process_timeout) {
            Ok(output) => output,
            Err(err) => {
                return EgressProbeResult {
                    ip: None,
                    endpoint: endpoint.unwrap_or("").to_string(),
                    matches_expected: false,
                    latency_ms: 0,
                    error: Some(format!("执行 rf-probe 失败：{err}")),
                    checked_at: now,
                };
            }
        };

        self.evaluate_output(&output, expected_egress_ip, endpoint.unwrap_or(""), database, now)
    }

    /// 解析探针输出并与期望 IP 比对（对应 Swift `evaluateOutput`）。
    ///
    /// 纯逻辑（除按需写库外），逐条对齐 Swift 行为。
    pub fn evaluate_output(
        &self,
        output: &ProbeProcessOutput,
        expected_egress_ip: &str,
        fallback_endpoint: &str,
        database: Option<&DatabaseManager>,
        now: i64,
    ) -> EgressProbeResult {
        let trimmed_stdout = output.stdout.trim();
        if trimmed_stdout.is_empty() {
            let trimmed_stderr = output.stderr.trim();
            let error = if trimmed_stderr.is_empty() {
                format!("rf-probe 未返回有效输出（退出码 {}）", output.exit_code)
            } else {
                trimmed_stderr.to_string()
            };
            return EgressProbeResult {
                ip: None,
                endpoint: fallback_endpoint.to_string(),
                matches_expected: false,
                latency_ms: 0,
                error: Some(error),
                checked_at: now,
            };
        }

        let payload = match ProbeOutput::from_json(trimmed_stdout) {
            Ok(payload) => payload,
            Err(err) => {
                return EgressProbeResult {
                    ip: None,
                    endpoint: fallback_endpoint.to_string(),
                    matches_expected: false,
                    latency_ms: 0,
                    error: Some(format!("无法解析 rf-probe 输出 JSON：{err}")),
                    checked_at: now,
                };
            }
        };

        let trimmed_ip = payload.ip.as_deref().map(str::trim).unwrap_or("");
        let valid_ip = if trimmed_ip.is_empty() {
            None
        } else {
            Some(trimmed_ip.to_string())
        };
        let trimmed_expected = expected_egress_ip.trim();
        let resolved_endpoint = match payload.endpoint.as_deref() {
            Some(value) if !value.is_empty() => value.to_string(),
            _ => fallback_endpoint.to_string(),
        };
        let latency_ms = payload.latency_ms.unwrap_or(0).max(0);

        let matches_expected = match &valid_ip {
            Some(ip) => {
                if trimmed_expected.is_empty() {
                    true
                } else {
                    ip == trimmed_expected
                }
            }
            None => false,
        };

        if let (Some(database), Some(ip)) = (database, &valid_ip) {
            if !trimmed_expected.is_empty() && !matches_expected {
                let detail = format!(
                    "预期出口 IP 为 {trimmed_expected}，实际探测为 {ip}（端点：{resolved_endpoint}）"
                );
                let alert = AlertRecord {
                    id: 0,
                    timestamp: now,
                    app_id: None,
                    alert_type: AlertType::EgressMismatch,
                    detail,
                };
                let _ = database.insert_alert(&alert);
            }
        }

        EgressProbeResult {
            ip: valid_ip,
            endpoint: resolved_endpoint,
            matches_expected,
            latency_ms,
            error: payload.error,
            checked_at: now,
        }
    }
}
