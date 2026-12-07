//! 安装记录的持久化（授权用户 SID + 心跳超时）。
//!
//! `install` 子命令把本次安装用户（管理员）的 SID 与心跳超时写入
//! `%ProgramData%\RouteFence\guardian.json`；服务启动时读回 SID 作为 IPC 授权用户。
//! JSON 解析/序列化是纯函数，可在 macOS 上测试；实际文件读写放在 `install_win` / `service_win`。

use serde::{Deserialize, Serialize};

use crate::settings::{DEFAULT_HEARTBEAT_TIMEOUT_SECS, MAX_HEARTBEAT_TIMEOUT_SECS, MIN_HEARTBEAT_TIMEOUT_SECS};

/// 安装记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallConfig {
    /// 授权用户 SID（`S-1-5-...`），只接受该用户通过命名管道连接。
    #[serde(rename = "authorizedSID")]
    pub authorized_sid: String,
    /// 心跳超时（秒）：超过该时长未收到 GUI 请求即进入 paused 并撤销阻断。
    #[serde(rename = "heartbeatTimeoutSeconds")]
    pub heartbeat_timeout_secs: u64,
}

impl InstallConfig {
    pub fn new(authorized_sid: impl Into<String>, heartbeat_timeout_secs: u64) -> Self {
        Self {
            authorized_sid: authorized_sid.into(),
            heartbeat_timeout_secs,
        }
    }

    /// 校验并规范化：SID 词法合法、超时落在允许区间（越界则钳制）。
    pub fn validate(mut self) -> Result<Self, String> {
        if !rf_proto::pipe_security::is_valid_sid_string(self.authorized_sid.trim()) {
            return Err(format!("安装记录中的授权 SID 非法：{:?}", self.authorized_sid));
        }
        self.authorized_sid = self.authorized_sid.trim().to_string();
        self.heartbeat_timeout_secs = self
            .heartbeat_timeout_secs
            .clamp(MIN_HEARTBEAT_TIMEOUT_SECS, MAX_HEARTBEAT_TIMEOUT_SECS);
        Ok(self)
    }

    /// 序列化为 JSON（单行）。
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            format!(
                "{{\"authorizedSID\":\"\",\"heartbeatTimeoutSeconds\":{DEFAULT_HEARTBEAT_TIMEOUT_SECS}}}"
            )
        })
    }

    /// 从 JSON 解析并校验。
    pub fn from_json(text: &str) -> Result<Self, String> {
        let parsed: InstallConfig =
            serde_json::from_str(text).map_err(|err| format!("安装记录不是合法 JSON：{err}"))?;
        parsed.validate()
    }
}

/// 由 `%ProgramData%` 根目录推导出安装记录文件路径。
///
/// `program_data` 是 `ProgramData` 环境变量的值（如 `C:\ProgramData`）；为空时回退到
/// `C:\ProgramData`。
pub fn install_config_path(program_data: &str) -> String {
    let root = if program_data.trim().is_empty() {
        "C:\\ProgramData"
    } else {
        program_data.trim()
    };
    format!("{root}\\RouteFence\\guardian.json")
}

/// 由 `%ProgramFiles%` 根目录推导出服务程序目录。
pub fn install_dir(program_files: &str) -> String {
    let root = if program_files.trim().is_empty() {
        "C:\\Program Files"
    } else {
        program_files.trim()
    };
    format!("{root}\\RouteFence")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";

    #[test]
    fn round_trips_json() {
        let cfg = InstallConfig::new(SID, 30);
        let json = cfg.to_json();
        assert!(json.contains("\"authorizedSID\""));
        assert!(json.contains("\"heartbeatTimeoutSeconds\":30"));
        assert_eq!(InstallConfig::from_json(&json).unwrap(), cfg);
    }

    #[test]
    fn rejects_invalid_sid() {
        let cfg = InstallConfig::new("not-a-sid", 30);
        assert!(cfg.validate().is_err());
        assert!(InstallConfig::from_json(r#"{"authorizedSID":"x","heartbeatTimeoutSeconds":30}"#).is_err());
    }

    #[test]
    fn clamps_heartbeat_timeout_into_bounds() {
        assert_eq!(InstallConfig::new(SID, 1).validate().unwrap().heartbeat_timeout_secs, MIN_HEARTBEAT_TIMEOUT_SECS);
        assert_eq!(
            InstallConfig::new(SID, 100_000).validate().unwrap().heartbeat_timeout_secs,
            MAX_HEARTBEAT_TIMEOUT_SECS
        );
    }

    #[test]
    fn paths_use_program_data_and_program_files() {
        assert_eq!(install_config_path(r"C:\ProgramData"), r"C:\ProgramData\RouteFence\guardian.json");
        assert_eq!(install_config_path(""), r"C:\ProgramData\RouteFence\guardian.json");
        assert_eq!(install_dir(r"C:\Program Files"), r"C:\Program Files\RouteFence");
        assert_eq!(install_dir(""), r"C:\Program Files\RouteFence");
    }
}
