//! `GuardianIPCCommand` / `GuardianIPCRequest` / `GuardianIPCResponse`。
//!
//! Swift `Codable` 对枚举的线格式（用 Swift 实测，见 `guardian_config_tests`）：
//! 带关联值的分支为 `{"syncConfig":{"_0":{...}}}`，无参分支为 `"status":{}`。
//! 本模块用自定义 serde 实现保持该线格式。

use serde::{Deserialize, Serialize};

use crate::GuardianConfig;
use crate::GuardianStatus;

/// 对应 Swift `GuardianIPCCommand`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardianIPCCommand {
    SyncConfig(GuardianConfig),
    Status,
    FlushDNS,
    Shutdown,
}

impl serde::Serialize for GuardianIPCCommand {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            GuardianIPCCommand::SyncConfig(config) => {
                map.serialize_entry("syncConfig", &SyncConfigPayload { _0: config })?;
            }
            GuardianIPCCommand::Status => map.serialize_entry("status", &Empty {})?,
            GuardianIPCCommand::FlushDNS => map.serialize_entry("flushDNS", &Empty {})?,
            GuardianIPCCommand::Shutdown => map.serialize_entry("shutdown", &Empty {})?,
        }
        map.end()
    }
}

/// 对应 Swift 自动合成的 `{"_0": <config>}` 关联值容器。
#[derive(Serialize)]
struct SyncConfigPayload<'a> {
    _0: &'a GuardianConfig,
}

/// 空容器，序列化为 `{}`。
#[derive(Serialize)]
struct Empty {}

impl<'de> Deserialize<'de> for GuardianIPCCommand {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct CommandVisitor;

        impl<'de> serde::de::Visitor<'de> for CommandVisitor {
            type Value = GuardianIPCCommand;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a GuardianIPCCommand object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let Some(key) = map.next_key::<String>()? else {
                    return Err(serde::de::Error::custom("empty GuardianIPCCommand"));
                };
                let command = match key.as_str() {
                    "syncConfig" => {
                        let payload: SyncConfigContent = map.next_value()?;
                        GuardianIPCCommand::SyncConfig(payload.0)
                    }
                    "status" => {
                        map.next_value::<EmptyContainer>()?;
                        GuardianIPCCommand::Status
                    }
                    "flushDNS" => {
                        map.next_value::<EmptyContainer>()?;
                        GuardianIPCCommand::FlushDNS
                    }
                    "shutdown" => {
                        map.next_value::<EmptyContainer>()?;
                        GuardianIPCCommand::Shutdown
                    }
                    other => return Err(serde::de::Error::custom(format!("unknown GuardianIPCCommand: {other}"))),
                };
                // 与 Swift 一致：后续键若是另一个分支键，则整帧失败（Swift 实测
                // `{"flushDNS":{},"status":{}}` 解码失败）；其他未知键忽略。
                while let Some(rest) = map.next_key::<String>()? {
                    if is_case_key(&rest) {
                        return Err(serde::de::Error::custom(format!("duplicate GuardianIPCCommand key: {rest}")));
                    }
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
                Ok(command)
            }
        }

        deserializer.deserialize_map(CommandVisitor)
    }
}

/// 无参分支的关联值容器：必须是对象，内容忽略。
///
/// Swift 实测：`"status":{}` 与 `"status":{"x":1}` 均可解码，`null` 与 `[]` 失败。
/// 不能用 `#[derive(Deserialize)]` 的空结构体：派生实现会把 `[]` 当作零字段结构体接受。
struct EmptyContainer;

impl<'de> Deserialize<'de> for EmptyContainer {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = EmptyContainer;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map.next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?.is_some() {}
                Ok(EmptyContainer)
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

struct SyncConfigContent(GuardianConfig);

impl<'de> Deserialize<'de> for SyncConfigContent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = SyncConfigContent;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a syncConfig payload")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while let Some(key) = map.next_key::<String>()? {
                    if key == "_0" {
                        let config: GuardianConfig = map.next_value()?;
                        // 与 Swift 一致：忽略多余键。
                        while map.next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?.is_some() {}
                        return Ok(SyncConfigContent(config));
                    }
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
                Err(serde::de::Error::custom("syncConfig payload missing `_0`"))
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

/// 判断键是否为 `GuardianIPCCommand` 的分支键。
fn is_case_key(key: &str) -> bool {
    matches!(key, "syncConfig" | "status" | "flushDNS" | "shutdown")
}


/// 对应 Swift `GuardianIPCRequest`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardianIPCRequest {
    #[serde(rename = "requestID")]
    pub request_id: String,
    pub command: GuardianIPCCommand,
}

impl Default for GuardianIPCRequest {
    fn default() -> Self {
        Self {
            request_id: String::new(),
            command: GuardianIPCCommand::Status,
        }
    }
}

impl GuardianIPCRequest {
    /// 对应 Swift `GuardianIPCRequest(command:)`；请求 ID 由调用方生成（Swift 版默认为 UUID）。
    pub fn new(request_id: impl Into<String>, command: GuardianIPCCommand) -> Self {
        Self {
            request_id: request_id.into(),
            command,
        }
    }
}

/// 对应 Swift `GuardianIPCResponse`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardianIPCResponse {
    #[serde(rename = "requestID")]
    pub request_id: String,
    pub ok: bool,
    /// 缺失时为 `None`（与 Swift 的可选 `status` 一致）。
    pub status: Option<GuardianStatus>,
    pub error: Option<String>,
}


impl GuardianIPCResponse {
    /// 对应 Swift `GuardianIPCResponse(requestID:ok:status:error:)`。
    pub fn new(
        request_id: impl Into<String>,
        ok: bool,
        status: Option<GuardianStatus>,
        error: Option<String>,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            ok,
            status,
            error,
        }
    }
}
