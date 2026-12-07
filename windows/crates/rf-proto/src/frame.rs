//! 长度前缀 JSON 帧的编解码（纯函数，不依赖 Windows API）。
//!
//! 线格式：4 字节小端长度（UTF-8 JSON 负载的字节数，不含长度前缀本身）+ UTF-8 JSON。
//! 单帧负载上限 [`MAX_FRAME_BYTES`]（1 MiB），超过即视为协议错误，调用方应断开对端。

use std::fmt;

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::{GuardianIPCRequest, GuardianIPCResponse};

/// 单帧负载上限：1 MiB。
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// 长度前缀字节数。
pub const LENGTH_PREFIX_BYTES: usize = 4;

/// 帧编解码错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// 对端声明的负载长度超过 [`MAX_FRAME_BYTES`]。
    TooLarge { announced: u32, limit: u32 },
    /// 负载不是合法 UTF-8。
    InvalidUtf8,
    /// 负载不是合法 JSON，或不符合期望的结构。
    Json(String),
    /// 负载为空（长度为 0 的帧不是合法请求/响应）。
    EmptyPayload,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::TooLarge { announced, limit } => {
                write!(f, "IPC 帧长度 {announced} 超过上限 {limit}")
            }
            FrameError::InvalidUtf8 => f.write_str("IPC 帧不是合法 UTF-8"),
            FrameError::Json(detail) => write!(f, "IPC 帧不是合法 JSON：{detail}"),
            FrameError::EmptyPayload => f.write_str("IPC 帧负载为空"),
        }
    }
}

impl std::error::Error for FrameError {}

/// 把 JSON 负载编码为一帧。负载超过上限时返回 [`FrameError::TooLarge`]。
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    let limit = u32::try_from(MAX_FRAME_BYTES).unwrap_or(u32::MAX);
    let announced = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    if payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge { announced, limit });
    }
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_BYTES + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// 把请求编码为一帧。
pub fn encode_request(request: &GuardianIPCRequest) -> Result<Vec<u8>, FrameError> {
    encode_json(request)
}

/// 把响应编码为一帧。
pub fn encode_response(response: &GuardianIPCResponse) -> Result<Vec<u8>, FrameError> {
    encode_json(response)
}

fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>, FrameError> {
    let payload = serde_json::to_vec(value).map_err(|e| FrameError::Json(e.to_string()))?;
    encode_frame(&payload)
}

/// 解码一帧的负载字节（不含长度前缀）。长度不合法时返回错误。
pub fn decode_frame_payload(frame: &[u8]) -> Result<&[u8], FrameError> {
    let announced = announced_length(frame)?;
    let payload = &frame[LENGTH_PREFIX_BYTES..];
    if payload.len() != announced as usize {
        return Err(FrameError::Json(format!(
            "帧负载长度 {} 与长度前缀 {announced} 不一致",
            payload.len()
        )));
    }
    if payload.is_empty() {
        return Err(FrameError::EmptyPayload);
    }
    Ok(payload)
}

/// 解码请求帧。
pub fn decode_request(frame: &[u8]) -> Result<GuardianIPCRequest, FrameError> {
    decode_json(frame)
}

/// 解码响应帧。
pub fn decode_response(frame: &[u8]) -> Result<GuardianIPCResponse, FrameError> {
    decode_json(frame)
}

fn decode_json<T: DeserializeOwned>(frame: &[u8]) -> Result<T, FrameError> {
    let payload = decode_frame_payload(frame)?;
    let text = std::str::from_utf8(payload).map_err(|_| FrameError::InvalidUtf8)?;
    serde_json::from_str(text).map_err(|e| FrameError::Json(e.to_string()))
}

/// 读取长度前缀；不足 4 字节或超过上限时返回错误。
fn announced_length(frame: &[u8]) -> Result<u32, FrameError> {
    let prefix: [u8; LENGTH_PREFIX_BYTES] = frame
        .get(..LENGTH_PREFIX_BYTES)
        .ok_or(FrameError::Json("帧不足 4 字节".into()))?
        .try_into()
        .expect("切片长度已校验为 4");
    let announced = u32::from_le_bytes(prefix);
    if announced as usize > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge {
            announced,
            limit: MAX_FRAME_BYTES as u32,
        });
    }
    Ok(announced)
}

/// 增量帧解码器：喂入任意分块的字节流，按序取出完整帧。
///
/// 一旦出现长度超限等协议错误即进入失败终态，后续调用持续返回同一错误，
/// 调用方应断开对端而不是尝试重新同步。
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
    failed: Option<FrameError>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// 追加一段收到的字节。
    pub fn push(&mut self, chunk: &[u8]) {
        self.buffer.extend_from_slice(chunk);
    }

    /// 取出下一帧的负载字节；数据不足时返回 `Ok(None)`。
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if let Some(err) = &self.failed {
            return Err(err.clone());
        }
        if self.buffer.len() < LENGTH_PREFIX_BYTES {
            return Ok(None);
        }
        let announced = match announced_length(&self.buffer) {
            Ok(len) => len as usize,
            Err(err) => {
                self.fail(err.clone());
                return Err(err);
            }
        };
        let total = LENGTH_PREFIX_BYTES + announced;
        if self.buffer.len() < total {
            return Ok(None);
        }
        let payload = self.buffer[LENGTH_PREFIX_BYTES..total].to_vec();
        self.buffer.drain(..total);
        if payload.is_empty() {
            let err = FrameError::EmptyPayload;
            self.fail(err.clone());
            return Err(err);
        }
        Ok(Some(payload))
    }

    fn fail(&mut self, err: FrameError) {
        self.failed.get_or_insert(err);
        self.buffer.clear();
    }
}
