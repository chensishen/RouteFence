//! 命名管道 IPC 客户端（Windows，仅 `cfg(windows)` 下编译）。
//!
//! 对应 macOS 版 `Sources/RouteGuardCore/Guardian/GuardianIPCClient.swift`：发送一帧请求、
//! 等待一帧响应，带 10 秒 I/O 超时与 1 MiB 响应上限。

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::time::Duration;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, HANDLE,
    WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING,
};
use windows::Win32::System::Pipes::WaitNamedPipeW;
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::frame::{self, FrameDecoder, FrameError};
use crate::pipe_win::{PipeError, IO_TIMEOUT, PIPE_PATH};
use crate::{GuardianIPCRequest, GuardianIPCResponse};

/// 响应读取缓冲区。
const READ_CHUNK: usize = 16 * 1024;

/// 连接命名管道并发送一帧请求，返回一帧响应。
///
/// 服务端每个连接只处理一个请求；本函数每次调用都新建连接。
/// 管道不存在（服务未运行）时返回 [`PipeError::Io`]，其底层错误码为 `ERROR_FILE_NOT_FOUND`。
pub fn round_trip(request: &GuardianIPCRequest) -> Result<GuardianIPCResponse, PipeError> {
    let pipe = connect()?;
    let result = (|| {
        let encoded = frame::encode_request(request)?;
        write_all(pipe, &encoded)?;
        read_response(pipe)
    })();
    unsafe {
        let _ = CloseHandle(pipe);
    }
    result
}

/// 守护进程是否在监听（管道是否存在）。不建立连接。
///
/// 用 `WaitNamedPipeW(…, 0)` 探测：它只检查管道状态，不会像 `CreateFile` 那样占用一个
/// 服务端实例。管道不存在（服务未运行）时返回 `false`。
pub fn daemon_pipe_present() -> bool {
    let wide: Vec<u16> = OsStr::new(PIPE_PATH)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let available = unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), 0) };
    if available.as_bool() {
        return true;
    }
    // 管道存在但所有实例都忙时返回 ERROR_PIPE_BUSY，同样说明守护进程在运行。
    io::Error::last_os_error().raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32)
}

fn connect() -> Result<HANDLE, PipeError> {
    // 服务端有多个实例；全部忙时 WaitNamedPipeW 等待一个实例空闲。
    if let Err(err) = open_pipe() {
        if err.kind() == io::ErrorKind::NotFound {
            return Err(PipeError::Io(err));
        }
        let wide: Vec<u16> = OsStr::new(PIPE_PATH)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let waited =
            unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), IO_TIMEOUT.as_millis() as u32) };
        if !waited.as_bool() {
            return Err(PipeError::Io(io::Error::last_os_error()));
        }
    }
    open_pipe().map_err(PipeError::Io)
}

fn open_pipe() -> io::Result<HANDLE> {
    let wide: Vec<u16> = OsStr::new(PIPE_PATH)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: 入参为有效的以 NUL 结尾的宽字符串。
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            (GENERIC_READ | GENERIC_WRITE).0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
    }?;
    Ok(handle)
}

fn write_all(pipe: HANDLE, data: &[u8]) -> Result<(), PipeError> {
    let mut offset = 0usize;
    while offset < data.len() {
        let mut written = 0u32;
        let ok = unsafe { WriteFile(pipe, Some(&data[offset..]), Some(&mut written), None) };
        if ok.is_err() {
            return Err(PipeError::Io(io::Error::last_os_error()));
        }
        if written == 0 {
            return Err(PipeError::Io(io::Error::other("写入 0 字节")));
        }
        offset += written as usize;
    }
    Ok(())
}

/// 读取一帧响应。响应负载不得超过 1 MiB。
fn read_response(pipe: HANDLE) -> Result<GuardianIPCResponse, PipeError> {
    let mut decoder = FrameDecoder::new();
    let mut chunk = vec![0u8; READ_CHUNK];
    loop {
        let read = read_with_timeout(pipe, &mut chunk, IO_TIMEOUT)?;
        if read == 0 {
            return Err(PipeError::Io(io::Error::other(
                "守护进程在回应前关闭了连接",
            )));
        }
        decoder.push(&chunk[..read]);
        match decoder.next_frame()? {
            Some(payload) => {
                let response: GuardianIPCResponse = serde_json::from_slice(&payload)
                    .map_err(|err| FrameError::Json(err.to_string()))?;
                return Ok(response);
            }
            None => continue,
        }
    }
}

fn read_with_timeout(
    pipe: HANDLE,
    buffer: &mut [u8],
    timeout: Duration,
) -> Result<usize, PipeError> {
    let mut overlapped = OVERLAPPED {
        hEvent: unsafe { CreateEventW(None, true, false, PCWSTR::null())? },
        ..Default::default()
    };
    let mut read = 0u32;
    let completed =
        unsafe { ReadFile(pipe, Some(buffer), Some(&mut read), Some(&mut overlapped)).is_ok() };
    let outcome = if completed {
        Ok(read as usize)
    } else {
        match io::Error::last_os_error().raw_os_error() {
            Some(code) if code == ERROR_IO_PENDING.0 as i32 => {
                let waited =
                    unsafe { WaitForSingleObject(overlapped.hEvent, timeout.as_millis() as u32) };
                if waited != WAIT_OBJECT_0 {
                    unsafe {
                        let _ = CancelIoEx(pipe, Some(&overlapped));
                    }
                    Err(PipeError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "守护进程 IPC 通信超时",
                    )))
                } else {
                    let mut transferred = 0u32;
                    match unsafe { GetOverlappedResult(pipe, &overlapped, &mut transferred, false) }
                    {
                        Ok(()) => Ok(transferred as usize),
                        Err(err) => Err(PipeError::Io(err.into())),
                    }
                }
            }
            _ => Err(PipeError::Io(io::Error::last_os_error())),
        }
    };
    unsafe {
        let _ = CloseHandle(overlapped.hEvent);
    }
    outcome
}
