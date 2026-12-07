//! 命名管道 IPC 传输层（Windows，仅 `cfg(windows)` 下编译）。
//!
//! 对应 macOS 版 `Sources/RouteGuardDaemon/UnixIPCServer.swift`（UDS + `getpeereid`）与
//! `Sources/RouteGuardCore/Guardian/GuardianIPCClient.swift`。
//!
//! # 协议
//!
//! 管道 [`PIPE_PATH`]。每个方向一帧：4 字节小端长度 + UTF-8 JSON（见 [`crate::frame`]），
//! 单帧上限 1 MiB。一次连接处理一个请求/响应往返，随后服务端断开该实例。
//!
//! # 对端鉴权（`getpeereid` 的 Windows 等价物，不可省略）
//!
//! 1. `GetNamedPipeClientProcessId` 取对端 PID；
//! 2. `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` → `OpenProcessToken(TOKEN_QUERY)` →
//!    `GetTokenInformation(TokenUser / TokenIntegrityLevel / TokenSessionId / TokenIsAppContainer)`；
//! 3. 另取一份样本：`ImpersonateNamedPipeClient` 后 `OpenThreadToken`，它来自真正持有管道
//!    另一端句柄的进程，不受 PID 复用影响；
//! 4. 两份样本都必须取得，并交给纯函数 [`peer_auth::authorize_peer`] 比对安装时记录的
//!    授权用户 SID。任一份取不到即拒绝。
//!
//! 鉴权在读取任何请求字节**之前**完成；未通过则不回应、直接断开。
//!
//! 管道以 `PIPE_REJECT_REMOTE_CLIENTS`（只接受本机连接）、`FILE_FLAG_FIRST_PIPE_INSTANCE`
//! （同名管道已存在即失败，防止其他进程抢注管道名）与 [`pipe_security::pipe_security_descriptor_sddl`]
//! 生成的 DACL（仅 LocalSystem、管理员与授权用户）创建。

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows::Win32::Security::{
    GetLengthSid, GetTokenInformation, RevertToSelf, TokenIntegrityLevel, TokenIsAppContainer,
    TokenSessionId, TokenUser, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    ImpersonateNamedPipeClient, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken, SetEvent,
    WaitForMultipleObjects, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::frame::{self, FrameDecoder, FrameError};
use crate::peer_auth::{self, PeerIdentity, PeerRejection, Sid};
use crate::pipe_security;
use crate::{GuardianIPCRequest, GuardianIPCResponse};

/// 管道名（不含 `\\.\pipe\` 前缀）。
pub const PIPE_NAME: &str = "routeguard-daemon";
/// 完整管道路径。
pub const PIPE_PATH: &str = r"\\.\pipe\routeguard-daemon";

/// 单次连接的读写超时。
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// 管道实例的输入/输出缓冲区。
const PIPE_BUFFER_SIZE: u32 = 64 * 1024;

/// 同时挂起等待连接的管道实例数（GUI 每 2 秒轮询一次状态，偶有并发请求）。
const INSTANCE_COUNT: usize = 4;

/// 管道传输错误。
#[derive(Debug)]
pub enum PipeError {
    /// 对端未通过鉴权。
    Unauthorized(PeerRejection),
    /// 无法取得对端身份（进程已退出、拒绝访问等）。按未授权处理。
    IdentityUnavailable(String),
    Io(io::Error),
    /// 帧格式错误（含超过 1 MiB 上限）。
    Frame(FrameError),
}

impl From<io::Error> for PipeError {
    fn from(err: io::Error) -> Self {
        PipeError::Io(err)
    }
}

impl From<windows::core::Error> for PipeError {
    fn from(err: windows::core::Error) -> Self {
        PipeError::Io(io::Error::from(err))
    }
}

impl From<FrameError> for PipeError {
    fn from(err: FrameError) -> Self {
        PipeError::Frame(err)
    }
}

impl std::fmt::Display for PipeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PipeError::Unauthorized(rejection) => write!(f, "Unauthorized IPC peer: {rejection}"),
            PipeError::IdentityUnavailable(detail) => {
                write!(f, "Peer credential check failed: {detail}")
            }
            PipeError::Io(err) => write!(f, "命名管道 I/O 错误：{err}"),
            PipeError::Frame(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for PipeError {}

/// 可跨线程传递的管道句柄。
///
/// `HANDLE` 内部是裸指针，类型系统不认为它 `Send`/`Sync`。命名管道句柄由系统管理，
/// 在任一线程上等待、读取、关闭都是安全的（CloseHandle 之后不再使用即可），因此在此
/// 显式声明。
#[derive(Clone, Copy)]
struct SendHandle(HANDLE);

unsafe impl Send for SendHandle {}
unsafe impl Sync for SendHandle {}

impl std::ops::Deref for SendHandle {
    type Target = HANDLE;
    fn deref(&self) -> &HANDLE {
        &self.0
    }
}

/// 最近一次 Win32 错误码。
fn last_error() -> WIN32_ERROR {
    WIN32_ERROR(io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32)
}

/// 请求处理函数：收到通过鉴权且格式合法的请求后同步调用。
///
/// 用 `Box<dyn FnMut>` 包一层而不是裸 `dyn FnMut`：`Arc<Mutex<Box<dyn FnMut>>>` 可以从任意
/// 闭包构造（`Box<Closure>` 能 unsize 成 `Box<dyn FnMut>`），而 `Arc<Mutex<dyn FnMut>>` 无法
/// 在 crate 外构造。
pub type RequestHandler =
    Arc<Mutex<Box<dyn FnMut(GuardianIPCRequest) -> GuardianIPCResponse + Send>>>;

/// 命名管道服务端。停止时 (`Drop` 或 [`NamedPipeServer::stop`]) 关闭全部实例。
pub struct NamedPipeServer {
    stop_event: HANDLE,
    workers: Vec<thread::JoinHandle<()>>,
    instance_handles: Vec<SendHandle>,
}

impl NamedPipeServer {
    /// 启动服务端。`authorized_sid` 为安装时记录的授权用户 SID（`S-1-5-...`）。
    pub fn start(authorized_sid: &str, handler: RequestHandler) -> Result<Self, PipeError> {
        let sddl =
            pipe_security::pipe_security_descriptor_sddl(authorized_sid).ok_or_else(|| {
                PipeError::IdentityUnavailable(format!("授权 SID 无效：{authorized_sid:?}"))
            })?;
        let sd = SecurityDescriptor::from_sddl(&sddl)?;
        let stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null())? };

        // 只有第一个实例带 FILE_FLAG_FIRST_PIPE_INSTANCE：同名管道若已被别的进程创建，这里失败。
        let mut instance_handles = Vec::with_capacity(INSTANCE_COUNT);
        let mut workers = Vec::with_capacity(INSTANCE_COUNT);
        for i in 0..INSTANCE_COUNT {
            let pipe = create_pipe_instance(&sd, i == 0)?;
            instance_handles.push(SendHandle(pipe));
        }
        for pipe in &instance_handles {
            workers.push(spawn_instance(
                pipe,
                &SendHandle(stop_event),
                authorized_sid.to_string(),
                handler.clone(),
            )?);
        }
        Ok(Self {
            stop_event,
            workers,
            instance_handles,
        })
    }

    /// 停止服务端：通知全部实例线程，取消阻塞的 I/O，等待线程退出并关闭句柄。
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if !self.workers.is_empty() {
            unsafe {
                let _ = SetEvent(self.stop_event);
                for pipe in self.instance_handles.iter() {
                    let _ = CancelIoEx(**pipe, None);
                }
            }
            for worker in self.workers.drain(..) {
                let _ = worker.join();
            }
            unsafe {
                for pipe in self.instance_handles.iter() {
                    let _ = CloseHandle(**pipe);
                }
                let _ = CloseHandle(self.stop_event);
            }
        }
    }
}

impl Drop for NamedPipeServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 包装由 `ConvertStringSecurityDescriptorToSecurityDescriptorW` 分配的安全描述符。
struct SecurityDescriptor {
    raw: windows::Win32::Security::PSECURITY_DESCRIPTOR,
}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self, PipeError> {
        let wide: Vec<u16> = OsStr::new(sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut raw = windows::Win32::Security::PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                windows::Win32::Security::Authorization::SDDL_REVISION_1,
                &mut raw,
                None,
            )?;
        }
        Ok(Self { raw })
    }

    fn attributes(&self) -> windows::Win32::Security::SECURITY_ATTRIBUTES {
        windows::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.raw.0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::LocalFree(Some(
                windows::Win32::Foundation::HLOCAL(self.raw.0),
            ));
        }
    }
}

fn create_pipe_instance(sd: &SecurityDescriptor, first: bool) -> Result<HANDLE, PipeError> {
    let wide_name: Vec<u16> = OsStr::new(PIPE_PATH)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // PIPE_REJECT_REMOTE_CLIENTS 属于 dwOpenMode（CreateNamedPipeW 文档的 open-mode 表），
    // 绑定里它的类型是 NAMED_PIPE_MODE，这里按其数值并入 open-mode 标志。
    let mut open_mode = PIPE_ACCESS_DUPLEX
        | FILE_FLAG_OVERLAPPED
        | FILE_FLAGS_AND_ATTRIBUTES(PIPE_REJECT_REMOTE_CLIENTS.0);
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: 入参均为有效指针/句柄，或按文档要求传入。
    let pipe = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide_name.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            Some(&sd.attributes()),
        )
    };
    if pipe.is_invalid() {
        return Err(PipeError::Io(io::Error::last_os_error()));
    }
    Ok(pipe)
}

fn spawn_instance(
    pipe: &SendHandle,
    stop_event: &SendHandle,
    authorized_sid: String,
    handler: RequestHandler,
) -> Result<thread::JoinHandle<()>, PipeError> {
    // 先把 SendHandle 复制到局部变量：闭包捕获的是 SendHandle 本身（实现了 Send），
    // 而不是借用外部或捕获其内部的裸指针字段。
    let pipe = *pipe;
    let stop_event = *stop_event;
    thread::Builder::new()
        .name("routeguard-ipc-instance".into())
        .spawn(move || instance_loop(pipe, stop_event, &authorized_sid, handler))
        .map_err(io::Error::other)
        .map_err(PipeError::Io)
}

/// 单个管道实例的生命周期循环：等待连接 → 鉴权 → 读请求 → 处理 → 写响应 → 断开。
fn instance_loop(
    pipe: SendHandle,
    stop_event: SendHandle,
    authorized_sid: &str,
    handler: RequestHandler,
) {
    let (pipe, stop_event) = (pipe.0, stop_event.0);
    loop {
        match wait_for_client(pipe, stop_event) {
            ClientWait::Stopped => return,
            ClientWait::Connected => {}
            ClientWait::Failed => {
                // 实例句柄已不可用（例如被取消）。退出线程；句柄由服务端统一关闭。
                return;
            }
        }
        handle_connection(pipe, authorized_sid, &handler);
        unsafe {
            let _ = DisconnectNamedPipe(pipe);
        }
    }
}

enum ClientWait {
    Connected,
    Stopped,
    Failed,
}

/// 等待客户端连接；同时监听停止事件，使服务停止时不会无限阻塞。
fn wait_for_client(pipe: HANDLE, stop_event: HANDLE) -> ClientWait {
    let mut overlapped = OVERLAPPED::default();
    let event = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
        Ok(event) => event,
        Err(_) => return ClientWait::Failed,
    };
    overlapped.hEvent = event;
    unsafe {
        let connected = ConnectNamedPipe(pipe, Some(&mut overlapped)).is_ok();
        let pending = !connected && last_error() == ERROR_IO_PENDING;
        let result = if connected {
            ClientWait::Connected
        } else if pending {
            match WaitForMultipleObjects(&[stop_event, event], false, u32::MAX) {
                WAIT_OBJECT_0 => ClientWait::Stopped,
                value if value.0 == WAIT_OBJECT_0.0 + 1 => ClientWait::Connected,
                _ => ClientWait::Failed,
            }
        } else if last_error() == ERROR_PIPE_CONNECTED {
            // 客户端在 CreateNamedPipe 与 ConnectNamedPipe 之间已连接（文档列出的正常情形）。
            ClientWait::Connected
        } else {
            ClientWait::Failed
        };
        let _ = CloseHandle(event);
        result
    }
}

/// 鉴权并处理一次请求/响应往返。
fn handle_connection(pipe: HANDLE, authorized_sid: &str, handler: &RequestHandler) {
    // 1. 先鉴权，再读任何请求字节。
    let identity = match peer_identity_via_process(pipe) {
        Ok(identity) => identity,
        Err(_) => return, // 无法取得身份：不回应，直接断开。
    };
    // 第二份样本取不到时一律拒绝：不能因为取样失败而退化为只检查一份。
    let Some(impersonated) = peer_identity_via_impersonation(pipe) else {
        return;
    };
    if peer_auth::authorize_peer(&identity, Some(&impersonated), authorized_sid).is_err() {
        return;
    }

    // 2. 读取请求帧。
    let request = match read_frame(pipe) {
        Ok(Some(payload)) => payload,
        _ => return,
    };
    let request: GuardianIPCRequest = match serde_json::from_slice(&request) {
        Ok(request) => request,
        Err(err) => {
            let response = GuardianIPCResponse::new(
                String::new(),
                false,
                None,
                Some(format!("Invalid IPC request JSON: {err}")),
            );
            let _ = write_frame(pipe, &frame::encode_response(&response).unwrap_or_default());
            return;
        }
    };

    // 3. 处理并写回响应。
    let response = match handler.lock() {
        Ok(mut guard) => {
            let callable: &mut Box<
                dyn FnMut(GuardianIPCRequest) -> GuardianIPCResponse + Send,
            > = &mut *guard;
            callable(request)
        }
        Err(_) => return,
    };
    if let Ok(encoded) = frame::encode_response(&response) {
        let _ = write_frame(pipe, &encoded);
    }
}

/// 经由 `GetNamedPipeClientProcessId` → 进程令牌 取得对端身份。
fn peer_identity_via_process(pipe: HANDLE) -> Result<PeerIdentity, PipeError> {
    let mut client_pid = 0u32;
    unsafe {
        GetNamedPipeClientProcessId(pipe, &mut client_pid).map_err(|_| {
            PipeError::IdentityUnavailable("GetNamedPipeClientProcessId 失败".into())
        })?;
    }
    let identity = identity_of_process(client_pid)?;
    Ok(PeerIdentity {
        pid: Some(client_pid),
        ..identity
    })
}

/// 经由标识级模拟取得对端身份（无 PID）。
fn peer_identity_via_impersonation(pipe: HANDLE) -> Option<PeerIdentity> {
    unsafe {
        if ImpersonateNamedPipeClient(pipe).is_err() {
            return None;
        }
    }
    let result = unsafe {
        let mut token = HANDLE::default();
        // open_as_self = false：取当前线程（模拟）令牌，而不是进程令牌。
        OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, false, &mut token).ok()?;
        let identity = identity_from_token(token);
        let _ = CloseHandle(token);
        identity
    };
    unsafe {
        let _ = RevertToSelf();
    }
    result
}

fn identity_of_process(pid: u32) -> Result<PeerIdentity, PipeError> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|err| PipeError::IdentityUnavailable(format!("OpenProcess({pid}) 失败：{err}")))?;
    let mut token = HANDLE::default();
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    unsafe {
        let _ = CloseHandle(process);
    }
    opened
        .map_err(|err| PipeError::IdentityUnavailable(format!("OpenProcessToken 失败：{err}")))?;
    let identity = identity_from_token(token);
    unsafe {
        let _ = CloseHandle(token);
    }
    identity.ok_or_else(|| PipeError::IdentityUnavailable("读取进程令牌失败".into()))
}

/// 读取令牌的用户 SID、完整性 RID、会话 ID 与 AppContainer 标志。
fn identity_from_token(token: HANDLE) -> Option<PeerIdentity> {
    let user_sid = token_user_sid(token)?;
    let integrity_rid = token_integrity_rid(token);
    let session_id = token_u32(token, TokenSessionId).unwrap_or(0);
    let is_app_container = token_u32(token, TokenIsAppContainer).unwrap_or(0) != 0;
    Some(PeerIdentity {
        pid: None,
        user_sid,
        integrity_rid,
        session_id,
        is_app_container,
    })
}

/// 两次调用模式：先取所需长度，再取数据。
fn token_information(
    token: HANDLE,
    class: windows::Win32::Security::TOKEN_INFORMATION_CLASS,
) -> Option<Vec<u8>> {
    let mut needed = 0u32;
    unsafe {
        // 第一次调用预期失败（ERROR_INSUFFICIENT_BUFFER），只为取得长度。
        let _ = GetTokenInformation(token, class, None, 0, &mut needed);
        if needed == 0 {
            return None;
        }
        let mut buffer = vec![0u8; needed as usize];
        GetTokenInformation(
            token,
            class,
            Some(buffer.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
        .ok()?;
        Some(buffer)
    }
}

fn token_user_sid(token: HANDLE) -> Option<Sid> {
    let buffer = token_information(token, TokenUser)?;
    // TOKEN_USER { SID_AND_ATTRIBUTES { Sid: PSID, Attributes } }
    let user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let length = unsafe { GetLengthSid(user.User.Sid) };
    if length == 0 {
        return None;
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(user.User.Sid.0.cast::<u8>(), length as usize) };
    Sid::from_bytes(bytes).ok()
}

fn token_integrity_rid(token: HANDLE) -> Option<u32> {
    let buffer = token_information(token, TokenIntegrityLevel)?;
    let label = unsafe { &*(buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()) };
    let length = unsafe { GetLengthSid(label.Label.Sid) };
    if length == 0 {
        return None;
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(label.Label.Sid.0.cast::<u8>(), length as usize) };
    peer_auth::integrity_rid_from_sid_bytes(bytes).ok()
}

fn token_u32(
    token: HANDLE,
    class: windows::Win32::Security::TOKEN_INFORMATION_CLASS,
) -> Option<u32> {
    let buffer = token_information(token, class)?;
    if buffer.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes(buffer[..4].try_into().ok()?))
}

/// 读取一帧请求。返回 `Ok(None)` 表示对端在发完一帧前关闭、超时或出错。
fn read_frame(pipe: HANDLE) -> Result<Option<Vec<u8>>, PipeError> {
    let mut decoder = FrameDecoder::new();
    let mut chunk = vec![0u8; 16 * 1024];
    // 简单的空闲超时：单次读最多等待 IO_TIMEOUT。
    loop {
        let read = match read_with_timeout(pipe, &mut chunk, IO_TIMEOUT) {
            Ok(Some(read)) => read,
            Ok(None) => return Ok(None),
            Err(err) => return Err(err),
        };
        decoder.push(&chunk[..read]);
        match decoder.next_frame() {
            Ok(Some(frame)) => return Ok(Some(frame)),
            Ok(None) => {}
            Err(err) => return Err(err.into()),
        }
    }
}

/// 阻塞读，带超时。返回 `Ok(None)` 表示 EOF、超时或对端断开。
fn read_with_timeout(
    pipe: HANDLE,
    buffer: &mut [u8],
    timeout: Duration,
) -> Result<Option<usize>, PipeError> {
    let mut overlapped = OVERLAPPED::default();
    let event = unsafe { CreateEventW(None, true, false, PCWSTR::null())? };
    overlapped.hEvent = event;
    let mut read = 0u32;
    let completed =
        unsafe { ReadFile(pipe, Some(buffer), Some(&mut read), Some(&mut overlapped)).is_ok() };
    let outcome = if completed {
        Ok(Some(read as usize))
    } else if last_error() == ERROR_IO_PENDING {
        match unsafe {
            WaitForMultipleObjects(
                &[event],
                false,
                timeout.as_millis().try_into().unwrap_or(u32::MAX),
            )
        } {
            WAIT_OBJECT_0 => {
                let mut transferred = 0u32;
                match unsafe { GetOverlappedResult(pipe, &overlapped, &mut transferred, false) } {
                    Ok(()) => Ok(Some(transferred as usize)),
                    Err(err) => Err(err.into()),
                }
            }
            _ => {
                unsafe {
                    let _ = CancelIoEx(pipe, Some(&overlapped));
                }
                Ok(None)
            }
        }
    } else {
        Ok(None)
    };
    unsafe {
        let _ = CloseHandle(event);
    }
    outcome
}

/// 写一帧响应。
fn write_frame(pipe: HANDLE, frame: &[u8]) -> Result<(), PipeError> {
    let mut offset = 0usize;
    while offset < frame.len() {
        let mut written = 0u32;
        let ok = unsafe { WriteFile(pipe, Some(&frame[offset..]), Some(&mut written), None) };
        if !ok.is_ok() {
            return Err(PipeError::Io(io::Error::last_os_error()));
        }
        if written == 0 {
            return Err(PipeError::Io(io::Error::other("写入 0 字节")));
        }
        offset += written as usize;
    }
    Ok(())
}

/// 把当前进程令牌的用户 SID 转为字符串（安装时用于记录授权用户）。
pub fn current_process_user_sid() -> Result<String, PipeError> {
    let token = current_process_token()?;
    let sid = token_user_sid(token)
        .ok_or_else(|| PipeError::IdentityUnavailable("读取当前进程令牌用户失败".into()))?;
    unsafe {
        let _ = CloseHandle(token);
    }
    Ok(sid.to_string_sid())
}

fn current_process_token() -> Result<HANDLE, PipeError> {
    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(
            windows::Win32::System::Threading::GetCurrentProcess(),
            TOKEN_QUERY,
            &mut token,
        )?
    };
    Ok(token)
}

/// 供 `rf-daemon` 记录日志时使用的辅助函数：把对端拒绝原因格式化为字符串。
pub fn describe_rejection(rejection: &PeerRejection) -> String {
    rejection.to_string()
}
