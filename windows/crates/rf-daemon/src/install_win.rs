//! `install` / `uninstall` 子命令的 Windows 实装（仅 `cfg(windows)`）。
//!
//! - **install**：要求管理员权限；把本可执行文件复制到 `%ProgramFiles%\RouteFence\rf-daemon.exe`；
//!   以服务名 [`SERVICE_NAME`]、启动类型 `SERVICE_DEMAND_START`（按需启动）注册服务，二进制路径
//!   带上 `run` 子命令；把当前（管理员）用户 SID 与心跳超时写入
//!   `%ProgramData%\RouteFence\guardian.json` 作为授权用户记录。
//! - **uninstall**：要求管理员权限；停止并删除服务；打开 WFP 引擎删除持久 Provider/子层与
//!   残留过滤器；删除安装记录。

use std::mem;
use std::time::Duration;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, HANDLE,
};
use windows::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW,
    ChangeServiceConfigW, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS,
    SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_STATUS,
    SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use rf_proto::pipe_win;

use crate::install_config::{self, InstallConfig};
use crate::service_win::{SERVICE_DISPLAY_NAME, SERVICE_NAME};
use crate::wfp_win::WfpBackend;

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 从 `windows::core::Error` 取出 Win32 错误码（`HRESULT_FROM_WIN32` 的低 16 位）。
fn win32_code(err: &windows::core::Error) -> u32 {
    (err.code().0 as u32) & 0xFFFF
}

/// 当前进程是否以管理员（提升）权限运行。
pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut core::ffi::c_void),
            mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

fn require_elevated(action: &str) -> Result<(), String> {
    if is_elevated() {
        Ok(())
    } else {
        Err(format!(
            "{action} 需要管理员权限。请以管理员身份运行（右键 → 以管理员身份运行，或从提升的命令提示符执行）。"
        ))
    }
}

/// 把当前可执行文件复制到 `%ProgramFiles%\RouteFence\rf-daemon.exe`，返回目标路径。
fn install_binary() -> Result<String, String> {
    let current = std::env::current_exe().map_err(|err| format!("无法确定当前可执行文件路径：{err}"))?;
    let program_files = std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".into());
    let dir = install_config::install_dir(&program_files);
    std::fs::create_dir_all(&dir).map_err(|err| format!("无法创建安装目录 {dir}：{err}"))?;
    let target = format!("{dir}\\rf-daemon.exe");
    let same = current
        .to_string_lossy()
        .eq_ignore_ascii_case(&target);
    if !same {
        std::fs::copy(&current, &target)
            .map_err(|err| format!("无法复制可执行文件到 {target}：{err}"))?;
    }
    Ok(target)
}

fn register_service(binary_path: &str) -> Result<(), String> {
    let binary = format!("\"{binary_path}\" run");
    let name = wide(SERVICE_NAME);
    let display = wide(SERVICE_DISPLAY_NAME);
    let binw = wide(&binary);

    let scm = unsafe {
        OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CREATE_SERVICE)
            .map_err(|err| format!("无法打开服务控制管理器（需要管理员权限）：{err}"))?
    };

    let created = unsafe {
        CreateServiceW(
            scm,
            PCWSTR(name.as_ptr()),
            PCWSTR(display.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(binw.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    };

    let result = match created {
        Ok(handle) => {
            unsafe {
                let _ = CloseServiceHandle(handle);
            }
            Ok(())
        }
        Err(err) if win32_code(&err) == ERROR_SERVICE_EXISTS.0 => {
            // 服务已存在：更新其二进制路径与启动类型。
            let handle = unsafe { OpenServiceW(scm, PCWSTR(name.as_ptr()), SERVICE_ALL_ACCESS) }
                .map_err(|err| format!("服务已存在但无法打开：{err}"))?;
            let changed = unsafe {
                ChangeServiceConfigW(
                    handle,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_DEMAND_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(binw.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR(display.as_ptr()),
                )
            };
            unsafe {
                let _ = CloseServiceHandle(handle);
            }
            changed.map_err(|err| format!("无法更新已存在服务的配置：{err}"))
        }
        Err(err) => Err(format!("CreateServiceW 失败：{err}")),
    };

    unsafe {
        let _ = CloseServiceHandle(scm);
    }
    result
}

fn write_install_config(heartbeat_timeout: Duration) -> Result<(), String> {
    let program_data = std::env::var("ProgramData").unwrap_or_default();
    let path = install_config::install_config_path(&program_data);
    if let Some(parent) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(parent).map_err(|err| format!("无法创建目录 {parent:?}：{err}"))?;
    }
    let sid = pipe_win::current_process_user_sid()
        .map_err(|err| format!("无法读取当前用户 SID：{err}"))?;
    let config = InstallConfig::new(sid, heartbeat_timeout.as_secs()).validate()?;
    std::fs::write(&path, config.to_json()).map_err(|err| format!("无法写入安装记录 {path}：{err}"))?;
    Ok(())
}

/// `install` 子命令：复制程序、注册服务、写入安装记录。
pub fn install(heartbeat_timeout: Duration) -> Result<(), String> {
    require_elevated("install")?;
    let binary = install_binary()?;
    register_service(&binary)?;
    write_install_config(heartbeat_timeout)?;
    println!(
        "已安装服务 {SERVICE_NAME}（按需启动）。\n程序：{binary}\n请由 GUI 或 `sc start {SERVICE_NAME}` 启动。"
    );
    Ok(())
}

/// `uninstall` 子命令：停止并删除服务、清理 WFP 对象、删除安装记录。
pub fn uninstall() -> Result<(), String> {
    require_elevated("uninstall")?;
    let name = wide(SERVICE_NAME);

    let scm = unsafe {
        OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|err| format!("无法打开服务控制管理器（需要管理员权限）：{err}"))?
    };

    let service = unsafe { OpenServiceW(scm, PCWSTR(name.as_ptr()), SERVICE_ALL_ACCESS) };
    match service {
        Ok(handle) => {
            // 先请求停止（忽略失败：可能本来就未运行）。
            let mut status: SERVICE_STATUS = unsafe { mem::zeroed() };
            unsafe {
                let _ = ControlService(handle, SERVICE_CONTROL_STOP, &mut status);
            }
            unsafe {
                let _ = DeleteService(handle);
                let _ = CloseServiceHandle(handle);
            }
        }
        Err(err) if win32_code(&err) == ERROR_SERVICE_DOES_NOT_EXIST.0 => {
            // 服务本就不存在，继续清理 WFP 与安装记录。
        }
        Err(err) => {
            unsafe {
                let _ = CloseServiceHandle(scm);
            }
            return Err(format!("无法打开服务 {SERVICE_NAME}：{err}"));
        }
    }

    unsafe {
        let _ = CloseServiceHandle(scm);
    }

    // 清理 WFP：删除持久 Provider、子层与残留过滤器。
    let backend = WfpBackend::open_for_cleanup()?;
    backend.remove_all_objects()?;
    drop(backend);

    // 删除安装记录。
    let program_data = std::env::var("ProgramData").unwrap_or_default();
    let config_path = install_config::install_config_path(&program_data);
    let _ = std::fs::remove_file(&config_path);

    println!("已卸载服务 {SERVICE_NAME} 并清理 WFP Provider/过滤器。");
    Ok(())
}
