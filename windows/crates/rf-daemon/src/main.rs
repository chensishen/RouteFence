//! `rf-daemon` 命令行入口。
//!
//! | 子命令 | 作用 |
//! |---|---|
//! | `install [--heartbeat-timeout-seconds N]` | 复制程序到 `%ProgramFiles%\RouteFence\`、注册 `RouteFenceGuardian` 服务、记录授权用户 SID（需管理员） |
//! | `uninstall` | 停止并删除服务、清理 WFP Provider/过滤器、删除安装记录（需管理员） |
//! | `run [--heartbeat-timeout-seconds N]` | 作为 Windows 服务运行（由 SCM 启动调用） |
//! | `--version` / `--help` | 版本/帮助 |
//!
//! 在非 Windows 平台上仅解析参数并编译通过（用于 `cargo test --workspace`），实际服务逻辑全部
//! 在 `cfg(windows)` 模块里。

use std::process::ExitCode;
use std::time::Duration;

use rf_daemon::settings::{self, Command};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match settings::parse(&args) {
        Ok(Command::Version) => {
            println!("rf-daemon {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::Help) => {
            print_help();
            ExitCode::SUCCESS
        }
        Ok(Command::Install { heartbeat_timeout }) => dispatch_install(heartbeat_timeout),
        Ok(Command::Uninstall) => dispatch_uninstall(),
        Ok(Command::Run { heartbeat_timeout }) => dispatch_run(heartbeat_timeout),
        Err(err) => {
            eprintln!("参数错误：{err}");
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    println!(
        "rf-daemon {} — RouteFence Windows 断网守护服务\n\n\
用法：\n  \
rf-daemon install [--heartbeat-timeout-seconds N]   安装为 Windows 服务（需管理员，按需启动）\n  \
rf-daemon uninstall                                 卸载服务并清理 WFP（需管理员）\n  \
rf-daemon run [--heartbeat-timeout-seconds N]       作为服务运行（由 SCM 调用）\n  \
rf-daemon --version                                 显示版本\n\n\
命名管道：\\\\.\\pipe\\routeguard-daemon\n\
心跳超时默认 {} 秒（范围 {}-{}）。",
        env!("CARGO_PKG_VERSION"),
        settings::DEFAULT_HEARTBEAT_TIMEOUT_SECS,
        settings::MIN_HEARTBEAT_TIMEOUT_SECS,
        settings::MAX_HEARTBEAT_TIMEOUT_SECS
    );
}

#[cfg(windows)]
fn dispatch_install(heartbeat_timeout: Duration) -> ExitCode {
    match rf_daemon::install_win::install(heartbeat_timeout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("安装失败：{err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn dispatch_uninstall() -> ExitCode {
    match rf_daemon::install_win::uninstall() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("卸载失败：{err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn dispatch_run(heartbeat_timeout: Duration) -> ExitCode {
    rf_daemon::service_win::run_service(heartbeat_timeout);
    ExitCode::SUCCESS
}

#[cfg(not(windows))]
fn dispatch_install(_heartbeat_timeout: Duration) -> ExitCode {
    eprintln!("rf-daemon 的 install 子命令仅在 Windows 上可用。");
    ExitCode::FAILURE
}

#[cfg(not(windows))]
fn dispatch_uninstall() -> ExitCode {
    eprintln!("rf-daemon 的 uninstall 子命令仅在 Windows 上可用。");
    ExitCode::FAILURE
}

#[cfg(not(windows))]
fn dispatch_run(_heartbeat_timeout: Duration) -> ExitCode {
    eprintln!("rf-daemon 的 run 子命令仅在 Windows 上可用。");
    ExitCode::FAILURE
}
