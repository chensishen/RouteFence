//! 命令行解析与守护设置（纯函数，可在 macOS 上测试）。
//!
//! 子命令与 macOS 版的安装器对应关系：
//!
//! | 子命令 | 作用 |
//! |---|---|
//! | `install` | 把服务程序放到 `%ProgramFiles%\RouteFence\`，注册 `RouteFenceGuardian` 服务（按需启动），记录授权用户 SID 与心跳超时 |
//! | `uninstall` | 停止并删除服务、清除 WFP Provider/子层/残留过滤器、删除安装记录 |
//! | `run` | 作为 Windows 服务运行（由服务控制管理器启动时使用） |

use std::time::Duration;

/// 心跳超时的默认值（秒）。
///
/// GUI 每 2 秒轮询一次状态，30 秒可容忍 15 次连续漏检；超过即视为 GUI 已消失，
/// 守护进入 `paused` 并撤销阻断（失效安全的取捨，见 `engine.rs`）。
pub const DEFAULT_HEARTBEAT_TIMEOUT_SECS: u64 = 30;
/// 心跳超时下限。
pub const MIN_HEARTBEAT_TIMEOUT_SECS: u64 = 5;
/// 心跳超时上限。
pub const MAX_HEARTBEAT_TIMEOUT_SECS: u64 = 3600;

/// 命令行子命令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Install { heartbeat_timeout: Duration },
    Uninstall,
    Run { heartbeat_timeout: Duration },
    Version,
    Help,
}

/// 解析错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    UnknownCommand(String),
    UnknownOption(String),
    MissingValue(String),
    InvalidSeconds(String),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::UnknownCommand(command) => write!(f, "未知子命令：{command}（可用：install / uninstall / run）"),
            CliError::UnknownOption(option) => write!(f, "未知选项：{option}"),
            CliError::MissingValue(option) => write!(f, "选项 {option} 缺少取值"),
            CliError::InvalidSeconds(value) => write!(
                f,
                "心跳超时必须是 {MIN_HEARTBEAT_TIMEOUT_SECS}–{MAX_HEARTBEAT_TIMEOUT_SECS} 之间的整数秒：{value}"
            ),
        }
    }
}

/// 解析命令行。`args` 不含程序名。
pub fn parse(args: &[String]) -> Result<Command, CliError> {
    let mut iter = args.iter().skip_while(|arg| arg.as_str() == "--").peekable();
    let Some(command) = iter.next() else {
        return Ok(Command::Help);
    };
    match command.as_str() {
        "--version" | "-V" | "version" => Ok(Command::Version),
        "--help" | "-h" | "help" => Ok(Command::Help),
        "install" | "uninstall" | "run" => {
            let mut seconds = DEFAULT_HEARTBEAT_TIMEOUT_SECS;
            while let Some(arg) = iter.next() {
                let (name, inline) = match arg.split_once('=') {
                    Some((name, value)) => (name, Some(value.to_string())),
                    None => (arg.as_str(), None),
                };
                match name {
                    // 只有 install / run 接受心跳超时；uninstall 不接受任何选项。
                    "--heartbeat-timeout-seconds" if command.as_str() != "uninstall" => {
                        let value = match inline {
                            Some(value) => value,
                            None => iter.next().cloned().ok_or_else(|| CliError::MissingValue(name.into()))?,
                        };
                        seconds = parse_seconds(&value)?;
                    }
                    other => return Err(CliError::UnknownOption(other.to_string())),
                }
            }
            let heartbeat_timeout = Duration::from_secs(seconds);
            match command.as_str() {
                "install" => Ok(Command::Install { heartbeat_timeout }),
                "uninstall" => Ok(Command::Uninstall),
                _ => Ok(Command::Run { heartbeat_timeout }),
            }
        }
        other => Err(CliError::UnknownCommand(other.to_string())),
    }
}

fn parse_seconds(value: &str) -> Result<u64, CliError> {
    let seconds: u64 = value.trim().parse().map_err(|_| CliError::InvalidSeconds(value.to_string()))?;
    if !(MIN_HEARTBEAT_TIMEOUT_SECS..=MAX_HEARTBEAT_TIMEOUT_SECS).contains(&seconds) {
        return Err(CliError::InvalidSeconds(value.to_string()));
    }
    Ok(seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_and_subcommands() {
        assert_eq!(parse(&args(&["install"])), Ok(Command::Install {
            heartbeat_timeout: Duration::from_secs(DEFAULT_HEARTBEAT_TIMEOUT_SECS)
        }));
        assert_eq!(parse(&args(&["uninstall"])), Ok(Command::Uninstall));
        assert_eq!(parse(&args(&["run"])), Ok(Command::Run {
            heartbeat_timeout: Duration::from_secs(DEFAULT_HEARTBEAT_TIMEOUT_SECS)
        }));
        assert_eq!(parse(&args(&["--version"])), Ok(Command::Version));
        assert_eq!(parse(&args(&["help"])), Ok(Command::Help));
        assert_eq!(parse(&[]), Ok(Command::Help));
    }

    #[test]
    fn heartbeat_timeout_accepts_both_spellings_and_bounds() {
        assert_eq!(parse(&args(&["run", "--heartbeat-timeout-seconds", "60"])), Ok(Command::Run {
            heartbeat_timeout: Duration::from_secs(60)
        }));
        assert_eq!(parse(&args(&["install", "--heartbeat-timeout-seconds=120"])), Ok(Command::Install {
            heartbeat_timeout: Duration::from_secs(120)
        }));
        for bad in ["4", "3601", "abc", "", "-5", "1.5"] {
            assert!(matches!(
                parse(&args(&["run", "--heartbeat-timeout-seconds", bad])),
                Err(CliError::InvalidSeconds(_))
            ), "{bad}");
        }
    }

    #[test]
    fn rejects_unknown_commands_and_options() {
        assert!(matches!(parse(&args(&["serve"])), Err(CliError::UnknownCommand(_))));
        assert!(matches!(parse(&args(&["run", "--nope"])), Err(CliError::UnknownOption(_))));
        assert!(matches!(parse(&args(&["run", "--heartbeat-timeout-seconds"])), Err(CliError::MissingValue(_))));
        // uninstall 不接受心跳超时参数。
        assert!(matches!(parse(&args(&["uninstall", "--heartbeat-timeout-seconds=10"])), Err(CliError::UnknownOption(_))));
    }
}
