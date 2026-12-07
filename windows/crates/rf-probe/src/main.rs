//! `rf-probe`：独立出口 IP 探针进程（对应 Swift `Sources/EgressProbe/main.swift`）。
//!
//! 必须作为独立进程运行，才能与被围栏的应用走同一条出站路径（Windows 上经 VPN/WFP，或经
//! `--proxy` 指定的 mihomo 混合代理端口）。
//!
//! # 命令行
//!
//! ```text
//! rf-probe [--endpoint <url>]... [--timeout <secs>] [--proxy <host:port>]
//! ```
//!
//! 默认按顺序尝试 `api.ipify.org` → `ifconfig.me/ip` → `icanhazip.com`，第一个成功即返回。
//!
//! # 输出（单行 JSON）
//!
//! ```json
//! {"ip":"203.0.113.7","endpoint":"https://api.ipify.org?format=json","latencyMs":42,"error":null}
//! ```
//!
//! 全部失败时 `ip` 为 `null`、`error` 为最后一个错误，进程退出码为 1。

mod cli;
mod extract;
mod output;
mod runner;
mod url;

#[cfg(windows)]
mod winhttp;

use std::process::ExitCode;

use runner::Transport;

#[cfg(not(windows))]
use std::time::Duration;
#[cfg(not(windows))]
use runner::HttpResponse;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match cli::parse(&args) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("参数错误：{err}");
            return ExitCode::from(2);
        }
    };

    if config.help {
        print_help();
        return ExitCode::SUCCESS;
    }
    if config.version {
        println!("rf-probe {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let transport = create_transport(config.proxy.clone());
    let outcome = runner::run(transport.as_ref(), &config.endpoints, config.timeout);
    let success = outcome.success();
    let output = output::ProbeOutput::from(outcome);
    println!("{}", output.to_json());

    if success {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn print_help() {
    println!(
        "rf-probe {} — RouteFence 出口 IP 探针\n\n\
用法：\n  \
rf-probe [--endpoint <url>]... [--timeout <secs>] [--proxy <host:port>]\n\n\
默认端点（按顺序回退）：\n  {}\n\n\
--proxy 指定 mihomo 混合代理端口（如 127.0.0.1:7890）；不指定则直连、忽略系统代理。",
        env!("CARGO_PKG_VERSION"),
        cli::DEFAULT_ENDPOINTS.join("\n  ")
    );
}

#[cfg(windows)]
fn create_transport(proxy: Option<String>) -> Box<dyn Transport> {
    Box::new(winhttp::WinHttpTransport::new(proxy))
}

#[cfg(not(windows))]
fn create_transport(_proxy: Option<String>) -> Box<dyn Transport> {
    Box::new(UnavailableTransport)
}

/// 非 Windows 平台占位：编译通过用，运行时报告不可用。
#[cfg(not(windows))]
struct UnavailableTransport;

#[cfg(not(windows))]
impl Transport for UnavailableTransport {
    fn get(&self, _url: &str, _timeout: Duration) -> Result<HttpResponse, String> {
        Err("EgressProbe 的 HTTP 客户端仅在 Windows 上可用".into())
    }
}
