//! WinHTTP 传输层（仅 `cfg(windows)`）。用系统自带 WinHTTP 访问 HTTPS 出口 IP 服务，无需第三方 TLS。
//!
//! - 指定 `--proxy` 时以 `WINHTTP_ACCESS_TYPE_NAMED_PROXY` 走 mihomo 混合代理端口（HTTP 代理）；
//! - 未指定时用 `WINHTTP_ACCESS_TYPE_NO_PROXY`（直连），**不读取系统代理设置**，使探针反映
//!   应用真实的出站路径；
//! - `https` 请求带 `WINHTTP_FLAG_SECURE`。

use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::GetLastError;
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY,
    WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE,
};

use crate::runner::{HttpResponse, Transport};
use crate::url::parse_http_url;

/// 响应体上限（4 MiB），防止恶意/异常响应耗尽内存。
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

pub struct WinHttpTransport {
    /// 已规范化的 `host:port` 代理；`None` 表示直连、忽略系统代理。
    proxy: Option<String>,
}

impl WinHttpTransport {
    pub fn new(proxy: Option<String>) -> Self {
        Self { proxy }
    }
}

impl Transport for WinHttpTransport {
    fn get(&self, url: &str, timeout: Duration) -> Result<HttpResponse, String> {
        let parsed = parse_http_url(url)?;
        unsafe { do_request(&parsed, &self.proxy, timeout) }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error(context: &str) -> String {
    let code = unsafe { GetLastError().0 };
    format!("{context} 失败，Win32 错误 {code}")
}

unsafe fn do_request(
    parsed: &crate::url::ParsedUrl,
    proxy: &Option<String>,
    timeout: Duration,
) -> Result<HttpResponse, String> {
    let agent = wide("RouteFence-EgressProbe/1.0");
    let proxy_wide = proxy.as_ref().map(|p| wide(p));
    let (access_type, proxy_ptr) = match &proxy_wide {
        Some(p) => (WINHTTP_ACCESS_TYPE_NAMED_PROXY, PCWSTR(p.as_ptr())),
        None => (WINHTTP_ACCESS_TYPE_NO_PROXY, PCWSTR::null()),
    };

    let session = unsafe {
        WinHttpOpen(
            PCWSTR(agent.as_ptr()),
            access_type,
            proxy_ptr,
            PCWSTR::null(),
            0,
        )
    };
    if session.is_null() {
        return Err(last_error("WinHttpOpen"));
    }

    // 结果统一走这个闭包，保证任意路径都关闭已打开的句柄。
    let result = (|| -> Result<HttpResponse, String> {
        let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
        let _ = unsafe { WinHttpSetTimeouts(session, millis, millis, millis, millis) };

        let host = wide(&parsed.host);
        let connect = unsafe { WinHttpConnect(session, PCWSTR(host.as_ptr()), parsed.port, 0) };
        if connect.is_null() {
            return Err(last_error("WinHttpConnect"));
        }

        let output = (|| -> Result<HttpResponse, String> {
            let verb = wide("GET");
            let path = wide(&parsed.path);
            let flags = if parsed.secure {
                WINHTTP_FLAG_SECURE
            } else {
                WINHTTP_OPEN_REQUEST_FLAGS(0)
            };
            let request = unsafe {
                WinHttpOpenRequest(
                    connect,
                    PCWSTR(verb.as_ptr()),
                    PCWSTR(path.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    std::ptr::null(),
                    flags,
                )
            };
            if request.is_null() {
                return Err(last_error("WinHttpOpenRequest"));
            }

            let inner = (|| -> Result<HttpResponse, String> {
                let started = Instant::now();
                unsafe { WinHttpSendRequest(request, None, None, 0, 0, 0) }
                    .map_err(|err| format!("WinHttpSendRequest 失败：{err}"))?;
                unsafe { WinHttpReceiveResponse(request, std::ptr::null_mut()) }
                    .map_err(|err| format!("WinHttpReceiveResponse 失败：{err}"))?;

                let mut status_code: u32 = 0;
                let mut length: u32 = std::mem::size_of::<u32>() as u32;
                let status = if unsafe {
                    WinHttpQueryHeaders(
                        request,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        PCWSTR::null(),
                        Some(&mut status_code as *mut u32 as *mut core::ffi::c_void),
                        &mut length,
                        std::ptr::null_mut(),
                    )
                }
                .is_ok()
                {
                    status_code as u16
                } else {
                    0
                };

                let mut body: Vec<u8> = Vec::new();
                loop {
                    let mut available: u32 = 0;
                    if unsafe { WinHttpQueryDataAvailable(request, &mut available) }.is_err() {
                        break;
                    }
                    if available == 0 {
                        break;
                    }
                    let mut chunk = vec![0u8; available as usize];
                    let mut read: u32 = 0;
                    if unsafe {
                        WinHttpReadData(
                            request,
                            chunk.as_mut_ptr() as *mut core::ffi::c_void,
                            available,
                            &mut read,
                        )
                    }
                    .is_err()
                    {
                        break;
                    }
                    if read == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..read as usize]);
                    if body.len() >= MAX_BODY_BYTES {
                        break;
                    }
                }

                Ok(HttpResponse {
                    status,
                    body: String::from_utf8_lossy(&body).into_owned(),
                    latency_ms: started.elapsed().as_millis() as u64,
                })
            })();

            unsafe {
                let _ = WinHttpCloseHandle(request);
            }
            inner
        })();

        unsafe {
            let _ = WinHttpCloseHandle(connect);
        }
        output
    })();

    unsafe {
        let _ = WinHttpCloseHandle(session);
    }
    result
}
