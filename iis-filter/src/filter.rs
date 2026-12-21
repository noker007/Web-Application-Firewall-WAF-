//! IIS ISAPI 过滤器：在 IIS 工作进程里对每个请求套用 WAF 规则，命中即返回 403。
//!
//! 结构体布局与 httpfilt.h 一致（mingw-w64 的头文件是权威参考）。
//! 配置与日志都放在 DLL 所在目录：
//!   waf_rules.json  规则（控制台「IIS 实时拦截模块」里导出/安装时写入）
//!   allow_ips.txt   放行的 IP / CIDR，每行一个
//!   waf_blocks.log  拦截记录（epoch 秒 \t IP \t 方法 \t URL \t 规则）
//!
//! 该模块是用户态 ISAPI 过滤器，不包含内核驱动。

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::OnceLock;

use crate::rules::{self, Sig};

type Bool = i32;
type Pfc = *mut HttpFilterContext;

// ---- ISAPI 结构体（与 httpfilt.h 对应）

#[repr(C)]
pub struct HttpFilterContext {
    pub cb_size: u32,
    pub revision: u32,
    pub server_context: *mut c_void,
    pub ul_reserved: u32,
    pub f_is_secure_port: Bool,
    pub p_filter_context: *mut c_void,
    pub get_server_variable: Option<unsafe extern "system" fn(Pfc, *mut i8, *mut c_void, *mut u32) -> Bool>,
    pub add_response_headers: Option<unsafe extern "system" fn(Pfc, *mut i8, u32) -> Bool>,
    pub write_client: Option<unsafe extern "system" fn(Pfc, *mut c_void, *mut u32, u32) -> Bool>,
    pub alloc_mem: Option<unsafe extern "system" fn(Pfc, u32, u32) -> *mut c_void>,
    pub server_support_function: Option<unsafe extern "system" fn(Pfc, u32, *mut c_void, usize, usize) -> Bool>,
}

#[repr(C)]
pub struct HttpFilterPreprocHeaders {
    pub get_header: Option<unsafe extern "system" fn(Pfc, *mut i8, *mut c_void, *mut u32) -> Bool>,
    pub set_header: Option<unsafe extern "system" fn(Pfc, *mut i8, *mut i8) -> Bool>,
    pub add_header: Option<unsafe extern "system" fn(Pfc, *mut i8, *mut i8) -> Bool>,
    pub http_status: u32,
    pub dw_reserved: u32,
}

#[repr(C)]
pub struct HttpFilterVersion {
    pub dw_server_filter_version: u32,
    pub dw_filter_version: u32,
    pub lpsz_filter_desc: [u8; 257],
    pub dw_flags: u32,
}

// ---- 常量（httpfilt.h）

const HTTP_FILTER_REVISION: u32 = 0x0006_0000; // MAKELONG(0, 6)
const SF_NOTIFY_SECURE_PORT: u32 = 0x0000_0001;
const SF_NOTIFY_NONSECURE_PORT: u32 = 0x0000_0002;
const SF_NOTIFY_PREPROC_HEADERS: u32 = 0x0000_4000;
const SF_NOTIFY_ORDER_HIGH: u32 = 0x0008_0000;
const SF_STATUS_REQ_FINISHED: u32 = 0x0800_0000;
const SF_STATUS_REQ_NEXT_NOTIFICATION: u32 = 0x0800_0002;
const SF_REQ_SEND_RESPONSE_HEADER: u32 = 0;

// ---- 配置（进程内只加载一次）

struct Config {
    sigs: Vec<Sig>,
    allow: Vec<String>,
    log_path: PathBuf,
}

static CONFIG: OnceLock<Option<Config>> = OnceLock::new();

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleFileNameW(h: *mut c_void, buf: *mut u16, size: u32) -> u32;
}

/// DLL 所在目录（配置与日志都放这里）。
fn dll_dir() -> PathBuf {
    let mut buf = [0u16; 512];
    let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    let s = String::from_utf16_lossy(&buf[..n as usize]);
    PathBuf::from(s).parent().map(|p| p.to_path_buf()).unwrap_or_default()
}

fn load_config() -> Option<Config> {
    let dir = dll_dir();
    let text = std::fs::read_to_string(dir.join("waf_rules.json")).ok()?;
    let sigs = rules::load_rules(&text).ok()?;
    let allow = std::fs::read_to_string(dir.join("allow_ips.txt"))
        .map(|t| {
            t.lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect()
        })
        .unwrap_or_default();
    Some(Config { sigs, allow, log_path: dir.join("waf_blocks.log") })
}

fn config() -> Option<&'static Config> {
    CONFIG.get_or_init(load_config).as_ref()
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn log_block(cfg: &Config, ip: &str, method: &str, url: &str, rule: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&cfg.log_path) {
        let _ = writeln!(f, "{}\t{}\t{}\t{}\t{}", now_secs(), ip, method, url, rule);
    }
}

unsafe fn server_var(ctx: &HttpFilterContext, name: &str) -> String {
    let Some(f) = ctx.get_server_variable else { return String::new() };
    let mut buf = [0u8; 1024];
    let mut len = buf.len() as u32;
    let mut name_z = name.as_bytes().to_vec();
    name_z.push(0);
    let ok = f(
        ctx as *const HttpFilterContext as Pfc,
        name_z.as_ptr() as *mut i8,
        buf.as_mut_ptr() as *mut c_void,
        &mut len,
    );
    if ok == 0 {
        return String::new();
    }
    let n = (len as usize).min(buf.len());
    String::from_utf8_lossy(&buf[..n]).trim_end_matches('\0').to_string()
}

/// 返回 403 拦截页。
unsafe fn send_forbidden(pfc: Pfc, ctx: &HttpFilterContext) {
    let body = b"<html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1><p>Request blocked by WebGuard WAF.</p></body></html>";
    let headers = format!("Content-Type: text/html\r\nContent-Length: {}\r\n\r\n", body.len());
    if let Some(ssf) = ctx.server_support_function {
        let mut h = headers.into_bytes();
        h.push(0);
        let status = b"403 Forbidden\0";
        ssf(
            pfc,
            SF_REQ_SEND_RESPONSE_HEADER,
            status.as_ptr() as *mut c_void,
            0,
            h.as_ptr() as usize,
        );
    }
    if let Some(wc) = ctx.write_client {
        let mut n = body.len() as u32;
        wc(pfc, body.as_ptr() as *mut c_void, &mut n, 0);
    }
}

// ---- ISAPI 导出入口

#[no_mangle]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetFilterVersion(pver: *mut HttpFilterVersion) -> Bool {
    if pver.is_null() {
        return 0;
    }
    let ver = &mut *pver;
    ver.dw_server_filter_version = HTTP_FILTER_REVISION;
    ver.dw_filter_version = HTTP_FILTER_REVISION;
    let desc = b"WebGuard WAF ISAPI filter\0";
    for (i, b) in desc.iter().enumerate() {
        ver.lpsz_filter_desc[i] = *b;
    }
    ver.dw_flags = SF_NOTIFY_SECURE_PORT
        | SF_NOTIFY_NONSECURE_PORT
        | SF_NOTIFY_PREPROC_HEADERS
        | SF_NOTIFY_ORDER_HIGH;
    1
}

#[no_mangle]
#[allow(non_snake_case)]
pub unsafe extern "system" fn HttpFilterProc(pfc: Pfc, notification: u32, pv: *mut c_void) -> u32 {
    if notification != SF_NOTIFY_PREPROC_HEADERS || pfc.is_null() || pv.is_null() {
        return SF_STATUS_REQ_NEXT_NOTIFICATION;
    }
    let Some(cfg) = config() else {
        // 没有规则文件时放行（fail-open），避免把站点整个打死
        return SF_STATUS_REQ_NEXT_NOTIFICATION;
    };
    let ctx = &*pfc;
    let pre = &*(pv as *mut HttpFilterPreprocHeaders);
    let Some(get_header) = pre.get_header else {
        return SF_STATUS_REQ_NEXT_NOTIFICATION;
    };

    let remote = server_var(ctx, "REMOTE_ADDR");
    if cfg.allow.iter().any(|a| rules::ip_match(a, &remote)) {
        return SF_STATUS_REQ_NEXT_NOTIFICATION;
    }

    let mut url_buf = [0u8; 8192];
    let mut url_len = url_buf.len() as u32;
    if get_header(
        pfc,
        b"url\0".as_ptr() as *mut i8,
        url_buf.as_mut_ptr() as *mut c_void,
        &mut url_len,
    ) == 0
    {
        return SF_STATUS_REQ_NEXT_NOTIFICATION;
    }
    let n = (url_len as usize).min(url_buf.len());
    let url = String::from_utf8_lossy(&url_buf[..n]).to_string();
    if url.is_empty() {
        return SF_STATUS_REQ_NEXT_NOTIFICATION;
    }
    let method = server_var(ctx, "REQUEST_METHOD");

    if let Some(sig) = rules::inspect(&cfg.sigs, &url, "") {
        log_block(cfg, &remote, &method, &url, &sig.rule);
        send_forbidden(pfc, ctx);
        return SF_STATUS_REQ_FINISHED;
    }
    SF_STATUS_REQ_NEXT_NOTIFICATION
}
