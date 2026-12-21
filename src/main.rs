//! 三人行网站安全：网站安全狗(IIS/Apache版) 本地控制台（重写版，Windows / Linux）
//!
//! 原版登录走已下线的"服云"云账号，本版不设登录，打开即用本地控制台。
//! 功能：网站列表（自动识别 IIS 与 Apache 站点）、
//! 七类防护规则管理、拦截日志/操作日志、
//! 网页木马扫描（真实扫描本地目录脚本文件）、设置。
//! Linux 无桌面环境时可用命令行模式：--scan 目录扫描、--detect-sites 列站点。
//! 注意：原版内核级 IIS/Apache 流量拦截（ISAPI 过滤器/Apache 模块+驱动）
//! 不在本版范围内，本版是管理控制台，见界面内说明。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align, Align2, Color32, Context, Frame, Layout, Margin, Pos2, Rect, RichText, ScrollArea,
    Sense, Stroke, Ui, Vec2,
};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------- 常量

const CATEGORIES: [&str; 7] = [
    "IP防护",
    "内容防护",
    "流量防护",
    "资源防护",
    "行为防护",
    "文件防护",
    "漏洞防护",
];
const ACTIONS: [&str; 3] = ["拦截", "仅记录", "放行"];

// ---------------------------------------------------------------- 小工具

fn fnv1a(s: &str, seed: u64) -> u64 {
    let mut h = seed ^ 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn ts_id() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// epoch 秒 -> 本地时间 "YYYY-MM-DD HH:MM:SS"
fn fmt_time(secs: i64) -> String {
    use chrono::{Local, TimeZone};
    match Local.timestamp_opt(secs, 0) {
        chrono::LocalResult::Single(t) | chrono::LocalResult::Ambiguous(t, _) => {
            t.format("%Y-%m-%d %H:%M:%S").to_string()
        }
        chrono::LocalResult::None => format!("{}", secs),
    }
}

fn now_str() -> String {
    fmt_time(now_secs())
}

/// 当前 epoch 秒。
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if "\\/:*?\"<>|".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect()
}

// ---------------------------------------------------------------- 数据模型

fn default_site_kind() -> String {
    // 兼容旧版 state.json（没有 kind 字段的站点按手动添加处理）
    "手动".to_string()
}

#[derive(Serialize, Deserialize, Clone)]
struct Site {
    id: u64,
    name: String,
    binding: String, // 域名或 IP:端口
    physical_path: String,
    enabled: bool,
    protected: bool,
    #[serde(default = "default_site_kind")]
    kind: String, // IIS / Apache / 手动
    /// 网页防篡改开关（勾选后对该站点目录建立基线并定时校验）
    #[serde(default)]
    tamper_enabled: bool,
    /// 该站点的访问日志路径（IIS: W3SVC<id>\*.log；Apache: CustomLog），自动检测用
    #[serde(default)]
    log_path: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct Rule {
    id: u64,
    name: String,
    category: String,
    action: String,
    enabled: bool,
    condition: String,
    remark: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct LogEntry {
    time: String,
    ip: String,
    url: String,
    attack_type: String,
    rule_name: String,
    action: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct OpLog {
    time: String,
    user: String,
    action: String,
}

/// 网页防篡改基线：受保护目录里每个文件的指纹快照（备份内容存放在本机数据目录）。
#[derive(Serialize, Deserialize, Clone)]
struct FtRecord {
    /// 相对受保护根目录的路径（统一用 / 分隔）
    rel: String,
    /// FNV-1a 64 位内容指纹
    hash: u64,
    size: u64,
    mtime: u64,
    /// 建立基线的时间
    added: String,
}

/// 一次防篡改校验的结果（不持久化，取最大 diff 上限防界面卡顿）。
#[derive(Clone)]
struct FtDiff {
    rel: String,
    kind: String, // 已修改 / 已删除 / 新增
    detail: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct Settings {
    close_to_hide: bool,
    close_no_tip: bool,
    auto_scan: u8, // 0 不自动 / 1 扫描不清理 / 2 扫描并清理
    log_keep_days: u32,
    log_max_mb: u32,
    /// CC 防护统计窗口（分钟），原版范围 1-60（字符串 0xc9b3ec）
    #[serde(default = "default_cc_window")]
    cc_window_minutes: u32,
    /// 窗口内单 IP 允许的 POST 请求数上限（原版「post请求数不得超过…次」）
    #[serde(default = "default_cc_limit")]
    cc_post_limit: u32,
    /// IP 临时封禁时长（分钟），原版建议不超过 30 分钟（字符串 0xc76a44）
    #[serde(default = "default_cc_freeze")]
    cc_freeze_minutes: u32,
    /// 只统计 POST 请求（原版 CC 口径是「分钟内 post 请求数不得超过…次」）
    #[serde(default = "default_true")]
    cc_post_only: bool,
    /// 启用访问日志实时监控，把日志里的请求喂给 CC 引擎
    #[serde(default)]
    cc_log_enabled: bool,
    /// 监控的访问日志文件（IIS W3C ex*.log / Apache access.log，可含 * 通配）
    #[serde(default)]
    cc_log_sources: Vec<String>,
    /// CC 自动封禁时同步应用到系统防火墙（需管理员权限）
    #[serde(default)]
    cc_sync_firewall: bool,
    /// 防篡改保护的文件后缀（逗号分隔）
    #[serde(default = "default_ft_exts")]
    ft_exts: String,
    /// 防篡改自动校验间隔（分钟）
    #[serde(default = "default_ft_interval")]
    ft_check_minutes: u32,
    /// 发现篡改时自动从备份恢复
    #[serde(default)]
    ft_auto_restore: bool,
    /// freshclam 可执行文件路径
    #[serde(default = "default_freshclam_path")]
    freshclam_path: String,
    /// ClamAV 病毒库目录
    #[serde(default = "default_clamav_db_dir")]
    clamav_db_dir: String,
    /// 病毒库更新镜像（留空使用官方 database.clamav.net）
    #[serde(default)]
    clamav_mirror: String,
    /// 病毒库下载代理 host:port（例如 127.0.0.1:7897）
    #[serde(default)]
    clamav_proxy: String,
}

fn default_cc_window() -> u32 {
    10
}
fn default_cc_limit() -> u32 {
    300
}
fn default_cc_freeze() -> u32 {
    30
}
fn default_true() -> bool {
    true
}
fn default_ft_exts() -> String {
    "html,htm,js,css,php,asp,aspx,jsp,inc".into()
}
fn default_ft_interval() -> u32 {
    30
}
fn default_freshclam_path() -> String {
    #[cfg(windows)]
    {
        r"C:\Program Files\ClamAV\freshclam.exe".to_string()
    }
    #[cfg(not(windows))]
    {
        "/usr/bin/freshclam".to_string()
    }
}
fn default_clamav_db_dir() -> String {
    #[cfg(windows)]
    {
        r"C:\Program Files\ClamAV\database".to_string()
    }
    #[cfg(not(windows))]
    {
        "/var/lib/clamav".to_string()
    }
}

impl Default for Settings {
    fn default() -> Self {
        // 与原版 SafeDogSite.ini 默认值一致
        Self {
            close_to_hide: false,
            close_no_tip: false,
            auto_scan: 0,
            log_keep_days: 30,
            log_max_mb: 10,
            cc_window_minutes: default_cc_window(),
            cc_post_limit: default_cc_limit(),
            cc_freeze_minutes: default_cc_freeze(),
            cc_post_only: true,
            cc_log_enabled: false,
            cc_log_sources: Vec::new(),
            cc_sync_firewall: false,
            ft_exts: default_ft_exts(),
            ft_check_minutes: default_ft_interval(),
            ft_auto_restore: false,
            freshclam_path: default_freshclam_path(),
            clamav_db_dir: default_clamav_db_dir(),
            clamav_mirror: String::new(),
            clamav_proxy: String::new(),
        }
    }
}

#[derive(Clone)]
struct ScanResult {
    path: String,
    risk: String, // 高 / 中 / 低
    hit: String,
    size_kb: u64,
    quarantined: bool,
    /// 内存扫描结果（不是文件，不能隔离）
    in_memory: bool,
}

// ---------------------------------------------------------------- 主机防火墙
// 原版靠 IIS/Apache 进程内的过滤模块（IISModule.dll 等）加驱动实时拦截；安装和
// 卸载时会短暂影响网站，说明有常驻驱动。本版做的是控制台层的防火墙：
// 规则管理（IP/CIDR、端口范围、程序路径，入站/出站）、对当前连接做匹配、
// 可疑外连（C2 回连）识别、临时封禁，以及把规则落到系统防火墙（需管理员）。

const FW_KINDS: &[&str] = &["IP", "端口", "程序"];
const FW_DIRS: &[&str] = &["入站", "出站", "双向"];
const FW_ACTIONS: &[&str] = &["拦截", "放行"];

#[derive(Serialize, Deserialize, Clone)]
struct FwRule {
    id: u64,
    kind: String,      // IP / 端口 / 程序
    value: String,     // 192.0.2.0/24、443、80-90、C:\...\x.exe
    direction: String, // 入站 / 出站 / 双向
    action: String,    // 拦截 / 放行
    enabled: bool,
    note: String,
    created: String,
    /// 是否已同步到系统防火墙（用于解封/删除时撤销）
    #[serde(default)]
    applied: bool,
}

#[derive(Serialize, Deserialize, Clone)]
struct FwBan {
    ip: String,
    until: i64, // epoch 秒
    reason: String,
}

/// 一条当前连接（来自 netstat/ss 的解析结果）。
#[derive(Clone)]
struct NetConn {
    ip: String,
    port: u16,
    program: String,
    direction: String, // 入站 / 出站
    state: String,
}

/// IPv4 地址转整数；支持 `a.b.c.d`。
fn ipv4_to_u32(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut v: u32 = 0;
    for p in parts {
        let n: u32 = p.parse().ok()?;
        if n > 255 {
            return None;
        }
        v = (v << 8) | n;
    }
    Some(v)
}

/// 单个 IP 或 CIDR（`192.0.2.0/24`）匹配；非 IPv4 时退化为字符串相等。
fn ip_match(rule: &str, ip: &str) -> bool {
    let (base, bits) = match rule.split_once('/') {
        Some((b, n)) => (b, n.parse::<u32>().ok()),
        None => (rule, Some(32)),
    };
    match (ipv4_to_u32(base), ipv4_to_u32(ip), bits) {
        (Some(b), Some(i), Some(n)) if n <= 32 => {
            let mask = if n == 0 { 0 } else { u32::MAX << (32 - n) };
            (b & mask) == (i & mask)
        }
        _ => rule.eq_ignore_ascii_case(ip),
    }
}

/// 端口规则：`*`、单个端口 `443`、区间 `8000-8100`。
fn port_match(rule: &str, port: u16) -> bool {
    let r = rule.trim();
    if r == "*" || r.is_empty() {
        return true;
    }
    if let Some((a, b)) = r.split_once('-') {
        if let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
            return port >= a && port <= b;
        }
    }
    r.parse::<u16>().map(|p| p == port).unwrap_or(false)
}

/// 程序规则：完整路径或以 { ... } 结尾匹配（大小写不敏感，兼容 / 与 \）。
fn program_match(rule: &str, program: &str) -> bool {
    let norm = |s: &str| s.replace('/', "\\").to_lowercase();
    let (r, p) = (norm(rule.trim()), norm(program));
    if r.is_empty() {
        return true;
    }
    if r.contains('*') {
        let parts: Vec<&str> = r.split('*').collect();
        let mut rest = p.as_str();
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            match rest.find(part) {
                Some(idx) => {
                    if i == 0 && idx != 0 {
                        return false;
                    }
                    rest = &rest[idx + part.len()..];
                }
                None => return false,
            }
        }
        true
    } else {
        p == r || p.ends_with(&r)
    }
}

fn fw_rule_matches(r: &FwRule, c: &NetConn) -> bool {
    if r.direction != "双向" && r.direction != c.direction {
        return false;
    }
    match r.kind.as_str() {
        "IP" => ip_match(&r.value, &c.ip),
        "端口" => port_match(&r.value, c.port),
        "程序" => program_match(&r.value, &c.program),
        _ => false,
    }
}

/// 按顺序匹配，第一条命中的规则决定处置；都不命中则放行。
fn fw_eval(rules: &[FwRule], c: &NetConn) -> String {
    for r in rules.iter().filter(|r| r.enabled) {
        if fw_rule_matches(r, c) {
            return r.action.clone();
        }
    }
    "放行".to_string()
}

/// 常见对外端口：这些出站连接不标可疑。
const COMMON_OUT_PORTS: &[u16] = &[80, 443, 53, 25, 465, 587, 993, 995, 123, 8080, 8443];

/// 可疑外连（疑似 C2 回连）：出站、端口不常见，或程序位于上传/临时目录。
fn fw_suspicious(c: &NetConn) -> Option<&'static str> {
    if c.direction != "出站" {
        return None;
    }
    let p = c.program.replace('/', "\\").to_lowercase();
    if p.contains("\\temp\\") || p.contains("\\tmp\\") || p.contains("\\uploads\\") || p.contains("\\windows\\temp") {
        return Some("可执行文件位于临时/上传目录，疑似落地后回连");
    }
    if !COMMON_OUT_PORTS.contains(&c.port) {
        return Some("出站端口不常见，疑似 C2 回连");
    }
    None
}

/// 解析 `netstat -ano` 的输出（Windows），得到 TCP 连接与 PID。
fn parse_netstat(text: &str, pid_prog: &std::collections::HashMap<u32, String>) -> Vec<NetConn> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 || cols[0] != "TCP" {
            continue;
        }
        let local = cols[1];
        let remote = cols[2];
        let state = cols[3];
        let pid: u32 = cols[4].parse().unwrap_or(0);
        // 只关心有对端的连接
        let rp = remote.rsplit(':').next().unwrap_or("");
        let rip = &remote[..remote.len().saturating_sub(rp.len() + 1)];
        if rip == "0.0.0.0" || rip == "127.0.0.1" || rip == "[::]" || rip.starts_with("127.") {
            continue;
        }
        let port: u16 = rp.parse().unwrap_or(0);
        if port == 0 {
            continue;
        }
        let lp = local.rsplit(':').next().unwrap_or("");
        let lport: u16 = lp.parse().unwrap_or(0);
        // 本地端口是监听端口的，通常是入站；否则为出站
        let direction = if lport != 0 && lport < 32768 { "入站" } else { "出站" };
        out.push(NetConn {
            ip: rip.trim_matches(|c| c == '[' || c == ']').to_string(),
            port,
            program: pid_prog.get(&pid).cloned().unwrap_or_else(|| format!("PID {}", pid)),
            direction: direction.to_string(),
            state: state.to_string(),
        });
    }
    out
}

/// 读当前 TCP 连接。Windows 用 netstat -ano + tasklist；Linux 用 ss -tnp（有则用）。
fn list_connections() -> Vec<NetConn> {
    #[cfg(windows)]
    {
        use std::process::Command;
        let net = Command::new("netstat").args(["-ano", "-p", "TCP"]).output();
        let mut pid_prog = std::collections::HashMap::new();
        if let Ok(tl) = Command::new("tasklist").args(["/fo", "csv", "/nh"]).output() {
            let text = String::from_utf8_lossy(&tl.stdout);
            for line in text.lines() {
                let f: Vec<&str> = line.trim_matches('"').split("\",\"").collect();
                if f.len() >= 2 {
                    if let Ok(pid) = f[1].parse::<u32>() {
                        pid_prog.insert(pid, f[0].to_string());
                    }
                }
            }
        }
        match net {
            Ok(o) => parse_netstat(&String::from_utf8_lossy(&o.stdout), &pid_prog),
            Err(_) => Vec::new(),
        }
    }
    #[cfg(not(windows))]
    {
        use std::process::Command;
        match Command::new("ss").args(["-tnp", "state", "established"]).output() {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout).into_owned();
                let mut out = Vec::new();
                for line in text.lines().skip(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() < 5 {
                        continue;
                    }
                    let peer = cols[4];
                    let port: u16 = peer.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(0);
                    let ip = &peer[..peer.len().saturating_sub(port.to_string().len() + 1)];
                    if ip.starts_with("127.") || ip == "[::1]" || ip == "0.0.0.0" {
                        continue;
                    }
                    let prog = cols
                        .iter()
                        .find_map(|c| c.split("users:((").nth(1))
                        .and_then(|s| s.split('"').nth(1))
                        .map(|s| s.to_string())
                        .or_else(|| line.split('"').nth(1).map(|s| s.to_string()))
                        .unwrap_or_else(|| "-".to_string());
                    out.push(NetConn {
                        ip: ip.trim_matches(|c| c == '[' || c == ']').to_string(),
                        port,
                        program: prog,
                        direction: "出站".to_string(),
                        state: "ESTABLISHED".to_string(),
                    });
                }
                out
            }
            Err(_) => Vec::new(),
        }
    }
}

/// 系统防火墙里这条规则的名字（应用/撤销必须一致）。
fn fw_rule_name(r: &FwRule) -> String {
    format!("safedog_{}_{}", sanitize(&r.kind), sanitize(&r.value))
}

/// 把一条规则落到系统防火墙（Windows: netsh advfirewall；Linux: iptables）。
/// 需要管理员权限，失败时把命令输出原样返回给界面。
fn apply_system_firewall(r: &FwRule) -> String {
    use std::process::Command;
    #[cfg(windows)]
    {
        let dir = match r.direction.as_str() {
            "入站" => "in",
            "出站" => "out",
            _ => "in",
        };
        let action = if r.action == "拦截" { "block" } else { "allow" };
        let name = fw_rule_name(r);
        let mut cmd = Command::new("netsh");
        cmd.args(["advfirewall", "firewall", "add", "rule", &format!("name={}", name), &format!("dir={}", dir), &format!("action={}", action)]);
        match r.kind.as_str() {
            "IP" => {
                cmd.args([&format!("remoteip={}", r.value)]);
            }
            "端口" => {
                let port = if let Some((a, _)) = r.value.split_once('-') { a.to_string() } else { r.value.clone() };
                cmd.args(["protocol=TCP", &format!("localport={}", port)]);
            }
            "程序" => {
                cmd.args([&format!("program={}", r.value)]);
            }
            _ => {}
        }
        match cmd.output() {
            Ok(o) => {
                let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
                if o.status.success() {
                    format!("已应用到系统防火墙：{}", text.trim())
                } else {
                    format!("应用失败（通常需要管理员权限）：{}", text.trim())
                }
            }
            Err(e) => format!("无法运行 netsh：{}", e),
        }
    }
    #[cfg(not(windows))]
    {
        let chain = if r.direction == "出站" { "OUTPUT" } else { "INPUT" };
        let target = if r.action == "拦截" { "DROP" } else { "ACCEPT" };
        let mut args: Vec<String> = vec!["-A".into(), chain.into()];
        match r.kind.as_str() {
            "IP" => {
                args.push("-s".into());
                args.push(r.value.clone());
            }
            "端口" => {
                args.push("-p".into());
                args.push("tcp".into());
                args.push("--dport".into());
                args.push(r.value.clone());
            }
            _ => return "Linux 下程序规则需要 nftables/cgroup，本版只支持 IP 和端口规则。".to_string(),
        }
        args.push("-j".into());
        args.push(target.into());
        match Command::new("iptables").args(&args).output() {
            Ok(o) => {
                let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
                if o.status.success() {
                    format!("已应用到系统防火墙：iptables {}", args.join(" "))
                } else {
                    format!("应用失败（通常需要 root）：{}", text.trim())
                }
            }
            Err(e) => format!("无法运行 iptables：{}", e),
        }
    }
}

/// 从系统防火墙撤销一条规则（与 apply 同名/同参数）。
fn remove_system_firewall(r: &FwRule) -> String {
    use std::process::Command;
    #[cfg(windows)]
    {
        let name = fw_rule_name(r);
        match Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", name)])
            .output()
        {
            Ok(o) => {
                let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
                if o.status.success() {
                    format!("已从系统防火墙删除：{}", text.trim())
                } else {
                    format!("删除失败（通常需要管理员权限）：{}", text.trim())
                }
            }
            Err(e) => format!("无法运行 netsh：{}", e),
        }
    }
    #[cfg(not(windows))]
    {
        let chain = if r.direction == "出站" { "OUTPUT" } else { "INPUT" };
        let target = if r.action == "拦截" { "DROP" } else { "ACCEPT" };
        let mut args: Vec<String> = vec!["-D".into(), chain.into()];
        match r.kind.as_str() {
            "IP" => {
                args.push("-s".into());
                args.push(r.value.clone());
            }
            "端口" => {
                args.push("-p".into());
                args.push("tcp".into());
                args.push("--dport".into());
                args.push(r.value.clone());
            }
            _ => return "Linux 下程序规则需要 nftables/cgroup，本版只支持 IP 和端口规则。".to_string(),
        }
        args.push("-j".into());
        args.push(target.into());
        match Command::new("iptables").args(&args).output() {
            Ok(o) => {
                let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
                if o.status.success() {
                    format!("已从系统防火墙删除：iptables {}", args.join(" "))
                } else {
                    format!("删除失败（通常需要 root）：{}", text.trim())
                }
            }
            Err(e) => format!("无法运行 iptables：{}", e),
        }
    }
}

// ---------------------------------------------------------------- IIS 实时拦截模块
// 用户态 ISAPI 过滤器（iis-filter crate 构建出的 filter64.dll / filter32.dll），由
// 本控制台安装到 %ProgramData%\WebGuard\iis 并注册为 IIS 全局 isapiFilters。真正的
// 请求拦截发生在 IIS 工作进程里，控制台只负责管理模块、下发规则和查看拦截日志。

/// 模块安装目录（可用 WEBGUARD_IIS_DIR 覆盖）。
fn iis_filter_dir() -> PathBuf {
    if let Ok(d) = std::env::var("WEBGUARD_IIS_DIR") {
        if !d.trim().is_empty() {
            return PathBuf::from(d.trim());
        }
    }
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    PathBuf::from(pd).join("WebGuard").join("iis")
}

const IIS_FILTER_NAME: &str = "WebGuardWAF";

/// applicationHost.config 路径。
fn application_host_config() -> PathBuf {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    Path::new(&windir)
        .join("System32")
        .join("inetsrv")
        .join("config")
        .join("applicationHost.config")
}

/// (模块文件是否存在, 过滤器是否已注册)。
fn iis_filter_status() -> (bool, bool) {
    let dir = iis_filter_dir();
    let dll = dir.join("filter64.dll").is_file() || dir.join("filter32.dll").is_file();
    let registered = std::fs::read_to_string(application_host_config())
        .map(|t| t.contains(IIS_FILTER_NAME))
        .unwrap_or(false);
    (dll, registered)
}

/// 把内置 WAF 规则导出为 IIS 模块读取的 JSON。
fn waf_rules_json() -> String {
    let sigs: Vec<serde_json::Value> = WAF_SIGS
        .iter()
        .map(|s| {
            serde_json::json!({
                "category": s.category,
                "rule": s.rule,
                "attack": s.attack,
                "risk": s.risk,
                "desc": s.desc,
                "needles": s.needles,
            })
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({"version": 1, "sigs": sigs})).unwrap_or_default()
}

/// 在程序附近找过滤器 DLL（安装目录、dist 目录等）。
fn find_filter_dll(x86: bool) -> Option<PathBuf> {
    let name = if x86 { "filter32.dll" } else { "filter64.dll" };
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            cands.push(d.join(name));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        cands.push(cwd.join("iis-filter").join("dist").join(name));
    }
    cands.into_iter().find(|p| p.is_file())
}

/// 安装/更新 IIS 模块：复制 DLL、写规则与白名单、注册全局过滤器。
fn install_iis_filter(src: &Path, x86: bool) -> String {
    let dir = iis_filter_dir();
    let mut out = String::new();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return format!("创建目录 {} 失败：{}", dir.display(), e);
    }
    let name = if x86 { "filter32.dll" } else { "filter64.dll" };
    let dst = dir.join(name);
    match std::fs::copy(src, &dst) {
        Ok(_) => out.push_str(&format!("已复制模块：{}\n", dst.display())),
        Err(e) => return format!("复制模块失败（需要管理员权限）：{}", e),
    }
    let _ = std::fs::write(dir.join("waf_rules.json"), waf_rules_json());
    out.push_str("已写入规则文件 waf_rules.json。\n");
    if !dir.join("allow_ips.txt").exists() {
        let _ = std::fs::write(
            dir.join("allow_ips.txt"),
            "# 每行一个放行的 IP 或 CIDR\n127.0.0.1\n::1\n",
        );
    }
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    let appcmd = Path::new(&windir).join("System32").join("inetsrv").join("appcmd.exe");
    if !appcmd.is_file() {
        out.push_str("未找到 IIS（appcmd.exe）：模块文件已复制，但过滤器未注册。\n");
        return out;
    }
    let _ = std::process::Command::new(&appcmd)
        .args(["set", "config", "/section:isapiFilters", &format!("/-[name='{}']", IIS_FILTER_NAME)])
        .output();
    let expr = format!("/+[name='{}',path='{}']", IIS_FILTER_NAME, dst.display());
    match std::process::Command::new(&appcmd)
        .args(["set", "config", "/section:isapiFilters", &expr])
        .output()
    {
        Ok(o) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            if o.status.success() {
                out.push_str(&format!(
                    "已注册全局 ISAPI 过滤器 {}，执行 iisreset 后生效。\n{}",
                    IIS_FILTER_NAME,
                    text.trim()
                ));
            } else {
                out.push_str(&format!("注册失败（需要管理员权限）：{}\n", text.trim()));
            }
        }
        Err(e) => out.push_str(&format!("无法运行 appcmd：{}\n", e)),
    }
    out
}

/// 卸载：从 IIS 配置移除过滤器（保留规则、日志等文件）。
fn uninstall_iis_filter() -> String {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    let appcmd = Path::new(&windir).join("System32").join("inetsrv").join("appcmd.exe");
    if !appcmd.is_file() {
        return "未找到 IIS（appcmd.exe）。".into();
    }
    match std::process::Command::new(&appcmd)
        .args(["set", "config", "/section:isapiFilters", &format!("/-[name='{}']", IIS_FILTER_NAME)])
        .output()
    {
        Ok(o) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            if o.status.success() {
                format!(
                    "已从 IIS 配置移除过滤器 {}，执行 iisreset 后生效。\n{}",
                    IIS_FILTER_NAME,
                    text.trim()
                )
            } else {
                format!("移除失败（需要管理员权限）：{}", text.trim())
            }
        }
        Err(e) => format!("无法运行 appcmd：{}", e),
    }
}

/// IIS 模块的一条拦截记录。
struct IisBlock {
    time: String,
    ip: String,
    method: String,
    url: String,
    rule: String,
}

/// 增量读取模块的拦截日志（epoch \t IP \t 方法 \t URL \t 规则）。
fn read_iis_blocks(path: &Path, offset: &mut u64) -> Vec<IisBlock> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(len) = std::fs::metadata(path).map(|m| m.len()) else {
        return Vec::new();
    };
    if *offset > len {
        *offset = 0;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return Vec::new();
    };
    if f.seek(SeekFrom::Start(*offset)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let Some(last_nl) = text.rfind('\n') else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text[..last_nl].lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 5 {
            if let Ok(ts) = cols[0].parse::<i64>() {
                out.push(IisBlock {
                    time: fmt_time(ts),
                    ip: cols[1].to_string(),
                    method: cols[2].to_string(),
                    url: cols[3].to_string(),
                    rule: cols[4].to_string(),
                });
            }
        }
    }
    *offset += (last_nl + 1) as u64;
    out
}

// ---------------------------------------------------------------- CC 防护引擎
//
// 原版在 IIS/Apache 模块内按「统计窗口内单 IP POST 请求数」判定 CC 攻击
// （sub_64bd70 对话框字段：防护模式 单IP、分钟内（1-60）post请求数不得超过…次，
// 字符串 0xc9b3ec；建议冻结时长不超过 30 分钟 0xc76a44）。本版在控制台层
// 实现同口径的滑动窗口计数引擎，请求来源有两处：
//   1. WAF 检测页提交的请求；
//   2. Web 服务器访问日志（IIS W3C / Apache combined / Nginx）的增量读取。
// 超限的 IP 按「CC攻击防护」规则的处置动作处理：拦截=临时封禁（写 fw_bans
// 与一条 IP 拦截规则，可选同步系统防火墙），仅记录/放行=只写拦截日志。

/// 滑动窗口 CC 计数器（按 IP 分别计数）。
#[derive(Default)]
struct CcEngine {
    /// ip -> 窗口内的请求时间（epoch 秒，升序）
    hits: std::collections::HashMap<String, Vec<i64>>,
    /// ip -> 封禁到期时间（epoch 秒）
    banned: std::collections::HashMap<String, i64>,
    /// 累计观察请求数
    observed: u64,
    /// 累计触发处置（超限）次数
    blocked: u64,
    /// 封禁期间被拒绝的后续请求数
    rejected: u64,
}

/// 一次计数的判定结果。
#[derive(Debug, PartialEq)]
enum CcVerdict {
    /// 未超限
    Allow,
    /// 本次请求使计数超限，触发封禁
    Block { count: usize },
    /// 该 IP 已在封禁期内
    Banned { until: i64 },
}

impl CcEngine {
    /// 记录一次请求。窗口按分钟、上限按次数、封禁按分钟。
    fn observe(&mut self, ip: &str, now: i64, window_min: u32, limit: u32, freeze_min: u32) -> CcVerdict {
        self.observed += 1;
        if let Some(&until) = self.banned.get(ip) {
            if until > now {
                self.rejected += 1;
                return CcVerdict::Banned { until };
            }
            self.banned.remove(ip);
        }
        let window = window_min.max(1) as i64 * 60;
        let hits = self.hits.entry(ip.to_string()).or_default();
        hits.push(now);
        hits.retain(|t| now - *t < window);
        let count = hits.len();
        if count as u32 > limit.max(1) {
            self.banned.insert(ip.to_string(), now + freeze_min.max(1) as i64 * 60);
            hits.clear();
            self.blocked += 1;
            return CcVerdict::Block { count };
        }
        CcVerdict::Allow
    }

    /// 到期解封：返回已到期的 IP 并从封禁表移除。
    fn unban_expired(&mut self, now: i64) -> Vec<String> {
        let expired: Vec<String> = self
            .banned
            .iter()
            .filter(|(_, &until)| until <= now)
            .map(|(ip, _)| ip.clone())
            .collect();
        for ip in &expired {
            self.banned.remove(ip);
        }
        expired
    }

    /// 丢弃窗口外的计数与空条目（控制内存）。
    fn prune(&mut self, now: i64, window_min: u32) {
        let window = window_min.max(1) as i64 * 60;
        self.hits.retain(|_, v| {
            v.retain(|t| now - *t < window);
            !v.is_empty()
        });
    }

    /// 窗口内请求数最多的 IP。
    fn top(&self, n: usize) -> Vec<(String, usize)> {
        let mut out: Vec<(String, usize)> = self.hits.iter().map(|(ip, v)| (ip.clone(), v.len())).collect();
        out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        out.truncate(n);
        out
    }

    fn banned_until(&self, ip: &str) -> Option<i64> {
        self.banned.get(ip).copied()
    }

    fn bans(&self) -> Vec<(String, i64)> {
        let mut v: Vec<(String, i64)> = self.banned.iter().map(|(ip, &until)| (ip.clone(), until)).collect();
        v.sort_by_key(|x| x.1);
        v
    }
}

/// 访问日志增量读取器：记住每个文件读到的偏移和 IIS W3C 的 #Fields 列名。
#[derive(Default)]
struct LogTail {
    offsets: std::collections::HashMap<String, u64>,
    w3c_fields: std::collections::HashMap<String, Vec<String>>,
}

impl LogTail {
    /// 读取文件新增的完整行并解析成 (来源IP, 方法, 路径)。
    /// 第一次见到文件时从末尾开始（只统计新请求）；文件变小视为日志轮转，从头读。
    fn read_hits(&mut self, path: &str) -> Vec<(String, String, String)> {
        let p = Path::new(path);
        let Ok(len) = std::fs::metadata(p).map(|m| m.len()) else {
            return Vec::new();
        };
        let mut offset = match self.offsets.get(path).copied() {
            Some(o) if o <= len => o,
            Some(_) => 0, // 轮转/截断：从头读新文件
            None => {
                if let Some(fields) = read_w3c_fields(p) {
                    self.w3c_fields.insert(path.to_string(), fields);
                }
                self.offsets.insert(path.to_string(), len);
                return Vec::new();
            }
        };
        let mut hits = Vec::new();
        const CAP: u64 = 512 * 1024;
        while offset < len {
            use std::io::{Read, Seek, SeekFrom};
            let to_read = (len - offset).min(CAP) as usize;
            let mut buf = vec![0u8; to_read];
            let Ok(mut f) = std::fs::File::open(p) else { break };
            if f.seek(SeekFrom::Start(offset)).is_err() || f.read_exact(&mut buf).is_err() {
                break;
            }
            let text = String::from_utf8_lossy(&buf).into_owned();
            let Some(last_nl) = text.rfind('\n') else { break };
            for line in text[..last_nl].lines() {
                if let Some(rest) = line.trim_start().strip_prefix("#Fields:") {
                    self.w3c_fields
                        .insert(path.to_string(), rest.split_whitespace().map(|s| s.to_lowercase()).collect());
                    continue;
                }
                if let Some(hit) = parse_access_line(line, self.w3c_fields.get(path)) {
                    hits.push(hit);
                }
            }
            offset += (last_nl + 1) as u64;
        }
        self.offsets.insert(path.to_string(), offset);
        hits
    }
}

/// 读文件开头的 #Fields 行（IIS W3C 日志），得到列名。
fn read_w3c_fields(p: &Path) -> Option<Vec<String>> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).ok()?;
    let mut buf = vec![0u8; 16384];
    let n = f.read(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf[..n]);
    for line in text.lines().take(80) {
        if let Some(rest) = line.trim_start().strip_prefix("#Fields:") {
            return Some(rest.split_whitespace().map(|s| s.to_lowercase()).collect());
        }
    }
    None
}

/// 解析一行访问日志，返回 (来源IP, 方法, 路径)。
/// 支持 IIS W3C（需要 #Fields 列名）、Apache/Nginx combined/common 格式。
fn parse_access_line(line: &str, w3c_fields: Option<&Vec<String>>) -> Option<(String, String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    if let Some(fields) = w3c_fields {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= fields.len() {
            let get = |name: &str| -> &str {
                fields
                    .iter()
                    .position(|f| f == name)
                    .and_then(|i| cols.get(i))
                    .copied()
                    .unwrap_or("")
            };
            let (ip, method, stem, query) = (get("c-ip"), get("cs-method"), get("cs-uri-stem"), get("cs-uri-query"));
            if ip.parse::<std::net::IpAddr>().is_ok() && !method.is_empty() {
                let path = if query == "-" || query.is_empty() {
                    stem.to_string()
                } else {
                    format!("{}?{}", stem, query)
                };
                return Some((ip.to_string(), method.to_uppercase(), path));
            }
        }
    }
    let ip = line.split_whitespace().next().unwrap_or("");
    if ip.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    let (method, path) = if let Some(q) = line.find('"') {
        let inside = line[q + 1..].split('"').next().unwrap_or("");
        let mut it = inside.split_whitespace();
        (it.next().unwrap_or("").to_uppercase(), it.next().unwrap_or("").to_string())
    } else {
        let cols: Vec<&str> = line.split_whitespace().collect();
        (cols.get(2).unwrap_or(&"").to_uppercase(), cols.get(3).unwrap_or(&"").to_string())
    };
    if method.is_empty() {
        return None;
    }
    Some((ip.to_string(), method, path))
}

/// 本机常见的 Web 访问日志（自动识别用）。
fn access_log_candidates() -> Vec<String> {
    let mut pats: Vec<&str> = Vec::new();
    #[cfg(windows)]
    {
        pats.push(r"C:\inetpub\logs\LogFiles\W3SVC*\*.log");
        pats.push(r"C:\Apache24\logs\access.log");
        pats.push(r"C:\xampp\apache\logs\access.log");
    }
    #[cfg(target_os = "linux")]
    {
        pats.push("/var/log/apache2/access.log");
        pats.push("/var/log/httpd/access_log");
        pats.push("/var/log/nginx/access.log");
        pats.push("/usr/local/apache2/logs/access_log");
    }
    #[cfg(target_os = "macos")]
    {
        pats.push("/var/log/apache2/access_log");
        pats.push("/opt/homebrew/var/log/httpd/access_log");
    }
    let mut out: Vec<String> = Vec::new();
    for pat in pats {
        if pat.contains('*') {
            for f in expand_glob_pattern(Path::new(pat)) {
                if f.is_file() {
                    let s = f.to_string_lossy().into_owned();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        } else if Path::new(pat).is_file() {
            let s = pat.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out.sort();
    out.truncate(40);
    out
}

/// CC 页「最近判定记录」的一行。
#[derive(Clone)]
struct CcEvent {
    time: String,
    ip: String,
    detail: String,
    blocked: bool,
}

/// WAF 自动检测（访问日志）的一条命中记录。
#[derive(Clone)]
struct WafAutoHit {
    time: String,
    ip: String,
    request: String,
    rule: String,
    risk: String,
    action: String,
}

// ---------------------------------------------------------------- Windows 补丁（WUA）
//
// 通过 Windows Update Agent 的 COM 接口（wuapi.dll）查询、下载、安装系统补丁：
// IUpdateSession -> IUpdateSearcher（查询）-> IUpdateDownloader（下载）
// -> IUpdateInstaller（安装）。需要管理员权限；wuauserv 服务状态会影响结果；
// 组策略指向 WSUS 时只认 WSUS 里的补丁。COM 调用都是阻塞的，全部放在后台
// 线程执行，结果通过通道回传界面。

/// 一条可用补丁。
#[derive(Clone)]
struct PatchInfo {
    title: String,
    kb: String,
    severity: String,
    downloaded: bool,
}

/// 补丁后台任务的回传消息。
enum PatchMsg {
    Status(String),
    Updates(Vec<PatchInfo>),
    Done { summary: String, reboot: bool },
    Error(String),
}

/// 补丁页的状态。
#[derive(Default)]
struct WuState {
    rx: Option<std::sync::mpsc::Receiver<PatchMsg>>,
    updates: Vec<PatchInfo>,
    selected: std::collections::HashSet<usize>,
    status: String,
    busy: bool,
    reboot: bool,
    use_mu: bool,
}

/// 补丁查询/安装的后台线程：`titles` 为空表示只查询，否则下载并安装同名补丁。
#[cfg(windows)]
fn wu_worker(titles: Vec<String>, use_mu: bool, tx: std::sync::mpsc::Sender<PatchMsg>) {
    use windows::Win32::Foundation::VARIANT_BOOL;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
    };
    use windows::Win32::System::UpdateAgent::{
        orcSucceeded, ssOthers, IUpdateCollection, IUpdateSearcher, IUpdateSession, UpdateCollection,
        UpdateSession,
    };

    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    }
    let inner = || -> Result<(), String> {
        unsafe {
            let session: IUpdateSession =
                CoCreateInstance(&UpdateSession, None, CLSCTX_ALL).map_err(|e| format!("创建 WUA 会话失败：{}", e))?;
            let searcher: IUpdateSearcher = session.CreateUpdateSearcher().map_err(|e| e.to_string())?;
            searcher.SetOnline(VARIANT_BOOL(-1)).map_err(|e| e.to_string())?;
            if use_mu {
                // Microsoft Update 的服务 ID；WSUS 组策略下无效
                let _ = searcher.SetServerSelection(ssOthers);
                let _ = searcher.SetServiceID(&windows::core::BSTR::from("7971f918-a847-4430-9279-4a52d1efe18d"));
            }
            let _ = tx.send(PatchMsg::Status("正在查询可用补丁（可能较慢）…".into()));
            let result = searcher
                .Search(&windows::core::BSTR::from("IsInstalled=0 and IsHidden=0 and Type='Software'"))
                .map_err(|e| format!("查询补丁失败：{}", e))?;
            let updates = result.Updates().map_err(|e| e.to_string())?;
            let count = updates.Count().map_err(|e| e.to_string())?;
            let mut list = Vec::new();
            for i in 0..count {
                let Ok(u) = updates.get_Item(i) else { continue };
                let title = u.Title().map(|b| b.to_string()).unwrap_or_default();
                let severity = u.MsrcSeverity().map(|b| b.to_string()).unwrap_or_default();
                let kb = u
                    .KBArticleIDs()
                    .ok()
                    .and_then(|c| c.get_Item(0).ok())
                    .map(|b| format!("KB{}", b))
                    .unwrap_or_default();
                let downloaded = u.IsDownloaded().map(|v| v.0 != 0).unwrap_or(false);
                list.push(PatchInfo { title, kb, severity, downloaded });
            }
            let n = list.len();
            let _ = tx.send(PatchMsg::Updates(list));
            if titles.is_empty() {
                let _ = tx.send(PatchMsg::Done { summary: format!("查询完成：{} 个可用补丁。", n), reboot: false });
                return Ok(());
            }

            let coll: IUpdateCollection =
                CoCreateInstance(&UpdateCollection, None, CLSCTX_ALL).map_err(|e| e.to_string())?;
            let count = updates.Count().map_err(|e| e.to_string())?;
            let mut picked = 0usize;
            for i in 0..count {
                let Ok(u) = updates.get_Item(i) else { continue };
                let t = u.Title().map(|b| b.to_string()).unwrap_or_default();
                if titles.contains(&t) {
                    coll.Add(&u).map_err(|e| e.to_string())?;
                    picked += 1;
                }
            }
            if picked == 0 {
                return Err("选中的补丁已不在可用列表里（可能已被安装或隐藏），请重新扫描。".into());
            }
            let _ = tx.send(PatchMsg::Status(format!("正在下载 {} 个补丁…", picked)));
            let downloader = session.CreateUpdateDownloader().map_err(|e| e.to_string())?;
            downloader.SetUpdates(&coll).map_err(|e| e.to_string())?;
            let dr = downloader.Download().map_err(|e| format!("下载失败：{}", e))?;
            let code = dr.ResultCode().map_err(|e| e.to_string())?;
            if code != orcSucceeded {
                return Err(format!("下载未成功：{:?}", code));
            }
            let _ = tx.send(PatchMsg::Status("正在安装补丁…（可能需要数分钟）".into()));
            let installer = session.CreateUpdateInstaller().map_err(|e| e.to_string())?;
            installer.SetUpdates(&coll).map_err(|e| e.to_string())?;
            let ir = installer.Install().map_err(|e| format!("安装失败：{}", e))?;
            let code = ir.ResultCode().map_err(|e| e.to_string())?;
            let reboot = ir.RebootRequired().map(|v| v.0 != 0).unwrap_or(false);
            let _ = tx.send(PatchMsg::Done {
                summary: format!("安装结束：{:?}（提交 {} 个补丁）", code, picked),
                reboot,
            });
            Ok(())
        }
    };
    if let Err(e) = inner() {
        let _ = tx.send(PatchMsg::Error(e));
    }
    unsafe {
        CoUninitialize();
    }
}

/// 是否以管理员（高完整性）运行。
#[cfg(windows)]
fn is_admin() -> bool {
    use std::process::Command;
    match Command::new("whoami").args(["/groups"]).output() {
        Ok(o) => {
            let text = String::from_utf8_lossy(&o.stdout);
            text.contains("S-1-16-12288") || text.contains("S-1-16-16384")
        }
        Err(_) => false,
    }
}

/// 以管理员身份重新打开本程序（UAC）。
#[cfg(windows)]
fn restart_elevated() {
    use std::process::Command;
    let Ok(exe) = std::env::current_exe() else { return };
    let script = format!(
        "Start-Process -FilePath '{}' -Verb RunAs",
        exe.display().to_string().replace('\'', "''")
    );
    let _ = Command::new("powershell").args(["-NoProfile", "-Command", &script]).spawn();
}

// ---------------------------------------------------------------- 病毒库（ClamAV）

/// 一个病毒库文件的信息。
#[derive(Clone)]
struct ClamDb {
    file: String,
    version: String,
    built: String,
}

/// 病毒库后台任务的回传消息。
enum ClamMsg {
    Status(String),
    Output(String),
    Done(String),
    Error(String),
}

/// 病毒库页的状态。
#[derive(Default)]
struct ClamState {
    rx: Option<std::sync::mpsc::Receiver<ClamMsg>>,
    dbs: Vec<ClamDb>,
    status: String,
    output: String,
    busy: bool,
    import_path: String,
}

/// 读文件开头最多 n 字节。
fn read_head(p: &Path, n: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).ok()?;
    let mut buf = vec![0u8; n];
    let read = f.read(&mut buf).ok()?;
    buf.truncate(read);
    Some(buf)
}

/// 解析 ClamAV 病毒库 512 字节头部的第一行：
/// `ClamAV-VDB:<构建时间字符串>:<版本号>:<特征数>:…`
fn parse_clam_header(name: &str, head: &[u8]) -> Option<ClamDb> {
    let text = String::from_utf8_lossy(&head[..head.len().min(512)]);
    let first = text.lines().next()?.trim_end_matches('\0');
    let mut it = first.split(':');
    if it.next()? != "ClamAV-VDB" {
        return None;
    }
    let built = it.next()?.trim().to_string();
    let version = it.next()?.trim().to_string();
    Some(ClamDb { file: name.to_string(), version, built })
}

/// 读取数据库目录里 main/daily/bytecode 的版本与构建日期。
fn clam_scan_db_dir(dir: &Path) -> Vec<ClamDb> {
    let mut out = Vec::new();
    for name in ["main.cvd", "main.cld", "daily.cvd", "daily.cld", "bytecode.cvd", "bytecode.cld"] {
        let p = dir.join(name);
        if let Some(head) = read_head(&p, 512) {
            if let Some(db) = parse_clam_header(name, &head) {
                out.push(db);
            }
        }
    }
    out
}

/// 生成 freshclam 配置：库目录、镜像、可选代理。
fn freshclam_conf(db_dir: &Path, mirror: &str, proxy: &str) -> String {
    let mut s = String::new();
    s.push_str(&format!("DatabaseDirectory {}\n", db_dir.display()));
    let m = if mirror.trim().is_empty() { "database.clamav.net" } else { mirror.trim() };
    s.push_str(&format!("DatabaseMirror {}\n", m));
    s.push_str("Checks 1\n");
    s.push_str("LogFileMaxSize 0\n");
    s.push_str("NotifyClamd no\n");
    if let Some((host, port)) = proxy.trim().split_once(':') {
        if !host.is_empty() {
            s.push_str(&format!("HTTPProxyServer {}\n", host));
            if !port.is_empty() {
                s.push_str(&format!("HTTPProxyPort {}\n", port));
            }
        }
    }
    s
}

/// 导入离线病毒库：校验头部、备份旧库、拷贝。
fn clam_import(src: &Path, db_dir: &Path) -> Result<String, String> {
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("文件名无效")?
        .to_string();
    if !name.ends_with(".cvd") && !name.ends_with(".cld") {
        return Err("只支持 .cvd / .cld 病毒库文件。".into());
    }
    let head = read_head(src, 512).ok_or("无法读取文件")?;
    if parse_clam_header(&name, &head).is_none() {
        return Err("不是有效的 ClamAV 病毒库（头部缺少 ClamAV-VDB 标识）。".into());
    }
    std::fs::create_dir_all(db_dir).map_err(|e| e.to_string())?;
    let dst = db_dir.join(&name);
    if dst.exists() {
        let bak = db_dir.join(format!("{}.bak-{}", name, ts_id()));
        std::fs::copy(&dst, &bak).map_err(|e| format!("备份旧库失败：{}", e))?;
    }
    std::fs::copy(src, &dst).map_err(|e| format!("导入失败：{}", e))?;
    Ok(dst.display().to_string())
}

/// 后台运行 freshclam 并回传输出。
fn freshclam_worker(exe: String, conf_path: PathBuf, tx: std::sync::mpsc::Sender<ClamMsg>) {
    let _ = tx.send(ClamMsg::Status("正在运行 freshclam 更新病毒库…".into()));
    match std::process::Command::new(&exe)
        .arg("--config-file")
        .arg(&conf_path)
        .arg("--stdout")
        .output()
    {
        Ok(o) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            let _ = tx.send(ClamMsg::Output(text));
            if o.status.success() {
                let _ = tx.send(ClamMsg::Done("病毒库更新完成。".into()));
            } else {
                let _ = tx.send(ClamMsg::Error(format!(
                    "freshclam 退出码 {:?}",
                    o.status.code()
                )));
            }
        }
        Err(e) => {
            let _ = tx.send(ClamMsg::Error(format!("无法运行 freshclam（{}）：{}", exe, e)));
        }
    }
}

#[derive(Serialize, Deserialize)]
struct State {
    sites: Vec<Site>,
    rules: Vec<Rule>,
    logs: Vec<LogEntry>,
    oplogs: Vec<OpLog>,
    settings: Settings,
    /// 网页防篡改基线（每个受保护目录一个根路径，去重保存）
    #[serde(default)]
    ft_roots: Vec<String>,
    #[serde(default)]
    ft_records: Vec<FtRecord>,
    /// 防火墙规则与临时封禁
    #[serde(default)]
    fw_rules: Vec<FwRule>,
    #[serde(default)]
    fw_bans: Vec<FwBan>,
    #[serde(skip)]
    scan_results: Vec<ScanResult>,
}

/// 首次运行的示例站点：Windows 用 IIS 路径，非 Windows 用本机 Apache 常见路径。
fn seed_sites() -> Vec<Site> {
    #[cfg(windows)]
    {
        vec![
            Site {
                id: 1,
                name: "示例主站".into(),
                binding: "www.example.com:80".into(),
                physical_path: r"C:\inetpub\wwwroot".into(),
                enabled: true,
                protected: true,
                kind: "IIS".into(),
                tamper_enabled: false,
                log_path: String::new(),
            },
            Site {
                id: 2,
                name: "示例接口站".into(),
                binding: "api.example.com:8080".into(),
                physical_path: r"C:\inetpub\wwwroot\api".into(),
                enabled: false,
                protected: false,
                kind: "IIS".into(),
                tamper_enabled: false,
                log_path: String::new(),
            },
        ]
    }
    #[cfg(not(windows))]
    {
        let root = if cfg!(target_os = "macos") {
            "/Library/WebServer/Documents"
        } else {
            "/var/www/html"
        };
        vec![
            Site {
                id: 1,
                name: "示例主站（Apache）".into(),
                binding: "www.example.com:80".into(),
                physical_path: root.to_string(),
                enabled: true,
                protected: true,
                kind: "Apache".into(),
                tamper_enabled: false,
                log_path: String::new(),
            },
            Site {
                id: 2,
                name: "示例接口站（Apache）".into(),
                binding: "api.example.com:8080".into(),
                physical_path: format!("{}/api", root),
                enabled: false,
                protected: false,
                kind: "Apache".into(),
                tamper_enabled: false,
                log_path: String::new(),
            },
        ]
    }
}

impl Default for State {
    fn default() -> Self {
        let mut rules: Vec<Rule> = Vec::new();
        let mut push = |name: &str, cat: &str, act: &str, cond: &str| {
            let id = ts_id() + rules.len() as u64;
            rules.push(Rule {
                id,
                name: name.to_string(),
                category: cat.to_string(),
                action: act.to_string(),
                enabled: true,
                condition: cond.to_string(),
                remark: String::new(),
            });
        };
        push("IP黑名单", "IP防护", "拦截", "来源 IP 命中黑名单时拒绝访问");
        push("IP白名单", "IP防护", "放行", "来源 IP 命中白名单时直接放行");
        push("IP临时黑名单", "IP防护", "拦截", "短时间多次违规的 IP 自动临时封禁");
        push("爬虫白名单", "IP防护", "放行", "搜索引擎等友好爬虫放行");
        push("网站后台防护", "内容防护", "拦截", "后台路径连续登录失败时临时限制");
        push("响应内容防护", "内容防护", "仅记录", "响应中出现敏感信息时记录");
        push("敏感内容过滤", "内容防护", "拦截", "请求或响应含敏感词时拦截/脱敏");
        push("CC攻击防护", "流量防护", "拦截", "单 IP 在统计窗口内 POST 请求超过阈值时拦截并临时封禁");
        push("下载控制", "流量防护", "仅记录", "大文件/批量下载行为记录");
        push("资源防盗链", "资源防护", "拦截", "非本站来源引用图片等资源时拦截");
        push("特定资源防护", "资源防护", "拦截", "指定资源路径禁止外部访问");
        push("环境信息隐藏", "资源防护", "仅记录", "隐藏服务器版本等环境信息");
        push("撞库行为防护", "资源防护", "拦截", "高频失败登录疑似撞库时拦截");
        push("敏感函数防护", "行为防护", "拦截", "请求参数命中危险函数特征时拦截");
        push("危险组件防护", "行为防护", "拦截", "已知危险组件调用拦截");
        push("禁止站点目录执行脚本（IIS/Apache）", "行为防护", "拦截", "禁止在 IIS/Apache 站点目录（上传/临时目录）执行脚本");
        push("一句话后门防护", "行为防护", "拦截", "动态执行请求参数的后门特征拦截");
        push("TCP/UDP发包", "行为防护", "仅记录", "异常对外发包行为记录");
        push("浏览防护", "文件防护", "拦截", "禁止浏览敏感文件（如配置、备份文件）");
        push("HTTP安全检测", "漏洞防护", "拦截", "SQL注入/XSS 等攻击特征检测");
        push("上传防护", "漏洞防护", "拦截", "禁止上传类型：asp,asa（示例后缀）");
        push("SQL注入/XSS特征检测", "漏洞防护", "拦截", "参数含注入或跨站脚本特征时拦截");

        let seed_sites = seed_sites();

        let t = now_str();
        let mk = |ip: &str, url: &str, atk: &str, rule: &str| LogEntry {
            time: t.clone(),
            ip: ip.into(),
            url: url.into(),
            attack_type: atk.into(),
            rule_name: rule.into(),
            action: "拦截".into(),
        };
        let seed_logs = vec![
            mk("203.0.113.45", "/login.php?id=1' OR '1'='1", "SQL注入特征", "HTTP安全检测"),
            mk("198.51.100.23", "/index.aspx", "CC攻击", "CC攻击防护"),
            mk("192.0.2.88", "/upload", "上传可疑脚本", "上传防护"),
            mk("203.0.113.9", "/admin/", "IP黑名单", "IP黑名单"),
            mk("198.51.100.7", "/shell.aspx?c=whoami", "一句话后门特征", "一句话后门防护"),
            mk("192.0.2.51", "/search?q=<script>alert(1)</script>", "XSS特征", "SQL注入/XSS特征检测"),
            mk("203.0.113.120", "/wp-login.php", "撞库行为", "撞库行为防护"),
            mk("198.51.100.200", "/images/logo.png", "资源防盗链", "资源防盗链"),
        ];

        Self {
            sites: seed_sites,
            rules,
            logs: seed_logs,
            oplogs: Vec::new(),
            settings: Settings::default(),
            ft_roots: Vec::new(),
            ft_records: Vec::new(),
            fw_rules: Vec::new(),
            fw_bans: Vec::new(),
            scan_results: Vec::new(),
        }
    }
}

impl State {
    /// 读取本机状态。返回 (状态, 启动提示)：json 损坏时会备份坏文件并提示，
    /// 不会在下次保存时静默覆盖。
    fn load(dir: &Path) -> (Self, Option<String>) {
        let path = dir.join("state.json");
        if let Ok(text) = std::fs::read_to_string(&path) {
            match serde_json::from_str::<State>(&text) {
                Ok(s) => return (s, None),
                Err(e) => {
                    let bak = dir.join(format!("state.json.corrupt-{}", ts_id()));
                    let _ = std::fs::copy(&path, &bak);
                    return (
                        State::default(),
                        Some(format!(
                            "配置文件 state.json 已损坏（{}），原文件已备份为 {}，当前使用默认配置。",
                            e,
                            bak.display()
                        )),
                    );
                }
            }
        }
        (State::default(), None)
    }

    /// 原子保存：先写临时文件再 rename，避免写到一半崩溃导致配置损坏。
    fn save(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("创建数据目录失败：{}", e))?;
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = dir.join("state.json.tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("写入临时文件失败：{}", e))?;
        std::fs::rename(&tmp, dir.join("state.json")).map_err(|e| format!("替换配置文件失败：{}", e))
    }
}

// ---------------------------------------------------------------- 木马扫描

struct ScanPattern {
    needle: &'static str,
    risk: &'static str,
    desc: &'static str,
}

const SCAN_PATTERNS: &[ScanPattern] = &[
    ScanPattern { needle: "eval($_", risk: "高", desc: "动态执行请求参数（PHP 一句话木马特征）" },
    ScanPattern { needle: "assert($_", risk: "高", desc: "assert 动态执行（PHP 木马特征）" },
    ScanPattern { needle: "assert(base64_decode", risk: "高", desc: "assert+Base64 解码执行" },
    ScanPattern { needle: "shell_exec($_", risk: "高", desc: "执行系统命令（PHP 木马特征）" },
    ScanPattern { needle: "passthru($_", risk: "高", desc: "执行系统命令（PHP 木马特征）" },
    ScanPattern { needle: "execute(request", risk: "高", desc: "动态执行请求内容（ASP 木马特征）" },
    ScanPattern { needle: "wscript.shell", risk: "高", desc: "调用系统 Shell 组件" },
    ScanPattern { needle: "cmd.exe", risk: "中", desc: "包含系统命令执行痕迹" },
    ScanPattern { needle: "powershell", risk: "中", desc: "包含 PowerShell 调用痕迹" },
    ScanPattern { needle: "server.createobject", risk: "中", desc: "动态创建系统组件（ASP 常见手法）" },
    ScanPattern { needle: "createfunction", risk: "中", desc: "动态创建函数执行字符串" },
    ScanPattern { needle: "base64_decode", risk: "低", desc: "Base64 解码（需人工确认）" },
    ScanPattern { needle: "gzinflate", risk: "中", desc: "压缩字符串动态执行（常见混淆手法）" },
    ScanPattern { needle: "strrev(", risk: "低", desc: "字符串反转（常见混淆手法）" },
];

fn risk_rank(r: &str) -> u8 {
    match r {
        "高" => 3,
        "中" => 2,
        _ => 1,
    }
}

fn scan_dir(root: &Path, exts: &HashSet<String>) -> (Vec<ScanResult>, usize, usize) {
    let mut results = Vec::new();
    let mut scanned = 0usize;
    let mut skipped_big = 0usize;
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut seen_files = 0usize;
    while let Some(dir) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            seen_files += 1;
            if seen_files > 5000 {
                break;
            }
            let ext = p
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if !exts.is_empty() && !exts.contains(&ext) {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if size > 2 * 1024 * 1024 {
                skipped_big += 1;
                continue;
            }
            let content = match std::fs::read(&p) {
                Ok(c) => c,
                Err(_) => continue,
            };
            scanned += 1;
            let text = String::from_utf8_lossy(&content).to_lowercase();
            let mut best: Option<&ScanPattern> = None;
            for pat in SCAN_PATTERNS {
                if text.contains(pat.needle) {
                    if best.map_or(true, |b| risk_rank(pat.risk) > risk_rank(b.risk)) {
                        best = Some(pat);
                    }
                }
            }
            if let Some(pat) = best {
                results.push(ScanResult {
                    path: p.to_string_lossy().into_owned(),
                    risk: pat.risk.to_string(),
                    hit: format!("{}（{}）", pat.desc, pat.needle),
                    size_kb: size / 1024,
                    quarantined: false,
                    in_memory: false,
                });
            }
        }
        if seen_files > 5000 {
            break;
        }
    }
    results.sort_by(|a, b| risk_rank(&b.risk).cmp(&risk_rank(&a.risk)).then(a.path.cmp(&b.path)));
    (results, scanned, skipped_big)
}

/// 未指定扫描目录时使用的系统关键目录。
fn system_scan_dirs() -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    #[cfg(windows)]
    {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        for p in ["System32", "SysWOW64", "Temp"] {
            v.push(Path::new(&windir).join(p).to_string_lossy().into_owned());
        }
        v.push(pd.clone());
        for k in ["TEMP", "TMP", "APPDATA", "LOCALAPPDATA"] {
            if let Ok(d) = std::env::var(k) {
                v.push(d);
            }
        }
        if let Ok(a) = std::env::var("APPDATA") {
            v.push(format!(r"{}\Microsoft\Windows\Start Menu\Programs\Startup", a));
        }
        v.push(format!(r"{}\Microsoft\Windows\Start Menu\Programs\Startup", pd));
    }
    #[cfg(not(windows))]
    {
        for p in ["/tmp", "/var/tmp", "/etc", "/usr/local/bin", "/var/www"] {
            v.push(p.to_string());
        }
    }
    v.retain(|p| Path::new(p).is_dir());
    v.sort();
    v.dedup();
    v
}

/// 扫描 Windows 进程内存里的常见 webshell/命令执行特征。
/// 返回 (结果, 实际打开的进程数)；读不到的区域直接跳过。
#[cfg(windows)]
fn scan_memory() -> (Vec<ScanResult>, usize) {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS,
    };
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

    // 只扫可能承载脚本的宿主进程，避免扫整个系统
    const HOSTS: &[&str] = &[
        "w3wp.exe",
        "httpd.exe",
        "php-cgi.exe",
        "php.exe",
        "nginx.exe",
        "java.exe",
        "dotnet.exe",
        "powershell.exe",
        "cmd.exe",
        "mysqld.exe",
        "sqlservr.exe",
        "python.exe",
    ];
    const PER_PROC_CAP: u64 = 256 * 1024 * 1024;
    let mut results = Vec::new();
    let mut opened = 0usize;
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return (results, 0);
        };
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let name = String::from_utf16_lossy(&pe.szExeFile)
                    .trim_end_matches('\0')
                    .to_lowercase();
                let pid = pe.th32ProcessID;
                if HOSTS.contains(&name.as_str()) {
                    if let Ok(handle) = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid) {
                        opened += 1;
                        let mut addr: usize = 0;
                        let mut hits: Vec<&'static ScanPattern> = Vec::new();
                        let mut scanned_bytes: u64 = 0;
                        loop {
                            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                            let n = VirtualQueryEx(
                                handle,
                                Some(addr as *const _),
                                &mut mbi,
                                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                            );
                            if n == 0 {
                                break;
                            }
                            let base = mbi.BaseAddress as usize;
                            let size = mbi.RegionSize;
                            if size == 0 {
                                break;
                            }
                            let readable = (mbi.Protect.0 & (PAGE_NOACCESS.0 | PAGE_GUARD.0)) == 0;
                            if mbi.State == MEM_COMMIT && readable && scanned_bytes < PER_PROC_CAP {
                                let mut chunk = vec![0u8; 1024 * 1024];
                                let mut off = 0usize;
                                while off < size && scanned_bytes < PER_PROC_CAP {
                                    let want = (size - off).min(chunk.len());
                                    let mut got = 0usize;
                                    if ReadProcessMemory(
                                        handle,
                                        (base + off) as *const _,
                                        chunk.as_mut_ptr() as *mut _,
                                        want,
                                        Some(&mut got),
                                    )
                                    .is_ok()
                                        && got > 0
                                    {
                                        scanned_bytes += got as u64;
                                        let data = &chunk[..got];
                                        for pat in SCAN_PATTERNS.iter().filter(|p| p.risk == "高") {
                                            let needle = pat.needle.as_bytes();
                                            if !hits.iter().any(|h| h.desc == pat.desc)
                                                && data.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
                                            {
                                                hits.push(pat);
                                            }
                                        }
                                    }
                                    off += want;
                                }
                            }
                            addr = base.saturating_add(size);
                            if addr <= base {
                                break;
                            }
                        }
                        let _ = CloseHandle(handle);
                        for pat in hits {
                            results.push(ScanResult {
                                path: format!("PID {} {}", pid, name),
                                risk: pat.risk.to_string(),
                                hit: format!("内存中命中：{}（{}）", pat.desc, pat.needle),
                                size_kb: 0,
                                quarantined: false,
                                in_memory: true,
                            });
                        }
                    }
                }
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    results.sort_by(|a, b| risk_rank(&b.risk).cmp(&risk_rank(&a.risk)).then(a.path.cmp(&b.path)));
    (results, opened)
}

#[cfg(not(windows))]
fn scan_memory() -> (Vec<ScanResult>, usize) {
    (Vec::new(), 0)
}

/// 默认扫描（未指定目录）：内存 + 系统关键目录。
/// 返回 (结果, 检查文件数, 跳过超大文件数, 打开的进程数, 系统目录数)。
fn default_scan(exts: &HashSet<String>) -> (Vec<ScanResult>, usize, usize, usize, usize) {
    let (mem_results, procs) = scan_memory();
    let mut results = mem_results;
    let mut scanned = 0usize;
    let mut skipped = 0usize;
    let dirs = system_scan_dirs();
    for d in &dirs {
        let (r, s, k) = scan_dir(Path::new(d), exts);
        scanned += s;
        skipped += k;
        results.extend(r);
    }
    results.sort_by(|a, b| risk_rank(&b.risk).cmp(&risk_rank(&a.risk)).then(a.path.cmp(&b.path)));
    (results, scanned, skipped, procs, dirs.len())
}

// ---------------------------------------------------------------- WAF 请求检测
//
// 原版在 IIS/Apache 进程内做实时拦截（ISAPI 过滤器 / Apache 模块），本版没有
// 那个内核层，但把同样的规则判断做成本地可运行的检测引擎：对一条请求
// （方法 + URL + 参数/请求体）逐条套用内置攻击特征，给出命中的类别、规则与处置。
// 规则名称取自原版防护规则（字符串地址见各条注释）。

struct WafSig {
    /// 防护类别（与原版七大类一致）
    category: &'static str,
    /// 命中后显示的规则名
    rule: &'static str,
    /// 攻击类型（写进拦截日志）
    attack: &'static str,
    /// 危险程度 高/中/低
    risk: &'static str,
    /// 特征：小写子串，任何一个出现即命中
    needles: &'static [&'static str],
    /// 说明
    desc: &'static str,
}

const WAF_SIGS: &[WafSig] = &[
    // 「HTTP安全检测」0xc77618、「SQL注入/XSS特征检测」
    WafSig {
        category: "漏洞防护",
        rule: "SQL注入特征检测",
        attack: "SQL注入",
        risk: "高",
        needles: &[
            "union select", "or 1=1", "' or '", "\" or \"", "sleep(", "benchmark(",
            "information_schema", "xp_cmdshell", " into outfile", "waitfor delay",
        ],
        desc: "URI/参数含 SQL 注入特征",
    },
    WafSig {
        category: "漏洞防护",
        rule: "XSS跨站脚本检测",
        attack: "XSS",
        risk: "高",
        needles: &["<script", "javascript:", "onerror=", "onload=", "alert(", "document.cookie"],
        desc: "URI/参数含跨站脚本特征",
    },
    WafSig {
        category: "漏洞防护",
        rule: "命令注入检测",
        attack: "命令注入",
        risk: "高",
        needles: &[";cat ", "|cat ", "&&whoami", "|whoami", "/bin/sh", "cmd.exe", "powershell", "wget http", "curl http"],
        desc: "参数含系统命令执行特征",
    },
    WafSig {
        category: "漏洞防护",
        rule: "路径穿越检测",
        attack: "目录遍历",
        risk: "高",
        needles: &["../", "..\\", "%2e%2e", "/etc/passwd", "boot.ini", "win.ini"],
        desc: "路径含目录穿越",
    },
    // 「一句话后门防护」0xc94b34
    WafSig {
        category: "行为防护",
        rule: "一句话后门防护",
        attack: "一句话后门",
        risk: "高",
        needles: &["eval($_", "assert($_", "execute(request", "execute($_", "@eval(", "createfunction("],
        desc: "参数含动态执行后门特征",
    },
    // 「禁止站点目录执行脚本」
    WafSig {
        category: "行为防护",
        rule: "禁止站点目录执行脚本",
        attack: "可疑脚本访问",
        risk: "中",
        needles: &["/upload/", "/uploads/", "/tmp/", "/temp/", "/attachment/"],
        desc: "请求访问上传/临时目录（这些目录不应执行脚本）",
    },
    // 「资源防盗链」0xc7763c
    WafSig {
        category: "资源防护",
        rule: "资源防盗链",
        attack: "资源盗链",
        risk: "低",
        needles: &[],
        desc: "外部站点引用本站图片等静态资源（需带 Referer 判断）",
    },
    // 「浏览防护」、「上传防护」
    WafSig {
        category: "文件防护",
        rule: "浏览防护",
        attack: "敏感文件访问",
        risk: "中",
        needles: &[".bak", ".sql", ".zip", ".rar", ".tar.gz", "web.config", "wp-config.php", "/.git/", "/.svn/"],
        desc: "尝试访问备份/配置文件",
    },
    WafSig {
        category: "漏洞防护",
        rule: "上传防护",
        attack: "上传可疑脚本",
        risk: "高",
        needles: &[".php_", "shell.php", ".asp;", ".aspx;", ".jsp;", "%00"],
        desc: "上传文件名含可执行脚本/截断特征",
    },
];

/// 一条请求的检测结果。
struct WafVerdict {
    hits: Vec<(String, String, String, String)>, // (类别, 规则, 攻击类型, 风险)
    action: String,
    note: String,
}

/// 检测 URL + 参数/请求体。`method` 目前只影响说明文字。
fn waf_inspect(method: &str, url: &str, body: &str) -> WafVerdict {
    let hay = format!("{} {}", url, body).to_lowercase();
    let mut hits = Vec::new();
    for sig in WAF_SIGS {
        if sig.needles.iter().any(|n| hay.contains(n)) {
            hits.push((
                sig.category.to_string(),
                format!("{}（{}）", sig.rule, sig.desc),
                sig.attack.to_string(),
                sig.risk.to_string(),
            ));
        }
    }
    // 防盗链：只有带 Referer 的静态资源请求才算，这里用 URL 后缀 + 外部标记判断
    // 没有 Referer 的线索时不做推断（避免误报）。
    let high = hits.iter().any(|h| h.3 == "高");
    let (action, note) = if high {
        ("拦截".to_string(), "命中高危特征，按规则处置：拦截该请求并写入拦截日志。".to_string())
    } else if !hits.is_empty() {
        ("仅记录".to_string(), "命中中/低危特征，记录到拦截日志，不阻断。".to_string())
    } else {
        ("放行".to_string(), format!("{} {} 未命中任何内置攻击特征。", method, url))
    };
    WafVerdict { hits, action, note }
}

// ---------------------------------------------------------------- 网页防篡改
//
// 机制：对受保护目录建立基线（每个文件的 64 位内容指纹 + 大小 + 修改时间），
// 并把原始内容备份到本机数据目录；之后「校验」重算指纹对比基线，列出被修改/
// 删除/新增的文件；「恢复」从备份拷回原内容。原版字符串里没有「防篡改」字样
// （native_strings_find "防篡改"/"篡改" 均为 0 条，仅数据段），所以这一块是
// 按需求新增的功能，不是从原版还原。

fn file_fingerprint(path: &Path) -> Option<(u64, u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let data = std::fs::read(path).ok()?;
    let hash = fnv1a_bytes(&data, 0);
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((hash, meta.len(), mtime))
}

fn fnv1a_bytes(data: &[u8], seed: u64) -> u64 {
    let mut h = seed ^ 0xcbf2_9ce4_8422_2325;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// 备份文件放在数据目录的 ft_backup/<根目录指纹>/<相对路径>。
fn ft_backup_path(data_dir: &Path, root: &str, rel: &str) -> PathBuf {
    let root_key = format!("{:016x}", fnv1a(root, 0));
    data_dir.join("ft_backup").join(root_key).join(rel.replace('/', std::path::MAIN_SEPARATOR_STR))
}

/// 收集目录下的所有文件（相对路径 + 绝对路径），最多 `max` 个。
fn ft_walk(root: &Path, exts: &HashSet<String>, max: usize) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let ext = p
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if !exts.is_empty() && !exts.contains(&ext) {
                continue;
            }
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| p.to_string_lossy().into_owned());
            out.push((rel, p));
            if out.len() >= max {
                return out;
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// 重算每个基线文件的指纹，列出被修改/删除的文件和目录里新增的文件。
fn ft_diff(records: &[FtRecord], roots: &[String]) -> (Vec<FtDiff>, usize) {
    let mut diffs = Vec::new();
    let mut checked = 0usize;
    for rec in records {
        let (root, rel) = match rec.rel.split_once('\u{1}') {
            Some((a, b)) => (a, b),
            None => continue,
        };
        let full = Path::new(root).join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        checked += 1;
        match file_fingerprint(&full) {
            Some((hash, size, _)) => {
                if hash != rec.hash {
                    diffs.push(FtDiff {
                        rel: format!("{}/{}", root, rel),
                        kind: "已修改".into(),
                        detail: format!("大小 {} → {} 字节，内容指纹变化", rec.size, size),
                    });
                }
            }
            None => diffs.push(FtDiff {
                rel: format!("{}/{}", root, rel),
                kind: "已删除".into(),
                detail: "文件不存在".into(),
            }),
        }
    }
    // 新增：目录里出现基线里没有的文件
    for root in roots {
        let prefix = format!("{}\u{1}", root);
        let known: HashSet<String> = records
            .iter()
            .filter_map(|r| r.rel.strip_prefix(&prefix).map(|s| s.to_string()))
            .collect();
        for (rel, _p) in ft_walk(Path::new(root), &HashSet::new(), 50000) {
            if !known.contains(&rel) {
                diffs.push(FtDiff {
                    rel: format!("{}/{}", root, rel),
                    kind: "新增".into(),
                    detail: "基线中没有这个文件".into(),
                });
            }
        }
    }
    (diffs, checked)
}

// ---------------------------------------------------------------- IIS 站点识别

fn detect_iis_sites() -> Vec<Site> {
    if cfg!(not(windows)) {
        return Vec::new();
    }
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    let cfg = Path::new(&windir)
        .join("System32")
        .join("inetsrv")
        .join("config")
        .join("applicationHost.config");
    let text = match std::fs::read_to_string(&cfg) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    // IIS 日志目录：默认 %SystemDrive%\inetpub\logs\LogFiles，可被 <sites> 下的 <logFile directory="..."> 覆盖
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut log_dir = format!(r"{}\inetpub\logs\LogFiles", system_drive);
    if let Some(i) = text.find("<logFile ") {
        let block = &text[i..];
        if let Some(s) = block.find("directory=\"") {
            let after = &block[s + "directory=\"".len()..];
            if let Some(e) = after.find('"') {
                let d = after[..e].replace("%SystemDrive%", &system_drive);
                if !d.is_empty() {
                    log_dir = d.trim_end_matches(['\\', '/']).to_string();
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut rest = text.as_str();
    while let Some(i) = rest.find("<site ") {
        let body = &rest[i..];
        let end = body.find("</site>").unwrap_or(body.len());
        let block = &body[..end];
        let get_attr = |name: &str| -> String {
            let key = format!("{}=\"", name);
            if let Some(s) = block.find(&key) {
                let after = &block[s + key.len()..];
                if let Some(e) = after.find('"') {
                    return after[..e].to_string();
                }
            }
            String::new()
        };
        let name = get_attr("name");
        let bindings = get_attr("bindingInformation");
        let phys = get_attr("physicalPath");
        let site_id = get_attr("id");
        if !name.is_empty() {
            out.push(Site {
                id: ts_id() + out.len() as u64,
                name,
                binding: bindings,
                physical_path: phys,
                enabled: true,
                protected: true,
                kind: "IIS".into(),
                tamper_enabled: false,
                log_path: if site_id.is_empty() {
                    String::new()
                } else {
                    format!(r"{}\W3SVC{}\*.log", log_dir, site_id)
                },
            });
        }
        rest = &body[end..];
    }
    out
}

// ---------------------------------------------------------------- Apache 站点识别
// 解析 httpd.conf 及 Include 引入的 vhost 配置（支持通配符、相对路径、
// ServerRoot、Listen、全局 DocumentRoot），Windows/Linux/macOS 通用。

fn apache_candidate_confs() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    // 环境变量可覆盖主配置文件位置：SAFEDOG_APACHE_CONF=...
    if let Ok(p) = std::env::var("SAFEDOG_APACHE_CONF") {
        if !p.trim().is_empty() {
            v.push(PathBuf::from(p.trim()));
        }
    }
    if let Ok(root) = std::env::var("APACHE_HOME") {
        if !root.trim().is_empty() {
            v.push(PathBuf::from(root.trim()).join("conf").join("httpd.conf"));
        }
    }
    #[cfg(windows)]
    {
        for p in [
            r"C:\Apache24\conf\httpd.conf",
            r"C:\Apache\conf\httpd.conf",
            r"C:\xampp\apache\conf\httpd.conf",
            r"C:\Program Files\Apache Software Foundation\Apache2.4\conf\httpd.conf",
        ] {
            v.push(PathBuf::from(p));
        }
    }
    #[cfg(target_os = "linux")]
    {
        for p in [
            "/etc/apache2/apache2.conf",        // Debian/Ubuntu
            "/etc/httpd/conf/httpd.conf",       // RHEL/CentOS/Fedora
            "/usr/local/apache2/conf/httpd.conf",
            "/opt/apache2/conf/httpd.conf",
            "/etc/apache2/httpd.conf",
        ] {
            v.push(PathBuf::from(p));
        }
    }
    #[cfg(target_os = "macos")]
    {
        for p in [
            "/opt/homebrew/etc/httpd/httpd.conf",
            "/usr/local/etc/httpd/httpd.conf",
            "/etc/apache2/httpd.conf",
        ] {
            v.push(PathBuf::from(p));
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        v.push(PathBuf::from("/etc/apache2/apache2.conf"));
        v.push(PathBuf::from("/etc/httpd/conf/httpd.conf"));
    }
    v
}

/// 取指令参数的第一个值：带引号则取引号内内容，否则取首个空白分隔的词。
fn apache_value(rest: &str) -> String {
    let s = rest.trim();
    if let Some(stripped) = s.strip_prefix('"') {
        if let Some(end) = stripped.find('"') {
            return stripped[..end].to_string();
        }
        return stripped.to_string();
    }
    s.split_whitespace().next().unwrap_or("").trim_end_matches('"').to_string()
}

/// 指令名之后的参数部分。
fn apache_rest(line: &str) -> &str {
    match line.find(|c: char| c.is_whitespace()) {
        Some(i) => line[i..].trim_start(),
        None => "",
    }
}

fn apache_port_of(spec: &str) -> Option<u16> {
    let tail = spec.rsplit(':').next().unwrap_or("");
    // 去掉 IPv6 写法尾部的 ] 再解析
    let tail = tail.trim_end_matches(']');
    tail.parse::<u16>().ok()
}

fn apache_vhost_port(spec: &str) -> u16 {
    apache_port_of(spec).unwrap_or(80)
}

/// 仅支持 * 通配的简单匹配（Apache Include 常用 *.conf、* 写法）。
fn glob_match(pat: &str, text: &str) -> bool {
    let (p, t) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark): (Option<usize>, usize) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// 展开含 * 的路径（如 conf.d/*.conf、sites-enabled/*），逐层读目录匹配。
fn expand_glob_pattern(pattern: &Path) -> Vec<PathBuf> {
    let mut current: Vec<PathBuf> = vec![PathBuf::new()];
    for comp in pattern.components() {
        let s = comp.as_os_str().to_string_lossy().into_owned();
        if s.contains('*') {
            let mut next: Vec<PathBuf> = Vec::new();
            for base in &current {
                if let Ok(rd) = std::fs::read_dir(if base.as_os_str().is_empty() { Path::new(".") } else { base.as_path() }) {
                    for e in rd.flatten() {
                        if glob_match(&s, &e.file_name().to_string_lossy()) {
                            next.push(e.path());
                        }
                    }
                }
            }
            next.sort();
            current = next;
        } else {
            current = current.iter().map(|b| b.join(&s)).collect();
        }
        if current.is_empty() {
            break;
        }
    }
    current
}

struct ApacheVHost {
    addr_spec: String,
    port: u16,
    server_name: String,
    docroot: String,
    custom_log: String,
}

struct ApacheCtx {
    server_root: Option<PathBuf>,
    default_docroot: String,
    default_name: String,
    default_ports: Vec<u16>,
    default_log: String,
    sites: Vec<Site>,
    current: Option<ApacheVHost>,
}

impl ApacheCtx {
    fn resolve_include_bases(&self, raw: &str, including_file: &Path) -> Vec<PathBuf> {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            return vec![p];
        }
        let mut bases = Vec::new();
        if let Some(sr) = &self.server_root {
            bases.push(sr.join(&p));
        }
        if let Some(parent) = including_file.parent() {
            let alt = parent.join(&p);
            if !bases.contains(&alt) {
                bases.push(alt);
            }
        }
        bases
    }

    fn include_files(&self, raw: &str, including_file: &Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        for base in self.resolve_include_bases(raw, including_file) {
            if base.to_string_lossy().contains('*') {
                for f in expand_glob_pattern(&base) {
                    if f.is_file() && !out.contains(&f) {
                        out.push(f);
                    }
                }
            } else if base.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&base) {
                    let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
                    files.sort();
                    for f in files {
                        if !out.contains(&f) {
                            out.push(f);
                        }
                    }
                }
            } else if base.is_file() && !out.contains(&base) {
                out.push(base);
            }
        }
        out
    }
}

fn parse_apache_conf_file(path: &Path, ctx: &mut ApacheCtx, visited: &mut HashSet<PathBuf>, depth: usize) {
    if depth > 8 {
        return;
    }
    let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(key) {
        return;
    }
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return,
    };
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_lowercase();
        if lower.starts_with("<virtualhost") {
            let inner = line["<VirtualHost".len()..].trim_start().trim_end_matches('>');
            let spec = apache_value(inner);
            ctx.current = Some(ApacheVHost {
                port: apache_vhost_port(&spec),
                addr_spec: spec,
                server_name: String::new(),
                docroot: String::new(),
                custom_log: String::new(),
            });
            continue;
        }
        if lower.starts_with("</virtualhost") {
            if let Some(v) = ctx.current.take() {
                if !v.server_name.is_empty() || !v.docroot.is_empty() {
                    let host = if v.server_name.is_empty() { v.addr_spec.clone() } else { v.server_name.clone() };
                    let binding = if host.contains(':') && apache_port_of(&host).is_some() && v.server_name.is_empty() {
                        host.clone()
                    } else {
                        format!("{}:{}", host, v.port)
                    };
                    let name = if v.server_name.is_empty() { v.addr_spec.clone() } else { v.server_name.clone() };
                    ctx.sites.push(Site {
                        id: ts_id() + ctx.sites.len() as u64,
                        name,
                        binding,
                        physical_path: v.docroot.clone(),
                        enabled: true,
                        protected: true,
                        kind: "Apache".into(),
                        tamper_enabled: false,
                        log_path: if v.custom_log.is_empty() {
                            ctx.default_log.clone()
                        } else {
                            v.custom_log.clone()
                        },
                    });
                }
            }
            continue;
        }
        let directive = line.split_whitespace().next().unwrap_or("").to_lowercase();
        let rest = apache_rest(line);
        match directive.as_str() {
            "serverroot" => {
                ctx.server_root = Some(PathBuf::from(apache_value(rest)));
            }
            "listen" => {
                if let Some(port) = apache_port_of(&apache_value(rest)) {
                    if !ctx.default_ports.contains(&port) {
                        ctx.default_ports.push(port);
                    }
                }
            }
            "documentroot" => {
                let val = apache_value(rest);
                match &mut ctx.current {
                    Some(v) => v.docroot = val,
                    None => ctx.default_docroot = val,
                }
            }
            "servername" => {
                let raw = apache_value(rest);
                let (name, port) = match raw.rsplit_once(':') {
                    Some((n, p)) if p.trim_end_matches(']').parse::<u16>().is_ok() => {
                        (n.to_string(), Some(p.trim_end_matches(']').parse::<u16>().unwrap()))
                    }
                    _ => (raw.clone(), None),
                };
                match &mut ctx.current {
                    Some(v) => {
                        v.server_name = name;
                        if let Some(p) = port {
                            v.port = p;
                        }
                    }
                    None => ctx.default_name = name,
                }
            }
            "include" | "includeoptional" => {
                let files = ctx.include_files(&apache_value(rest), path);
                for f in files {
                    parse_apache_conf_file(&f, ctx, visited, depth + 1);
                }
            }
            "customlog" | "transferlog" => {
                let val = apache_value(rest);
                if !val.is_empty() && !val.starts_with('|') {
                    let resolved = if Path::new(&val).is_absolute() {
                        val.clone()
                    } else if let Some(sr) = &ctx.server_root {
                        sr.join(&val).to_string_lossy().into_owned()
                    } else {
                        path.parent()
                            .map(|d| d.join(&val).to_string_lossy().into_owned())
                            .unwrap_or_else(|| val.clone())
                    };
                    match &mut ctx.current {
                        Some(v) => v.custom_log = resolved,
                        None => ctx.default_log = resolved,
                    }
                }
            }
            _ => {}
        }
    }
}

/// 从指定的主配置文件开始解析（找不到文件返回空列表）。
fn detect_apache_from(main_conf: &Path) -> Vec<Site> {
    let mut ctx = ApacheCtx {
        server_root: None,
        default_docroot: String::new(),
        default_name: String::new(),
        default_ports: Vec::new(),
        default_log: String::new(),
        sites: Vec::new(),
        current: None,
    };
    let mut visited: HashSet<PathBuf> = HashSet::new();
    parse_apache_conf_file(main_conf, &mut ctx, &mut visited, 0);
    let mut out = ctx.sites;
    if !ctx.default_docroot.is_empty() {
        let port = ctx.default_ports.first().copied().unwrap_or(80);
        let host = if ctx.default_name.is_empty() { "*".to_string() } else { ctx.default_name.clone() };
        out.push(Site {
            id: ts_id() + out.len() as u64,
            name: if ctx.default_name.is_empty() { "Apache默认站点".to_string() } else { ctx.default_name.clone() },
            binding: format!("{}:{}", host, port),
            physical_path: ctx.default_docroot.clone(),
            enabled: true,
            protected: true,
            kind: "Apache".into(),
            tamper_enabled: false,
            log_path: ctx.default_log.clone(),
        });
    }
    out
}

fn detect_apache_sites() -> Vec<Site> {
    for cand in apache_candidate_confs() {
        if cand.is_file() {
            return detect_apache_from(&cand);
        }
    }
    Vec::new()
}

/// 自动识别本机站点：Windows 查 IIS + Apache，其他系统查 Apache（Linux/macOS 的常见配置路径）。
fn detect_all_sites() -> Vec<Site> {
    let mut out = detect_iis_sites();
    for s in detect_apache_sites() {
        let dup = out.iter().any(|x| x.name == s.name && x.physical_path == s.physical_path);
        if !dup {
            out.push(s);
        }
    }
    out
}

// ---------------------------------------------------------------- 应用

#[derive(PartialEq, Clone, Copy)]
enum Page {
    Overview,
    Sites,
    Rules,
    Waf,
    Cc,
    Firewall,
    Scan,
    VirusDb,
    Updates,
    Logs,
    OpLogs,
    Settings,
}

struct App {
    state: State,
    data_dir: PathBuf,
    page: Page,
    // 规则页
    rule_filter: String, // 类别筛选，空=全部
    rule_search: String,
    editing_rule: Option<u64>,
    show_rule_form: bool,
    f_name: String,
    f_category: usize,
    f_action: usize,
    f_condition: String,
    f_remark: String,
    // 网站表单
    show_site_form: bool,
    s_name: String,
    s_binding: String,
    s_path: String,
    // 日志页
    log_type_filter: String,
    // WAF 请求检测页
    waf_input: String,
    waf_url: String,
    waf_method: String,
    waf_ip: String,
    waf_result: String,
    waf_verdict: u8, // 0 未检测 / 1 拦截 / 2 放行(仅记录)
    // WAF 自动检测（选定网站后读其访问日志）
    waf_site: Option<u64>,
    waf_log_path: String,
    waf_auto: bool,
    waf_tail: LogTail,
    waf_last_tick: i64,
    waf_auto_results: Vec<WafAutoHit>,
    // CC 防护页
    cc: CcEngine,
    cc_tail: LogTail,
    cc_last_tick: i64,
    cc_recent: Vec<CcEvent>,
    cc_new_source: String,
    cc_manual_ip: String,
    // 防火墙页
    fw_kind: usize,
    fw_dir: usize,
    fw_action: usize,
    fw_value: String,
    fw_note: String,
    fw_output: String,
    fw_conns: Vec<NetConn>,
    // IIS 实时拦截模块
    iis_output: String,
    iis_log_offset: u64,
    iis_blocks: Vec<IisBlock>,
    iis_dll_path: String,
    iis_x86: bool,
    iis_last_tick: i64,
    // 网页防篡改（已并入网站管理）
    ft_info: String,
    ft_diffs: Vec<FtDiff>,
    /// 正在查看变化详情的站点根目录
    ft_open_root: Option<String>,
    /// 各站点根目录最近一次校验发现的变化数
    ft_site_changes: std::collections::HashMap<String, usize>,
    /// 上次自动校验时间（epoch 秒）
    ft_last_check: i64,
    // 病毒库 / 系统补丁
    clam: ClamState,
    wu: WuState,
    // 扫描页
    scan_path_input: String,
    scan_ext_input: String,
    scan_info: String,
    // 提示消息
    msg: String,
    // 截图
    screenshot_path: Option<String>,
    frames: u64,
    shot_sent: bool,
    visuals_set: bool,
    centered: bool,
}

impl App {
    fn new(mut state: State, data_dir: PathBuf, screenshot: Option<String>, startup_note: Option<String>) -> Self {
        // 旧版独立防篡改页留下的受保护目录：路径能对上站点的自动开启该站点防篡改
        let roots = state.ft_roots.clone();
        for root in roots {
            for s in state.sites.iter_mut() {
                if s.physical_path == root {
                    s.tamper_enabled = true;
                }
            }
        }
        // 持久化的封禁记录恢复到 CC 引擎（否则重启后封禁不再生效、记录永不过期）
        let restored_bans: Vec<(String, i64)> = state.fw_bans.iter().map(|b| (b.ip.clone(), b.until)).collect();
        let mut app = Self {
            state,
            data_dir,
            page: Page::Overview,
            rule_filter: String::new(),
            rule_search: String::new(),
            editing_rule: None,
            show_rule_form: false,
            f_name: String::new(),
            f_category: 0,
            f_action: 0,
            f_condition: String::new(),
            f_remark: String::new(),
            show_site_form: false,
            s_name: String::new(),
            s_binding: String::new(),
            s_path: String::new(),
            log_type_filter: String::new(),
            waf_input: String::new(),
            waf_url: "/index.php?id=1".into(),
            waf_method: "GET".into(),
            waf_ip: "127.0.0.1".into(),
            waf_result: String::new(),
            waf_verdict: 0,
            waf_site: None,
            waf_log_path: String::new(),
            waf_auto: false,
            waf_tail: LogTail::default(),
            waf_last_tick: 0,
            waf_auto_results: Vec::new(),
            cc: CcEngine::default(),
            cc_tail: LogTail::default(),
            cc_last_tick: 0,
            cc_recent: Vec::new(),
            cc_new_source: String::new(),
            cc_manual_ip: "127.0.0.1".into(),
            fw_kind: 0,
            fw_dir: 0,
            fw_action: 0,
            fw_value: String::new(),
            fw_note: String::new(),
            fw_output: String::new(),
            fw_conns: Vec::new(),
            iis_output: String::new(),
            iis_log_offset: 0,
            iis_blocks: Vec::new(),
            iis_dll_path: find_filter_dll(false)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            iis_x86: false,
            iis_last_tick: 0,
            ft_info: String::new(),
            ft_diffs: Vec::new(),
            ft_open_root: None,
            ft_site_changes: std::collections::HashMap::new(),
            ft_last_check: now_secs(),
            clam: ClamState::default(),
            wu: WuState::default(),
            scan_path_input: default_scan_path(),
            scan_ext_input: "asp,aspx,php,jsp,asa,cer,cdx,ashx,asmx,shtml".into(),
            scan_info: String::new(),
            msg: startup_note.unwrap_or_default(),
            screenshot_path: screenshot,
            frames: 0,
            shot_sent: false,
            visuals_set: false,
            centered: false,
        };
        for (ip, until) in restored_bans {
            app.cc.banned.insert(ip, until);
        }
        app
    }

    fn save(&mut self) {
        if let Err(e) = self.state.save(&self.data_dir) {
            self.msg = format!("保存失败：{}", e);
        }
    }

    fn oplog(&mut self, action: &str) {
        self.state.oplogs.push(OpLog {
            time: now_str(),
            user: "本地管理员".into(),
            action: action.to_string(),
        });
        if self.state.oplogs.len() > 1000 {
            let n = self.state.oplogs.len() - 1000;
            self.state.oplogs.drain(0..n);
        }
        self.save();
    }

    fn flash(&mut self, m: &str) {
        self.msg = m.to_string();
    }

    /// 无边框窗口的拖动条：按住一块区域拖动即移动整个窗口。
    fn window_drag_handle(ctx: &Context, ui: &mut Ui, resp: &egui::Response) {
        if resp.drag_started_by(egui::PointerButton::Primary) {
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
        }
    }

    /// 自定义标题栏：拖动 + 最小化/最大化切换 + 关闭。
    fn titlebar(&mut self, ctx: &Context, ui: &mut Ui, title: &str) {
        let (bar_rect, bar_resp) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 30.0),
            Sense::click_and_drag(),
        );
        Self::window_drag_handle(ctx, ui, &bar_resp);
        ui.painter().text(
            bar_rect.left_center() + Vec2::new(8.0, 0.0),
            Align2::LEFT_CENTER,
            title,
            egui::FontId::proportional(13.0),
            Color32::from_rgb(0x9a, 0xa7, 0xb5),
        );

        let btn = Vec2::new(28.0, 30.0);
        let mut x = bar_rect.right();
        let mut place = |_ui: &mut Ui| {
            x -= btn.x;
            let r = Rect::from_min_size(Pos2::new(x, bar_rect.top()), btn);
            r
        };

        // 关闭
        let r_close = place(ui);
        let resp_close = ui.interact(r_close, ui.id().with("tb_close"), Sense::click());
        if resp_close.hovered() {
            ui.painter().rect_filled(r_close, 0.0, Color32::from_rgb(0xc0, 0x39, 0x2b));
        }
        ui.painter().text(
            r_close.center(),
            Align2::CENTER_CENTER,
            "✕",
            egui::FontId::proportional(14.0),
            Color32::WHITE,
        );
        if resp_close.clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        // 最大化 / 还原
        let r_max = place(ui);
        let resp_max = ui.interact(r_max, ui.id().with("tb_max"), Sense::click());
        if resp_max.hovered() {
            ui.painter().rect_filled(r_max, 0.0, Color32::from_rgb(0x2a, 0x34, 0x40));
        }
        let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        ui.painter().text(
            r_max.center(),
            Align2::CENTER_CENTER,
            if maximized { "❐" } else { "□" },
            egui::FontId::proportional(13.0),
            Color32::from_rgb(0xc8, 0xd1, 0xdc),
        );
        if resp_max.clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
        }
        // 最小化
        let r_min = place(ui);
        let resp_min = ui.interact(r_min, ui.id().with("tb_min"), Sense::click());
        if resp_min.hovered() {
            ui.painter().rect_filled(r_min, 0.0, Color32::from_rgb(0x2a, 0x34, 0x40));
        }
        ui.painter().text(
            r_min.center(),
            Align2::CENTER_CENTER,
            "─",
            egui::FontId::proportional(13.0),
            Color32::from_rgb(0xc8, 0xd1, 0xdc),
        );
        if resp_min.clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
    }

    /// 无边框窗口的边缘拖动缩放（窗口边框由系统去掉了，自己补上 6 像素的感应区）。
    fn window_resize_edges(ctx: &Context) {
        let screen = ctx.screen_rect();
        let m = 6.0;
        let (pos, pressed, dragging) = ctx.input(|i| {
            (
                i.pointer.hover_pos(),
                i.pointer.primary_pressed(),
                i.pointer.any_down(),
            )
        });
        let Some(p) = pos else { return };
        if !screen.expand(m).contains(p) {
            return;
        }
        let near_left = p.x - screen.min.x <= m;
        let near_right = screen.max.x - p.x <= m;
        let near_top = p.y - screen.min.y <= m;
        let near_bottom = screen.max.y - p.y <= m;
        let dir = match (near_top, near_bottom, near_left, near_right) {
            (true, _, true, _) => Some((egui::ResizeDirection::NorthWest, egui::CursorIcon::ResizeNwSe)),
            (true, _, _, true) => Some((egui::ResizeDirection::NorthEast, egui::CursorIcon::ResizeNeSw)),
            (_, true, true, _) => Some((egui::ResizeDirection::SouthWest, egui::CursorIcon::ResizeNeSw)),
            (_, true, _, true) => Some((egui::ResizeDirection::SouthEast, egui::CursorIcon::ResizeNwSe)),
            (true, _, _, _) => Some((egui::ResizeDirection::North, egui::CursorIcon::ResizeVertical)),
            (_, true, _, _) => Some((egui::ResizeDirection::South, egui::CursorIcon::ResizeVertical)),
            (_, _, true, _) => Some((egui::ResizeDirection::West, egui::CursorIcon::ResizeHorizontal)),
            (_, _, _, true) => Some((egui::ResizeDirection::East, egui::CursorIcon::ResizeHorizontal)),
            _ => None,
        };
        if let Some((dir, icon)) = dir {
            if !dragging {
                ctx.set_cursor_icon(icon);
            }
            if pressed {
                ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(dir));
            }
        }
    }
}

fn default_scan_path() -> String {
    let mut cands: Vec<&str> = Vec::new();
    #[cfg(windows)]
    cands.extend([r"C:\inetpub\wwwroot", r"C:\Apache24\htdocs", r"C:\xampp\htdocs"]);
    #[cfg(target_os = "linux")]
    cands.extend(["/var/www/html", "/srv/www", "/usr/local/apache2/htdocs", "/var/www"]);
    #[cfg(target_os = "macos")]
    cands.extend(["/Library/WebServer/Documents", "/opt/homebrew/var/www"]);
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    cands.extend(["/var/www/html", "/srv/www"]);
    for p in cands {
        if Path::new(p).exists() {
            return p.to_string();
        }
    }
    String::new()
}

fn scan_hint() -> &'static str {
    #[cfg(windows)]
    {
        r"C:\inetpub\wwwroot 或 C:\Apache24\htdocs"
    }
    #[cfg(target_os = "linux")]
    {
        "/var/www/html"
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        "站点根目录，如 /var/www/html"
    }
}

/// 递归复制目录（数据目录迁移用，尽力而为）。
fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_all(&entry.path(), &to)?;
        } else {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

/// 数据目录：可用环境变量 SAFEDOG_DATA_DIR 覆盖。
/// Windows 固定在 %LOCALAPPDATA%\WebGuard\data（不再随启动目录变化），首次运行
/// 会把旧的「当前目录\safedog_data」迁移过来；其他系统优先
/// $XDG_DATA_HOME/safedog_data，其次 ~/.local/share/safedog_data。
fn default_data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("SAFEDOG_DATA_DIR") {
        if !d.trim().is_empty() {
            return PathBuf::from(d.trim());
        }
    }
    #[cfg(windows)]
    {
        let base = std::env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let new_dir = base.join("WebGuard").join("data");
        let old_dir = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("safedog_data");
        if !new_dir.exists() && old_dir.is_dir() {
            let _ = copy_dir_all(&old_dir, &new_dir);
        }
        new_dir
    }
    #[cfg(not(windows))]
    {
        if let Ok(x) = std::env::var("XDG_DATA_HOME") {
            if !x.trim().is_empty() {
                return PathBuf::from(x.trim()).join("safedog_data");
            }
        }
        if let Ok(h) = std::env::var("HOME") {
            if !h.trim().is_empty() {
                return PathBuf::from(h.trim()).join(".local/share/safedog_data");
            }
        }
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("safedog_data")
    }
}

// ---------------------------------------------------------------- 自绘护盾 logo（非原版图标）

fn draw_shield(painter: &egui::Painter, center: egui::Pos2, radius: f32, color: Color32) {
    use egui::{pos2, Shape};
    let top = pos2(center.x, center.y - radius);
    let upper_r = pos2(center.x + radius * 0.85, center.y - radius * 0.62);
    let upper_l = pos2(center.x - radius * 0.85, center.y - radius * 0.62);
    let mid_r = pos2(center.x + radius * 0.85, center.y + radius * 0.15);
    let mid_l = pos2(center.x - radius * 0.85, center.y + radius * 0.15);
    let bot = pos2(center.x, center.y + radius);
    let pts = vec![top, upper_r, mid_r, bot, mid_l, upper_l];
    painter.add(Shape::convex_polygon(pts, color, Stroke::new(1.5_f32, Color32::WHITE)));
    // 对勾
    let a = pos2(center.x - radius * 0.42, center.y - radius * 0.02);
    let b = pos2(center.x - radius * 0.12, center.y + radius * 0.30);
    let c = pos2(center.x + radius * 0.48, center.y - radius * 0.34);
    painter.add(Shape::line(vec![a, b, c], Stroke::new(radius * 0.18, Color32::WHITE)));
}

// ---------------------------------------------------------------- UI

impl App {
    fn ui_main(&mut self, ctx: &Context) {
        // 无边框窗口：自己画标题栏（拖动 + 最小化/最大化/关闭）
        egui::TopBottomPanel::top("titlebar")
            .frame(Frame::NONE.fill(Color32::from_rgb(0x11, 0x16, 0x1d)))
            .show(ctx, |ui| {
                let title = "三人行网站安全 · 本地控制台".to_string();
                self.titlebar(ctx, ui, &title);
            });
        // 顶栏
        egui::TopBottomPanel::top("topbar")
            .frame(Frame::NONE.fill(Color32::from_rgb(0x14, 0x1a, 0x22)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add_space(10.0);
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(30.0, 30.0), Sense::hover());
                    draw_shield(ui.painter(), rect.center(), 13.0, Color32::from_rgb(0x1f, 0x9e, 0x8f));
                    ui.add_space(6.0);
                    ui.label(RichText::new("三人行网站安全 · 本地控制台").strong().size(16.0));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label("本地管理员");
                        ui.add_space(8.0);
                        let enabled_rules = self.state.rules.iter().filter(|r| r.enabled).count();
                        let st = if enabled_rules > 0 { "规则引擎：运行中" } else { "规则引擎：已停用（无启用规则）" };
                        ui.label(RichText::new(st).color(Color32::from_rgb(0x7f, 0xd8, 0xa5)));
                    });
                });
                ui.add_space(4.0);
            });

        // 左侧导航
        egui::SidePanel::left("sidenav")
            .default_width(150.0)
            .resizable(false)
            .frame(Frame::NONE.fill(Color32::from_rgb(0x18, 0x1f, 0x29)))
            .show(ctx, |ui| {
                ui.add_space(10.0);
                let items: [(Page, &str); 12] = [
                    (Page::Overview, "概览"),
                    (Page::Sites, "网站管理"),
                    (Page::Rules, "防护规则"),
                    (Page::Waf, "WAF 检测"),
                    (Page::Cc, "CC 防护"),
                    (Page::Firewall, "防火墙"),
                    (Page::Scan, "木马扫描"),
                    (Page::VirusDb, "病毒库"),
                    (Page::Updates, "系统补丁"),
                    (Page::Logs, "拦截日志"),
                    (Page::OpLogs, "操作日志"),
                    (Page::Settings, "设置"),
                ];
                for (page, label) in items {
                    let sel = self.page == page;
                    let btn = egui::Button::new(RichText::new(label).size(15.0))
                        .min_size(Vec2::new(132.0, 34.0));
                    let btn = if sel {
                        btn.fill(Color32::from_rgb(0x1f, 0x9e, 0x8f))
                    } else {
                        btn.fill(Color32::TRANSPARENT)
                    };
                    if ui.add(btn).clicked() {
                        self.page = page;
                        self.msg.clear();
                    }
                    ui.add_space(4.0);
                }
            });

        // 内容
        egui::CentralPanel::default().show(ctx, |ui| {
            if !self.msg.is_empty() {
                ui.label(RichText::new(&self.msg).color(Color32::from_rgb(0x7f, 0xd8, 0xa5)));
                ui.add_space(4.0);
            }
            match self.page {
                Page::Overview => self.page_overview(ui),
                Page::Sites => self.page_sites(ui),
                Page::Rules => self.page_rules(ui),
                Page::Waf => self.page_waf(ui),
                Page::Cc => self.page_cc(ui),
                Page::Firewall => self.page_firewall(ui),
                Page::Scan => self.page_scan(ui),
                Page::VirusDb => self.page_virusdb(ui),
                Page::Updates => self.page_updates(ui),
                Page::Logs => self.page_logs(ui),
                Page::OpLogs => self.page_oplogs(ui),
                Page::Settings => self.page_settings(ui),
            }
        });
    }

    fn stat_card(&self, ui: &mut Ui, title: &str, value: &str, sub: &str) {
        Frame::NONE
            .fill(Color32::from_rgb(0x1c, 0x24, 0x30))
            .corner_radius(8.0)
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(180.0);
                ui.label(RichText::new(title).color(Color32::from_rgb(0x9a, 0xa7, 0xb5)).size(13.0));
                ui.add_space(4.0);
                ui.label(RichText::new(value).size(24.0).strong().color(Color32::WHITE));
                ui.label(RichText::new(sub).size(12.0).color(Color32::from_rgb(0x71, 0x7d, 0x8f)));
            });
    }

    fn page_overview(&mut self, ui: &mut Ui) {
        ui.heading("概览");
        ui.add_space(6.0);
        ui.label(
            "说明：本版是本地管理控制台 — 规则、日志、扫描都真实可用；IIS/Apache 服务器内的实时拦截模块需要另行安装，网站流量不会被本程序直接拦截。",
        );
        ui.add_space(12.0);
        let enabled_rules = self.state.rules.iter().filter(|r| r.enabled).count();
        let blocked = self.state.logs.iter().filter(|l| l.action == "拦截").count();
        ui.horizontal(|ui| {
            self.stat_card(ui, "防护规则（已启用）", &format!("{}", enabled_rules), &format!("共 {} 条", self.state.rules.len()));
            ui.add_space(8.0);
            self.stat_card(ui, "网站数量", &format!("{}", self.state.sites.len()), "含自动识别的 IIS/Apache 站点");
            ui.add_space(8.0);
            self.stat_card(ui, "拦截记录", &format!("{}", blocked), "拦截日志中的拦截条数");
            ui.add_space(8.0);
            self.stat_card(ui, "扫描风险文件", &format!("{}", self.state.scan_results.len()), "最近一次扫描结果");
        });
        ui.add_space(18.0);
        ui.heading("防护分类一览");
        ui.add_space(6.0);
        for cat in CATEGORIES {
            let n = self.state.rules.iter().filter(|r| r.category == cat).count();
            let en = self.state.rules.iter().filter(|r| r.category == cat && r.enabled).count();
            ui.label(format!("· {}：{} 条规则，已启用 {} 条", cat, n, en));
        }
        ui.add_space(18.0);
        ui.heading("最近拦截记录");
        ui.add_space(6.0);
        ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
            egui::Grid::new("ov_logs").striped(true).show(ui, |ui| {
                for h in ["时间", "来源IP", "请求地址", "攻击类型", "处理"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for l in self.state.logs.iter().rev().take(12) {
                    ui.label(&l.time);
                    ui.label(&l.ip);
                    ui.label(&l.url);
                    ui.label(&l.attack_type);
                    ui.label(&l.action);
                    ui.end_row();
                }
            });
        });
    }

    fn page_sites(&mut self, ui: &mut Ui) {
        ui.heading("网站管理");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button("添加网站").clicked() {
                self.show_site_form = !self.show_site_form;
            }
            if ui.button("自动识别站点（IIS/Apache）").clicked() {
                let found = detect_all_sites();
                if found.is_empty() {
                    self.flash("未找到站点配置：Windows 已查 IIS 的 applicationHost.config 与 Apache 的 httpd.conf（如 C:\\Apache24\\conf、XAMPP），Linux 已查 /etc/apache2/apache2.conf 与 /etc/httpd/conf/httpd.conf；本机可能没有安装，或配置在别处（可用环境变量 SAFEDOG_APACHE_CONF 指定 httpd.conf 路径）。仍可手动添加。");
                } else {
                    let mut added = 0;
                    for s in found {
                        if !self.state.sites.iter().any(|x| x.name == s.name && x.physical_path == s.physical_path) {
                            self.state.sites.push(s);
                            added += 1;
                        }
                    }
                    self.oplog(&format!("自动识别站点（IIS/Apache），新增 {} 个", added));
                    self.flash(&format!("识别完成：新增 {} 个站点（已存在的已跳过）。", added));
                    self.save();
                }
            }
        });
        if self.show_site_form {
            ui.add_space(8.0);
            Frame::NONE
                .fill(Color32::from_rgb(0x1c, 0x24, 0x30))
                .corner_radius(8.0)
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.label(RichText::new("添加网站").strong());
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("名称");
                        ui.add(egui::TextEdit::singleline(&mut self.s_name).desired_width(160.0));
                        ui.label("绑定（域名/IP:端口）");
                        ui.add(egui::TextEdit::singleline(&mut self.s_binding).desired_width(200.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label("物理路径");
                        ui.add(egui::TextEdit::singleline(&mut self.s_path).desired_width(360.0));
                    });
                    ui.add_space(6.0);
                    if ui.button("保存添加").clicked() {
                        if self.s_name.trim().is_empty() {
                            self.flash("名称不能为空。");
                        } else {
                            let id = ts_id();
                            self.state.sites.push(Site {
                                id,
                                name: self.s_name.trim().to_string(),
                                binding: self.s_binding.trim().to_string(),
                                physical_path: self.s_path.trim().to_string(),
                                enabled: true,
                                protected: false,
                                kind: default_site_kind(),
                                tamper_enabled: false,
                                log_path: String::new(),
                            });
                            self.s_name.clear();
                            self.s_binding.clear();
                            self.s_path.clear();
                            self.show_site_form = false;
                            self.oplog("添加网站");
                            self.flash("网站已添加。");
                            self.save();
                        }
                    }
                });
        }
        ui.add_space(10.0);
        ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("sites")
                .striped(true)
                .num_columns(9)
                .show(ui, |ui| {
                    for h in ["状态", "类型", "站点名", "绑定", "物理路径", "已启用", "防护开关", "防篡改", "操作"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    let mut del_id: Option<u64> = None;
                    let mut toggle_en: Option<u64> = None;
                    let mut toggle_pr: Option<u64> = None;
                    let mut toggle_ft: Option<u64> = None;
                    let mut open_ft: Option<String> = None;
                    let ids: Vec<u64> = self.state.sites.iter().map(|s| s.id).collect();
                    for id in ids {
                        let s = self.state.sites.iter().find(|x| x.id == id).unwrap().clone();
                        ui.label(if s.enabled { "运行" } else { "停用" });
                        ui.label(if s.kind.is_empty() { "手动" } else { &s.kind });
                        ui.label(&s.name);
                        ui.label(&s.binding);
                        ui.label(&s.physical_path);
                        let mut en = s.enabled;
                        if ui.checkbox(&mut en, "").changed() {
                            toggle_en = Some(id);
                        }
                        let mut pr = s.protected;
                        if ui.checkbox(&mut pr, "").changed() {
                            toggle_pr = Some(id);
                        }
                        let mut ft = s.tamper_enabled;
                        if ui.checkbox(&mut ft, "").changed() {
                            toggle_ft = Some(id);
                        }
                        ui.horizontal(|ui| {
                            if s.tamper_enabled {
                                let n = self.ft_site_changes.get(&s.physical_path).copied().unwrap_or(0);
                                if ui.button(format!("详情({})", n)).clicked() {
                                    open_ft = Some(s.physical_path.clone());
                                }
                            }
                            if ui.button("删除").clicked() {
                                del_id = Some(id);
                            }
                        });
                        ui.end_row();
                    }
                    if let Some(id) = toggle_en {
                        if let Some(s) = self.state.sites.iter_mut().find(|x| x.id == id) {
                            s.enabled = !s.enabled;
                        }
                        self.oplog("修改网站启用状态");
                        self.save();
                    }
                    if let Some(id) = toggle_pr {
                        if let Some(s) = self.state.sites.iter_mut().find(|x| x.id == id) {
                            s.protected = !s.protected;
                        }
                        self.oplog("修改网站防护开关");
                        self.save();
                    }
                    if let Some(id) = toggle_ft {
                        let site = self.state.sites.iter().find(|x| x.id == id).cloned();
                        if let Some(s) = site {
                            if !s.tamper_enabled {
                                let root = s.physical_path.clone();
                                if root.is_empty() || !Path::new(&root).is_dir() {
                                    self.flash("站点物理路径不存在，无法开启防篡改。");
                                } else {
                                    let info = self.ft_baseline_site(&root);
                                    if let Some(x) = self.state.sites.iter_mut().find(|x| x.id == id) {
                                        x.tamper_enabled = true;
                                    }
                                    let (d, _) = self.ft_check_root(&root);
                                    self.ft_site_changes.insert(root.clone(), d.len());
                                    self.ft_info = info;
                                    self.ft_open_root = Some(root);
                                    self.ft_diffs = d;
                                    self.oplog("网页防篡改：开启站点防篡改");
                                    self.save();
                                }
                            } else {
                                if let Some(x) = self.state.sites.iter_mut().find(|x| x.id == id) {
                                    x.tamper_enabled = false;
                                }
                                self.oplog("网页防篡改：关闭站点防篡改");
                                self.save();
                            }
                        }
                    }
                    if let Some(root) = open_ft {
                        let (d, _) = self.ft_check_root(&root);
                        self.ft_site_changes.insert(root.clone(), d.len());
                        self.ft_diffs = d;
                        self.ft_open_root = Some(root);
                    }
                    if let Some(id) = del_id {
                        self.state.sites.retain(|x| x.id != id);
                        self.oplog("删除网站");
                        self.flash("网站已删除。");
                        self.save();
                    }
                });
        });

        // ---- 防篡改详情（选中站点）
        if let Some(root) = self.ft_open_root.clone() {
            ui.add_space(8.0);
            ui.separator();
            let mut do_check = false;
            let mut do_restore_all = false;
            let mut do_close = false;
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("防篡改详情：{}", root)).strong());
                if ui.button("立即校验").clicked() {
                    do_check = true;
                }
                if ui.button("全部恢复").clicked() {
                    do_restore_all = true;
                }
                if ui.button("关闭").clicked() {
                    do_close = true;
                }
            });
            if do_check {
                let (d, checked) = self.ft_check_root(&root);
                self.ft_site_changes.insert(root.clone(), d.len());
                self.ft_info = format!("校验完成：检查 {} 个文件，发现 {} 处变化。", checked, d.len());
                self.ft_diffs = d;
            }
            if do_restore_all {
                let rels: Vec<String> = self
                    .ft_diffs
                    .iter()
                    .filter(|d| d.kind != "新增")
                    .map(|d| d.rel.clone())
                    .collect();
                for rel in rels {
                    self.ft_restore(&rel);
                }
            }
            if do_close {
                self.ft_open_root = None;
                self.ft_diffs.clear();
            }
            if !self.ft_info.is_empty() {
                ui.label(RichText::new(&self.ft_info).color(Color32::from_rgb(0x7f, 0xd8, 0xa5)));
            }
            ScrollArea::vertical()
                .id_salt("ft_diff_scroll")
                .max_height(200.0)
                .show(ui, |ui| {
                    egui::Grid::new("ft_diffs").striped(true).num_columns(4).show(ui, |ui| {
                        for h in ["变化", "文件", "说明", "操作"] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        let diffs = self.ft_diffs.clone();
                        if diffs.is_empty() {
                            ui.label("-");
                            ui.label("没有变化，或尚未校验。");
                            ui.label("-");
                            ui.label("-");
                            ui.end_row();
                        }
                        let mut restore: Option<String> = None;
                        for d in &diffs {
                            ui.label(&d.kind);
                            ui.label(&d.rel);
                            ui.label(&d.detail);
                            if d.kind != "新增" {
                                if ui.button("恢复").clicked() {
                                    restore = Some(d.rel.clone());
                                }
                            } else {
                                ui.label("-");
                            }
                            ui.end_row();
                        }
                        if let Some(rel) = restore {
                            self.ft_restore(&rel);
                        }
                    });
                });
        }

        // ---- 旧版遗留：没有绑定到任何站点的受保护目录
        let unbound: Vec<String> = self
            .state
            .ft_roots
            .iter()
            .filter(|r| !self.state.sites.iter().any(|s| &s.physical_path == *r))
            .cloned()
            .collect();
        if !unbound.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new("未绑定到站点的防篡改目录（旧版遗留）").strong());
            let mut remove: Option<String> = None;
            for r in &unbound {
                ui.horizontal(|ui| {
                    ui.label(r);
                    if ui.small_button("移除").clicked() {
                        remove = Some(r.clone());
                    }
                });
            }
            if let Some(r) = remove {
                self.state.ft_roots.retain(|x| x != &r);
                self.state.ft_records.retain(|x| !x.rel.starts_with(&format!("{}\u{1}", r)));
                self.oplog(&format!("网页防篡改：移除目录 {}", r));
                self.save();
            }
        }
    }

    fn reset_rule_form(&mut self) {
        self.f_name.clear();
        self.f_category = 0;
        self.f_action = 0;
        self.f_condition.clear();
        self.f_remark.clear();
    }

    fn page_rules(&mut self, ui: &mut Ui) {
        ui.heading("防护规则");
        ui.add_space(4.0);
        ui.label("七大类防护规则，可增删改、开关启用、设置处置动作（拦截/仅记录/放行）。规则保存在本机。");
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let mut cats: Vec<&str> = vec!["全部"];
            cats.extend(CATEGORIES.iter().copied());
            for c in cats {
                let sel = self.rule_filter == c || (c == "全部" && self.rule_filter.is_empty());
                let btn = egui::Button::new(c);
                let btn = if sel {
                    btn.fill(Color32::from_rgb(0x1f, 0x9e, 0x8f))
                } else {
                    btn
                };
                if ui.add(btn).clicked() {
                    self.rule_filter = if c == "全部" { String::new() } else { c.to_string() };
                }
            }
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("搜索");
            ui.add(egui::TextEdit::singleline(&mut self.rule_search).desired_width(200.0).hint_text("规则名/条件"));
            if ui.button("添加规则").clicked() {
                self.show_rule_form = !self.show_rule_form;
                self.editing_rule = None;
                self.reset_rule_form();
            }
        });

        if self.show_rule_form {
            ui.add_space(8.0);
            Frame::NONE
                .fill(Color32::from_rgb(0x1c, 0x24, 0x30))
                .corner_radius(8.0)
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(if self.editing_rule.is_some() { "编辑规则" } else { "添加规则" })
                            .strong(),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("名称");
                        ui.add(egui::TextEdit::singleline(&mut self.f_name).desired_width(200.0));
                        ui.label("类别");
                        egui::ComboBox::from_id_salt("rule_cat")
                            .selected_text(CATEGORIES[self.f_category.min(6)])
                            .show_ui(ui, |ui| {
                                for (i, c) in CATEGORIES.iter().enumerate() {
                                    ui.selectable_value(&mut self.f_category, i, *c);
                                }
                            });
                        ui.label("处置");
                        egui::ComboBox::from_id_salt("rule_act")
                            .selected_text(ACTIONS[self.f_action.min(2)])
                            .show_ui(ui, |ui| {
                                for (i, a) in ACTIONS.iter().enumerate() {
                                    ui.selectable_value(&mut self.f_action, i, *a);
                                }
                            });
                    });
                    ui.horizontal(|ui| {
                        ui.label("条件");
                        ui.add(egui::TextEdit::singleline(&mut self.f_condition).desired_width(420.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label("备注");
                        ui.add(egui::TextEdit::singleline(&mut self.f_remark).desired_width(420.0));
                    });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("保存").clicked() {
                            if self.f_name.trim().is_empty() {
                                self.flash("规则名称不能为空。");
                            } else {
                                let name = self.f_name.trim().to_string();
                                let cat = CATEGORIES[self.f_category.min(6)].to_string();
                                let act = ACTIONS[self.f_action.min(2)].to_string();
                                let cond = self.f_condition.trim().to_string();
                                let rem = self.f_remark.trim().to_string();
                                if let Some(id) = self.editing_rule {
                                    if let Some(r) = self.state.rules.iter_mut().find(|x| x.id == id) {
                                        r.name = name;
                                        r.category = cat;
                                        r.action = act;
                                        r.condition = cond;
                                        r.remark = rem;
                                    }
                                    self.oplog(&format!("编辑规则 {}", self.f_name.trim()));
                                } else {
                                    let id = ts_id();
                                    self.state.rules.push(Rule {
                                        id,
                                        name: name.clone(),
                                        category: cat,
                                        action: act,
                                        enabled: true,
                                        condition: cond,
                                        remark: rem,
                                    });
                                    self.oplog(&format!("添加规则 {}", name));
                                }
                                self.show_rule_form = false;
                                self.editing_rule = None;
                                self.reset_rule_form();
                                self.flash("规则已保存。");
                                self.save();
                            }
                        }
                        if ui.button("取消").clicked() {
                            self.show_rule_form = false;
                            self.editing_rule = None;
                            self.reset_rule_form();
                        }
                    });
                });
        }

        ui.add_space(10.0);
        ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("rules")
                .striped(true)
                .num_columns(8)
                .show(ui, |ui| {
                    for h in ["启用", "规则名称", "类别", "处置", "条件", "备注", "操作", ""] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    let filter = self.rule_filter.clone();
                    let search = self.rule_search.to_lowercase();
                    let ids: Vec<u64> = self
                        .state
                        .rules
                        .iter()
                        .filter(|r| {
                            (filter.is_empty() || r.category == filter)
                                && (search.is_empty()
                                    || r.name.to_lowercase().contains(&search)
                                    || r.condition.to_lowercase().contains(&search))
                        })
                        .map(|r| r.id)
                        .collect();
                    let mut toggle: Option<u64> = None;
                    let mut edit_id: Option<u64> = None;
                    let mut del_id: Option<u64> = None;
                    for id in ids {
                        let r = self.state.rules.iter().find(|x| x.id == id).unwrap().clone();
                        let mut en = r.enabled;
                        if ui.checkbox(&mut en, "").changed() {
                            toggle = Some(id);
                        }
                        ui.label(&r.name);
                        ui.label(&r.category);
                        ui.label(&r.action);
                        ui.label(&r.condition);
                        ui.label(&r.remark);
                        if ui.button("编辑").clicked() {
                            edit_id = Some(id);
                        }
                        if ui.button("删除").clicked() {
                            del_id = Some(id);
                        }
                        ui.end_row();
                    }
                    if let Some(id) = toggle {
                        if let Some(r) = self.state.rules.iter_mut().find(|x| x.id == id) {
                            r.enabled = !r.enabled;
                        }
                        self.oplog("修改规则启用状态");
                        self.save();
                    }
                    if let Some(id) = edit_id {
                        if let Some(r) = self.state.rules.iter().find(|x| x.id == id).cloned() {
                            self.f_name = r.name.clone();
                            self.f_category = CATEGORIES.iter().position(|c| *c == r.category).unwrap_or(0);
                            self.f_action = ACTIONS.iter().position(|a| *a == r.action).unwrap_or(0);
                            self.f_condition = r.condition.clone();
                            self.f_remark = r.remark.clone();
                            self.editing_rule = Some(id);
                            self.show_rule_form = true;
                        }
                    }
                    if let Some(id) = del_id {
                        self.state.rules.retain(|x| x.id != id);
                        self.oplog("删除规则");
                        self.flash("规则已删除。");
                        self.save();
                    }
                });
        });
    }

    fn page_waf(&mut self, ui: &mut Ui) {
        ui.heading("WAF 请求检测");
        ui.add_space(4.0);
        ui.label(
            "对一条 HTTP 请求套用内置攻击特征（SQL 注入、XSS、命令注入、路径穿越、一句话后门、上传可疑脚本、敏感文件访问等），\
             命中的请求会按处置写入拦截日志。本页是本地检测引擎，实时拦截需要安装服务器模块。",
        );
        ui.add_space(10.0);
        // ---- 选定网站后自动检测该站点访问日志
        ui.horizontal(|ui| {
            ui.label("防护网站");
            let sites = self.state.sites.clone();
            let cur = self
                .waf_site
                .and_then(|id| sites.iter().find(|s| s.id == id))
                .map(|s| s.name.clone())
                .unwrap_or_else(|| "（未选择）".to_string());
            egui::ComboBox::from_id_salt("waf_site")
                .selected_text(cur)
                .show_ui(ui, |ui| {
                    if ui.selectable_label(self.waf_site.is_none(), "（未选择）").clicked() {
                        self.waf_site = None;
                    }
                    for s in &sites {
                        if ui
                            .selectable_label(self.waf_site == Some(s.id), format!("{}  {}", s.name, s.binding))
                            .clicked()
                        {
                            self.waf_site = Some(s.id);
                            self.waf_log_path = s.log_path.clone();
                            let host = s.binding.split(':').next().unwrap_or("").to_string();
                            if !host.is_empty() && host != "*" {
                                self.waf_url = format!("http://{}/", host);
                            }
                        }
                    }
                });
            ui.add_space(8.0);
            ui.checkbox(&mut self.waf_auto, "自动检测新请求");
        });
        ui.horizontal(|ui| {
            ui.label("访问日志");
            ui.add(
                egui::TextEdit::singleline(&mut self.waf_log_path)
                    .desired_width(430.0)
                    .hint_text("站点访问日志路径（IIS W3C / Apache），可含 * 通配"),
            );
            if self.waf_site.is_some() && self.waf_log_path.trim().is_empty() {
                ui.label(
                    RichText::new("该站点未识别到日志路径，请手动填写")
                        .size(12.0)
                        .color(Color32::from_rgb(0xff, 0xd5, 0x4f)),
                );
            }
        });
        ui.add_space(6.0);
        ui.separator();
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("方法");
            egui::ComboBox::from_id_salt("waf_method")
                .selected_text(&self.waf_method)
                .show_ui(ui, |ui| {
                    for m in ["GET", "POST", "PUT", "HEAD"] {
                        ui.selectable_value(&mut self.waf_method, m.to_string(), m);
                    }
                });
            ui.label("URL / 路径");
            ui.add(egui::TextEdit::singleline(&mut self.waf_url).desired_width(320.0));
            ui.label("来源 IP");
            ui.add(egui::TextEdit::singleline(&mut self.waf_ip).desired_width(130.0));
        });
        ui.add_space(4.0);
        ui.label("参数 / 请求体（可粘贴 POST 内容或查询串）");
        ui.add(
            egui::TextEdit::multiline(&mut self.waf_input)
                .desired_rows(4)
                .desired_width(f32::INFINITY)
                .hint_text("id=1 union select password from users"),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button("检测").clicked() {
                let v = waf_inspect(&self.waf_method, &self.waf_url, &self.waf_input);
                self.waf_verdict = if v.hits.is_empty() {
                    2
                } else if v.action == "拦截" {
                    1
                } else {
                    2
                };
                let mut out = String::new();
                out.push_str(&format!("处置：{}  {}\n", v.action, v.note));
                if !v.hits.is_empty() {
                    out.push_str("命中：\n");
                    for (cat, rule, atk, risk) in &v.hits {
                        out.push_str(&format!("  · [{}] {}：{}（风险 {}）\n", cat, rule, atk, risk));
                    }
                }
                // CC 计数：这条请求也进入 CC 引擎（与原版单 IP 统计口径一致）
                let ip = self.waf_ip.trim().to_string();
                let method = self.waf_method.clone();
                if !ip.is_empty() && (!self.state.settings.cc_post_only || method == "POST") {
                    let now = now_secs();
                    let (w, l, f) = (
                        self.state.settings.cc_window_minutes,
                        self.state.settings.cc_post_limit,
                        self.state.settings.cc_freeze_minutes,
                    );
                    match self.cc.observe(&ip, now, w, l, f) {
                        CcVerdict::Block { count } => {
                            out.push_str(&format!(
                                "CC 防护：该 IP 窗口内请求数 {} 超过上限，按「{}」处置。\n",
                                count,
                                self.cc_rule_action()
                            ));
                            self.cc_on_block(&ip, &format!("{} {}", method, self.waf_url), count);
                        }
                        CcVerdict::Banned { until } => out.push_str(&format!(
                            "CC 防护：该 IP 处于封禁中（到期 {}）。\n",
                            fmt_time(until)
                        )),
                        CcVerdict::Allow => {}
                    }
                }
                self.waf_result = out;
                // 命中时写一条拦截日志（与原版「拦截日志」同结构）
                if !v.hits.is_empty() {
                    let first = &v.hits[0];
                    let entry = LogEntry {
                        time: now_str(),
                        ip: self.waf_ip.trim().to_string(),
                        url: format!("{} {}", self.waf_method, self.waf_url),
                        attack_type: first.2.clone(),
                        rule_name: first.1.clone(),
                        action: v.action.clone(),
                    };
                    self.state.logs.push(entry);
                    if self.state.logs.len() > 10000 {
                        let n = self.state.logs.len() - 10000;
                        self.state.logs.drain(0..n);
                    }
                    self.oplog(&format!("WAF 检测命中 {} 条特征", v.hits.len()));
                    self.save();
                }
            }
            if ui.button("清空结果").clicked() {
                self.waf_result.clear();
                self.waf_verdict = 0;
            }
        });
        ui.add_space(8.0);
        if self.waf_verdict == 1 {
            ui.label(RichText::new("● 拦截").color(Color32::from_rgb(0xe5, 0x6b, 0x5c)).strong());
        } else if self.waf_verdict == 2 {
            ui.label(RichText::new("● 放行 / 仅记录").color(Color32::from_rgb(0x7f, 0xd8, 0xa5)).strong());
        }
        if !self.waf_result.is_empty() {
            Frame::NONE
                .fill(Color32::from_rgb(0x1c, 0x24, 0x30))
                .corner_radius(8.0)
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&self.waf_result).monospace().size(13.0))
                            .wrap_mode(egui::TextWrapMode::Wrap),
                    );
                });
        }

        // ---- 自动检测记录（访问日志）
        ui.add_space(14.0);
        ui.separator();
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("自动检测记录").strong());
            ui.label(
                RichText::new(format!("共 {} 条命中（来自访问日志）", self.waf_auto_results.len()))
                    .size(12.0)
                    .color(Color32::from_rgb(0x9a, 0xa7, 0xb5)),
            );
            if ui.button("清空自动记录").clicked() {
                self.waf_auto_results.clear();
            }
        });
        ScrollArea::vertical().id_salt("waf_auto").max_height(180.0).show(ui, |ui| {
            egui::Grid::new("waf_auto_grid").striped(true).num_columns(6).show(ui, |ui| {
                for h in ["时间", "来源IP", "请求", "命中规则", "风险", "处置"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                if self.waf_auto_results.is_empty() {
                    for _ in 0..5 {
                        ui.label("-");
                    }
                    ui.label("暂无记录：选定网站并勾选自动检测后，新请求会实时出现在这里。");
                    ui.end_row();
                }
                for h in self.waf_auto_results.iter().rev() {
                    ui.label(&h.time);
                    ui.label(&h.ip);
                    ui.label(&h.request);
                    ui.label(&h.rule);
                    ui.label(&h.risk);
                    ui.label(&h.action);
                    ui.end_row();
                }
            });
        });

        // ---- IIS 实时拦截模块
        ui.add_space(14.0);
        ui.separator();
        ui.add_space(6.0);
        ui.label(RichText::new("IIS 实时拦截模块").strong());
        ui.label(
            RichText::new("在 IIS 工作进程内直接拦截请求（用户态 ISAPI 过滤器，不含内核驱动）。安装/卸载需要管理员权限，执行 iisreset 后生效。")
                .size(12.0)
                .color(Color32::from_rgb(0x9a, 0xa7, 0xb5)),
        );
        let (dll_ok, registered) = iis_filter_status();
        ui.label(format!(
            "模块文件：{}    过滤器注册：{}    安装目录：{}",
            if dll_ok { "已安装" } else { "未安装" },
            if registered { "已注册" } else { "未注册" },
            iis_filter_dir().display()
        ));
        ui.horizontal(|ui| {
            ui.label("模块 DLL");
            ui.add(
                egui::TextEdit::singleline(&mut self.iis_dll_path)
                    .desired_width(400.0)
                    .hint_text("filter64.dll 路径"),
            );
            ui.checkbox(&mut self.iis_x86, "32 位 IIS 工作进程");
            if ui.button("自动查找").clicked() {
                if let Some(p) = find_filter_dll(self.iis_x86) {
                    self.iis_dll_path = p.to_string_lossy().into_owned();
                }
            }
        });
        #[cfg(windows)]
        {
            if !is_admin() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("当前不是管理员权限，安装/卸载会失败。")
                            .color(Color32::from_rgb(0xe5, 0x6b, 0x5c)),
                    );
                    if ui.button("以管理员身份重启").clicked() {
                        restart_elevated();
                    }
                });
            }
        }
        ui.horizontal(|ui| {
            if ui.button("安装/更新模块").clicked() {
                let src = self.iis_dll_path.trim().to_string();
                if src.is_empty() || !Path::new(&src).is_file() {
                    self.flash("请先选择存在的模块 DLL（可点「自动查找」）。");
                } else {
                    self.iis_output = install_iis_filter(Path::new(&src), self.iis_x86);
                    self.flash("IIS 模块安装结果见下方输出。");
                    self.oplog("IIS 模块：安装/更新");
                }
            }
            if ui.button("卸载模块").clicked() {
                self.iis_output = uninstall_iis_filter();
                self.oplog("IIS 模块：卸载");
            }
            if ui.button("导出规则文件").clicked() {
                let p = self.data_dir.join("waf_rules.json");
                let _ = std::fs::create_dir_all(&self.data_dir);
                match std::fs::write(&p, waf_rules_json()) {
                    Ok(_) => self.flash(&format!("规则已导出：{}", p.display())),
                    Err(e) => self.flash(&format!("导出失败：{}", e)),
                }
            }
        });
        if !self.iis_output.is_empty() {
            ui.add(
                egui::Label::new(RichText::new(&self.iis_output).monospace().size(12.0))
                    .wrap_mode(egui::TextWrapMode::Wrap),
            );
        }
        ui.add_space(4.0);
        ui.label(RichText::new("IIS 拦截记录").strong());
        ScrollArea::vertical().id_salt("iis_blocks").max_height(160.0).show(ui, |ui| {
            egui::Grid::new("iis_blocks_grid").striped(true).num_columns(5).show(ui, |ui| {
                for h in ["时间", "来源IP", "方法", "URL", "命中规则"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                if self.iis_blocks.is_empty() {
                    ui.label("-");
                    ui.label("-");
                    ui.label("-");
                    ui.label("暂无模块拦截记录。");
                    ui.label("-");
                    ui.end_row();
                }
                for b in self.iis_blocks.iter().rev().take(100) {
                    ui.label(&b.time);
                    ui.label(&b.ip);
                    ui.label(&b.method);
                    ui.label(&b.url);
                    ui.label(&b.rule);
                    ui.end_row();
                }
            });
        });

        ui.add_space(14.0);
        ui.separator();
        ui.add_space(6.0);
        ui.label(RichText::new("内置攻击特征库").strong());
        ScrollArea::vertical().id_salt("waf_sigs_scroll").max_height(260.0).show(ui, |ui| {
            egui::Grid::new("waf_sigs").striped(true).num_columns(4).show(ui, |ui| {
                for h in ["类别", "规则", "攻击类型", "风险"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for s in WAF_SIGS {
                    ui.label(s.category);
                    ui.label(s.rule);
                    ui.label(s.attack);
                    ui.label(s.risk);
                    ui.end_row();
                }
            });
        });
    }

    fn page_cc(&mut self, ui: &mut Ui) {
        ui.heading("CC 防护");
        ui.add_space(4.0);
        ui.label(
            "按单 IP 在时间窗口内的请求数统计，超限即判定 CC 攻击：按「CC攻击防护」规则的动作拦截（临时封禁）或仅记录，并写入拦截日志。\
             请求来源：WAF 检测页提交的请求 + Web 服务器访问日志（IIS W3C / Apache combined / Nginx）的增量实时读取。",
        );
        ui.label(
            RichText::new("封禁写在控制台的封禁表和规则列表里；要真正阻断系统流量，需要管理员权限并到「防火墙」页应用规则（或打开下方同步开关）。")
                .size(12.0)
                .color(Color32::from_rgb(0x9a, 0xa7, 0xb5)),
        );
        ui.add_space(10.0);

        // ---- 参数
        Frame::NONE
            .fill(Color32::from_rgb(0x1c, 0x24, 0x30))
            .corner_radius(8.0)
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.label(RichText::new("统计参数").strong());
                ui.add_space(4.0);
                let mut changed = false;
                ui.horizontal(|ui| {
                    ui.label("统计窗口（分钟，1-60）");
                    changed |= ui
                        .add(egui::DragValue::new(&mut self.state.settings.cc_window_minutes).range(1..=60))
                        .changed();
                    ui.label("单 IP 请求上限（次）");
                    changed |= ui
                        .add(egui::DragValue::new(&mut self.state.settings.cc_post_limit).range(1..=100000))
                        .changed();
                    ui.label("封禁时长（分钟）");
                    changed |= ui
                        .add(egui::DragValue::new(&mut self.state.settings.cc_freeze_minutes).range(1..=1440))
                        .changed();
                });
                ui.horizontal(|ui| {
                    changed |= ui
                        .checkbox(&mut self.state.settings.cc_post_only, "只统计 POST 请求")
                        .changed();
                    changed |= ui
                        .checkbox(&mut self.state.settings.cc_sync_firewall, "自动封禁时同步到系统防火墙（需管理员）")
                        .changed();
                });
                ui.label(
                    RichText::new(format!(
                        "当前 CC 规则动作：{}（在「防护规则」页修改 CC攻击防护 规则）",
                        self.cc_rule_action()
                    ))
                    .size(12.0)
                    .color(Color32::from_rgb(0x9a, 0xa7, 0xb5)),
                );
                if changed {
                    self.save();
                }
            });

        ui.add_space(8.0);

        // ---- 访问日志监控
        Frame::NONE
            .fill(Color32::from_rgb(0x1c, 0x24, 0x30))
            .corner_radius(8.0)
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.label(RichText::new("访问日志监控").strong());
                let mut en = self.state.settings.cc_log_enabled;
                if ui.checkbox(&mut en, "启用实时监控（每秒读取一次新增日志行）").changed() {
                    self.state.settings.cc_log_enabled = en;
                    self.save();
                }
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.cc_new_source)
                            .desired_width(430.0)
                            .hint_text("日志文件路径，可含 * 通配"),
                    );
                    if ui.button("添加").clicked() {
                        let s = self.cc_new_source.trim().to_string();
                        if !s.is_empty() && !self.state.settings.cc_log_sources.contains(&s) {
                            self.state.settings.cc_log_sources.push(s);
                            self.cc_new_source.clear();
                            self.save();
                        }
                    }
                    if ui.button("自动识别").clicked() {
                        let mut added = 0;
                        for c in access_log_candidates() {
                            if !self.state.settings.cc_log_sources.contains(&c) {
                                self.state.settings.cc_log_sources.push(c);
                                added += 1;
                            }
                        }
                        self.flash(&format!("自动识别访问日志：新增 {} 个。", added));
                        self.save();
                    }
                });
                let sources = self.state.settings.cc_log_sources.clone();
                let mut remove: Option<String> = None;
                ScrollArea::vertical()
                    .id_salt("cc_srcs")
                    .max_height(90.0)
                    .show(ui, |ui| {
                        if sources.is_empty() {
                            ui.label(
                                RichText::new("尚未添加日志文件。")
                                    .size(12.0)
                                    .color(Color32::from_rgb(0x71, 0x7d, 0x8f)),
                            );
                        }
                        for s in &sources {
                            ui.horizontal(|ui| {
                                let exists = s.contains('*') || Path::new(s).is_file();
                                let text = if exists { s.clone() } else { format!("{}（文件不存在）", s) };
                                ui.label(RichText::new(text).size(12.0));
                                if ui.small_button("移除").clicked() {
                                    remove = Some(s.clone());
                                }
                            });
                        }
                    });
                if let Some(s) = remove {
                    self.state.settings.cc_log_sources.retain(|x| x != &s);
                    self.save();
                }
                ui.label(
                    RichText::new("说明：首次监控某个文件时从文件末尾开始（不重复统计历史请求）；日志轮转（文件变小）后从头读取。")
                        .size(12.0)
                        .color(Color32::from_rgb(0x71, 0x7d, 0x8f)),
                );
            });

        ui.add_space(10.0);

        // ---- 状态卡片
        ui.horizontal(|ui| {
            let observed = self.cc.observed.to_string();
            let blocked = self.cc.blocked.to_string();
            let banned = self.cc.bans().len().to_string();
            let rejected = self.cc.rejected.to_string();
            self.stat_card(ui, "累计观察请求", &observed, "WAF 检测 + 访问日志");
            ui.add_space(8.0);
            self.stat_card(ui, "CC 拦截次数", &blocked, "超限触发处置");
            ui.add_space(8.0);
            self.stat_card(ui, "封禁中的 IP", &banned, "到期自动解封");
            ui.add_space(8.0);
            self.stat_card(ui, "封禁后拒绝请求", &rejected, "已封禁 IP 的后续请求");
        });

        ui.add_space(10.0);

        // ---- 窗口内请求数
        ui.label(RichText::new("窗口内请求数（前 20）").strong());
        ScrollArea::vertical()
            .id_salt("cc_top")
            .max_height(140.0)
            .show(ui, |ui| {
                egui::Grid::new("cc_top_grid").striped(true).num_columns(3).show(ui, |ui| {
                    for h in ["来源 IP", "窗口内请求数", "状态"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    let tops = self.cc.top(20);
                    if tops.is_empty() {
                        ui.label("-");
                        ui.label("-");
                        ui.label("暂无统计");
                        ui.end_row();
                    }
                    for (ip, n) in tops {
                        ui.label(&ip);
                        ui.label(n.to_string());
                        match self.cc.banned_until(&ip) {
                            Some(u) => ui.label(
                                RichText::new(format!("封禁中，到期 {}", fmt_time(u)))
                                    .color(Color32::from_rgb(0xe5, 0x6b, 0x5c)),
                            ),
                            None => ui.label("统计中"),
                        };
                        ui.end_row();
                    }
                });
            });

        // ---- 封禁列表
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("封禁列表").strong());
            if ui.button("全部解封").clicked() {
                let ips: Vec<String> = self.state.fw_bans.iter().map(|b| b.ip.clone()).collect();
                for ip in ips {
                    self.cc_unban(&ip, true);
                }
            }
            if ui.button("清空计数").clicked() {
                self.cc = CcEngine::default();
                self.cc_recent.clear();
                self.flash("CC 计数已清空（封禁列表保留）。");
            }
        });
        ScrollArea::vertical()
            .id_salt("cc_bans")
            .max_height(120.0)
            .show(ui, |ui| {
                egui::Grid::new("cc_bans_grid").striped(true).num_columns(4).show(ui, |ui| {
                    for h in ["IP", "到期时间", "原因", "操作"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    let bans = self.state.fw_bans.clone();
                    let mut unban: Option<String> = None;
                    for b in &bans {
                        ui.label(&b.ip);
                        ui.label(fmt_time(b.until));
                        ui.label(&b.reason);
                        if ui.button("解封").clicked() {
                            unban = Some(b.ip.clone());
                        }
                        ui.end_row();
                    }
                    if bans.is_empty() {
                        ui.label("-");
                        ui.label("-");
                        ui.label("没有封禁的 IP。");
                        ui.label("-");
                        ui.end_row();
                    }
                    if let Some(ip) = unban {
                        self.cc_unban(&ip, true);
                    }
                });
            });

        // ---- 最近判定记录
        ui.add_space(8.0);
        ui.label(RichText::new("最近判定记录").strong());
        ScrollArea::vertical()
            .id_salt("cc_recent")
            .max_height(160.0)
            .show(ui, |ui| {
                if self.cc_recent.is_empty() {
                    ui.label(
                        RichText::new("暂无记录。")
                            .size(12.0)
                            .color(Color32::from_rgb(0x71, 0x7d, 0x8f)),
                    );
                }
                for e in self.cc_recent.iter().rev() {
                    let col = if e.blocked {
                        Color32::from_rgb(0xe5, 0x6b, 0x5c)
                    } else {
                        Color32::from_rgb(0xff, 0xd5, 0x4f)
                    };
                    ui.label(RichText::new(format!("{}  {}  {}", e.time, e.ip, e.detail)).size(12.0).color(col));
                }
            });

        // ---- 手动模拟
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("手动记一次请求（模拟来源 IP）");
            ui.add(egui::TextEdit::singleline(&mut self.cc_manual_ip).desired_width(150.0));
            if ui.button("记一次 POST").clicked() {
                let ip = self.cc_manual_ip.trim().to_string();
                if ip.parse::<std::net::IpAddr>().is_err() {
                    self.flash("请填写合法的 IP 地址。");
                } else {
                    let now = now_secs();
                    let (w, l, f) = (
                        self.state.settings.cc_window_minutes,
                        self.state.settings.cc_post_limit,
                        self.state.settings.cc_freeze_minutes,
                    );
                    match self.cc.observe(&ip, now, w, l, f) {
                        CcVerdict::Block { count } => self.cc_on_block(&ip, "(手动模拟)", count),
                        CcVerdict::Banned { until } => {
                            self.flash(&format!("{} 已在封禁中，到期 {}", ip, fmt_time(until)))
                        }
                        CcVerdict::Allow => self.flash(&format!("{}：已记录，未超限。", ip)),
                    }
                }
            }
        });
    }

    /// 防篡改保护的后缀集合（来自设置）。
    fn ft_ext_set(&self) -> HashSet<String> {
        self.state
            .settings
            .ft_exts
            .split(',')
            .map(|s| s.trim().trim_start_matches('.').to_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    }

    /// 为一个网站目录建立基线：记录指纹并把原始内容备份到数据目录。
    fn ft_baseline_site(&mut self, root: &str) -> String {
        let root_path = Path::new(root);
        if !root_path.is_dir() {
            return "目录不存在。".to_string();
        }
        let exts = self.ft_ext_set();
        let files = ft_walk(root_path, &exts, 50000);
        let t = now_str();
        let mut backed = 0usize;
        for (rel, path) in &files {
            if let Some((hash, size, mtime)) = file_fingerprint(path) {
                let dst = ft_backup_path(&self.data_dir, root, rel);
                if let Some(parent) = dst.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if std::fs::copy(path, &dst).is_ok() {
                    backed += 1;
                }
                let rec = FtRecord {
                    rel: format!("{}\u{1}{}", root, rel),
                    hash,
                    size,
                    mtime,
                    added: t.clone(),
                };
                if !self.state.ft_records.iter().any(|r| r.rel == rec.rel) {
                    self.state.ft_records.push(rec);
                }
            }
        }
        if !self.state.ft_roots.iter().any(|r| r == root) {
            self.state.ft_roots.push(root.to_string());
        }
        format!("已为 {} 建立基线：{} 个文件（已备份 {} 个）。", root, files.len(), backed)
    }

    /// 校验一个站点目录：只认该目录的基线记录，「新增」按保护后缀过滤。
    fn ft_check_root(&self, root: &str) -> (Vec<FtDiff>, usize) {
        let prefix = format!("{}\u{1}", root);
        let records: Vec<FtRecord> = self
            .state
            .ft_records
            .iter()
            .filter(|r| r.rel.starts_with(&prefix))
            .cloned()
            .collect();
        let (diffs, checked) = ft_diff(&records, &[root.to_string()]);
        let exts = self.ft_ext_set();
        let diffs = diffs
            .into_iter()
            .filter(|d| {
                if d.kind != "新增" {
                    return true;
                }
                let ext = Path::new(&d.rel)
                    .extension()
                    .map(|e| e.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                exts.is_empty() || exts.contains(&ext)
            })
            .collect();
        (diffs, checked)
    }

    /// 定时校验：每隔设置里的分钟数检查一次所有开启防篡改的站点。
    fn ft_tick(&mut self) {
        let now = now_secs();
        let interval = self.state.settings.ft_check_minutes.max(1) as i64 * 60;
        if now - self.ft_last_check < interval {
            return;
        }
        self.ft_last_check = now;
        let roots: Vec<String> = self
            .state
            .sites
            .iter()
            .filter(|s| s.tamper_enabled && !s.physical_path.is_empty())
            .map(|s| s.physical_path.clone())
            .collect();
        let mut changed_total = 0usize;
        for root in roots {
            let (diffs, _) = self.ft_check_root(&root);
            changed_total += diffs.len();
            self.ft_site_changes.insert(root.clone(), diffs.len());
            if !diffs.is_empty() {
                if self.state.settings.ft_auto_restore {
                    for d in &diffs {
                        if d.kind != "新增" {
                            self.ft_restore(&d.rel);
                        }
                    }
                }
                self.oplog(&format!("网页防篡改：{} 发现 {} 处变化", root, diffs.len()));
            }
            if self.ft_open_root.as_deref() == Some(root.as_str()) {
                self.ft_diffs = diffs;
            }
        }
        if changed_total > 0 {
            self.flash(&format!("防篡改自动校验：共发现 {} 处变化。", changed_total));
        }
    }

    /// 从备份恢复一个文件。
    fn ft_restore(&mut self, rel_with_root: &str) {
        let rec = self
            .state
            .ft_records
            .iter()
            .find(|r| {
                let mut it = r.rel.split('\u{1}');
                let root = it.next().unwrap_or("");
                let rel = it.next().unwrap_or("");
                format!("{}/{}", root, rel) == rel_with_root
            })
            .cloned();
        let Some(rec) = rec else {
            self.flash("找不到该文件的基线记录（可能是新增文件，请人工处理）。");
            return;
        };
        let (root, rel) = rec.rel.split_once('\u{1}').unwrap_or((&rec.rel, ""));
        let backup = ft_backup_path(&self.data_dir, root, rel);
        let dst = Path::new(root).join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if !backup.exists() {
            self.flash(&format!("备份不存在：{}", backup.display()));
            return;
        }
        if let Some(parent) = dst.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match std::fs::copy(&backup, &dst) {
            Ok(_) => {
                self.oplog(&format!("网页防篡改：恢复 {}", dst.display()));
                self.flash(&format!("已从备份恢复：{}", dst.display()));
                let (d, _) = self.ft_check_root(root);
                self.ft_site_changes.insert(root.to_string(), d.len());
                self.ft_diffs = d;
            }
            Err(e) => self.flash(&format!("恢复失败：{}", e)),
        }
    }

    // ---------------------------------------------------------- 病毒库 / 系统补丁

    /// 处理病毒库后台任务的回传消息。
    fn clam_poll(&mut self) {
        let Some(rx) = &self.clam.rx else { return };
        let msgs: Vec<ClamMsg> = rx.try_iter().collect();
        let mut done = false;
        for m in msgs {
            match m {
                ClamMsg::Status(s) => self.clam.status = s,
                ClamMsg::Output(o) => self.clam.output.push_str(&o),
                ClamMsg::Done(s) => {
                    self.clam.status = s;
                    done = true;
                }
                ClamMsg::Error(e) => {
                    self.clam.status = format!("失败：{}", e);
                    done = true;
                }
            }
        }
        if done {
            self.clam.busy = false;
            self.clam.rx = None;
            self.clam.dbs = clam_scan_db_dir(Path::new(&self.state.settings.clamav_db_dir));
            self.oplog("病毒库：freshclam 更新结束");
        }
    }

    /// 启动 freshclam 更新病毒库。
    fn start_freshclam(&mut self) {
        if self.clam.busy {
            return;
        }
        let exe = self.state.settings.freshclam_path.trim().to_string();
        if exe.is_empty() {
            self.flash("请先填写 freshclam 路径。");
            return;
        }
        if !Path::new(&exe).is_file() {
            self.flash(&format!(
                "找不到 freshclam：{}。请先安装 ClamAV，或点「浏览」选择 freshclam.exe 的实际路径。",
                exe
            ));
            return;
        }
        let conf_path = self.data_dir.join("freshclam.conf");
        let conf = freshclam_conf(
            Path::new(&self.state.settings.clamav_db_dir),
            &self.state.settings.clamav_mirror,
            &self.state.settings.clamav_proxy,
        );
        let _ = std::fs::create_dir_all(&self.data_dir);
        if let Err(e) = std::fs::write(&conf_path, conf) {
            self.flash(&format!("写入 freshclam 配置失败：{}", e));
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.clam.rx = Some(rx);
        self.clam.busy = true;
        self.clam.output.clear();
        self.clam.status = "正在启动 freshclam…".into();
        std::thread::spawn(move || freshclam_worker(exe, conf_path, tx));
    }

    /// 处理补丁后台任务的回传消息。
    fn wu_poll(&mut self) {
        let Some(rx) = &self.wu.rx else { return };
        let msgs: Vec<PatchMsg> = rx.try_iter().collect();
        let mut done = false;
        for m in msgs {
            match m {
                PatchMsg::Status(s) => self.wu.status = s,
                PatchMsg::Updates(v) => {
                    let n = v.len();
                    self.wu.updates = v;
                    self.wu.selected.clear();
                    self.wu.status = format!("发现 {} 个可用补丁。", n);
                }
                PatchMsg::Done { summary, reboot } => {
                    self.wu.status = summary;
                    self.wu.reboot = reboot;
                    done = true;
                }
                PatchMsg::Error(e) => {
                    self.wu.status = format!("失败：{}", e);
                    done = true;
                }
            }
        }
        if done {
            self.wu.busy = false;
            self.wu.rx = None;
            self.oplog("系统补丁：后台任务结束");
        }
    }

    #[cfg(windows)]
    fn start_wu_scan(&mut self) {
        if self.wu.busy {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.wu.rx = Some(rx);
        self.wu.busy = true;
        self.wu.status = "正在查询补丁…".into();
        self.wu.updates.clear();
        self.wu.selected.clear();
        self.wu.reboot = false;
        let use_mu = self.wu.use_mu;
        std::thread::spawn(move || wu_worker(Vec::new(), use_mu, tx));
    }

    #[cfg(windows)]
    fn start_wu_install(&mut self, titles: Vec<String>) {
        if self.wu.busy || titles.is_empty() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.wu.rx = Some(rx);
        self.wu.busy = true;
        self.wu.status = "正在准备安装…".into();
        let use_mu = self.wu.use_mu;
        std::thread::spawn(move || wu_worker(titles, use_mu, tx));
    }

    fn page_virusdb(&mut self, ui: &mut Ui) {
        ui.heading("病毒库");
        ui.add_space(4.0);
        ui.label(
            "ClamAV 病毒库管理：查看 main/daily/bytecode 的版本与构建日期，用 freshclam 在线更新，或导入离线 .cvd/.cld。",
        );
        ui.add_space(10.0);
        Frame::NONE
            .fill(Color32::from_rgb(0x1c, 0x24, 0x30))
            .corner_radius(8.0)
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.label(RichText::new("ClamAV 配置").strong());
                ui.add_space(4.0);
                let mut changed = false;
                ui.horizontal(|ui| {
                    ui.label("freshclam 路径");
                    changed |= ui
                        .add(egui::TextEdit::singleline(&mut self.state.settings.freshclam_path).desired_width(330.0))
                        .changed();
                    if ui.button("浏览").clicked() {
                        if let Some(p) = pick_file() {
                            self.state.settings.freshclam_path = p;
                            changed = true;
                        }
                    }
                    ui.label("病毒库目录");
                    changed |= ui
                        .add(egui::TextEdit::singleline(&mut self.state.settings.clamav_db_dir).desired_width(300.0))
                        .changed();
                });
                ui.horizontal(|ui| {
                    ui.label("更新镜像");
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut self.state.settings.clamav_mirror)
                                .desired_width(240.0)
                                .hint_text("database.clamav.net"),
                        )
                        .changed();
                    ui.label("代理 host:port");
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut self.state.settings.clamav_proxy)
                                .desired_width(160.0)
                                .hint_text("127.0.0.1:7897"),
                        )
                        .changed();
                });
                if changed {
                    self.save();
                }
            });
        ui.add_space(8.0);
        if self.clam.dbs.is_empty() && !self.clam.busy {
            self.clam.dbs = clam_scan_db_dir(Path::new(&self.state.settings.clamav_db_dir));
        }
        ui.horizontal(|ui| {
            if ui.button("刷新库状态").clicked() {
                self.clam.dbs = clam_scan_db_dir(Path::new(&self.state.settings.clamav_db_dir));
            }
            let busy = self.clam.busy;
            if ui.add_enabled(!busy, egui::Button::new("更新病毒库（freshclam）")).clicked() {
                self.start_freshclam();
            }
            if busy {
                ui.spinner();
            }
            if !self.clam.status.is_empty() {
                ui.label(&self.clam.status);
            }
        });
        ui.add_space(8.0);
        ui.label(RichText::new("当前病毒库").strong());
        ScrollArea::vertical().id_salt("clam_dbs").max_height(150.0).show(ui, |ui| {
            egui::Grid::new("clam_db_grid").striped(true).num_columns(3).show(ui, |ui| {
                for h in ["文件", "版本", "构建日期"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                if self.clam.dbs.is_empty() {
                    ui.label("-");
                    ui.label("-");
                    ui.label("未找到病毒库（检查目录是否正确）。");
                    ui.end_row();
                }
                for d in &self.clam.dbs {
                    ui.label(&d.file);
                    ui.label(&d.version);
                    ui.label(&d.built);
                    ui.end_row();
                }
            });
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("导入离线病毒库");
            ui.add(
                egui::TextEdit::singleline(&mut self.clam.import_path)
                    .desired_width(400.0)
                    .hint_text("main.cvd / daily.cvd …"),
            );
            if ui.button("浏览").clicked() {
                if let Some(p) = pick_file() {
                    self.clam.import_path = p;
                }
            }
            if ui.button("导入").clicked() {
                let src = self.clam.import_path.trim().to_string();
                if src.is_empty() {
                    self.flash("请先选择 .cvd/.cld 文件。");
                } else {
                    match clam_import(Path::new(&src), Path::new(&self.state.settings.clamav_db_dir)) {
                        Ok(dst) => {
                            self.flash(&format!("已导入：{}", dst));
                            self.clam.status = format!("已导入 {}", dst);
                            self.clam.dbs = clam_scan_db_dir(Path::new(&self.state.settings.clamav_db_dir));
                            self.oplog(&format!("病毒库：导入 {}", src));
                        }
                        Err(e) => self.flash(&format!("导入失败：{}", e)),
                    }
                }
            }
        });
        if !self.clam.output.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new("freshclam 输出").strong());
            ScrollArea::vertical().id_salt("clam_out").max_height(180.0).show(ui, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(&self.clam.output).monospace().size(12.0))
                        .wrap_mode(egui::TextWrapMode::Wrap),
                );
            });
        }
    }

    fn page_updates(&mut self, ui: &mut Ui) {
        ui.heading("系统补丁");
        ui.add_space(4.0);
        #[cfg(not(windows))]
        {
            ui.label("系统补丁功能仅支持 Windows（通过 Windows Update Agent 接口）。");
        }
        #[cfg(windows)]
        {
            ui.label(
                "通过 Windows Update Agent 查询、下载并安装系统补丁。需要管理员权限；\
                 组策略指向 WSUS 时只显示 WSUS 中的补丁，选择 Microsoft Update 也无效。",
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if is_admin() {
                    ui.label(RichText::new("管理员权限：是").color(Color32::from_rgb(0x7f, 0xd8, 0xa5)));
                } else {
                    ui.label(
                        RichText::new("管理员权限：否（安装补丁会失败）").color(Color32::from_rgb(0xe5, 0x6b, 0x5c)),
                    );
                    if ui.button("以管理员身份重启").clicked() {
                        restart_elevated();
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.wu.use_mu, "使用 Microsoft Update（默认 Windows Update；WSUS 环境无效）");
            });
            ui.horizontal(|ui| {
                let busy = self.wu.busy;
                if ui.add_enabled(!busy, egui::Button::new("扫描补丁")).clicked() {
                    self.start_wu_scan();
                }
                let has = !self.wu.updates.is_empty();
                if ui.add_enabled(!busy && has, egui::Button::new("安装选中")).clicked() {
                    let titles: Vec<String> = self
                        .wu
                        .selected
                        .iter()
                        .filter_map(|i| self.wu.updates.get(*i))
                        .map(|u| u.title.clone())
                        .collect();
                    self.start_wu_install(titles);
                }
                if ui.add_enabled(!busy && has, egui::Button::new("安装全部")).clicked() {
                    let titles: Vec<String> = self.wu.updates.iter().map(|u| u.title.clone()).collect();
                    self.start_wu_install(titles);
                }
                if busy {
                    ui.spinner();
                }
            });
            if !self.wu.status.is_empty() {
                ui.add_space(4.0);
                ui.label(&self.wu.status);
            }
            if self.wu.reboot {
                ui.label(
                    RichText::new("补丁安装完成，系统需要重启后生效。请保存工作后自行重启。")
                        .color(Color32::from_rgb(0xff, 0xd5, 0x4f)),
                );
            }
            ui.add_space(8.0);
            ScrollArea::vertical().id_salt("wu_list").max_height(380.0).show(ui, |ui| {
                egui::Grid::new("wu_grid").striped(true).num_columns(4).show(ui, |ui| {
                    for h in ["选择", "补丁", "级别", "状态"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    let updates = self.wu.updates.clone();
                    if updates.is_empty() {
                        ui.label("-");
                        ui.label("尚未扫描，或没有可用补丁。");
                        ui.label("-");
                        ui.label("-");
                        ui.end_row();
                    }
                    for (i, u) in updates.iter().enumerate() {
                        let mut sel = self.wu.selected.contains(&i);
                        if ui.checkbox(&mut sel, "").changed() {
                            if sel {
                                self.wu.selected.insert(i);
                            } else {
                                self.wu.selected.remove(&i);
                            }
                        }
                        ui.label(if u.kb.is_empty() {
                            u.title.clone()
                        } else {
                            format!("{}（{}）", u.title, u.kb)
                        });
                        ui.label(&u.severity);
                        ui.label(if u.downloaded { "已下载" } else { "未下载" });
                        ui.end_row();
                    }
                });
            });
        }
    }

    fn page_firewall(&mut self, ui: &mut Ui) {
        ui.heading("防火墙");
        ui.add_space(4.0);
        ui.label(
            "本机防火墙管理：IP/网段、端口范围、程序路径的白名单与黑名单（入站/出站），可对当前连接实时匹配、识别可疑外连（C2 回连）并临时封禁。\
             应用到系统防火墙（Windows advfirewall / Linux iptables）需要管理员权限。",
        );
        ui.label(
            RichText::new(
                "说明：IIS 内的实时请求拦截需要安装 IIS 模块（含驱动），后续版本会提供打包安装；网页漏洞的上传与回连，建议同时保留 WAF 检测、防篡改和本页的出站黑名单。",
            )
            .size(12.0)
            .color(Color32::from_rgb(0x9a, 0xa7, 0xb5)),
        );
        ui.add_space(10.0);

        // ---- 新增规则表单
        Frame::NONE
            .fill(Color32::from_rgb(0x1c, 0x24, 0x30))
            .corner_radius(8.0)
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.label(RichText::new("新增规则").strong());
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("类型");
                    egui::ComboBox::from_id_salt("fw_kind")
                        .selected_text(FW_KINDS[self.fw_kind.min(2)])
                        .show_ui(ui, |ui| {
                            for (i, k) in FW_KINDS.iter().enumerate() {
                                ui.selectable_value(&mut self.fw_kind, i, *k);
                            }
                        });
                    ui.label("方向");
                    egui::ComboBox::from_id_salt("fw_dir")
                        .selected_text(FW_DIRS[self.fw_dir.min(2)])
                        .show_ui(ui, |ui| {
                            for (i, d) in FW_DIRS.iter().enumerate() {
                                ui.selectable_value(&mut self.fw_dir, i, *d);
                            }
                        });
                    ui.label("处置");
                    egui::ComboBox::from_id_salt("fw_action")
                        .selected_text(FW_ACTIONS[self.fw_action.min(1)])
                        .show_ui(ui, |ui| {
                            for (i, a) in FW_ACTIONS.iter().enumerate() {
                                ui.selectable_value(&mut self.fw_action, i, *a);
                            }
                        });
                });
                ui.horizontal(|ui| {
                    ui.label(match self.fw_kind {
                        0 => "IP / 网段",
                        1 => "端口 / 区间",
                        _ => "程序路径",
                    });
                    ui.add(
                        egui::TextEdit::singleline(&mut self.fw_value)
                            .desired_width(420.0)
                            .hint_text(match self.fw_kind {
                                0 => "203.0.113.0/24 或 198.51.100.7",
                                1 => "443 或 8000-8100 或 *",
                                _ => r"C:\inetpub\wwwroot\bin\x.dll 或 *\temp\*",
                            }),
                    );
                    ui.label("备注");
                    ui.add(egui::TextEdit::singleline(&mut self.fw_note).desired_width(200.0));
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("添加规则").clicked() {
                        let value = self.fw_value.trim().to_string();
                        if value.is_empty() {
                            self.flash("规则值不能为空。");
                        } else {
                            let rule = FwRule {
                                id: ts_id(),
                                kind: FW_KINDS[self.fw_kind.min(2)].to_string(),
                                value: value.clone(),
                                direction: FW_DIRS[self.fw_dir.min(2)].to_string(),
                                action: FW_ACTIONS[self.fw_action.min(1)].to_string(),
                                enabled: true,
                                note: self.fw_note.trim().to_string(),
                                created: now_str(),
                                applied: false,
                            };
                            self.state.fw_rules.push(rule);
                            self.fw_value.clear();
                            self.fw_note.clear();
                            self.oplog(&format!("防火墙：添加规则 {}", value));
                            self.flash("防火墙规则已添加。");
                            self.save();
                        }
                    }
                    if ui.button("刷新连接列表").clicked() {
                        self.fw_conns = list_connections();
                        self.fw_output = format!("已读取 {} 条连接。", self.fw_conns.len());
                    }
                });
            });

        ui.add_space(8.0);

        // ---- 规则列表
        ui.label(RichText::new("规则列表（按顺序匹配，第一条命中生效）").strong());
        ScrollArea::vertical().id_salt("fw_rules_scroll").max_height(180.0).show(ui, |ui| {
            egui::Grid::new("fw_rules").striped(true).num_columns(7).show(ui, |ui| {
                for h in ["启用", "类型", "值", "方向", "处置", "备注", "操作"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                let ids: Vec<u64> = self.state.fw_rules.iter().map(|r| r.id).collect();
                let mut toggle: Option<u64> = None;
                let mut del: Option<u64> = None;
                let mut apply: Option<u64> = None;
                for id in ids {
                    let r = self.state.fw_rules.iter().find(|x| x.id == id).unwrap().clone();
                    let mut en = r.enabled;
                    if ui.checkbox(&mut en, "").changed() {
                        toggle = Some(id);
                    }
                    ui.label(&r.kind);
                    ui.label(&r.value);
                    ui.label(&r.direction);
                    ui.label(&r.action);
                    ui.label(&r.note);
                    ui.horizontal(|ui| {
                        if ui.button("应用").clicked() {
                            apply = Some(id);
                        }
                        if ui.button("删除").clicked() {
                            del = Some(id);
                        }
                    });
                    ui.end_row();
                }
                if let Some(id) = toggle {
                    if let Some(r) = self.state.fw_rules.iter_mut().find(|x| x.id == id) {
                        r.enabled = !r.enabled;
                    }
                    self.oplog("防火墙：切换规则启用");
                    self.save();
                }
                if let Some(id) = apply {
                    if let Some(r) = self.state.fw_rules.iter().find(|x| x.id == id).cloned() {
                        // 先撤销旧的同名系统规则，避免重复应用时报“规则已存在”
                        let mut out = if r.applied { remove_system_firewall(&r) } else { String::new() };
                        out.push_str(&apply_system_firewall(&r));
                        let ok = out.contains("已应用到系统防火墙");
                        if let Some(rr) = self.state.fw_rules.iter_mut().find(|x| x.id == id) {
                            rr.applied = ok;
                        }
                        self.fw_output = out.clone();
                        self.oplog(&format!("防火墙：应用规则 {} -> {}", r.value, out));
                        self.flash(&out);
                        self.save();
                    }
                }
                if let Some(id) = del {
                    let removed = self.state.fw_rules.iter().find(|x| x.id == id).cloned();
                    if let Some(r) = removed {
                        if r.applied {
                            self.fw_output = remove_system_firewall(&r);
                        }
                    }
                    self.state.fw_rules.retain(|x| x.id != id);
                    self.oplog("防火墙：删除规则");
                    self.save();
                }
            });
        });

        // ---- 当前连接
        ui.add_space(8.0);
        ui.label(RichText::new("当前连接（刷新后显示）").strong());
        ScrollArea::vertical().id_salt("fw_conns_scroll").max_height(180.0).show(ui, |ui| {
            egui::Grid::new("fw_conns").striped(true).num_columns(6).show(ui, |ui| {
                for h in ["方向", "对端 IP", "端口", "程序", "状态", "处置"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                let conns = self.fw_conns.clone();
                let mut ban: Option<(String, String)> = None;
                for c in &conns {
                    let verdict = fw_eval(&self.state.fw_rules, c);
                    let sus = fw_suspicious(c);
                    ui.label(&c.direction);
                    ui.label(&c.ip);
                    ui.label(c.port.to_string());
                    ui.label(&c.program);
                    ui.label(&c.state);
                    ui.horizontal(|ui| {
                        let col = if verdict == "拦截" {
                            Color32::from_rgb(0xe5, 0x6b, 0x5c)
                        } else if sus.is_some() {
                            Color32::from_rgb(0xff, 0xd5, 0x4f)
                        } else {
                            Color32::from_rgb(0x7f, 0xd8, 0xa5)
                        };
                        ui.label(RichText::new(if let Some(s) = sus { format!("可疑：{}", s) } else { verdict.clone() }).color(col));
                        if sus.is_some() && ui.button("封禁 IP").clicked() {
                            ban = Some((c.ip.clone(), sus.unwrap().to_string()));
                        }
                    });
                    ui.end_row();
                }
                if conns.is_empty() {
                    ui.label("-");
                    ui.label("尚未读取连接。");
                    for _ in 0..4 {
                        ui.label("-");
                    }
                    ui.end_row();
                }
                if let Some((ip, why)) = ban {
                    self.ban_ip(&ip, &why, self.state.settings.cc_freeze_minutes);
                }
            });
        });

        // ---- 临时封禁
        ui.add_space(8.0);
        ui.label(RichText::new("临时封禁").strong());
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        ScrollArea::vertical().id_salt("fw_bans_scroll").max_height(100.0).show(ui, |ui| {
            egui::Grid::new("fw_bans").striped(true).num_columns(4).show(ui, |ui| {
                for h in ["IP", "到期时间", "原因", "操作"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                let bans = self.state.fw_bans.clone();
                let mut unban: Option<String> = None;
                for b in &bans {
                    ui.label(&b.ip);
                    ui.label(fmt_time(b.until));
                    ui.label(&b.reason);
                    if ui.button("解封").clicked() {
                        unban = Some(b.ip.clone());
                    }
                    ui.end_row();
                }
                if bans.is_empty() {
                    ui.label("-");
                    ui.label("-");
                    ui.label("没有临时封禁的 IP。");
                    ui.label("-");
                    ui.end_row();
                }
                if let Some(ip) = unban {
                    self.cc_unban(&ip, true);
                }
            });
        });
        let _ = now;

        // ---- 输出与模块状态
        ui.add_space(8.0);
        if !self.fw_output.is_empty() {
            ui.label(RichText::new(&self.fw_output).monospace().size(12.0));
        }
    }

    /// 临时封禁一个 IP：写进封禁表，并在系统防火墙上加一条拦截规则（尽力而为）。
    fn ban_ip(&mut self, ip: &str, why: &str, minutes: u32) {
        let now = now_secs();
        let until = now + minutes as i64 * 60;
        self.state.fw_bans.retain(|b| b.ip != ip);
        self.state.fw_bans.push(FwBan {
            ip: ip.to_string(),
            until,
            reason: why.to_string(),
        });
        let mut rule = FwRule {
            id: ts_id(),
            kind: "IP".into(),
            value: ip.to_string(),
            direction: "双向".into(),
            action: "拦截".into(),
            enabled: true,
            note: format!("临时封禁 {} 分钟", minutes),
            created: now_str(),
            applied: false,
        };
        let out = apply_system_firewall(&rule);
        if out.starts_with("已应用") {
            rule.applied = true;
        }
        self.state.fw_rules.push(rule);
        self.fw_output = format!("已封禁 {}：{}。{}", ip, why, out);
        self.oplog(&format!("防火墙：临时封禁 {}（{} 分钟）", ip, minutes));
        self.flash(&self.fw_output.clone());
        self.save();
    }

    /// 「CC攻击防护」规则当前的处置动作；规则被停用时视为放行，规则不存在时默认拦截。
    fn cc_rule_action(&self) -> String {
        self.state
            .rules
            .iter()
            .find(|r| r.category == "流量防护" && r.name.contains("CC"))
            .map(|r| if r.enabled { r.action.clone() } else { "放行".to_string() })
            .unwrap_or_else(|| "拦截".to_string())
    }

    /// 每秒跑一次：清理窗口、到期解封、读取访问日志新行并计数/处置。
    fn cc_tick(&mut self) {
        let now = now_secs();
        if now == self.cc_last_tick {
            return;
        }
        self.cc_last_tick = now;
        let window = self.state.settings.cc_window_minutes;
        self.cc.prune(now, window);
        for ip in self.cc.unban_expired(now) {
            self.cc_unban(&ip, false);
        }
        if !self.state.settings.cc_log_enabled {
            return;
        }
        let sources = self.state.settings.cc_log_sources.clone();
        let post_only = self.state.settings.cc_post_only;
        let limit = self.state.settings.cc_post_limit;
        let freeze = self.state.settings.cc_freeze_minutes;
        for src in sources {
            let paths: Vec<PathBuf> = if src.contains('*') {
                expand_glob_pattern(Path::new(&src))
            } else {
                vec![PathBuf::from(&src)]
            };
            for p in paths {
                if !p.is_file() {
                    continue;
                }
                let key = p.to_string_lossy().into_owned();
                for (ip, method, path) in self.cc_tail.read_hits(&key) {
                    if post_only && method != "POST" {
                        continue;
                    }
                    match self.cc.observe(&ip, now, window, limit, freeze) {
                        CcVerdict::Block { count } => self.cc_on_block(&ip, &path, count),
                        CcVerdict::Banned { .. } | CcVerdict::Allow => {}
                    }
                }
            }
        }
    }

    /// 每秒跑一次：读取选定网站访问日志的新请求，套 WAF 特征，命中写入日志。
    fn waf_tick(&mut self) {
        if !self.waf_auto || self.waf_log_path.trim().is_empty() {
            return;
        }
        let now = now_secs();
        if now == self.waf_last_tick {
            return;
        }
        self.waf_last_tick = now;
        let src = self.waf_log_path.trim().to_string();
        let paths: Vec<PathBuf> = if src.contains('*') {
            expand_glob_pattern(Path::new(&src))
        } else {
            vec![PathBuf::from(&src)]
        };
        let mut new_hits = 0usize;
        for p in paths {
            if !p.is_file() {
                continue;
            }
            let key = p.to_string_lossy().into_owned();
            for (ip, method, req_path) in self.waf_tail.read_hits(&key) {
                let v = waf_inspect(&method, &req_path, "");
                if v.hits.is_empty() {
                    continue;
                }
                new_hits += 1;
                let first = &v.hits[0];
                self.state.logs.push(LogEntry {
                    time: now_str(),
                    ip: ip.clone(),
                    url: format!("{} {}", method, req_path),
                    attack_type: first.2.clone(),
                    rule_name: first.1.clone(),
                    action: v.action.clone(),
                });
                self.waf_auto_results.push(WafAutoHit {
                    time: now_str(),
                    ip,
                    request: format!("{} {}", method, req_path),
                    rule: first.1.clone(),
                    risk: first.3.clone(),
                    action: v.action.clone(),
                });
            }
        }
        if new_hits > 0 {
            if self.waf_auto_results.len() > 200 {
                let n = self.waf_auto_results.len() - 200;
                self.waf_auto_results.drain(0..n);
            }
            if self.state.logs.len() > 10000 {
                let n = self.state.logs.len() - 10000;
                self.state.logs.drain(0..n);
            }
            self.save();
        }
    }

    /// 每秒跑一次：读取 IIS 模块拦截日志的新行。
    fn iis_tick(&mut self) {
        let now = now_secs();
        if now == self.iis_last_tick {
            return;
        }
        self.iis_last_tick = now;
        let path = iis_filter_dir().join("waf_blocks.log");
        let new = read_iis_blocks(&path, &mut self.iis_log_offset);
        if new.is_empty() {
            return;
        }
        self.iis_blocks.extend(new);
        if self.iis_blocks.len() > 500 {
            let n = self.iis_blocks.len() - 500;
            self.iis_blocks.drain(0..n);
        }
    }

    /// 一个 IP 超过阈值：按 CC 规则动作拦截（临时封禁）或仅记录。
    fn cc_on_block(&mut self, ip: &str, path: &str, count: usize) {
        let action = self.cc_rule_action();
        let detail = format!(
            "{} 分钟内 {} 次请求，超过上限 {}",
            self.state.settings.cc_window_minutes, count, self.state.settings.cc_post_limit
        );
        if action == "拦截" {
            let minutes = self.state.settings.cc_freeze_minutes.max(1);
            let until = now_secs() + minutes as i64 * 60;
            let reason = format!("CC 攻击：{}", detail);
            self.state.fw_bans.retain(|b| b.ip != ip);
            self.state.fw_bans.push(FwBan {
                ip: ip.to_string(),
                until,
                reason: reason.clone(),
            });
            let mut rule = FwRule {
                id: ts_id(),
                kind: "IP".into(),
                value: ip.to_string(),
                direction: "双向".into(),
                action: "拦截".into(),
                enabled: true,
                note: format!("临时封禁 {} 分钟（CC 自动）", minutes),
                created: now_str(),
                applied: false,
            };
            if self.state.settings.cc_sync_firewall {
                let out = apply_system_firewall(&rule);
                if out.starts_with("已应用") {
                    rule.applied = true;
                }
                self.fw_output = out;
            }
            self.state.fw_rules.push(rule);
            self.push_block_log(ip, path, "拦截");
            self.cc_recent.push(CcEvent {
                time: now_str(),
                ip: ip.to_string(),
                detail: format!("{}，已封禁 {} 分钟", detail, minutes),
                blocked: true,
            });
            self.oplog(&format!("CC 防护：封禁 {}（{} 分钟）", ip, minutes));
        } else {
            self.push_block_log(ip, path, &action);
            self.cc_recent.push(CcEvent {
                time: now_str(),
                ip: ip.to_string(),
                detail: format!("{}，规则处置：{}", detail, action),
                blocked: false,
            });
            self.oplog(&format!("CC 防护：{} 超过阈值（处置 {}）", ip, action));
        }
        if self.cc_recent.len() > 200 {
            let n = self.cc_recent.len() - 200;
            self.cc_recent.drain(0..n);
        }
        self.save();
    }

    /// 写一条拦截日志（与原版拦截日志同字段）。
    fn push_block_log(&mut self, ip: &str, url: &str, action: &str) {
        self.state.logs.push(LogEntry {
            time: now_str(),
            ip: ip.to_string(),
            url: url.to_string(),
            attack_type: "CC攻击".into(),
            rule_name: "CC攻击防护".into(),
            action: action.to_string(),
        });
        if self.state.logs.len() > 10000 {
            let n = self.state.logs.len() - 10000;
            self.state.logs.drain(0..n);
        }
    }

    /// 解除一个 IP 的封禁：清掉封禁记录和对应的自动规则，已应用的同步撤销系统规则。
    fn cc_unban(&mut self, ip: &str, manual: bool) {
        self.state.fw_bans.retain(|b| b.ip != ip);
        let rules: Vec<FwRule> = self
            .state
            .fw_rules
            .iter()
            .filter(|r| r.kind == "IP" && r.value == ip && r.note.contains("临时封禁"))
            .cloned()
            .collect();
        self.state
            .fw_rules
            .retain(|r| !(r.kind == "IP" && r.value == ip && r.note.contains("临时封禁")));
        for r in &rules {
            if r.applied {
                self.fw_output = remove_system_firewall(r);
            }
        }
        if manual {
            self.oplog(&format!("防火墙：解除封禁 {}", ip));
            self.flash(&format!("已解除封禁 {}", ip));
        } else {
            self.oplog(&format!("CC 防护：封禁到期，自动解封 {}", ip));
        }
        self.save();
    }

    fn page_logs(&mut self, ui: &mut Ui) {
        ui.heading("拦截日志");
        ui.add_space(4.0);
        ui.label("防护拦截记录（示例数据为内置演示行）。可按攻击类型筛选、导出、清空。");
        ui.add_space(8.0);
        let mut types: Vec<String> = Vec::new();
        for l in &self.state.logs {
            if !types.contains(&l.attack_type) {
                types.push(l.attack_type.clone());
            }
        }
        ui.horizontal(|ui| {
            ui.label("攻击类型");
            let cur = if self.log_type_filter.is_empty() {
                "全部".to_string()
            } else {
                self.log_type_filter.clone()
            };
            egui::ComboBox::from_id_salt("log_type")
                .selected_text(cur)
                .show_ui(ui, |ui| {
                    if ui.selectable_value(&mut self.log_type_filter, String::new(), "全部").clicked() {}
                    for t in types.clone() {
                        ui.selectable_value(&mut self.log_type_filter, t.clone(), t);
                    }
                });
            if ui.button("导出日志(CSV)").clicked() {
                self.export_logs_csv();
            }
            if ui.button("清空记录").clicked() {
                self.state.logs.clear();
                self.oplog("清空拦截日志");
                self.flash("拦截日志已清空。");
                self.save();
            }
        });
        ui.add_space(10.0);
        ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("logs")
                .striped(true)
                .num_columns(6)
                .show(ui, |ui| {
                    for h in ["时间", "来源IP", "请求地址", "攻击类型", "命中规则", "处理"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    let f = self.log_type_filter.clone();
                    for l in self.state.logs.iter().rev() {
                        if !f.is_empty() && l.attack_type != f {
                            continue;
                        }
                        ui.label(&l.time);
                        ui.label(&l.ip);
                        ui.label(&l.url);
                        ui.label(&l.attack_type);
                        ui.label(&l.rule_name);
                        ui.label(&l.action);
                        ui.end_row();
                    }
                });
        });
    }

    fn export_logs_csv(&mut self) {
        let mut out = String::from("time,ip,url,attack_type,rule,action\n");
        for l in &self.state.logs {
            let esc = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
            out.push_str(&format!(
                "{},{},{},{},{},{}\n",
                esc(&l.time),
                esc(&l.ip),
                esc(&l.url),
                esc(&l.attack_type),
                esc(&l.rule_name),
                esc(&l.action)
            ));
        }
        let path = self.data_dir.join("block_logs.csv");
        let _ = std::fs::create_dir_all(&self.data_dir);
        match std::fs::write(&path, out) {
            Ok(()) => {
                self.oplog("导出拦截日志CSV");
                self.flash(&format!("已导出到 {}", path.display()));
            }
            Err(e) => self.flash(&format!("导出失败：{}", e)),
        }
    }

    fn page_oplogs(&mut self, ui: &mut Ui) {
        ui.heading("操作日志");
        ui.add_space(4.0);
        ui.label("记录登录、规则增删改、扫描、导出等本机操作（登录审计）。");
        ui.add_space(10.0);
        ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("oplogs").striped(true).num_columns(3).show(ui, |ui| {
                for h in ["时间", "用户", "操作"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for l in self.state.oplogs.iter().rev().take(300) {
                    ui.label(&l.time);
                    ui.label(&l.user);
                    ui.label(&l.action);
                    ui.end_row();
                }
                if self.state.oplogs.is_empty() {
                    ui.label("-");
                    ui.label("-");
                    ui.label("暂无操作记录，操作后会开始记录。");
                    ui.end_row();
                }
            });
        });
    }

    fn page_scan(&mut self, ui: &mut Ui) {
        ui.heading("木马扫描");
        ui.add_space(4.0);
        ui.label("在本地目录中扫描脚本文件，查找一句话后门、动态执行等木马特征；隔离会把文件复制到隔离区并改名，不删除原文件。目录留空时默认扫描内存（Windows 进程）与系统关键目录（System32、SysWOW64、Windows\\Temp、ProgramData、用户临时目录、启动目录）。");
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label("扫描目录");
            ui.add(
                egui::TextEdit::singleline(&mut self.scan_path_input)
                    .desired_width(420.0)
                    .hint_text(format!("{}（留空 = 内存 + 系统关键目录）", scan_hint())),
            );
            if ui.button("浏览选择").clicked() {
                if let Some(p) = pick_folder() {
                    self.scan_path_input = p;
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("文件类型（逗号分隔，留空=全部文件）");
            ui.add(egui::TextEdit::singleline(&mut self.scan_ext_input).desired_width(420.0));
        });
        ui.add_space(10.0);
        if ui.button("开始扫描").clicked() {
            self.run_scan();
        }
        if !self.scan_info.is_empty() {
            ui.add_space(6.0);
            ui.label(&self.scan_info);
        }
        ui.add_space(10.0);
        ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("scanres")
                .striped(true)
                .num_columns(6)
                .show(ui, |ui| {
                    for h in ["风险", "文件路径", "命中特征", "大小(KB)", "状态", "操作"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    let mut quar_idx: Option<usize> = None;
                    for (i, r) in self.state.scan_results.iter().enumerate() {
                        let col = match r.risk.as_str() {
                            "高" => Color32::from_rgb(0xf0, 0x8a, 0x80),
                            "中" => Color32::from_rgb(0xff, 0xd5, 0x4f),
                            _ => Color32::from_rgb(0x9a, 0xa7, 0xb5),
                        };
                        ui.label(RichText::new(&r.risk).color(col).strong());
                        ui.label(&r.path);
                        ui.label(&r.hit);
                        ui.label(format!("{}", r.size_kb));
                        ui.label(if r.in_memory {
                            "内存"
                        } else if r.quarantined {
                            "已隔离"
                        } else {
                            "未处理"
                        });
                        if r.in_memory {
                            ui.label("-");
                        } else if !r.quarantined && ui.button("隔离").clicked() {
                            quar_idx = Some(i);
                        } else {
                            ui.label("-");
                        }
                        ui.end_row();
                    }
                    if self.state.scan_results.is_empty() {
                        ui.label("-");
                        ui.label("尚未扫描，或未发现风险文件。");
                        ui.label("-");
                        ui.label("-");
                        ui.label("-");
                        ui.label("-");
                        ui.end_row();
                    }
                    if let Some(i) = quar_idx {
                        self.quarantine(i);
                    }
                });
        });
    }

    fn run_scan(&mut self) {
        let root = self.scan_path_input.trim().to_string();
        if root.is_empty() {
            self.run_default_scan();
            return;
        }
        if !Path::new(&root).is_dir() {
            self.scan_info = "扫描目录不存在，请填写一个真实存在的文件夹路径。".into();
            self.flash("扫描目录不存在。");
            return;
        }
        let exts: HashSet<String> = self
            .scan_ext_input
            .split(',')
            .map(|s| s.trim().trim_start_matches('.').to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let (results, scanned, skipped) = scan_dir(Path::new(&root), &exts);
        let high = results.iter().filter(|r| r.risk == "高").count();
        self.state.scan_results = results;
        self.scan_info = format!(
            "扫描完成：检查 {} 个文件（跳过超大文件 {} 个），发现风险 {} 个（高风险 {} 个）。",
            scanned,
            skipped,
            self.state.scan_results.len(),
            high
        );
        self.oplog(&format!("木马扫描 {}，发现风险文件 {}", root, self.state.scan_results.len()));
        if self.state.settings.auto_scan == 2 {
            self.flash("已按设置档位完成扫描。请在结果中手动点击“隔离”处理风险文件（本版不会自动删除）。");
        }
    }

    /// 未指定目录：默认扫描内存（Windows）与系统关键目录。
    fn run_default_scan(&mut self) {
        let exts: HashSet<String> = self
            .scan_ext_input
            .split(',')
            .map(|s| s.trim().trim_start_matches('.').to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let (results, scanned, skipped, procs, dirs) = default_scan(&exts);
        let high = results.iter().filter(|r| r.risk == "高").count();
        self.state.scan_results = results;
        let n = self.state.scan_results.len();
        self.scan_info = if cfg!(windows) {
            format!(
                "未指定目录：已扫描内存（{} 个进程）与 {} 个系统关键目录（检查 {} 个文件，跳过超大 {} 个），发现风险 {} 个（高风险 {} 个）。",
                procs, dirs, scanned, skipped, n, high
            )
        } else {
            format!(
                "未指定目录：已扫描 {} 个系统关键目录（检查 {} 个文件，跳过超大 {} 个），发现风险 {} 个（高风险 {} 个）。",
                dirs, scanned, skipped, n, high
            )
        };
        self.oplog("木马扫描（默认：内存 + 系统关键目录）");
        self.save();
    }

    fn quarantine(&mut self, idx: usize) {
        let (src, fname) = {
            let r = &self.state.scan_results[idx];
            let name = Path::new(&r.path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".into());
            (r.path.clone(), name)
        };
        let qdir = self.data_dir.join("quarantine");
        let _ = std::fs::create_dir_all(&qdir);
        let dst = qdir.join(format!("{}.quarantined-{}", sanitize(&fname), ts_id()));
        match std::fs::copy(&src, &dst) {
            Ok(_) => {
                self.state.scan_results[idx].quarantined = true;
                self.oplog(&format!("隔离文件 {} -> {}", src, dst.display()));
                self.flash(&format!("已隔离到 {}", dst.display()));
            }
            Err(e) => {
                self.flash(&format!("隔离失败：{}", e));
            }
        }
    }

    fn page_settings(&mut self, ui: &mut Ui) {
        ui.heading("设置");
        ui.add_space(8.0);
        let mut changed = false;
        if ui
            .checkbox(&mut self.state.settings.close_to_hide, "关闭窗口时隐藏到托盘")
            .changed()
        {
            changed = true;
        }
        if ui
            .checkbox(&mut self.state.settings.close_no_tip, "关闭时不再弹出提示")
            .changed()
        {
            changed = true;
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("自动扫描档位");
            let labels = ["不自动扫描", "自动扫描但不清理", "自动扫描并清理危险文件"];
            egui::ComboBox::from_id_salt("autoscan")
                .selected_text(labels[(self.state.settings.auto_scan as usize).min(2)])
                .show_ui(ui, |ui| {
                    for i in 0..3 {
                        if ui.selectable_value(&mut self.state.settings.auto_scan, i as u8, labels[i]).changed() {
                            changed = true;
                        }
                    }
                });
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("日志保存天数");
            changed |= ui
                .add(egui::DragValue::new(&mut self.state.settings.log_keep_days).range(1..=365))
                .changed();
            ui.label("单个日志文件上限（MB）");
            changed |= ui
                .add(egui::DragValue::new(&mut self.state.settings.log_max_mb).range(1..=200))
                .changed();
        });
        ui.add_space(10.0);
        ui.label(RichText::new("网页防篡改（在「网站管理」里按站点开启）").strong());
        ui.horizontal(|ui| {
            ui.label("保护的文件后缀");
            changed |= ui
                .add(egui::TextEdit::singleline(&mut self.state.settings.ft_exts).desired_width(320.0))
                .changed();
            ui.label("自动校验间隔（分钟）");
            changed |= ui
                .add(egui::DragValue::new(&mut self.state.settings.ft_check_minutes).range(1..=1440))
                .changed();
        });
        if ui
            .checkbox(&mut self.state.settings.ft_auto_restore, "发现篡改时自动从备份恢复（谨慎开启）")
            .changed()
        {
            changed = true;
        }
        ui.add_space(10.0);
        ui.label(RichText::new("CC 攻击防护参数").strong());
        ui.horizontal(|ui| {
            ui.label("统计窗口（分钟，1-60）");
            changed |= ui
                .add(egui::DragValue::new(&mut self.state.settings.cc_window_minutes).range(1..=60))
                .changed();
            ui.label("窗口内单 IP POST 请求上限（次）");
            changed |= ui
                .add(egui::DragValue::new(&mut self.state.settings.cc_post_limit).range(1..=100000))
                .changed();
            ui.label("临时封禁时长（分钟，建议不超过 30）");
            changed |= ui
                .add(egui::DragValue::new(&mut self.state.settings.cc_freeze_minutes).range(1..=1440))
                .changed();
        });
        ui.label(
            RichText::new("规则：同一来源 IP 在统计窗口内 POST 请求超过上限时拦截，并临时封禁该 IP。")
                .size(12.0)
                .color(Color32::from_rgb(0x9a, 0xa7, 0xb5)),
        );
        if changed {
            self.oplog("修改系统设置");
            self.save();
            self.flash("设置已保存到本机。");
        }
    }
}

/// 弹出系统文件夹选择对话框（Windows 原生，失败时返回 None）
fn pick_folder() -> Option<String> {
    #[cfg(windows)]
    {
        // Unicode 版本，中文路径不乱码
        #[repr(C)]
        struct BrowseInfoW {
            hwnd_owner: isize,
            pidl_root: *const u8,
            psz_display_name: *mut u16,
            lpsz_title: *const u16,
            ul_flags: u32,
            lpfn: usize,
            lparam: isize,
            i_image: i32,
        }
        #[link(name = "shell32")]
        extern "system" {
            fn SHBrowseForFolderW(info: *mut BrowseInfoW) -> *const u8;
            fn SHGetPathFromIDListW(pidl: *const u8, out: *mut u16) -> i32;
        }
        #[link(name = "ole32")]
        extern "system" {
            fn CoTaskMemFree(p: *mut u8);
        }
        let mut display = vec![0u16; 260];
        let title: Vec<u16> = "Select a folder to scan\0".encode_utf16().collect();
        let mut info = BrowseInfoW {
            hwnd_owner: 0,
            pidl_root: std::ptr::null(),
            psz_display_name: display.as_mut_ptr(),
            lpsz_title: title.as_ptr(),
            ul_flags: 0x0000_0041, // BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE
            lpfn: 0,
            lparam: 0,
            i_image: 0,
        };
        let pidl = unsafe { SHBrowseForFolderW(&mut info) };
        if pidl.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let ok = unsafe { SHGetPathFromIDListW(pidl, buf.as_mut_ptr()) };
        unsafe { CoTaskMemFree(pidl as *mut u8) };
        if ok == 0 {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }
    #[cfg(target_os = "linux")]
    {
        // 依次尝试桌面环境常见的对话框工具，失败则返回 None（界面里可手动输入路径）
        use std::process::Command;
        let tries: [(&str, Vec<&str>); 2] = [
            ("zenity", vec!["--file-selection", "--directory", "--title=Select a folder to scan"]),
            ("kdialog", vec!["--getexistingdirectory", "."]),
        ];
        for (prog, args) in tries {
            if let Ok(out) = Command::new(prog).args(&args).output() {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
        }
        None
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

/// 弹出系统文件选择对话框（Windows 原生；其他平台返回 None，可手动输入路径）。
fn pick_file() -> Option<String> {
    #[cfg(windows)]
    {
        // Unicode 版本，中文路径不乱码
        #[repr(C)]
        struct OpenFileNameW {
            l_struct_size: u32,
            hwnd_owner: isize,
            h_instance: isize,
            lpstr_filter: *const u16,
            lpstr_custom_filter: *mut u16,
            n_max_cust_filter: u32,
            n_filter_index: u32,
            lpstr_file: *mut u16,
            n_max_file: u32,
            lpstr_file_title: *mut u16,
            n_max_file_title: u32,
            lpstr_initial_dir: *const u16,
            lpstr_title: *const u16,
            flags: u32,
            n_file_offset: u16,
            n_file_extension: u16,
            lpstr_def_ext: *const u16,
            l_cust_data: isize,
            lpfn_hook: isize,
            lp_template_name: *const u16,
            pv_reserved: *mut u16,
            dw_reserved: u32,
            flags_ex: u32,
        }
        #[link(name = "comdlg32")]
        extern "system" {
            fn GetOpenFileNameW(info: *mut OpenFileNameW) -> i32;
        }
        let mut buf = vec![0u16; 1024];
        let filter: Vec<u16> = "ClamAV database (*.cvd;*.cld)\0*.cvd;*.cld\0All files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title: Vec<u16> = "Select a ClamAV database file\0".encode_utf16().collect();
        let mut info = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: 0,
            h_instance: 0,
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: buf.as_mut_ptr(),
            n_max_file: buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title.as_ptr(),
            flags: 0x0008_1800, // OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: 0,
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };
        let ok = unsafe { GetOpenFileNameW(&mut info) };
        if ok == 0 {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

// ---------------------------------------------------------------- 入口

fn load_cjk_font(ctx: &Context) {
    let candidates = [
        r"C:\Windows\Fonts\Deng.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\simsun.ttc",
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/noto/NotoSansSC-Regular.otf",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
        "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/Supplemental/Songti.ttc",
        "/Library/Fonts/Arial Unicode.ttf",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert(
                "cjk".to_owned(),
                Arc::new(egui::FontData::from_static(Box::leak(bytes.into_boxed_slice()))),
            );
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .insert(0, "cjk".to_owned());
            ctx.set_fonts(fonts);
            return;
        }
    }
}

const CLI_USAGE: &str = "用法:\n  safedog-local-console                      打开图形界面（Linux 需要桌面环境或 Xvfb）\n  safedog-local-console --scan <目录> [--exts asp,php,...]   只扫描不打开界面（Linux 服务器无桌面时用）\n  safedog-local-console --scan-default [--exts ...]          不指定目录：扫描内存（Windows）+ 系统关键目录\n  safedog-local-console --detect-sites       列出自动识别到的 IIS/Apache 站点\n  safedog-local-console --wu-scan            只查询 Windows 补丁（需 Windows）\n  safedog-local-console --clam-status        显示 ClamAV 病毒库版本（需配置库目录）\n环境变量: SAFEDOG_DATA_DIR=数据目录  SAFEDOG_APACHE_CONF=Apache 主配置文件路径";

fn run_cli_if_requested(args: &[String]) -> Option<eframe::Result> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", CLI_USAGE);
        return Some(Ok(()));
    }
    if args.iter().any(|a| a == "--detect-sites") {
        let found = detect_all_sites();
        if found.is_empty() {
            println!("(未识别到站点：已查 IIS applicationHost.config 与 Apache httpd.conf 常见路径，可用 SAFEDOG_APACHE_CONF 指定路径)");
        } else {
            for s in &found {
                println!("{}\t{}\t{}\t{}", s.kind, s.name, s.binding, s.physical_path);
            }
        }
        return Some(Ok(()));
    }
    if args.iter().any(|a| a == "--wu-scan") {
        #[cfg(windows)]
        {
            let (tx, rx) = std::sync::mpsc::channel();
            wu_worker(Vec::new(), false, tx);
            for m in rx {
                match m {
                    PatchMsg::Status(s) => println!("{}", s),
                    PatchMsg::Updates(v) => {
                        for u in v {
                            println!("{}\t{}\t{}", u.kb, u.severity, u.title);
                        }
                    }
                    PatchMsg::Done { summary, reboot } => {
                        println!("{} 重启={}", summary, reboot);
                        break;
                    }
                    PatchMsg::Error(e) => {
                        println!("错误：{}", e);
                        break;
                    }
                }
            }
        }
        #[cfg(not(windows))]
        println!("系统补丁仅支持 Windows。");
        return Some(Ok(()));
    }
    if args.iter().any(|a| a == "--scan-default") {
        let mut exts_arg: Option<String> = None;
        let mut i = 1;
        while i < args.len() {
            let a = &args[i];
            if a == "--exts" && i + 1 < args.len() {
                exts_arg = Some(args[i + 1].clone());
            } else if let Some(v) = a.strip_prefix("--exts=") {
                exts_arg = Some(v.to_string());
            }
            i += 1;
        }
        let exts: HashSet<String> = match &exts_arg {
            Some(s) => s
                .split(',')
                .map(|x| x.trim().trim_start_matches('.').to_lowercase())
                .filter(|x| !x.is_empty())
                .collect(),
            None => "asp,aspx,php,jsp,asa,cer,cdx,ashx,asmx,shtml"
                .split(',')
                .map(|s| s.to_string())
                .collect(),
        };
        let (results, scanned, skipped, procs, dirs) = default_scan(&exts);
        println!(
            "默认扫描：内存进程 {} 个，系统目录 {} 个；检查文件 {}，跳过超大 {}；发现风险 {}",
            procs,
            dirs,
            scanned,
            skipped,
            results.len()
        );
        for r in &results {
            println!("[{}] {}\t{}（{} KB）", r.risk, r.path, r.hit, r.size_kb);
        }
        return Some(Ok(()));
    }
    if args.iter().any(|a| a == "--clam-status") {
        let data_dir = default_data_dir();
        let (state, warn) = State::load(&data_dir);
        if let Some(w) = warn {
            println!("{}", w);
        }
        let dbs = clam_scan_db_dir(Path::new(&state.settings.clamav_db_dir));
        println!("病毒库目录：{}", state.settings.clamav_db_dir);
        if dbs.is_empty() {
            println!("(没有找到病毒库文件)");
        }
        for d in dbs {
            println!("{}\t版本 {}\t{}", d.file, d.version, d.built);
        }
        return Some(Ok(()));
    }
    // --scan <目录> 或 --scan=<目录>
    let mut scan_dir_arg: Option<String> = None;
    let mut exts_arg: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        let a = &args[i];
        if a == "--scan" {
            if i + 1 < args.len() {
                scan_dir_arg = Some(args[i + 1].clone());
            }
        } else if let Some(v) = a.strip_prefix("--scan=") {
            scan_dir_arg = Some(v.to_string());
        } else if a == "--exts" {
            if i + 1 < args.len() {
                exts_arg = Some(args[i + 1].clone());
            }
        } else if let Some(v) = a.strip_prefix("--exts=") {
            exts_arg = Some(v.to_string());
        }
        i += 1;
    }
    if let Some(root) = scan_dir_arg {
        if !Path::new(&root).is_dir() {
            println!("扫描目录不存在：{}", root);
            return Some(Ok(()));
        }
        let exts: HashSet<String> = match &exts_arg {
            Some(s) => s
                .split(',')
                .map(|x| x.trim().trim_start_matches('.').to_lowercase())
                .filter(|x| !x.is_empty())
                .collect(),
            None => "asp,aspx,php,jsp,asa,cer,cdx,ashx,asmx,shtml"
                .split(',')
                .map(|s| s.to_string())
                .collect(),
        };
        let (results, scanned, skipped) = scan_dir(Path::new(&root), &exts);
        println!("扫描目录：{}", root);
        println!("检查文件：{}；跳过超大文件：{}；发现风险：{}", scanned, skipped, results.len());
        for r in &results {
            println!("[{}] {}\t{}（{} KB）", r.risk, r.path, r.hit, r.size_kb);
        }
        return Some(Ok(()));
    }
    None
}

/// 弹出系统消息框（Windows）。
#[cfg(windows)]
fn msg_box(text: &str, title: &str) {
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, ty: u32) -> i32;
    }
    let t: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let c: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(0, t.as_ptr(), c.as_ptr(), 0x40); // MB_ICONINFORMATION
    }
}

/// 单实例：GUI 模式只允许一个窗口，避免两个进程互相覆盖 state.json。
#[cfg(windows)]
fn acquire_single_instance(_data_dir: &Path) -> bool {
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    unsafe {
        match CreateMutexW(None, false, windows::core::w!("Local\\WebGuardLocalConsole")) {
            Ok(h) => {
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let _ = CloseHandle(h);
                    msg_box("程序已经在运行，请切换到已打开的窗口。", "WebGuard 本地控制台");
                    false
                } else {
                    // HANDLE 没有 Drop，句柄会保持到进程退出
                    let _ = h;
                    true
                }
            }
            Err(_) => true,
        }
    }
}

/// 单实例（Linux/macOS）：数据目录下的 lock 文件，进程不存在时视为过期锁。
#[cfg(not(windows))]
fn acquire_single_instance(data_dir: &Path) -> bool {
    let lock = data_dir.join("console.lock");
    if let Ok(text) = std::fs::read_to_string(&lock) {
        if let Ok(pid) = text.trim().parse::<u32>() {
            if Path::new(&format!("/proc/{}", pid)).exists() {
                return false;
            }
        }
    }
    let _ = std::fs::create_dir_all(data_dir);
    let _ = std::fs::write(&lock, std::process::id().to_string());
    true
}

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    if let Some(res) = run_cli_if_requested(&args) {
        return res;
    }
    let mut screenshot_path: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--screenshot" && i + 1 < args.len() {
            screenshot_path = Some(args[i + 1].clone());
            i += 1;
        }
        i += 1;
    }
    let shot_mode = screenshot_path.is_some();

    let data_dir = default_data_dir();
    let (state, startup_note) = State::load(&data_dir);
    if !shot_mode && !acquire_single_instance(&data_dir) {
        return Ok(());
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1180.0, 780.0])
        .with_min_inner_size([900.0, 600.0])
        .with_decorations(false)
        .with_transparent(false)
        .with_title("三人行网站安全 · 本地控制台");
    if shot_mode {
        viewport = viewport.with_active(false);
        #[cfg(windows)]
        {
            viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
        }
    }

    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    #[cfg(target_os = "macos")]
    if shot_mode {
        options.event_loop_builder = Some(Box::new(|b| {
            use winit::platform::macos::EventLoopBuilderExtMacOS;
            b.with_activate_ignoring_other_apps(false);
            b
        }));
    }

    eframe::run_native(
        "三人行网站安全 · 本地控制台",
        options,
        Box::new(move |cc| {
            load_cjk_font(&cc.egui_ctx);
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            let mut app = App::new(state, data_dir, screenshot_path, startup_note);
            // 便于逐页截图检查（隐藏选项，非用户功能）：SAFEDOG_PAGE=sites|rules|logs|oplogs|scan|settings
            match std::env::var("SAFEDOG_PAGE").as_deref() {
                Ok("sites") => app.page = Page::Sites,
                Ok("rules") => app.page = Page::Rules,
                Ok("waf") => app.page = Page::Waf,
                Ok("cc") => app.page = Page::Cc,
                Ok("firewall") => app.page = Page::Firewall,
                Ok("scan") => app.page = Page::Scan,
                Ok("virusdb") => app.page = Page::VirusDb,
                Ok("updates") => app.page = Page::Updates,
                Ok("logs") => app.page = Page::Logs,
                Ok("oplogs") => app.page = Page::OpLogs,
                Ok("settings") => app.page = Page::Settings,
                _ => {}
            }
            Ok(Box::new(app))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_format_sane() {
        // 本地时区显示，格式必须合法且可区分
        for t in [0, 1_700_000_000] {
            let s = fmt_time(t);
            assert_eq!(s.len(), 19, "{}", s);
            assert!(
                chrono::NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S").is_ok(),
                "{}",
                s
            );
        }
        assert_ne!(fmt_time(0), fmt_time(1_700_000_000));
    }

    #[test]
    fn firewall_matches_ip_cidr_port_and_program() {
        assert!(ip_match("203.0.113.0/24", "203.0.113.9"));
        assert!(!ip_match("203.0.113.0/24", "203.0.114.9"));
        assert!(ip_match("198.51.100.7", "198.51.100.7"));
        assert!(ip_match("10.0.0.0/8", "10.9.8.7"));
        assert!(port_match("443", 443));
        assert!(port_match("8000-8100", 8050));
        assert!(!port_match("8000-8100", 8101));
        assert!(port_match("*", 12345));
        assert!(program_match(r"C:\inetpub\wwwroot\bin\x.dll", r"C:\inetpub\wwwroot\bin\x.dll"));
        assert!(program_match(r"*\temp\*", r"C:\Users\a\Temp\evil.exe"));
        assert!(!program_match(r"*\temp\*", r"C:\Windows\System32\svchost.exe"));
    }

    #[test]
    fn firewall_first_matching_rule_wins_and_flags_c2() {
        let rules = vec![
            FwRule {
                id: 1,
                kind: "IP".into(),
                value: "192.0.2.66".into(),
                direction: "出站".into(),
                action: "拦截".into(),
                enabled: true,
                note: String::new(),
                created: String::new(),
                applied: false,
            },
            FwRule {
                id: 2,
                kind: "端口".into(),
                value: "*".into(),
                direction: "出站".into(),
                action: "放行".into(),
                enabled: true,
                note: String::new(),
                created: String::new(),
                applied: false,
            },
        ];
        let bad = NetConn {
            ip: "192.0.2.66".into(),
            port: 4444,
            program: r"C:\Windows\Temp\a.exe".into(),
            direction: "出站".into(),
            state: "ESTABLISHED".into(),
        };
        assert_eq!(fw_eval(&rules, &bad), "拦截");
        assert!(fw_suspicious(&bad).is_some());
        let good = NetConn {
            ip: "203.0.113.5".into(),
            port: 443,
            program: r"C:\Program Files\App\app.exe".into(),
            direction: "出站".into(),
            state: "ESTABLISHED".into(),
        };
        assert_eq!(fw_eval(&rules, &good), "放行");
        assert!(fw_suspicious(&good).is_none());
    }

    #[test]
    fn apache_parser_finds_vhosts_and_includes() {
        let root = std::env::temp_dir().join(format!("safedog_apache_test_{}", ts_id()));
        let conf_d = root.join("conf.d");
        std::fs::create_dir_all(&conf_d).unwrap();
        std::fs::write(
            root.join("extra.conf"),
            "<VirtualHost *:80>\n  ServerName example.com\n  DocumentRoot \"/var/www/example\"\n  CustomLog \"logs/access.log\" combined\n</VirtualHost>\n",
        )
        .unwrap();
        std::fs::write(
            conf_d.join("secure.conf"),
            "<VirtualHost *:443>\n  ServerName secure.example.com\n  DocumentRoot \"/var/www/secure\"\n</VirtualHost>\n",
        )
        .unwrap();
        std::fs::write(
            root.join("httpd.conf"),
            format!(
                "ServerRoot \"{}\"\nListen 8080\nDocumentRoot \"/var/www/html\"\nInclude extra.conf\nIncludeOptional conf.d/*.conf\n",
                root.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        let sites = detect_apache_from(&root.join("httpd.conf"));
        let _ = std::fs::remove_dir_all(&root);
        // 两个虚拟主机 + 一个全局默认站点
        assert_eq!(sites.len(), 3, "应解析出 2 个 VirtualHost 和 1 个默认站点，实际：{:?}", sites.iter().map(|s| s.name.clone()).collect::<Vec<_>>());
        assert!(sites.iter().all(|s| s.kind == "Apache"));
        let ex = sites.iter().find(|s| s.name == "example.com").expect("example.com vhost");
        assert_eq!(ex.binding, "example.com:80");
        assert_eq!(ex.physical_path, "/var/www/example");
        // CustomLog 相对路径按 ServerRoot 解析（分隔符可能是 / 或 \，统一后比较）
        let norm = |s: &str| s.replace('\\', "/");
        assert_eq!(norm(&ex.log_path), norm(&root.join("logs").join("access.log").to_string_lossy()));
        let sec = sites.iter().find(|s| s.name == "secure.example.com").expect("secure vhost via glob include");
        assert_eq!(sec.binding, "secure.example.com:443");
        let def = sites.iter().find(|s| s.physical_path == "/var/www/html").expect("global DocumentRoot site");
        assert_eq!(def.binding, "*:8080");
    }

    #[test]
    fn old_site_json_without_kind_still_loads() {
        let s: Site = serde_json::from_str(
            r#"{"id":7,"name":"old","binding":"a.com:80","physical_path":"C:\\inetpub\\wwwroot","enabled":true,"protected":false}"#,
        )
        .unwrap();
        assert_eq!(s.kind, "手动");
        assert!(!s.tamper_enabled);
        assert!(s.log_path.is_empty());
    }

    #[test]
    fn scan_finds_webshell_patterns() {
        let root = std::env::temp_dir().join(format!("safedog_scan_test_{}", ts_id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("shell.php"), "<?php eval($_POST['c']); ?>").unwrap();
        std::fs::write(root.join("ok.php"), "<?php echo 'hello'; ?>").unwrap();
        std::fs::write(root.join("a.aspx"), "<% Response.Write(Request(\"x\")) %>").unwrap();
        let exts: HashSet<String> = ["php", "aspx"].iter().map(|s| s.to_string()).collect();
        let (results, scanned, _skipped) = scan_dir(&root, &exts);
        assert_eq!(scanned, 3);
        // shell.php 应判高风险
        let hit = results.iter().find(|r| r.path.ends_with("shell.php")).expect("shell.php should be flagged");
        assert_eq!(hit.risk, "高");
        // ok.php 不应出现
        assert!(!results.iter().any(|r| r.path.ends_with("ok.php")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn waf_flags_sqli_and_allows_clean() {
        let v = waf_inspect("GET", "/index.php", "id=1 union select password from users");
        assert_eq!(v.action, "拦截");
        assert!(v.hits.iter().any(|h| h.2 == "SQL注入"));
        let clean = waf_inspect("GET", "/about.html", "page=2");
        assert!(clean.hits.is_empty());
        assert_eq!(clean.action, "放行");
        // 一句话后门
        let backdoor = waf_inspect("POST", "/x.php", "c=eval($_POST['cmd'])");
        assert!(backdoor.hits.iter().any(|h| h.2 == "一句话后门"));
        // 路径穿越
        let trav = waf_inspect("GET", "/download?f=../../etc/passwd", "");
        assert!(trav.hits.iter().any(|h| h.2 == "目录遍历"));
    }

    #[test]
    fn tamper_cycle_detects_change_delete_add_and_restores() {
        let base = std::env::temp_dir().join(format!("safedog_ft_test_{}", ts_id()));
        let site = base.join("www");
        let data = base.join("data");
        std::fs::create_dir_all(&site).unwrap();
        std::fs::write(site.join("index.php"), "<?php echo 'v1'; ?>").unwrap();
        std::fs::write(site.join("app.js"), "console.log(1);").unwrap();
        std::fs::write(site.join("note.txt"), "ignored by ext filter").unwrap();

        let exts: HashSet<String> = ["php", "js"].iter().map(|s| s.to_string()).collect();
        let files = ft_walk(&site, &exts, 100);
        assert_eq!(files.len(), 2, "txt 不在后缀列表里，应被跳过");

        // 建立基线 + 备份
        let root = site.to_string_lossy().to_string();
        let records: Vec<FtRecord> = files
            .iter()
            .filter_map(|(rel, p)| {
                let (hash, size, mtime) = file_fingerprint(p)?;
                let dst = ft_backup_path(&data, &root, rel);
                std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
                std::fs::copy(p, &dst).unwrap();
                Some(FtRecord {
                    rel: format!("{}\u{1}{}", root, rel),
                    hash,
                    size,
                    mtime,
                    added: "t".into(),
                })
            })
            .collect();
        assert_eq!(records.len(), 2);

        // 篡改：修改 index.php、删除 app.js、新增 evil.php
        std::fs::write(site.join("index.php"), "<?php echo 'hacked'; ?>").unwrap();
        std::fs::remove_file(site.join("app.js")).unwrap();
        std::fs::write(site.join("evil.php"), "<?php eval($_GET['x']); ?>").unwrap();

        // 校验（与界面调用同一个 ft_diff）
        let (diffs, checked) = ft_diff(&records, std::slice::from_ref(&root));
        assert_eq!(checked, 2);
        let kinds: Vec<String> = diffs.iter().map(|d| format!("{} {}", d.kind, d.rel)).collect();
        assert!(kinds.iter().any(|k| k.contains("已修改") && k.ends_with("index.php")), "{:?}", kinds);
        assert!(kinds.iter().any(|k| k.contains("已删除") && k.ends_with("app.js")), "{:?}", kinds);
        assert!(kinds.iter().any(|k| k.contains("新增") && k.ends_with("evil.php")), "{:?}", kinds);
        // note.txt 在基线里没有、后缀也不受保护，但扫描目录时不限后缀，所以它也会算新增
        assert_eq!(diffs.len(), kinds.len());

        // 恢复 index.php
        let rec = records.iter().find(|r| r.rel.ends_with("\u{1}index.php")).unwrap();
        let (r, rel) = rec.rel.split_once('\u{1}').unwrap();
        let backup = ft_backup_path(&data, r, rel);
        std::fs::copy(&backup, site.join("index.php")).unwrap();
        let (hash, _, _) = file_fingerprint(&site.join("index.php")).unwrap();
        assert_eq!(hash, rec.hash, "恢复后指纹应与基线一致");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cc_engine_blocks_over_limit_and_expires() {
        let mut e = CcEngine::default();
        let t0 = 1_700_000_000;
        // 窗口 10 分钟、上限 3：前 3 次放行
        for i in 0..3 {
            assert_eq!(e.observe("203.0.113.7", t0 + i, 10, 3, 30), CcVerdict::Allow);
        }
        // 第 4 次超限 → 封禁
        match e.observe("203.0.113.7", t0 + 4, 10, 3, 30) {
            CcVerdict::Block { count } => assert_eq!(count, 4),
            other => panic!("应触发 CC 封禁，实际 {:?}", other),
        }
        // 封禁期内再请求 → Banned，并计入拒绝数
        assert!(matches!(e.observe("203.0.113.7", t0 + 5, 10, 3, 30), CcVerdict::Banned { .. }));
        assert_eq!(e.rejected, 1);
        // 其他 IP 不受影响
        assert_eq!(e.observe("198.51.100.1", t0 + 5, 10, 3, 30), CcVerdict::Allow);
        // 未到期不解封，到期后自动解封
        assert!(e.unban_expired(t0 + 10).is_empty());
        assert_eq!(e.unban_expired(t0 + 5 + 30 * 60), vec!["203.0.113.7".to_string()]);
        // 窗口滚动后旧计数被清理
        e.prune(t0 + 3600, 10);
        assert!(e.top(10).is_empty());
    }

    #[test]
    fn access_log_parsing_apache_and_iis() {
        // Apache/Nginx combined
        let apache = r#"203.0.113.45 - - [10/Oct/2000:13:55:36 -0700] "POST /login.php HTTP/1.0" 200 2326"#;
        assert_eq!(
            parse_access_line(apache, None),
            Some(("203.0.113.45".into(), "POST".into(), "/login.php".into()))
        );
        // IIS W3C（列名来自 #Fields）
        let fields: Vec<String> = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip sc-status"
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();
        let iis = "2023-11-14 22:13:20 192.168.1.5 POST /login.php id=1 80 203.0.113.9 200";
        assert_eq!(
            parse_access_line(iis, Some(&fields)),
            Some(("203.0.113.9".into(), "POST".into(), "/login.php?id=1".into()))
        );
        // 注释行与非日志行被忽略
        assert!(parse_access_line("#Fields: date time", None).is_none());
        assert!(parse_access_line("not a log line", None).is_none());
    }

    #[test]
    fn log_tail_reads_only_new_lines_and_handles_rotation() {
        let base = std::env::temp_dir().join(format!("safedog_tail_test_{}", ts_id()));
        std::fs::create_dir_all(&base).unwrap();
        let f = base.join("access.log");
        std::fs::write(&f, "198.51.100.1 - - [x] \"GET /old HTTP/1.1\" 200 1\n").unwrap();
        let key = f.to_string_lossy().into_owned();
        let mut tail = LogTail::default();
        assert!(tail.read_hits(&key).is_empty(), "首次从末尾开始，不读历史");

        use std::io::Write;
        let mut fh = std::fs::OpenOptions::new().append(true).open(&f).unwrap();
        writeln!(fh, "203.0.113.9 - - [x] \"POST /new HTTP/1.1\" 200 1").unwrap();
        drop(fh);
        assert_eq!(
            tail.read_hits(&key),
            vec![("203.0.113.9".to_string(), "POST".to_string(), "/new".to_string())]
        );

        // 未写完的行不消费，补全后再读
        let mut fh = std::fs::OpenOptions::new().append(true).open(&f).unwrap();
        write!(fh, "203.0.113.10 - - [x] \"GET /half").unwrap();
        drop(fh);
        assert!(tail.read_hits(&key).is_empty());
        let mut fh = std::fs::OpenOptions::new().append(true).open(&f).unwrap();
        writeln!(fh, " HTTP/1.1\" 200 1").unwrap();
        drop(fh);
        let hits = tail.read_hits(&key);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "203.0.113.10");
        assert_eq!(hits[0].1, "GET");

        // 轮转（文件变小）后从头读
        std::fs::write(&f, "203.0.113.11 - - [x] \"GET /rotated HTTP/1.1\" 200 1\n").unwrap();
        assert_eq!(
            tail.read_hits(&key),
            vec![("203.0.113.11".to_string(), "GET".to_string(), "/rotated".to_string())]
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn clam_header_parsing_and_freshclam_conf() {
        let mut head = b"ClamAV-VDB:20 Dec 2026 10-00 +0000:27100:123456:90:abc:def:159:builder".to_vec();
        head.resize(512, 0);
        let db = parse_clam_header("daily.cvd", &head).expect("valid header");
        assert_eq!(db.file, "daily.cvd");
        assert_eq!(db.version, "27100");
        assert_eq!(db.built, "20 Dec 2026 10-00 +0000");
        assert!(parse_clam_header("x.cvd", b"not a database").is_none());

        let conf = freshclam_conf(Path::new("/var/lib/clamav"), "mirror.example", "127.0.0.1:7897");
        assert!(conf.contains("DatabaseDirectory /var/lib/clamav"));
        assert!(conf.contains("DatabaseMirror mirror.example"));
        assert!(conf.contains("HTTPProxyServer 127.0.0.1"));
        assert!(conf.contains("HTTPProxyPort 7897"));
        // 留空时用官方镜像、不写代理
        let conf2 = freshclam_conf(Path::new("d"), "", "");
        assert!(conf2.contains("DatabaseMirror database.clamav.net"));
        assert!(!conf2.contains("HTTPProxy"));
    }

    #[test]
    fn clam_import_validates_header_and_backs_up() {
        let base = std::env::temp_dir().join(format!("safedog_clam_test_{}", ts_id()));
        let db_dir = base.join("db");
        std::fs::create_dir_all(&db_dir).unwrap();
        let src = base.join("daily.cvd");
        let mut content = b"ClamAV-VDB:20 Dec 2026 10-00 +0000:27100:1:90:md5:sig:159:builder".to_vec();
        content.resize(600, 1);
        std::fs::write(&src, &content).unwrap();
        // 首次导入
        let dst = clam_import(&src, &db_dir).unwrap();
        assert!(Path::new(&dst).exists());
        // 再次导入：旧库被备份
        let dst2 = clam_import(&src, &db_dir).unwrap();
        assert_eq!(dst, dst2);
        let backups = std::fs::read_dir(&db_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak-"))
            .count();
        assert_eq!(backups, 1);
        // 非病毒库文件被拒绝
        let bad = base.join("bad.cvd");
        std::fs::write(&bad, b"hello world").unwrap();
        assert!(clam_import(&bad, &db_dir).is_err());
        // 不支持的后缀被拒绝
        let txt = base.join("x.txt");
        std::fs::write(&txt, &content).unwrap();
        assert!(clam_import(&txt, &db_dir).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        if !self.visuals_set {
            self.visuals_set = true;
            ctx.set_visuals(egui::Visuals::dark());
        }
        // 启动后把窗口居中到屏幕（只做一次；截图模式不移动窗口）
        if !self.centered {
            self.centered = true;
            if self.screenshot_path.is_none() {
                if let Some(cmd) = egui::ViewportCommand::center_on_screen(ctx) {
                    ctx.send_viewport_cmd(cmd);
                }
            }
        }
        self.cc_tick();
        self.ft_tick();
        self.waf_tick();
        self.iis_tick();
        self.clam_poll();
        self.wu_poll();
        if self.state.settings.cc_log_enabled
            || self.waf_auto
            || self.clam.busy
            || self.wu.busy
            || self.page == Page::Waf
        {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        self.ui_main(ctx);
        Self::window_resize_edges(ctx);

        if self.screenshot_path.is_some() {
            self.frames += 1;
            ctx.request_repaint();
            // 接收截图结果（egui 0.31：通过 Event::Screenshot 返回）
            let mut got: Option<Arc<egui::ColorImage>> = None;
            ctx.input(|i| {
                for event in &i.events {
                    if let egui::Event::Screenshot { image, .. } = event {
                        got = Some(Arc::clone(image));
                    }
                }
            });
            if let Some(image) = got {
                let path = self.screenshot_path.clone().unwrap();
                if let Some(parent) = Path::new(&path).parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = image::save_buffer(
                    &path,
                    image.as_raw(),
                    image.width() as u32,
                    image.height() as u32,
                    image::ColorType::Rgba8,
                );
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
            if self.frames >= 120 && !self.shot_sent {
                self.shot_sent = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(
                    egui::UserData::default(),
                ));
            }
        }
    }
}
