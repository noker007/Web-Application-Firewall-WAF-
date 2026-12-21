//! 规则匹配与 IP 白名单：纯逻辑，可在任意平台单元测试。

use serde::Deserialize;

/// 一条 WAF 特征规则（与控制台内置规则同构，由控制台导出为 waf_rules.json）。
#[derive(Deserialize, Clone)]
pub struct Sig {
    pub category: String,
    pub rule: String,
    pub attack: String,
    pub risk: String,
    #[serde(default)]
    pub desc: String,
    pub needles: Vec<String>,
}

/// waf_rules.json 的顶层结构。
#[derive(Deserialize)]
pub struct RulesFile {
    pub version: u32,
    pub sigs: Vec<Sig>,
}

/// 解析规则文件。
pub fn load_rules(text: &str) -> Result<Vec<Sig>, String> {
    let f: RulesFile = serde_json::from_str(text).map_err(|e| e.to_string())?;
    Ok(f.sigs)
}

/// 风险排序：高 > 中 > 低。
pub fn risk_rank(r: &str) -> u8 {
    match r {
        "高" => 3,
        "中" => 2,
        _ => 1,
    }
}

/// 对 URL + 请求体做特征匹配，返回命中的最高风险规则。
pub fn inspect<'a>(sigs: &'a [Sig], url: &str, body: &str) -> Option<&'a Sig> {
    let hay = format!("{} {}", url, body).to_lowercase();
    let mut best: Option<&Sig> = None;
    for s in sigs {
        if s.needles.iter().any(|n| hay.contains(&n.to_lowercase())) {
            if best.map_or(true, |b| risk_rank(&s.risk) > risk_rank(&b.risk)) {
                best = Some(s);
            }
        }
    }
    best
}

/// IPv4 地址转整数。
pub fn ipv4_to_u32(s: &str) -> Option<u32> {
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
pub fn ip_match(rule: &str, ip: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(risk: &str, needles: &[&str]) -> Sig {
        Sig {
            category: "漏洞防护".into(),
            rule: format!("rule-{}", risk),
            attack: "test".into(),
            risk: risk.into(),
            desc: String::new(),
            needles: needles.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn rules_json_roundtrip_and_inspect() {
        let json = r#"{"version":1,"sigs":[
            {"category":"漏洞防护","rule":"SQL注入特征检测","attack":"SQL注入","risk":"高","desc":"x","needles":["union select","or 1=1"]},
            {"category":"文件防护","rule":"浏览防护","attack":"敏感文件访问","risk":"中","desc":"y","needles":[".bak"]}
        ]}"#;
        let sigs = load_rules(json).unwrap();
        assert_eq!(sigs.len(), 2);
        let hit = inspect(&sigs, "/index.php?id=1 union select password", "").unwrap();
        assert_eq!(hit.risk, "高");
        let mid = inspect(&sigs, "/backup/config.bak", "").unwrap();
        assert_eq!(mid.risk, "中");
        assert!(inspect(&sigs, "/index.php?page=2", "").is_none());
    }

    #[test]
    fn cidr_whitelist_matching() {
        assert!(ip_match("127.0.0.1", "127.0.0.1"));
        assert!(ip_match("10.0.0.0/8", "10.1.2.3"));
        assert!(!ip_match("10.0.0.0/8", "192.168.1.1"));
        assert!(ip_match("::1", "::1"));
    }
}
