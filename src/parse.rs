//! 时间戳与日志级别解析（零分配快路径 + 正则兜底）。

use std::sync::LazyLock;

/// UTF-8 优先；非 UTF-8 日志在 Windows 上按系统 ANSI 代码页（中文系统即 GBK/CP936）解码。
/// GUI 与 CLI 共用，保证两者对同一文件的解码、级别与关键字判断完全一致。
pub fn decode_log_bytes(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    #[cfg(windows)]
    {
        use std::ffi::c_int;
        use std::ptr::null_mut;
        #[link(name = "kernel32")]
        extern "system" {
            fn MultiByteToWideChar(
                code_page: u32,
                dw_flags: u32,
                lp_multi_byte_str: *const i8,
                cb_multi_byte_str: c_int,
                lp_wide_char_str: *mut u16,
                cch_wide_char_str: c_int,
            ) -> c_int;
        }
        unsafe {
            let ptr = bytes.as_ptr() as *const i8;
            let len = bytes.len().min(c_int::MAX as usize) as c_int;
            let need = MultiByteToWideChar(0, 0, ptr, len, null_mut(), 0);
            if need > 0 {
                let mut buf = vec![0u16; need as usize];
                let n = MultiByteToWideChar(0, 0, ptr, len, buf.as_mut_ptr(), need);
                if n > 0 {
                    return String::from_utf16_lossy(&buf[..n as usize]);
                }
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Datelike, Local, NaiveDate, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "TRACE" | "VERBOSE" | "FINE" => Some(Self::Trace),
            "DEBUG" | "DBG" | "FINER" | "FINEST" => Some(Self::Debug),
            "INFO" | "INFORMATION" | "NOTICE" | "LOG" => Some(Self::Info),
            "WARN" | "WARNING" => Some(Self::Warn),
            "ERROR" | "ERR" | "FATAL" | "CRITICAL" | "CRIT" | "ALERT" | "EMERG" | "EMERGENCY"
            | "PANIC" | "SEVERE" => Some(Self::Error),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

const LEVEL_WORD: &str = r"(TRACE|VERBOSE|FINE|DEBUG|DBG|FINER|FINEST|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|ERR|FATAL|CRITICAL|CRIT|ALERT|EMERG|EMERGENCY|PANIC|SEVERE)";

static LEVEL_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)\b{LEVEL_WORD}\b")).expect("valid level token regex")
});

/// 结构化字段优先：JSON `"level":"ERROR"`、`level=WARN`、`lvl: DEBUG`
static LEVEL_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(?:"level"|'level'|level|lvl|severity)\s*[:=]\s*"?\b{LEVEL_WORD}\b"?"#
    ))
    .expect("valid level field regex")
});

/// 括号/尖括号包裹：行首附近 `[INFO]`、`<WARN>`、`(ERROR)`
static LEVEL_BRACKET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)^[^\r\n\[\]<>]{{0,96}}[\[<\(]\s*\b{LEVEL_WORD}\b\s*[\]\)>]"#
    ))
    .expect("valid level bracket regex")
});

/// 时间戳之后的级别字段：`2026-11-09T09:42:37.933+08:00  INFO ...`
static LEVEL_AFTER_TIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)^\s*(?:\d{{4}}[-/.]\d{{1,2}}[-/.]\d{{1,2}}(?:[T ]\d{{1,2}}:\d{{2}}:\d{{2}}(?:[.,]\d{{1,9}})?(?:Z|[+-]\d{{2}}:?\d{{2}})?)?|[A-Za-z]{{3}}\s+\d{{1,2}}\s+\d{{2}}:\d{{2}}:\d{{2}}(?:[.,]\d{{1,9}})?|\d{{2}}/[A-Za-z]{{3}}/\d{{4}}:\d{{2}}:\d{{2}}:\d{{2}}(?: [+-]\d{{4}})?|\d{{4}}年\d{{1,2}}月\d{{1,2}}日(?:\s+\d{{1,2}}:\d{{2}}:\d{{2}})?)\s+[\|\[\(<\s]*\b{LEVEL_WORD}\b"
    ))
    .expect("valid level after time regex")
});

/// 行首级别：`ERROR: ...`、`WARNING - ...`
static LEVEL_START_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)^\s*[\|\[\(<\s]*\b{LEVEL_WORD}\b"))
        .expect("valid level start regex")
});

/// 方括号头部之后的级别：`[2026-11-09 13:22:59.452][8388/12896] WARN ...`
static LEVEL_AFTER_BRACKET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)^[^\r\n]{{0,96}}\]\s+\b{LEVEL_WORD}\b"))
        .expect("valid level after bracket regex")
});

/// Syslog 头部之后的级别：`Dec 23 10:11:12 host app: NOTICE started`
static LEVEL_SYSLOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)^[A-Za-z]{{3}}\s+\d{{1,2}}\s+\d{{2}}:\d{{2}}:\d{{2}}[^\r\n]{{0,64}}?\b{LEVEL_WORD}\b(?:\s|[:,\-]|$)"
    ))
    .expect("valid level syslog regex")
});

/// 竖线分隔的头部字段：`2026-... | WARN | message`
static LEVEL_PIPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)^[^\r\n\|]{{0,96}}\|\s*\b{LEVEL_WORD}\b\s*\|"))
        .expect("valid level pipe regex")
});

static SYSLOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Z][a-z]{2}\s+[0-9]{1,2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}")
        .expect("valid syslog regex")
});

fn first_level_in(text: &str) -> Option<Level> {
    LEVEL_TOKEN_RE
        .find(text)
        .and_then(|m| Level::parse(m.as_str()))
}

/// 从日志行结构化位置提取日志级别；不把正文/路径中的普通词误判为级别。
pub fn extract_level(line: &str) -> Option<Level> {
    for re in [
        &*LEVEL_FIELD_RE,
        &*LEVEL_BRACKET_RE,
        &*LEVEL_AFTER_BRACKET_RE,
        &*LEVEL_AFTER_TIME_RE,
        &*LEVEL_SYSLOG_RE,
        &*LEVEL_PIPE_RE,
        &*LEVEL_START_RE,
    ] {
        if let Some(m) = re.find(line) {
            if let Some(lv) = first_level_in(m.as_str()) {
                return Some(lv);
            }
        }
    }
    None
}

/// 时间解析与提取配置。
#[derive(Debug, Clone, Default)]
pub struct TimeConfig {
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub utc: bool,
    pub format: Option<String>,
    pub extract_regex: Option<Regex>,
}

impl TimeConfig {
    pub fn is_active(&self) -> bool {
        self.since.is_some() || self.until.is_some()
    }

    pub fn matches(&self, ts: Option<i64>, keep_untimestamped: bool) -> bool {
        if !self.is_active() {
            return true;
        }
        match ts {
            Some(ts) => self.since.is_none_or(|s| ts >= s) && self.until.is_none_or(|u| ts <= u),
            None => keep_untimestamped,
        }
    }
}

/// 将用户指定的时间字符串解析为 Unix 毫秒时间戳。
pub fn parse_time_bound(raw: &str, utc: bool, format: Option<&str>) -> Result<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(anyhow!("时间字符串不能为空"));
    }
    if let Some(spec) = format {
        let naive = NaiveDateTime::parse_from_str(s, spec)
            .with_context(|| format!("按格式 `{spec}` 解析时间 `{s}` 失败"))?;
        return Ok(to_millis(naive, utc));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.timestamp_millis());
    }
    // 纯数字视为 Unix 时间戳（秒或毫秒）
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let n: i64 = s
            .parse()
            .with_context(|| format!("时间戳 `{s}` 超出范围"))?;
        return Ok(if s.len() >= 13 {
            n
        } else {
            n.checked_mul(1000).with_context(|| format!("时间戳 `{s}` 超出范围"))?
        });
    }
    if let Ok(dt) = DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f %z") {
        return Ok(dt.timestamp_millis());
    }
    for spec in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y/%m/%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(s, spec) {
            return Ok(to_millis(naive, utc));
        }
        if let Ok(date) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
            if spec == "%Y-%m-%d" {
                if let Some(midnight) = date.and_hms_opt(0, 0, 0) {
                    return Ok(to_millis(midnight, utc));
                }
            }
        }
    }
    if let Some(ts) = parse_syslog_time(s, utc) {
        return Ok(ts);
    }
    Err(anyhow!(
        "无法解析时间 `{s}`；请使用 ISO8601、YYYY-MM-DD[ HH:MM:SS[.fff]]、syslog 或 Unix 时间戳，或通过 --time-format 指定格式"
    ))
}

fn to_millis(naive: NaiveDateTime, utc: bool) -> i64 {
    if utc {
        Utc.from_utc_datetime(&naive).timestamp_millis()
    } else {
        Local
            .from_local_datetime(&naive)
            .single()
            .map(|dt| dt.timestamp_millis())
            .unwrap_or_else(|| Utc.from_utc_datetime(&naive).timestamp_millis())
    }
}

fn parse_syslog_time(s: &str, utc: bool) -> Option<i64> {
    let m = SYSLOG_RE.find(s)?;
    let text = m.as_str();
    let month = match &text[0..3] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let rest = &text[4..];
    let mut it = rest.split_whitespace();
    let day: u32 = it.next()?.parse().ok()?;
    let hms = it.next()?;
    let mut h = hms.split(':');
    let hour: u32 = h.next()?.parse().ok()?;
    let min: u32 = h.next()?.parse().ok()?;
    let sec: u32 = h
        .next()?
        .split(['.', ','])
        .next()
        .unwrap_or("")
        .parse()
        .ok()?;
    let year = Local::now().year();
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let naive = date.and_hms_opt(hour, min, sec)?;
    Some(to_millis(naive, utc))
}

/// 智能提取出的时间信息（绝对毫秒 + 可直接展示的规范化文本）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedTime {
    pub ms: i64,
    pub display: String,
}

static SMART_TIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        // ISO8601 / RFC3339 / YYYY-MM-DD[ T]HH:MM:SS[.fff][Z|±HH:MM]
        r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:[T ]\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)?",
        // Apache / Nginx: 23/Dec/2026:10:11:12 +0800
        r"|\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?",
        // Syslog: Dec 23 10:11:12[.123]
        r"|[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?",
        // 中文日期: 2026年12月23日 10:11:12
        r"|\d{4}年\d{1,2}月\d{1,2}日(?:[ T]\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,9})?)?",
        // MM-DD HH:MM:SS（补当年）
        r"|\b\d{1,2}-\d{1,2}[ T]\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,9})?\b",
        // 仅时分秒: 10:11:12[.123]
        r"|\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,9})?\b",
        // Unix 秒/毫秒时间戳
        r"|\b\d{10}(?:\d{3})?\b",
    ))
    .expect("valid smart time regex")
});

fn format_extracted(ms: i64, subsec: Option<u32>, utc: bool) -> ExtractedTime {
    let dt = DateTime::from_timestamp_millis(ms).map(|d| {
        if utc {
            d.with_timezone(&Utc).format("%Y-%m-%d %H:%M:%S").to_string()
        } else {
            d.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        }
    });
    let mut display = dt.unwrap_or_else(|| "—".to_string());
    if display != "—" {
        if let Some(frac) = subsec {
            display.push('.');
            display.push_str(&format!("{frac:03}"));
        }
    }
    ExtractedTime { ms, display }
}

fn parse_candidate(raw: &str, utc: bool) -> Option<(u8, ExtractedTime)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let subsec = |text: &str| -> Option<u32> {
        let frac = text.split(['.', ',']).nth(1)?;
        let digits: String = frac
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .take(3)
            .collect();
        if digits.is_empty() {
            None
        } else {
            let mut n: u32 = digits.parse().ok()?;
            while n < 100 {
                n *= 10;
            }
            Some(n)
        }
    };
    // 带时区偏移的 ISO8601（兼容 +0800 无冒号写法）
    let normalized_tz = |raw: &str| -> String {
        let bytes = raw.as_bytes();
        if bytes.len() >= 5 {
            let i = bytes.len() - 5;
            if (bytes[i] == b'+' || bytes[i] == b'-')
                && bytes[i + 1].is_ascii_digit()
                && bytes[i + 2].is_ascii_digit()
                && bytes[i + 3].is_ascii_digit()
                && bytes[i + 4].is_ascii_digit()
            {
                let mut out = raw[..i].to_string();
                out.push_str(&raw[i..i + 3]);
                out.push(':');
                out.push_str(&raw[i + 3..]);
                return out;
            }
        }
        raw.to_string()
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized_tz(s)) {
        return Some((3, format_extracted(dt.timestamp_millis(), subsec(s), utc)));
    }
    if let Ok(dt) = DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f %z") {
        return Some((3, format_extracted(dt.timestamp_millis(), subsec(s), utc)));
    }
    // Apache / Nginx
    if let Ok(dt) = DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z") {
        return Some((3, format_extracted(dt.timestamp_millis(), None, utc)));
    }
    if let Ok(dt) = DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S") {
        return Some((3, format_extracted(dt.timestamp_millis(), None, utc)));
    }
    // Syslog
    if let Some(ms) = parse_syslog_time(s, utc) {
        return Some((3, format_extracted(ms, subsec(s), utc)));
    }
    // 中文日期
    if s.contains('年') {
        let norm = s
            .replace(['年', '月'], "-")
            .replace('日', " ");
        for spec in [
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d",
        ] {
            if let Ok(naive) = NaiveDateTime::parse_from_str(norm.trim(), spec) {
                return Some((3, format_extracted(to_millis(naive, utc), subsec(s), utc)));
            }
        }
        if let Ok(date) = NaiveDate::parse_from_str(norm.trim(), "%Y-%m-%d") {
            if let Some(midnight) = date.and_hms_opt(0, 0, 0) {
                return Some((2, format_extracted(to_millis(midnight, utc), None, utc)));
            }
        }
    }
    // 纯 Unix 时间戳（10 位秒 / 13 位毫秒），优先级低于完整日期时间
    if s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 10 || s.len() == 13) {
        let n: i64 = s.parse().ok()?;
        let ms = if s.len() == 13 { n } else { n * 1000 };
        return Some((2, format_extracted(ms, None, utc)));
    }
    // MM-DD HH:MM:SS（补当年）
    if s.len() >= 11 && s.as_bytes()[2] == b'-' {
        let year = if utc { Utc::now().year() } else { Local::now().year() };
        let full = format!("{year}-{s}");
        if let Some((prio, t)) = parse_date_time(&full, subsec(s), utc) {
            return Some((prio, t));
        }
    }
    // 仅时分秒：补当天日期
    let hms_specs = ["%H:%M:%S%.f", "%H:%M:%S"];
    for spec in hms_specs {
        if let Ok(t) = chrono::NaiveTime::parse_from_str(s, spec) {
            let today = if utc {
                Utc::now().date_naive()
            } else {
                Local::now().date_naive()
            };
            let naive = NaiveDateTime::new(today, t);
            return Some((1, format_extracted(to_millis(naive, utc), subsec(s), utc)));
        }
    }
    // 年月日（仅归一化日期部分的分隔符，保留小数秒的 `.`）
    let norm = if s.len() >= 10 {
        let (head, tail) = s.split_at(10);
        format!("{}{}", head.replace(['.', '/'], "-"), tail)
    } else {
        s.replace(['.', '/'], "-")
    };
    if let Some((prio, t)) = parse_date_time(&norm, subsec(s), utc) {
        return Some((prio, t));
    }
    None
}

fn parse_date_time(s: &str, frac: Option<u32>, utc: bool) -> Option<(u8, ExtractedTime)> {
    for spec in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(s, spec) {
            return Some((3, format_extracted(to_millis(naive, utc), frac, utc)));
        }
    }
    for spec in ["%Y-%m-%d"] {
        if let Ok(date) = NaiveDate::parse_from_str(s, spec) {
            if let Some(midnight) = date.and_hms_opt(0, 0, 0) {
                return Some((2, format_extracted(to_millis(midnight, utc), None, utc)));
            }
        }
    }
    None
}

/// 从日志行任意位置智能提取时间：支持 ISO8601、常见日期时间、syslog、Apache/Nginx、中文日期、纯时分秒与 Unix 时间戳。
pub fn extract_time_smart(line: &str, utc: bool) -> Option<ExtractedTime> {
    let mut best: Option<(u8, ExtractedTime)> = None;
    for m in SMART_TIME_RE.find_iter(line) {
        if let Some((prio, time)) = parse_candidate(m.as_str(), utc) {
            match &best {
                Some((bp, _)) if *bp >= prio => continue,
                _ => best = Some((prio, time)),
            }
            if prio == 3 {
                break;
            }
        }
    }
    best.map(|(_, t)| t)
}

/// 从日志行提取时间戳（毫秒）。
pub fn extract_timestamp(line: &str, cfg: &TimeConfig) -> Option<i64> {
    if let Some(re) = &cfg.extract_regex {
        let cap = re.captures(line)?;
        let text = cap.get(1).or_else(|| cap.get(0))?.as_str();
        return parse_time_bound(text, cfg.utc, cfg.format.as_deref()).ok();
    }
    if let Some(spec) = cfg.format.as_deref() {
        let head = &line[..line.len().min(64)];
        if let Ok(naive) = NaiveDateTime::parse_from_str(head, spec) {
            return Some(to_millis(naive, cfg.utc));
        }
    }
    extract_time_smart(line, cfg.utc).map(|t| t.ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_parsing() {
        assert_eq!(extract_level("2026-01-01 ERROR disk full"), Some(Level::Error));
        assert_eq!(extract_level("[WARN] retry"), Some(Level::Warn));
        assert_eq!(extract_level("info: started"), Some(Level::Info));
        assert_eq!(extract_level("CRITICAL failure"), Some(Level::Error));
        assert_eq!(extract_level("nothing here"), None);
    }

    #[test]
    fn level_parsing_structured_and_false_positives() {
        let cases = [
            ("2026-11-09T09:42:37.933387+08:00  INFO 温度增强", Some(Level::Info)),
            ("2026-11-09T09:42:37.971268+08:00  ERROR 注册被拒绝", Some(Level::Error)),
            ("[2026-11-09 13:22:59.452][8388/12896] WARN 更新", Some(Level::Warn)),
            ("[ERROR] disk full", Some(Level::Error)),
            ("<DEBUG> trace detail", Some(Level::Debug)),
            ("{\"level\":\"warning\",\"msg\":\"x\"}", Some(Level::Warn)),
            ("level=CRITICAL msg=bad", Some(Level::Error)),
            ("lvl: trace", Some(Level::Trace)),
            ("2026-12-23 10:00:00 [FATAL] crash", Some(Level::Error)),
            ("Dec 23 10:11:12 host app: NOTICE started", Some(Level::Info)),
            // 正文/路径中出现级别词不应误判
            ("C:\\LOG\\app.log 更新注册环境的产品信息", None),
            ("提示：这里记录了 ERROR 字样但本行无级别字段", None),
            ("[2026-11-09 13:22:59.452][8388/12896] 更新注册环境的产品信息", None),
            ("plain text without level", None),
        ];
        for (line, expected) in cases {
            assert_eq!(extract_level(line), expected, "line: {line}");
        }
        // UTF-8 多字节字符跨越 512 字节边界时不得 panic
        let mut s = "x".repeat(510);
        s.push_str("中文内容");
        s.push_str(" ERROR in message");
        assert_eq!(extract_level(&s), None);
    }

    #[test]
    fn time_bounds_and_extraction() {
        let cfg = TimeConfig {
            since: Some(parse_time_bound("2026-12-23 10:00:00", true, None).unwrap()),
            until: Some(parse_time_bound("2026-12-23 11:00:00", true, None).unwrap()),
            ..Default::default()
        };
        let line = "2026-12-23T10:30:00.123Z INFO ok";
        let ts = extract_timestamp(line, &cfg).unwrap();
        assert!(cfg.matches(Some(ts), false));
        assert_eq!(ts, parse_time_bound("2026-12-23 10:30:00.123", true, None).unwrap());
        assert!(!cfg.matches(
            extract_timestamp("2026-12-23T12:00:00Z INFO late", &cfg),
            false
        ));
        assert!(cfg.matches(None, true));
        assert!(!cfg.matches(None, false));
    }

    #[test]
    fn syslog_and_epoch() {
        let ts = extract_timestamp("Dec 23 10:11:12 host app: done", &TimeConfig::default());
        assert!(ts.is_some());
        assert_eq!(
            extract_timestamp("1700000000 ERROR fail", &TimeConfig::default()),
            Some(1_700_000_000_000)
        );
    }

    #[test]
    fn smart_time_extraction_formats() {
        let cases = [
            "2026-12-23T10:11:12.123Z INFO ok",
            "[2026/12/23 10:11:12] INFO ok",
            "Dec 23 10:11:12 host app: ok",
            "23/Dec/2026:10:11:12 +0000 GET /",
            "2026年12月23日 10:11:12 INFO ok",
            "INFO at 10:11:12.250 done",
            "1703326272 INFO ok",
        ];
        for c in cases {
            let t = extract_time_smart(c, true).unwrap_or_else(|| panic!("no time in `{c}`"));
            assert!(!t.display.is_empty(), "{c}");
            assert!(t.display.contains("10:11:12"), "unexpected display `{}` for `{c}`", t.display);
        }
        // 方括号日志前缀时间
        let bracket = "[2026-11-09 13:22:59.452][8388/12896] InitializeAuthorize Params: aFuncParams= ";
        let bt = extract_time_smart(bracket, false).unwrap_or_else(|| panic!("no time in `{bracket}`"));
        let iso = "2026-11-09T09:42:37.933387+08:00  INFO 温度增强";
        let it = extract_time_smart(iso, false).unwrap_or_else(|| panic!("no time in `{iso}`"));
        assert_eq!(it.display, "2026-11-09 09:42:37.933");
        assert_eq!(bt.display, "2026-11-09 13:22:59.452", "unexpected {}", bt.display);
        // 行中间出现时间也能提取
        let mid = extract_time_smart("user=alice ts=2026-12-23 10:11:12 status=ok", true).unwrap();
        assert_eq!(mid.display, "2026-12-23 10:11:12");
        assert!(!extract_time_smart("no time token here", true).is_some());
    }

    #[test]
    fn invalid_time_rejected() {
        assert!(parse_time_bound("not-a-time", true, None).is_err());
    }
}
