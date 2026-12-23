//! 清洗变换：空白规整、正则替换、敏感信息脱敏。

use anyhow::{anyhow, Result};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskPreset {
    /// 邮箱地址
    Email,
    /// 中国大陆手机号
    Phone,
    /// IPv4 地址
    Ipv4,
    /// 常见 token / password / api_key 键值对
    Token,
    /// 18 位身份证号
    IdCard,
    /// UUID
    Uuid,
    /// 以上全部
    All,
}

impl MaskPreset {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "email" => Ok(Self::Email),
            "phone" => Ok(Self::Phone),
            "ipv4" | "ip" => Ok(Self::Ipv4),
            "token" | "secret" => Ok(Self::Token),
            "idcard" | "id_card" => Ok(Self::IdCard),
            "uuid" => Ok(Self::Uuid),
            "all" => Ok(Self::All),
            other => Err(anyhow!("未知脱敏预设 `{other}`，可选：email, phone, ipv4, token, idcard, uuid, all")),
        }
    }

    fn patterns(self) -> Vec<(&'static str, &'static str)> {
        let email = (
            r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",
            "[REDACTED_EMAIL]",
        );
        let phone = (r"\b1[3-9]\d{9}\b", "[REDACTED_PHONE]");
        let ipv4 = (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED_IP]");
        let token = (
            r"(?i)\b(token|password|passwd|secret|api[_-]?key|access[_-]?key)\s*[:=]\s*[^\s,;}\]]+",
            "$1=[REDACTED]",
        );
        let idcard = (r"\b\d{17}[\dXx]\b", "[REDACTED_IDCARD]");
        let uuid = (
            r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            "[REDACTED_UUID]",
        );
        match self {
            Self::Email => vec![email],
            Self::Phone => vec![phone],
            Self::Ipv4 => vec![ipv4],
            Self::Token => vec![token],
            Self::IdCard => vec![idcard],
            Self::Uuid => vec![uuid],
            Self::All => vec![token, email, idcard, phone, uuid, ipv4],
        }
    }
}

/// 规则文件中声明的清洗变换。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Transform {
    /// 去除首尾空白
    Trim,
    /// 将连续空白压缩为单个空格
    CollapseWs,
    /// 正则替换（replacement 支持 $1 等捕获组引用）
    Replace { pattern: String, replacement: String },
    /// 内置脱敏预设
    Mask { preset: MaskPreset },
}

/// 预编译后的变换，供工作线程共享。
#[derive(Debug, Clone)]
pub enum CompiledTransform {
    Trim,
    CollapseWs,
    Replace {
        re: Regex,
        replacement: String,
    },
    Mask(Vec<(Regex, &'static str)>),
}

impl CompiledTransform {
    pub fn compile(spec: &Transform) -> Result<Self> {
        match spec {
            Transform::Trim => Ok(Self::Trim),
            Transform::CollapseWs => Ok(Self::CollapseWs),
            Transform::Replace {
                pattern,
                replacement,
            } => Ok(Self::Replace {
                re: Regex::new(pattern)
                    .map_err(|e| anyhow!("替换正则 `{pattern}` 无效：{e}"))?,
                replacement: replacement.clone(),
            }),
            Transform::Mask { preset } => Ok(Self::Mask(
                preset
                    .patterns()
                    .into_iter()
                    .map(|(pat, rep)| {
                        (
                            Regex::new(pat).expect("built-in mask regex is valid"),
                            rep,
                        )
                    })
                    .collect(),
            )),
        }
    }

    pub fn apply(&self, line: &mut String) {
        match self {
            Self::Trim => {
                let s = line.as_str();
                let lead = s.len() - s.trim_start().len();
                let trail = s.len() - s.trim_end().len();
                if lead > 0 || trail > 0 {
                    if lead > 0 {
                        line.drain(..lead);
                    }
                    let target = line.len() - trail;
                    line.truncate(target);
                }
            }
            Self::CollapseWs => {
                let mut out = String::with_capacity(line.len());
                let mut prev_space = false;
                for ch in line.chars() {
                    if ch.is_whitespace() {
                        if !prev_space {
                            out.push(' ');
                        }
                        prev_space = true;
                    } else {
                        out.push(ch);
                        prev_space = false;
                    }
                }
                *line = out;
            }
            Self::Replace { re, replacement } => {
                *line = re.replace_all(line, replacement.as_str()).into_owned();
            }
            Self::Mask(patterns) => {
                for (re, rep) in patterns {
                    *line = re.replace_all(line, *rep).into_owned();
                }
            }
        }
    }
}

/// 解析命令行 `--transform` 参数：
/// `trim` | `collapse_ws` | `mask:<preset>` | `replace:<regex>=><replacement>`
pub fn parse_transform_spec(spec: &str) -> Result<Transform> {
    let s = spec.trim();
    match s.split_once(':') {
        None => match s {
            "trim" => Ok(Transform::Trim),
            "collapse_ws" | "collapse-ws" => Ok(Transform::CollapseWs),
            _ => Err(anyhow!("无效的变换 `{s}`；支持 trim、collapse_ws、mask:<preset>、replace:<正则>=><替换>")),
        },
        Some(("mask", preset)) => Ok(Transform::Mask {
            preset: MaskPreset::parse(preset)?,
        }),
        Some(("replace", body)) => {
            let (pat, rep) = body
                .split_once("=>")
                .ok_or_else(|| anyhow!("replace 变换需使用 `replace:<正则>=><替换>` 格式：{spec}"))?;
            RegexBuilder::new(pat)
                .build()
                .map_err(|e| anyhow!("替换正则 `{pat}` 无效：{e}"))?;
            Ok(Transform::Replace {
                pattern: pat.to_string(),
                replacement: rep.to_string(),
            })
        }
        Some((kind, _)) => Err(anyhow!("未知变换类型 `{kind}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transforms_work() {
        let mut s = "  INFO   user=a@b.com token=abc123  ".to_string();
        CompiledTransform::Trim.apply(&mut s);
        assert_eq!(s, "INFO   user=a@b.com token=abc123");
        CompiledTransform::CollapseWs.apply(&mut s);
        assert_eq!(s, "INFO user=a@b.com token=abc123");
        CompiledTransform::compile(&Transform::Mask {
            preset: MaskPreset::All,
        })
        .unwrap()
        .apply(&mut s);
        assert_eq!(s, "INFO user=[REDACTED_EMAIL] token=[REDACTED]");
    }

    #[test]
    fn replace_with_capture() {
        let t = parse_transform_spec("replace:user=(\\w+)=>user=${1}_ok").unwrap();
        let mut s = "INFO user=alice".to_string();
        CompiledTransform::compile(&t).unwrap().apply(&mut s);
        assert_eq!(s, "INFO user=alice_ok");
    }
}
