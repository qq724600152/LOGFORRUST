//! 命名清洗规则的持久化管理（TOML 文件目录）。

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

use crate::rule::{parse_rule_file, RuleFile};

pub const EXAMPLE_RULE: &str = r#"# logwash 清洗规则示例
# 优先级数值越小越先执行；同优先级按文件中的出现顺序执行。
# action: pass（继续评估）| keep（立即保留）| drop（立即丢弃）
# match.mode: all（所有非空条件都满足）| any（任一条件满足）

name = "example"
description = "丢弃健康检查与 DEBUG 噪声，脱敏敏感字段"
default_action = "keep"
case_insensitive = false
keep_untimestamped = false

[[rules]]
id = "drop-healthcheck"
priority = 10
enabled = true
terminal = false
action = "drop"
description = "丢弃健康检查心跳行"

[rules.match]
mode = "all"
keywords = ["/health", "heartbeat"]

[[rules]]
id = "drop-debug"
priority = 20
enabled = true
action = "drop"

[rules.match]
mode = "all"
levels = ["DEBUG", "TRACE"]

[[rules]]
id = "mask-sensitive"
priority = 30
enabled = true
action = "pass"

[rules.match]
mode = "any"
regex = ["token=", "password="]

[[rules.transforms]]
kind = "mask"
preset = "all"

[[rules.transforms]]
kind = "collapse_ws"
"#;

pub fn rules_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    if let Ok(dir) = std::env::var("LOGWASH_RULES_DIR") {
        if !dir.trim().is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    #[cfg(windows)]
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    #[cfg(not(windows))]
    let base = std::env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .ok()
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| {
            std::env::var("HOME")
                .map(|h| PathBuf::from(h).join(".config"))
                .unwrap_or_else(|_| PathBuf::from("."))
        });
    Ok(base.join("logwash").join("rules"))
}

fn safe_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!("规则名只能包含字母、数字、下划线和连字符（1-64 字符）：`{name}`");
    }
    Ok(name.to_string())
}

fn rule_path(name: &str, dir: Option<&Path>) -> Result<PathBuf> {
    Ok(rules_dir(dir)?.join(format!("{}.toml", safe_name(name)?)))
}

fn ensure_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("创建规则目录 `{}` 失败", dir.display()))
}

pub fn init_example(name: &str, dir: Option<&Path>) -> Result<PathBuf> {
    let path = rule_path(name, dir)?;
    ensure_dir(path.parent().expect("rules path has parent"))?;
    if path.exists() {
        bail!("规则 `{}` 已存在：{}", name, path.display());
    }
    fs::write(&path, EXAMPLE_RULE)
        .with_context(|| format!("写入示例规则 `{}` 失败", path.display()))?;
    // 顺带校验示例内容本身合法
    parse_rule_file(EXAMPLE_RULE, &path.display().to_string())?;
    Ok(path)
}

pub fn save_rule(name: &str, source: &Path, dir: Option<&Path>) -> Result<PathBuf> {
    let content = fs::read_to_string(source)
        .with_context(|| format!("读取规则文件 `{}` 失败", source.display()))?;
    parse_rule_file(&content, &source.display().to_string())?;
    let dest = rule_path(name, dir)?;
    ensure_dir(dest.parent().expect("rules path has parent"))?;
    fs::write(&dest, content).with_context(|| format!("写入规则 `{}` 失败", dest.display()))?;
    Ok(dest)
}

pub fn load_named(name: &str, dir: Option<&Path>) -> Result<RuleFile> {
    let path = rule_path(name, dir)?;
    let content = fs::read_to_string(&path)
        .with_context(|| format!("读取规则 `{}` 失败（路径：{}）", name, path.display()))?;
    parse_rule_file(&content, &path.display().to_string())
}

pub fn load_all_named(names: &[String], dir: Option<&Path>) -> Result<Vec<RuleFile>> {
    names
        .iter()
        .map(|n| load_named(n, dir))
        .collect()
}

pub fn list_rules(dir: Option<&Path>) -> Result<Vec<(String, PathBuf)>> {
    let dir = rules_dir(dir)?;
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(&dir).with_context(|| format!("读取规则目录 `{}` 失败", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                entries.push((stem.to_string(), path));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

pub fn show_rule(name: &str, dir: Option<&Path>) -> Result<String> {
    let path = rule_path(name, dir)?;
    fs::read_to_string(&path).with_context(|| format!("读取规则 `{}` 失败", name))
}

pub fn delete_rule(name: &str, dir: Option<&Path>) -> Result<()> {
    let path = rule_path(name, dir)?;
    if !path.exists() {
        return Err(anyhow!("规则 `{}` 不存在：{}", name, path.display()));
    }
    fs::remove_file(&path).with_context(|| format!("删除规则 `{}` 失败", path.display()))
}

pub fn validate_files(files: &[PathBuf], dir: Option<&Path>) -> Result<usize> {
    let targets = if files.is_empty() {
        list_rules(dir)?
            .into_iter()
            .map(|(_, p)| p)
            .collect::<Vec<_>>()
    } else {
        files.to_vec()
    };
    if targets.is_empty() {
        bail!("没有可校验的规则文件");
    }
    for path in &targets {
        let content = fs::read_to_string(path)
            .with_context(|| format!("读取规则文件 `{}` 失败", path.display()))?;
        let parsed = parse_rule_file(&content, &path.display().to_string())?;
        println!(
            "OK  {} ({} 条规则)",
            path.display(),
            parsed.rules.len()
        );
    }
    Ok(targets.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_save_list_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let p = init_example("demo", Some(dir)).unwrap();
        assert!(p.exists());
        assert_eq!(list_rules(Some(dir)).unwrap().len(), 1);
        let loaded = load_named("demo", Some(dir)).unwrap();
        assert_eq!(loaded.rules.len(), 3);
        save_rule("copy", &p, Some(dir)).unwrap();
        assert_eq!(list_rules(Some(dir)).unwrap().len(), 2);
        delete_rule("demo", Some(dir)).unwrap();
        assert_eq!(list_rules(Some(dir)).unwrap().len(), 1);
        assert!(safe_name("../evil").is_err());
    }
}
