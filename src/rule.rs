//! 清洗规则定义、编译与优先级求值。

use std::cmp::Ordering;

use anyhow::{anyhow, Context, Result};
use memchr::memmem::{Finder, FinderBuilder};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::clean::{CompiledTransform, Transform};
use crate::parse::{extract_level, extract_timestamp, parse_time_bound, Level, TimeConfig};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    /// 仅执行变换，继续评估后续规则
    #[default]
    Pass,
    /// 命中后立即保留该行
    Keep,
    /// 命中后立即丢弃该行
    Drop,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
    #[default]
    Keep,
    Drop,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchMode {
    /// 所有非空条件均满足
    #[default]
    All,
    /// 任一条件满足
    Any,
}

/// 规则文件顶层结构（TOML）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleFile {
    pub name: String,
    pub description: String,
    /// 未命中任何决策规则时的默认动作
    pub default_action: PolicyAction,
    /// 关键字匹配是否忽略 ASCII 大小写
    pub case_insensitive: bool,
    /// 启用时间过滤时是否保留无时间戳的行
    pub keep_untimestamped: bool,
    pub rules: Vec<Rule>,
}

/// 单条规则
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub id: String,
    pub description: String,
    /// 数值越小越先执行；相同优先级按文件出现顺序
    pub priority: i32,
    pub enabled: bool,
    /// action = pass 时命中后是否停止评估后续规则
    pub terminal: bool,
    pub action: RuleAction,
    #[serde(rename = "match")]
    pub condition: MatchSpec,
    pub transforms: Vec<Transform>,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            id: String::new(),
            description: String::new(),
            priority: 100,
            enabled: true,
            terminal: false,
            action: RuleAction::Pass,
            condition: MatchSpec::default(),
            transforms: Vec::new(),
        }
    }
}

/// 匹配条件
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MatchSpec {
    /// all（默认）| any
    pub mode: MatchMode,
    /// 对整体匹配结果取反
    pub negate: bool,
    /// 命中任一级别（ERROR/WARN/INFO/DEBUG/TRACE 及别名）
    pub levels: Vec<String>,
    /// 包含任一关键字（OR）
    pub keywords: Vec<String>,
    /// 同时包含全部关键字（AND）
    pub keywords_all: Vec<String>,
    /// 包含任一关键字则不匹配
    pub exclude_keywords: Vec<String>,
    /// 匹配任一正则（OR）
    pub regex: Vec<String>,
    /// 匹配任一正则则不匹配
    pub exclude_regex: Vec<String>,
    /// 行内时间戳下限（含），格式同命令行 --since
    pub since: Option<String>,
    /// 行内时间戳上限（含）
    pub until: Option<String>,
    /// 行号下限（含）
    #[serde(rename = "min_line")]
    pub min_line: Option<u64>,
    /// 行号上限（含）
    #[serde(rename = "max_line")]
    pub max_line: Option<u64>,
}

#[derive(Debug, Clone)]
struct CompiledKeyword {
    finder: Finder<'static>,
    lower_needed: bool,
}

impl CompiledKeyword {
    fn compile(raw: &str, case_insensitive: bool) -> Self {
        let needle = if case_insensitive {
            raw.as_bytes().to_ascii_lowercase()
        } else {
            raw.as_bytes().to_vec()
        };
        Self {
            finder: FinderBuilder::new().build_forward_owned(needle),
            lower_needed: case_insensitive,
        }
    }

    fn found(&self, haystack: &[u8], lower: &[u8]) -> bool {
        let bytes = if self.lower_needed { lower } else { haystack };
        self.finder.find(bytes).is_some()
    }
}

#[derive(Debug, Clone)]
pub struct CompiledCondition {
    mode: MatchMode,
    negate: bool,
    levels: Vec<Level>,
    keywords_any: Vec<CompiledKeyword>,
    keywords_all: Vec<CompiledKeyword>,
    exclude_keywords: Vec<CompiledKeyword>,
    regex_include: Vec<Regex>,
    regex_exclude: Vec<Regex>,
    since: Option<i64>,
    until: Option<i64>,
    min_line: Option<u64>,
    max_line: Option<u64>,
    clauses: usize,
}

impl CompiledCondition {
    pub fn compile(spec: &MatchSpec, case_insensitive: bool, time: &TimeConfig) -> Result<Self> {
        let utc = time.utc;
        let mut levels = Vec::new();
        for raw in &spec.levels {
            levels.push(
                Level::parse(raw)
                    .ok_or_else(|| anyhow!("规则中未知的日志级别 `{raw}`"))?,
            );
        }
        let mut regex_include = Vec::new();
        for pat in &spec.regex {
            regex_include.push(Regex::new(pat).map_err(|e| anyhow!("包含正则 `{pat}` 无效：{e}"))?);
        }
        let mut regex_exclude = Vec::new();
        for pat in &spec.exclude_regex {
            regex_exclude
                .push(Regex::new(pat).map_err(|e| anyhow!("排除正则 `{pat}` 无效：{e}"))?);
        }
        let since = spec
            .since
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| parse_time_bound(s, utc, time.format.as_deref()))
            .transpose()?;
        let until = spec
            .until
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| parse_time_bound(s, utc, time.format.as_deref()))
            .transpose()?;
        let mut clauses = 0;
        if !levels.is_empty() {
            clauses += 1;
        }
        if !spec.keywords.is_empty() {
            clauses += 1;
        }
        if !spec.keywords_all.is_empty() {
            clauses += 1;
        }
        if !regex_include.is_empty() {
            clauses += 1;
        }
        if since.is_some() || until.is_some() {
            clauses += 1;
        }
        if spec.min_line.is_some() || spec.max_line.is_some() {
            clauses += 1;
        }
        Ok(Self {
            mode: spec.mode,
            negate: spec.negate,
            levels,
            keywords_any: spec
                .keywords
                .iter()
                .map(|k| CompiledKeyword::compile(k, case_insensitive))
                .collect(),
            keywords_all: spec
                .keywords_all
                .iter()
                .map(|k| CompiledKeyword::compile(k, case_insensitive))
                .collect(),
            exclude_keywords: spec
                .exclude_keywords
                .iter()
                .map(|k| CompiledKeyword::compile(k, case_insensitive))
                .collect(),
            regex_include,
            regex_exclude,
            since,
            until,
            min_line: spec.min_line,
            max_line: spec.max_line,
            clauses,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.clauses == 0
            && self.exclude_keywords.is_empty()
            && self.regex_exclude.is_empty()
            && !self.negate
    }

    /// 返回是否命中。空条件视为命中所有行。
    pub fn matches(
        &self,
        line_no: u64,
        text: &str,
        level: Option<Level>,
        ts: Option<i64>,
        lower: &[u8],
    ) -> bool {
        let bytes = text.as_bytes();
        // 排除条件始终优先：命中排除项即视为正向不匹配
        if self
            .exclude_keywords
            .iter()
            .any(|k| k.found(bytes, lower))
            || self.regex_exclude.iter().any(|re| re.is_match(text))
        {
            return self.negate;
        }
        if self.clauses == 0 {
            return !self.negate;
        }
        let level_hit = || level.is_some_and(|l| self.levels.contains(&l));
        let kw_any_hit = || self.keywords_any.iter().any(|k| k.found(bytes, lower));
        let kw_all_hit = || self.keywords_all.iter().all(|k| k.found(bytes, lower));
        let regex_hit = || self.regex_include.iter().any(|re| re.is_match(text));
        let time_hit = || {
            ts.is_some_and(|t| {
                self.since.is_none_or(|s| t >= s) && self.until.is_none_or(|u| t <= u)
            })
        };
        let line_hit = || {
            self.min_line.is_none_or(|s| line_no >= s)
                && self.max_line.is_none_or(|u| line_no <= u)
        };

        let positive = match self.mode {
            MatchMode::All => !((!self.levels.is_empty() && !level_hit())
                || (!self.keywords_any.is_empty() && !kw_any_hit())
                || (!self.keywords_all.is_empty() && !kw_all_hit())
                || (!self.regex_include.is_empty() && !regex_hit())
                || ((self.since.is_some() || self.until.is_some()) && !time_hit())
                || ((self.min_line.is_some() || self.max_line.is_some()) && !line_hit())),
            MatchMode::Any => {
                (!self.levels.is_empty() && level_hit())
                    || (!self.keywords_any.is_empty() && kw_any_hit())
                    || (!self.keywords_all.is_empty() && kw_all_hit())
                    || (!self.regex_include.is_empty() && regex_hit())
                    || ((self.since.is_some() || self.until.is_some()) && time_hit())
                    || ((self.min_line.is_some() || self.max_line.is_some()) && line_hit())
            }
        };
        if self.negate { !positive } else { positive }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub id: String,
    pub priority: i32,
    pub terminal: bool,
    pub action: RuleAction,
    pub condition: CompiledCondition,
    pub transforms: Vec<CompiledTransform>,
}

#[derive(Debug, Clone)]
pub struct CompiledRuleset {
    pub rules: Vec<CompiledRule>,
    pub default_action: PolicyAction,
    pub time: TimeConfig,
    pub keep_untimestamped: bool,
    pub case_insensitive: bool,
    pub drop_empty: bool,
    pub needs_level: bool,
    pub needs_timestamp: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Keep,
    Drop,
}

pub struct EvalResult {
    pub decision: Decision,
    pub matched_rules: Vec<u32>,
    pub level: Option<Level>,
    pub timestamp: Option<i64>,
    pub transformed: bool,
}

/// 规则集编译选项。
pub struct CompileOptions {
    pub time: TimeConfig,
    pub case_insensitive: bool,
    pub keep_untimestamped: bool,
    pub drop_empty: bool,
    pub extra_rules: Vec<Rule>,
    pub default_action: PolicyAction,
    /// 输出为 JSON/CSV 时强制解析时间戳，保证结构化字段完整
    pub force_timestamp: bool,
}

impl CompiledRuleset {
    pub fn compile(files: &[RuleFile], opts: CompileOptions) -> Result<Self> {
        let mut raw_rules: Vec<Rule> = files.iter().flat_map(|f| f.rules.clone()).collect();
        raw_rules.extend(opts.extra_rules);
        raw_rules.retain(|r| r.enabled);
        // 稳定排序：优先级升序，同优先级保持声明顺序
        raw_rules.sort_by_key(|r| r.priority);

        let mut needs_level = false;
        let mut needs_timestamp = opts.time.is_active() || opts.force_timestamp;
        let mut rules = Vec::with_capacity(raw_rules.len());
        for r in raw_rules {
            let cond = CompiledCondition::compile(&r.condition, opts.case_insensitive, &opts.time)
                .with_context(|| format!("规则 `{}` 条件无效", r.id))?;
            if !cond.levels.is_empty() {
                needs_level = true;
            }
            if cond.since.is_some() || cond.until.is_some() {
                needs_timestamp = true;
            }
            let mut transforms = Vec::with_capacity(r.transforms.len());
            for t in &r.transforms {
                transforms.push(CompiledTransform::compile(t)?);
            }
            rules.push(CompiledRule {
                id: if r.id.is_empty() {
                    format!("rule-{}", rules.len() + 1)
                } else {
                    r.id
                },
                priority: r.priority,
                terminal: r.terminal,
                action: r.action,
                condition: cond,
                transforms,
            });
        }
        Ok(Self {
            rules,
            default_action: opts.default_action,
            time: opts.time,
            keep_untimestamped: opts.keep_untimestamped,
            case_insensitive: opts.case_insensitive,
            drop_empty: opts.drop_empty,
            needs_level,
            needs_timestamp,
        })
    }

    pub fn evaluate(&self, line_no: u64, raw: &str, text: &mut String) -> EvalResult {
        let level = if self.needs_level {
            extract_level(raw)
        } else {
            None
        };
        let timestamp = if self.needs_timestamp {
            extract_timestamp(raw, &self.time)
        } else {
            None
        };
        let mut matched_rules = Vec::new();
        let mut decision = Decision::Keep;
        let mut stopped = false;

        if self.time.is_active() && !self.time.matches(timestamp, self.keep_untimestamped) {
            decision = Decision::Drop;
            stopped = true;
        }

        let lower: Vec<u8> = if self.case_insensitive {
            raw.as_bytes().to_ascii_lowercase()
        } else {
            Vec::new()
        };
        let mut transformed = false;

        if !stopped {
            for (idx, rule) in self.rules.iter().enumerate() {
                if !rule.condition.matches(line_no, text, level, timestamp, &lower) {
                    continue;
                }
                matched_rules.push(idx as u32);
                for t in &rule.transforms {
                    t.apply(text);
                    transformed = true;
                }
                match rule.action {
                    RuleAction::Drop => {
                        decision = Decision::Drop;
                        stopped = true;
                    }
                    RuleAction::Keep => {
                        decision = Decision::Keep;
                        stopped = true;
                    }
                    RuleAction::Pass => {
                        if rule.terminal {
                            decision = match self.default_action {
                                PolicyAction::Keep => Decision::Keep,
                                PolicyAction::Drop => Decision::Drop,
                            };
                            stopped = true;
                        }
                    }
                }
                if stopped {
                    break;
                }
            }
            if !stopped {
                decision = match self.default_action {
                    PolicyAction::Keep => Decision::Keep,
                    PolicyAction::Drop => Decision::Drop,
                };
            }
        }

        if decision == Decision::Keep && (self.drop_empty && text.trim().is_empty()) {
            decision = Decision::Drop;
        }

        EvalResult {
            decision,
            matched_rules,
            level,
            timestamp,
            transformed,
        }
    }
}

/// 合并多个规则文件：按 priority 稳定排序后输出统一 RuleFile。
pub fn merge_rule_files(files: Vec<RuleFile>) -> RuleFile {
    let mut merged = RuleFile::default();
    for f in files {
        if !f.name.is_empty() {
            merged.name = f.name;
        }
        if !f.description.is_empty() {
            merged.description = f.description;
        }
        merged.case_insensitive |= f.case_insensitive;
        merged.keep_untimestamped |= f.keep_untimestamped;
        merged.rules.extend(f.rules);
    }
    merged.rules.sort_by(|a, b| match a.priority.cmp(&b.priority) {
        Ordering::Equal => Ordering::Equal,
        ord => ord,
    });
    merged
}

/// 解析 TOML 规则文本并做基本校验。
pub fn parse_rule_file(content: &str, source: &str) -> Result<RuleFile> {
    let file: RuleFile = toml::from_str(content)
        .with_context(|| format!("解析规则文件 `{source}` 失败"))?;
    // 立即编译校验所有正则与时间表达式
    let _ = CompiledRuleset::compile(
        std::slice::from_ref(&file),
        CompileOptions {
            time: TimeConfig::default(),
            case_insensitive: file.case_insensitive,
            keep_untimestamped: file.keep_untimestamped,
            drop_empty: false,
            extra_rules: Vec::new(),
            default_action: file.default_action,
            force_timestamp: false,
        },
    )
    .with_context(|| format!("规则文件 `{source}` 校验失败"))?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(rs: &CompiledRuleset, line_no: u64, input: &str) -> (Decision, String, Vec<u32>) {
        let mut text = input.to_string();
        let res = rs.evaluate(line_no, input, &mut text);
        (res.decision, text, res.matched_rules)
    }

    fn ruleset(toml_text: &str) -> CompiledRuleset {
        let file = parse_rule_file(toml_text, "test").unwrap();
        let default_action = file.default_action;
        let case_insensitive = file.case_insensitive;
        let keep_untimestamped = file.keep_untimestamped;
        CompiledRuleset::compile(
            &[file],
            CompileOptions {
                time: TimeConfig::default(),
                case_insensitive,
                keep_untimestamped,
                drop_empty: false,
                extra_rules: Vec::new(),
                default_action,
                force_timestamp: false,
            },
        )
        .unwrap()
    }

    #[test]
    fn priority_and_terminal() {
        let rs = ruleset(
            r#"
default_action = "keep"

[[rules]]
id = "low"
priority = 20
action = "drop"
[rules.match]
keywords = ["error"]

[[rules]]
id = "high"
priority = 1
action = "pass"
terminal = true
[rules.match]
keywords = ["error"]
[[rules.transforms]]
kind = "replace"
pattern = "error"
replacement = "ERR"
"#,
        );
        let (decision, text, hits) = eval(&rs, 1, "2026-01-01 error disk error");
        assert_eq!(decision, Decision::Keep);
        assert_eq!(hits, vec![0]);
        assert!(text.contains("ERR disk ERR"));
    }

    #[test]
    fn match_mode_all_and_any() {
        let rs = ruleset(
            r#"
default_action = "drop"

[[rules]]
id = "all"
priority = 1
action = "keep"
[rules.match]
mode = "all"
levels = ["ERROR"]
keywords_all = ["db", "timeout"]
"#,
        );
        assert_eq!(eval(&rs, 1, "ERROR db timeout").0, Decision::Keep);
        assert_eq!(eval(&rs, 2, "ERROR db ok").0, Decision::Drop);

        let rs_any = ruleset(
            r#"
default_action = "drop"
[[rules]]
id = "any"
priority = 1
action = "keep"
[rules.match]
mode = "any"
levels = ["ERROR"]
keywords = ["panic"]
"#,
        );
        assert_eq!(eval(&rs_any, 1, "INFO panic at boot").0, Decision::Keep);
    }

    #[test]
    fn exclude_and_negate() {
        let rs_exclude = ruleset(
            r#"
default_action = "keep"
[[rules]]
id = "drop-noise"
priority = 0
action = "drop"
[rules.match]
exclude_keywords = ["healthcheck"]
"#,
        );
        // exclude_keywords 排除规则候选行：含 healthcheck 的行不匹配 drop 规则，因此被保留
        assert_eq!(eval(&rs_exclude, 1, "INFO healthcheck ok").0, Decision::Keep);
        assert_eq!(eval(&rs_exclude, 2, "INFO real work").0, Decision::Drop);

        let rs_gate = ruleset(
            r#"
default_action = "keep"
[[rules]]
id = "gate"
priority = 0
action = "drop"
[rules.match]
negate = true
keywords = ["prod"]
"#,
        );
        assert_eq!(eval(&rs_gate, 1, "INFO prod ok").0, Decision::Keep);
        assert_eq!(eval(&rs_gate, 2, "INFO staging ok").0, Decision::Drop);
    }

    #[test]
    fn case_insensitive_keywords() {
        let rs = ruleset(
            r#"
case_insensitive = true
default_action = "drop"
[[rules]]
id = "k"
priority = 1
action = "keep"
[rules.match]
keywords = ["Timeout"]
"#,
        );
        assert_eq!(eval(&rs, 1, "INFO request TIMEOUT").0, Decision::Keep);
    }

    #[test]
    fn cli_gate_negated_positive_condition() {
        let file = RuleFile::default();
        let gate = Rule {
            id: "cli-filter".into(),
            priority: 0,
            enabled: true,
            action: RuleAction::Drop,
            condition: MatchSpec {
                mode: MatchMode::All,
                negate: true,
                levels: vec!["ERROR".into()],
                keywords: vec!["db".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let rs = CompiledRuleset::compile(
            &[file],
            CompileOptions {
                time: TimeConfig::default(),
                case_insensitive: false,
                keep_untimestamped: false,
                drop_empty: false,
                extra_rules: vec![gate],
                default_action: PolicyAction::Keep,
                force_timestamp: false,
            },
        )
        .unwrap();
        assert_eq!(eval(&rs, 1, "ERROR db down").0, Decision::Keep);
        assert_eq!(eval(&rs, 2, "INFO db down").0, Decision::Drop);
        assert_eq!(eval(&rs, 3, "ERROR cache down").0, Decision::Drop);
    }
}
