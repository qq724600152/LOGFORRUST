use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use regex::Regex;

use logwash::clean::parse_transform_spec;
use logwash::cli::{Cli, CleanArgs, Command, DefaultAction, RulesArgs, RulesCommand, UiArgs};
use logwash::output::{infer_format, OutputWriter};
use logwash::parse::{parse_time_bound, TimeConfig};
use logwash::pipeline::PipelineConfig;
use logwash::progress::{Progress, Stats};
use logwash::rule::{
    merge_rule_files, parse_rule_file, CompiledRuleset, CompileOptions, MatchMode, MatchSpec,
    PolicyAction, Rule, RuleAction, RuleFile,
};
use logwash::rules_store;

fn main() {
    // 单文件 EXE 双击启动（无参数）：直接打开 Windows 原生双栏 GUI
    #[cfg(windows)]
    if std::env::args_os().len() == 1 {
        if let Err(err) = logwash::desktop::run_gui(None) {
            eprintln!("错误：{err:#}");
            std::process::exit(1);
        }
        return;
    }
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Clean(args) => run_clean(*args),
        Command::Rules(args) => run_rules(args),
        Command::Ui(args) => run_ui(args),
    };
    if let Err(err) = result {
        eprintln!("错误：{err:#}");
        std::process::exit(1);
    }
}

fn build_time_config(args: &CleanArgs) -> Result<TimeConfig> {
    let since = args
        .since
        .as_deref()
        .map(|s| parse_time_bound(s, args.utc, args.time_format.as_deref()))
        .transpose()?;
    let until = args
        .until
        .as_deref()
        .map(|s| parse_time_bound(s, args.utc, args.time_format.as_deref()))
        .transpose()?;
    if let (Some(s), Some(u)) = (since, until) {
        if s > u {
            anyhow::bail!("--since 不能晚于 --until");
        }
    }
    let extract_regex = args
        .timestamp_regex
        .as_deref()
        .map(|pat| Regex::new(pat).map_err(|e| anyhow::anyhow!("时间戳正则 `{pat}` 无效：{e}")))
        .transpose()?;
    Ok(TimeConfig {
        since,
        until,
        utc: args.utc,
        format: args.time_format.clone(),
        extract_regex,
    })
}

fn load_rule_files(args: &CleanArgs) -> Result<Vec<RuleFile>> {
    let mut files = Vec::new();
    for path in &args.rule_files {
        let content = fs::read_to_string(path)
            .with_context(|| format!("读取规则文件 `{}` 失败", path.display()))?;
        files.push(parse_rule_file(&content, &path.display().to_string())?);
    }
    for name in &args.rule_names {
        files.push(rules_store::load_named(name, args.rules_dir.as_deref())?);
    }
    Ok(files)
}

fn build_cli_rules(args: &CleanArgs) -> Result<Vec<Rule>> {
    let mut rules = Vec::new();
    let has_filter = !args.levels.is_empty()
        || !args.keywords_any.is_empty()
        || !args.keywords_all.is_empty()
        || !args.exclude_keywords.is_empty()
        || !args.regex_include.is_empty()
        || !args.regex_exclude.is_empty();

    if has_filter {
        let condition = MatchSpec {
            mode: MatchMode::All,
            negate: true, // 不满足命令行筛选条件的行命中 drop
            levels: args.levels.clone(),
            keywords: args.keywords_any.clone(),
            keywords_all: args.keywords_all.clone(),
            exclude_keywords: args.exclude_keywords.clone(),
            regex: args.regex_include.clone(),
            exclude_regex: args.regex_exclude.clone(),
            ..Default::default()
        };
        rules.push(Rule {
            id: "cli-filter".into(),
            description: "命令行筛选条件".into(),
            priority: args.cli_priority,
            enabled: true,
            terminal: false,
            action: RuleAction::Drop,
            condition,
            transforms: Vec::new(),
        });
        if args.cli_terminal {
            rules.push(Rule {
                id: "cli-terminal".into(),
                priority: args.cli_priority + 1,
                enabled: true,
                terminal: true,
                action: RuleAction::Keep,
                ..Default::default()
            });
        }
    }

    if !args.transforms.is_empty() {
        let transforms = args
            .transforms
            .iter()
            .map(|s| parse_transform_spec(s))
            .collect::<Result<Vec<_>>>()?;
        rules.push(Rule {
            id: "cli-transform".into(),
            description: "命令行清洗变换".into(),
            priority: args.cli_priority + if args.cli_terminal { 2 } else { 1 },
            enabled: true,
            terminal: false,
            action: RuleAction::Pass,
            condition: MatchSpec::default(),
            transforms,
        });
    }
    Ok(rules)
}

fn run_clean(args: CleanArgs) -> Result<()> {
    let time = build_time_config(&args)?;
    let files = load_rule_files(&args)?;
    let merged = merge_rule_files(files);
    let cli_rules = build_cli_rules(&args)?;
    let case_insensitive = merged.case_insensitive || args.case_insensitive;
    let keep_untimestamped = merged.keep_untimestamped || args.keep_untimestamped;
    let default_action = match args.default_action {
        Some(DefaultAction::Keep) => PolicyAction::Keep,
        Some(DefaultAction::Drop) => PolicyAction::Drop,
        None => merged.default_action,
    };
    let format = infer_format(&args.output, args.format);
    let ruleset = Arc::new(CompiledRuleset::compile(
        &[merged],
        CompileOptions {
            time,
            case_insensitive,
            keep_untimestamped,
            drop_empty: args.drop_empty,
            extra_rules: cli_rules,
            default_action,
            force_timestamp: format != logwash::cli::OutputFormat::Raw,
        },
    )?);
    let rule_ids: Vec<String> = ruleset.rules.iter().map(|r| r.id.clone()).collect();
    let writer = OutputWriter::create(&args.output, format)?;
    let cfg = PipelineConfig {
        jobs: args.jobs.unwrap_or_else(PipelineConfig::default_jobs),
        batch_size: args.batch_size.max(1),
        batch_bytes: args.batch_bytes.max(1),
        channel_capacity: args.channel_capacity.max(1),
        read_buffer: args.read_buffer.max(1024),
        max_line_bytes: args.max_line_bytes.max(1),
        dedup: args.dedup,
        dedup_max: args.dedup_max,
    };
    let stats = Arc::new(Stats::new(ruleset.rules.len()));
    let progress = Progress::new(args.progress, args.quiet);

    logwash::pipeline::run(
        &args.input,
        writer,
        ruleset,
        cfg,
        Arc::clone(&stats),
        progress,
        &rule_ids,
    )?;

    if let Some(stats_path) = &args.stats {
        let snapshot = stats.snapshot(&rule_ids);
        let content = serde_json::to_string_pretty(&snapshot)?;
        fs::write(stats_path, content)
            .with_context(|| format!("写入统计文件 `{}` 失败", stats_path.display()))?;
    }
    Ok(())
}

fn run_ui(args: UiArgs) -> Result<()> {
    // 纯 Windows 原生 GUI，不启动 Web 服务、不打开浏览器
    #[cfg(windows)]
    {
        logwash::desktop::run_gui(args.input)
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        anyhow::bail!("原生 GUI 仅在 Windows 可用；命令行筛选请使用 `logwash clean`")
    }
}

fn run_rules(args: RulesArgs) -> Result<()> {
    match args.command {
        RulesCommand::Init { name, rules_dir } => {
            let path = rules_store::init_example(&name, rules_dir.as_deref())?;
            println!("已生成示例规则：{}", path.display());
        }
        RulesCommand::Save { name, file, rules_dir } => {
            let path = rules_store::save_rule(&name, &file, rules_dir.as_deref())?;
            println!("已保存规则 `{name}`：{}", path.display());
        }
        RulesCommand::List { rules_dir } => {
            let entries = rules_store::list_rules(rules_dir.as_deref())?;
            if entries.is_empty() {
                println!("（暂无已保存规则，可使用 `logwash rules init` 生成示例）");
            } else {
                for (name, path) in entries {
                    println!("{name}\t{}", path.display());
                }
            }
        }
        RulesCommand::Show { name, rules_dir } => {
            print!("{}", rules_store::show_rule(&name, rules_dir.as_deref())?);
        }
        RulesCommand::Delete { name, rules_dir } => {
            rules_store::delete_rule(&name, rules_dir.as_deref())?;
            println!("已删除规则 `{name}`");
        }
        RulesCommand::Validate { file, rules_dir } => {
            let files: Vec<PathBuf> = file.map(|p| vec![p]).unwrap_or_default();
            let count = rules_store::validate_files(&files, rules_dir.as_deref())?;
            println!("校验通过：{count} 个规则文件");
        }
        RulesCommand::Path { rules_dir } => {
            println!("{}", rules_store::rules_dir(rules_dir.as_deref())?.display());
        }
    }
    Ok(())
}
