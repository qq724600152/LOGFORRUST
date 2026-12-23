use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "logwash",
    version,
    about = "高性能流式日志筛选与清洗工具（支持百万行级文件）",
    long_about = None,
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// 执行筛选与清洗
    Clean(Box<CleanArgs>),
    /// 管理可复用的清洗规则文件
    Rules(RulesArgs),
    /// 启动 Windows 原生 GUI 双栏查询（不依赖浏览器）
    Ui(UiArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// 原始文本行（未做清洗时逐字节保留）
    Raw,
    /// 每行一个 JSON 对象
    Jsonl,
    /// 流式输出 JSON 数组
    Json,
    /// 带表头的 CSV
    Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProgressMode {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DefaultAction {
    Keep,
    Drop,
}

#[derive(Debug, Args)]
pub struct CleanArgs {
    /// 输入日志文件路径（支持 .gz，'-' 表示标准输入）
    #[arg(short, long, value_name = "PATH")]
    pub input: PathBuf,

    /// 输出路径（支持 .gz，'-' 或省略表示标准输出）
    #[arg(short, long, value_name = "PATH", default_value = "-")]
    pub output: PathBuf,

    /// 输出格式：raw | jsonl | json | csv（默认按输出扩展名推断）
    #[arg(long, value_enum)]
    pub format: Option<OutputFormat>,

    /// 加载规则文件（可多次指定，按 priority 合并）
    #[arg(long = "rule-file", value_name = "PATH")]
    pub rule_files: Vec<PathBuf>,

    /// 加载已保存的命名规则（可多次指定）
    #[arg(long = "rule", value_name = "NAME")]
    pub rule_names: Vec<String>,

    /// 命名规则与规则文件所在目录
    #[arg(long, value_name = "DIR", env = "LOGWASH_RULES_DIR")]
    pub rules_dir: Option<PathBuf>,

    /// 仅保留指定日志级别（逗号分隔，可多次指定）
    #[arg(short, long, value_name = "LEVELS", value_delimiter = ',')]
    pub levels: Vec<String>,

    /// 起始时间（含）；支持 ISO8601 或 YYYY-MM-DD[ HH:MM:SS]
    #[arg(long, value_name = "TIME")]
    pub since: Option<String>,

    /// 结束时间（含）；格式同 --since
    #[arg(long, value_name = "TIME")]
    pub until: Option<String>,

    /// 自定义时间戳解析格式（chrono strftime，作用于整行前缀）
    #[arg(long, value_name = "SPEC")]
    pub time_format: Option<String>,

    /// 自定义时间戳提取正则（第一个捕获组为时间字符串）
    #[arg(long, value_name = "REGEX")]
    pub timestamp_regex: Option<String>,

    /// 将无时区的本地时间按 UTC 解释（默认按本地时区）
    #[arg(long)]
    pub utc: bool,

    /// 保留包含任一关键字的行（可多次指定）
    #[arg(short = 'k', long = "keyword", value_name = "WORD")]
    pub keywords_any: Vec<String>,

    /// 仅保留同时包含全部关键字的行（可多次指定）
    #[arg(long = "keyword-all", value_name = "WORD")]
    pub keywords_all: Vec<String>,

    /// 排除包含任一关键字的行（可多次指定）
    #[arg(short = 'K', long = "exclude-keyword", value_name = "WORD")]
    pub exclude_keywords: Vec<String>,

    /// 保留匹配任一正则的行（可多次指定）
    #[arg(short = 'e', long = "regex", value_name = "REGEX")]
    pub regex_include: Vec<String>,

    /// 排除匹配任一正则的行（可多次指定）
    #[arg(short = 'E', long = "exclude-regex", value_name = "REGEX")]
    pub regex_exclude: Vec<String>,

    /// 关键字匹配忽略大小写（正则请使用 (?i)）
    #[arg(short, long)]
    pub case_insensitive: bool,

    /// 未命中任何决策规则时的默认动作：keep | drop（默认沿用规则文件设置，未设置时为 keep）
    #[arg(long, value_enum)]
    pub default_action: Option<DefaultAction>,

    /// 启用时间过滤时保留无时间戳的行（默认丢弃）
    #[arg(long)]
    pub keep_untimestamped: bool,

    /// 命令行条件组成的规则优先级（数值越小越先执行）
    #[arg(long, default_value_t = 0)]
    pub cli_priority: i32,

    /// 命令行条件命中后不再评估后续规则
    #[arg(long)]
    pub cli_terminal: bool,

    /// 对输出行执行清洗变换，格式：trim | collapse_ws | mask:preset | replace:正则=>替换
    #[arg(long = "transform", value_name = "SPEC")]
    pub transforms: Vec<String>,

    /// 去除连续重复行（基于有界哈希窗口，按输出顺序执行）
    #[arg(long)]
    pub dedup: bool,

    /// 去重缓存最大行数（超出后按 FIFO 淘汰，控制内存）
    #[arg(long, default_value_t = 200_000)]
    pub dedup_max: usize,

    /// 丢弃空白行
    #[arg(long)]
    pub drop_empty: bool,

    /// 单行最大字节数，超限行计数丢弃（防止异常超长行撑爆内存）
    #[arg(long, default_value_t = 4 * 1024 * 1024)]
    pub max_line_bytes: usize,

    /// 工作线程数（默认 CPU 核数的一半，范围 1..=16）
    #[arg(short = 'j', long)]
    pub jobs: Option<usize>,

    /// 每批处理的行数
    #[arg(long, default_value_t = 2048)]
    pub batch_size: usize,

    /// 每批最大字节数
    #[arg(long, default_value_t = 1024 * 1024)]
    pub batch_bytes: usize,

    /// 有界管道容量（批次数）
    #[arg(long, default_value_t = 16)]
    pub channel_capacity: usize,

    /// 读取缓冲区大小（字节）
    #[arg(long, default_value_t = 256 * 1024)]
    pub read_buffer: usize,

    /// 进度条显示模式：auto | always | never
    #[arg(long, value_enum, default_value_t = ProgressMode::Auto)]
    pub progress: ProgressMode,

    /// 静默模式（不输出进度和摘要）
    #[arg(short, long)]
    pub quiet: bool,

    /// 将统计摘要写入 JSON 文件
    #[arg(long, value_name = "PATH")]
    pub stats: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct UiArgs {
    /// 预载入的总 LOG 文件路径；省略时在 GUI 窗口内选取或拖入
    #[arg(short, long, value_name = "PATH")]
    pub input: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    pub command: RulesCommand,
}

#[derive(Debug, Subcommand)]
pub enum RulesCommand {
    /// 在规则目录中生成带注释的示例规则
    Init {
        /// 规则名称
        #[arg(default_value = "example")]
        name: String,
        /// 规则目录
        #[arg(long, env = "LOGWASH_RULES_DIR")]
        rules_dir: Option<PathBuf>,
    },
    /// 校验并保存规则文件为命名规则
    Save {
        /// 保存后的规则名
        name: String,
        /// 源 TOML 规则文件
        #[arg(short, long)]
        file: PathBuf,
        /// 规则目录
        #[arg(long, env = "LOGWASH_RULES_DIR")]
        rules_dir: Option<PathBuf>,
    },
    /// 列出所有已保存的规则
    List {
        /// 规则目录
        #[arg(long, env = "LOGWASH_RULES_DIR")]
        rules_dir: Option<PathBuf>,
    },
    /// 显示命名规则内容
    Show {
        /// 规则名称
        name: String,
        /// 规则目录
        #[arg(long, env = "LOGWASH_RULES_DIR")]
        rules_dir: Option<PathBuf>,
    },
    /// 删除命名规则
    Delete {
        /// 规则名称
        name: String,
        /// 规则目录
        #[arg(long, env = "LOGWASH_RULES_DIR")]
        rules_dir: Option<PathBuf>,
    },
    /// 校验规则文件语法与正则表达式
    Validate {
        /// 待校验的 TOML 文件（省略时校验规则目录内全部规则）
        file: Option<PathBuf>,
        /// 规则目录
        #[arg(long, env = "LOGWASH_RULES_DIR")]
        rules_dir: Option<PathBuf>,
    },
    /// 打印当前使用的规则目录
    Path {
        /// 规则目录
        #[arg(long, env = "LOGWASH_RULES_DIR")]
        rules_dir: Option<PathBuf>,
    },
}
