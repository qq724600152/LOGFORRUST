# logwash

基于 Rust 的高性能流式日志筛选与清洗命令行工具，面向百万行级 LOG 文件设计。全管道有界内存、支持多条件组合与优先级、可保存复用清洗规则、多格式导出并保留原始日志完整性。

## 构建

要求 Rust >= 1.82。

```bash
cargo build --release
cargo test --release
cargo test --release --test integration million_lines_streaming -- --ignored --nocapture
```

## 快速开始

```bash
# 按时间范围 + 级别 + 关键字筛选，输出原始文本
logwash clean -i app.log -o filtered.log \
  --since "2026-12-23 10:00:00" --until "2026-12-23 11:00:00" \
  --levels ERROR,WARN --keyword "db" --exclude-keyword "healthcheck"

# 脱敏 + 去重 + 导出 JSONL
logwash clean -i app.log -o clean.jsonl \
  --transform mask:all --dedup --stats stats.json

# 使用已保存的规则
logwash rules init production
logwash rules save production --file ./my_rules.toml
logwash clean -i app.log -o clean.log --rule production

# 启动 Windows 原生 GUI 双栏查询（不启动 Web 服务、不打开浏览器）
logwash ui -i app.log

# 直接双击 logwash.exe（单文件版）：打开原生窗口，可输入路径、浏览或拖入 LOG 文件
logwash ui
```

## 核心能力

- **流式并行管道**：读取线程 -> 有界跨线程通道 -> 工作线程并行匹配/清洗 -> 按原始行序原子写出。内存占用与文件大小无关，仅由 `--channel-capacity`、`--batch-size`、`--dedup-max` 控制。
- **多条件组合**：时间范围（`--since` / `--until`，支持 ISO8601、日期时间、syslog、Unix 时间戳或 `--time-format` 自定义格式）、日志级别、任一关键字（`--keyword`）、全部关键字（`--keyword-all`）、排除关键字（`--exclude-keyword`）、包含/排除正则（`--regex` / `--exclude-regex`）、自定义时间戳提取正则（`--timestamp-regex`）、行号范围（规则文件内）。
- **优先级与执行语义**：规则按 `priority` 升序执行（数值越小越先），同优先级按声明顺序。`action = pass` 执行变换后继续；`keep` / `drop` 立即决策；`terminal = true` 在 `pass` 后停止并应用 `default_action`。命令行条件作为优先级 `--cli-priority`（默认 0）的闸门规则参与合并。
- **清洗变换**：`trim`、`collapse_ws`、`mask:<preset>`（`email` / `phone` / `ipv4` / `token` / `idcard` / `uuid` / `all`）、`replace:<正则>=><替换>`（捕获组用 `${1}` 形式），另有 `--dedup`（有界 128 位哈希 FIFO 窗口）与 `--drop-empty`。
- **规则复用**：`logwash rules init|save|list|show|delete|validate|path`，规则以 TOML 存于 `%APPDATA%\logwash\rules`（Windows）或 `$XDG_CONFIG_HOME/logwash/rules`（Unix），可通过 `--rules-dir` 或 `LOGWASH_RULES_DIR` 覆盖。`--rule-file` 支持直接加载任意规则文件并可多次指定。
- **输出格式**：`raw`（未变换时逐字节保留原始行与 CRLF）、`jsonl`、`json`（流式数组）、`csv`，支持 `.gz` 输入与输出，目标文件写入临时文件成功后原子替换；`--stats` 输出 JSON 统计摘要。
- **进度与稳定性**：`--progress auto|always|never` 显示实时行数/吞吐，`--quiet` 静默；单行超过 `--max-line-bytes`（默认 4 MiB）计数丢弃，防止异常行放大内存；正则由 `regex` 引擎编译一次并在线程间共享，避免灾难性回溯。

## 规则文件示例

```toml
name = "production-clean"
default_action = "keep"        # keep | drop
case_insensitive = false       # 关键字 ASCII 大小写不敏感
keep_untimestamped = false     # 时间过滤时是否保留无时间戳的行

[[rules]]
id = "drop-healthcheck"
priority = 10
action = "drop"                # pass | keep | drop
[rules.match]
mode = "all"                   # all | any
keywords = ["/health", "heartbeat"]
exclude_keywords = ["important"]

[[rules]]
id = "mask-sensitive"
priority = 20
action = "pass"
[rules.match]
mode = "any"
levels = ["ERROR", "WARN"]
regex = ["token=", "password="]
since = "2026-01-01 00:00:00"
until = "2026-12-31 23:59:59"
min_line = 1

[[rules.transforms]]
kind = "mask"
preset = "all"

[[rules.transforms]]
kind = "replace"
pattern = "order=(\\d+)"
replacement = "order=${1}_OK"
```

`[rules.match]` 中还可设置 `negate = true` 对整体匹配取反；`exclude_keywords` / `exclude_regex` 命中会排除该规则的候选行（优先级高于正向条件）。`logwash rules init <name>` 会生成一份带注释的完整示例。

## Windows 原生 GUI 双栏查询（`logwash ui` / 单文件 EXE）

`logwash.exe` 为**单个可执行文件**，纯 Win32 原生 GUI，不启动 HTTP 服务、不打开任何浏览器，仅依赖 Win10/11 自带系统 DLL（kernel32 / user32 / gdi32 / comdlg32 / shell32 / Universal CRT）。

- **文件选取**：双击 EXE 打开窗口，可在顶部输入框直接输入路径、点「浏览…」选择，或把 LOG 文件直接拖入窗口；顶部显示文件名、大小与总行数。
- **两栏完全独立**：「一次查询」与「二次查询」各自设置关键词（任一/全部）、级别、起止时间、包含/排除正则、忽略大小写/UTC/保留无时间行，互不传递条件与结果，均从同一份总 LOG 第一行完整扫描。
- **数据完整真实可靠**：**无返回行数上限、无「加载更多」、无抽样、无人为内存上限、无提前终止**；命中行实时流式写入系统临时结果文件，内存仅保留 8 字节/行的偏移索引，`SysListView32` 虚拟列表按需读取显示，复制与 TXT/CSV 导出顺序流式读盘，同一份完整数据与总 LOG 一致。
- **智能时间显示**：自动从日志行任意位置提取 ISO8601、常见日期时间、syslog、Apache/Nginx、中文日期、纯时分秒与 Unix 时间戳，规范化显示在「时间」列；确无时间标记的日志行显示「—」。
- **不卡死、可取消**：扫描在后台线程进行，经 mpsc 事件 + `WM_TIMER` 非阻塞喂给 GUI；虚拟列表只渲染可见行，数十万命中也不卡界面；「停止」立即通知扫描线程中止，新查询自动取消该栏旧查询；中间分隔条可拖动调整宽度。
- **自由复制与导出**：「复制选中」「复制全部」写入系统剪贴板（完整原始行），另可导出 TXT / CSV。

```bash
logwash ui            # 打开原生 GUI，在窗口内选取或拖入 LOG 文件
logwash ui -i app.log # 打开原生 GUI 并预载入 app.log
```

## 常用参数

| 参数 | 说明 |
| --- | --- |
| `-i, --input` | 输入路径，`-` 表示 stdin，`.gz` 自动解压 |
| `-o, --output` | 输出路径，默认 `-`（stdout），`.gz` 自动压缩 |
| `--format` | `raw` / `jsonl` / `json` / `csv`，默认按扩展名推断 |
| `--rule-file` / `--rule` | 规则文件路径 / 已保存规则名，均可多次指定 |
| `--cli-priority` / `--cli-terminal` | 命令行筛选条件的优先级 / 命中后终止后续规则 |
| `-j, --jobs` | 工作线程数，默认 CPU 核数的一半（1..=16） |
| `--batch-size` / `--batch-bytes` | 每批行数 / 字节数上限（默认 2048 / 1 MiB） |
| `--channel-capacity` | 有界通道批次数（默认 16） |
| `--dedup-max` | 去重哈希窗口上限（默认 200000） |
| `--max-line-bytes` | 单行最大字节数（默认 4 MiB） |
| `--stats` | 将处理统计写入 JSON 文件 |

## 性能参考

发布版在 300 万行（258.5 MiB）日志上启用级别筛选、脱敏与去重，耗时约 2.17 s（约 138 万行/s，119 MiB/s），峰值工作集约 23.4 MiB；100 万行测试约 0.35 s。
