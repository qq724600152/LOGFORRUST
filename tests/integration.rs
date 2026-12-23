use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::Value;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_logwash")
}

fn run(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("failed to spawn logwash")
}

fn assert_ok(out: &Output) -> String {
    assert!(
        out.status.success(),
        "command failed: status={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn sample_input(dir: &Path) -> PathBuf {
    let path = dir.join("sample.log");
    let data = concat!(
        "2026-12-23T10:00:00Z INFO user=a@b.com token=secret1 healthcheck ok\r\n",
        "2026-12-23T10:10:00Z ERROR db timeout order=42\n",
        "2026-12-23T10:20:00Z DEBUG noisy internal detail\n",
        "2026-12-23T10:30:00Z WARN db timeout order=42\n",
        "2026-12-23T11:00:00Z ERROR disk full\n",
        "2026-12-23T12:00:00Z INFO outside window\n",
    );
    fs::write(&path, data).unwrap();
    path
}

#[test]
fn cli_filters_and_crlf_preservation() {
    let dir = tempfile::tempdir().unwrap();
    let input = sample_input(dir.path());
    let out = dir.path().join("out.log");
    let stats = dir.path().join("stats.json");
    let input_s = input.to_str().unwrap();
    let out_s = out.to_str().unwrap();

    let res = run(&[
        "clean",
        "-i", input_s,
        "-o", out_s,
        "--since", "2026-12-23 10:00:00",
        "--until", "2026-12-23 11:00:00",
        "--utc",
        "--levels", "ERROR,WARN",
        "--keyword", "db",
        "--exclude-keyword", "healthcheck",
        "--stats", stats.to_str().unwrap(),
        "--quiet",
        "--jobs", "2",
        "--batch-size", "2",
    ]);
    assert_ok(&res);
    let content = fs::read_to_string(&out).unwrap();
    assert_eq!(
        content,
        "2026-12-23T10:10:00Z ERROR db timeout order=42\n2026-12-23T10:30:00Z WARN db timeout order=42\n"
    );
    let s: Value = serde_json::from_str(&fs::read_to_string(&stats).unwrap()).unwrap();
    assert_eq!(s["total_lines"], 6);
    assert_eq!(s["kept_lines"], 2);
    assert_eq!(s["dropped_lines"], 4);
}

#[test]
fn cli_transforms_mask_replace_dedup_and_empty() {
    let dir = tempfile::tempdir().unwrap();
    let input = sample_input(dir.path());
    let out = dir.path().join("out.log");
    let res = run(&[
        "clean",
        "-i", input.to_str().unwrap(),
        "-o", out.to_str().unwrap(),
        "--transform", "mask:all",
        "--transform", r"replace:order=(\d+)=>order=${1}_OK",
        "--dedup",
        "--drop-empty",
        "--quiet",
    ]);
    assert_ok(&res);
    let content = fs::read_to_string(&out).unwrap();
    assert!(content.contains("[REDACTED_EMAIL]"), "{content}");
    assert!(content.contains("token=[REDACTED]"), "{content}");
    assert!(content.contains("order=42_OK"), "{content}");
    // 两条 db timeout order=42 内容不同（级别不同）→ 不去重；若加 trim 开头不变
    assert_eq!(content.lines().count(), 6);
}

#[test]
fn dedup_removes_identical_lines() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("dup.log");
    fs::write(&input, "same\nsame\ndiff\nsame\n").unwrap();
    let out = dir.path().join("out.log");
    assert_ok(&run(&[
        "clean",
        "-i", input.to_str().unwrap(),
        "-o", out.to_str().unwrap(),
        "--dedup",
        "--quiet",
        "--jobs", "3",
        "--batch-size", "1",
    ]));
    assert_eq!(fs::read_to_string(&out).unwrap(), "same\ndiff\n");
}

#[test]
fn jsonl_json_csv_and_raw_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let input = sample_input(dir.path());
    let inp = input.to_str().unwrap();

    let jsonl = dir.path().join("out.jsonl");
    assert_ok(&run(&[
        "clean", "-i", inp, "-o", jsonl.to_str().unwrap(),
        "--levels", "ERROR", "--quiet",
    ]));
    let lines: Vec<Value> = fs::read_to_string(&jsonl)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["level"], "ERROR");
    assert_eq!(
        lines[0]["raw"],
        "2026-12-23T10:10:00Z ERROR db timeout order=42"
    );
    assert_eq!(lines[0]["timestamp_ms"], 1_798_020_600_000i64);

    let json = dir.path().join("out.json");
    assert_ok(&run(&[
        "clean", "-i", inp, "-o", json.to_str().unwrap(),
        "--levels", "ERROR", "--quiet",
    ]));
    let arr: Vec<Value> = serde_json::from_str(&fs::read_to_string(&json).unwrap()).unwrap();
    assert_eq!(arr.len(), 2);

    let csv = dir.path().join("out.csv");
    assert_ok(&run(&[
        "clean", "-i", inp, "-o", csv.to_str().unwrap(),
        "--levels", "ERROR", "--quiet",
    ]));
    let csv_text = fs::read_to_string(&csv).unwrap();
    assert!(csv_text.starts_with("line,timestamp_ms,level,rules,raw,cleaned\n"));
    assert_eq!(csv_text.lines().count(), 3);

    // 原始格式：未变换时逐字节保留含 CRLF 的首行
    let raw = dir.path().join("out.log");
    assert_ok(&run(&[
        "clean", "-i", inp, "-o", raw.to_str().unwrap(),
        "--levels", "INFO", "--keyword", "healthcheck", "--quiet",
    ]));
    assert_eq!(
        fs::read(&raw).unwrap(),
        b"2026-12-23T10:00:00Z INFO user=a@b.com token=secret1 healthcheck ok\r\n"
    );
}

#[test]
fn rule_files_priority_and_reuse() {
    let dir = tempfile::tempdir().unwrap();
    let rules_dir = dir.path().join("rules");
    let rules_dir_s = rules_dir.to_str().unwrap();
    let input = sample_input(dir.path());
    let inp = input.to_str().unwrap();

    // init / list / validate
    assert_ok(&run(&["rules", "init", "demo", "--rules-dir", rules_dir_s]));
    assert_ok(&run(&["rules", "validate", "--rules-dir", rules_dir_s]));
    let list = assert_ok(&run(&["rules", "list", "--rules-dir", rules_dir_s]));
    assert!(list.contains("demo"));

    // 自定义规则：priority=1 的 keep 规则优先于 priority=10 的 drop 规则
    let custom = dir.path().join("custom.toml");
    fs::write(
        &custom,
        r#"
default_action = "keep"

[[rules]]
id = "drop-all"
priority = 10
action = "drop"
[rules.match]

[[rules]]
id = "keep-errors"
priority = 1
action = "keep"
terminal = true
[rules.match]
levels = ["ERROR"]
"#,
    )
    .unwrap();
    assert_ok(&run(&[
        "rules", "save", "prod", "--file", custom.to_str().unwrap(),
        "--rules-dir", rules_dir_s,
    ]));
    let show = assert_ok(&run(&["rules", "show", "prod", "--rules-dir", rules_dir_s]));
    assert!(show.contains("keep-errors"));

    let out = dir.path().join("out.log");
    assert_ok(&run(&[
        "clean", "-i", inp, "-o", out.to_str().unwrap(),
        "--rule", "prod", "--rule-file", custom.to_str().unwrap(),
        "--rules-dir", rules_dir_s, "--quiet",
    ]));
    let content = fs::read_to_string(&out).unwrap();
    assert_eq!(content.lines().count(), 2);
    assert!(content.contains("ERROR db timeout"));
    assert!(content.contains("ERROR disk full"));

    assert_ok(&run(&["rules", "delete", "prod", "--rules-dir", rules_dir_s]));
    let list = assert_ok(&run(&["rules", "list", "--rules-dir", rules_dir_s]));
    assert!(!list.contains("prod"));
}

#[test]
fn gzip_input_and_output_pipeline() {
    let dir = tempfile::tempdir().unwrap();
    let gz_in = dir.path().join("sample.log.gz");
    let mut enc = GzEncoder::new(fs::File::create(&gz_in).unwrap(), Compression::default());
    enc.write_all(b"ERROR alpha\nWARN beta\nINFO gamma\n").unwrap();
    enc.finish().unwrap();

    let gz_out = dir.path().join("out.jsonl.gz");
    assert_ok(&run(&[
        "clean", "-i", gz_in.to_str().unwrap(),
        "-o", gz_out.to_str().unwrap(),
        "--levels", "ERROR,WARN",
        "--quiet",
    ]));
    use std::io::Read;
    let mut dec = flate2::read::GzDecoder::new(fs::File::open(&gz_out).unwrap());
    let mut buf = String::new();
    dec.read_to_string(&mut buf).unwrap();
    let lines: Vec<Value> = buf.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["level"], "ERROR");
}

#[test]
fn regex_keywords_custom_timestamp_and_cli_priority() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("mixed.log");
    fs::write(
        &input,
        concat!(
            "[2026/12/23 10:00:00] ERROR db timeout user=alice\n",
            "[2026/12/23 10:05:00] ERROR db timeout user=alice\n",
            "[2026/12/23 10:06:00] ERROR db timeout user=bob\n",
            "[2026/12/23 10:10:00] INFO db healthy user=alice\n",
            "[2026/12/23 10:15:00] ERROR cache timeout user=alice\n",
        ),
    )
    .unwrap();
    let out = dir.path().join("out.log");
    assert_ok(&run(&[
        "clean",
        "-i", input.to_str().unwrap(),
        "-o", out.to_str().unwrap(),
        "--timestamp-regex", r"\[([^\]]+)\]",
        "--time-format", "%Y/%m/%d %H:%M:%S",
        "--since", "2026/12/23 10:01:00",
        "--until", "2026/12/23 10:12:00",
        "--utc",
        "--keyword-all", "db",
        "--keyword-all", "timeout",
        "--regex", "(?i)ERROR",
        "--exclude-regex", "bob",
        "--case-insensitive",
        "--quiet",
    ]));
    assert_eq!(
        fs::read_to_string(&out).unwrap(),
        "[2026/12/23 10:05:00] ERROR db timeout user=alice\n"
    );
}

#[test]
fn invalid_regex_and_time_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let input = sample_input(dir.path());
    let bad = run(&[
        "clean", "-i", input.to_str().unwrap(),
        "--regex", "[unclosed", "--quiet",
    ]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("无效"));

    let bad_time = run(&[
        "clean", "-i", input.to_str().unwrap(),
        "--since", "not-a-date", "--quiet",
    ]);
    assert!(!bad_time.status.success());
}

#[test]
fn robustness_malformed_inputs_and_errors() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();

    let no_panic = |out: &Output| {
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("panicked"), "unexpected panic: {err}");
    };

    // 1) 空文件 / 只有空行 / 混合换行 / 无尾部换行
    let empty = dir.path().join("empty.log");
    fs::write(&empty, b"").unwrap();
    let out = run(&["clean", "-i", empty.to_str().unwrap(), "--quiet"]);
    assert_ok(&out);
    no_panic(&out);
    assert!(out.stdout.is_empty());

    let mixed = dir.path().join("mixed.log");
    fs::write(&mixed, b"\r\n\n   \nline\rno-eol").unwrap();
    let out = run(&["clean", "-i", mixed.to_str().unwrap(), "--quiet"]);
    assert_ok(&out);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "\r\n\n   \nline\rno-eol");

    // 2) 超长行（>4MiB）与正常行共存，统计超长行且不崩溃
    let long = dir.path().join("long.log");
    {
        let mut f = fs::File::create(&long).unwrap();
        f.write_all(&vec![b'Z'; 4 * 1024 * 1024 + 32]).unwrap();
        f.write_all(b"\n2026-12-23 10:00:00 ERROR keep-me\n").unwrap();
    }
    let stats = dir.path().join("stats.json");
    let out = run(&[
        "clean", "-i", long.to_str().unwrap(), "--stats", stats.to_str().unwrap(), "--quiet",
    ]);
    assert_ok(&out);
    no_panic(&out);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "2026-12-23 10:00:00 ERROR keep-me\n");
    let s: Value = serde_json::from_str(&fs::read_to_string(&stats).unwrap()).unwrap();
    assert_eq!(s["overlong_lines"], 1);

    // 3) 二进制垃圾 / NUL / 非法 UTF-8 / GBK 中文，raw 模式逐字节保留
    let bin = dir.path().join("binary.log");
    let mut payload = vec![0xFF, 0xFE, 0x00, 0x80, b'A', b'\n'];
    payload.extend_from_slice(&[0xB8, 0xFC, 0xD0, 0xC2, b'\r', b'\n']);
    fs::write(&bin, &payload).unwrap();
    let bin_out = dir.path().join("binary.out");
    let out = run(&["clean", "-i", bin.to_str().unwrap(), "-o", bin_out.to_str().unwrap(), "--quiet"]);
    assert_ok(&out);
    no_panic(&out);
    let decoded = fs::read(&bin_out).unwrap();
    assert!(decoded.ends_with(b"\r\n"), "CRLF 应保留");
    assert!(decoded.windows(6).any(|w| w == "更新".as_bytes()), "GBK 中文应正确解码为 UTF-8");
    assert!(decoded.contains(&0) && decoded.windows(2).any(|w| w == b"A\n"), "NUL 与普通字符应完整保留");

    // 4) UTF-8 多字节字符跨越 512 字节边界 + 级别筛选（不得 panic）
    let boundary = dir.path().join("boundary.log");
    let mut data = "x".repeat(510);
    data.push_str("中文内容 ERROR 只在正文出现\n");
    data.push_str("2026-12-23 10:00:00 ERROR 真实错误行\n");
    fs::write(&boundary, data).unwrap();
    let out = run(&[
        "clean", "-i", boundary.to_str().unwrap(), "--levels", "ERROR", "--quiet",
    ]);
    assert_ok(&out);
    no_panic(&out);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "2026-12-23 10:00:00 ERROR 真实错误行\n");

    // 5) 各类非法参数/输入：必须干净报错退出，不 panic、不挂起
    let bad_cases: Vec<Vec<&str>> = vec![
        vec!["clean", "-i", "E:\\__no_such_file__\\missing.log", "--quiet"],
        vec!["clean", "-i", dir.path().to_str().unwrap(), "--quiet"],
        vec!["clean", "-i", mixed.to_str().unwrap(), "--regex", "[unclosed", "--quiet"],
        vec!["clean", "-i", mixed.to_str().unwrap(), "--since", "not-a-date", "--quiet"],
        vec!["clean", "-i", mixed.to_str().unwrap(), "--since", "2026-12-23 12:00:00", "--until", "2026-12-23 10:00:00", "--quiet"],
    ];
    for args in bad_cases {
        let out = run(&args);
        assert!(!out.status.success(), "expected failure for args: {args:?}");
        no_panic(&out);
    }
    // 边界数值参数不应 panic
    let out = run(&["clean", "-i", mixed.to_str().unwrap(), "--dedup-max", "0", "--batch-size", "1", "--quiet"]);
    assert_ok(&out);
    no_panic(&out);

    // 6) 关键字含正则元字符时必须按字面量匹配（不误当正则）
    let meta = dir.path().join("meta.log");
    fs::write(&meta, "a+b(c) literal\naaaabc other\n").unwrap();
    let out = run(&["clean", "-i", meta.to_str().unwrap(), "--keyword", "a+b(c)", "--quiet"]);
    assert_ok(&out);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "a+b(c) literal\n");

    // 7) 输出父目录不存在时自动创建 + 原子覆盖已有输出
    let nested = dir.path().join("sub/dir/out.log");
    let out = run(&["clean", "-i", mixed.to_str().unwrap(), "-o", nested.to_str().unwrap(), "--quiet"]);
    assert_ok(&out);
    let out = run(&["clean", "-i", mixed.to_str().unwrap(), "-o", nested.to_str().unwrap(), "--quiet"]);
    assert_ok(&out);
    assert_eq!(fs::read(&nested).unwrap(), b"\r\n\n   \nline\rno-eol");
}

#[test]
fn ui_help_describes_native_gui() {
    let text = assert_ok(&run(&["ui", "--help"]));
    assert!(text.contains("Windows 原生 GUI"));
}

/// 百万行级性能测试：使用 `cargo test --release -- --ignored --nocapture` 运行。
#[test]
#[ignore]
fn million_lines_streaming() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("million.log");
    let out = dir.path().join("out.log");
    let stats = dir.path().join("stats.json");
    let levels = ["INFO", "WARN", "ERROR", "DEBUG"];
    {
        let mut f = fs::File::create(&input).unwrap();
        let mut buf = String::with_capacity(1024 * 1024);
        for i in 0..1_000_000u64 {
            use std::fmt::Write;
            let _ = writeln!(
                buf,
                "2026-12-23T10:00:00Z {} worker={} user=u{}@example.com token=abc{} message={}",
                levels[(i % 4) as usize],
                i % 32,
                i % 1000,
                i,
                i
            );
            if buf.len() > 512 * 1024 {
                f.write_all(buf.as_bytes()).unwrap();
                buf.clear();
            }
        }
        f.write_all(buf.as_bytes()).unwrap();
    }
    let res = run(&[
        "clean",
        "-i", input.to_str().unwrap(),
        "-o", out.to_str().unwrap(),
        "--levels", "ERROR,WARN",
        "--transform", "mask:email",
        "--stats", stats.to_str().unwrap(),
        "--progress", "never",
        "--jobs", "4",
    ]);
    assert_ok(&res);
    let s: Value = serde_json::from_str(&fs::read_to_string(&stats).unwrap()).unwrap();
    assert_eq!(s["total_lines"], 1_000_000);
    assert_eq!(s["kept_lines"], 500_000);
    eprintln!("million_lines stats: {s}");
}
