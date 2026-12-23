//! 输出记录结构与多格式流式写出器（支持 gzip 与原子落盘）。

use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::Serialize;

use crate::cli::OutputFormat;
use crate::parse::Level;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEnding {
    Lf,
    CrLf,
    None,
}

impl LineEnding {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Lf => b"\n",
            Self::CrLf => b"\r\n",
            Self::None => b"",
        }
    }
}

/// 管道中流动的已保留行。未发生变换时 `cleaned` 为 None，避免重复分配。
#[derive(Debug, Clone)]
pub struct OutputRecord {
    pub line_no: u64,
    pub raw: String,
    pub cleaned: Option<String>,
    pub level: Option<Level>,
    pub timestamp: Option<i64>,
    pub matched_rules: Vec<u32>,
    pub ending: LineEnding,
}

impl OutputRecord {
    pub fn text(&self) -> &str {
        self.cleaned.as_deref().unwrap_or(&self.raw)
    }
}

#[derive(Serialize)]
struct JsonRecord<'a> {
    line: u64,
    timestamp_ms: Option<i64>,
    timestamp: Option<String>,
    level: Option<&'a str>,
    rules: Vec<String>,
    raw: &'a str,
    cleaned: Option<&'a str>,
}

pub fn infer_format(path: &Path, explicit: Option<OutputFormat>) -> OutputFormat {
    if let Some(f) = explicit {
        return f;
    }
    let name = path.to_string_lossy().to_ascii_lowercase();
    let name = name.strip_suffix(".gz").unwrap_or(&name);
    if name.ends_with(".jsonl") || name.ends_with(".ndjson") {
        OutputFormat::Jsonl
    } else if name.ends_with(".json") {
        OutputFormat::Json
    } else if name.ends_with(".csv") {
        OutputFormat::Csv
    } else {
        OutputFormat::Raw
    }
}

pub struct OutputWriter {
    inner: Box<dyn Write>,
    temp_path: Option<PathBuf>,
    dest_path: Option<PathBuf>,
    format: OutputFormat,
    first: bool,
}

impl OutputWriter {
    pub fn create(path: &Path, format: OutputFormat) -> Result<Self> {
        let is_stdout = path.as_os_str() == "-";
        let is_gz = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("gz"));
        let (inner, temp_path, dest_path): (Box<dyn Write>, Option<PathBuf>, Option<PathBuf>) =
            if is_stdout {
                let out = io::stdout();
                if is_gz {
                    (Box::new(GzEncoder::new(out.lock(), Compression::default())), None, None)
                } else {
                    (Box::new(BufWriter::with_capacity(256 * 1024, out.lock())), None, None)
                }
            } else {
                let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
                fs::create_dir_all(parent)
                    .with_context(|| format!("创建输出目录 `{}` 失败", parent.display()))?;
                let tmp = parent.join(format!(
                    ".{}.logwash.tmp-{}",
                    path.file_name().unwrap_or_default().to_string_lossy(),
                    std::process::id()
                ));
                let file = fs::File::create(&tmp)
                    .with_context(|| format!("创建临时输出文件 `{}` 失败", tmp.display()))?;
                let writer: Box<dyn Write> = if is_gz {
                    Box::new(GzEncoder::new(
                        BufWriter::with_capacity(256 * 1024, file),
                        Compression::default(),
                    ))
                } else {
                    Box::new(BufWriter::with_capacity(256 * 1024, file))
                };
                (writer, Some(tmp), Some(path.to_path_buf()))
            };
        let mut w = Self {
            inner,
            temp_path,
            dest_path,
            format,
            first: true,
        };
        if format == OutputFormat::Json {
            w.inner.write_all(b"[\n")?;
        }
        Ok(w)
    }

    pub fn write_record(&mut self, rec: &OutputRecord, rule_ids: &[String]) -> Result<()> {
        match self.format {
            OutputFormat::Raw => {
                self.inner.write_all(rec.text().as_bytes())?;
                self.inner.write_all(rec.ending.as_bytes())?;
            }
            OutputFormat::Jsonl | OutputFormat::Json => {
                if self.format == OutputFormat::Json && !self.first {
                    self.inner.write_all(b",\n")?;
                }
                let json = JsonRecord {
                    line: rec.line_no,
                    timestamp_ms: rec.timestamp,
                    timestamp: rec.timestamp.and_then(|ms| {
                        chrono::DateTime::from_timestamp_millis(ms)
                            .map(|dt| dt.to_rfc3339())
                    }),
                    level: rec.level.map(|l| l.as_str()),
                    rules: rec
                        .matched_rules
                        .iter()
                        .map(|i| rule_ids.get(*i as usize).cloned().unwrap_or_default())
                        .collect(),
                    raw: &rec.raw,
                    cleaned: rec.cleaned.as_deref(),
                };
                serde_json::to_writer(&mut self.inner, &json)?;
                self.inner.write_all(b"\n")?;
            }
            OutputFormat::Csv => {
                if self.first {
                    self.inner
                        .write_all(b"line,timestamp_ms,level,rules,raw,cleaned\n")?;
                }
                let ts = rec.timestamp.map(|t| t.to_string()).unwrap_or_default();
                let level = rec.level.map(|l| l.as_str()).unwrap_or_default();
                let rules = rec
                    .matched_rules
                    .iter()
                    .map(|i| rule_ids.get(*i as usize).map(String::as_str).unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join("|");
                write_csv_field(&mut self.inner, &rec.line_no.to_string())?;
                write_csv_field(&mut self.inner, &ts)?;
                write_csv_field(&mut self.inner, level)?;
                write_csv_field(&mut self.inner, &rules)?;
                write_csv_field(&mut self.inner, &rec.raw)?;
                write_csv_field(&mut self.inner, rec.cleaned.as_deref().unwrap_or(""))?;
                self.inner.write_all(b"\n")?;
            }
        }
        self.first = false;
        Ok(())
    }

    /// 刷新缓冲区并完成原子落盘（写出临时文件成功后才替换目标文件）。
    pub fn finish(mut self) -> Result<()> {
        if self.format == OutputFormat::Json {
            self.inner.write_all(b"]\n")?;
        }
        self.inner.flush()?;
        drop(self.inner);
        if let (Some(tmp), Some(dest)) = (self.temp_path, self.dest_path) {
            if dest.exists() {
                fs::remove_file(&dest)
                    .with_context(|| format!("移除已存在的目标文件 `{}` 失败", dest.display()))?;
            }
            fs::rename(&tmp, &dest)
                .with_context(|| format!("将 `{}` 重命名为 `{}` 失败", tmp.display(), dest.display()))?;
        }
        Ok(())
    }
}

fn write_csv_field<W: Write>(w: &mut W, field: &str) -> Result<()> {
    if field.contains([',', '"', '\n', '\r']) {
        w.write_all(b"\"")?;
        for ch in field.chars() {
            if ch == '"' {
                w.write_all(b"\"\"")?;
            } else {
                let mut buf = [0u8; 4];
                w.write_all(ch.encode_utf8(&mut buf).as_bytes())?;
            }
        }
        w.write_all(b"\"")?;
    } else {
        w.write_all(field.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escaping() {
        let mut buf = Vec::new();
        write_csv_field(&mut buf, "a,\"b\"\nc").unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "\"a,\"\"b\"\"\nc\"");
    }

    #[test]
    fn format_inference() {
        assert_eq!(infer_format(Path::new("out.jsonl.gz"), None), OutputFormat::Jsonl);
        assert_eq!(infer_format(Path::new("out.csv"), None), OutputFormat::Csv);
        assert_eq!(infer_format(Path::new("out.log"), None), OutputFormat::Raw);
        assert_eq!(infer_format(Path::new("out.log"), Some(OutputFormat::Json)), OutputFormat::Json);
    }
}
