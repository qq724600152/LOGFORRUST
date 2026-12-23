//! 有界原子统计与命令行进度展示。

use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::Serialize;

use crate::cli::ProgressMode;

#[derive(Debug)]
pub struct Stats {
    pub total_lines: AtomicU64,
    pub kept: AtomicU64,
    pub dropped: AtomicU64,
    pub bytes_read: AtomicU64,
    pub overlong: AtomicU64,
    pub empty_dropped: AtomicU64,
    pub dup_dropped: AtomicU64,
    pub rule_hits: Vec<AtomicU64>,
    pub started: Instant,
}

impl Stats {
    pub fn new(rule_count: usize) -> Self {
        Self {
            total_lines: AtomicU64::new(0),
            kept: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            overlong: AtomicU64::new(0),
            empty_dropped: AtomicU64::new(0),
            dup_dropped: AtomicU64::new(0),
            rule_hits: (0..rule_count).map(|_| AtomicU64::new(0)).collect(),
            started: Instant::now(),
        }
    }

    pub fn inc(&self, counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }

    pub fn snapshot(&self, rule_ids: &[String]) -> StatsSnapshot {
        let elapsed = self.started.elapsed().as_secs_f64();
        let total = self.total_lines.load(Ordering::Relaxed);
        let kept = self.kept.load(Ordering::Relaxed);
        let bytes = self.bytes_read.load(Ordering::Relaxed);
        let mut hits = Vec::with_capacity(self.rule_hits.len());
        for (i, c) in self.rule_hits.iter().enumerate() {
            let count = c.load(Ordering::Relaxed);
            if count > 0 {
                hits.push(RuleHit {
                    id: rule_ids.get(i).cloned().unwrap_or_else(|| format!("rule-{i}")),
                    hits: count,
                });
            }
        }
        hits.sort_by_key(|h| std::cmp::Reverse(h.hits));
        StatsSnapshot {
            total_lines: total,
            kept_lines: kept,
            dropped_lines: self.dropped.load(Ordering::Relaxed),
            bytes_read: bytes,
            overlong_lines: self.overlong.load(Ordering::Relaxed),
            empty_dropped: self.empty_dropped.load(Ordering::Relaxed),
            duplicate_dropped: self.dup_dropped.load(Ordering::Relaxed),
            elapsed_secs: elapsed,
            lines_per_sec: if elapsed > 0.0 { total as f64 / elapsed } else { 0.0 },
            mib_per_sec: if elapsed > 0.0 {
                bytes as f64 / (1024.0 * 1024.0) / elapsed
            } else {
                0.0
            },
            rule_hits: hits,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub total_lines: u64,
    pub kept_lines: u64,
    pub dropped_lines: u64,
    pub bytes_read: u64,
    pub overlong_lines: u64,
    pub empty_dropped: u64,
    pub duplicate_dropped: u64,
    pub elapsed_secs: f64,
    pub lines_per_sec: f64,
    pub mib_per_sec: f64,
    pub rule_hits: Vec<RuleHit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleHit {
    pub id: String,
    pub hits: u64,
}

pub struct Progress {
    show: bool,
    quiet: bool,
    started: Instant,
    last: Instant,
}

impl Progress {
    pub fn new(mode: ProgressMode, quiet: bool) -> Self {
        let show = match mode {
            ProgressMode::Always => !quiet,
            ProgressMode::Never => false,
            ProgressMode::Auto => !quiet && io::stderr().is_terminal(),
        };
        let now = Instant::now();
        Self {
            show,
            quiet,
            started: now,
            last: now,
        }
    }

    pub fn tick(&mut self, lines: u64, bytes: u64) {
        if !self.show || self.last.elapsed().as_millis() < 120 {
            return;
        }
        self.last = Instant::now();
        let elapsed = self.started.elapsed().as_secs_f64().max(0.001);
        eprint!(
            "\r\x1b[2Klogwash: {lines} lines | {:.1} MiB | {:.0} lines/s",
            bytes as f64 / (1024.0 * 1024.0),
            lines as f64 / elapsed,
        );
        let _ = io::stderr().flush();
    }

    pub fn finish(&self, snap: &StatsSnapshot) {
        if self.show {
            eprint!("\r\x1b[2K");
            let _ = io::stderr().flush();
        }
        if self.quiet {
            return;
        }
        eprintln!(
            "完成：总行数 {}，保留 {}，丢弃 {}，耗时 {:.2}s（{:.0} 行/s，{:.1} MiB/s）",
            snap.total_lines,
            snap.kept_lines,
            snap.dropped_lines,
            snap.elapsed_secs,
            snap.lines_per_sec,
            snap.mib_per_sec
        );
        if snap.duplicate_dropped > 0 || snap.overlong_lines > 0 || snap.empty_dropped > 0 {
            eprintln!(
                "  其中：重复行 {}，超长行 {}，空白行 {}",
                snap.duplicate_dropped, snap.overlong_lines, snap.empty_dropped
            );
        }
        if !snap.rule_hits.is_empty() {
            let top = snap
                .rule_hits
                .iter()
                .take(8)
                .map(|h| format!("{}={}", h.id, h.hits))
                .collect::<Vec<_>>()
                .join(", ");
            eprintln!("  规则命中：{top}");
        }
    }
}
