//! 有界内存的并行流式处理管道：读取 -> 分批并行清洗 -> 按序写出。
//!
//! 内存中同时驻留的批次数受 `--channel-capacity` 限制，
//! 与文件大小无关；去重缓存同样由 `--dedup-max` 限定上限。

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use anyhow::{bail, Context, Result};
use crossbeam_channel::{bounded, Receiver, Sender};
use flate2::read::GzDecoder;

use crate::output::{LineEnding, OutputRecord, OutputWriter};
use crate::progress::{Progress, Stats};
use crate::rule::{CompiledRuleset, Decision};

#[derive(Debug, Clone)]
pub struct PipelineConfig {
    pub jobs: usize,
    pub batch_size: usize,
    pub batch_bytes: usize,
    pub channel_capacity: usize,
    pub read_buffer: usize,
    pub max_line_bytes: usize,
    pub dedup: bool,
    pub dedup_max: usize,
}

impl PipelineConfig {
    pub fn default_jobs() -> usize {
        thread::available_parallelism()
            .map(|n| (n.get() / 2).clamp(1, 8))
            .unwrap_or(1)
    }
}

struct RawLine {
    line_no: u64,
    bytes: Vec<u8>,
    ending: LineEnding,
}

struct Batch {
    seq: u64,
    lines: Vec<RawLine>,
    bytes: u64,
}

fn open_input(path: &Path, read_buffer: usize) -> Result<Box<dyn BufRead + Send>> {
    if path.as_os_str() == "-" {
        let stdin = io::stdin();
        return Ok(Box::new(BufReader::with_capacity(read_buffer, stdin)));
    }
    let file = File::open(path)
        .with_context(|| format!("无法打开输入文件 `{}`", path.display()))?;
    let is_gz = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("gz"));
    if is_gz {
        let buf = BufReader::with_capacity(read_buffer, file);
        Ok(Box::new(BufReader::with_capacity(
            read_buffer,
            GzDecoder::new(buf),
        )))
    } else {
        Ok(Box::new(BufReader::with_capacity(read_buffer, file)))
    }
}

fn reader_thread(
    path: PathBuf,
    cfg: PipelineConfig,
    stats: Arc<Stats>,
    tx: Sender<Batch>,
) -> Result<()> {
    let mut reader = open_input(&path, cfg.read_buffer)?;
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut batch = Batch {
        seq: 0,
        lines: Vec::with_capacity(cfg.batch_size.min(4096)),
        bytes: 0,
    };
    let mut line_no = 0u64;

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .with_context(|| format!("读取 `{}` 失败", path.display()))?;
        if n == 0 {
            break;
        }
        line_no += 1;
        let (ending, content_len) = if buf.last() == Some(&b'\n') {
            if buf.len() >= 2 && buf[buf.len() - 2] == b'\r' {
                (LineEnding::CrLf, buf.len() - 2)
            } else {
                (LineEnding::Lf, buf.len() - 1)
            }
        } else {
            (LineEnding::None, buf.len())
        };
        stats.inc(&stats.total_lines, 1);
        stats.inc(&stats.bytes_read, n as u64);

        if content_len > cfg.max_line_bytes {
            stats.inc(&stats.overlong, 1);
            stats.inc(&stats.dropped, 1);
            continue;
        }
        batch.lines.push(RawLine {
            line_no,
            bytes: buf[..content_len].to_vec(),
            ending,
        });
        batch.bytes += content_len as u64;

        if batch.lines.len() >= cfg.batch_size || batch.bytes >= cfg.batch_bytes as u64 {
            let next_seq = batch.seq + 1;
            if tx.send(batch).is_err() {
                bail!("工作线程已退出，读取中止");
            }
            batch = Batch {
                seq: next_seq,
                lines: Vec::with_capacity(cfg.batch_size.min(4096)),
                bytes: 0,
            };
        }
    }
    if !batch.lines.is_empty() {
        tx.send(batch)
            .map_err(|_| anyhow::anyhow!("工作线程已退出，读取中止"))?;
    }
    Ok(())
}

fn worker_thread(
    ruleset: Arc<CompiledRuleset>,
    stats: Arc<Stats>,
    rx: Receiver<Batch>,
    tx: Sender<(u64, Vec<OutputRecord>)>,
) {
    while let Ok(batch) = rx.recv() {
        let mut out = Vec::with_capacity(batch.lines.len());
        for line in batch.lines {
            let raw = crate::parse::decode_log_bytes(&line.bytes);
            let mut text = raw.clone();
            let res = ruleset.evaluate(line.line_no, raw.as_str(), &mut text);
            for &idx in &res.matched_rules {
                if let Some(c) = stats.rule_hits.get(idx as usize) {
                    stats.inc(c, 1);
                }
            }
            match res.decision {
                Decision::Drop => {
                    stats.inc(&stats.dropped, 1);
                    if ruleset.drop_empty && text.trim().is_empty() {
                        stats.inc(&stats.empty_dropped, 1);
                    }
                }
                Decision::Keep => {
                    out.push(OutputRecord {
                        line_no: line.line_no,
                        raw,
                        cleaned: res.transformed.then_some(text),
                        level: res.level,
                        timestamp: res.timestamp,
                        matched_rules: res.matched_rules,
                        ending: line.ending,
                    });
                }
            }
        }
        if tx.send((batch.seq, out)).is_err() {
            break;
        }
    }
}

/// 有界 FIFO 去重缓存：存储 128 位哈希，避免缓存整行文本。
struct DedupCache {
    hashes: HashSet<(u64, u64)>,
    order: VecDeque<(u64, u64)>,
    max: usize,
}

impl DedupCache {
    fn new(max: usize) -> Self {
        let cap = max.max(1);
        Self {
            hashes: HashSet::with_capacity(cap.min(8192)),
            order: VecDeque::new(),
            max: cap,
        }
    }

    fn is_duplicate(&mut self, text: &str) -> bool {
        let h = hash128(text.as_bytes());
        if self.hashes.contains(&h) {
            return true;
        }
        if self.order.len() >= self.max {
            if let Some(old) = self.order.pop_front() {
                self.hashes.remove(&old);
            }
        }
        self.hashes.insert(h);
        self.order.push_back(h);
        false
    }
}

fn hash128(bytes: &[u8]) -> (u64, u64) {
    const FNV_OFFSET_1: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h1 = FNV_OFFSET_1;
    let mut h2 = FNV_OFFSET_1 ^ 0x9e37_79b9_7f4a_7c15;
    for &b in bytes {
        h1 = (h1 ^ b as u64).wrapping_mul(FNV_PRIME);
        h2 = (h2.wrapping_add(b as u64).wrapping_mul(FNV_PRIME))
            .rotate_left(13);
    }
    (h1, h2)
}

pub fn run(
    input: &Path,
    mut writer: OutputWriter,
    ruleset: Arc<CompiledRuleset>,
    cfg: PipelineConfig,
    stats: Arc<Stats>,
    mut progress: Progress,
    rule_ids: &[String],
) -> Result<()> {
    let cap = cfg.channel_capacity.max(1);
    let jobs = cfg.jobs.clamp(1, 16);
    let (work_tx, work_rx) = bounded::<Batch>(cap);
    let (out_tx, out_rx) = bounded::<(u64, Vec<OutputRecord>)>(cap * 2);

    let input_path = input.to_path_buf();
    let read_stats = Arc::clone(&stats);
    let reader_cfg = cfg.clone();
    let reader = thread::spawn(move || reader_thread(input_path, reader_cfg, read_stats, work_tx));

    let mut workers = Vec::with_capacity(jobs);
    for _ in 0..jobs {
        let rs = Arc::clone(&ruleset);
        let st = Arc::clone(&stats);
        let rx = work_rx.clone();
        let tx = out_tx.clone();
        workers.push(thread::spawn(move || worker_thread(rs, st, rx, tx)));
    }
    drop(work_rx);
    drop(out_tx);

    let mut dedup = cfg.dedup.then(|| DedupCache::new(cfg.dedup_max));
    let mut reorder: BTreeMap<u64, Vec<OutputRecord>> = BTreeMap::new();
    let mut expected = 0u64;

    while let Ok((seq, records)) = out_rx.recv() {
        reorder.insert(seq, records);
        while let Some(records) = reorder.remove(&expected) {
            for rec in records {
                if let Some(cache) = dedup.as_mut() {
                    if cache.is_duplicate(rec.text()) {
                        stats.inc(&stats.dropped, 1);
                        stats.inc(&stats.dup_dropped, 1);
                        continue;
                    }
                }
                writer.write_record(&rec, rule_ids)?;
                stats.inc(&stats.kept, 1);
            }
            expected += 1;
        }
        progress.tick(
            stats.total_lines.load(std::sync::atomic::Ordering::Relaxed),
            stats.bytes_read.load(std::sync::atomic::Ordering::Relaxed),
        );
    }

    for handle in workers {
        handle
            .join()
            .map_err(|_| anyhow::anyhow!("清洗工作线程发生 panic"))?;
    }
    let read_result = reader
        .join()
        .map_err(|_| anyhow::anyhow!("读取线程发生 panic"))?;
    read_result?;

    if !reorder.is_empty() {
        bail!("输出顺序校验失败：期望批次 {expected}，缓冲剩余 {}", reorder.len());
    }
    writer.finish()?;
    let snapshot = stats.snapshot(rule_ids);
    progress.finish(&snapshot);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_stable() {
        assert_eq!(hash128(b"hello"), hash128(b"hello"));
        assert_ne!(hash128(b"hello"), hash128(b"hellp"));
    }

    #[test]
    fn dedup_cache_bounded() {
        let mut cache = DedupCache::new(2);
        assert!(!cache.is_duplicate("a"));
        assert!(cache.is_duplicate("a"));
        assert!(!cache.is_duplicate("b"));
        assert!(!cache.is_duplicate("c"));
        assert_eq!(cache.order.len(), 2);
        assert!(!cache.is_duplicate("a")); // a 已被 FIFO 淘汰
    }
}
