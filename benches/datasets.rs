//! Retrieval on public datasets. `NELEUS_BENCH_DATA` points at a directory
//! holding `beir/<name>/{corpus,queries}.jsonl` + `beir/<name>/qrels/test.tsv`
//! (BEIR layout) and `ann/<name>.{train,test}.f32` + `ann/<name>.gt.u32`
//! (`u32 rows, u32 cols`, then row-major little-endian data). Prints `[beir]`
//! and `[ann]` lines; run `benches/tools/fetch-datasets.sh` first.
//!
//! BM25 is scored for nDCG@10 against SQLite FTS5 on the same queries; HNSW
//! recall@10 is measured against the dataset's exact neighbours across `ef`.
//! `[proof]` lines estimate a BM25 result proof's size and verify time.

use std::collections::HashMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use neleus_db::engine::SearchFilter;
use neleus_db::engine::segment::{BM25_B, BM25_K1, ChunkInput, IndexSegment, tokenize};
use neleus_db::hash::hash_typed;

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

fn summary(mut t: Vec<Duration>) -> String {
    t.sort();
    format!(
        "p50 {:?} p99 {:?}",
        percentile(&t, 0.5),
        percentile(&t, 0.99)
    )
}

fn jsonl(path: &Path) -> Vec<serde_json::Value> {
    std::io::BufReader::new(std::fs::File::open(path).unwrap())
        .lines()
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect()
}

/// nDCG@10 with graded relevance and the standard log2 discount.
fn ndcg10(ranked: &[String], rel: &HashMap<String, u32>) -> f64 {
    let dcg: f64 = ranked
        .iter()
        .take(10)
        .enumerate()
        .map(|(i, d)| f64::from(*rel.get(d).unwrap_or(&0)) / (i as f64 + 2.0).log2())
        .sum();
    let mut ideal: Vec<u32> = rel.values().copied().collect();
    ideal.sort_unstable_by(|a, b| b.cmp(a));
    let idcg: f64 = ideal
        .iter()
        .take(10)
        .enumerate()
        .map(|(i, &g)| f64::from(g) / (i as f64 + 2.0).log2())
        .sum();
    if idcg == 0.0 { 0.0 } else { dcg / idcg }
}

fn beir(dir: &Path, name: &str) {
    let corpus = jsonl(&dir.join("corpus.jsonl"));
    let queries: HashMap<String, String> = jsonl(&dir.join("queries.jsonl"))
        .into_iter()
        .map(|q| {
            (
                q["_id"].as_str().unwrap().to_string(),
                q["text"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let mut qrels: HashMap<String, HashMap<String, u32>> = HashMap::new();
    for line in std::fs::read_to_string(dir.join("qrels").join("test.tsv"))
        .unwrap()
        .lines()
        .skip(1)
    {
        let f: Vec<&str> = line.split('\t').collect();
        let grade: u32 = f[2].parse().unwrap();
        if grade > 0 {
            qrels
                .entry(f[0].to_string())
                .or_default()
                .insert(f[1].to_string(), grade);
        }
    }
    let mut qids: Vec<&String> = qrels.keys().filter(|q| queries.contains_key(*q)).collect();
    qids.sort();

    let ids: Vec<String> = corpus
        .iter()
        .map(|d| d["_id"].as_str().unwrap().to_string())
        .collect();
    let texts: Vec<String> = corpus
        .iter()
        .map(|d| {
            format!(
                "{} {}",
                d["title"].as_str().unwrap_or(""),
                d["text"].as_str().unwrap_or("")
            )
        })
        .collect();

    let start = Instant::now();
    let seg = IndexSegment::build(
        vec![],
        texts
            .iter()
            .enumerate()
            .map(|(i, t)| ChunkInput {
                chunk_hash: hash_typed(b"beir:", format!("{i}").as_bytes()),
                text: t.clone(),
                embedding: None,
                meta: None,
            })
            .collect(),
    );
    let build = start.elapsed();

    let sql = rusqlite::Connection::open_in_memory().unwrap();
    sql.execute_batch("CREATE VIRTUAL TABLE t USING fts5(body);")
        .unwrap();
    let start = Instant::now();
    {
        let tx = sql.unchecked_transaction().unwrap();
        let mut ins = tx
            .prepare("INSERT INTO t(rowid, body) VALUES (?1, ?2)")
            .unwrap();
        for (i, t) in texts.iter().enumerate() {
            ins.execute(rusqlite::params![i as i64, t]).unwrap();
        }
        drop(ins);
        tx.commit().unwrap();
    }
    let sql_build = start.elapsed();
    let mut stmt = sql
        .prepare("SELECT rowid FROM t WHERE t MATCH ?1 ORDER BY bm25(t) LIMIT 10")
        .unwrap();

    let mut sizes = Vec::new();
    let mut verify = Vec::new();
    for qid in &qids {
        let (bytes, t) = bm25_proof(&seg, &queries[*qid]);
        sizes.push(bytes);
        verify.push(t);
    }
    sizes.sort_unstable();
    let kib = |p: f64| sizes[((sizes.len() - 1) as f64 * p).round() as usize] as f64 / 1024.0;
    eprintln!(
        "[proof] {name}: bm25 proof size p50 {:.1} KiB p99 {:.1} KiB; verify {}",
        kib(0.5),
        kib(0.99),
        summary(verify)
    );

    let filter = SearchFilter::default();
    let (mut ours, mut theirs) = (0.0, 0.0);
    let (mut t_ours, mut t_theirs) = (Vec::new(), Vec::new());
    for qid in &qids {
        let text = &queries[*qid];
        let start = Instant::now();
        let hits = seg.bm25(text, 10, &filter);
        t_ours.push(start.elapsed());
        let ranked: Vec<String> = hits.iter().map(|h| ids[h.doc as usize].clone()).collect();
        ours += ndcg10(&ranked, &qrels[*qid]);

        // FTS5 implicitly ANDs terms; OR them to match BM25's disjunctive query.
        let terms: Vec<String> = text
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(|w| format!("\"{}\"", w.to_lowercase()))
            .collect();
        let start = Instant::now();
        let ranked: Vec<String> = if terms.is_empty() {
            Vec::new()
        } else {
            stmt.query_map([terms.join(" OR ")], |r| r.get::<_, i64>(0))
                .unwrap()
                .map(|r| ids[r.unwrap() as usize].clone())
                .collect()
        };
        t_theirs.push(start.elapsed());
        theirs += ndcg10(&ranked, &qrels[*qid]);
    }
    let n = qids.len() as f64;
    eprintln!(
        "[beir] {name}: {} docs, {} queries; index build ours {build:?}, fts5 {sql_build:?}",
        ids.len(),
        qids.len()
    );
    eprintln!(
        "[beir] {name}: nDCG@10 ours {:.4}, fts5 {:.4}; latency ours {}, fts5 {}",
        ours / n,
        theirs / n,
        summary(t_ours),
        summary(t_theirs)
    );
}

/// A BM25 result proof as it would be built, if a segment
/// committed to its lexicon under a Merkle root: per query term, its posting
/// list as (doc, tf, doc length) entries plus a lexicon path (two neighbour
/// paths prove a term absent); per top-10 hit, its chunk hash plus a path.
/// Returns its size and the time to hash every list and path and rescore.
fn bm25_proof(seg: &IndexSegment, query: &str) -> (usize, Duration) {
    let depth = |n: usize| (usize::BITS - n.saturating_sub(1).leading_zeros()) as usize;
    let (lex_depth, doc_depth) = (depth(seg.lexicon.len()), depth(seg.chunks.len()));
    let mut terms = tokenize(query);
    terms.sort();
    terms.dedup();
    let mut bytes = 16; // n_docs, total_len
    let mut lists: Vec<(usize, Vec<u8>)> = Vec::new();
    for t in &terms {
        let Some(p) = seg.lexicon.get(t) else {
            bytes += 2 * 32 * lex_depth;
            continue;
        };
        let mut buf = t.as_bytes().to_vec();
        for (&d, &tf) in p.docs.iter().zip(&p.tfs) {
            buf.extend_from_slice(&d.to_le_bytes());
            buf.extend_from_slice(&tf.to_le_bytes());
            buf.extend_from_slice(&seg.doc_len[d as usize].to_le_bytes());
        }
        bytes += buf.len() + 32 * lex_depth;
        lists.push((t.len(), buf));
    }
    bytes += 10 * 32 * (1 + doc_depth);

    let start = Instant::now();
    let n = seg.chunks.len() as f32;
    let avg_dl = seg.total_len as f32 / n;
    let climb = |mut node: neleus_db::hash::Hash, levels: usize| {
        for _ in 0..levels {
            node = hash_typed(b"node:", &[node.0, node.0].concat());
        }
        node
    };
    let mut scores: HashMap<u32, f32> = HashMap::new();
    for (tlen, buf) in &lists {
        std::hint::black_box(climb(hash_typed(b"lexicon_leaf:", buf), lex_depth));
        let entries = &buf[*tlen..];
        let df = (entries.len() / 12) as f32;
        let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
        for e in entries.as_chunks::<12>().0 {
            let word = |i: usize| u32::from_le_bytes(e[i..i + 4].try_into().unwrap());
            let (tf, dl) = (word(4) as f32, word(8) as f32);
            let norm = BM25_K1 * (1.0 - BM25_B + BM25_B * dl / avg_dl);
            *scores.entry(word(0)).or_default() += idf * tf * (BM25_K1 + 1.0) / (tf + norm);
        }
    }
    let mut ranked: Vec<(u32, f32)> = scores.into_iter().collect();
    ranked.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    for (doc, _) in ranked.iter().take(10) {
        let leaf = seg.chunks[*doc as usize].chunk_hash;
        std::hint::black_box(climb(leaf, doc_depth));
    }
    (bytes, start.elapsed())
}

fn matrix<T: Copy>(path: &Path, parse: fn([u8; 4]) -> T) -> (usize, usize, Vec<T>) {
    let raw = std::fs::read(path).unwrap();
    let word = |i: usize| u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap()) as usize;
    let (rows, cols) = (word(0), word(1));
    let data = raw[8..]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| parse(*c))
        .collect::<Vec<T>>();
    assert_eq!(data.len(), rows * cols, "{}", path.display());
    (rows, cols, data)
}

fn ann(dir: &Path, name: &str) {
    let (n, dim, train) = matrix(&dir.join(format!("{name}.train.f32")), f32::from_le_bytes);
    let (nq, _, test) = matrix(&dir.join(format!("{name}.test.f32")), f32::from_le_bytes);
    let (_, gk, gt) = matrix(&dir.join(format!("{name}.gt.u32")), u32::from_le_bytes);
    let nq = nq.min(1000);

    let start = Instant::now();
    let seg = IndexSegment::build(
        vec![],
        (0..n)
            .map(|i| ChunkInput {
                chunk_hash: hash_typed(b"ann:", format!("{i}").as_bytes()),
                text: String::new(),
                embedding: Some(train[i * dim..(i + 1) * dim].to_vec()),
                meta: None,
            })
            .collect(),
    );
    eprintln!(
        "[ann] {name}: {n} x {dim}d, graph build {:?}",
        start.elapsed()
    );

    let filter = SearchFilter::default();
    for ef in [10usize, 20, 40, 80, 160, 320, 640] {
        let mut found = 0usize;
        let mut times = Vec::with_capacity(nq);
        for q in 0..nq {
            let query = &test[q * dim..(q + 1) * dim];
            let start = Instant::now();
            let hits = seg.vector_ef(query, 10, &filter, ef);
            times.push(start.elapsed());
            let truth = &gt[q * gk..q * gk + 10];
            found += hits.iter().filter(|h| truth.contains(&h.doc)).count();
        }
        let total: Duration = times.iter().sum();
        eprintln!(
            "[ann] {name}: ef={ef:>4} recall@10 {:.4} qps {:.0} {}",
            found as f64 / (nq * 10) as f64,
            nq as f64 / total.as_secs_f64(),
            summary(times)
        );
    }
}

fn main() {
    let Some(root) = std::env::var_os("NELEUS_BENCH_DATA").map(PathBuf::from) else {
        eprintln!("[datasets] NELEUS_BENCH_DATA unset; run benches/tools/fetch-datasets.sh");
        return;
    };
    // `cargo bench` passes harness flags; only a name filter is meaningful.
    let only: Option<String> = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let wanted = |n: &str| only.as_deref().is_none_or(|o| n.contains(o));
    for kind in ["beir", "ann"] {
        let Ok(entries) = std::fs::read_dir(root.join(kind)) else {
            continue;
        };
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter_map(|f| match kind {
                "beir" => Some(f),
                _ => f.strip_suffix(".train.f32").map(str::to_string),
            })
            .collect();
        names.sort();
        for name in names.iter().filter(|n| wanted(n)) {
            match kind {
                "beir" => beir(&root.join("beir").join(name), name),
                _ => ann(&root.join("ann"), name),
            }
        }
    }
}
