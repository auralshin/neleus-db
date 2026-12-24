//! Golden digests of every canonical encoding a proof re-hashes. A change to
//! any struct's field set, order, or encoding changes its digest here.

use neleus_db::canonical::to_cbor;
use neleus_db::checkpoint::{CHECKPOINT_TAG, Checkpoint};
use neleus_db::commit::{COMMIT_TAG, Commit, CommitSignature};
use neleus_db::hash::{Hash, hash_typed};
use neleus_db::manifest::{
    ChunkManifest, ChunkMetadata, ChunkingSpec, DocManifest, MANIFEST_TAG, QueryHit, QueryManifest,
    RunManifest, SearchParams, SignedRequest, SummaryManifest, ToolCallRef,
};
use neleus_db::merkle::MerkleProof;
use neleus_db::retrieval_proof::{ChunkProof, ProofAnchor};
use neleus_db::state::{StateOutcome, StateProof};
use serde::Serialize;

fn h(n: u8) -> Hash {
    Hash([n; 32])
}

fn digest<T: Serialize>(tag: &[u8], v: &T) -> String {
    hash_typed(tag, &to_cbor(v).unwrap()).to_string()
}

fn meta() -> Option<ChunkMetadata> {
    Some(ChunkMetadata {
        tenant: Some("acme".into()),
        language: Some("en".into()),
        ..Default::default()
    })
}

#[test]
fn golden_encodings() {
    let commit = Commit {
        schema_version: 1,
        parents: vec![h(1)],
        timestamp: 1_700_000_000,
        author: "key:agent".into(),
        message: "m".into(),
        state_root: h(2),
        manifests: vec![h(3), h(4)],
        signature: Some(CommitSignature {
            scheme: "ml-dsa-65".into(),
            key_id: Some("k".into()),
            public_key: vec![6; 1952],
            signature: vec![7; 3309],
        }),
        payload_hash: Some(h(5)),
    };
    let checkpoint = Checkpoint {
        schema_version: 1,
        prev: Some(h(6)),
        head: "acme/main".into(),
        commit: h(7),
        sequence: 3,
        created_at: 1_700_000_001,
        signature: None,
        key_id: None,
        log_root: h(8),
        log_spine: vec![h(9), h(10)],
        query_tip: Some(h(11)),
        event_tip: Some((4, h(12))),
    };
    let chunk = ChunkManifest {
        schema_version: 1,
        chunk_text: h(13),
        start: 0,
        end: 42,
        embedding: Some(h(14)),
        metadata: meta(),
    };
    let doc = DocManifest {
        schema_version: 1,
        source: "kb.txt".into(),
        created_at: 1_700_000_002,
        chunking: ChunkingSpec {
            method: "fixed".into(),
            chunk_size: 512,
            overlap: 64,
        },
        chunks: vec![h(15)],
        original: h(16),
        metadata: meta(),
        embeddings: None,
    };
    let summary = SummaryManifest {
        schema_version: 1,
        summary_text: h(17),
        embedding: None,
        children: vec![h(18)],
        level: 1,
        metadata: None,
    };
    let query = QueryManifest {
        schema_version: 1,
        commit: h(19),
        mode: "hybrid".into(),
        query_text: Some(h(20)),
        query_embedding: None,
        top_k: 10,
        filters: Some("{\"tenant\":\"acme\"}".into()),
        principal: Some("key:agent".into()),
        executed_at: 1_700_000_003,
        hits: vec![QueryHit {
            chunk: h(21),
            score_micro: -5,
        }],
        seq: 9,
        prev: Some(h(22)),
        params: SearchParams {
            engine: "0.0.0".into(),
            fetch: 40,
            ef: 96,
            rrf_k: 60,
            exact_scan_limit: 1024,
        },
        log_spine: vec![h(34), h(35)],
        request: Some(SignedRequest {
            mu: vec![8; 64],
            key_id: "ml-dsa-65:k".into(),
            signature: vec![9; 3309],
            body: h(36),
        }),
    };
    let run = RunManifest {
        schema_version: 1,
        model: "m".into(),
        prompt: h(23),
        tool_calls: vec![ToolCallRef {
            tool: "t".into(),
            input: Some(h(24)),
            output: None,
            error: None,
            duration_ms: None,
        }],
        inputs: vec![h(25)],
        outputs: vec![h(26)],
        started_at: 1,
        ended_at: 2,
        provider: Some("p".into()),
        system_prompt: None,
        model_parameters: None,
        retrieved_chunks: vec![h(27)],
        retrievals: vec![h(36)],
        sdk_version: None,
        agent_id: Some("a".into()),
        trace_id: None,
        parent_span: None,
        delegated_from: None,
        subject: Some("s".into()),
        kind: None,
        error: None,
        usage: None,
        duration_ms: None,
        tools: None,
        origin: None,
        raw: None,
    };
    let proof = ChunkProof {
        schema_version: 2,
        commit: h(28),
        commit_bytes: vec![1, 2],
        manifest_proof: StateProof {
            manifest_schema_version: 1,
            root: Some(h(32)),
            path: vec![],
            outcome: StateOutcome::Found(h(33)),
        },
        manifest_hash: h(29),
        manifest_bytes: vec![3, 4],
        chunk_hash: h(30),
        chunk_bytes: Some(vec![5]),
        content_erased: false,
        anchor: Some(ProofAnchor {
            checkpoint: vec![6],
            inclusion: MerkleProof {
                leaf_count: 4,
                index: 2,
                siblings: vec![h(31)],
            },
            path: vec![vec![7]],
        }),
    };

    let got = [
        ("commit", digest(COMMIT_TAG, &commit)),
        ("checkpoint", digest(CHECKPOINT_TAG, &checkpoint)),
        ("chunk", digest(MANIFEST_TAG, &chunk)),
        ("doc", digest(MANIFEST_TAG, &doc)),
        ("summary", digest(MANIFEST_TAG, &summary)),
        ("query", digest(MANIFEST_TAG, &query)),
        ("run", digest(MANIFEST_TAG, &run)),
        ("chunk_proof", digest(b"chunk_proof:", &proof)),
    ];
    let want = [
        (
            "commit",
            "e17cd25712a6ab86d4283b432cb933265d498fa3e6c66bd1d2bfdb6af2458306",
        ),
        (
            "checkpoint",
            "39a7dff9f079a6652ef085a3753ff5360c25f465c1de0bb476fc80e2950346ea",
        ),
        (
            "chunk",
            "ce45568ad00e81e460f3bdaeacf2f3bfc763ccf2872c58710ad9ea182db895fc",
        ),
        (
            "doc",
            "62073911f7798d4cb50ef74f64c88c0ec3dbf9a993585bd70a79ca81ac917fa2",
        ),
        (
            "summary",
            "1e7ed994ffa31e505a82bb5202ae8e9d2dd83047039da89856715b06900cdc6b",
        ),
        (
            "query",
            "c198141fa84538e0e70b6bc2c98f1508d2092ddbf39c34cf687441c4847d1f92",
        ),
        (
            "run",
            "c81ab1b585ccb20471cf9f2f2d42becfbd3cb1c853a6b847b3d94598f699a38c",
        ),
        (
            "chunk_proof",
            "467b59ba7c382ec9ebc36657cfffe44795580aea2bf62b77111d4849710024fa",
        ),
    ];
    for ((name, g), (_, w)) in got.iter().zip(want) {
        assert_eq!(g, w, "{name} encoding changed");
    }
}

/// An index segment hashes and scores the same on every OS: HNSW levels and
/// BM25 idf use no platform math. CI on Linux checks these macOS pins.
#[test]
fn golden_index_segment() {
    use neleus_db::engine::{ChunkInput, IndexSegment, SearchFilter};
    let inputs: Vec<ChunkInput> = (0..1100u32)
        .map(|i| ChunkInput {
            chunk_hash: hash_typed(b"golden_chunk:", &i.to_le_bytes()),
            text: format!(
                "doc {i} term{} shared words w{} {}",
                i % 7,
                i % 13,
                "pad ".repeat(i as usize % 5)
            ),
            embedding: Some(
                hash_typed(b"golden_vec:", &i.to_le_bytes()).0[..8]
                    .iter()
                    .map(|&b| f32::from(b) - 127.5)
                    .collect(),
            ),
            meta: None,
        })
        .collect();
    let seg = IndexSegment::build(vec![], inputs);
    assert!(seg.hnsw.is_some());
    let f = SearchFilter::default();
    let bits = |hits: Vec<neleus_db::engine::SegmentHit>| -> Vec<(u32, u32)> {
        hits.iter().map(|h| (h.doc, h.score.to_bits())).collect()
    };
    let query: Vec<f32> = (0..8).map(|j| j as f32 - 3.5).collect();
    let got = (
        digest(b"segment:", &seg),
        bits(seg.bm25("term3 words w5", 5, &f)),
        bits(seg.vector(&query, 5, &f)),
    );
    assert_eq!(
        format!("{got:?}"),
        "(\"8f851cf610aea3962b8936a1ef43475c1d68be9903791ae5c0f76a75c7909893\", [(395, 1084376360), (850, 1084376360), (31, 1083742513), (486, 1083742513), (941, 1083742513)], [(97, 1064521902), (330, 1063397938), (706, 1063126851), (699, 1062479332), (117, 1062461847)])"
    );
}
