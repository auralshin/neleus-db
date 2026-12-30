use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::blob_store::BlobStore;
use crate::canonical::{from_cbor, to_cbor};
use crate::hash::{Hash, hash_blob, hash_typed};
use crate::object_store::ObjectStore;

const STATE_TAG: &[u8] = b"state_node:";
const STATE_SCHEMA_VERSION: u32 = 3;

/// Fanout knob: a key is a boundary at level L iff `key_level(key) > L`, and
/// `key_level` counts leading zero bits of `keyed_hash(key)` in groups of this many
/// bits. 5 bits ⇒ boundary probability 1/32 per level ⇒ average fanout 32 ⇒
/// depth ~log32(n) (≈4 for millions of keys). Bigger ⇒ shallower reads, wider
/// proofs.
const BITS_PER_LEVEL: u32 = 5;

/// Height cap. The level rule is content-defined, so an adversarial key set
/// could otherwise inflate height; capping bounds it (and guarantees the
/// bottom-up build terminates). Far above any non-adversarial tree.
const MAX_LEVEL: u32 = 16;

pub type StateRoot = Hash;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueRef {
    /// Blob ref for values above [`INLINE_VALUE_MAX`] (dedup pays for the file).
    Value(Hash),
    /// Small values stored in the node: no per-value blob file, no blob read.
    Inline(Vec<u8>),
}

/// A content-addressed prolly-tree (Merkle Search Tree) node. Leaves hold the
/// key/value entries; branches route by `last_key` (the largest key in each
/// child subtree). Children are referenced by content hash, so a node's hash
/// transitively commits to its whole subtree — the tree is its own Merkle
/// commitment. Boundaries derive from `key_level`, so the shape is a pure
/// function of the key set (history independent ⇒ canonical root).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeItems {
    Leaf(Vec<(Vec<u8>, ValueRef)>),
    Branch(Vec<(Vec<u8>, Hash)>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateNode {
    pub level: u32,
    pub items: NodeItems,
}

/// State version anchor. `root` is the content hash of the trie root node, or
/// `None` for the empty state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateManifest {
    pub schema_version: u32,
    pub root: Option<Hash>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StateOutcome {
    Found(Hash),
    Missing,
}

/// A single root→leaf search path. Each element is the actual node on the
/// path; its content hash is recomputed and checked against the parent's
/// routing pointer, anchoring the path to the state root. Length is the tree
/// height — O(log_B n).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateProof {
    pub manifest_schema_version: u32,
    pub root: Option<Hash>,
    pub path: Vec<StateNode>,
    pub outcome: StateOutcome,
}

impl StateProof {
    /// Verify with no store, database or network: the manifest is rebuilt from
    /// the proof's own fields and re-hashed, so `state_root` is checked rather
    /// than trusted. Prefer this over [`StateStore::verify_proof`], which
    /// resolves the root through the object store.
    pub fn verify(&self, state_root: StateRoot, key: &[u8]) -> bool {
        let manifest = StateManifest {
            schema_version: self.manifest_schema_version,
            root: self.root,
        };
        // The manifest hash is the state root, so re-hashing binds the claimed
        // tree root to the one the caller was given.
        match to_cbor(&manifest) {
            Ok(bytes) if hash_typed(STATE_TAG, &bytes) == state_root => {}
            _ => return false,
        }
        verify_path(self.root, key, &self.path, &self.outcome)
    }
}

/// Shared path check: recompute each node hash, anchor the first to `root`,
/// confirm every branch routes toward `key`, and validate the terminal leaf.
fn verify_path(root: Option<Hash>, key: &[u8], path: &[StateNode], outcome: &StateOutcome) -> bool {
    if root.is_none() {
        return path.is_empty() && *outcome == StateOutcome::Missing;
    }
    if path.is_empty() {
        return false;
    }
    let hashes: Vec<Hash> = match path.iter().map(node_hash).collect::<Result<Vec<Hash>>>() {
        Ok(h) => h,
        Err(_) => return false,
    };
    if Some(hashes[0]) != root {
        return false;
    }

    for (i, node) in path.iter().enumerate() {
        let last = i + 1 == path.len();
        match &node.items {
            NodeItems::Leaf(entries) => {
                if !last || !leaf_sorted_unique(entries) {
                    return false;
                }
                return match entries.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                    Ok(j) => *outcome == StateOutcome::Found(value_commit(&entries[j].1)),
                    Err(_) => *outcome == StateOutcome::Missing,
                };
            }
            NodeItems::Branch(entries) => {
                if last || entries.is_empty() || !branch_sorted_unique(entries) {
                    return false;
                }
                if entries[route(entries, key)].1 != hashes[i + 1] {
                    return false;
                }
            }
        }
    }
    false
}

#[derive(Clone, Debug)]
pub struct StateStore {
    objects: ObjectStore,
    blobs: BlobStore,
    empty_root: Arc<OnceLock<StateRoot>>,
    node_cache: Arc<std::sync::RwLock<std::collections::HashMap<Hash, Arc<StateNode>>>>,
    manifest_cache:
        Arc<std::sync::RwLock<std::collections::HashMap<StateRoot, Arc<StateManifest>>>>,
    /// Per-database secret keying the boundary hash, so a writer cannot grind
    /// keys that never cut a node and build one O(N)-wide leaf.
    boundary_key: crate::hash::Key,
}

/// Cache entry cap; overflow clears (perf reset, never a correctness event).
const STATE_CACHE_CAP: usize = 8192;

/// Values at or below this many bytes are stored inline in the node.
pub const INLINE_VALUE_MAX: usize = 512;

impl StateStore {
    pub fn new(objects: ObjectStore, blobs: BlobStore, boundary_key: [u8; 32]) -> Self {
        Self {
            objects,
            blobs,
            boundary_key: crate::hash::Key(boundary_key),
            empty_root: Arc::new(OnceLock::new()),
            node_cache: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
            manifest_cache: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
        }
    }

    /// Handle whose large values are salted into `head`'s namespace, like
    /// every other blob written under a head.
    pub fn for_head(&self, head: &str) -> Self {
        Self {
            blobs: self.blobs.for_head(head),
            ..self.clone()
        }
    }

    /// Boundary level of a key: leading zero bits of the keyed hash divided by
    /// `BITS_PER_LEVEL`, capped. A key is a boundary at level L iff this is `> L`.
    fn key_level(&self, key: &[u8]) -> u32 {
        let h = blake3::keyed_hash(&self.boundary_key.0, key);
        let mut zeros = 0u32;
        for &b in h.as_bytes() {
            if b == 0 {
                zeros += 8;
            } else {
                zeros += b.leading_zeros();
                break;
            }
        }
        (zeros / BITS_PER_LEVEL).min(MAX_LEVEL)
    }

    fn encode_value(&self, value: &[u8]) -> Result<ValueRef> {
        if value.len() <= INLINE_VALUE_MAX {
            Ok(ValueRef::Inline(value.to_vec()))
        } else {
            Ok(ValueRef::Value(self.blobs.put(value)?))
        }
    }

    fn read_value(&self, value: &ValueRef) -> Result<Vec<u8>> {
        match value {
            ValueRef::Value(h) => self.blobs.get(*h),
            ValueRef::Inline(bytes) => Ok(bytes.clone()),
        }
    }

    pub fn empty_root(&self) -> Result<StateRoot> {
        if let Some(cached) = self.empty_root.get() {
            return Ok(*cached);
        }
        // Stored once and never again: garbage collection always keeps it,
        // so its pack's age does not matter and a put would only add a copy.
        let manifest = new_state_manifest(None);
        let root = hash_typed(STATE_TAG, &to_cbor(&manifest)?);
        if !self.objects.exists(root) {
            self.store_manifest(&manifest)?;
        }
        let _ = self.empty_root.set(root);
        Ok(*self.empty_root.get().unwrap_or(&root))
    }

    pub fn get(&self, root: StateRoot, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let manifest = self.load_manifest_or_empty(root)?;
        let mut cursor = manifest.root;
        while let Some(hash) = cursor {
            let node = self.load_node(hash)?;
            match &node.items {
                NodeItems::Leaf(entries) => {
                    return match entries.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                        Ok(i) => Ok(Some(self.read_value(&entries[i].1)?)),
                        Err(_) => Ok(None),
                    };
                }
                NodeItems::Branch(entries) => {
                    cursor = Some(entries[route(entries, key)].1);
                }
            }
        }
        Ok(None)
    }

    pub fn set(&self, root: StateRoot, key: &[u8], value: &[u8]) -> Result<StateRoot> {
        let manifest = self.load_manifest_or_empty(root)?;
        let value = self.encode_value(value)?;
        let new_root = match manifest.root {
            None => self.build_from_sorted(vec![(key.to_vec(), value)])?,
            Some(h) => {
                let level = self.load_node(h)?.level;
                let entries = self.insert_into(h, key, value)?;
                Some(self.finish_root(entries, level)?)
            }
        };
        self.store_manifest(&new_state_manifest(new_root))
    }

    pub fn del(&self, root: StateRoot, key: &[u8]) -> Result<StateRoot> {
        let manifest = self.load_manifest_or_empty(root)?;
        let new_root = match manifest.root {
            None => None,
            Some(h) => {
                let level = self.load_node(h)?.level;
                let entries = self.delete_from(h, key)?;
                if entries.is_empty() {
                    None
                } else {
                    Some(self.finish_root(entries, level)?)
                }
            }
        };
        self.store_manifest(&new_state_manifest(new_root))
    }

    /// Set multiple key-value pairs in one new state version. Last write wins.
    pub fn set_many(&self, root: StateRoot, pairs: &[(&[u8], &[u8])]) -> Result<StateRoot> {
        if pairs.is_empty() {
            return Ok(root);
        }
        let mut deduped: BTreeMap<Vec<u8>, &[u8]> = BTreeMap::new();
        for (k, v) in pairs {
            deduped.insert(k.to_vec(), v);
        }
        let ops: Vec<(Vec<u8>, Option<&[u8]>)> =
            deduped.into_iter().map(|(k, v)| (k, Some(v))).collect();
        self.apply_batch(root, ops)
    }

    /// Delete multiple keys in one new state version.
    pub fn del_many(&self, root: StateRoot, keys: &[&[u8]]) -> Result<StateRoot> {
        if keys.is_empty() {
            return Ok(root);
        }
        let mut deduped: BTreeMap<Vec<u8>, Option<&[u8]>> = BTreeMap::new();
        for k in keys {
            deduped.insert(k.to_vec(), None);
        }
        self.apply_batch(root, deduped.into_iter().collect())
    }

    /// Mixed sets and deletes in one new state version. `None` value = delete.
    /// Last occurrence per key wins. The coalescer's flush primitive.
    pub fn write_many(&self, root: StateRoot, ops: &[(&[u8], Option<&[u8]>)]) -> Result<StateRoot> {
        if ops.is_empty() {
            return Ok(root);
        }
        let mut deduped: BTreeMap<Vec<u8>, Option<&[u8]>> = BTreeMap::new();
        for (k, v) in ops {
            deduped.insert(k.to_vec(), *v);
        }
        self.apply_batch(root, deduped.into_iter().collect())
    }

    /// Apply a sorted, deduped batch. An empty base bulk-builds the canonical
    /// tree in one pass (each node written once); a populated base folds
    /// incremental inserts/deletes.
    fn apply_batch(
        &self,
        root: StateRoot,
        ops: Vec<(Vec<u8>, Option<&[u8]>)>,
    ) -> Result<StateRoot> {
        let manifest = self.load_manifest_or_empty(root)?;
        if manifest.root.is_none() {
            let mut entries = Vec::new();
            for (key, value) in ops {
                if let Some(bytes) = value {
                    entries.push((key, self.encode_value(bytes)?));
                }
            }
            let new_root = self.build_from_sorted(entries)?;
            return self.store_manifest(&new_state_manifest(new_root));
        }
        // Stage nodes in memory while folding keys in one at a time, then write
        // only those the final root reaches: each key's intermediate path is
        // superseded by the next, and writing it would cost a file per node.
        let _staging = Staging::begin();
        let mut cur = manifest.root;
        for (key, value) in ops {
            cur = match (cur, value) {
                (None, Some(bytes)) => {
                    let v = self.encode_value(bytes)?;
                    self.build_from_sorted(vec![(key, v)])?
                }
                (None, None) => None,
                (Some(h), Some(bytes)) => {
                    let v = self.encode_value(bytes)?;
                    let level = self.load_node(h)?.level;
                    let entries = self.insert_into(h, &key, v)?;
                    Some(self.finish_root(entries, level)?)
                }
                (Some(h), None) => {
                    let level = self.load_node(h)?.level;
                    let entries = self.delete_from(h, &key)?;
                    if entries.is_empty() {
                        None
                    } else {
                        Some(self.finish_root(entries, level)?)
                    }
                }
            };
        }
        let staged = Staging::take();
        if let Some(root) = cur {
            self.persist_staged(root, &staged)?;
        }
        self.store_manifest(&new_state_manifest(cur))
    }

    /// Write the staged nodes reachable from `root`; a node not staged is
    /// already on disk, and so is everything below it.
    fn persist_staged(&self, root: Hash, staged: &HashMap<Hash, Arc<StateNode>>) -> Result<()> {
        let mut stack = vec![root];
        while let Some(hash) = stack.pop() {
            let Some(node) = staged.get(&hash) else {
                continue;
            };
            self.objects.put_serialized(STATE_TAG, node.as_ref())?;
            self.cache_node(hash, Arc::clone(node));
            if let NodeItems::Branch(entries) = &node.items {
                stack.extend(entries.iter().map(|(_, child)| *child));
            }
        }
        Ok(())
    }

    /// The tree is always canonical (shape is a pure function of the key set),
    /// so compaction is a no-op kept for API/callsite stability.
    pub fn compact(&self, root: StateRoot) -> Result<StateRoot> {
        self.load_manifest_or_empty(root)?;
        Ok(root)
    }

    /// Visible keys under `prefix` with value commitments, BST-sorted.
    pub fn scan_prefix(&self, root: StateRoot, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Hash)>> {
        let manifest = self.load_manifest_or_empty(root)?;
        let mut out = Vec::new();
        if let Some(h) = manifest.root {
            let upper = prefix_upper(prefix);
            self.collect_prefix(h, prefix, upper.as_deref(), None, &mut out)?;
        }
        Ok(out)
    }

    fn collect_prefix(
        &self,
        node_hash: Hash,
        prefix: &[u8],
        upper: Option<&[u8]>,
        lower: Option<&[u8]>,
        out: &mut Vec<(Vec<u8>, Hash)>,
    ) -> Result<()> {
        let node = self.load_node(node_hash)?;
        match &node.items {
            NodeItems::Leaf(entries) => {
                for (k, v) in entries {
                    if k.starts_with(prefix) {
                        out.push((k.clone(), value_commit(v)));
                    }
                }
            }
            NodeItems::Branch(entries) => {
                let mut lo = lower;
                for (last_key, child) in entries {
                    // Child covers keys in (lo, last_key]. Descend only if that
                    // range can intersect [prefix, upper).
                    let above_start = last_key.as_slice() >= prefix;
                    let below_end = match (lo, upper) {
                        (Some(l), Some(u)) => l < u,
                        _ => true,
                    };
                    if above_start && below_end {
                        self.collect_prefix(*child, prefix, upper, lo, out)?;
                    }
                    lo = Some(last_key.as_slice());
                }
            }
        }
        Ok(())
    }

    pub fn proof(&self, root: StateRoot, key: &[u8]) -> Result<StateProof> {
        let manifest = self.load_manifest_or_empty(root)?;
        let mut path = Vec::new();
        let mut cursor = manifest.root;
        let mut outcome = StateOutcome::Missing;
        while let Some(hash) = cursor {
            let node = self.load_node(hash)?;
            path.push((*node).clone());
            match &node.items {
                NodeItems::Leaf(entries) => {
                    if let Ok(i) = entries.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                        outcome = StateOutcome::Found(value_commit(&entries[i].1));
                    }
                    break;
                }
                NodeItems::Branch(entries) => {
                    cursor = Some(entries[route(entries, key)].1);
                }
            }
        }
        Ok(StateProof {
            manifest_schema_version: manifest.schema_version,
            root: manifest.root,
            path,
            outcome,
        })
    }

    /// Verify a proof against the state `root`, from the root hash alone: each
    /// path node's content hash is recomputed and checked against its parent's
    /// routing pointer, and the routing at every branch must match `key`, so
    /// the path is provably the search path and the prover cannot hide a
    /// present key or invent an absent one.
    pub fn verify_proof(&self, root: StateRoot, key: &[u8], proof: &StateProof) -> bool {
        let manifest = match self.load_manifest_or_empty(root) {
            Ok(m) => m,
            Err(_) => return false,
        };
        if proof.manifest_schema_version != manifest.schema_version || proof.root != manifest.root {
            return false;
        }
        verify_path(manifest.root, key, &proof.path, &proof.outcome)
    }

    /// Every hash reachable from state `root`: the manifest, its nodes, each
    /// entry's value blob, and the content blob any session record points at.
    /// GC asks the state store rather than re-deriving the DAG shape.
    pub fn reachable_from(&self, root: StateRoot) -> Result<Vec<Hash>> {
        self.reachable_past(root, &mut HashSet::new())
    }

    /// [`Self::reachable_from`] without what lies under a node in `walked`,
    /// which gains this root's nodes: over a history of states, each node is
    /// read once and not once per state that holds it. After an error
    /// `walked` may hold a node whose children were not read.
    pub(crate) fn reachable_past(
        &self,
        root: StateRoot,
        walked: &mut HashSet<Hash>,
    ) -> Result<Vec<Hash>> {
        let manifest = self.load_manifest_or_empty(root)?;
        let mut out = Vec::new();
        if self.objects.exists(root) {
            out.push(root);
        }
        let mut stack: Vec<Hash> = manifest.root.into_iter().collect();
        while let Some(hash) = stack.pop() {
            if !walked.insert(hash) {
                continue;
            }
            out.push(hash);
            let node = self.load_node(hash)?;
            match &node.items {
                NodeItems::Leaf(entries) => {
                    for (_, v) in entries {
                        if let ValueRef::Value(h) = v {
                            out.push(*h);
                        }
                        // Session turns store their content in a separate blob
                        // referenced from the CBOR record held here; GC must
                        // follow it or `db gc --prune` deletes live turn content.
                        if let Some(content) = session_content_ref(&self.read_value(v)?) {
                            out.push(content);
                        }
                    }
                }
                NodeItems::Branch(entries) => {
                    stack.extend(entries.iter().map(|(_, h)| *h));
                }
            }
        }
        Ok(out)
    }

    // ---------- tree construction ----------

    /// Build the canonical tree from sorted-unique leaf entries, bottom-up,
    /// writing each node once. The boundary rule (`key_level`) is a pure
    /// function of the key, so this is the unique tree for that key set — the
    /// oracle every incremental write must match.
    fn build_from_sorted(&self, entries: Vec<(Vec<u8>, ValueRef)>) -> Result<Option<Hash>> {
        if entries.is_empty() {
            return Ok(None);
        }
        let mut level = 0u32;
        let mut nodes = self.chunk_leaf(&entries)?;
        while nodes.len() > 1 {
            level += 1;
            nodes = self.chunk_branch(level, &nodes)?;
        }
        Ok(Some(nodes[0].1))
    }

    /// Cut `entries` into leaf nodes after every boundary key (`key_level > 0`),
    /// store each, and return the parent routing entries `(last_key, hash)`.
    fn chunk_leaf(&self, entries: &[(Vec<u8>, ValueRef)]) -> Result<Vec<(Vec<u8>, Hash)>> {
        let mut out = Vec::new();
        let mut cur: Vec<(Vec<u8>, ValueRef)> = Vec::new();
        for (k, v) in entries {
            cur.push((k.clone(), v.clone()));
            if self.key_level(k) > 0 {
                out.push(self.store_leaf(std::mem::take(&mut cur))?);
            }
        }
        if !cur.is_empty() {
            out.push(self.store_leaf(cur)?);
        }
        Ok(out)
    }

    /// Cut branch routing entries into nodes after every key that is a boundary
    /// at this level (`key_level > level`).
    fn chunk_branch(
        &self,
        level: u32,
        entries: &[(Vec<u8>, Hash)],
    ) -> Result<Vec<(Vec<u8>, Hash)>> {
        let mut out = Vec::new();
        let mut cur: Vec<(Vec<u8>, Hash)> = Vec::new();
        for (k, h) in entries {
            cur.push((k.clone(), *h));
            if self.key_level(k) > level {
                out.push(self.store_branch(level, std::mem::take(&mut cur))?);
            }
        }
        if !cur.is_empty() {
            out.push(self.store_branch(level, cur)?);
        }
        Ok(out)
    }

    fn store_leaf(&self, entries: Vec<(Vec<u8>, ValueRef)>) -> Result<(Vec<u8>, Hash)> {
        let last_key = entries.last().expect("non-empty chunk").0.clone();
        let hash = self.store_node(&StateNode {
            level: 0,
            items: NodeItems::Leaf(entries),
        })?;
        Ok((last_key, hash))
    }

    fn store_branch(&self, level: u32, entries: Vec<(Vec<u8>, Hash)>) -> Result<(Vec<u8>, Hash)> {
        let last_key = entries.last().expect("non-empty chunk").0.clone();
        let hash = self.store_node(&StateNode {
            level,
            items: NodeItems::Branch(entries),
        })?;
        Ok((last_key, hash))
    }

    /// Build levels up from the replacement entries of the old root, then drop
    /// a non-canonical single-child branch root (a delete can leave one).
    fn finish_root(&self, mut entries: Vec<(Vec<u8>, Hash)>, mut level: u32) -> Result<Hash> {
        while entries.len() > 1 {
            level += 1;
            entries = self.chunk_branch(level, &entries)?;
        }
        let mut root = entries[0].1;
        loop {
            let node = self.load_node(root)?;
            match &node.items {
                NodeItems::Branch(es) if es.len() == 1 => root = es[0].1,
                _ => break,
            }
        }
        Ok(root)
    }

    /// Insert/replace `(key, value)` in the subtree at `node_hash`, returning
    /// the replacement routing entries for that subtree (1, or more if a new
    /// boundary key split it).
    fn insert_into(
        &self,
        node_hash: Hash,
        key: &[u8],
        value: ValueRef,
    ) -> Result<Vec<(Vec<u8>, Hash)>> {
        let node = self.load_node(node_hash)?;
        match &node.items {
            NodeItems::Leaf(entries) => {
                let mut items = entries.clone();
                match items.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                    Ok(i) => items[i].1 = value,
                    Err(i) => items.insert(i, (key.to_vec(), value)),
                }
                self.chunk_leaf(&items)
            }
            NodeItems::Branch(entries) => {
                let idx = route(entries, key);
                let new_children = self.insert_into(entries[idx].1, key, value)?;
                let mut items = entries.clone();
                items.splice(idx..idx + 1, new_children);
                self.chunk_branch(node.level, &items)
            }
        }
    }

    /// Remove `key` from the subtree at `node_hash`, returning the replacement
    /// routing entries (empty if the subtree became empty).
    fn delete_from(&self, node_hash: Hash, key: &[u8]) -> Result<Vec<(Vec<u8>, Hash)>> {
        let node = self.load_node(node_hash)?;
        match &node.items {
            NodeItems::Leaf(entries) => {
                let mut items = entries.clone();
                if let Ok(i) = items.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                    items.remove(i);
                }
                if items.is_empty() {
                    return Ok(Vec::new());
                }
                self.chunk_leaf(&items)
            }
            NodeItems::Branch(entries) => {
                let idx = route(entries, key);
                let new_children = self.delete_from(entries[idx].1, key)?;
                let replaced = new_children.len();
                let mut items = entries.clone();
                items.splice(idx..idx + 1, new_children);
                if items.is_empty() {
                    return Ok(Vec::new());
                }
                // Re-running the cut rule inside one node is not enough: if the
                // deleted key *was* the boundary that terminated this child, the
                // survivors belong to the next sibling. Without the merge the
                // tree keeps a short node no fresh build would produce, and the
                // root stops being a pure function of the key set.
                let child_level = node.level.saturating_sub(1);
                if replaced > 0 {
                    let last = idx + replaced - 1;
                    if last + 1 < items.len() && self.key_level(&items[last].0) <= child_level {
                        let merged =
                            self.merge_siblings(child_level, items[last].1, items[last + 1].1)?;
                        items.splice(last..last + 2, merged);
                    }
                }
                self.chunk_branch(node.level, &items)
            }
        }
    }

    /// Concatenate two adjacent same-level nodes and re-cut them, restoring the
    /// canonical shape after a delete removed the boundary between them.
    ///
    /// Recurses into the seam. A key that was a boundary at level `m` terminated
    /// a node at *every* level below `m`, so fusing only the top pair leaves the
    /// under-full nodes beneath it split, and the root still differs from a fresh
    /// build. Only the two nodes touching the seam can be affected.
    fn merge_siblings(&self, level: u32, left: Hash, right: Hash) -> Result<Vec<(Vec<u8>, Hash)>> {
        let l = self.load_node(left)?;
        let r = self.load_node(right)?;
        match (&l.items, &r.items) {
            (NodeItems::Leaf(a), NodeItems::Leaf(b)) => {
                let mut items = a.clone();
                items.extend(b.iter().cloned());
                self.chunk_leaf(&items)
            }
            (NodeItems::Branch(a), NodeItems::Branch(b)) => {
                let child_level = level.saturating_sub(1);
                let mut items = a.clone();
                match (a.last(), b.first()) {
                    // Left's own last child is still un-terminated: it has to
                    // absorb right's first child before this level is re-cut.
                    (Some((lk, lh)), Some((_, rh))) if self.key_level(lk) <= child_level => {
                        let fused = self.merge_siblings(child_level, *lh, *rh)?;
                        items.pop();
                        items.extend(fused);
                        items.extend(b.iter().skip(1).cloned());
                    }
                    _ => items.extend(b.iter().cloned()),
                }
                self.chunk_branch(level, &items)
            }
            _ => Err(anyhow!(
                "state tree corrupt: sibling nodes at level {level} have different kinds"
            )),
        }
    }

    // ---------- object IO + caches ----------

    fn load_manifest_or_empty(&self, root: StateRoot) -> Result<Arc<StateManifest>> {
        if let Some(m) = self
            .manifest_cache
            .read()
            .expect("manifest cache poisoned")
            .get(&root)
        {
            return Ok(Arc::clone(m));
        }
        if self.objects.exists(root) {
            return self.load_manifest(root);
        }
        let empty_root = self.empty_root()?;
        if root == empty_root {
            return Ok(Arc::new(new_state_manifest(None)));
        }
        Err(anyhow!("state root {} not found", root))
    }

    fn cache_manifest(&self, root: StateRoot, manifest: Arc<StateManifest>) {
        let mut cache = self
            .manifest_cache
            .write()
            .expect("manifest cache poisoned");
        if cache.len() >= STATE_CACHE_CAP {
            cache.clear();
        }
        cache.insert(root, manifest);
    }

    fn cache_node(&self, hash: Hash, node: Arc<StateNode>) {
        let mut cache = self.node_cache.write().expect("node cache poisoned");
        if cache.len() >= STATE_CACHE_CAP {
            cache.clear();
        }
        cache.insert(hash, node);
    }

    fn store_manifest(&self, manifest: &StateManifest) -> Result<StateRoot> {
        let root = self.objects.put_serialized(STATE_TAG, manifest)?;
        self.cache_manifest(root, Arc::new(manifest.clone()));
        Ok(root)
    }

    fn load_manifest(&self, hash: StateRoot) -> Result<Arc<StateManifest>> {
        // `get_typed_bytes` re-derives the address; re-checking it here is a
        // second BLAKE3 over the same bytes that can never fire.
        let bytes = self.objects.get_typed_bytes(STATE_TAG, hash)?;
        let manifest: Arc<StateManifest> = Arc::new(from_cbor(&bytes)?);
        self.cache_manifest(hash, Arc::clone(&manifest));
        Ok(manifest)
    }

    fn store_node(&self, node: &StateNode) -> Result<Hash> {
        let node = Arc::new(node.clone());
        if let Some(hash) = Staging::stage(&node)? {
            return Ok(hash);
        }
        let hash = self.objects.put_serialized(STATE_TAG, node.as_ref())?;
        self.cache_node(hash, node);
        Ok(hash)
    }

    fn load_node(&self, hash: Hash) -> Result<Arc<StateNode>> {
        if let Some(n) = Staging::get(hash) {
            return Ok(n);
        }
        if let Some(n) = self
            .node_cache
            .read()
            .expect("node cache poisoned")
            .get(&hash)
        {
            return Ok(Arc::clone(n));
        }
        let bytes = self.objects.get_typed_bytes(STATE_TAG, hash)?;
        let node: StateNode = from_cbor(&bytes)?;
        // No writer produces an empty node, and every read path routes straight
        // into `entries[..]`. Reject the corrupt object here so it fails closed
        // instead of panicking somewhere downstream.
        let empty = match &node.items {
            NodeItems::Leaf(entries) => entries.is_empty(),
            NodeItems::Branch(entries) => entries.is_empty(),
        };
        if empty {
            return Err(anyhow!("state node {hash} is empty"));
        }
        let node = Arc::new(node);
        self.cache_node(hash, Arc::clone(&node));
        Ok(node)
    }
}

thread_local! {
    static STAGED: std::cell::RefCell<Option<HashMap<Hash, Arc<StateNode>>>> =
        const { std::cell::RefCell::new(None) };
}

/// Per-thread node staging for one batch; dropping it discards anything left,
/// so a failed batch writes nothing it staged.
struct Staging;

impl Staging {
    fn begin() -> Self {
        STAGED.with(|s| *s.borrow_mut() = Some(HashMap::new()));
        Staging
    }

    fn take() -> HashMap<Hash, Arc<StateNode>> {
        STAGED.with(|s| s.borrow_mut().take().unwrap_or_default())
    }

    /// Stage `node` if a batch is open; returns its hash, or `None` to write.
    fn stage(node: &Arc<StateNode>) -> Result<Option<Hash>> {
        STAGED.with(|s| {
            let mut s = s.borrow_mut();
            let Some(map) = s.as_mut() else {
                return Ok(None);
            };
            let hash = node_hash(node)?;
            map.insert(hash, Arc::clone(node));
            Ok(Some(hash))
        })
    }

    fn get(hash: Hash) -> Option<Arc<StateNode>> {
        STAGED.with(|s| s.borrow().as_ref().and_then(|m| m.get(&hash).cloned()))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        STAGED.with(|s| *s.borrow_mut() = None);
    }
}

fn new_state_manifest(root: Option<Hash>) -> StateManifest {
    StateManifest {
        schema_version: STATE_SCHEMA_VERSION,
        root,
    }
}

/// Content hash of a node, recomputed without store access — must match
/// `ObjectStore::put_serialized(STATE_TAG, node)` so proofs verify offline.
fn node_hash(node: &StateNode) -> Result<Hash> {
    Ok(hash_typed(STATE_TAG, &to_cbor(node)?))
}

/// If `value` is a session record, its referenced content-blob hash. Returns
/// `None` for any other state value. Used by GC to keep session turn content
/// reachable.
fn session_content_ref(value: &[u8]) -> Option<Hash> {
    let record: crate::session::SessionRecord = crate::canonical::from_cbor(value).ok()?;
    (record.schema_version == crate::session::SESSION_SCHEMA_VERSION).then_some(record.content)
}

fn value_commit(value: &ValueRef) -> Hash {
    match value {
        ValueRef::Value(h) => *h,
        ValueRef::Inline(bytes) => hash_blob(bytes),
    }
}

/// Index of the child that would hold `key`. Callers index `entries` with the
/// result, so `entries` must be non-empty: `load_node` rejects empty nodes and
/// `verify_path` checks explicitly before calling.
fn route(entries: &[(Vec<u8>, Hash)], key: &[u8]) -> usize {
    let idx = entries.partition_point(|(lk, _)| lk.as_slice() < key);
    idx.min(entries.len() - 1)
}

fn leaf_sorted_unique(entries: &[(Vec<u8>, ValueRef)]) -> bool {
    !entries.is_empty() && entries.windows(2).all(|w| w[0].0 < w[1].0)
}

fn branch_sorted_unique(entries: &[(Vec<u8>, Hash)]) -> bool {
    !entries.is_empty() && entries.windows(2).all(|w| w[0].0 < w[1].0)
}

/// Smallest key strictly greater than every key starting with `prefix`, or
/// `None` when `prefix` is empty or all `0xFF` (no upper bound).
fn prefix_upper(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.last_mut() {
        if *last < 0xFF {
            *last += 1;
            return Some(upper);
        }
        upper.pop();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_store::BlobStore;
    use crate::object_store::ObjectStore;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    use tempfile::TempDir;

    fn store(tmp: &TempDir) -> StateStore {
        // As in a database, where the stores' small packs are merged.
        std::fs::create_dir_all(tmp.path().join("meta")).unwrap();
        let objects = ObjectStore::new(tmp.path().join("objects"));
        objects.ensure_dir().unwrap();
        let blobs = BlobStore::new(tmp.path().join("blobs"));
        blobs.ensure_dir().unwrap();
        StateStore::new(objects, blobs, [7; 32])
    }

    /// Rebuild the canonical root for `model` directly — the oracle incremental
    /// writes must match.
    fn oracle_root(s: &StateStore, model: &BTreeMap<Vec<u8>, Vec<u8>>) -> Option<Hash> {
        let entries: Vec<(Vec<u8>, ValueRef)> = model
            .iter()
            .map(|(k, v)| (k.clone(), s.encode_value(v).unwrap()))
            .collect();
        s.build_from_sorted(entries).unwrap()
    }

    #[test]
    fn a_walk_past_another_state_reads_only_what_is_new() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let keys: Vec<Vec<u8>> = (0..3000).map(|i| format!("k{i:05}").into_bytes()).collect();
        let pairs: Vec<(&[u8], &[u8])> = keys.iter().map(|k| (k.as_slice(), &b"v"[..])).collect();
        let r1 = s.set_many(s.empty_root().unwrap(), &pairs).unwrap();
        let r2 = s.set(r1, b"k00007", b"w").unwrap();

        let mut walked = HashSet::new();
        let mut reached = s.reachable_past(r1, &mut walked).unwrap();
        let new = s.reachable_past(r2, &mut walked).unwrap();
        let whole = s.reachable_from(r2).unwrap();
        assert!(
            new.len() * 4 < whole.len(),
            "{} of {}",
            new.len(),
            whole.len()
        );
        reached.extend(new);
        assert!(whole.iter().all(|h| reached.contains(h)));
    }

    /// A batch into a populated tree writes only nodes its final tree uses,
    /// not each key's superseded path.
    #[test]
    fn batch_writes_only_reachable_nodes() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let count = || walkdir_count(&tmp.path().join("objects"));
        let base: Vec<(Vec<u8>, Vec<u8>)> = (0..2000u32)
            .map(|i| (format!("a{i:05}").into_bytes(), b"v".to_vec()))
            .collect();
        let pairs: Vec<(&[u8], &[u8])> = base
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();
        let r1 = s.set_many(s.empty_root().unwrap(), &pairs).unwrap();
        let before = count();
        let batch: Vec<(Vec<u8>, Vec<u8>)> = (0..1000u32)
            .map(|i| (format!("b{i:05}").into_bytes(), b"w".to_vec()))
            .collect();
        let pairs: Vec<(&[u8], &[u8])> = batch
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();
        let r2 = s.set_many(r1, &pairs).unwrap();
        let written = count() - before;
        let reachable = s.reachable_from(r2).unwrap().len();
        assert!(
            written <= reachable,
            "wrote {written} objects for a tree of {reachable}"
        );

        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = base.into_iter().collect();
        model.extend(batch);
        let manifest = s.load_manifest_or_empty(r2).unwrap();
        assert_eq!(manifest.root, oracle_root(&s, &model));
    }

    fn walkdir_count(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| {
                        if e.path().is_dir() {
                            walkdir_count(&e.path())
                        } else {
                            1
                        }
                    })
                    .sum()
            })
            .unwrap_or(0)
    }

    #[test]
    fn empty_root_get_none() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let root = s.empty_root().unwrap();
        assert_eq!(s.get(root, b"missing").unwrap(), None);
    }

    #[test]
    fn set_get_overwrite_delete() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let r0 = s.empty_root().unwrap();
        let r1 = s.set(r0, b"k", b"v1").unwrap();
        assert_eq!(s.get(r1, b"k").unwrap(), Some(b"v1".to_vec()));
        let r2 = s.set(r1, b"k", b"v2").unwrap();
        assert_eq!(s.get(r2, b"k").unwrap(), Some(b"v2".to_vec()));
        // old root still readable
        assert_eq!(s.get(r1, b"k").unwrap(), Some(b"v1".to_vec()));
        let r3 = s.del(r2, b"k").unwrap();
        assert_eq!(s.get(r3, b"k").unwrap(), None);
        // emptied state returns to the canonical empty root
        assert_eq!(r3, r0);
    }

    #[test]
    fn large_value_round_trips_via_blob() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let r0 = s.empty_root().unwrap();
        let big = vec![7u8; INLINE_VALUE_MAX + 100];
        let r1 = s.set(r0, b"k", &big).unwrap();
        assert_eq!(s.get(r1, b"k").unwrap(), Some(big));
    }

    #[test]
    fn many_keys_read_back() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let mut root = s.empty_root().unwrap();
        for i in 0..2000u32 {
            root = s.set(root, format!("key_{i:05}").as_bytes(), b"v").unwrap();
        }
        for i in 0..2000u32 {
            assert_eq!(
                s.get(root, format!("key_{i:05}").as_bytes()).unwrap(),
                Some(b"v".to_vec())
            );
        }
        assert_eq!(s.get(root, b"key_99999").unwrap(), None);
    }

    #[test]
    fn insertion_order_independent_root() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let r0 = s.empty_root().unwrap();
        let keys: Vec<String> = (0..200).map(|i| format!("k{i:04}")).collect();
        let forward = {
            let mut r = r0;
            for k in &keys {
                r = s.set(r, k.as_bytes(), b"v").unwrap();
            }
            r
        };
        let reverse = {
            let mut r = r0;
            for k in keys.iter().rev() {
                r = s.set(r, k.as_bytes(), b"v").unwrap();
            }
            r
        };
        assert_eq!(forward, reverse);
    }

    #[test]
    fn bulk_build_matches_sequential_root() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let r0 = s.empty_root().unwrap();
        let pairs: Vec<(Vec<u8>, Vec<u8>)> = (0..500)
            .map(|i| {
                (
                    format!("key_{i:05}").into_bytes(),
                    format!("v{i}").into_bytes(),
                )
            })
            .collect();
        let refs: Vec<(&[u8], &[u8])> = pairs
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();

        let bulk = s.set_many(r0, &refs).unwrap();
        let mut seq = r0;
        for (k, v) in &pairs {
            seq = s.set(seq, k, v).unwrap();
        }
        assert_eq!(bulk, seq, "set_many bulk build diverged from sequential");
    }

    #[test]
    fn proofs_membership_and_non_membership() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let mut root = s.empty_root().unwrap();
        for i in 0..1000u32 {
            root = s.set(root, format!("key_{i:05}").as_bytes(), b"v").unwrap();
        }
        let present = s.proof(root, b"key_00042").unwrap();
        assert!(matches!(present.outcome, StateOutcome::Found(_)));
        assert!(s.verify_proof(root, b"key_00042", &present));

        let absent = s.proof(root, b"key_99999").unwrap();
        assert_eq!(absent.outcome, StateOutcome::Missing);
        assert!(s.verify_proof(root, b"key_99999", &absent));

        // O(log_B n): a 1000-key tree proves in a handful of nodes, not 1000.
        assert!(
            absent.path.len() <= 6,
            "proof path was {} nodes",
            absent.path.len()
        );
    }

    /// The offline path must accept exactly what the store-backed path
    /// accepts, without touching the store.
    #[test]
    fn offline_verify_matches_store_verify() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let mut root = s.empty_root().unwrap();
        for i in 0..500u32 {
            root = s.set(root, format!("key_{i:05}").as_bytes(), b"v").unwrap();
        }
        for probe in [b"key_00042".as_slice(), b"key_99999", b"", b"zzz"] {
            let p = s.proof(root, probe).unwrap();
            assert_eq!(
                p.verify(root, probe),
                s.verify_proof(root, probe, &p),
                "offline and store-backed verdicts diverged for {probe:?}"
            );
            assert!(p.verify(root, probe));
        }
        // Empty state.
        let empty = s.empty_root().unwrap();
        let p = s.proof(empty, b"k").unwrap();
        assert!(p.verify(empty, b"k"));
    }

    /// Offline verification must anchor to the state root it is handed, not
    /// to whatever root the proof claims for itself.
    #[test]
    fn offline_verify_rejects_wrong_state_root_and_tampering() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let mut root = s.empty_root().unwrap();
        for i in 0..200u32 {
            root = s.set(root, format!("key_{i:05}").as_bytes(), b"v").unwrap();
        }
        let other = s.set(root, b"extra", b"v").unwrap();

        let p = s.proof(root, b"key_00100").unwrap();
        assert!(p.verify(root, b"key_00100"));
        // Same proof, different state root: the rebuilt manifest no longer
        // hashes to the root, so it must fail without any store lookup.
        assert!(!p.verify(other, b"key_00100"));

        let mut forged = p.clone();
        forged.outcome = StateOutcome::Missing;
        assert!(!forged.verify(root, b"key_00100"));

        let mut truncated = p.clone();
        if truncated.path.len() > 1 {
            truncated.path.pop();
            assert!(!truncated.verify(root, b"key_00100"));
        }

        let mut relabelled = p.clone();
        relabelled.manifest_schema_version += 1;
        assert!(!relabelled.verify(root, b"key_00100"));
    }

    #[test]
    fn proof_for_empty_root_missing() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let r = s.empty_root().unwrap();
        let p = s.proof(r, b"k").unwrap();
        assert_eq!(p.outcome, StateOutcome::Missing);
        assert!(p.path.is_empty());
        assert!(s.verify_proof(r, b"k", &p));
    }

    #[test]
    fn scan_prefix_returns_sorted_matches() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let mut r = s.empty_root().unwrap();
        for k in [
            b"p/3".as_slice(),
            b"p/1",
            b"q/9",
            b"p/2",
            b"a",
            b"p/10",
            b"zzz",
        ] {
            r = s.set(r, k, b"v").unwrap();
        }
        let keys: Vec<Vec<u8>> = s
            .scan_prefix(r, b"p/")
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(
            keys,
            vec![
                b"p/1".to_vec(),
                b"p/10".to_vec(),
                b"p/2".to_vec(),
                b"p/3".to_vec()
            ]
        );
    }

    #[test]
    fn scan_prefix_empty_returns_all_sorted() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let mut r = s.empty_root().unwrap();
        let mut expected: Vec<Vec<u8>> = Vec::new();
        for i in 0..300u32 {
            let k = format!("k{i:04}").into_bytes();
            r = s.set(r, &k, b"v").unwrap();
            expected.push(k);
        }
        expected.sort();
        let got: Vec<Vec<u8>> = s
            .scan_prefix(r, b"")
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn load_missing_root_errors() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        assert!(s.get(Hash::zero(), b"k").is_err());
    }

    #[test]
    fn empty_root_is_memoized_and_skips_redundant_writes() {
        use crate::cas::CasStore;
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let h1 = s.empty_root().unwrap();
        let cas = CasStore::new(tmp.path().join("objects"));
        assert!(cas.exists(h1));
        cas.shred_many(&[h1], false).unwrap();
        let h2 = s.empty_root().unwrap();
        assert_eq!(h1, h2);
        assert!(
            !cas.exists(h1),
            "empty_root re-stored — memoization bypassed"
        );
    }

    /// Golden vector: locks the on-disk node/manifest encoding. A change here
    /// means the byte format moved — update intentionally, never to make a
    /// failing test pass.
    #[test]
    fn golden_root_hash() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let mut root = s.empty_root().unwrap();
        for (k, v) in [
            (b"alpha".as_slice(), b"1".as_slice()),
            (b"bravo", b"2"),
            (b"charlie", b"3"),
            (b"delta", b"4"),
        ] {
            root = s.set(root, k, v).unwrap();
        }
        assert_eq!(
            root.to_string(),
            "45032922d678a5577ec2256f5742e1f73c86a543c4520f6b7637f108c7052a17",
            "state root format changed"
        );
    }

    fn random_property(seed: u64) {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let mut rng = StdRng::seed_from_u64(seed);
        let mut root = s.empty_root().unwrap();
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let keys: Vec<Vec<u8>> = (0..40).map(|i| format!("k{i:03}").into_bytes()).collect();

        for _ in 0..400 {
            let k = keys[rng.gen_range(0..keys.len())].clone();
            if rng.gen_range(0..3) < 2 {
                let v = format!("v{}", rng.gen_range(0..1000)).into_bytes();
                root = s.set(root, &k, &v).unwrap();
                model.insert(k.clone(), v);
            } else {
                root = s.del(root, &k).unwrap();
                model.remove(&k);
            }
            // Incremental root must equal the from-scratch canonical build.
            let manifest_root = s.load_manifest_or_empty(root).unwrap().root;
            assert_eq!(
                manifest_root,
                oracle_root(&s, &model),
                "incremental diverged from canonical"
            );
            // Every probe reads correctly and its proof verifies.
            for probe in &keys {
                assert_eq!(s.get(root, probe).unwrap(), model.get(probe).cloned());
                let p = s.proof(root, probe).unwrap();
                assert!(s.verify_proof(root, probe, &p));
            }
        }
    }

    /// `random_property`'s 40-key set chunks into a single leaf, so it can never
    /// exercise a delete that removes the boundary *between* two leaves. This
    /// uses a key set large enough to span several.
    #[test]
    fn deletes_stay_canonical_across_leaf_boundaries() {
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let mut rng = StdRng::seed_from_u64(7);
        let mut root = s.empty_root().unwrap();
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let keys: Vec<Vec<u8>> = (0..500).map(|i| format!("k{i:05}").into_bytes()).collect();

        for k in &keys {
            root = s.set(root, k, b"v").unwrap();
            model.insert(k.clone(), b"v".to_vec());
        }
        let top = s
            .load_manifest_or_empty(root)
            .unwrap()
            .root
            .expect("populated tree has a root node");
        assert!(
            matches!(s.load_node(top).unwrap().items, NodeItems::Branch(_)),
            "test needs a multi-node tree to exercise sibling merges"
        );

        for _ in 0..50 {
            let k = keys[rng.gen_range(0..keys.len())].clone();
            root = s.del(root, &k).unwrap();
            model.remove(&k);
            assert_eq!(
                s.load_manifest_or_empty(root).unwrap().root,
                oracle_root(&s, &model),
                "delete left a tree a fresh build would not produce"
            );
        }
        for k in &keys {
            assert_eq!(s.get(root, k).unwrap(), model.get(k).cloned());
            let p = s.proof(root, k).unwrap();
            assert!(s.verify_proof(root, k, &p));
        }
    }

    #[test]
    fn boundary_key_changes_the_tree_not_the_contents() {
        let tmp = TempDir::new().unwrap();
        let a = store(&tmp);
        let objects = ObjectStore::new(tmp.path().join("objects"));
        let b = StateStore::new(objects, BlobStore::new(tmp.path().join("blobs")), [9; 32]);
        let (mut ra, mut rb) = (a.empty_root().unwrap(), b.empty_root().unwrap());
        let keys: Vec<Vec<u8>> = (0..2000).map(|i| format!("k{i:05}").into_bytes()).collect();
        for k in &keys {
            ra = a.set(ra, k, b"v").unwrap();
            rb = b.set(rb, k, b"v").unwrap();
        }
        // Different cuts give different roots; lookups and proofs are unaffected.
        assert_ne!(ra, rb);
        for k in keys.iter().step_by(97) {
            assert_eq!(b.get(rb, k).unwrap().as_deref(), Some(&b"v"[..]));
            assert!(b.proof(rb, k).unwrap().verify(rb, k));
        }
    }

    /// A key whose `key_level` is 2 or more terminated a node at *every* level
    /// below it, so deleting it needs a merge at each of those levels, not just
    /// the leaf. These keys occur at a rate of about 2^-10, so a small corpus
    /// contains none and a random-delete test almost never picks one.
    #[test]
    fn deletes_of_high_level_boundary_keys_stay_canonical() {
        // Level assignment is a hash, so scan for qualifying keys rather than
        // assuming a corpus contains any, then build a window around them.
        let tmp = TempDir::new().unwrap();
        let s = store(&tmp);
        let name = |i: usize| format!("k{i:06}").into_bytes();
        let deep_idx: Vec<usize> = (0..200_000)
            .filter(|&i| s.key_level(&name(i)) >= 2)
            .collect();
        let pivot = *deep_idx.first().expect("some key must land at level 2+");
        let lo = pivot.saturating_sub(1500);
        let hi = pivot + 1500;

        let mut root = s.empty_root().unwrap();
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let keys: Vec<Vec<u8>> = (lo..hi).map(name).collect();
        for k in &keys {
            root = s.set(root, k, b"v").unwrap();
            model.insert(k.clone(), b"v".to_vec());
        }

        let deep: Vec<Vec<u8>> = keys
            .iter()
            .filter(|k| s.key_level(k) >= 2)
            .cloned()
            .collect();
        assert!(
            !deep.is_empty(),
            "corpus must contain a level-2+ boundary to exercise the nested merge"
        );
        for k in &deep {
            let level = s.key_level(k);
            root = s.del(root, k).unwrap();
            model.remove(k);
            assert_eq!(
                s.load_manifest_or_empty(root).unwrap().root,
                oracle_root(&s, &model),
                "deleting a level-{level} boundary left a non-canonical tree"
            );
        }
        for k in &keys {
            assert_eq!(s.get(root, k).unwrap(), model.get(k).cloned());
        }
    }

    macro_rules! prop_test {
        ($name:ident, $seed:expr) => {
            #[test]
            fn $name() {
                random_property($seed);
            }
        };
    }
    prop_test!(property_seed_1, 1);
    prop_test!(property_seed_2, 2);
    prop_test!(property_seed_3, 3);
    prop_test!(property_seed_4, 4);
    prop_test!(property_seed_5, 5);

    /// Forged proofs must be rejected.
    mod adversarial {
        use super::*;

        fn setup() -> (TempDir, StateStore, StateRoot) {
            let tmp = TempDir::new().unwrap();
            let s = store(&tmp);
            let mut root = s.empty_root().unwrap();
            for i in 0..500u32 {
                root = s.set(root, format!("key_{i:05}").as_bytes(), b"v").unwrap();
            }
            (tmp, s, root)
        }

        #[test]
        fn forged_found_for_absent_key_rejected() {
            let (_t, s, root) = setup();
            let mut p = s.proof(root, b"absent").unwrap();
            assert_eq!(p.outcome, StateOutcome::Missing);
            p.outcome = StateOutcome::Found(crate::hash::hash_typed(b"blob:", b"fake"));
            assert!(!s.verify_proof(root, b"absent", &p));
        }

        #[test]
        fn forged_missing_for_present_key_rejected() {
            let (_t, s, root) = setup();
            let mut p = s.proof(root, b"key_00100").unwrap();
            assert!(matches!(p.outcome, StateOutcome::Found(_)));
            p.outcome = StateOutcome::Missing;
            assert!(!s.verify_proof(root, b"key_00100", &p));
        }

        #[test]
        fn wrong_root_anchor_rejected() {
            let (_t, s, root) = setup();
            let mut p = s.proof(root, b"key_00100").unwrap();
            p.root = Some(crate::hash::hash_typed(b"forged:", b"root"));
            assert!(!s.verify_proof(root, b"key_00100", &p));
        }

        #[test]
        fn tampered_leaf_rejected() {
            let (_t, s, root) = setup();
            let mut p = s.proof(root, b"key_00100").unwrap();
            if let NodeItems::Leaf(entries) = &mut p.path.last_mut().unwrap().items {
                entries[0].1 = ValueRef::Inline(b"forged".to_vec());
            }
            assert!(!s.verify_proof(root, b"key_00100", &p));
        }

        #[test]
        fn truncated_path_rejected() {
            let (_t, s, root) = setup();
            let mut p = s.proof(root, b"key_00100").unwrap();
            if p.path.len() > 1 {
                p.path.pop();
                assert!(!s.verify_proof(root, b"key_00100", &p));
            }
        }
    }
}
