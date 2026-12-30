use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use serde::{Serialize, de::DeserializeOwned};

use crate::canonical::{from_cbor, to_cbor};
use crate::cas::CasStore;
use crate::compression;
use crate::encryption::EncryptionRuntime;
use crate::hash::{Hash, hash_typed};

#[derive(Clone, Debug)]
pub struct ObjectStore {
    cas: CasStore,
    compress: bool,
    encryption: Option<Arc<EncryptionRuntime>>,
}

impl ObjectStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            cas: CasStore::new(root),
            compress: false,
            encryption: None,
        }
    }

    pub fn with_runtime_options(
        root: impl Into<PathBuf>,
        compress: bool,
        encryption: Option<Arc<EncryptionRuntime>>,
    ) -> Self {
        Self {
            cas: CasStore::new(root),
            compress,
            encryption,
        }
    }

    pub fn compress(&self) -> bool {
        self.compress
    }

    pub fn ensure_dir(&self) -> Result<()> {
        self.cas.ensure_dir()
    }

    pub fn put_typed_bytes(&self, tag: &[u8], bytes: &[u8]) -> Result<Hash> {
        // Hash is always over the canonical (uncompressed, unencrypted) bytes.
        let hash = hash_typed(tag, bytes);
        let framed = compression::frame(bytes, self.compress)?;
        let stored = match &self.encryption {
            Some(runtime) => runtime.encrypt(&framed, hash.as_bytes())?,
            None => framed,
        };
        self.cas.put_existing_hash(hash, &stored)?;
        Ok(hash)
    }

    pub fn get_bytes(&self, hash: Hash) -> Result<Vec<u8>> {
        let raw = self.cas.get(hash)?;
        let after_decrypt = match &self.encryption {
            Some(runtime) => runtime.decrypt(&raw, hash.as_bytes())?,
            None => raw,
        };
        Ok(compression::unframe(&after_decrypt)?.into_owned())
    }

    /// Typed read. Always re-derives the address from the bytes: commits,
    /// manifests and checkpoints are small, and trusting the filename here
    /// would let a swapped CAS file be returned under another object's hash.
    pub fn get_typed_bytes(&self, tag: &[u8], hash: Hash) -> Result<Vec<u8>> {
        let raw = self.cas.get(hash)?;
        let after_decrypt = match &self.encryption {
            Some(runtime) => runtime.decrypt(&raw, hash.as_bytes())?,
            None => raw,
        };
        let bytes = compression::unframe(&after_decrypt)?;
        let computed = hash_typed(tag, &bytes);
        if computed != hash {
            return Err(anyhow!(
                "object hash mismatch for {} (computed {})",
                hash,
                computed
            ));
        }
        Ok(bytes.into_owned())
    }

    pub(crate) fn cas(&self) -> &CasStore {
        &self.cas
    }

    /// Read every pack's index again; fails on one that cannot be read.
    pub fn reload(&self) -> Result<()> {
        self.cas.reload()
    }

    pub fn exists(&self, hash: Hash) -> bool {
        self.cas.exists(hash)
    }

    pub fn put_serialized<T: Serialize>(&self, tag: &[u8], value: &T) -> Result<Hash> {
        let bytes = to_cbor(value)?;
        self.put_typed_bytes(tag, &bytes)
    }

    pub fn get_deserialized<T: DeserializeOwned>(&self, hash: Hash) -> Result<T> {
        let bytes = self.get_bytes(hash)?;
        from_cbor(&bytes)
    }

    pub fn get_deserialized_typed<T: DeserializeOwned>(&self, tag: &[u8], hash: Hash) -> Result<T> {
        let bytes = self.get_typed_bytes(tag, hash)?;
        from_cbor(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
    use tempfile::TempDir;

    use super::*;
    use crate::hash::hash_typed;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Obj {
        x: u32,
    }

    #[test]
    fn object_store_serialized_roundtrip() {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::new(dir.path());
        store.ensure_dir().unwrap();

        let hash = store.put_serialized(b"manifest:", &Obj { x: 7 }).unwrap();
        let out: Obj = store.get_deserialized_typed(b"manifest:", hash).unwrap();
        assert_eq!(out.x, 7);
    }

    #[test]
    fn object_store_is_deterministic_for_same_object() {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::new(dir.path());
        store.ensure_dir().unwrap();

        let a = store.put_serialized(b"manifest:", &Obj { x: 1 }).unwrap();
        let b = store.put_serialized(b"manifest:", &Obj { x: 1 }).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn object_store_domain_separator_changes_hash() {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::new(dir.path());
        store.ensure_dir().unwrap();

        let bytes = crate::canonical::to_cbor(&Obj { x: 1 }).unwrap();
        let a = store.put_typed_bytes(b"manifest:", &bytes).unwrap();
        let b = store.put_typed_bytes(b"commit:", &bytes).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn typed_read_verification_detects_corruption() {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::new(dir.path());
        store.ensure_dir().unwrap();

        let hash = store.put_serialized(b"manifest:", &Obj { x: 7 }).unwrap();

        CasStore::new(dir.path()).damage(hash);

        assert!(
            store
                .get_deserialized_typed::<Obj>(b"manifest:", hash)
                .is_err()
        );
    }

    #[test]
    fn typed_hash_matches_expected() {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::new(dir.path());
        store.ensure_dir().unwrap();

        let bytes = crate::canonical::to_cbor(&Obj { x: 9 }).unwrap();
        let expected = hash_typed(b"commit:", &bytes);
        let h = store.put_typed_bytes(b"commit:", &bytes).unwrap();
        assert_eq!(h, expected);
    }
}
