//! ML-DSA-65 (FIPS 204) [`CommitSigner`]/[`CommitVerifier`] implementation.
//! Key file: 64 hex chars (32-byte seed), mode 0600; `<key>.pub` holds the
//! public key hex. A commit signature carries its public key and `key_id` is
//! the key's fingerprint; `verify_commit_signature` checks only
//! self-consistency, so attribution needs a caller-supplied key.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use ml_dsa::signature::digest::Update;
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Seed, Signature, Signer, SigningKey, VerifyingKey,
};
use zeroize::Zeroizing;

use crate::commit::{Commit, CommitHash, CommitSignature, CommitSigner, CommitVerifier};
use crate::hash::{Hash, hash_typed};
use crate::manifest::SignedRequest;

pub const SIGNATURE_SCHEME: &str = "ml-dsa-65";
/// Encoded ML-DSA-65 signature length.
pub const SIGNATURE_LEN: usize = 3309;
const KEY_ID_TAG: &[u8] = b"public_key:";

/// `ml-dsa-65:<fingerprint>` for an encoded public key.
pub fn key_id(public: &[u8]) -> String {
    format!("{SIGNATURE_SCHEME}:{}", hash_typed(KEY_ID_TAG, public))
}

/// Where [`generate_keypair_file`] writes the public key for `key`.
pub fn public_key_path(key: &Path) -> PathBuf {
    let mut p = key.as_os_str().to_owned();
    p.push(".pub");
    PathBuf::from(p)
}

/// Generate a keypair; writes the seed to `path` and the public key hex to
/// `<path>.pub`, returns the public hex.
pub fn generate_keypair_file(path: &Path) -> Result<String> {
    let pub_path = public_key_path(path);
    for p in [path, pub_path.as_path()] {
        if p.exists() {
            bail!("refusing to overwrite existing key {}", p.display());
        }
    }
    let seed = Zeroizing::new(crate::encryption::utils::random_bytes(32)?);
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        seed.as_slice()
            .try_into()
            .expect("random_bytes(32) returns 32 bytes"),
    );
    let public_hex = MlDsaSigner::from_seed(&seed).public_key_hex();

    let body = Zeroizing::new(format!("{}\n", hex::encode(seed.as_slice())));
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    crate::atomic::write_atomic_private(path, body.as_bytes())
        .with_context(|| format!("writing key file {}", path.display()))?;
    crate::atomic::write_atomic(&pub_path, format!("{public_hex}\n").as_bytes())
        .with_context(|| format!("writing public key {}", pub_path.display()))?;
    Ok(public_hex)
}

pub struct MlDsaSigner {
    key: SigningKey<MlDsa65>,
    public: Vec<u8>,
}

impl MlDsaSigner {
    pub fn from_seed_file(path: &Path) -> Result<Self> {
        let raw = Zeroizing::new(
            fs::read_to_string(path)
                .with_context(|| format!("reading signing key {}", path.display()))?,
        );
        let seed = Zeroizing::new(
            hex::decode(raw.trim()).map_err(|_| anyhow!("signing key file is not valid hex"))?,
        );
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            seed.as_slice()
                .try_into()
                .map_err(|_| anyhow!("signing key must be a 32-byte hex seed"))?,
        );
        Ok(Self::from_seed(&seed))
    }

    fn from_seed(seed: &[u8; 32]) -> Self {
        let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
        let public = key.verifying_key().encode().as_slice().to_vec();
        Self { key, public }
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(&self.public)
    }

    pub fn key_id(&self) -> String {
        key_id(&self.public)
    }

    /// Deterministic ML-DSA with an empty context: equal payloads sign alike.
    pub fn sign_bytes(&self, payload: &[u8]) -> Vec<u8> {
        self.key.sign(payload).encode().as_slice().to_vec()
    }
}

impl CommitSigner for MlDsaSigner {
    fn sign(&self, payload_hash: Hash, _commit: &Commit) -> Result<CommitSignature> {
        Ok(CommitSignature {
            scheme: SIGNATURE_SCHEME.into(),
            key_id: Some(self.key_id()),
            public_key: self.public.clone(),
            signature: self.sign_bytes(payload_hash.as_bytes()),
        })
    }
}

pub struct MlDsaVerifier {
    key: VerifyingKey<MlDsa65>,
    public: Vec<u8>,
}

impl MlDsaVerifier {
    pub fn from_public_hex(public_hex: &str) -> Result<Self> {
        let bytes =
            hex::decode(public_hex.trim()).map_err(|_| anyhow!("public key is not valid hex"))?;
        Self::from_public_bytes(&bytes)
    }

    pub fn from_public_bytes(bytes: &[u8]) -> Result<Self> {
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(bytes)
            .map_err(|_| anyhow!("ml-dsa-65 public key must be 1952 bytes"))?;
        Ok(Self {
            key: VerifyingKey::decode(&enc),
            public: bytes.to_vec(),
        })
    }

    pub fn key_id(&self) -> String {
        key_id(&self.public)
    }

    /// Raw signature check; checkpoints sign payload hashes, not commits.
    pub fn verify_raw(&self, payload: &[u8], signature: &[u8]) -> Result<()> {
        let sig = parse_signature(signature)?;
        if !self.key.verify_with_context(payload, &[], &sig) {
            bail!("ml-dsa-65 signature verification failed");
        }
        Ok(())
    }

    /// [`Self::verify_raw`], returning the message's µ so the signature can be
    /// re-checked later by [`Self::verify_mu`] without the message.
    pub fn verify_message(&self, message: &[u8], signature: &[u8]) -> Result<Vec<u8>> {
        self.verify_raw(message, signature)?;
        let mu = self
            .key
            .compute_mu(
                |h| {
                    h.update(message);
                    Ok(())
                },
                &[],
            )
            .map_err(|_| anyhow!("computing ml-dsa-65 mu"))?;
        Ok(mu.as_slice().to_vec())
    }

    pub fn verify_mu(&self, mu: &[u8], signature: &[u8]) -> Result<()> {
        let sig = parse_signature(signature)?;
        let mu = mu
            .try_into()
            .map_err(|_| anyhow!("ml-dsa-65 mu must be 64 bytes"))?;
        if !self.key.verify_mu(&mu, &sig) {
            bail!("ml-dsa-65 signature verification failed");
        }
        Ok(())
    }
}

fn parse_signature(bytes: &[u8]) -> Result<Signature<MlDsa65>> {
    Signature::<MlDsa65>::try_from(bytes).map_err(|_| anyhow!("malformed ml-dsa-65 signature"))
}

/// Check a recorded request signature under the client's key.
pub fn verify_request(request: &SignedRequest, client: &MlDsaVerifier) -> Result<()> {
    if request.key_id != client.key_id() {
        bail!("request signed by {}, not the given key", request.key_id);
    }
    client.verify_mu(&request.mu, &request.signature)
}

impl CommitVerifier for MlDsaVerifier {
    fn verify(&self, _commit_hash: CommitHash, commit: &Commit, payload_hash: Hash) -> Result<()> {
        let sig = commit
            .signature
            .as_ref()
            .ok_or_else(|| anyhow!("commit is not signed"))?;
        if sig.scheme != SIGNATURE_SCHEME {
            bail!(
                "unexpected signature scheme '{}' (expected {SIGNATURE_SCHEME})",
                sig.scheme
            );
        }
        self.verify_raw(payload_hash.as_bytes(), &sig.signature)
    }
}

/// Check a commit's own signature offline: the payload hash must match the
/// body, the key id must name the carried key, and the signature must verify
/// under it. Returns that key id, or `None` for an unsigned commit.
pub fn verify_commit_signature(commit: &Commit) -> Result<Option<String>> {
    let Some(sig) = &commit.signature else {
        return Ok(None);
    };
    let expected = commit.unsigned_payload_hash()?;
    if commit.payload_hash != Some(expected) {
        bail!("commit payload_hash does not match its body");
    }
    let id = key_id(&sig.public_key);
    if sig.key_id.as_deref() != Some(id.as_str()) {
        bail!("commit key id does not name its public key");
    }
    MlDsaVerifier::from_public_bytes(&sig.public_key)?.verify(Hash([0; 32]), commit, expected)?;
    Ok(Some(id))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::blob_store::BlobStore;
    use crate::commit::CommitStore;
    use crate::object_store::ObjectStore;
    use crate::state::StateStore;

    fn stores(tmp: &TempDir) -> (CommitStore, StateStore) {
        let objects = ObjectStore::new(tmp.path().join("objects"));
        objects.ensure_dir().unwrap();
        let blobs = BlobStore::new(tmp.path().join("blobs"));
        blobs.ensure_dir().unwrap();
        let state = StateStore::new(objects.clone(), blobs, [7; 32]);
        (CommitStore::new(objects), state)
    }

    #[test]
    fn commit_signatures_verify_offline_and_reject_tampering() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("server.key");
        let public_hex = generate_keypair_file(&key_path).unwrap();
        let (mut cs, state) = stores(&tmp);
        cs.set_signer(std::sync::Arc::new(
            MlDsaSigner::from_seed_file(&key_path).unwrap(),
        ));
        let root = state.empty_root().unwrap();
        let h = cs
            .create_commit(vec![], root, vec![], "key:agent".into(), "m".into())
            .unwrap();
        let commit = cs.get_commit(h).unwrap();
        let public = hex::decode(&public_hex).unwrap();
        assert_eq!(
            verify_commit_signature(&commit).unwrap(),
            Some(key_id(&public))
        );

        let mut edited = commit.clone();
        edited.message = "rewritten".into();
        assert!(verify_commit_signature(&edited).is_err());
        let mut resealed = edited.clone();
        resealed.payload_hash = Some(resealed.unsigned_payload_hash().unwrap());
        assert!(verify_commit_signature(&resealed).is_err());
    }

    #[test]
    fn keygen_sign_verify_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("agent.key");
        let public_hex = generate_keypair_file(&key_path).unwrap();

        let signer = MlDsaSigner::from_seed_file(&key_path).unwrap();
        assert_eq!(signer.public_key_hex(), public_hex);

        let (cs, state) = stores(&tmp);
        let root = state.empty_root().unwrap();
        let h = cs
            .create_signed_commit(&signer, vec![], root, vec![], "agent".into(), "m".into())
            .unwrap();

        let verifier = MlDsaVerifier::from_public_hex(&public_hex).unwrap();
        cs.verify_commit_with(h, &verifier).unwrap();
    }

    #[test]
    fn wrong_public_key_rejects() {
        let tmp = TempDir::new().unwrap();
        let key_a = tmp.path().join("a.key");
        let key_b = tmp.path().join("b.key");
        let _pub_a = generate_keypair_file(&key_a).unwrap();
        let pub_b = generate_keypair_file(&key_b).unwrap();

        let signer = MlDsaSigner::from_seed_file(&key_a).unwrap();
        let (cs, state) = stores(&tmp);
        let root = state.empty_root().unwrap();
        let h = cs
            .create_signed_commit(&signer, vec![], root, vec![], "agent".into(), "m".into())
            .unwrap();

        let wrong = MlDsaVerifier::from_public_hex(&pub_b).unwrap();
        assert!(cs.verify_commit_with(h, &wrong).is_err());
    }

    #[test]
    fn seed_derives_the_fips204_key_node_derives() {
        use sha2::{Digest, Sha256};
        let public = MlDsaSigner::from_seed(&[7; 32]).public;
        assert_eq!(
            hex::encode(Sha256::digest(&public)),
            "d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa"
        );
    }

    #[test]
    fn keygen_refuses_overwrite() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("k");
        generate_keypair_file(&key_path).unwrap();
        assert!(generate_keypair_file(&key_path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("k");
        generate_keypair_file(&key_path).unwrap();
        let mode = fs::metadata(&key_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
