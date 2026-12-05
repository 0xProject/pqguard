use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::{Address, B256};
use subtle::ConstantTimeEq;

use crate::bgs::{
    build_all_bucket_roots, build_bucket_root_par, compute_outer_root, sign_with_bucket_roots,
};
use crate::context::{LocalSecrets, MasterSeed, SigningContext};
use crate::error::SignerError;
use crate::params::{Root, Signature, Value, N, NUM_BUCKETS, PROFILE_ID};

const CACHE_MAGIC: &[u8; 8] = b"PQGBC001";
const CACHE_HEADER_LEN: usize = 84;
const CACHE_PAYLOAD_LEN: usize = NUM_BUCKETS * N;
pub const CACHE_FILE_LEN: usize = CACHE_HEADER_LEN + CACHE_PAYLOAD_LEN;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Public self-authenticating cache holding the `1,024` 16-byte bucket roots for one `SigningContext`.
///
/// The cache contains no secret material and verifies against a 16-byte root in `1,023` hashes (`< 1` ms).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketCache {
    pub context: SigningContext,
    pub bucket_roots: Box<[Value; NUM_BUCKETS]>,
}

impl BucketCache {
    pub fn build(secrets: &LocalSecrets, context: SigningContext) -> Result<Self, SignerError> {
        context.validate()?;
        let bucket_roots = build_all_bucket_roots(secrets, &context)?;
        Ok(Self {
            context,
            bucket_roots,
        })
    }

    pub fn build_from_master(
        master_seed: &MasterSeed,
        context: SigningContext,
    ) -> Result<Self, SignerError> {
        let secrets = master_seed.derive_local_secrets(&context)?;
        Self::build(&secrets, context)
    }

    pub fn compute_root(&self) -> Result<Root, SignerError> {
        let chain_seed = self.context.chain_seed()?;
        Ok(compute_outer_root(&chain_seed, &self.bucket_roots))
    }

    /// Recomputes the outer Merkle root (`1,023` hashes) and checks constant-time equality with `expected_root`.
    pub fn verify(&self, expected_root: &Root) -> Result<Root, SignerError> {
        let actual = self.compute_root()?;
        if bool::from(actual.ct_eq(expected_root)) {
            Ok(actual)
        } else {
            Err(SignerError::RootMismatch {
                expected: *expected_root,
                actual,
            })
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, SignerError> {
        self.context.validate()?;
        let mut out = Vec::with_capacity(CACHE_FILE_LEN);
        out.extend_from_slice(CACHE_MAGIC);
        out.push(PROFILE_ID);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.context.chain_id.to_be_bytes());
        out.extend_from_slice(self.context.safe.as_slice());
        out.extend_from_slice(self.context.guard.as_slice());
        out.extend_from_slice(self.context.signer.as_slice());
        out.extend_from_slice(&self.context.epoch.to_be_bytes());
        debug_assert_eq!(out.len(), CACHE_HEADER_LEN);

        for root in self.bucket_roots.iter() {
            out.extend_from_slice(root);
        }
        debug_assert_eq!(out.len(), CACHE_FILE_LEN);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignerError> {
        if bytes.len() != CACHE_FILE_LEN {
            return Err(SignerError::InvalidCache(format!(
                "expected {CACHE_FILE_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        if &bytes[0..8] != CACHE_MAGIC {
            return Err(SignerError::InvalidCache(
                "unrecognized magic header".into(),
            ));
        }
        if bytes[8] != PROFILE_ID {
            return Err(SignerError::InvalidCache(format!(
                "unsupported profile_id 0x{:02x}",
                bytes[8]
            )));
        }
        if bytes[9..12] != [0u8; 3] {
            return Err(SignerError::InvalidCache(
                "non-zero reserved header bytes".into(),
            ));
        }

        let chain_id = u64::from_be_bytes(bytes[12..20].try_into().expect("8 bytes"));
        let safe = Address::from_slice(&bytes[20..40]);
        let guard = Address::from_slice(&bytes[40..60]);
        let signer = Address::from_slice(&bytes[60..80]);
        let epoch = u32::from_be_bytes(bytes[80..84].try_into().expect("4 bytes"));
        let context = SigningContext::new(chain_id, safe, guard, signer, epoch)?;

        let mut bucket_roots = Box::new([[0u8; N]; NUM_BUCKETS]);
        let payload = &bytes[CACHE_HEADER_LEN..];
        for (i, chunk) in payload.chunks_exact(N).enumerate() {
            bucket_roots[i].copy_from_slice(chunk);
        }

        Ok(Self {
            context,
            bucket_roots,
        })
    }

    /// Writes the cache file atomically via a same-directory temp file, `sync_all`, and rename.
    pub fn save_atomic(&self, path: &Path) -> Result<(), SignerError> {
        let data = self.to_bytes()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let tmp_path = temp_sibling_path(path);
        let write_result = (|| -> std::io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&data)?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, SignerError> {
        let bytes = fs::read(path)?;
        Self::from_bytes(&bytes)
    }
}

fn temp_sibling_path(path: &Path) -> PathBuf {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pqguard_cache");
    let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

/// Synchronized signing handle holding epoch-scoped secrets and a verified `BucketCache`.
pub struct SyncedSigner {
    context: SigningContext,
    secrets: LocalSecrets,
    cache: BucketCache,
    root: Root,
}

impl SyncedSigner {
    /// Synchronizes a signer with an on-chain `(onchain_root, context.epoch)` pair.
    ///
    /// When `cache_path` holds a valid cache matching `context` and `onchain_root`, synchronization
    /// verifies the outer tree (`< 1` ms) and checks bucket `0` against `master_seed` (`O(1)`)
    /// without rebuilding all `1,024` buckets. If the cache is missing or stale, all `1,024`
    /// buckets are rebuilt, checked against `onchain_root`, and saved atomically only on match.
    pub fn sync(
        master_seed: &MasterSeed,
        context: SigningContext,
        onchain_root: Root,
        cache_path: Option<&Path>,
    ) -> Result<Self, SignerError> {
        let (pub_seed, chain_seed) = context.derived_seeds()?;
        let secrets = master_seed.derive_local_secrets(&context)?;

        if let Some(path) = cache_path {
            if let Ok(cache) = BucketCache::load(path) {
                if cache.context == context && cache.verify(&onchain_root).is_ok() {
                    // Checking bucket 0 binds `master_seed` to the authenticated cache in O(1) work.
                    let bk0 = build_bucket_root_par(
                        &secrets,
                        &pub_seed,
                        &chain_seed,
                        context.chain_id,
                        0,
                    );
                    if !bool::from(bk0.ct_eq(&cache.bucket_roots[0])) {
                        return Err(SignerError::SeedRootMismatch);
                    }
                    return Ok(Self {
                        context,
                        secrets,
                        cache,
                        root: onchain_root,
                    });
                }
            }
        }

        let cache = BucketCache::build(&secrets, context)?;
        let root = cache.verify(&onchain_root)?;
        if let Some(path) = cache_path {
            cache.save_atomic(path)?;
        }

        Ok(Self {
            context,
            secrets,
            cache,
            root,
        })
    }

    /// Loads a matching cache (checking bucket `0` against `master_seed`) or builds and saves a fresh cache
    /// when no on-chain root anchor is supplied.
    pub fn open_or_build(
        master_seed: &MasterSeed,
        context: SigningContext,
        cache_path: Option<&Path>,
    ) -> Result<Self, SignerError> {
        let (pub_seed, chain_seed) = context.derived_seeds()?;
        let secrets = master_seed.derive_local_secrets(&context)?;

        if let Some(path) = cache_path {
            if let Ok(cache) = BucketCache::load(path) {
                if cache.context == context {
                    let bk0 = build_bucket_root_par(
                        &secrets,
                        &pub_seed,
                        &chain_seed,
                        context.chain_id,
                        0,
                    );
                    if bool::from(bk0.ct_eq(&cache.bucket_roots[0])) {
                        let root = cache.compute_root()?;
                        return Ok(Self {
                            context,
                            secrets,
                            cache,
                            root,
                        });
                    }
                }
            }
        }

        let cache = BucketCache::build(&secrets, context)?;
        let root = cache.compute_root()?;
        if let Some(path) = cache_path {
            cache.save_atomic(path)?;
        }

        Ok(Self {
            context,
            secrets,
            cache,
            root,
        })
    }

    pub fn sign(&self, digest: &B256) -> Result<Signature, SignerError> {
        sign_with_bucket_roots(
            &self.secrets,
            &self.context,
            &self.cache.bucket_roots,
            digest,
        )
    }

    pub fn root(&self) -> Root {
        self.root
    }

    pub fn context(&self) -> SigningContext {
        self.context
    }

    pub fn cache(&self) -> &BucketCache {
        &self.cache
    }
}

impl fmt::Debug for SyncedSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncedSigner")
            .field("context", &self.context)
            .field("root", &format!("0x{}", hex::encode(self.root)))
            .finish_non_exhaustive()
    }
}

pub fn sync_signer(
    master_seed: &MasterSeed,
    context: SigningContext,
    onchain_root: Root,
    cache_path: Option<&Path>,
) -> Result<SyncedSigner, SignerError> {
    SyncedSigner::sync(master_seed, context, onchain_root, cache_path)
}
