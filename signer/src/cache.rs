use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use alloy_primitives::{Address, B256, U256};
use subtle::ConstantTimeEq;

use crate::bgs::{bucket_tree_root, build_all_bucket_roots, sign};
use crate::context::{KeySecrets, MasterSeed, SigningContext};
use crate::error::SignerError;
use crate::params::{Root, Signature, Value, TOTAL_BUCKET_COUNT, VALUE_LEN};

const MAGIC: &[u8; 8] = b"PQGBC002";
/// `MAGIC || chain_id (32) || safe (20) || guard (20) || signer (20) || epoch (4)`, integers
/// big-endian.
const HEADER_LEN: usize = MAGIC.len() + 32 + 3 * Address::len_bytes() + 4;
const FILE_LEN: usize = HEADER_LEN + TOTAL_BUCKET_COUNT * VALUE_LEN;

const _: () = {
    assert!(HEADER_LEN == 104);
    assert!(FILE_LEN == 65_640);
};

/// The 4,096 bucket roots of one key (2,048 for coordinate 0 followed by 2,048 for coordinate 1),
/// which let the signer rebuild two buckets for each signature in place of the whole key.
///
/// The roots are not secret, but the signer trusts them: it signs under the root that they hash
/// to, and it compares only the two buckets that a signature selects with the master seed.
/// `verify` checks the roots against a root that the caller supplies. Keep the file where only
/// the owner of the key can write. A signature made under a root other than the key's own root
/// does not verify, and it still reveals as many secret values as one more signature of the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketCache {
    context: SigningContext,
    bucket_roots: Box<[Value; TOTAL_BUCKET_COUNT]>,
}

impl BucketCache {
    fn build(secrets: &KeySecrets, context: SigningContext) -> Self {
        Self {
            context,
            bucket_roots: build_all_bucket_roots(secrets, &context.public_seed()),
        }
    }

    pub fn context(&self) -> &SigningContext {
        &self.context
    }

    /// The root of the key, computed from the bucket roots.
    pub fn root(&self) -> Root {
        bucket_tree_root(&self.context.public_seed(), &self.bucket_roots)
    }

    /// Fails unless the bucket roots hash to `expected_root`.
    pub fn verify(&self, expected_root: &Root) -> Result<(), SignerError> {
        let actual = self.root();
        if bool::from(actual.ct_eq(expected_root)) {
            Ok(())
        } else {
            Err(SignerError::RootMismatch {
                expected: *expected_root,
                actual,
            })
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(FILE_LEN);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.context.chain_id().to_be_bytes::<32>());
        bytes.extend_from_slice(self.context.safe().as_slice());
        bytes.extend_from_slice(self.context.guard().as_slice());
        bytes.extend_from_slice(self.context.signer().as_slice());
        bytes.extend_from_slice(&self.context.epoch().to_be_bytes());
        bytes.extend(self.bucket_roots.iter().flatten());
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, SignerError> {
        if bytes.len() != FILE_LEN {
            return Err(SignerError::InvalidCache(format!(
                "expected {FILE_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let (header, roots) = bytes.split_at(HEADER_LEN);
        let (magic, header) = header.split_at(MAGIC.len());
        if magic != MAGIC {
            return Err(SignerError::InvalidCache(
                "unrecognized magic header".into(),
            ));
        }
        let (chain_id, header) = header.split_at(32);
        let (safe, header) = header.split_at(Address::len_bytes());
        let (guard, header) = header.split_at(Address::len_bytes());
        let (signer, epoch) = header.split_at(Address::len_bytes());
        let context = SigningContext::new(
            U256::from_be_slice(chain_id),
            Address::from_slice(safe),
            Address::from_slice(guard),
            Address::from_slice(signer),
            u32::from_be_bytes(
                epoch
                    .try_into()
                    .expect("the rest of the header is the epoch"),
            ),
        )?;

        let mut bucket_roots = Box::new([[0u8; VALUE_LEN]; TOTAL_BUCKET_COUNT]);
        for (bucket_root, chunk) in bucket_roots.iter_mut().zip(roots.chunks_exact(VALUE_LEN)) {
            bucket_root.copy_from_slice(chunk);
        }
        Ok(Self {
            context,
            bucket_roots,
        })
    }

    pub fn load(path: &Path) -> Result<Self, SignerError> {
        Self::from_bytes(&fs::read(path)?)
    }

    /// Writes the file through a temporary file next to `path` and a rename, so an interrupted
    /// write leaves either the old file or the new one. The directory of `path` must exist.
    fn save(&self, path: &Path) -> Result<(), SignerError> {
        let mut temporary = OsString::from(path);
        temporary.push(".tmp");
        let mut file = File::create(&temporary)?;
        file.write_all(&self.to_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        Ok(())
    }
}

/// The secrets of one key together with its bucket cache: everything that signing needs.
pub struct SyncedSigner {
    secrets: Box<KeySecrets>,
    cache: BucketCache,
}

impl SyncedSigner {
    /// Prepares to sign with the key whose root is `expected_root`.
    ///
    /// A cache file at `cache_path` is used when it belongs to `context` and hashes to
    /// `expected_root`. Otherwise the key is rebuilt from `master_seed`, checked against
    /// `expected_root`, and saved to `cache_path`. A cache file is not checked against
    /// `master_seed` here; `sign` detects a seed that does not belong to the cache.
    pub fn sync(
        master_seed: &MasterSeed,
        context: SigningContext,
        expected_root: Root,
        cache_path: Option<&Path>,
    ) -> Result<Self, SignerError> {
        let secrets = master_seed.derive_key_secrets(&context);
        if let Some(cache) = cache_path.and_then(|path| BucketCache::load(path).ok()) {
            if cache.context == context && cache.verify(&expected_root).is_ok() {
                return Ok(Self { secrets, cache });
            }
        }
        let cache = BucketCache::build(&secrets, context);
        cache.verify(&expected_root)?;
        Self::with_saved_cache(secrets, cache, cache_path)
    }

    /// Builds the key from `master_seed` without reading a cache file, and saves the cache to
    /// `cache_path`.
    pub fn build(
        master_seed: &MasterSeed,
        context: SigningContext,
        cache_path: Option<&Path>,
    ) -> Result<Self, SignerError> {
        let secrets = master_seed.derive_key_secrets(&context);
        let cache = BucketCache::build(&secrets, context);
        Self::with_saved_cache(secrets, cache, cache_path)
    }

    fn with_saved_cache(
        secrets: Box<KeySecrets>,
        cache: BucketCache,
        cache_path: Option<&Path>,
    ) -> Result<Self, SignerError> {
        if let Some(path) = cache_path {
            cache.save(path)?;
        }
        Ok(Self { secrets, cache })
    }

    pub fn sign(&self, digest: &B256) -> Result<Signature, SignerError> {
        sign(
            &self.secrets,
            &self.cache.context,
            &self.cache.bucket_roots,
            digest,
        )
    }

    pub fn root(&self) -> Root {
        self.cache.root()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cache() -> BucketCache {
        let context = SigningContext::new(
            U256::MAX - U256::from(5),
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
            0x0102_0304,
        )
        .unwrap();
        let mut bucket_roots = Box::new([[0u8; VALUE_LEN]; TOTAL_BUCKET_COUNT]);
        for (bucket, bucket_root) in bucket_roots.iter_mut().enumerate() {
            bucket_root[..2].copy_from_slice(&(bucket as u16).to_be_bytes());
        }
        BucketCache {
            context,
            bucket_roots,
        }
    }

    #[test]
    fn serialization_round_trips_and_rejects_malformed_files() {
        let cache = sample_cache();
        let bytes = cache.to_bytes();
        assert_eq!(bytes.len(), FILE_LEN);
        assert_eq!(BucketCache::from_bytes(&bytes).unwrap(), cache);

        let mut wrong_magic = bytes.clone();
        wrong_magic[0] ^= 0xff;
        let mut epoch_zero = bytes.clone();
        epoch_zero[HEADER_LEN - 4..HEADER_LEN].fill(0);
        for malformed in [
            &wrong_magic[..],
            &bytes[..FILE_LEN - 1],
            &[bytes.as_slice(), &[0]].concat(),
        ] {
            assert!(matches!(
                BucketCache::from_bytes(malformed),
                Err(SignerError::InvalidCache(_))
            ));
        }
        assert!(matches!(
            BucketCache::from_bytes(&epoch_zero),
            Err(SignerError::InvalidEpoch)
        ));
    }

    #[test]
    fn verify_accepts_only_the_root_of_the_bucket_roots() {
        let cache = sample_cache();
        let root = cache.root();
        cache.verify(&root).unwrap();

        let mut other_root = root;
        other_root[0] ^= 1;
        assert!(matches!(
            cache.verify(&other_root),
            Err(SignerError::RootMismatch { .. })
        ));

        for index in [512, TOTAL_BUCKET_COUNT / 2 + 512] {
            let mut changed = cache.clone();
            changed.bucket_roots[index][7] ^= 0x80;
            assert!(matches!(
                changed.verify(&root),
                Err(SignerError::RootMismatch { .. })
            ));
        }
    }

    #[test]
    fn save_replaces_the_file_and_a_leftover_temporary_file() {
        let directory = std::env::temp_dir().join(format!("pqguard_save_{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("bucket.cache");
        fs::write(&path, b"old content").unwrap();
        fs::write(directory.join("bucket.cache.tmp"), b"leftover").unwrap();

        let cache = sample_cache();
        cache.save(&path).unwrap();
        assert_eq!(BucketCache::load(&path).unwrap(), cache);
        assert!(!directory.join("bucket.cache.tmp").exists());

        // The directory of the cache file is not created.
        assert!(cache
            .save(&directory.join("missing").join("bucket.cache"))
            .is_err());
        assert!(!directory.join("missing").exists());

        fs::remove_dir_all(&directory).unwrap();
    }
}
