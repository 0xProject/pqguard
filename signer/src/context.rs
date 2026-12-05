use std::fmt;

use alloy_primitives::{keccak256, Address, U256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::SignerError;
use crate::hash::{TAG_CHAIN_SEED, TAG_K_MASTER};
use crate::params::{ChainSeed, PubSeed, MAX_CHAIN_ID_EXCLUSIVE, PROFILE_ID};

const PUB_SEED_DOMAIN_STR: &[u8] = b"PQGuard.v1.pub_seed";
const LOCAL_SEED_DOMAIN_STR: &[u8] = b"PQGuard.v1.local_seed";

const SUBKEY_FTS_SK_SEED: u8 = 0x02;
const SUBKEY_FTS_SK_PRF: u8 = 0x03;

/// Public signing domain binding a PQGuard root to a specific Safe, guard, owner, chain, and epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningContext {
    /// The guard's immutable `keyChainId()`, including after a network changes its chain ID.
    pub chain_id: u64,
    pub safe: Address,
    pub guard: Address,
    pub signer: Address,
    pub epoch: u32,
}

impl SigningContext {
    pub fn new(
        chain_id: u64,
        safe: Address,
        guard: Address,
        signer: Address,
        epoch: u32,
    ) -> Result<Self, SignerError> {
        let ctx = Self {
            chain_id,
            safe,
            guard,
            signer,
            epoch,
        };
        ctx.validate()?;
        Ok(ctx)
    }

    pub fn validate(&self) -> Result<(), SignerError> {
        if self.chain_id >= MAX_CHAIN_ID_EXCLUSIVE {
            return Err(SignerError::InvalidChainId(self.chain_id));
        }
        if self.epoch == 0 {
            return Err(SignerError::InvalidEpoch);
        }
        Ok(())
    }

    /// Derives the 11-byte `pub_seed` matching Solidity's
    /// `abi.encode(PUB_SEED_DOMAIN, uint256(chain_id), safe, guard, signer, uint256(epoch))`.
    pub fn pub_seed(&self) -> Result<PubSeed, SignerError> {
        self.validate()?;
        Ok(self.pub_seed_unchecked())
    }

    /// Derives the 11-byte `chain_seed` via BGS-CC-127 Layout `CS` (tag `0x0E`).
    pub fn chain_seed(&self) -> Result<ChainSeed, SignerError> {
        let (_, chain_seed) = self.derived_seeds()?;
        Ok(chain_seed)
    }

    /// Derives both `(pub_seed, chain_seed)` in one call.
    pub fn derived_seeds(&self) -> Result<(PubSeed, ChainSeed), SignerError> {
        self.validate()?;
        let pub_seed = self.pub_seed_unchecked();
        let chain_seed = derive_chain_seed(&pub_seed, self.chain_id);
        Ok((pub_seed, chain_seed))
    }

    fn pub_seed_unchecked(&self) -> PubSeed {
        let domain = keccak256(PUB_SEED_DOMAIN_STR);
        let mut buf = [0u8; 192];
        buf[0..32].copy_from_slice(domain.as_slice());
        buf[32..64].copy_from_slice(&U256::from(self.chain_id).to_be_bytes::<32>());
        buf[76..96].copy_from_slice(self.safe.as_slice());
        buf[108..128].copy_from_slice(self.guard.as_slice());
        buf[140..160].copy_from_slice(self.signer.as_slice());
        buf[160..192].copy_from_slice(&U256::from(self.epoch).to_be_bytes::<32>());

        let h = keccak256(buf);
        let mut out = [0u8; 11];
        out.copy_from_slice(&h[0..11]);
        out
    }
}

pub fn derive_chain_seed(pub_seed: &PubSeed, chain_id: u64) -> ChainSeed {
    let mut word0 = [0u8; 32];
    word0[0] = TAG_CHAIN_SEED;
    word0[1..12].copy_from_slice(pub_seed);
    word0[24..32].copy_from_slice(&chain_id.to_be_bytes());

    let h = keccak256(word0);
    let mut out = [0u8; 11];
    out.copy_from_slice(&h[0..11]);
    out
}

/// 32-byte master secret seed (`sk_master`). Zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterSeed([u8; 32]);

impl MasterSeed {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a 32-byte hex string (with or without `0x` prefix) without retaining unzeroized copies.
    pub fn from_hex(hex_str: &str) -> Result<Self, SignerError> {
        let trimmed = hex_str.trim();
        let stripped = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let mut seed = Self([0u8; 32]);
        hex::decode_to_slice(stripped, &mut seed.0).map_err(|e| SignerError::InvalidHex {
            field: "master_seed",
            message: e.to_string(),
        })?;
        Ok(seed)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives epoch-scoped `LocalSecrets` (`fts_sk_seed`, `fts_sk_prf`) for `ctx`.
    pub fn derive_local_secrets(&self, ctx: &SigningContext) -> Result<LocalSecrets, SignerError> {
        ctx.validate()?;

        let domain = keccak256(LOCAL_SEED_DOMAIN_STR);
        let mut preimage = Zeroizing::new([0u8; 224]);
        preimage[0..32].copy_from_slice(domain.as_slice());
        preimage[32..64].copy_from_slice(&U256::from(ctx.chain_id).to_be_bytes::<32>());
        preimage[76..96].copy_from_slice(ctx.safe.as_slice());
        preimage[108..128].copy_from_slice(ctx.guard.as_slice());
        preimage[140..160].copy_from_slice(ctx.signer.as_slice());
        preimage[160..192].copy_from_slice(&U256::from(ctx.epoch).to_be_bytes::<32>());
        preimage[192..224].copy_from_slice(&self.0);

        // Pass slices rather than dereferencing arrays by value so secret preimages are not copied
        // into unzeroized stack temporaries.
        let local_seed = Zeroizing::new(keccak256(preimage.as_slice()).0);
        drop(preimage);

        let mut k_master = Zeroizing::new([0u8; 64]);
        k_master[0] = TAG_K_MASTER;
        k_master[12] = PROFILE_ID;
        k_master[14..22].copy_from_slice(&ctx.chain_id.to_be_bytes());
        k_master[32..64].copy_from_slice(&*local_seed);

        let mut secrets = LocalSecrets {
            fts_sk_seed: [0u8; 32],
            fts_sk_prf: [0u8; 32],
        };
        let mut out = Zeroizing::new([0u8; 32]);

        k_master[13] = SUBKEY_FTS_SK_SEED;
        *out = keccak256(k_master.as_slice()).0;
        secrets.fts_sk_seed.copy_from_slice(&*out);

        k_master[13] = SUBKEY_FTS_SK_PRF;
        *out = keccak256(k_master.as_slice()).0;
        secrets.fts_sk_prf.copy_from_slice(&*out);

        Ok(secrets)
    }
}

impl fmt::Debug for MasterSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSeed([REDACTED])")
    }
}

/// Per-context derived BGS-CC-127 secret keys. Zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LocalSecrets {
    fts_sk_seed: [u8; 32],
    fts_sk_prf: [u8; 32],
}

impl LocalSecrets {
    pub fn fts_sk_seed(&self) -> &[u8; 32] {
        &self.fts_sk_seed
    }

    pub fn fts_sk_prf(&self) -> &[u8; 32] {
        &self.fts_sk_prf
    }
}

impl fmt::Debug for LocalSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalSecrets([REDACTED])")
    }
}
