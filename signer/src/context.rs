use std::fmt;

use alloy_primitives::{keccak256, Address, U256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::SignerError;
use crate::hash::keccak256_into;
use crate::params::{PublicSeed, PUBLIC_SEED_LEN};

const PUBLIC_SEED_DOMAIN: &[u8] = b"PQGuard.v1.public_seed";
const GUARD_SECRET_SEED_DOMAIN: &[u8] = b"PQGuard.v1.guard_secret_seed";
const SALT_SECRET_KEY_DOMAIN: &[u8] = b"PQGuard.v1.salt_secret_key";

/// Length of `abi.encode(bytes32, uint256, address, address, address, uint256)`.
const ENCODED_CONTEXT_LEN: usize = 6 * 32;

/// Identifies one key: the key that `signer` uses in `epoch` for `safe` under `guard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningContext {
    chain_id: U256,
    safe: Address,
    guard: Address,
    signer: Address,
    epoch: u32,
}

impl SigningContext {
    /// `chain_id` is the guard's `keyChainId()`, which stays the same if the network changes its
    /// chain ID. `epoch` is the epoch that the guard stores with the signer's root. The guard
    /// stores no root with epoch 0, so epoch 0 is rejected.
    pub fn new(
        chain_id: U256,
        safe: Address,
        guard: Address,
        signer: Address,
        epoch: u32,
    ) -> Result<Self, SignerError> {
        if epoch == 0 {
            return Err(SignerError::InvalidEpoch);
        }
        Ok(Self {
            chain_id,
            safe,
            guard,
            signer,
            epoch,
        })
    }

    pub fn chain_id(&self) -> U256 {
        self.chain_id
    }

    pub fn safe(&self) -> Address {
        self.safe
    }

    pub fn guard(&self) -> Address {
        self.guard
    }

    pub fn signer(&self) -> Address {
        self.signer
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// `abi.encode(keccak256(domain), chain_id, safe, guard, signer, epoch)`. With
    /// `PUBLIC_SEED_DOMAIN` this is the hash input of `derivePublicSeed` in
    /// `src/BgsCc127Verifier.sol`.
    fn abi_encode(&self, domain: &[u8]) -> [u8; ENCODED_CONTEXT_LEN] {
        let mut encoded = [0u8; ENCODED_CONTEXT_LEN];
        encoded[..32].copy_from_slice(keccak256(domain).as_slice());
        encoded[32..64].copy_from_slice(&self.chain_id.to_be_bytes::<32>());
        encoded[76..96].copy_from_slice(self.safe.as_slice());
        encoded[108..128].copy_from_slice(self.guard.as_slice());
        encoded[140..160].copy_from_slice(self.signer.as_slice());
        encoded[188..].copy_from_slice(&self.epoch.to_be_bytes());
        encoded
    }

    /// The seed that enters every hash of this key.
    pub(crate) fn public_seed(&self) -> PublicSeed {
        keccak256(self.abi_encode(PUBLIC_SEED_DOMAIN))[..PUBLIC_SEED_LEN]
            .try_into()
            .expect("a hash is longer than the public seed")
    }
}

/// The 32-byte secret from which every key of one person is derived. Wiped on drop.
///
/// The seed is on the heap, so a move of a `MasterSeed` copies a pointer and leaves no copy of
/// the seed on the stack.
pub struct MasterSeed(Box<[u8; 32]>);

impl Zeroize for MasterSeed {
    fn zeroize(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl Drop for MasterSeed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MasterSeed {}

impl MasterSeed {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Box::new(bytes))
    }

    /// Parses 64 hex digits with an optional `0x` prefix. Surrounding whitespace is ignored.
    pub fn from_hex(hex_str: &str) -> Result<Self, SignerError> {
        let trimmed = hex_str.trim();
        let digits = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let mut seed = Self(Box::new([0u8; 32]));
        hex::decode_to_slice(digits, seed.0.as_mut_slice()).map_err(|e| {
            SignerError::InvalidHex {
                field: "master_seed",
                message: e.to_string(),
            }
        })?;
        Ok(seed)
    }

    /// Writes `keccak256(context.abi_encode(domain) || master_seed)` to `secret`.
    fn derive_secret(&self, domain: &[u8], context: &SigningContext, secret: &mut [u8; 32]) {
        let mut preimage = Zeroizing::new([0u8; ENCODED_CONTEXT_LEN + 32]);
        preimage[..ENCODED_CONTEXT_LEN].copy_from_slice(&context.abi_encode(domain));
        preimage[ENCODED_CONTEXT_LEN..].copy_from_slice(self.0.as_slice());
        keccak256_into(preimage.as_slice(), secret);
    }

    /// The secrets are written to the heap allocation in which they are returned, for the
    /// reason given at `MasterSeed`.
    pub(crate) fn derive_key_secrets(&self, context: &SigningContext) -> Box<KeySecrets> {
        let mut secrets = Box::new(KeySecrets {
            guard_secret_seed: [0u8; 32],
            salt_secret_key: [0u8; 32],
        });
        self.derive_secret(
            GUARD_SECRET_SEED_DOMAIN,
            context,
            &mut secrets.guard_secret_seed,
        );
        self.derive_secret(
            SALT_SECRET_KEY_DOMAIN,
            context,
            &mut secrets.salt_secret_key,
        );
        secrets
    }
}

impl fmt::Debug for MasterSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSeed([REDACTED])")
    }
}

/// The secrets of one key. Wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct KeySecrets {
    /// Seed of the guard chain starts (see `GuardSecretHasher`).
    pub(crate) guard_secret_seed: [u8; 32],
    /// Key of the signature salt (see `message_salt`).
    pub(crate) salt_secret_key: [u8; 32],
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;

    use super::*;

    fn context(epoch: u32) -> SigningContext {
        SigningContext::new(
            U256::from(31337),
            address!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            address!("cccccccccccccccccccccccccccccccccccccccc"),
            epoch,
        )
        .unwrap()
    }

    /// The context encoding, assembled without `abi_encode`.
    fn encode_independently(domain: &[u8], epoch: u8) -> Vec<u8> {
        let mut encoded = keccak256(domain).to_vec();
        encoded.extend([0u8; 30]);
        encoded.extend(31337u16.to_be_bytes());
        for byte in [0xaa, 0xbb, 0xcc] {
            encoded.extend([0u8; 12]);
            encoded.extend([byte; 20]);
        }
        encoded.extend([0u8; 31]);
        encoded.push(epoch);
        encoded
    }

    #[test]
    fn epoch_zero_is_rejected_and_every_chain_id_is_accepted() {
        let zero = Address::ZERO;
        assert!(matches!(
            SigningContext::new(U256::from(1), zero, zero, zero, 0),
            Err(SignerError::InvalidEpoch)
        ));
        assert!(SigningContext::new(U256::MAX, zero, zero, zero, u32::MAX).is_ok());
    }

    #[test]
    fn public_seed_and_secrets_hash_the_documented_inputs() {
        let context = context(7);
        assert_eq!(
            context.public_seed(),
            keccak256(encode_independently(b"PQGuard.v1.public_seed", 7))[..PUBLIC_SEED_LEN]
        );

        let master_seed = [0x42u8; 32];
        let secrets = MasterSeed::from_bytes(master_seed).derive_key_secrets(&context);
        let mut preimage = encode_independently(b"PQGuard.v1.guard_secret_seed", 7);
        preimage.extend(master_seed);
        assert_eq!(secrets.guard_secret_seed, keccak256(&preimage).0);
        let mut preimage = encode_independently(b"PQGuard.v1.salt_secret_key", 7);
        preimage.extend(master_seed);
        assert_eq!(secrets.salt_secret_key, keccak256(&preimage).0);
    }

    #[test]
    fn each_epoch_has_its_own_seed_and_secrets() {
        let master = MasterSeed::from_bytes([0x42u8; 32]);
        let (first, second) = (context(7), context(8));
        assert_ne!(first.public_seed(), second.public_seed());
        let (first, second) = (
            master.derive_key_secrets(&first),
            master.derive_key_secrets(&second),
        );
        assert_ne!(first.guard_secret_seed, second.guard_secret_seed);
        assert_ne!(first.salt_secret_key, second.salt_secret_key);
    }

    #[test]
    fn secrets_are_wiped_and_hidden_from_debug_output() {
        let hex_seed = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut master = MasterSeed::from_hex(hex_seed).unwrap();
        assert!(!format!("{master:?}").contains("01234567"));

        let mut secrets = master.derive_key_secrets(&context(1));
        master.zeroize();
        assert_eq!(*master.0, [0u8; 32]);
        secrets.zeroize();
        assert_eq!(secrets.guard_secret_seed, [0u8; 32]);
        assert_eq!(secrets.salt_secret_key, [0u8; 32]);
    }
}
