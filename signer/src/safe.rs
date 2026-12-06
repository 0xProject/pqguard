use alloy_primitives::{b256, keccak256, Address, B256, U256};

use crate::error::SignerError;
use crate::params::{Signature, SIG_LEN};

/// `keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")`
pub const DOMAIN_SEPARATOR_TYPEHASH: B256 =
    b256!("47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218");

/// `keccak256("SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")`
pub const SAFE_TX_TYPEHASH: B256 =
    b256!("bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8");

/// `keccak256("SafeMessage(bytes message)")`
pub const SAFE_MSG_TYPEHASH: B256 =
    b256!("60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca");

pub const SAFE_OP_CALL: u8 = 0;
pub const SAFE_OP_DELEGATE_CALL: u8 = 1;

/// Unsigned integer convertible infallibly into a 256-bit EVM chain ID.
pub trait IntoChainId {
    fn into_u256(self) -> U256;
}

impl IntoChainId for U256 {
    #[inline]
    fn into_u256(self) -> U256 {
        self
    }
}

macro_rules! impl_into_chain_id {
    ($($t:ty),+ $(,)?) => {
        $(
            impl IntoChainId for $t {
                #[inline]
                fn into_u256(self) -> U256 {
                    U256::from(self)
                }
            }
        )+
    };
}

impl_into_chain_id!(u8, u16, u32, u64, u128, usize);

/// Computes the Safe EIP-712 domain separator for the live EVM chain ID (an unsigned integer).
pub fn safe_domain_separator(live_chain_id: impl IntoChainId, safe: Address) -> B256 {
    let mut buf = [0u8; 96];
    buf[0..32].copy_from_slice(DOMAIN_SEPARATOR_TYPEHASH.as_slice());
    buf[32..64].copy_from_slice(&live_chain_id.into_u256().to_be_bytes::<32>());
    buf[76..96].copy_from_slice(safe.as_slice());
    keccak256(buf)
}

/// Computes Safe v1.3+/v1.5 `getTransactionHash(...)` EIP-712 digest.
#[allow(clippy::too_many_arguments)]
pub fn safe_tx_hash(
    live_chain_id: impl IntoChainId,
    safe: Address,
    to: Address,
    value: U256,
    data: &[u8],
    operation: u8,
    safe_tx_gas: U256,
    base_gas: U256,
    gas_price: U256,
    gas_token: Address,
    refund_receiver: Address,
    nonce: U256,
) -> B256 {
    let data_hash = keccak256(data);

    let mut struct_buf = [0u8; 352];
    struct_buf[0..32].copy_from_slice(SAFE_TX_TYPEHASH.as_slice());
    struct_buf[44..64].copy_from_slice(to.as_slice());
    struct_buf[64..96].copy_from_slice(&value.to_be_bytes::<32>());
    struct_buf[96..128].copy_from_slice(data_hash.as_slice());
    struct_buf[159] = operation;
    struct_buf[160..192].copy_from_slice(&safe_tx_gas.to_be_bytes::<32>());
    struct_buf[192..224].copy_from_slice(&base_gas.to_be_bytes::<32>());
    struct_buf[224..256].copy_from_slice(&gas_price.to_be_bytes::<32>());
    struct_buf[268..288].copy_from_slice(gas_token.as_slice());
    struct_buf[300..320].copy_from_slice(refund_receiver.as_slice());
    struct_buf[320..352].copy_from_slice(&nonce.to_be_bytes::<32>());

    let struct_hash = keccak256(struct_buf);
    eip712_digest(safe_domain_separator(live_chain_id, safe), struct_hash)
}

/// Computes Safe `getMessageHashForSafe(safe, message)` for the live EVM chain ID.
pub fn safe_message_hash(live_chain_id: impl IntoChainId, safe: Address, message: &[u8]) -> B256 {
    let msg_hash = keccak256(message);
    let mut struct_buf = [0u8; 64];
    struct_buf[0..32].copy_from_slice(SAFE_MSG_TYPEHASH.as_slice());
    struct_buf[32..64].copy_from_slice(msg_hash.as_slice());

    let safe_msg_hash = keccak256(struct_buf);
    eip712_digest(safe_domain_separator(live_chain_id, safe), safe_msg_hash)
}

/// Computes Safe ERC-1271 `isValidSignature(bytes32 dataHash, ...)` digest,
/// encoding `abi.encode(dataHash)` (the raw 32 bytes of `data_hash`) as the Safe message.
pub fn safe_erc1271_hash(live_chain_id: impl IntoChainId, safe: Address, data_hash: B256) -> B256 {
    safe_message_hash(live_chain_id, safe, data_hash.as_slice())
}

fn eip712_digest(domain_separator: B256, struct_hash: B256) -> B256 {
    let mut buf = [0u8; 66];
    buf[0] = 0x19;
    buf[1] = 0x01;
    buf[2..34].copy_from_slice(domain_separator.as_slice());
    buf[34..66].copy_from_slice(struct_hash.as_slice());
    keccak256(buf)
}

/// Tail-appends PQ signatures to `safe_signatures` in strictly ascending Safe owner address order.
///
/// Rejects duplicate owner addresses so the tail layout matches Safe's sorted owner signature order.
pub fn append_pq_signatures(
    safe_signatures: &[u8],
    pq_signatures: &[(Address, Signature)],
) -> Result<Vec<u8>, SignerError> {
    let mut ordered: Vec<(Address, &Signature)> = pq_signatures
        .iter()
        .map(|(owner, sig)| (*owner, sig))
        .collect();
    ordered.sort_by_key(|(owner, _)| *owner);

    for pair in ordered.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(SignerError::DuplicateOwner(pair[0].0));
        }
    }

    let mut out = Vec::with_capacity(safe_signatures.len() + ordered.len() * SIG_LEN);
    out.extend_from_slice(safe_signatures);
    for (_, sig) in ordered {
        out.extend_from_slice(sig.as_slice());
    }
    Ok(out)
}
