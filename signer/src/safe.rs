//! The digests that a Safe owner signs, and the placement of post-quantum signatures in a Safe
//! `signatures` argument.

use alloy_primitives::{b256, keccak256, Address, B256, U256};

use crate::error::SignerError;
use crate::params::{Root, Signature, SIGNATURE_LEN};

/// `keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")`
const DOMAIN_SEPARATOR_TYPEHASH: B256 =
    b256!("47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218");

/// `keccak256("SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")`
const SAFE_TX_TYPEHASH: B256 =
    b256!("bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8");

/// `keccak256("SafeMessage(bytes message)")`
const SAFE_MESSAGE_TYPEHASH: B256 =
    b256!("60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca");

/// `keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")`
const PQGUARD_DOMAIN_TYPEHASH: B256 =
    b256!("8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f");

/// `keccak256("PQGuard")`
const PQGUARD_NAME_HASH: B256 =
    b256!("84b86b283103563aa5db604573645a5328b31ea7a485be26c1fec5a3543fbbd7");

/// `keccak256("1")`
const PQGUARD_VERSION_HASH: B256 =
    b256!("c89efdaa54c0f20c7adf612882df0950f5a951637e0307cdcb4c672f298b8bc6");

/// `keccak256("SetRoot(address safe,address signer,bytes16 currentRoot,uint32 currentEpoch,bytes16 newRoot,uint32 expectedEpoch)")`
const SET_ROOT_TYPEHASH: B256 =
    b256!("d11396f19076580d1b43c820859b6db3043eecb1f69a5ccc93c494b9241673e1");

pub const SAFE_OP_CALL: u8 = 0;
pub const SAFE_OP_DELEGATE_CALL: u8 = 1;

/// The Safe's EIP-712 domain separator. Safe computes it from the chain ID at the time of the
/// call, so `live_chain_id` is the network's current chain ID and not the guard's `keyChainId()`.
fn safe_domain_separator(live_chain_id: U256, safe: Address) -> B256 {
    let mut encoded = [0u8; 96];
    encoded[..32].copy_from_slice(DOMAIN_SEPARATOR_TYPEHASH.as_slice());
    encoded[32..64].copy_from_slice(&live_chain_id.to_be_bytes::<32>());
    encoded[76..].copy_from_slice(safe.as_slice());
    keccak256(encoded)
}

/// The guard's EIP-712 domain separator (`PQGuardBase.domainSeparator`). The guard computes it
/// from the chain ID at the time of the call, so `live_chain_id` is `block.chainid` and not
/// `keyChainId()`.
fn pqguard_domain_separator(live_chain_id: U256, guard: Address) -> B256 {
    let mut encoded = [0u8; 160];
    encoded[..32].copy_from_slice(PQGUARD_DOMAIN_TYPEHASH.as_slice());
    encoded[32..64].copy_from_slice(PQGUARD_NAME_HASH.as_slice());
    encoded[64..96].copy_from_slice(PQGUARD_VERSION_HASH.as_slice());
    encoded[96..128].copy_from_slice(&live_chain_id.to_be_bytes::<32>());
    encoded[140..].copy_from_slice(guard.as_slice());
    keccak256(encoded)
}

fn eip712_digest(domain_separator: B256, struct_hash: B256) -> B256 {
    let mut encoded = [0u8; 66];
    encoded[..2].copy_from_slice(&[0x19, 0x01]);
    encoded[2..34].copy_from_slice(domain_separator.as_slice());
    encoded[34..].copy_from_slice(struct_hash.as_slice());
    keccak256(encoded)
}

/// The hash that `getTransactionHash` of Safe v1.3.0, v1.4.1 and v1.5.0 returns.
#[allow(clippy::too_many_arguments)]
pub fn safe_tx_hash(
    live_chain_id: U256,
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
    let mut encoded = [0u8; 352];
    encoded[..32].copy_from_slice(SAFE_TX_TYPEHASH.as_slice());
    encoded[44..64].copy_from_slice(to.as_slice());
    encoded[64..96].copy_from_slice(&value.to_be_bytes::<32>());
    encoded[96..128].copy_from_slice(keccak256(data).as_slice());
    encoded[159] = operation;
    encoded[160..192].copy_from_slice(&safe_tx_gas.to_be_bytes::<32>());
    encoded[192..224].copy_from_slice(&base_gas.to_be_bytes::<32>());
    encoded[224..256].copy_from_slice(&gas_price.to_be_bytes::<32>());
    encoded[268..288].copy_from_slice(gas_token.as_slice());
    encoded[300..320].copy_from_slice(refund_receiver.as_slice());
    encoded[320..].copy_from_slice(&nonce.to_be_bytes::<32>());
    eip712_digest(
        safe_domain_separator(live_chain_id, safe),
        keccak256(encoded),
    )
}

/// The hash that the Safe's fallback handler computes for `message` (`getMessageHashForSafe`).
pub fn safe_message_hash(live_chain_id: U256, safe: Address, message: &[u8]) -> B256 {
    let mut encoded = [0u8; 64];
    encoded[..32].copy_from_slice(SAFE_MESSAGE_TYPEHASH.as_slice());
    encoded[32..].copy_from_slice(keccak256(message).as_slice());
    eip712_digest(
        safe_domain_separator(live_chain_id, safe),
        keccak256(encoded),
    )
}

/// The hash that owners sign so that the Safe answers `isValidSignature(data_hash, signatures)`
/// with the ERC-1271 magic value. The signed message is `abi.encode(data_hash)`.
pub fn safe_erc1271_hash(live_chain_id: U256, safe: Address, data_hash: B256) -> B256 {
    safe_message_hash(live_chain_id, safe, data_hash.as_slice())
}

/// The EIP-712 digest that `PQGuardBase.setRootDigest` returns. `live_chain_id` is the network's
/// current chain ID (`block.chainid`), not the guard's `keyChainId()`.
#[allow(clippy::too_many_arguments)]
pub fn set_root_digest(
    live_chain_id: U256,
    safe: Address,
    guard: Address,
    signer: Address,
    current_root: Root,
    current_epoch: u32,
    new_root: Root,
    expected_epoch: u32,
) -> B256 {
    let mut encoded = [0u8; 224];
    encoded[..32].copy_from_slice(SET_ROOT_TYPEHASH.as_slice());
    encoded[44..64].copy_from_slice(safe.as_slice());
    encoded[76..96].copy_from_slice(signer.as_slice());
    encoded[96..112].copy_from_slice(&current_root);
    encoded[156..160].copy_from_slice(&current_epoch.to_be_bytes());
    encoded[160..176].copy_from_slice(&new_root);
    encoded[220..224].copy_from_slice(&expected_epoch.to_be_bytes());
    eip712_digest(
        pqguard_domain_separator(live_chain_id, guard),
        keccak256(encoded),
    )
}

/// Appends the post-quantum signatures to `safe_signatures` in ascending order of their owner
/// addresses, the order in which the guard reads them.
pub fn append_pq_signatures(
    safe_signatures: &[u8],
    pq_signatures: &[(Address, Signature)],
) -> Result<Vec<u8>, SignerError> {
    let mut ordered: Vec<&(Address, Signature)> = pq_signatures.iter().collect();
    ordered.sort_by_key(|(owner, _)| *owner);
    if let Some(pair) = ordered.windows(2).find(|pair| pair[0].0 == pair[1].0) {
        return Err(SignerError::DuplicateOwner(pair[0].0));
    }

    let mut combined = Vec::with_capacity(safe_signatures.len() + ordered.len() * SIGNATURE_LEN);
    combined.extend_from_slice(safe_signatures);
    for (_, signature) in ordered {
        combined.extend_from_slice(signature.as_slice());
    }
    Ok(combined)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;

    use super::*;

    #[test]
    fn typehashes_are_the_hashes_of_their_type_strings() {
        assert_eq!(
            DOMAIN_SEPARATOR_TYPEHASH,
            keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)")
        );
        assert_eq!(
            SAFE_TX_TYPEHASH,
            keccak256(
                b"SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
            )
        );
        assert_eq!(
            SAFE_MESSAGE_TYPEHASH,
            keccak256(b"SafeMessage(bytes message)")
        );
        assert_eq!(
            PQGUARD_DOMAIN_TYPEHASH,
            keccak256(
                b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
            )
        );
        assert_eq!(PQGUARD_NAME_HASH, keccak256(b"PQGuard"));
        assert_eq!(PQGUARD_VERSION_HASH, keccak256(b"1"));
        assert_eq!(
            SET_ROOT_TYPEHASH,
            keccak256(
                b"SetRoot(address safe,address signer,bytes16 currentRoot,uint32 currentEpoch,bytes16 newRoot,uint32 expectedEpoch)"
            )
        );
    }

    #[test]
    fn set_root_digest_matches_solidity_abi_encoding() {
        let safe = address!("78c634A3587eeb3c34E870DeEb0bDD94306C423F");
        let guard = address!("1111111111111111111111111111111111111111");
        let signer = address!("2222222222222222222222222222222222222222");
        let current_root = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        let new_root = [
            0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d,
            0x1e, 0x0f,
        ];

        assert_eq!(
            pqguard_domain_separator(U256::from(31337), guard),
            b256!("b43dcfc22dee58d18976b9343b7f2a91f035e888104e1c34ebda489fb1b773f9")
        );
        assert_eq!(
            set_root_digest(
                U256::from(31337),
                safe,
                guard,
                signer,
                current_root,
                7,
                new_root,
                8,
            ),
            b256!("972d31a5bc7ebc22ca67ce5b95149a407a6d4241209ed8f3c4c03f8fdd2c7016")
        );

        assert_eq!(
            pqguard_domain_separator(U256::from(u64::MAX), guard),
            b256!("2c168b4fbf329e8542555db113b34ff985d2404a258660ff07ec406fcd9cf85d")
        );
        assert_eq!(
            set_root_digest(
                U256::from(u64::MAX),
                safe,
                guard,
                signer,
                [0u8; 16],
                0,
                new_root,
                1,
            ),
            b256!("4bff6049e1c3f9e57b7df642c5d0575fdcdd81beb14ae8eed0461608beccbeae")
        );
    }

    /// Expected values are the return values of `getTransactionHash` and `getMessageHash` of
    /// Safe proxies at these addresses on chain ID 31337, one for each of v1.3.0, v1.4.1 and
    /// v1.5.0, for the arguments below.
    #[test]
    fn hashes_equal_the_values_that_the_safe_contracts_return() {
        let cases = [
            (
                address!("78c634A3587eeb3c34E870DeEb0bDD94306C423F"),
                b256!("a2b92758ee111fe0bfa19dd189da881af496d695836a594869356982d5643ca1"),
                b256!("e5dda5279dbfe5c542deb212ca9a9068d9c8ebbc49a5aaa24e4a979f6770f2ef"),
            ),
            (
                address!("C8c4e0D4142bC8bB08ffdC4CB20a689054eB9607"),
                b256!("fa8b0cac926f7c11ffb5932489d9c508c12f4e71e7008749d515595591ed1cdd"),
                b256!("e61a1060e5eb5068b04f5a2c3537e50b14bb5a7d5e98e74893427458cfbb4884"),
            ),
            (
                address!("c979F9CDC2feDF6Ff0a778712660580b96C50A6d"),
                b256!("f102f66ceb063d8cd66dd1dd8be3cb5b456283b08a005c35e36a437ce4cb58a2"),
                b256!("14aef25c4129e1631a95c1c2a36a8d026dc262855a3f139783808dc22f3a0723"),
            ),
        ];
        let chain_id = U256::from(31337);
        for (safe, transaction_hash, message_hash) in cases {
            assert_eq!(
                safe_tx_hash(
                    chain_id,
                    safe,
                    address!("1111111111111111111111111111111111111111"),
                    U256::from(123_456_789),
                    &[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02],
                    SAFE_OP_DELEGATE_CALL,
                    U256::from(111),
                    U256::from(222),
                    U256::from(333),
                    address!("4444444444444444444444444444444444444444"),
                    address!("5555555555555555555555555555555555555555"),
                    U256::from(77),
                ),
                transaction_hash
            );
            assert_eq!(
                safe_message_hash(chain_id, safe, b"hello world message"),
                message_hash
            );
        }

        let data_hash = keccak256(b"application data");
        let safe = cases[0].0;
        assert_eq!(
            safe_erc1271_hash(chain_id, safe, data_hash),
            safe_message_hash(chain_id, safe, data_hash.as_slice())
        );
    }

    #[test]
    fn append_orders_by_owner_address_and_rejects_duplicates() {
        let low_owner = address!("000000000000000000000000000000000000000a");
        let high_owner = address!("f000000000000000000000000000000000000001");
        let low_signature = Signature::from_bytes([0x11; SIGNATURE_LEN]);
        let high_signature = Signature::from_bytes([0x22; SIGNATURE_LEN]);
        let safe_signatures = [0xaa; 130];

        let combined = append_pq_signatures(
            &safe_signatures,
            &[
                (high_owner, high_signature.clone()),
                (low_owner, low_signature.clone()),
            ],
        )
        .unwrap();
        assert_eq!(
            combined,
            [
                &safe_signatures[..],
                low_signature.as_slice(),
                high_signature.as_slice()
            ]
            .concat()
        );

        assert!(matches!(
            append_pq_signatures(
                &safe_signatures,
                &[(low_owner, low_signature), (low_owner, high_signature)]
            ),
            Err(SignerError::DuplicateOwner(owner)) if owner == low_owner
        ));
    }
}
