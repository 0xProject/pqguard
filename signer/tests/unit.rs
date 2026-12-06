use alloy_primitives::{address, b256, keccak256, Address, B256, U256};
use pqguard_signer::bgs::{
    build_bucket_root_par, build_bucket_root_seq, ct_select_guard, decode_encoder_output,
    search_counter,
};
use pqguard_signer::hash::{
    derive_guard_pair, derive_salt_r, encode_bgs_sk_pos, encode_local_pos_chain,
    encode_pos_init_tree, encode_pos_link, encode_pos_outer_tree, encode_pos_owner_node,
    hash_encoder_block, hash_message_compress, hash_s1, hash_t16, init_guard_sk_buf,
    TAG_CHAIN_SEED, TAG_CHAIN_STEP, TAG_COMBINE, TAG_ENCODER, TAG_GUARD_SK, TAG_K_MASTER,
    TAG_MSG_COMPRESS, TAG_SALT_R,
};
use pqguard_signer::{
    append_pq_signatures, safe_domain_separator, safe_erc1271_hash, safe_message_hash,
    safe_tx_hash, MasterSeed, Signature, SignerError, SigningContext, CHAIN_CAPACITIES, CW_POW,
    CW_TABLE_BYTES, CW_TABLE_U256_BE, DELTA, DOMAIN_SEPARATOR_TYPEHASH, FIXED_SUM_E,
    MAX_CHAIN_ID_EXCLUSIVE, N_CW, PROFILE_ID, R_DAG, SAFE_MSG_TYPEHASH, SAFE_OP_CALL,
    SAFE_OP_DELEGATE_CALL, SAFE_TX_TYPEHASH, SIG_LEN,
};
use zeroize::Zeroize;

fn sample_ctx() -> SigningContext {
    SigningContext::new(
        1,
        address!("1111111111111111111111111111111111111111"),
        address!("2222222222222222222222222222222222222222"),
        address!("3333333333333333333333333333333333333333"),
        1,
    )
    .expect("valid sample context")
}

#[test]
fn keccak256_is_ethereum_keccak_not_sha3() {
    assert_eq!(
        keccak256(b""),
        b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    );
}

#[test]
fn cw_table_matches_normative_constant_and_constraints() {
    assert_eq!(
        hex::encode(CW_TABLE_U256_BE),
        "00000000000000706864615854514c4945423834312c2925221c1915120d0a06"
    );

    let cw_u256 = U256::from_be_bytes(CW_TABLE_U256_BE);
    for (cw, &entry) in CW_TABLE_BYTES.iter().enumerate() {
        let shifted = ((cw_u256 >> (cw * 8)) & U256::from(0xffu64)).to::<u8>();
        assert_eq!(shifted, entry);

        let e6 = entry & 3;
        let e5 = (entry >> 2) & 1;
        let e4 = (entry >> 3) & 1;
        let e3 = (entry >> 4) & 1;
        let e2 = (entry >> 5) & 1;
        let e1 = (entry >> 6) & 1;
        assert_eq!(entry >> 7, 0);
        assert!(e6 <= CHAIN_CAPACITIES[6]);
        assert_eq!(e1 + e2 + e3 + e4 + e5 + e6, FIXED_SUM_E);
    }
    assert_eq!(CW_TABLE_BYTES.len(), N_CW);
    assert_eq!(25u64.pow(R_DAG as u32), CW_POW);
}

#[test]
fn context_validation_bounds() {
    let safe = address!("1111111111111111111111111111111111111111");
    let guard = address!("2222222222222222222222222222222222222222");
    let signer = address!("3333333333333333333333333333333333333333");

    assert!(SigningContext::new(0, safe, guard, signer, 1).is_ok());
    assert!(SigningContext::new(MAX_CHAIN_ID_EXCLUSIVE - 1, safe, guard, signer, u32::MAX).is_ok());

    assert!(matches!(
        SigningContext::new(MAX_CHAIN_ID_EXCLUSIVE, safe, guard, signer, 1),
        Err(SignerError::InvalidChainId(_))
    ));
    assert!(matches!(
        SigningContext::new(u64::MAX, safe, guard, signer, 1),
        Err(SignerError::InvalidChainId(_))
    ));
    assert!(matches!(
        SigningContext::new(1, safe, guard, signer, 0),
        Err(SignerError::InvalidEpoch)
    ));
}

#[test]
fn seed_and_secret_derivation_match_abi_spec() {
    let ctx = SigningContext::new(
        31337,
        address!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        address!("cccccccccccccccccccccccccccccccccccccccc"),
        7,
    )
    .unwrap();
    let raw_master = [0x42u8; 32];
    let master = MasterSeed::from_bytes(raw_master);

    // Independent 192-byte abi.encode for pub_seed.
    let mut pub_pre = [0u8; 192];
    pub_pre[0..32].copy_from_slice(keccak256(b"PQGuard.v1.pub_seed").as_slice());
    pub_pre[32..64].copy_from_slice(&U256::from(31337u64).to_be_bytes::<32>());
    pub_pre[76..96].copy_from_slice(ctx.safe.as_slice());
    pub_pre[108..128].copy_from_slice(ctx.guard.as_slice());
    pub_pre[140..160].copy_from_slice(ctx.signer.as_slice());
    pub_pre[160..192].copy_from_slice(&U256::from(7u32).to_be_bytes::<32>());
    let expected_pub_seed = &keccak256(pub_pre)[0..11];
    let pub_seed = ctx.pub_seed().unwrap();
    assert_eq!(&pub_seed[..], expected_pub_seed);

    // Independent 32-byte Layout CS for chain_seed.
    let mut cs_pre = [0u8; 32];
    cs_pre[0] = TAG_CHAIN_SEED;
    cs_pre[1..12].copy_from_slice(&pub_seed);
    cs_pre[24..32].copy_from_slice(&31337u64.to_be_bytes());
    assert_eq!(&ctx.chain_seed().unwrap()[..], &keccak256(cs_pre)[0..11]);

    // Independent 224-byte local_seed + 64-byte Layout K_master.
    let mut loc_pre = [0u8; 224];
    loc_pre[0..32].copy_from_slice(keccak256(b"PQGuard.v1.local_seed").as_slice());
    loc_pre[32..64].copy_from_slice(&U256::from(31337u64).to_be_bytes::<32>());
    loc_pre[76..96].copy_from_slice(ctx.safe.as_slice());
    loc_pre[108..128].copy_from_slice(ctx.guard.as_slice());
    loc_pre[140..160].copy_from_slice(ctx.signer.as_slice());
    loc_pre[160..192].copy_from_slice(&U256::from(7u32).to_be_bytes::<32>());
    loc_pre[192..224].copy_from_slice(&raw_master);
    let local_seed = keccak256(loc_pre);

    let mut km = [0u8; 64];
    km[0] = TAG_K_MASTER;
    km[12] = PROFILE_ID;
    km[13] = 0x02;
    km[14..22].copy_from_slice(&31337u64.to_be_bytes());
    km[32..64].copy_from_slice(local_seed.as_slice());
    let expected_sk_seed = keccak256(km).0;

    km[13] = 0x03;
    let expected_sk_prf = keccak256(km).0;

    let secrets = master.derive_local_secrets(&ctx).unwrap();
    assert_eq!(secrets.fts_sk_seed(), &expected_sk_seed);
    assert_eq!(secrets.fts_sk_prf(), &expected_sk_prf);

    // Changing epoch produces distinct seeds and secrets.
    let mut ctx2 = ctx;
    ctx2.epoch = 8;
    assert_ne!(ctx.pub_seed().unwrap(), ctx2.pub_seed().unwrap());
    let secrets2 = master.derive_local_secrets(&ctx2).unwrap();
    assert_ne!(secrets.fts_sk_seed(), secrets2.fts_sk_seed());
    assert_ne!(secrets.fts_sk_prf(), secrets2.fts_sk_prf());
}

#[test]
fn position_encodings_and_hash_layouts_match_spec() {
    // bgs_sk_pos: bucket(10) || layer(4) || owner(6) || pair_idx(6) || zero(17) || chain_id(53)
    let max_chain = MAX_CHAIN_ID_EXCLUSIVE - 1;
    let pos = encode_bgs_sk_pos(1023, 9, 63, 31, max_chain);
    let mut wide = [0u8; 16];
    wide[4..16].copy_from_slice(&pos);
    let val = u128::from_be_bytes(wide);
    assert_eq!((val >> 86) & 0x3ff, 1023);
    assert_eq!((val >> 82) & 0xf, 9);
    assert_eq!((val >> 76) & 0x3f, 63);
    assert_eq!((val >> 70) & 0x3f, 31);
    assert_eq!((val >> 53) & 0x1ffff, 0);
    assert_eq!(val & ((1u128 << 53) - 1), max_chain as u128);

    // local_pos_chain: bucket(10) || layer(4) || owner(6) || kind(1) || node(7) || step(2) || zero(2)
    let pc = encode_local_pos_chain(1023, 9, 63, 1, 127, 1);
    assert_eq!(pc >> 22, 1023);
    assert_eq!((pc >> 18) & 0xf, 9);
    assert_eq!((pc >> 12) & 0x3f, 63);
    assert_eq!((pc >> 11) & 1, 1);
    assert_eq!((pc >> 4) & 0x7f, 127);
    assert_eq!((pc >> 2) & 3, 1);
    assert_eq!(pc & 3, 0);

    // local_pos_comb subroles 0..3
    assert_eq!(encode_pos_link(512, 5, 17, 42) >> 30, 0);
    assert_eq!(encode_pos_owner_node(512, 5, 17, 63) >> 30, 1);
    assert_eq!(encode_pos_init_tree(512, 3) >> 30, 2);
    assert_eq!(encode_pos_outer_tree(1023) >> 30, 3);
    assert_eq!(encode_pos_outer_tree(1023) & ((1 << 20) - 1), 0);

    // Direct byte-level verification of Layouts K, S1, T16, R, M, B.
    let pub_seed = [0x11u8; 11];
    let chain_seed = [0x22u8; 11];
    let sk_seed = [0x33u8; 32];
    let sk_prf = [0x44u8; 32];
    let a = [0x55u8; 16];
    let b = [0x66u8; 16];
    let root = [0x77u8; 16];
    let digest = B256::from([0x88u8; 32]);

    let mut k_buf = init_guard_sk_buf(&pub_seed, &sk_seed);
    let (ge, go) = derive_guard_pair(&mut k_buf, 12, 3, 4, 5, 99);
    let mut k_exp = [0u8; 64];
    k_exp[0] = TAG_GUARD_SK;
    k_exp[1..12].copy_from_slice(&pub_seed);
    k_exp[12..24].copy_from_slice(&encode_bgs_sk_pos(12, 3, 4, 5, 99));
    k_exp[32..64].copy_from_slice(&sk_seed);
    let k_h = keccak256(k_exp);
    assert_eq!(&*ge, &k_h[0..16]);
    assert_eq!(&*go, &k_h[16..32]);

    let mut s1_exp = [0u8; 32];
    s1_exp[0] = TAG_CHAIN_STEP;
    s1_exp[1..12].copy_from_slice(&chain_seed);
    s1_exp[12..16].copy_from_slice(&pc.to_be_bytes());
    s1_exp[16..32].copy_from_slice(&a);
    assert_eq!(hash_s1(&chain_seed, pc, &a), keccak256(s1_exp)[0..16]);

    let comb = encode_pos_link(1, 2, 3, 4);
    let mut t16_exp = [0u8; 48];
    t16_exp[0] = TAG_COMBINE;
    t16_exp[1..12].copy_from_slice(&chain_seed);
    t16_exp[12..16].copy_from_slice(&comb.to_be_bytes());
    t16_exp[16..32].copy_from_slice(&a);
    t16_exp[32..48].copy_from_slice(&b);
    assert_eq!(
        hash_t16(&chain_seed, comb, &a, &b),
        keccak256(t16_exp)[0..16]
    );

    let mut r_exp = [0u8; 76];
    r_exp[0] = TAG_SALT_R;
    r_exp[1..12].copy_from_slice(&pub_seed);
    r_exp[12..44].copy_from_slice(&sk_prf);
    r_exp[44..76].copy_from_slice(digest.as_slice());
    let salt_r = derive_salt_r(&pub_seed, &sk_prf, &digest);
    assert_eq!(salt_r, keccak256(r_exp)[0..16]);

    let mut m_exp = [0u8; 96];
    m_exp[0] = TAG_MSG_COMPRESS;
    m_exp[1..12].copy_from_slice(&pub_seed);
    m_exp[12..28].copy_from_slice(&salt_r);
    m_exp[32..48].copy_from_slice(&root);
    m_exp[48..52].copy_from_slice(&42u32.to_be_bytes());
    m_exp[64..96].copy_from_slice(digest.as_slice());
    let m_prime = hash_message_compress(&pub_seed, &salt_r, &root, 42, &digest);
    assert_eq!(m_prime, keccak256(m_exp));

    let mut b_exp = [0u8; 64];
    b_exp[0] = TAG_ENCODER;
    b_exp[1..12].copy_from_slice(&pub_seed);
    b_exp[28..32].copy_from_slice(&123_456u32.to_be_bytes());
    b_exp[32..64].copy_from_slice(m_prime.as_slice());
    assert_eq!(
        hash_encoder_block(&pub_seed, &m_prime, 123_456),
        keccak256(b_exp).0
    );
}

#[test]
fn decoder_rejection_boundaries_and_bit_layout() {
    let make_word = |rej: u32, bk: u16, init_o: u8, idx: [u8; R_DAG], e_val: u64| -> [u8; 32] {
        let mut w = (U256::from(rej) << 224usize)
            | (U256::from(bk) << 214usize)
            | (U256::from(init_o) << 212usize)
            | (U256::from(e_val) << 105usize);
        for (ell, &leaf) in idx.iter().enumerate() {
            w |= U256::from(leaf) << (206usize - 6 * ell);
        }
        w.to_be_bytes::<32>()
    };

    let idx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 63];
    // Reject at exact boundary rej == DELTA.
    assert!(decode_encoder_output(&make_word(DELTA, 0, 0, idx, 0)).is_none());
    // Reject at exact boundary e_val == CW_POW.
    assert!(decode_encoder_output(&make_word(0, 0, 0, idx, CW_POW)).is_none());

    // Accept at exact upper boundary rej == DELTA - 1 and e_val == CW_POW - 1 (all cw == 24).
    let decoded = decode_encoder_output(&make_word(DELTA - 1, 1023, 3, idx, CW_POW - 1))
        .expect("boundary word must qualify");
    assert_eq!(decoded.bk, 1023);
    assert_eq!(decoded.init_o, 3);
    assert_eq!(decoded.idx, idx);
    assert_eq!(decoded.cw, [24u8; R_DAG]);
}

#[test]
fn parallel_counter_search_finds_exact_smallest_counter() {
    let pub_seed = [0x9au8; 11];
    let m_prime = keccak256(b"counter-search-determinism-test");
    let (ctr, decoded) = search_counter(&pub_seed, &m_prime).expect("counter found");

    // Verify no strictly smaller counter qualifies.
    for c in 0..ctr {
        let h = hash_encoder_block(&pub_seed, &m_prime, c);
        assert!(
            decode_encoder_output(&h).is_none(),
            "found smaller qualifying counter {c} < {ctr}"
        );
    }
    assert_eq!(
        decode_encoder_output(&hash_encoder_block(&pub_seed, &m_prime, ctr)),
        Some(decoded)
    );
}

#[test]
fn ct_select_guard_selects_without_branches() {
    let g0 = [0x10u8; 16];
    let g1 = [0x20u8; 16];
    let g2 = [0x30u8; 16];
    assert_eq!(ct_select_guard(&g0, &g1, &g2, 0), g0);
    assert_eq!(ct_select_guard(&g0, &g1, &g2, 1), g1);
    assert_eq!(ct_select_guard(&g0, &g1, &g2, 2), g2);
}

#[test]
fn secret_types_zeroize_and_redact_debug() {
    let mut master =
        MasterSeed::from_hex("0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .unwrap();
    let ctx = sample_ctx();
    let mut secrets = master.derive_local_secrets(&ctx).unwrap();

    assert!(!format!("{master:?}").contains("01234567"));
    assert!(!format!("{secrets:?}").contains(&hex::encode(&secrets.fts_sk_seed()[..4])));

    master.zeroize();
    assert_eq!(master.as_bytes(), &[0u8; 32]);

    secrets.zeroize();
    assert_eq!(secrets.fts_sk_seed(), &[0u8; 32]);
    assert_eq!(secrets.fts_sk_prf(), &[0u8; 32]);
}

#[test]
fn single_bucket_seq_and_par_agree() {
    let ctx = sample_ctx();
    let master = MasterSeed::from_bytes([0x5au8; 32]);
    let secrets = master.derive_local_secrets(&ctx).unwrap();
    let (pub_seed, chain_seed) = ctx.derived_seeds().unwrap();

    for bk in [0u16, 1023u16] {
        let seq = build_bucket_root_seq(&secrets, &pub_seed, &chain_seed, ctx.chain_id, bk);
        let par = build_bucket_root_par(&secrets, &pub_seed, &chain_seed, ctx.chain_id, bk);
        assert_eq!(seq, par);
    }
}

#[test]
fn safe_v15_hashes_and_signature_appending() {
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
    assert_eq!(SAFE_MSG_TYPEHASH, keccak256(b"SafeMessage(bytes message)"));

    let chain_id = U256::from(1u8) << 80usize;
    let safe = address!("1000000000000000000000000000000000000001");
    let to = address!("2000000000000000000000000000000000000002");

    let domain = safe_domain_separator(chain_id, safe);
    let mut dom_pre = [0u8; 96];
    dom_pre[0..32].copy_from_slice(DOMAIN_SEPARATOR_TYPEHASH.as_slice());
    dom_pre[53] = 1;
    dom_pre[76..96].copy_from_slice(safe.as_slice());
    assert_eq!(domain, keccak256(dom_pre));

    let tx_hash_call = safe_tx_hash(
        chain_id,
        safe,
        to,
        U256::from(100u64),
        b"\xde\xad\xbe\xef",
        SAFE_OP_CALL,
        U256::from(21_000u64),
        U256::ZERO,
        U256::ZERO,
        Address::ZERO,
        Address::ZERO,
        U256::from(3u64),
    );
    let tx_hash_del = safe_tx_hash(
        chain_id,
        safe,
        to,
        U256::from(100u64),
        b"\xde\xad\xbe\xef",
        SAFE_OP_DELEGATE_CALL,
        U256::from(21_000u64),
        U256::ZERO,
        U256::ZERO,
        Address::ZERO,
        Address::ZERO,
        U256::from(3u64),
    );
    assert_ne!(tx_hash_call, tx_hash_del);

    // ERC-1271 encodes abi.encode(dataHash) == raw 32 bytes of dataHash.
    let data_hash = keccak256(b"hello-erc1271");
    assert_eq!(
        safe_erc1271_hash(chain_id, safe, data_hash),
        safe_message_hash(chain_id, safe, data_hash.as_slice())
    );

    // append_pq_signatures sorts in ascending Address (uint160) order and rejects duplicates.
    let owner_low = address!("000000000000000000000000000000000000000a");
    let owner_high = address!("f000000000000000000000000000000000000001");
    assert!(owner_low < owner_high);

    let sig_low = Signature::from_bytes([0x11u8; SIG_LEN]);
    let sig_high = Signature::from_bytes([0x22u8; SIG_LEN]);
    let safe_prefix = vec![0xaau8; 130];

    let combined = append_pq_signatures(
        &safe_prefix,
        &[(owner_high, sig_high.clone()), (owner_low, sig_low.clone())],
    )
    .unwrap();
    assert_eq!(combined.len(), 130 + 2 * SIG_LEN);
    assert_eq!(&combined[0..130], &safe_prefix[..]);
    assert_eq!(&combined[130..130 + SIG_LEN], sig_low.as_slice());
    assert_eq!(&combined[130 + SIG_LEN..], sig_high.as_slice());

    let dup_err = append_pq_signatures(
        &safe_prefix,
        &[(owner_low, sig_low.clone()), (owner_low, sig_high)],
    );
    assert!(matches!(dup_err, Err(SignerError::DuplicateOwner(a)) if a == owner_low));
}

#[test]
fn save_atomic_retries_past_stale_temp_file() {
    use pqguard_signer::{BucketCache, N, NUM_BUCKETS};
    use std::fs;

    let ctx = SigningContext::new(
        1,
        address!("1111111111111111111111111111111111111111"),
        address!("2222222222222222222222222222222222222222"),
        address!("3333333333333333333333333333333333333333"),
        1,
    )
    .unwrap();
    let cache = BucketCache {
        context: ctx,
        bucket_roots: Box::new([[0x42u8; N]; NUM_BUCKETS]),
    };

    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("pqguard_save_atomic_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let target = dir.join("bucket.cache");
    // Pre-create stale sibling temp files for seq 0..3 so File::create_new must retry.
    let stale_paths: Vec<_> = (0..3)
        .map(|seq| dir.join(format!(".bucket.cache.tmp.{pid}.{seq}")))
        .collect();
    for p in &stale_paths {
        fs::write(p, b"stale").unwrap();
    }

    cache.save_atomic(&target).unwrap();
    assert_eq!(BucketCache::load(&target).unwrap(), cache);
    for p in &stale_paths {
        assert_eq!(fs::read(p).unwrap(), b"stale");
    }

    let _ = fs::remove_dir_all(&dir);
}
