use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use alloy_primitives::{address, keccak256, Address, U256};
use pqguard_signer::{
    safe_erc1271_hash, safe_tx_hash, sign_with_bucket_roots, sync_signer, verify_signature,
    BucketCache, MasterSeed, SignerError, SigningContext, CACHE_FILE_LEN, SAFE_OP_CALL, SIG_LEN,
};

fn unique_tmp_path(name: &str) -> PathBuf {
    let pid = std::process::id();
    std::env::temp_dir().join(format!("pqguard_test_{pid}_{name}"))
}

/// Runs a full 1,024-bucket build once and exercises cache persistence, verification, corruption,
/// O(1) synchronization, cached vs cold signing identity, tampering, and the CLI binary.
#[test]
fn full_bucket_cache_sign_verify_sync_and_cli_lifecycle() {
    let ctx = SigningContext::new(
        31337,
        address!("1111111111111111111111111111111111111111"),
        address!("2222222222222222222222222222222222222222"),
        address!("3333333333333333333333333333333333333333"),
        1,
    )
    .unwrap();
    let seed_hex = "0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let master = MasterSeed::from_hex(seed_hex).unwrap();
    let secrets = master.derive_local_secrets(&ctx).unwrap();

    // 1. Full 1,024-bucket build.
    let t_build = Instant::now();
    let cache = BucketCache::build(&secrets, ctx).unwrap();
    let build_ms = t_build.elapsed().as_millis();
    let root = cache.compute_root().unwrap();

    // 2. Atomic save, load, and <1ms public verification.
    let cache_path = unique_tmp_path("bucket.cache");
    cache.save_atomic(&cache_path).unwrap();
    assert_eq!(
        fs::metadata(&cache_path).unwrap().len() as usize,
        CACHE_FILE_LEN
    );

    let loaded = BucketCache::load(&cache_path).unwrap();
    assert_eq!(loaded, cache);

    let t_verify_cache = Instant::now();
    assert_eq!(loaded.verify(&root).unwrap(), root);
    let verify_cache_us = t_verify_cache.elapsed().as_micros();

    // 3. Cache corruption & rejection cases.
    let mut bad_root = root;
    bad_root[0] ^= 0x01;
    assert!(matches!(
        loaded.verify(&bad_root),
        Err(SignerError::RootMismatch { .. })
    ));

    let raw_bytes = cache.to_bytes().unwrap();
    let mut bad_magic = raw_bytes.clone();
    bad_magic[0] ^= 0xff;
    assert!(matches!(
        BucketCache::from_bytes(&bad_magic),
        Err(SignerError::InvalidCache(_))
    ));

    let mut bad_reserved = raw_bytes.clone();
    bad_reserved[10] = 1;
    assert!(matches!(
        BucketCache::from_bytes(&bad_reserved),
        Err(SignerError::InvalidCache(_))
    ));

    assert!(matches!(
        BucketCache::from_bytes(&raw_bytes[..CACHE_FILE_LEN - 1]),
        Err(SignerError::InvalidCache(_))
    ));

    let mut flipped_bucket = loaded.clone();
    flipped_bucket.bucket_roots[512][7] ^= 0x80;
    assert!(matches!(
        flipped_bucket.verify(&root),
        Err(SignerError::RootMismatch { .. })
    ));

    // 4. O(1) synchronization with valid cache (< 1 ms) and safe mismatch rejection at sign time.
    let synced = sync_signer(&master, ctx, root, Some(&cache_path)).unwrap();
    assert_eq!(synced.root(), root);

    let wrong_master = MasterSeed::from_bytes([0xffu8; 32]);
    let wrong_synced = sync_signer(&wrong_master, ctx, root, Some(&cache_path)).unwrap();
    let probe_digest = keccak256(b"wrong-seed-probe");
    assert!(matches!(
        wrong_synced.sign(&probe_digest),
        Err(SignerError::BucketRootMismatch { .. })
    ));

    // 5. Sign Safe transaction hash and ERC-1271 hash, verify determinism and cold-vs-cached identity.
    let digest1 = safe_tx_hash(
        ctx.chain_id,
        ctx.safe,
        address!("4444444444444444444444444444444444444444"),
        U256::from(1_000_000u64),
        b"\x01\x02\x03\x04",
        SAFE_OP_CALL,
        U256::ZERO,
        U256::ZERO,
        U256::ZERO,
        Address::ZERO,
        Address::ZERO,
        U256::ZERO,
    );
    let digest2 = safe_erc1271_hash(ctx.chain_id, ctx.safe, keccak256(b"erc1271-payload"));

    let t_sign = Instant::now();
    let sig1 = synced.sign(&digest1).unwrap();
    let sign_ms = t_sign.elapsed().as_millis();
    assert_eq!(sig1.as_slice().len(), SIG_LEN);
    verify_signature(&ctx, &root, &digest1, sig1.as_slice()).unwrap();

    // Deterministic re-signing produces byte-for-byte identical output.
    let sig1_repeat = synced.sign(&digest1).unwrap();
    assert_eq!(sig1, sig1_repeat);

    // Signing directly from the freshly built in-memory roots matches cached signing byte-for-byte.
    let sig1_direct =
        sign_with_bucket_roots(&secrets, &ctx, &cache.bucket_roots, &digest1).unwrap();
    assert_eq!(sig1, sig1_direct);

    let sig2 = synced.sign(&digest2).unwrap();
    assert_ne!(sig1, sig2);
    verify_signature(&ctx, &root, &digest2, sig2.as_slice()).unwrap();

    // 6. Signature tamper and domain mismatch tests.
    assert!(matches!(
        verify_signature(&ctx, &root, &digest1, &sig1.as_slice()[..SIG_LEN - 1]),
        Err(SignerError::InvalidSignatureLength {
            expected: SIG_LEN,
            actual: 1331
        })
    ));
    let mut oversized = sig1.as_slice().to_vec();
    oversized.push(0);
    assert!(matches!(
        verify_signature(&ctx, &root, &digest1, &oversized),
        Err(SignerError::InvalidSignatureLength {
            expected: SIG_LEN,
            actual: 1333
        })
    ));

    // Flip bits across ctr, R, layer guards/siblings, init_sibs, and bucket_sibs.
    for offset in [0usize, 3, 4, 20, 132, 1139, 1140, 1172, SIG_LEN - 1] {
        let mut tampered = *sig1.as_bytes();
        tampered[offset] ^= 0x01;
        assert!(
            verify_signature(&ctx, &root, &digest1, &tampered).is_err(),
            "tampered signature at byte {offset} must fail"
        );
    }

    assert!(verify_signature(&ctx, &root, &digest2, sig1.as_slice()).is_err());
    assert!(verify_signature(&ctx, &bad_root, &digest1, sig1.as_slice()).is_err());

    let mut wrong_epoch = ctx;
    wrong_epoch.epoch = 2;
    assert!(verify_signature(&wrong_epoch, &root, &digest1, sig1.as_slice()).is_err());

    let mut wrong_chain = ctx;
    wrong_chain.chain_id = 1;
    assert!(verify_signature(&wrong_chain, &root, &digest1, sig1.as_slice()).is_err());

    let mut wrong_safe = ctx;
    wrong_safe.safe = address!("9999999999999999999999999999999999999999");
    assert!(verify_signature(&wrong_safe, &root, &digest1, sig1.as_slice()).is_err());

    let mut wrong_guard = ctx;
    wrong_guard.guard = address!("9999999999999999999999999999999999999999");
    assert!(verify_signature(&wrong_guard, &root, &digest1, sig1.as_slice()).is_err());

    let mut wrong_signer = ctx;
    wrong_signer.signer = address!("9999999999999999999999999999999999999999");
    assert!(verify_signature(&wrong_signer, &root, &digest1, sig1.as_slice()).is_err());

    // 7. End-to-end CLI checks (verify-cache, sign via env/file/stdin + --append-to, verify).
    let bin = env!("CARGO_BIN_EXE_pqguard-signer");
    let root_hex = format!("0x{}", hex::encode(root));
    let bad_root_hex = format!("0x{}", hex::encode(bad_root));
    let digest1_hex = format!("0x{}", hex::encode(digest1));
    let safe_hex = format!("{:#x}", ctx.safe);
    let guard_hex = format!("{:#x}", ctx.guard);
    let signer_hex = format!("{:#x}", ctx.signer);

    let out_vc = Command::new(bin)
        .args([
            "verify-cache",
            "--cache",
            cache_path.to_str().unwrap(),
            "--expect-root",
            &root_hex,
            "--epoch",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        out_vc.status.success(),
        "verify-cache failed: {}",
        String::from_utf8_lossy(&out_vc.stderr)
    );

    let out_vc_bad = Command::new(bin)
        .args([
            "verify-cache",
            "--cache",
            cache_path.to_str().unwrap(),
            "--expect-root",
            &bad_root_hex,
        ])
        .output()
        .unwrap();
    assert!(!out_vc_bad.status.success());

    let out_vc_bad_epoch = Command::new(bin)
        .args([
            "verify-cache",
            "--cache",
            cache_path.to_str().unwrap(),
            "--expect-root",
            &root_hex,
            "--epoch",
            "2",
        ])
        .output()
        .unwrap();
    assert!(!out_vc_bad_epoch.status.success());

    // CLI sign rejects loading an existing cache without --expect-root
    let out_sign_no_root = Command::new(bin)
        .env("TEST_PQ_SEED", seed_hex)
        .args([
            "sign",
            "--chain-id",
            "31337",
            "--safe",
            &safe_hex,
            "--guard",
            &guard_hex,
            "--signer",
            &signer_hex,
            "--epoch",
            "1",
            "--seed-env",
            "TEST_PQ_SEED",
            "--cache",
            cache_path.to_str().unwrap(),
            "--digest",
            &digest1_hex,
        ])
        .output()
        .unwrap();
    assert!(!out_sign_no_root.status.success());

    // CLI sign via --seed-env
    let out_sign_env = Command::new(bin)
        .env("TEST_PQ_SEED", seed_hex)
        .args([
            "sign",
            "--chain-id",
            "31337",
            "--safe",
            &safe_hex,
            "--guard",
            &guard_hex,
            "--signer",
            &signer_hex,
            "--epoch",
            "1",
            "--seed-env",
            "TEST_PQ_SEED",
            "--cache",
            cache_path.to_str().unwrap(),
            "--expect-root",
            &root_hex,
            "--digest",
            &digest1_hex,
        ])
        .output()
        .unwrap();
    assert!(
        out_sign_env.status.success(),
        "CLI sign (--seed-env) failed: {}",
        String::from_utf8_lossy(&out_sign_env.stderr)
    );
    let cli_sig_hex = String::from_utf8(out_sign_env.stdout).unwrap();
    assert_eq!(
        cli_sig_hex.trim(),
        format!("0x{}", hex::encode(sig1.as_slice()))
    );

    // CLI sign via --seed-file with --append-to
    let seed_file = unique_tmp_path("seed.hex");
    fs::write(&seed_file, format!("{seed_hex}\n")).unwrap();
    let file_context = [
        "--chain-id",
        "31337",
        "--safe",
        &safe_hex,
        "--guard",
        &guard_hex,
        "--signer",
        &signer_hex,
        "--epoch",
        "1",
        "--seed-file",
        seed_file.to_str().unwrap(),
    ];
    let collision = Command::new(bin)
        .arg("build-cache")
        .args(file_context)
        .arg("--cache")
        .arg(&seed_file)
        .output()
        .unwrap();
    assert!(!collision.status.success());
    assert_eq!(fs::read_to_string(&seed_file).unwrap().trim(), seed_hex);

    // Hardlink, symlink, non-existent parent `..` traversal, and redirected stdin collisions are rejected
    // without creating junk directories or modifying the seed file.
    let hardlink = unique_tmp_path("seed_hardlink.hex");
    let _ = fs::remove_file(&hardlink);
    fs::hard_link(&seed_file, &hardlink).unwrap();
    let hardlink_out = Command::new(bin)
        .arg("build-cache")
        .args(file_context)
        .arg("--cache")
        .arg(&hardlink)
        .output()
        .unwrap();
    assert!(!hardlink_out.status.success());
    let _ = fs::remove_file(&hardlink);

    #[cfg(unix)]
    {
        let symlink = unique_tmp_path("seed_symlink.hex");
        let _ = fs::remove_file(&symlink);
        std::os::unix::fs::symlink(&seed_file, &symlink).unwrap();
        let symlink_out = Command::new(bin)
            .arg("build-cache")
            .args(file_context)
            .arg("--cache")
            .arg(&symlink)
            .output()
            .unwrap();
        assert!(!symlink_out.status.success());
        let _ = fs::remove_file(&symlink);
    }

    let junk_parent = unique_tmp_path("should_not_be_created");
    let _ = fs::remove_dir_all(&junk_parent);
    let traversal_cache = junk_parent.join("..").join(seed_file.file_name().unwrap());
    let traversal_out = Command::new(bin)
        .arg("build-cache")
        .args(file_context)
        .arg("--cache")
        .arg(&traversal_cache)
        .output()
        .unwrap();
    assert!(!traversal_out.status.success());
    assert!(!junk_parent.exists());

    let stdin_seed = fs::File::open(&seed_file).unwrap();
    let stdin_collision = Command::new(bin)
        .args([
            "build-cache",
            "--chain-id",
            "31337",
            "--safe",
            &safe_hex,
            "--guard",
            &guard_hex,
            "--signer",
            &signer_hex,
            "--epoch",
            "1",
            "--seed-stdin",
            "--cache",
            seed_file.to_str().unwrap(),
        ])
        .stdin(Stdio::from(stdin_seed))
        .output()
        .unwrap();
    assert!(!stdin_collision.status.success());
    assert_eq!(fs::read_to_string(&seed_file).unwrap().trim(), seed_hex);

    // Invalid seed must fail before creating missing parent directories for --cache
    let bad_seed = unique_tmp_path("bad_seed.hex");
    fs::write(&bad_seed, "not-hex\n").unwrap();
    let bad_parent = unique_tmp_path("bad_seed_parent");
    let _ = fs::remove_dir_all(&bad_parent);
    let bad_seed_out = Command::new(bin)
        .args([
            "build-cache",
            "--chain-id",
            "31337",
            "--safe",
            &safe_hex,
            "--guard",
            &guard_hex,
            "--signer",
            &signer_hex,
            "--epoch",
            "1",
            "--seed-file",
            bad_seed.to_str().unwrap(),
            "--cache",
            bad_parent.join("out.cache").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_seed_out.status.success());
    assert!(!bad_parent.exists());
    let _ = fs::remove_file(&bad_seed);

    let out_sign_append = Command::new(bin)
        .arg("sign")
        .args(file_context)
        .args([
            "--cache",
            cache_path.to_str().unwrap(),
            "--expect-root",
            &root_hex,
            "--digest",
            &digest1_hex,
            "--append-to",
            "0xdeadbeef",
        ])
        .output()
        .unwrap();
    assert!(out_sign_append.status.success());
    let appended_hex = String::from_utf8(out_sign_append.stdout).unwrap();
    assert_eq!(
        appended_hex.trim(),
        format!("0xdeadbeef{}", hex::encode(sig1.as_slice()))
    );

    // CLI sign via --seed-stdin
    let mut child = Command::new(bin)
        .args([
            "sign",
            "--chain-id",
            "31337",
            "--safe",
            &safe_hex,
            "--guard",
            &guard_hex,
            "--signer",
            &signer_hex,
            "--epoch",
            "1",
            "--seed-stdin",
            "--cache",
            cache_path.to_str().unwrap(),
            "--expect-root",
            &root_hex,
            "--digest",
            &digest1_hex,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("{seed_hex}\n").as_bytes())
        .unwrap();
    let out_sign_stdin = child.wait_with_output().unwrap();
    assert!(out_sign_stdin.status.success());
    assert_eq!(
        String::from_utf8(out_sign_stdin.stdout).unwrap().trim(),
        format!("0x{}", hex::encode(sig1.as_slice()))
    );

    // CLI verify (valid + invalid)
    let out_ver = Command::new(bin)
        .args([
            "verify",
            "--chain-id",
            "31337",
            "--safe",
            &safe_hex,
            "--guard",
            &guard_hex,
            "--signer",
            &signer_hex,
            "--epoch",
            "1",
            "--root",
            &root_hex,
            "--digest",
            &digest1_hex,
            "--signature",
            cli_sig_hex.trim(),
        ])
        .output()
        .unwrap();
    assert!(out_ver.status.success());

    let mut bad_sig = *sig1.as_bytes();
    bad_sig[100] ^= 0x01;
    let out_ver_bad = Command::new(bin)
        .args([
            "verify",
            "--chain-id",
            "31337",
            "--safe",
            &safe_hex,
            "--guard",
            &guard_hex,
            "--signer",
            &signer_hex,
            "--epoch",
            "1",
            "--root",
            &root_hex,
            "--digest",
            &digest1_hex,
            "--signature",
            &format!("0x{}", hex::encode(bad_sig)),
        ])
        .output()
        .unwrap();
    assert!(!out_ver_bad.status.success());

    let _ = fs::remove_file(&cache_path);
    let _ = fs::remove_file(&seed_file);

    eprintln!(
        "[bench] full_cache_build={build_ms}ms verify_cache={verify_cache_us}us cached_sign={sign_ms}ms"
    );
}
