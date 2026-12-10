use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use alloy_primitives::{keccak256, Address, B256, U256};
use pqguard_signer::{
    safe_erc1271_hash, safe_tx_hash, set_root_digest, verify_signature, BucketCache, MasterSeed,
    Signature, SignerError, SigningContext, SyncedSigner, SAFE_OP_CALL, SIGNATURE_LEN,
};

const SEED_HEX: &str = "0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
const SEED_VARIABLE: &str = "PQGUARD_TEST_SEED";
const CHAIN_ID: u64 = 31337;
const SAFE: Address = Address::repeat_byte(0x11);
const GUARD: Address = Address::repeat_byte(0x22);
const SIGNER: Address = Address::repeat_byte(0x33);

fn context(
    chain_id: u64,
    safe: Address,
    guard: Address,
    signer: Address,
    epoch: u32,
) -> SigningContext {
    SigningContext::new(U256::from(chain_id), safe, guard, signer, epoch).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// A directory for the files of one test run. Removed on drop.
struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("pqguard_test_{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs the signer binary with the key identification arguments that `subcommand` takes and
/// with the seed in `SEED_VARIABLE`.
fn run_cli(subcommand: &str, arguments: &[&str]) -> Output {
    cli(subcommand, arguments).output().unwrap()
}

fn cli(subcommand: &str, arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqguard-signer"));
    command.arg(subcommand).env(SEED_VARIABLE, SEED_HEX);
    if subcommand != "verify-cache" {
        command.args(["--chain-id", &CHAIN_ID.to_string()]);
        command.args(["--safe", &SAFE.to_string()]);
        command.args(["--guard", &GUARD.to_string()]);
        command.args(["--signer", &SIGNER.to_string()]);
        command.args(["--epoch", "1"]);
    }
    command.args(arguments);
    command
}

fn stdout(output: &Output) -> &str {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::str::from_utf8(&output.stdout).unwrap().trim()
}

/// Builds one key and checks the library and the command-line tool with it. All checks share
/// the key because building a key is slow.
#[test]
fn key_lifecycle() {
    let directory = TestDirectory::new();
    let cache_path = directory.file("bucket.cache");
    let context = context(CHAIN_ID, SAFE, GUARD, SIGNER, 1);
    let master_seed = MasterSeed::from_hex(SEED_HEX).unwrap();

    let built_signer = SyncedSigner::build(&master_seed, context, Some(&cache_path)).unwrap();
    let root = built_signer.root();
    let mut other_root = root;
    other_root[0] ^= 1;

    let transaction_digest = safe_tx_hash(
        U256::from(CHAIN_ID),
        SAFE,
        Address::repeat_byte(0x44),
        U256::from(1_000_000),
        &[1, 2, 3, 4],
        SAFE_OP_CALL,
        U256::ZERO,
        U256::ZERO,
        U256::ZERO,
        Address::ZERO,
        Address::ZERO,
        U256::ZERO,
    );
    let message_digest = safe_erc1271_hash(U256::from(CHAIN_ID), SAFE, keccak256(b"message"));
    let signature = built_signer.sign(&transaction_digest).unwrap();

    cache_and_signer(&cache_path, context, &master_seed, &root, &other_root);
    signatures(
        &built_signer,
        context,
        &root,
        &other_root,
        &transaction_digest,
        &message_digest,
        &signature,
    );
    cli_verify_cache(&cache_path, &root, &other_root);
    cli_sign_and_verify(
        &directory,
        &cache_path,
        &root,
        &transaction_digest,
        &signature,
    );
    cli_refuses_to_replace_other_files(&directory);
}

fn cache_and_signer(
    cache_path: &Path,
    context: SigningContext,
    master_seed: &MasterSeed,
    root: &[u8; 16],
    other_root: &[u8; 16],
) {
    let cache = BucketCache::load(cache_path).unwrap();
    assert_eq!(*cache.context(), context);
    assert_eq!(cache.root(), *root);
    cache.verify(root).unwrap();
    assert!(matches!(
        cache.verify(other_root),
        Err(SignerError::RootMismatch { .. })
    ));

    // A valid cache file is used as it is. A seed that does not belong to it is detected when
    // the signer rebuilds a bucket.
    let wrong_seed = MasterSeed::from_bytes([0xff; 32]);
    let signer = SyncedSigner::sync(&wrong_seed, context, *root, Some(cache_path)).unwrap();
    assert!(matches!(
        signer.sign(&keccak256(b"digest")),
        Err(SignerError::BucketRootMismatch { .. })
    ));

    // Without a usable cache file the key is rebuilt, and a root that the seed does not
    // produce is rejected.
    assert!(matches!(
        SyncedSigner::sync(master_seed, context, *other_root, None),
        Err(SignerError::RootMismatch { .. })
    ));
}

fn signatures(
    built_signer: &SyncedSigner,
    context: SigningContext,
    root: &[u8; 16],
    other_root: &[u8; 16],
    transaction_digest: &B256,
    message_digest: &B256,
    signature: &Signature,
) {
    let bytes = signature.as_slice();
    assert_eq!(bytes.len(), SIGNATURE_LEN);
    verify_signature(&context, root, transaction_digest, bytes).unwrap();

    // Signing is deterministic, also across a signer that loaded the cache file.
    assert_eq!(&built_signer.sign(transaction_digest).unwrap(), signature);
    let message_signature = built_signer.sign(message_digest).unwrap();
    assert_ne!(&message_signature, signature);
    verify_signature(&context, root, message_digest, message_signature.as_slice()).unwrap();

    for length in [SIGNATURE_LEN - 1, SIGNATURE_LEN + 1] {
        let mut resized = bytes.to_vec();
        resized.resize(length, 0);
        assert!(matches!(
            verify_signature(&context, root, transaction_digest, &resized),
            Err(SignerError::InvalidSignatureLength { actual, .. }) if actual == length
        ));
    }

    // One changed bit in the counter, the salt, a guard value, and siblings of each tree in both
    // coordinates.
    for offset in [
        0,
        3,
        4,
        20,
        116,
        595,
        596,
        692,
        868,
        1444,
        1540,
        SIGNATURE_LEN - 1,
    ] {
        let mut changed = bytes.to_vec();
        changed[offset] ^= 1;
        assert!(
            verify_signature(&context, root, transaction_digest, &changed).is_err(),
            "a changed bit at byte {offset} must not verify"
        );
    }

    assert!(verify_signature(&context, root, message_digest, bytes).is_err());
    assert!(verify_signature(&context, other_root, transaction_digest, bytes).is_err());
    let other_address = Address::repeat_byte(0x99);
    for other_context in [
        self::context(CHAIN_ID, SAFE, GUARD, SIGNER, 2),
        self::context(1, SAFE, GUARD, SIGNER, 1),
        self::context(CHAIN_ID, other_address, GUARD, SIGNER, 1),
        self::context(CHAIN_ID, SAFE, other_address, SIGNER, 1),
        self::context(CHAIN_ID, SAFE, GUARD, other_address, 1),
    ] {
        assert!(verify_signature(&other_context, root, transaction_digest, bytes).is_err());
    }
}

fn cli_verify_cache(cache_path: &Path, root: &[u8; 16], other_root: &[u8; 16]) {
    let cache = cache_path.to_str().unwrap();
    let verify_cache =
        |arguments: &[&str]| run_cli("verify-cache", &[&["--cache", cache], arguments].concat());

    let output = verify_cache(&[
        "--expect-root",
        &hex(root),
        "--epoch",
        "1",
        "--safe",
        &SAFE.to_string(),
    ]);
    assert!(stdout(&output).starts_with(&format!("valid: {}", hex(root))));
    assert!(!verify_cache(&["--expect-root", &hex(other_root)])
        .status
        .success());
    assert!(
        !verify_cache(&["--expect-root", &hex(root), "--epoch", "2"])
            .status
            .success()
    );
    assert!(
        !verify_cache(&["--expect-root", &hex(root), "--chain-id", "1"])
            .status
            .success()
    );
}

fn cli_sign_and_verify(
    directory: &TestDirectory,
    cache_path: &Path,
    root: &[u8; 16],
    digest: &B256,
    signature: &Signature,
) {
    let (cache, root, digest) = (cache_path.to_str().unwrap(), hex(root), digest.to_string());
    let signature = hex(signature.as_slice());
    let seed_file = directory.file("seed.hex");
    fs::write(&seed_file, format!("{SEED_HEX}\n")).unwrap();
    let cached = [
        "--cache",
        cache,
        "--expect-root",
        &root,
        "--digest",
        &digest,
    ];

    // The seed from the environment variable, from a file, and from stdin.
    let output = run_cli(
        "sign",
        &[&["--seed-env", SEED_VARIABLE], &cached[..]].concat(),
    );
    assert_eq!(stdout(&output), signature);

    let output = run_cli(
        "sign",
        &[
            &[
                "--seed-file",
                seed_file.to_str().unwrap(),
                "--append-to",
                "0xdeadbeef",
            ],
            &cached[..],
        ]
        .concat(),
    );
    assert_eq!(stdout(&output), format!("0xdeadbeef{}", &signature[2..]));

    let mut child = cli("sign", &[&["--seed-stdin"], &cached[..]].concat())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{SEED_HEX}").unwrap();
    assert_eq!(stdout(&child.wait_with_output().unwrap()), signature);

    // An existing cache file is not used without the root that authenticates it.
    let output = run_cli(
        "sign",
        &[
            "--seed-env",
            SEED_VARIABLE,
            "--cache",
            cache,
            "--digest",
            &digest,
        ],
    );
    assert!(!output.status.success());

    let verify = |signature: &str| {
        run_cli(
            "verify",
            &[
                "--root",
                &root,
                "--digest",
                &digest,
                "--signature",
                signature,
            ],
        )
    };
    assert_eq!(stdout(&verify(&signature)), "valid");
    let mut changed = signature.clone();
    changed.replace_range(
        202..203,
        if &signature[202..203] == "0" {
            "1"
        } else {
            "0"
        },
    );
    assert!(!verify(&changed).status.success());
}

/// `build-cache` replaces the file at `--cache`. It must refuse every path that leads to a file
/// that is not a bucket cache, and must not create directories.
fn cli_refuses_to_replace_other_files(directory: &TestDirectory) {
    let seed_file = directory.file("seed.hex");
    let seed_path = seed_file.to_str().unwrap();
    let build_cache = |cache: &Path| {
        run_cli(
            "build-cache",
            &["--seed-file", seed_path, "--cache", cache.to_str().unwrap()],
        )
    };

    let hard_link = directory.file("seed_hard_link.hex");
    fs::hard_link(&seed_file, &hard_link).unwrap();
    let missing_directory = directory.file("missing");
    let through_missing_directory = missing_directory.join("..").join("seed.hex");
    let mut refused = vec![seed_file.clone(), hard_link, through_missing_directory];
    #[cfg(unix)]
    {
        let symbolic_link = directory.file("seed_symbolic_link.hex");
        std::os::unix::fs::symlink(&seed_file, &symbolic_link).unwrap();
        refused.push(symbolic_link);
    }
    refused.push(directory.0.clone());
    refused.push(missing_directory.join("bucket.cache"));

    for cache in &refused {
        assert!(!build_cache(cache).status.success(), "{}", cache.display());
        assert_eq!(fs::read_to_string(&seed_file).unwrap().trim(), SEED_HEX);
        assert!(!missing_directory.exists());
    }

    // The seed is read from stdin, and stdin is the file that `--cache` names.
    let output = cli("build-cache", &["--seed-stdin", "--cache", seed_path])
        .stdin(Stdio::from(fs::File::open(&seed_file).unwrap()))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::read_to_string(&seed_file).unwrap().trim(), SEED_HEX);
}

#[test]
fn cli_set_root_digest() {
    let new_root = [0xab; 16];
    let current_root = [0xcd; 16];

    let enroll = Command::new(env!("CARGO_BIN_EXE_pqguard-signer"))
        .args([
            "set-root-digest",
            "--live-chain-id",
            &CHAIN_ID.to_string(),
            "--safe",
            &SAFE.to_string(),
            "--guard",
            &GUARD.to_string(),
            "--signer",
            &SIGNER.to_string(),
            "--new-root",
            &hex(&new_root),
            "--expected-epoch",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(
        stdout(&enroll),
        set_root_digest(
            U256::from(CHAIN_ID),
            SAFE,
            GUARD,
            SIGNER,
            [0u8; 16],
            0,
            new_root,
            1
        )
        .to_string()
    );

    let clear = Command::new(env!("CARGO_BIN_EXE_pqguard-signer"))
        .args([
            "set-root-digest",
            "--live-chain-id",
            &u64::MAX.to_string(),
            "--safe",
            &SAFE.to_string(),
            "--guard",
            &GUARD.to_string(),
            "--signer",
            &SIGNER.to_string(),
            "--current-root",
            &hex(&current_root),
            "--current-epoch",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(
        stdout(&clear),
        set_root_digest(
            U256::from(u64::MAX),
            SAFE,
            GUARD,
            SIGNER,
            current_root,
            2,
            [0u8; 16],
            0
        )
        .to_string()
    );
}
