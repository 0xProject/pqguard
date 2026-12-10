use std::fmt::Display;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use alloy_primitives::{Address, Bytes, FixedBytes, B256, U256};
use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

use pqguard_signer::{
    append_pq_signatures, set_root_digest, verify_signature, BucketCache, MasterSeed, SignerError,
    SigningContext, SyncedSigner,
};

const DEFAULT_SEED_ENV: &str = "PQGUARD_MASTER_SEED";

#[derive(Parser)]
#[command(
    name = "pqguard-signer",
    about = "BGS-CC-127 post-quantum signer for PQGuard Safe guards"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build the key of one signer and epoch, write its bucket cache file, and print its root.
    BuildCache {
        #[command(flatten)]
        context: ContextArgs,
        #[command(flatten)]
        seed: SeedArgs,
        /// Output path of the bucket cache file. Its directory must exist.
        #[arg(long)]
        cache: PathBuf,
    },

    /// Check a bucket cache file against the root that the guard stores.
    VerifyCache {
        /// Path of the bucket cache file.
        #[arg(long)]
        cache: PathBuf,
        /// The 16-byte root that the guard stores (hex).
        #[arg(long)]
        expect_root: FixedBytes<16>,
        /// Fail unless the cache was built for this chain ID.
        #[arg(long)]
        chain_id: Option<U256>,
        /// Fail unless the cache was built for this Safe.
        #[arg(long)]
        safe: Option<Address>,
        /// Fail unless the cache was built for this guard.
        #[arg(long)]
        guard: Option<Address>,
        /// Fail unless the cache was built for this signer.
        #[arg(long)]
        signer: Option<Address>,
        /// Fail unless the cache was built for this epoch.
        #[arg(long)]
        epoch: Option<u32>,
    },

    /// Sign a 32-byte digest.
    Sign {
        #[command(flatten)]
        context: ContextArgs,
        #[command(flatten)]
        seed: SeedArgs,
        /// Bucket cache file. An existing file is used only together with --expect-root.
        #[arg(long)]
        cache: Option<PathBuf>,
        /// The 16-byte root that the guard stores (hex). Without it the whole key is rebuilt.
        #[arg(long)]
        expect_root: Option<FixedBytes<16>>,
        /// The 32-byte digest to sign (hex).
        #[arg(long)]
        digest: B256,
        /// Safe signature bytes (hex) to which the 1,716-byte signature is appended.
        #[arg(long)]
        append_to: Option<Bytes>,
    },

    /// Compute the EIP-712 digest that PQGuardBase.setRootDigest returns.
    SetRootDigest {
        /// The network's current chain ID (block.chainid).
        #[arg(long)]
        live_chain_id: U256,
        /// Address of the Safe.
        #[arg(long)]
        safe: Address,
        /// Address of the guard.
        #[arg(long)]
        guard: Address,
        /// Address of the Safe owner calling setRoot.
        #[arg(long)]
        signer: Address,
        /// The 16-byte root currently stored by the guard (hex).
        #[arg(long, default_value_t = FixedBytes::ZERO)]
        current_root: FixedBytes<16>,
        /// The epoch currently stored by the guard.
        #[arg(long, default_value_t = 0)]
        current_epoch: u32,
        /// The 16-byte new root to store, or 16 zero bytes to clear (hex).
        #[arg(long, default_value_t = FixedBytes::ZERO)]
        new_root: FixedBytes<16>,
        /// The expected epoch argument to setRoot.
        #[arg(long, default_value_t = 0)]
        expected_epoch: u32,
    },

    /// Verify a 1,716-byte signature.
    Verify {
        #[command(flatten)]
        context: ContextArgs,
        /// The 16-byte root that the guard stores (hex).
        #[arg(long)]
        root: FixedBytes<16>,
        /// The 32-byte digest (hex).
        #[arg(long)]
        digest: B256,
        /// The 1,716-byte signature (hex).
        #[arg(long)]
        signature: Bytes,
    },
}

#[derive(Args)]
struct ContextArgs {
    /// The value that the guard's keyChainId() returns.
    #[arg(long)]
    chain_id: U256,
    /// Address of the Safe.
    #[arg(long)]
    safe: Address,
    /// Address of the guard.
    #[arg(long)]
    guard: Address,
    /// Address of the Safe owner who signs.
    #[arg(long)]
    signer: Address,
    /// Epoch of the key (1 or more).
    #[arg(long)]
    epoch: u32,
}

impl ContextArgs {
    fn to_context(&self) -> Result<SigningContext, SignerError> {
        SigningContext::new(
            self.chain_id,
            self.safe,
            self.guard,
            self.signer,
            self.epoch,
        )
    }
}

#[derive(Args)]
struct SeedArgs {
    /// Read the 32-byte hex master seed from a file.
    #[arg(long, conflicts_with_all = ["seed_env", "seed_stdin"])]
    seed_file: Option<PathBuf>,

    /// Read the 32-byte hex master seed from this environment variable (default: PQGUARD_MASTER_SEED).
    #[arg(long, value_name = "VAR", conflicts_with_all = ["seed_file", "seed_stdin"])]
    seed_env: Option<String>,

    /// Read the 32-byte hex master seed from the first line of stdin.
    #[arg(long, conflicts_with_all = ["seed_file", "seed_env"])]
    seed_stdin: bool,
}

impl SeedArgs {
    fn read_master_seed(&self) -> Result<MasterSeed, SignerError> {
        let hex_seed = if let Some(path) = &self.seed_file {
            Zeroizing::new(fs::read_to_string(path)?)
        } else if self.seed_stdin {
            let mut line = Zeroizing::new(String::new());
            io::stdin().lock().read_line(&mut line)?;
            line
        } else {
            let variable = self.seed_env.as_deref().unwrap_or(DEFAULT_SEED_ENV);
            let value = std::env::var(variable).map_err(|_| SignerError::InvalidHex {
                field: "master_seed",
                message: format!(
                    "environment variable {variable} is not set (use --seed-file, --seed-env, or --seed-stdin)"
                ),
            })?;
            Zeroizing::new(value)
        };
        MasterSeed::from_hex(&hex_seed)
    }
}

/// Fails when the signer cannot or must not write a bucket cache file at `path`: when `path`
/// exists and is not a bucket cache file, or when its directory does not exist. The signer
/// replaces the file at a `--cache` path, so the first check keeps a mistyped path, such as
/// the path of the seed file, from destroying another file. Both checks run before the key is
/// built, which takes far longer than any other step.
fn require_writable_cache_path(path: &Path) -> Result<(), SignerError> {
    let problem = if path.try_exists()? {
        BucketCache::load(path)
            .is_err()
            .then_some("exists and is not a bucket cache file; refusing to replace it")
    } else {
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
        match directory {
            Some(directory) if !directory.try_exists()? => {
                Some("is in a directory that does not exist")
            }
            _ => None,
        }
    };
    match problem {
        Some(problem) => Err(SignerError::InvalidCache(format!(
            "{} {problem}",
            path.display()
        ))),
        None => Ok(()),
    }
}

fn require_match<T: PartialEq + Display>(
    field: &str,
    cached: T,
    expected: Option<T>,
) -> Result<(), SignerError> {
    match expected {
        Some(expected) if expected != cached => Err(SignerError::InvalidCache(format!(
            "{field} mismatch: cache has {cached}, expected {expected}"
        ))),
        _ => Ok(()),
    }
}

fn run() -> Result<(), SignerError> {
    match Cli::parse().command {
        Command::BuildCache {
            context,
            seed,
            cache,
        } => {
            let context = context.to_context()?;
            require_writable_cache_path(&cache)?;
            let signer = SyncedSigner::build(&seed.read_master_seed()?, context, Some(&cache))?;
            println!("root: 0x{}", hex::encode(signer.root()));
        }

        Command::VerifyCache {
            cache,
            expect_root,
            chain_id,
            safe,
            guard,
            signer,
            epoch,
        } => {
            let cache = BucketCache::load(&cache)?;
            let context = cache.context();
            require_match("chain_id", context.chain_id(), chain_id)?;
            require_match("safe", context.safe(), safe)?;
            require_match("guard", context.guard(), guard)?;
            require_match("signer", context.signer(), signer)?;
            require_match("epoch", context.epoch(), epoch)?;
            cache.verify(&expect_root.0)?;

            println!("valid: {expect_root}");
            println!("chain_id: {}", context.chain_id());
            println!("safe: {}", context.safe());
            println!("guard: {}", context.guard());
            println!("signer: {}", context.signer());
            println!("epoch: {}", context.epoch());
        }

        Command::Sign {
            context,
            seed,
            cache,
            expect_root,
            digest,
            append_to,
        } => {
            let context = context.to_context()?;
            if let Some(path) = &cache {
                require_writable_cache_path(path)?;
                if expect_root.is_none() && path.try_exists()? {
                    return Err(SignerError::InvalidCache(
                        "an existing cache file can be used only with --expect-root".into(),
                    ));
                }
            }

            let master_seed = seed.read_master_seed()?;
            let signer = match expect_root {
                Some(root) => SyncedSigner::sync(&master_seed, context, root.0, cache.as_deref())?,
                None => SyncedSigner::build(&master_seed, context, cache.as_deref())?,
            };
            let signature = signer.sign(&digest)?;
            let output = match append_to {
                Some(safe_signatures) => {
                    append_pq_signatures(&safe_signatures, &[(context.signer(), signature)])?
                }
                None => signature.as_slice().to_vec(),
            };
            println!("0x{}", hex::encode(output));
        }

        Command::SetRootDigest {
            live_chain_id,
            safe,
            guard,
            signer,
            current_root,
            current_epoch,
            new_root,
            expected_epoch,
        } => {
            let digest = set_root_digest(
                live_chain_id,
                safe,
                guard,
                signer,
                current_root.0,
                current_epoch,
                new_root.0,
                expected_epoch,
            );
            println!("{digest}");
        }

        Command::Verify {
            context,
            root,
            digest,
            signature,
        } => {
            verify_signature(&context.to_context()?, &root.0, &digest, &signature)?;
            println!("valid");
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
