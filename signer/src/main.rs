use std::fs::{self, File};
use std::io::{self, BufRead, Read};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use alloy_primitives::{Address, B256};
use clap::{Args, Parser, Subcommand};
use same_file::Handle;
use zeroize::Zeroizing;

use pqguard_signer::{
    append_pq_signatures, sync_signer, verify_signature, BucketCache, MasterSeed, Root,
    SignerError, SigningContext, SyncedSigner, N,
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
    /// Build all 1,024 bucket roots in parallel, write the cache file, and print derived metadata.
    BuildCache {
        #[command(flatten)]
        ctx: ContextArgs,
        #[command(flatten)]
        seed: SeedArgs,
        /// Output path for the self-authenticating bucket root cache.
        #[arg(long)]
        cache: PathBuf,
    },

    /// Verify a bucket cache file against an expected 16-byte root in < 1 ms.
    VerifyCache {
        /// Path to the bucket cache file.
        #[arg(long)]
        cache: PathBuf,
        /// Expected 16-byte root (hex, optional 0x prefix).
        #[arg(long)]
        expect_root: String,
        /// Optional guard deployment chain ID to cross-check against cache metadata.
        #[arg(long)]
        chain_id: Option<u64>,
        /// Optional expected Safe address to cross-check against cache metadata.
        #[arg(long)]
        safe: Option<String>,
        /// Optional expected PQGuard address to cross-check against cache metadata.
        #[arg(long)]
        guard: Option<String>,
        /// Optional expected signer address to cross-check against cache metadata.
        #[arg(long)]
        signer: Option<String>,
        /// Optional expected epoch to cross-check against cache metadata.
        #[arg(long)]
        epoch: Option<u32>,
    },

    /// Sign a 32-byte digest for the configured context, loading or building the bucket cache.
    Sign {
        #[command(flatten)]
        ctx: ContextArgs,
        #[command(flatten)]
        seed: SeedArgs,
        /// Optional bucket cache file path (reusing an existing file requires --expect-root).
        #[arg(long)]
        cache: Option<PathBuf>,
        /// Optional 16-byte on-chain root to synchronize and authenticate against.
        #[arg(long)]
        expect_root: Option<String>,
        /// 32-byte digest to sign (hex, optional 0x prefix).
        #[arg(long)]
        digest: String,
        /// Optional existing Safe signature bytes (hex) to which the 1,332-byte PQ signature is tail-appended.
        #[arg(long)]
        append_to: Option<String>,
    },

    /// Verify a 1,332-byte BGS-CC-127 signature against a context, root, and digest.
    Verify {
        #[command(flatten)]
        ctx: ContextArgs,
        /// 16-byte root (hex, optional 0x prefix).
        #[arg(long)]
        root: String,
        /// 32-byte digest (hex, optional 0x prefix).
        #[arg(long)]
        digest: String,
        /// 1,332-byte signature (hex, optional 0x prefix).
        #[arg(long)]
        signature: String,
    },
}

#[derive(Args)]
struct ContextArgs {
    /// Guard deployment chain ID from keyChainId() (< 2^53), used for PQ keys.
    #[arg(long)]
    chain_id: u64,
    /// Safe contract address (20-byte hex).
    #[arg(long)]
    safe: String,
    /// PQGuard contract address (20-byte hex).
    #[arg(long)]
    guard: String,
    /// Safe owner / signer address (20-byte hex).
    #[arg(long)]
    signer: String,
    /// Active key epoch (>= 1).
    #[arg(long)]
    epoch: u32,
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

fn strip_0x(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed)
}

fn parse_address(field: &'static str, s: &str) -> Result<Address, SignerError> {
    let mut bytes = [0u8; 20];
    hex::decode_to_slice(strip_0x(s), &mut bytes).map_err(|e| SignerError::InvalidHex {
        field,
        message: e.to_string(),
    })?;
    Ok(Address::from(bytes))
}

fn parse_root(field: &'static str, s: &str) -> Result<Root, SignerError> {
    let mut bytes = [0u8; N];
    hex::decode_to_slice(strip_0x(s), &mut bytes).map_err(|e| SignerError::InvalidHex {
        field,
        message: e.to_string(),
    })?;
    Ok(bytes)
}

fn parse_b256(field: &'static str, s: &str) -> Result<B256, SignerError> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(strip_0x(s), &mut bytes).map_err(|e| SignerError::InvalidHex {
        field,
        message: e.to_string(),
    })?;
    Ok(B256::from(bytes))
}

fn parse_bytes(field: &'static str, s: &str) -> Result<Vec<u8>, SignerError> {
    hex::decode(strip_0x(s)).map_err(|e| SignerError::InvalidHex {
        field,
        message: e.to_string(),
    })
}

impl ContextArgs {
    fn to_context(&self) -> Result<SigningContext, SignerError> {
        let safe = parse_address("safe", &self.safe)?;
        let guard = parse_address("guard", &self.guard)?;
        let signer = parse_address("signer", &self.signer)?;
        SigningContext::new(self.chain_id, safe, guard, signer, self.epoch)
    }
}

impl SeedArgs {
    /// Reads and parses the 32-byte master seed without touching the cache path.
    ///
    /// Returns the open file handle when reading from a file or stdin so the caller can reject
    /// cache output paths that resolve to the same underlying file without creating directories.
    fn read_master_seed(&self) -> Result<(MasterSeed, Option<Handle>), SignerError> {
        let (raw, handle) = if let Some(path) = &self.seed_file {
            let mut file = File::open(path)?;
            let mut contents = Zeroizing::new(String::new());
            file.read_to_string(&mut contents)?;
            let handle = Handle::from_file(file)?;
            (contents, Some(handle))
        } else if self.seed_stdin {
            let mut line = Zeroizing::new(String::new());
            io::stdin().lock().read_line(&mut line)?;
            let handle = Handle::stdin()?;
            (line, Some(handle))
        } else {
            let var = self.seed_env.as_deref().unwrap_or(DEFAULT_SEED_ENV);
            let val = std::env::var(var).map_err(|_| {
                SignerError::InvalidHex {
                    field: "master_seed",
                    message: format!(
                        "environment variable {var} is not set (use --seed-file, --seed-env, or --seed-stdin)"
                    ),
                }
            })?;
            (Zeroizing::new(val), None)
        };

        Ok((MasterSeed::from_hex(&raw)?, handle))
    }
}

/// Resolves `path` to an absolute path by canonicalizing its longest existing ancestor and
/// lexically normalizing any remaining components (such as `new/../seed`) without mutating disk.
fn resolve_without_creating(path: &Path) -> io::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    // Walk up until we find an existing ancestor so symlinks in existing directories resolve.
    let mut existing = abs.as_path();
    let mut tail = Vec::new();
    while !existing.try_exists()? {
        match (existing.file_name(), existing.parent()) {
            (Some(name), Some(parent)) => {
                tail.push(name.to_os_string());
                existing = parent;
            }
            _ => break,
        }
    }

    let mut resolved = if existing.try_exists()? {
        fs::canonicalize(existing)?
    } else {
        existing.to_path_buf()
    };

    // Replay non-existing tail components (including any `..` segments) lexically.
    let mut suffix = PathBuf::new();
    for part in tail.into_iter().rev() {
        suffix.push(part);
    }
    for comp in suffix.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(seg) => resolved.push(seg),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }

    // Re-collapse any `..` present in `abs` itself (e.g., `existing_dir/missing/../seed`).
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(seg) => normalized.push(seg),
            Component::RootDir => normalized.push(Path::new("/")),
            Component::Prefix(p) => normalized.push(p.as_os_str()),
        }
    }

    if resolved.try_exists()? {
        Ok(resolved)
    } else if normalized.try_exists()? {
        fs::canonicalize(normalized)
    } else {
        Ok(normalized)
    }
}

/// Validates a `--cache` path before creating any directories or performing expensive work.
fn validate_cache_path(
    cache: &Path,
    seed_handle: Option<&Handle>,
    allow_existing: bool,
) -> Result<(), SignerError> {
    let resolved = resolve_without_creating(cache)?;
    if resolved.try_exists()? {
        if resolved.is_dir() {
            return Err(SignerError::InvalidCache(
                "--cache path refers to a directory".into(),
            ));
        }
        if let Some(input) = seed_handle {
            if *input == Handle::from_path(&resolved)? {
                return Err(SignerError::InvalidCache(
                    "--cache and the master seed input refer to the same file".into(),
                ));
            }
        }
        if !allow_existing {
            return Err(SignerError::InvalidCache(
                "loading an existing cache requires --expect-root to authenticate it".into(),
            ));
        }
    }
    Ok(())
}

fn run() -> Result<(), SignerError> {
    let cli = Cli::parse();

    match cli.command {
        Command::BuildCache { ctx, seed, cache } => {
            let context = ctx.to_context()?;
            let (master, seed_handle) = seed.read_master_seed()?;
            validate_cache_path(&cache, seed_handle.as_ref(), true)?;

            let (pub_seed, chain_seed) = context.derived_seeds()?;
            let built = BucketCache::build_from_master(&master, context)?;
            let root = built.compute_root()?;
            built.save_atomic(&cache)?;

            println!("root: 0x{}", hex::encode(root));
            println!("epoch: {}", context.epoch);
            println!("pub_seed: 0x{}", hex::encode(pub_seed));
            println!("chain_seed: 0x{}", hex::encode(chain_seed));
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
            let expected = parse_root("expect_root", &expect_root)?;
            let loaded = BucketCache::load(&cache)?;
            if let Some(id) = chain_id {
                if loaded.context.chain_id != id {
                    return Err(SignerError::InvalidCache(format!(
                        "chain_id mismatch: cache has {}, expected {id}",
                        loaded.context.chain_id
                    )));
                }
            }
            if let Some(addr_hex) = safe {
                let addr = parse_address("safe", &addr_hex)?;
                if loaded.context.safe != addr {
                    return Err(SignerError::InvalidCache(format!(
                        "safe mismatch: cache has {}, expected {addr}",
                        loaded.context.safe
                    )));
                }
            }
            if let Some(addr_hex) = guard {
                let addr = parse_address("guard", &addr_hex)?;
                if loaded.context.guard != addr {
                    return Err(SignerError::InvalidCache(format!(
                        "guard mismatch: cache has {}, expected {addr}",
                        loaded.context.guard
                    )));
                }
            }
            if let Some(addr_hex) = signer {
                let addr = parse_address("signer", &addr_hex)?;
                if loaded.context.signer != addr {
                    return Err(SignerError::InvalidCache(format!(
                        "signer mismatch: cache has {}, expected {addr}",
                        loaded.context.signer
                    )));
                }
            }
            if let Some(ep) = epoch {
                if loaded.context.epoch != ep {
                    return Err(SignerError::InvalidCache(format!(
                        "epoch mismatch: cache has {}, expected {ep}",
                        loaded.context.epoch
                    )));
                }
            }

            let verified = loaded.verify(&expected)?;
            println!("valid: 0x{}", hex::encode(verified));
            println!("chain_id: {}", loaded.context.chain_id);
            println!("safe: {}", loaded.context.safe);
            println!("guard: {}", loaded.context.guard);
            println!("signer: {}", loaded.context.signer);
            println!("epoch: {}", loaded.context.epoch);
        }

        Command::Sign {
            ctx,
            seed,
            cache,
            expect_root,
            digest,
            append_to,
        } => {
            let context = ctx.to_context()?;
            let digest = parse_b256("digest", &digest)?;
            let expected_root = expect_root
                .as_deref()
                .map(|r| parse_root("expect_root", r))
                .transpose()?;
            let safe_sigs = append_to
                .as_deref()
                .map(|s| parse_bytes("append_to", s))
                .transpose()?;
            let (master, seed_handle) = seed.read_master_seed()?;

            if let Some(path) = &cache {
                validate_cache_path(path, seed_handle.as_ref(), expected_root.is_some())?;
            }

            let signer = match expected_root {
                Some(expected) => sync_signer(&master, context, expected, cache.as_deref())?,
                None => SyncedSigner::build(&master, context, cache.as_deref())?,
            };

            let sig = signer.sign(&digest)?;
            match safe_sigs {
                Some(existing) => {
                    let combined = append_pq_signatures(&existing, &[(context.signer, sig)])?;
                    println!("0x{}", hex::encode(combined));
                }
                None => {
                    println!("0x{}", hex::encode(sig.as_slice()));
                }
            }
        }

        Command::Verify {
            ctx,
            root,
            digest,
            signature,
        } => {
            let context = ctx.to_context()?;
            let root = parse_root("root", &root)?;
            let digest = parse_b256("digest", &digest)?;
            let sig_bytes = parse_bytes("signature", &signature)?;
            verify_signature(&context, &root, &digest, &sig_bytes)?;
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
