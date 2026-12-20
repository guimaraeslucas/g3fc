//! Thin CLI frontend for G3PIX G3FC Archiver 2.0.
//!
//! All archive logic is delegated directly to the `g3fc` library crate.

use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::parser::ValueSource;
use clap::{ArgAction, Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use zeroize::Zeroizing;

use g3fc::{
    AddOptions, Archive, CREATING_SYSTEM, CompressionAlgorithm, CreateOptions,
    DEFAULT_FEC_DATA_SHARDS, DEFAULT_FEC_PARITY_SHARDS, EncryptionAlgorithm, EntryStatus,
    ExtractOptions, FecScheme, FindOptions, Limits, OpenOptions, PurgeOptions,
    RECOMMENDED_KDF_ITERATIONS, RECOMMENDED_KDF_MEMORY_KIB, RECOMMENDED_KDF_PARALLELISM,
    SOFTWARE_VERSION,
};

fn main() -> ExitCode {
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let code = run_with_io(env::args_os(), &mut stdout, &mut stderr);
    ExitCode::from(code)
}

#[derive(Parser, Debug)]
#[command(
    name = "g3fc",
    about = "G3PIX G3FC Archiver 2.0",
    disable_help_subcommand = true,
    disable_version_flag = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Create a new G3FC v2.0 archive from files or folders
    #[command(name = "create", visible_alias = "c")]
    Create(CreateArgs),

    /// Fast-append files or folders to an existing archive
    #[command(name = "add", visible_alias = "a")]
    Add(AddArgs),

    /// Extract all or selected entries from an archive
    #[command(name = "extract", visible_alias = "x")]
    Extract(ExtractArgs),

    /// Read a single file from an archive to stdout or -o
    #[command(name = "get", visible_alias = "g")]
    Get(GetArgs),

    /// List entries in an archive
    #[command(name = "list", visible_alias = "l")]
    List(ListArgs),

    /// Search entries by substring or regular expression
    #[command(name = "find", visible_alias = "f")]
    Find(FindArgs),

    /// Display or export archive metadata as JSON
    #[command(name = "info", visible_alias = "i")]
    Info(InfoArgs),

    /// Mark entries as deleted (status=2)
    #[command(name = "delete", visible_alias = "d")]
    Delete(DeleteArgs),

    /// Restore deleted entries (status=0)
    #[command(name = "restore", visible_alias = "r")]
    Restore(RestoreArgs),

    /// Set entry status (normal, hidden, or deleted)
    #[command(name = "status", visible_alias = "s")]
    Status(StatusArgs),

    /// Physically remove deleted entries and reclaim space
    #[command(name = "purge", visible_alias = "p")]
    Purge(PurgeArgs),

    /// Verify header, footer, index, chunks, BLAKE3, and FEC
    #[command(name = "verify", visible_alias = "v")]
    Verify(VerifyArgs),

    /// Recover corrupted metadata, chunks, or split volumes via FEC
    #[command(name = "repair", visible_alias = "R")]
    Repair(RepairArgs),

    /// Print archiver version
    #[command(name = "version", visible_alias = "V")]
    Version,

    /// Show help or 'g3fc help <command>' for command flags
    #[command(name = "help", visible_alias = "h")]
    Help(HelpArgs),
}

#[derive(Args, Debug)]
struct AuthArgs {
    /// Archive password (or set G3FC_PASSWORD)
    #[arg(short = 'p', long = "password", default_value = "")]
    password: String,

    /// Prompt interactively for password without echo
    #[arg(long = "prompt-password")]
    prompt_password: bool,

    /// Allow Argon2id parameters below RFC minimums
    #[arg(long = "allow-insecure-kdf")]
    allow_insecure_kdf: bool,
}

impl AuthArgs {
    fn resolve_password(
        &self,
        stderr: &mut dyn Write,
    ) -> std::result::Result<Zeroizing<Vec<u8>>, String> {
        if !self.password.is_empty() {
            return Ok(Zeroizing::new(self.password.as_bytes().to_vec()));
        }
        if self.prompt_password {
            let _ = write!(stderr, "Password: ");
            let _ = stderr.flush();
            let pw = rpassword::read_password().map_err(|e| e.to_string())?;
            return Ok(Zeroizing::new(pw.into_bytes()));
        }
        if let Ok(env_pw) = env::var("G3FC_PASSWORD")
            && !env_pw.is_empty()
        {
            return Ok(Zeroizing::new(env_pw.into_bytes()));
        }
        Ok(Zeroizing::new(Vec::new()))
    }
}

#[derive(Args, Debug)]
struct CommonOpenArgs {
    #[command(flatten)]
    auth: AuthArgs,

    /// Attempt Metadata FEC recovery automatically on open
    #[arg(long = "auto-repair-metadata")]
    auto_repair_metadata: bool,

    /// Anti-zipbomb single-file uncompressed limit (e.g. 1GiB)
    #[arg(long = "max-file-size", default_value = "")]
    max_file_size: String,

    /// Anti-zipbomb total extraction size limit (e.g. 4GiB)
    #[arg(long = "max-total-size", default_value = "")]
    max_total_size: String,

    /// Anti-zipbomb maximum entry count in File Index (0 uses default)
    #[arg(long = "max-file-count", default_value_t = 0)]
    max_file_count: usize,

    /// Anti-zipbomb maximum total chunk count (0 uses default)
    #[arg(long = "max-chunk-count", default_value_t = 0)]
    max_chunk_count: u64,

    /// Anti-zipbomb decompressed File Index size limit (e.g. 64MiB)
    #[arg(long = "max-index-size", default_value = "")]
    max_index_size: String,

    /// Anti-zipbomb maximum compression ratio (0 disables)
    #[arg(long = "max-ratio", default_value_t = 0.0)]
    max_ratio: f64,

    /// Anti-DoS Argon2id maximum memory KiB on open (0 uses default)
    #[arg(long = "max-kdf-memory", default_value_t = 0)]
    max_kdf_memory: u32,

    /// Anti-DoS Argon2id maximum iterations on open (0 uses default)
    #[arg(long = "max-kdf-iterations", default_value_t = 0)]
    max_kdf_iterations: u32,
}

impl CommonOpenArgs {
    fn to_limits(&self) -> std::result::Result<Limits, String> {
        let max_file =
            parse_size(&self.max_file_size).map_err(|e| format!("invalid --max-file-size: {e}"))?;
        let max_total = parse_size(&self.max_total_size)
            .map_err(|e| format!("invalid --max-total-size: {e}"))?;
        let max_index = parse_size(&self.max_index_size)
            .map_err(|e| format!("invalid --max-index-size: {e}"))?;
        Ok(Limits {
            max_file_size: max_file,
            max_total_extract_size: max_total,
            max_file_count: self.max_file_count,
            max_chunk_count: self.max_chunk_count,
            max_index_size: max_index,
            max_compression_ratio: self.max_ratio,
            max_kdf_memory_kib: self.max_kdf_memory,
            max_kdf_iterations: self.max_kdf_iterations,
        })
    }

    fn open_archive(
        &self,
        archive_path: &PathBuf,
        stderr: &mut dyn Write,
    ) -> std::result::Result<(Archive, Limits), String> {
        let limits = self.to_limits()?;
        let pw = self.auth.resolve_password(stderr)?;
        let ar = Archive::open(
            archive_path,
            OpenOptions {
                password: pw.to_vec(),
                allow_insecure_kdf: self.auth.allow_insecure_kdf,
                auto_repair_metadata: self.auto_repair_metadata,
                limits,
            },
        )
        .map_err(|e| e.to_string())?;
        Ok((ar, limits))
    }
}

#[derive(Args, Debug)]
struct CreateArgs {
    #[command(flatten)]
    auth: AuthArgs,

    /// Output .g3fc archive path
    #[arg(short = 'o', long = "output")]
    output: PathBuf,

    /// Encryption cipher: auto, none, aes, chacha
    #[arg(long = "encryption", default_value = "auto")]
    encryption: String,

    /// Compression algorithm: none, zstd
    #[arg(long = "compression", default_value = "zstd")]
    compression: String,

    /// Zstandard compression level (1-22)
    #[arg(short = 'c', long = "compression-level", default_value_t = 6)]
    compression_level: i32,

    /// Plaintext chunk size (64KiB-64MiB)
    #[arg(long = "chunk-size", default_value = "4MiB")]
    chunk_size: String,

    /// Argon2id memory cost in KiB
    #[arg(long = "kdf-memory", default_value_t = RECOMMENDED_KDF_MEMORY_KIB)]
    kdf_memory: u32,

    /// Argon2id time cost
    #[arg(long = "kdf-iterations", default_value_t = RECOMMENDED_KDF_ITERATIONS)]
    kdf_iterations: u32,

    /// Argon2id parallelism lanes
    #[arg(long = "kdf-parallelism", default_value_t = RECOMMENDED_KDF_PARALLELISM)]
    kdf_parallelism: u32,

    /// Enable Reed-Solomon GF(2^8) Cauchy FEC
    #[arg(long = "fec")]
    fec: bool,

    /// Forward Error Correction scheme: none, rs-cauchy
    #[arg(long = "fec-scheme", default_value = "none")]
    fec_scheme: String,

    /// Reed-Solomon data shards k (1-254)
    #[arg(long = "fec-data", default_value_t = DEFAULT_FEC_DATA_SHARDS)]
    fec_data: u8,

    /// Reed-Solomon parity shards m (1-254)
    #[arg(long = "fec-parity", default_value_t = DEFAULT_FEC_PARITY_SHARDS)]
    fec_parity: u8,

    /// Reed-Solomon shard length S
    #[arg(long = "fec-shard-size", default_value = "64KiB")]
    fec_shard_size: String,

    /// Split data volume size (e.g. 100MB, 2GiB)
    #[arg(long = "split", default_value = "")]
    split: String,

    /// Archive symlink targets instead of symlink entries
    #[arg(long = "follow-symlinks")]
    follow_symlinks: bool,

    /// Preserve top-level directory name for directory inputs
    #[arg(
        long = "preserve-base-dir",
        default_value = "true",
        default_missing_value = "true",
        num_args = 0..=1,
        action = ArgAction::Set
    )]
    preserve_base_dir: bool,

    /// Input files or directories
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
}

#[derive(Args, Debug)]
struct AddArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Zstandard compression level (1-22)
    #[arg(short = 'c', long = "compression-level", default_value_t = 6)]
    compression_level: i32,

    /// Archive symlink targets instead of symlink entries
    #[arg(long = "follow-symlinks")]
    follow_symlinks: bool,

    /// Preserve top-level directory name for directory inputs
    #[arg(
        long = "preserve-base-dir",
        default_value = "true",
        default_missing_value = "true",
        num_args = 0..=1,
        action = ArgAction::Set
    )]
    preserve_base_dir: bool,

    /// Mark existing active entries with matching paths as deleted before appending
    #[arg(long = "replace")]
    replace: bool,

    /// Optional directory prefix inside the archive
    #[arg(long = "prefix", default_value = "")]
    prefix: String,

    /// Target .g3fc archive path
    archive: PathBuf,

    /// Input files or directories to append
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
}

#[derive(Args, Debug)]
struct ExtractArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Destination directory
    #[arg(short = 'o', long = "output", default_value = ".")]
    output: PathBuf,

    /// Overwrite existing files
    #[arg(long = "overwrite")]
    overwrite: bool,

    /// Apply stored POSIX mode bits
    #[arg(long = "preserve-permissions")]
    preserve_permissions: bool,

    /// Apply stored modification timestamps
    #[arg(long = "preserve-timestamps")]
    preserve_timestamps: bool,

    /// Include hidden entries
    #[arg(long = "include-hidden")]
    include_hidden: bool,

    /// Recreate validated symbolic links
    #[arg(long = "create-symlinks")]
    create_symlinks: bool,

    /// Source .g3fc archive path
    archive: PathBuf,

    /// Optional specific entry paths inside the archive
    paths: Vec<String>,
}

#[derive(Args, Debug)]
struct GetArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Write file bytes to path instead of stdout
    #[arg(short = 'o', long = "output")]
    output: Option<PathBuf>,

    /// Source .g3fc archive path
    archive: PathBuf,

    /// Path of the file inside the archive
    path_in_archive: String,
}

#[derive(Args, Debug)]
struct ListArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Show permissions, status, timestamp, and BLAKE3 hash
    #[arg(long = "details")]
    details: bool,

    /// Include hidden entries
    #[arg(long = "show-hidden")]
    show_hidden: bool,

    /// Include deleted entries
    #[arg(long = "show-deleted")]
    show_deleted: bool,

    /// Display size unit: B, KB, MB, GB, TB
    #[arg(long = "unit", default_value = "KB")]
    unit: String,

    /// Source .g3fc archive path
    archive: PathBuf,
}

#[derive(Args, Debug)]
struct FindArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Treat pattern as a regular expression
    #[arg(long = "regex")]
    regex: bool,

    /// Case-insensitive matching
    #[arg(short = 'i', long = "ignore-case")]
    ignore_case: bool,

    /// Show detailed entry metadata
    #[arg(long = "details")]
    details: bool,

    /// Include hidden entries
    #[arg(long = "show-hidden")]
    show_hidden: bool,

    /// Include deleted entries
    #[arg(long = "show-deleted")]
    show_deleted: bool,

    /// Display size unit: B, KB, MB, GB, TB
    #[arg(long = "unit", default_value = "KB")]
    unit: String,

    /// Source .g3fc archive path
    archive: PathBuf,

    /// Substring or regex pattern
    pattern: String,
}

#[derive(Args, Debug)]
struct InfoArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Write metadata JSON to file
    #[arg(short = 'o', long = "output")]
    output: Option<PathBuf>,

    /// Print metadata as JSON to stdout
    #[arg(long = "json")]
    json: bool,

    /// Source .g3fc archive path
    archive: PathBuf,
}

#[derive(Args, Debug)]
struct DeleteArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Target .g3fc archive path
    archive: PathBuf,

    /// Archive entry paths to mark deleted
    #[arg(required = true)]
    paths: Vec<String>,
}

#[derive(Args, Debug)]
struct RestoreArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Restore all deleted entries
    #[arg(long = "all")]
    all: bool,

    /// Target .g3fc archive path
    archive: PathBuf,

    /// Archive entry paths to restore
    paths: Vec<String>,
}

#[derive(Args, Debug)]
struct StatusArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Target entry status: normal, hidden, deleted
    #[arg(long = "set")]
    set: String,

    /// Target .g3fc archive path
    archive: PathBuf,

    /// Archive entry paths to update
    #[arg(required = true)]
    paths: Vec<String>,
}

#[derive(Args, Debug)]
struct PurgeArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Zstandard compression level for compacted index (1-22)
    #[arg(short = 'c', long = "compression-level", default_value_t = 6)]
    compression_level: i32,

    /// Target .g3fc archive path
    archive: PathBuf,

    /// Optional additional archive paths to physically remove
    paths: Vec<String>,
}

#[derive(Args, Debug)]
struct VerifyArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Target .g3fc archive path
    archive: PathBuf,
}

#[derive(Args, Debug)]
struct RepairArgs {
    #[command(flatten)]
    open: CommonOpenArgs,

    /// Target .g3fc archive path
    archive: PathBuf,
}

#[derive(Args, Debug)]
struct HelpArgs {
    /// Optional command name to inspect
    command: Option<String>,
}

/// Parses CLI arguments and routes execution to the `g3fc` library crate.
pub fn run_with_io<I, T>(args: I, stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let raw_args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    if raw_args.len() <= 1 {
        write_cmd_help(&mut Cli::command(), stdout);
        return 0;
    }

    let matches = match Cli::command().try_get_matches_from(&raw_args) {
        Ok(m) => m,
        Err(e) => {
            use clap::error::ErrorKind;
            match e.kind() {
                ErrorKind::DisplayHelp => {
                    let _ = write!(stdout, "{e}");
                    return 0;
                }
                ErrorKind::UnknownArgument | ErrorKind::InvalidSubcommand => {
                    let _ = write!(stderr, "{e}");
                    return 2;
                }
                _ => {
                    let _ = write!(stderr, "{e}");
                    return 2;
                }
            }
        }
    };

    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => {
            let _ = write!(stderr, "{e}");
            return 2;
        }
    };

    let res = match cli.command {
        None => {
            write_cmd_help(&mut Cli::command(), stdout);
            return 0;
        }
        Some(Commands::Version) => {
            let _ = writeln!(stdout, "{CREATING_SYSTEM} ({SOFTWARE_VERSION})");
            return 0;
        }
        Some(Commands::Help(h)) => {
            let mut root = Cli::command();
            if let Some(sub_name) = h.command {
                if let Some(sub) = root.get_subcommands_mut().find(|s| {
                    s.get_name() == sub_name || s.get_all_aliases().any(|a| a == sub_name)
                }) {
                    write_cmd_help(sub, stdout);
                    return 0;
                }
                let _ = writeln!(stderr, "Error: unknown command {sub_name:?}");
                return 2;
            }
            write_cmd_help(&mut root, stdout);
            return 0;
        }
        Some(Commands::Create(a)) => {
            let sub_matches = matches
                .subcommand_matches("create")
                .expect("create subcommand matches");
            cmd_create(a, sub_matches, stdout, stderr)
        }
        Some(Commands::Add(a)) => cmd_add(a, stdout, stderr),
        Some(Commands::Extract(a)) => cmd_extract(a, stdout, stderr),
        Some(Commands::Get(a)) => cmd_get(a, stdout, stderr),
        Some(Commands::List(a)) => cmd_list(a, stdout, stderr),
        Some(Commands::Find(a)) => cmd_find(a, stdout, stderr),
        Some(Commands::Info(a)) => cmd_info(a, stdout, stderr),
        Some(Commands::Delete(a)) => cmd_delete(a, stdout, stderr),
        Some(Commands::Restore(a)) => cmd_restore(a, stdout, stderr),
        Some(Commands::Status(a)) => cmd_status(a, stdout, stderr),
        Some(Commands::Purge(a)) => cmd_purge(a, stdout, stderr),
        Some(Commands::Verify(a)) => cmd_verify(a, stdout, stderr),
        Some(Commands::Repair(a)) => cmd_repair(a, stdout, stderr),
    };

    match res {
        Ok(()) => 0,
        Err(msg) => {
            let _ = writeln!(stderr, "Error: {msg}");
            1
        }
    }
}

fn write_cmd_help(cmd: &mut clap::Command, w: &mut dyn Write) {
    let mut buf = Vec::new();
    let _ = cmd.write_help(&mut buf);
    let _ = w.write_all(&buf);
    let _ = writeln!(w);
}

fn is_cli_set(matches: &clap::ArgMatches, id: &str) -> bool {
    matches.value_source(id) == Some(ValueSource::CommandLine)
}

fn cmd_create(
    args: CreateArgs,
    matches: &clap::ArgMatches,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let pw = args.auth.resolve_password(stderr)?;
    let chunk_size =
        parse_size(&args.chunk_size).map_err(|e| format!("invalid --chunk-size: {e}"))?;
    let fec_shard_size =
        parse_size(&args.fec_shard_size).map_err(|e| format!("invalid --fec-shard-size: {e}"))?;
    let split_size = parse_size(&args.split).map_err(|e| format!("invalid --split: {e}"))?;
    let comp_algo = parse_compression(&args.compression)?;
    let enc_algo = parse_encryption(&args.encryption, !pw.is_empty())?;
    let mut fec_scheme = parse_fec_scheme(&args.fec_scheme)?;

    let fec_params_changed = is_cli_set(matches, "fec_data")
        || is_cli_set(matches, "fec_parity")
        || is_cli_set(matches, "fec_shard_size");
    if args.fec || fec_params_changed {
        if is_cli_set(matches, "fec_scheme") && fec_scheme == FecScheme::None {
            return Err("--fec-scheme=none conflicts with --fec or FEC shard flags".into());
        }
        fec_scheme = FecScheme::RsCauchy;
    }

    let mut opts = CreateOptions {
        chunk_size: u32::try_from(chunk_size).map_err(|_| "chunk-size overflows u32")?,
        compression: comp_algo,
        compression_level: args.compression_level,
        encryption: enc_algo,
        password: pw.to_vec(),
        kdf_memory_kib: args.kdf_memory,
        kdf_iterations: args.kdf_iterations,
        kdf_parallelism: args.kdf_parallelism,
        allow_insecure_kdf: args.auth.allow_insecure_kdf,
        fec_scheme,
        fec_data_shards: args.fec_data,
        fec_parity_shards: args.fec_parity,
        fec_shard_size: u32::try_from(fec_shard_size)
            .map_err(|_| "fec-shard-size overflows u32")?,
        split_size,
        follow_symlinks: args.follow_symlinks,
        preserve_base_dir: args.preserve_base_dir,
        zero_password: true,
    };
    if opts.fec_scheme == FecScheme::None {
        opts.fec_data_shards = 0;
        opts.fec_parity_shards = 0;
    }

    let summary = g3fc::create(&args.output, &args.inputs, opts).map_err(|e| e.to_string())?;
    let _ = writeln!(
        stdout,
        "Created {} (edit v{}): {} files, {} dirs, {} symlinks, {} chunks ({} -> {} bytes)",
        summary.archive_path,
        summary.edit_version,
        summary.files_added,
        summary.dirs_added,
        summary.symlinks_added,
        summary.chunks_written,
        summary.bytes_original,
        summary.bytes_stored
    );
    Ok(())
}

fn cmd_add(
    args: AddArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let (mut ar, _) = args.open.open_archive(&args.archive, stderr)?;
    let summary = ar
        .add(
            &args.inputs,
            AddOptions {
                compression_level: args.compression_level,
                follow_symlinks: args.follow_symlinks,
                preserve_base_dir: args.preserve_base_dir,
                replace_existing: args.replace,
                archive_prefix: args.prefix,
            },
        )
        .map_err(|e| e.to_string())?;
    let _ = writeln!(
        stdout,
        "Appended to {} (edit v{}): {} files, {} dirs, {} symlinks, {} chunks",
        summary.archive_path,
        summary.edit_version,
        summary.files_added,
        summary.dirs_added,
        summary.symlinks_added,
        summary.chunks_written
    );
    Ok(())
}

fn cmd_extract(
    args: ExtractArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let (ar, limits) = args.open.open_archive(&args.archive, stderr)?;
    let opts = ExtractOptions {
        overwrite: args.overwrite,
        preserve_permissions: args.preserve_permissions,
        preserve_timestamps: args.preserve_timestamps,
        include_hidden: args.include_hidden,
        create_symlinks: args.create_symlinks,
        limits,
    };
    let report = if args.paths.is_empty() {
        ar.extract_all(&args.output, opts)
    } else {
        ar.extract_entries(&args.output, &args.paths, opts)
    }
    .map_err(|e| e.to_string())?;
    let _ = writeln!(
        stdout,
        "Extracted {} files, {} dirs, {} symlinks ({} bytes) to {}",
        report.files_extracted,
        report.dirs_created,
        report.symlinks_created,
        report.bytes_uncompressed,
        args.output.display()
    );
    Ok(())
}

fn cmd_get(
    args: GetArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let (ar, limits) = args.open.open_archive(&args.archive, stderr)?;
    let data = ar
        .read_file(&args.path_in_archive, limits)
        .map_err(|e| e.to_string())?;
    if let Some(out_path) = args.output {
        fs::write(out_path, &data).map_err(|e| e.to_string())?;
    } else {
        stdout.write_all(&data).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn cmd_list(
    args: ListArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let (ar, _) = args.open.open_archive(&args.archive, stderr)?;
    let entries = ar
        .list(&FindOptions {
            include_hidden: args.show_hidden,
            include_deleted: args.show_deleted,
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;
    print_entries(stdout, &entries, &args.unit, args.details);
    Ok(())
}

fn cmd_find(
    args: FindArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let (ar, _) = args.open.open_archive(&args.archive, stderr)?;
    let entries = ar
        .find(&FindOptions {
            pattern: args.pattern,
            regex: args.regex,
            case_insensitive: args.ignore_case,
            include_hidden: args.show_hidden,
            include_deleted: args.show_deleted,
        })
        .map_err(|e| e.to_string())?;
    print_entries(stdout, &entries, &args.unit, args.details);
    Ok(())
}

fn cmd_info(
    args: InfoArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let (ar, _) = args.open.open_archive(&args.archive, stderr)?;
    if let Some(out_path) = args.output {
        let mut f = File::create(&out_path).map_err(|e| e.to_string())?;
        ar.write_info_json(&mut f).map_err(|e| e.to_string())?;
        let _ = writeln!(stdout, "Wrote archive info JSON to {}", out_path.display());
        return Ok(());
    }
    if args.json {
        return ar.write_info_json(stdout).map_err(|e| e.to_string());
    }

    let info = ar.info();
    let _ = writeln!(stdout, "Container UUID:   {}", info.container_uuid);
    let _ = writeln!(
        stdout,
        "Format Version:   {} (edit v{})",
        info.format_version, info.edit_version
    );
    let _ = writeln!(
        stdout,
        "Created By:       {} ({})",
        info.creating_system, info.software_version
    );
    let _ = writeln!(stdout, "Chunk Size:       {} bytes", info.chunk_size);
    let _ = writeln!(stdout, "Compression:      {}", info.compression);
    let _ = writeln!(
        stdout,
        "Encryption / KDF: {} / {}",
        info.encryption, info.kdf
    );
    let _ = writeln!(
        stdout,
        "FEC Scheme:       {} (k={}, m={})",
        info.fec_scheme,
        info.fec_data_shards.unwrap_or(0),
        info.fec_parity_shards.unwrap_or(0)
    );
    let _ = writeln!(stdout, "Split Archive:    {}", info.split_archive);
    let _ = writeln!(
        stdout,
        "Entries:          {} total ({} active, {} deleted), {} bytes uncompressed",
        info.entry_count,
        info.active_entry_count,
        info.deleted_entry_count,
        info.total_uncompressed_size
    );
    Ok(())
}

fn cmd_delete(
    args: DeleteArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let (mut ar, _) = args.open.open_archive(&args.archive, stderr)?;
    let n = ar.delete(&args.paths).map_err(|e| e.to_string())?;
    let _ = writeln!(
        stdout,
        "Deleted {n} entries (edit v{})",
        ar.header().edit_version
    );
    Ok(())
}

fn cmd_restore(
    args: RestoreArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    if !args.all && args.paths.is_empty() {
        return Err("restore requires --all or at least one path to restore".into());
    }
    let (mut ar, _) = args.open.open_archive(&args.archive, stderr)?;
    let n = ar
        .restore(&args.paths, args.all)
        .map_err(|e| e.to_string())?;
    let _ = writeln!(
        stdout,
        "Restored {n} entries (edit v{})",
        ar.header().edit_version
    );
    Ok(())
}

fn cmd_status(
    args: StatusArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let status = parse_entry_status(&args.set)?;
    let (mut ar, _) = args.open.open_archive(&args.archive, stderr)?;
    let n = ar
        .set_status(&args.paths, status)
        .map_err(|e| e.to_string())?;
    let _ = writeln!(
        stdout,
        "Updated {n} entries to {} (edit v{})",
        status,
        ar.header().edit_version
    );
    Ok(())
}

fn cmd_purge(
    args: PurgeArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let (mut ar, _) = args.open.open_archive(&args.archive, stderr)?;
    let rep = ar
        .purge(PurgeOptions {
            paths: args.paths,
            compression_level: args.compression_level,
        })
        .map_err(|e| e.to_string())?;
    let _ = writeln!(
        stdout,
        "Purged {} entries ({} kept), size {} -> {} bytes (edit v{})",
        rep.entries_removed, rep.entries_kept, rep.old_size, rep.new_size, rep.edit_version
    );
    Ok(())
}

fn cmd_verify(
    args: VerifyArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let (ar, _) = args.open.open_archive(&args.archive, stderr)?;
    let rep = ar.verify().map_err(|e| e.to_string())?;
    let _ = writeln!(
        stdout,
        "Verified {} files ({} chunks): valid={}",
        rep.files_checked,
        rep.chunks_checked,
        rep.valid()
    );
    for e in &rep.errors {
        let _ = writeln!(stderr, "  - {e}");
    }
    if !rep.valid() {
        return Err("archive verification failed".into());
    }
    Ok(())
}

fn cmd_repair(
    args: RepairArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::result::Result<(), String> {
    let limits = args.open.to_limits()?;
    let pw = args.open.auth.resolve_password(stderr)?;
    let rep = g3fc::repair_archive(
        &args.archive,
        OpenOptions {
            password: pw.to_vec(),
            allow_insecure_kdf: args.open.auth.allow_insecure_kdf,
            auto_repair_metadata: true,
            limits,
        },
    )
    .map_err(|e| e.to_string())?;
    let _ = writeln!(
        stdout,
        "Repair complete (edit v{}): header={} index={} data_shards={} volumes_rebuilt={}",
        rep.edit_version,
        rep.header_repaired,
        rep.index_repaired,
        rep.data_shards_repaired,
        rep.volumes_reconstructed
    );
    Ok(())
}

fn print_entries(w: &mut dyn Write, entries: &[g3fc::FileEntry], unit: &str, details: bool) {
    for e in entries {
        let size_str = format_size(e.uncompressed_size, unit);
        if !details {
            let _ = writeln!(w, "[{:<9}] {:>10}  {}", e.entry_type, size_str, e.path);
            continue;
        }
        let mut prefix = String::with_capacity(16);
        for b in &e.blake3_hash[..8] {
            use std::fmt::Write as _;
            let _ = write!(prefix, "{b:02x}");
        }
        let _ = writeln!(
            w,
            "[{:<9}] {:<7} {:04o} {:>10}  {}  {}",
            e.entry_type, e.status, e.permissions, size_str, e.path, prefix
        );
    }
}

fn format_size(bytes: u64, unit: &str) -> String {
    match unit.to_ascii_uppercase().as_str() {
        "B" => format!("{bytes} B"),
        "MB" => format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0)),
        "GB" => format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0)),
        "TB" => format!(
            "{:.2} TB",
            bytes as f64 / (1024.0 * 1024.0 * 1024.0 * 1024.0)
        ),
        _ => format!("{:.2} KB", bytes as f64 / 1024.0),
    }
}

fn parse_size(raw: &str) -> std::result::Result<u64, String> {
    let s = raw.trim().to_ascii_uppercase();
    if s.is_empty() {
        return Ok(0);
    }
    let suffixes: [(&str, u64); 9] = [
        ("TIB", 1024 * 1024 * 1024 * 1024),
        ("TB", 1000 * 1000 * 1000 * 1000),
        ("GIB", 1024 * 1024 * 1024),
        ("GB", 1000 * 1000 * 1000),
        ("MIB", 1024 * 1024),
        ("MB", 1000 * 1000),
        ("KIB", 1024),
        ("KB", 1000),
        ("B", 1),
    ];
    for (suf, mult) in suffixes {
        if let Some(num) = s.strip_suffix(suf) {
            let v: u64 = num
                .trim()
                .parse()
                .map_err(|e| format!("invalid size {raw:?}: {e}"))?;
            return v
                .checked_mul(mult)
                .ok_or_else(|| format!("size overflow for {raw:?}"));
        }
    }
    s.parse().map_err(|e| format!("invalid size {raw:?}: {e}"))
}

fn parse_compression(name: &str) -> std::result::Result<CompressionAlgorithm, String> {
    match name.to_ascii_lowercase().as_str() {
        "none" | "0" => Ok(CompressionAlgorithm::None),
        "zstd" | "1" | "" => Ok(CompressionAlgorithm::Zstd),
        _ => Err(format!(
            "unknown compression {name:?} (expected none or zstd)"
        )),
    }
}

fn parse_encryption(
    name: &str,
    has_password: bool,
) -> std::result::Result<EncryptionAlgorithm, String> {
    match name.to_ascii_lowercase().as_str() {
        "auto" | "" => Ok(if has_password {
            EncryptionAlgorithm::Aes256Gcm
        } else {
            EncryptionAlgorithm::None
        }),
        "none" | "0" => Ok(EncryptionAlgorithm::None),
        "aes" | "aes-256-gcm" | "1" => Ok(EncryptionAlgorithm::Aes256Gcm),
        "chacha" | "chacha20" | "chacha20-poly1305" | "2" => {
            Ok(EncryptionAlgorithm::ChaCha20Poly1305)
        }
        _ => Err(format!(
            "unknown encryption {name:?} (expected auto, none, aes, or chacha)"
        )),
    }
}

fn parse_fec_scheme(name: &str) -> std::result::Result<FecScheme, String> {
    match name.to_ascii_lowercase().as_str() {
        "none" | "0" | "" => Ok(FecScheme::None),
        "rs-cauchy" | "cauchy" | "rs" | "1" => Ok(FecScheme::RsCauchy),
        _ => Err(format!(
            "unknown fec-scheme {name:?} (expected none or rs-cauchy)"
        )),
    }
}

fn parse_entry_status(name: &str) -> std::result::Result<EntryStatus, String> {
    match name.to_ascii_lowercase().as_str() {
        "normal" | "0" => Ok(EntryStatus::Normal),
        "hidden" | "1" => Ok(EntryStatus::Hidden),
        "deleted" | "2" => Ok(EntryStatus::Deleted),
        _ => Err(format!(
            "unknown status {name:?} (expected normal, hidden, or deleted)"
        )),
    }
}
