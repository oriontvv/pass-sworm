#![forbid(unsafe_code)]

mod tui;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

use pass_sworm::config::Config;
use pass_sworm::device::DeviceIdentity;
use pass_sworm::format;
use pass_sworm::store::VaultStore;
use pass_sworm::sync::{NetConfig, SyncEvent, SyncMode, sync_once};
use pass_sworm::transfer;

/// A TUI password manager with an encrypted vault.
#[derive(Debug, Parser)]
#[command(name = "pass-sworm", version, about)]
struct Cli {
    /// Path to the config file (default: platform config directory).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Path to the vault file (overrides the config).
    #[arg(long)]
    vault: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the interactive UI (the default).
    Tui,
    /// Sync with another device through iroh. Peers are addressed by endpoint id only.
    Sync(SyncArgs),
    /// Show this device's endpoint id and replica id.
    Devices,
    /// Change the master password. Entries and sync keep working.
    ChangePassword(ChangePasswordArgs),
    /// Replace the data key to revoke all other devices (a lost or stolen one).
    RotateKey(RotateKeyArgs),
    /// Add entries from a KeePass .kdbx, CSV or JSON file (Chrome, LastPass, Bitwarden, ...).
    Import(ImportArgs),
    /// Write all entries to a plain-text CSV or JSON file.
    Export(ExportArgs),
}

#[derive(Debug, Args)]
struct ChangePasswordArgs {
    /// Also re-derive with the Argon2id parameters from the config file
    /// (default: keep the parameters stored in the vault).
    #[arg(long)]
    upgrade_kdf: bool,

    /// Read the current and the new master password from the first two lines
    /// of stdin instead of prompting. Intended for scripts and tests.
    #[arg(long)]
    password_stdin: bool,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum TransferFormat {
    /// Comma-separated values with a header row.
    Csv,
    /// pass-sworm JSON (import also accepts Bitwarden's unencrypted JSON).
    Json,
}

#[derive(Debug, Args)]
struct ImportArgs {
    /// File to read: a KeePass .kdbx database, or a CSV/JSON export from
    /// Chrome, Firefox, LastPass, 1Password or Bitwarden (CSV columns are
    /// matched by name).
    file: PathBuf,

    /// File format (default: by extension; `.kdbx` is KeePass, `.json` is
    /// JSON, anything else CSV).
    #[arg(long, value_enum)]
    format: Option<ImportFormat>,

    /// Key file of a KeePass database (alone or together with its password).
    #[arg(long)]
    keyfile: Option<PathBuf>,

    /// Read the master password from the first line of stdin and, for a
    /// KeePass database, its password from the second.
    #[arg(long)]
    password_stdin: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum ImportFormat {
    /// Comma-separated values with a header row.
    Csv,
    /// pass-sworm JSON or Bitwarden's unencrypted JSON.
    Json,
    /// KeePass 2.x database (KDBX 3 and 4).
    Kdbx,
}

impl ImportFormat {
    fn detect(path: &Path) -> Self {
        match path.extension().and_then(|e| e.to_str()) {
            Some(ext) if ext.eq_ignore_ascii_case("kdbx") => Self::Kdbx,
            Some(ext) if ext.eq_ignore_ascii_case("json") => Self::Json,
            _ => Self::Csv,
        }
    }
}

#[derive(Debug, Args)]
struct ExportArgs {
    /// Write to this file (created with mode 0600). Default: standard output.
    #[arg(long, short)]
    output: Option<PathBuf>,

    /// Overwrite the output file if it exists.
    #[arg(long, requires = "output")]
    force: bool,

    #[arg(long, value_enum, default_value = "csv")]
    format: TransferFormat,

    /// Read the master password from the first line of stdin.
    #[arg(long)]
    password_stdin: bool,
}

fn cmd_import(cfg: &Config, vault_path: &Path, args: ImportArgs) -> Result<()> {
    let format = args
        .format
        .unwrap_or_else(|| ImportFormat::detect(&args.file));
    let read_bytes = |path: &Path| {
        std::fs::read(path)
            .map(Zeroizing::new)
            .with_context(|| format!("cannot read {}", path.display()))
    };

    let store = VaultStore::open(vault_path)?;
    if !store.exists() {
        bail!(
            "no vault at {}; run `pass-sworm` once to create it",
            vault_path.display()
        );
    }
    let device = DeviceIdentity::load_or_create(vault_path)?;

    // Plain files are parsed before any prompt, so a bad file fails fast. A
    // KeePass database needs its password first, and with `--password-stdin`
    // the vault's master password is the first line, KeePass's the second.
    let (mut parsed, master) = match format {
        ImportFormat::Csv | ImportFormat::Json => {
            let bytes = read_bytes(&args.file)?;
            let text = std::str::from_utf8(&bytes)
                .with_context(|| format!("{} is not valid UTF-8 text", args.file.display()))?;
            let parsed = if format == ImportFormat::Csv {
                transfer::parse_csv(text)?
            } else {
                transfer::parse_json(text)?
            };
            (parsed, None)
        }
        ImportFormat::Kdbx => {
            let data = read_bytes(&args.file)?;
            let keyfile = args.keyfile.as_deref().map(read_bytes).transpose()?;
            let master = read_secret("Master password: ", args.password_stdin)?;
            let prompt = if keyfile.is_some() {
                "KeePass password (empty if the key file is enough): "
            } else {
                "KeePass database password: "
            };
            let kdbx_password = read_secret(prompt, args.password_stdin)?;
            let parsed = transfer::parse_kdbx(
                &data,
                &transfer::KdbxCredentials {
                    password: Some(&kdbx_password),
                    keyfile: keyfile.as_deref().map(Vec::as_slice),
                },
            )?;
            (parsed, Some(master))
        }
    };
    let password = match master {
        Some(master) => master,
        None => read_secret("Master password: ", args.password_stdin)?,
    };
    let mut opened = match format::unlock(&store.read()?, &password) {
        Ok(opened) => opened,
        Err(e) => {
            parsed.wipe();
            return Err(e);
        }
    };

    let report = transfer::import(
        &mut opened.vault,
        parsed,
        &mut pass_sworm::model::HlcClock::default(),
        device.replica,
    );
    if report.added > 0 {
        let sealed = format::reseal(&opened.vault, &opened.dek, &opened.header)?;
        store.write(&sealed, cfg.general.backups)?;
    }
    println!("import complete: {}", report.describe());
    if format != ImportFormat::Kdbx {
        eprintln!(
            "note: {} holds your passwords in plain text; delete it securely",
            args.file.display()
        );
    }
    Ok(())
}

fn cmd_export(vault_path: &Path, args: ExportArgs) -> Result<()> {
    let store = VaultStore::open(vault_path)?;
    if !store.exists() {
        bail!("no vault at {}", vault_path.display());
    }
    let password = read_secret("Master password: ", args.password_stdin)?;
    let opened = format::unlock(&store.read()?, &password)?;

    let text = Zeroizing::new(match args.format {
        TransferFormat::Csv => transfer::export_csv(&opened.vault)?,
        TransferFormat::Json => transfer::export_json(&opened.vault)?,
    });
    match &args.output {
        Some(path) => {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).mode(0o600);
            if args.force {
                options.create(true).truncate(true);
            } else {
                options.create_new(true);
            }
            let mut file = options.open(path).with_context(|| {
                format!(
                    "cannot create {} (use --force to overwrite)",
                    path.display()
                )
            })?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            eprintln!(
                "warning: {} holds your passwords in plain text; delete it securely",
                path.display()
            );
        }
        None => {
            use std::io::Write as _;
            std::io::stdout().write_all(text.as_bytes())?;
            eprintln!("warning: the output above holds your passwords in plain text");
        }
    }
    Ok(())
}

#[derive(Debug, Args)]
struct RotateKeyArgs {
    /// Also re-derive with the Argon2id parameters from the config file
    /// (default: keep the parameters stored in the vault).
    #[arg(long)]
    upgrade_kdf: bool,

    /// Read the current and the new master password from the first two lines
    /// of stdin instead of prompting. Intended for scripts and tests.
    #[arg(long)]
    password_stdin: bool,
}

const MIN_PASSWORD_CHARS: usize = 8;

/// Ask for a new master password twice (or take it from stdin).
fn read_new_password(from_stdin: bool) -> Result<Zeroizing<String>> {
    let new = read_secret("New master password: ", from_stdin)?;
    if new.chars().count() < MIN_PASSWORD_CHARS {
        bail!("the new master password must be at least {MIN_PASSWORD_CHARS} characters");
    }
    if !from_stdin {
        let confirm = read_secret("Repeat the new master password: ", false)?;
        if *new != *confirm {
            bail!("passwords do not match");
        }
    }
    Ok(new)
}

/// Revoke every other device: replace the data key and re-key the vault.
fn cmd_rotate_key(cfg: &Config, vault_path: &Path, args: RotateKeyArgs) -> Result<()> {
    let store = VaultStore::open(vault_path)?;
    if !store.exists() {
        bail!("no vault at {}", vault_path.display());
    }

    let current = read_secret("Current master password: ", args.password_stdin)?;
    let mut opened = format::unlock(&store.read()?, &current)?;
    let new = read_new_password(args.password_stdin)?;
    if *new == *current {
        bail!("choose a master password different from the current one");
    }

    let kdf = if args.upgrade_kdf {
        cfg.crypto.kdf_params()
    } else {
        opened.header.kdf
    };
    let sealed = format::rotate_key(&mut opened, &new, kdf)?;
    format::unlock(&sealed, &new).context("self-check of the re-keyed vault failed")?;
    store.write(&sealed, cfg.general.backups)?;

    println!("data key rotated: now on key epoch {}", opened.vault.epoch);
    println!("every other device is cut off until you copy this vault file to it");
    println!(
        "note: {}.bak.* files hold the previous key; delete them if they could leak",
        store.path().display()
    );
    println!("note: secrets the revoked device already saw are still known to it: change them");
    Ok(())
}

/// Read a secret from the terminal, or from one line of stdin. The result is
/// wiped on drop.
fn read_secret(prompt: &str, from_stdin: bool) -> Result<Zeroizing<String>> {
    if from_stdin {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin()
            .read_line(&mut line)
            .context("cannot read the password from stdin")?;
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        Ok(Zeroizing::new(trimmed))
    } else {
        Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
    }
}

fn cmd_change_password(cfg: &Config, vault_path: &Path, args: ChangePasswordArgs) -> Result<()> {
    let store = VaultStore::open(vault_path)?;
    if !store.exists() {
        bail!("no vault at {}", vault_path.display());
    }

    let current = read_secret("Current master password: ", args.password_stdin)?;
    let opened = format::unlock(&store.read()?, &current)?;

    let new = read_new_password(args.password_stdin)?;

    let kdf = if args.upgrade_kdf {
        cfg.crypto.kdf_params()
    } else {
        opened.header.kdf
    };
    let sealed = format::change_password(&opened, &new, kdf)?;
    // Verify before replacing the file: a bad write here would lock the user out.
    format::unlock(&sealed, &new).context("self-check of the re-keyed vault failed")?;
    store.write(&sealed, cfg.general.backups)?;
    println!("master password changed");
    println!(
        "note: {}.bak.* files made before this change still open with the OLD password; delete them if the old one is compromised",
        store.path().display()
    );
    Ok(())
}

#[derive(Debug, Args)]
struct SyncArgs {
    /// Endpoint id of the peer to sync with (see `pass-sworm devices` on that device).
    #[arg(long, conflicts_with = "listen")]
    peer: Option<String>,

    /// Wait for a peer to connect to this device.
    #[arg(long, conflicts_with = "peer")]
    listen: bool,

    /// How long to wait, in seconds.
    #[arg(long, default_value_t = 300)]
    timeout: u64,

    /// Also publish to and resolve from the mainline DHT.
    #[arg(long)]
    dht: bool,

    /// Disable mDNS discovery on the local network.
    #[arg(long)]
    no_mdns: bool,

    /// Read the master password from the first line of stdin instead of
    /// prompting on the terminal. Intended for scripts and tests.
    #[arg(long)]
    password_stdin: bool,
}

fn main() -> Result<()> {
    // Before anything secret is loaded: no core dumps, no ptrace attach.
    let hardening = pass_sworm::hardening::harden_process();
    if !hardening.core_dumps_disabled {
        eprintln!("warning: could not disable core dumps for this process");
    }

    let cli = Cli::parse();
    let cfg = Config::load(cli.config.as_deref())?;
    let vault_path = match cli.vault {
        Some(path) => path,
        None => cfg.vault_path()?,
    };

    match cli.command.unwrap_or(Command::Tui) {
        Command::Tui => {
            let store = VaultStore::open(vault_path.clone())?;
            let device = DeviceIdentity::load_or_create(&vault_path)?;
            tui::run(cfg, store, device)
        }
        Command::Devices => {
            let device = DeviceIdentity::load_or_create(&vault_path)?;
            println!("vault:       {}", vault_path.display());
            println!("device:      {}", device.name);
            println!("replica:     {}", device.replica);
            println!("endpoint id: {}", device.endpoint_id()?);
            Ok(())
        }
        Command::Sync(args) => cmd_sync(&cfg, &vault_path, args),
        Command::ChangePassword(args) => cmd_change_password(&cfg, &vault_path, args),
        Command::RotateKey(args) => cmd_rotate_key(&cfg, &vault_path, args),
        Command::Import(args) => cmd_import(&cfg, &vault_path, args),
        Command::Export(args) => cmd_export(&vault_path, args),
    }
}

fn cmd_sync(cfg: &Config, vault_path: &Path, args: SyncArgs) -> Result<()> {
    let timeout = Duration::from_secs(args.timeout.max(1));
    let peer = match (&args.peer, args.listen) {
        (Some(raw), false) => Some(
            raw.trim()
                .parse::<iroh::EndpointId>()
                .map_err(|e| anyhow!("invalid endpoint id: {e}"))?,
        ),
        (None, true) => None,
        _ => bail!("specify exactly one of --peer <endpoint-id> or --listen"),
    };

    // The store takes an exclusive lock, so sync cannot race a running TUI.
    let store = VaultStore::open(vault_path)?;
    if !store.exists() {
        bail!(
            "no vault at {}; run `pass-sworm` once to create it",
            vault_path.display()
        );
    }
    let device = DeviceIdentity::load_or_create(vault_path)?;

    let password = read_secret("Master password: ", args.password_stdin)?;
    let opened = format::unlock(&store.read()?, &password)?;
    let mut vault = opened.vault;

    let net = NetConfig {
        relay: true,
        mdns: !args.no_mdns,
        dht: args.dht,
        loopback_only: false,
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let mode = match peer {
        Some(peer) => SyncMode::Connect(peer),
        None => SyncMode::Listen,
    };
    let outcome = runtime.block_on(sync_once(
        device.secret_key()?,
        &net,
        mode,
        &mut vault,
        &opened.dek,
        timeout,
        |event| match event {
            SyncEvent::RelayUnreachable => eprintln!(
                "warning: relay is not reachable; only local-network peers can find this device"
            ),
            SyncEvent::Listening(id) => {
                println!("endpoint id: {id}");
                println!("on the other device run: pass-sworm sync --peer {id}");
            }
            SyncEvent::Peer(message) => eprintln!("{message}"),
        },
    ))?;

    let sealed = format::reseal(&vault, &opened.dek, &opened.header)?;
    store.write(&sealed, cfg.general.backups)?;
    println!("sync complete: {}", outcome.describe());
    Ok(())
}
