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
use pass_sworm::sync::{NetConfig, SyncNode};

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

const MIN_PASSWORD_CHARS: usize = 8;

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

    let new = read_secret("New master password: ", args.password_stdin)?;
    if new.chars().count() < MIN_PASSWORD_CHARS {
        bail!("the new master password must be at least {MIN_PASSWORD_CHARS} characters");
    }
    if !args.password_stdin {
        let confirm = read_secret("Repeat the new master password: ", false)?;
        if *new != *confirm {
            bail!("passwords do not match");
        }
    }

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
    let outcome = runtime.block_on(async {
        let node = SyncNode::start(device.secret_key()?, &net).await?;
        if !node.wait_online().await {
            eprintln!(
                "warning: relay is not reachable; only local-network peers can find this device"
            );
        }
        let result = match peer {
            Some(peer) => node.sync_with(peer, &mut vault, &opened.dek, timeout).await,
            None => {
                println!("endpoint id: {}", node.id());
                println!(
                    "on the other device run: pass-sworm sync --peer {}",
                    node.id()
                );
                node.serve(&mut vault, &opened.dek, timeout, |event| {
                    eprintln!("{event}")
                })
                .await
            }
        };
        node.close().await;
        result
    })?;

    let sealed = format::reseal(&vault, &opened.dek, &opened.header)?;
    store.write(&sealed, cfg.general.backups)?;
    println!("sync complete: {}", outcome.describe());
    Ok(())
}
