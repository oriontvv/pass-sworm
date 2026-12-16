# pass-sworm

A terminal password manager written in Rust. The vault is a single encrypted file, and your devices sync with each other directly over [iroh](https://github.com/n0-computer/iroh). Peers are addressed by endpoint id only: you never type or share an IP address.

## Features

- List, fuzzy-filter, add, edit, delete and clone entries in a ratatui TUI
- Copy a password to the clipboard; it is wiped after N seconds (default 30, configurable) unless you copied something else meanwhile
- Built-in password generator
- Per-entry version history with restore
- Vault encrypted with your master password (Argon2id + XChaCha20-Poly1305)
- Auto-lock after inactivity
- Peer-to-peer sync with per-field conflict resolution, from the TUI (`s`) or the command line
- Import from KeePass databases (`.kdbx`) and CSV/JSON (Chrome, Firefox, LastPass, 1Password, Bitwarden); export to CSV/JSON
- Change the master password without re-encrypting synced data
- Revoke a lost device by rotating the data key
- Hardened process: no core dumps, encryption keys pinned out of swap (`mlock`), secrets zeroized on drop

## Build

```console
$ cargo build --release
$ ./target/release/pass-sworm --help
```

## Quick start

```console
$ pass-sworm                          # open the default vault (created on first run)
$ pass-sworm --vault ~/secrets/work.psw   # use a specific vault file
$ pass-sworm --config ./my-config.toml    # use a specific config file
```

On first run you are asked to choose a master password (at least 8 characters). There is no recovery if you forget it.

## Commands

| Command | What it does |
|---|---|
| `pass-sworm` / `tui` | interactive UI (the default) |
| `sync --listen` / `sync --peer <id>` | sync with another device from the command line |
| `devices` | show this device's endpoint id and replica id |
| `change-password` | change the master password |
| `rotate-key` | replace the data key to revoke other devices |
| `import <file>` | add entries from a KeePass `.kdbx`, CSV or JSON file |
| `export` | write all entries to plain-text CSV or JSON |

Every command accepts `--vault <file>` and `--config <file>`; the ones that read the vault also take `--password-stdin` for scripts. Run `pass-sworm <command> --help` for the details.

## Keys

| Key | Action |
|---|---|
| `j` / `k`, arrows | move selection |
| `g` / `G` | first / last entry |
| `/` | fuzzy filter (name, username, URL, tags) |
| `a` | add entry |
| `e`, `Enter` | edit entry |
| `c` | clone entry |
| `d` | delete entry (asks for confirmation) |
| `y` | copy password to the clipboard |
| `h` | view and restore previous versions |
| `s` | sync with another device (see below) |
| `Ctrl-G` | generate a password (in the editor) |
| `Ctrl-R` | show or hide secrets (in the editor) |
| `Ctrl-L` | lock the vault |
| `?` | help |
| `q`, `Ctrl-C` | quit |

## Configuration

The config file is optional. Every key has a default, and missing keys fall back to it.

```toml
[general]
vault = "~/.local/share/pass-sworm/vault.psw"   # empty = platform data directory
auto_lock_minutes = 10                          # 0 disables auto-lock
backups = 5                                     # rotated copies next to the vault

[clipboard]
clear_after_seconds = 30                        # 0 disables the wipe

[crypto]                                        # defaults for NEW vaults only
argon2_m_cost_kib = 65536
argon2_t_cost = 3
argon2_p_cost = 4

[generator]
length = 20
symbols = true
avoid_ambiguous = true                          # no Il1O0o
```

Existing vaults keep the KDF parameters stored in their header.

## Changing the master password

```console
$ pass-sworm change-password
Current master password:
New master password:
Repeat the new master password:
```

Only the wrapped data key is re-encrypted (with a fresh salt), so entries and sync with your other devices keep working. Each device's file has its own password: other devices keep opening theirs with the old password until you copy the new file over or run `change-password` there too. Options:

- `--upgrade-kdf`: also switch to the Argon2id parameters from your config (default: keep the vault's current ones)
- `--password-stdin`: read the current and the new password from the first two lines of stdin (scripts)

Rotated backups (`<vault>.bak.N`) made before the change still open with the OLD password. Delete them if the old password may be compromised. The data key itself does not change, so someone who already has an old copy of the vault *and* its old password can still read data synced later. If a device or the password is compromised, use `rotate-key` (see "Revoking a device") instead.

## Importing and exporting

```console
$ pass-sworm import chrome-passwords.csv
import complete: 212 added, 3 duplicates ignored, 1 skipped
$ pass-sworm export --format json --output backup.json
```

- **Import** reads KeePass, CSV or JSON (format by extension, or `--format kdbx|csv|json`). CSV columns are matched by header name, case-insensitively, so exports from Chrome, Firefox, LastPass, 1Password, KeePass and Bitwarden (CSV) need no conversion. JSON may be this program's own export or Bitwarden's *unencrypted* export (logins and secure notes; cards and identities are skipped, folders become tags). Entries identical in name, username, URL and password to an existing one are ignored, so re-importing is safe. Imported entries are ordinary ops and sync like any other.
- **Export** writes **plain text**. With `--output` the file is created with mode `0600` and an existing file is not overwritten unless you pass `--force`; without it the data goes to standard output. Delete the file securely when you are done.
- **KeePass databases** (`.kdbx`, KDBX 3 and 4) are read directly, no export step and no plain-text file:

  ```console
  $ pass-sworm import passwords.kdbx
  Master password:
  KeePass database password:
  import complete: 148 added, 0 duplicates ignored, 0 skipped
  $ pass-sworm import passwords.kdbx --keyfile db.key     # key file, with or without a password
  ```

  With `--password-stdin` the first line is the vault's master password and the second the KeePass password (empty if only a key file is used). Title, user name, password, URL and notes map to the matching fields; the group path becomes a tag (`Internet/Shopping`, the root group is left out) next to the entry's own tags. Custom fields and the TOTP seed have no counterpart yet and are appended to the notes as `name: value` lines, so nothing is lost. The recycle bin, entry history and attachments are not imported. Hardware-key (challenge-response) databases are not supported.
- Encrypted Bitwarden exports are not read: export them unencrypted first.

## Syncing devices

Each installation has its own identity (a replica id and an iroh keypair) in `<vault>.device`. The public half of the keypair is the endpoint id, the only thing you copy between devices.

**1. Pair.** Copy the encrypted vault file to the second device. It is useless without the master password. Each device creates its own identity on first use.

**2. Find the endpoint id.**

```console
$ pass-sworm devices
vault:       /home/me/.local/share/pass-sworm/vault.psw
device:      laptop
replica:     0198c1a2-...
endpoint id: 7f3a...9c21
```

**3. Sync.** From the TUI press `s` (see below), or use the command line. The command line takes the vault lock, so close the TUI first. On one device:

```console
$ pass-sworm sync --listen
endpoint id: 7f3a...9c21
on the other device run: pass-sworm sync --peer 7f3a...9c21
```

On the other:

```console
$ pass-sworm sync --peer 7f3a...9c21
Master password:
sync complete: 3 sent, 5 received, 5 applied, 0 rejected
```

Options:

- `--timeout <seconds>`: how long to wait (default 300)
- `--dht`: also publish to and resolve from the mainline DHT
- `--no-mdns`: disable local-network discovery
- `--password-stdin`: read the master password from stdin (scripts)

iroh finds the peer through DNS/pkarr, mDNS on the local network, optionally the DHT, then hole-punches, falling back to a relay. Only the relay URL is published, never your IP addresses.

### Syncing from the TUI

Press `s` in the vault list. Enter the other device's endpoint id to dial it, or leave the field empty to wait for it; the id to give the other side is shown while waiting. The sync runs in the background on a copy of the vault and is merged in when it finishes, so the vault is saved automatically. `Esc` cancels; locking the vault also cancels. The command-line `sync` is meant for scripts and needs the TUI closed.

### Revoking a device

If a device is lost or stolen, rotate the data key from a device you trust:

```console
$ pass-sworm sync --peer ...        # first sync everything you want to keep
$ pass-sworm rotate-key
Current master password:
New master password:
Repeat the new master password:
data key rotated: now on key epoch 1
```

This generates a new data key, re-encrypts the vault and bumps the vault's *key epoch*. Every other device still has the old key: it cannot open the new file and cannot sync with this one (the handshake reports `peer is on key epoch ...`). To bring a device you still trust back, **copy the new vault file onto it** (replacing its copy; sync before rotating so nothing on it is lost). A device that is never given the new file stays locked out.

Limits to be aware of:

- Whatever the revoked device already holds, it keeps: every entry and password synced before the rotation. Change the important ones.
- The new master password must differ from the old one, because the revoked device knows it.
- Old `<vault>.bak.*` files still hold the previous key. Delete them if they could be reached.
- Revocation is by key, not by a list: there is no per-device block list, and devices are not told they were revoked.

### How conflicts are resolved

Every field of an entry carries its own timestamp. Edits to different fields on different devices both survive. Concurrent edits to the same field are resolved deterministically, and the losing value goes to the entry's history so you can restore it with `h`. Deleting and editing converge to the same result on every device, whatever order the changes arrive in: a delete is final, even if it reaches a device before the edit that created the entry.

## Security model

- The master password only feeds Argon2id. The derived key unwraps a random data key, so changing the password never invalidates synced data.
- The whole file header is authenticated, so KDF parameters cannot be downgraded.
- Sync peers must prove possession of the data key; a stranger who learns your endpoint id gets nothing.
- The vault carries a *key epoch*, sent in the sync handshake. It is unauthenticated and only used to explain why two devices cannot sync; it grants nothing.
- Not protected against malware running as your user while the vault is unlocked.
- The clipboard is a system resource: clipboard managers and cross-device clipboards may keep a copy.
- Core dumps are disabled at startup (`RLIMIT_CORE=0`), and on Linux the process is marked non-dumpable (no `ptrace` attach, no `/proc/<pid>/mem`). Secrets are zeroized on drop.
- The data key, the keys derived from it and the key-encryption key are kept in `mlock`ed memory, so the OS does not write them to swap. This is best effort: if the system refuses (a small `RLIMIT_MEMLOCK`), the program keeps working and the TUI shows a warning on unlock. Entry passwords are **not** pinned: they are zeroized when dropped, but while the vault is unlocked they can still be swapped out, so use encrypted swap (macOS does by default).
- A lost device is revoked by rotating the data key (see above). It still knows everything it had before.

## Development

```console
$ cargo test
$ cargo clippy --all-targets
$ cargo deny check          # licenses, bans, sources, advisories
$ cargo audit               # RustSec advisories
```

Fuzzing (needs nightly and `cargo install cargo-fuzz`):

```console
$ cargo +nightly fuzz run header      # vault header parser
$ cargo +nightly fuzz run wire_op     # sync envelope decoding
$ cargo +nightly fuzz run unlock_short
```

A deterministic mutation test for the same inputs runs in plain `cargo test`.

The merge rules in `src/model.rs` are covered by property tests (`proptest`): any delivery order, replays and any split of the ops between two replicas must give the same state. Run more cases with `PROPTEST_CASES=5000 cargo test --lib model::props`; failing cases are saved in `proptest-regressions/` and should be committed.

Unit tests are never inline: each module declares `#[cfg(test)] #[path = "tests/<module>.rs"] mod tests;` and its tests live under `src/tests/` (for `src/crypto.rs`, `src/tests/crypto.rs`). End-to-end tests that run the real binary are in `tests/`.

Tests that bind an iroh endpoint (`sync::node` unit tests, the network test in `tests/cli_sync.rs`) need network access. In a sandbox without it the `sync::node` tests fail with `Operation not permitted` and the `cli_sync` network test skips itself; run them outside the sandbox to verify sync for real (`cargo test -- --skip sync::node` runs everything else).
