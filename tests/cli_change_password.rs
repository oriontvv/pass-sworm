//! End-to-end check of the `change-password` subcommand: a real process
//! re-keys a real vault file, then the library opens it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use pass_sworm::crypto::KdfParams;
use pass_sworm::format;
use pass_sworm::model::{Draft, Hlc, Vault};
use uuid::Uuid;

const OLD: &str = "correct horse battery staple";
const NEW: &str = "tr0ub4dor&3-but-longer";

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("psw-cli-chpw-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_vault(dir: &Path) -> PathBuf {
    let mut vault = Vault::new();
    vault.add(
        &Draft {
            name: "github".into(),
            password: "hunter2".into(),
            ..Default::default()
        },
        Hlc {
            wall_ms: 1,
            counter: 0,
        },
        Uuid::from_u128(1),
    );
    let kdf = KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    };
    let (bytes, _) = format::create(vault, OLD, kdf).unwrap();
    let path = dir.join("vault.psw");
    std::fs::write(&path, bytes).unwrap();
    path
}

fn run(vault: &Path, stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pass-sworm"))
        .arg("--vault")
        .arg(vault)
        .arg("change-password")
        .arg("--password-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot spawn pass-sworm");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn change_password_rekeys_the_vault_file() {
    let dir = temp_dir();
    let path = make_vault(&dir);

    let out = run(&path, &format!("{OLD}\n{NEW}\n"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let bytes = std::fs::read(&path).unwrap();
    assert!(format::unlock(&bytes, OLD).is_err());
    let opened = format::unlock(&bytes, NEW).unwrap();
    assert_eq!(opened.vault.visible().count(), 1);
    std::fs::remove_dir_all(dir).ok();
}

fn run_sub(vault: &Path, sub: &str, stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pass-sworm"))
        .arg("--vault")
        .arg(vault)
        .arg(sub)
        .arg("--password-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot spawn pass-sworm");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn rotate_key_bumps_the_epoch_and_changes_the_dek() {
    let dir = temp_dir();
    let path = make_vault(&dir);
    let before = format::unlock(&std::fs::read(&path).unwrap(), OLD).unwrap();

    let out = run_sub(&path, "rotate-key", &format!("{OLD}\n{NEW}\n"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let after = format::unlock(&std::fs::read(&path).unwrap(), NEW).unwrap();
    assert_eq!(after.vault.epoch, before.vault.epoch + 1);
    assert_ne!(after.dek.bytes(), before.dek.bytes());
    assert_eq!(after.vault.visible().count(), 1);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn rotate_key_refuses_to_reuse_the_current_password() {
    let dir = temp_dir();
    let path = make_vault(&dir);
    let before = std::fs::read(&path).unwrap();

    let out = run_sub(&path, "rotate-key", &format!("{OLD}\n{OLD}\n"));
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn wrong_current_password_leaves_the_vault_untouched() {
    let dir = temp_dir();
    let path = make_vault(&dir);
    let before = std::fs::read(&path).unwrap();

    let out = run(&path, &format!("not the password\n{NEW}\n"));
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn too_short_new_password_is_rejected() {
    let dir = temp_dir();
    let path = make_vault(&dir);
    let before = std::fs::read(&path).unwrap();

    let out = run(&path, &format!("{OLD}\nshort\n"));
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_dir_all(dir).ok();
}
