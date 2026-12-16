//! End-to-end check of `import` and `export`: real processes, real files.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use pass_sworm::crypto::KdfParams;
use pass_sworm::format;
use pass_sworm::model::Vault;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("psw-cli-xfer-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn empty_vault(dir: &Path) -> PathBuf {
    let kdf = KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    };
    let (bytes, _) = format::create(Vault::new(), PASSWORD, kdf).unwrap();
    let path = dir.join("vault.psw");
    std::fs::write(&path, bytes).unwrap();
    path
}

fn run(vault: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pass-sworm"))
        .arg("--vault")
        .arg(vault)
        .args(args)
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
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// Like [`run`], but with explicit stdin (several lines of secrets).
fn run_stdin(vault: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pass-sworm"))
        .arg("--vault")
        .arg(vault)
        .args(args)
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

/// A small KeePass database, written with a cheap KDF so the test is fast.
fn write_kdbx(path: &Path, key: keepass::DatabaseKey) {
    use keepass::config::{DatabaseConfig, KdfConfig};
    use keepass::db::fields;

    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 10 };
    let mut db = keepass::Database::with_config(config);
    db.root_mut().add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "from keepass");
        e.set_unprotected(fields::USERNAME, "kim");
        e.set_protected(fields::PASSWORD, "kp-secret");
    });
    let mut file = std::fs::File::create(path).unwrap();
    db.save(&mut file, key).unwrap();
}

#[test]
fn kdbx_import_with_a_password() {
    let dir = temp_dir();
    let vault = empty_vault(&dir);
    let kdbx = dir.join("passwords.kdbx");
    write_kdbx(&kdbx, keepass::DatabaseKey::new().with_password("kp-pass"));

    let out = run_stdin(
        &vault,
        &["import", kdbx.to_str().unwrap()],
        &format!("{PASSWORD}\nkp-pass\n"),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let imported = read_vault(&vault);
    let entry = imported.visible().next().unwrap();
    assert_eq!(entry.name.value, "from keepass");
    assert_eq!(entry.password.value, "kp-secret");
    // An encrypted source needs no "delete it securely" warning.
    assert!(!String::from_utf8_lossy(&out.stderr).contains("plain text"));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn kdbx_import_with_a_wrong_password_leaves_the_vault_untouched() {
    let dir = temp_dir();
    let vault = empty_vault(&dir);
    let before = std::fs::read(&vault).unwrap();
    let kdbx = dir.join("passwords.kdbx");
    write_kdbx(&kdbx, keepass::DatabaseKey::new().with_password("kp-pass"));

    let out = run_stdin(
        &vault,
        &["import", kdbx.to_str().unwrap()],
        &format!("{PASSWORD}\nnot-it\n"),
    );
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&vault).unwrap(), before);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn kdbx_import_with_a_key_file_only() {
    let dir = temp_dir();
    let vault = empty_vault(&dir);
    let kdbx = dir.join("passwords.kdbx");
    let keyfile = dir.join("db.key");
    std::fs::write(&keyfile, b"key file bytes").unwrap();
    let key = keepass::DatabaseKey::new()
        .with_keyfile(&mut std::fs::File::open(&keyfile).unwrap())
        .unwrap();
    write_kdbx(&kdbx, key);

    // Second line (the KeePass password) is empty: the key file is enough.
    let out = run_stdin(
        &vault,
        &[
            "import",
            kdbx.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
        ],
        &format!("{PASSWORD}\n\n"),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(read_vault(&vault).visible().count(), 1);
    std::fs::remove_dir_all(dir).ok();
}

fn read_vault(path: &Path) -> Vault {
    format::unlock(&std::fs::read(path).unwrap(), PASSWORD)
        .unwrap()
        .vault
}

#[test]
fn import_then_export_roundtrips_through_the_encrypted_vault() {
    let dir = temp_dir();
    let vault = empty_vault(&dir);
    let input = dir.join("chrome.csv");
    std::fs::write(
        &input,
        "name,url,username,password,note\n\
         example.com,https://example.com,bob,\"hun,ter2\",hi\n\
         other.org,https://other.org,amy,pw2,\n",
    )
    .unwrap();

    let out = run(&vault, &["import", input.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("2 added"));
    assert_eq!(read_vault(&vault).visible().count(), 2);

    // Importing the same file again adds nothing.
    let again = run(&vault, &["import", input.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&again.stdout).contains("0 added, 2 duplicates"));
    assert_eq!(read_vault(&vault).visible().count(), 2);

    let exported = dir.join("out.json");
    let out = run(
        &vault,
        &[
            "export",
            "--format",
            "json",
            "-o",
            exported.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&exported).unwrap();
    assert!(text.contains("hun,ter2"));

    // The export is private to the owner and is not silently overwritten.
    let mode = std::fs::metadata(&exported).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let clash = run(
        &vault,
        &[
            "export",
            "--format",
            "json",
            "-o",
            exported.to_str().unwrap(),
        ],
    );
    assert!(!clash.status.success());

    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn export_to_stdout_prints_csv() {
    let dir = temp_dir();
    let vault = empty_vault(&dir);
    let input = dir.join("in.csv");
    std::fs::write(&input, "name,password\nsite,pw\n").unwrap();
    assert!(
        run(&vault, &["import", input.to_str().unwrap()])
            .status
            .success()
    );

    let out = run(&vault, &["export"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("name,username,password,url,notes,tags"));
    assert!(stdout.contains("site,,pw"));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_bad_import_file_leaves_the_vault_untouched() {
    let dir = temp_dir();
    let vault = empty_vault(&dir);
    let before = std::fs::read(&vault).unwrap();
    let input = dir.join("junk.csv");
    std::fs::write(&input, "foo,bar\n1,2\n").unwrap();

    let out = run(&vault, &["import", input.to_str().unwrap()]);
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&vault).unwrap(), before);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn bitwarden_json_is_detected_by_content() {
    let dir = temp_dir();
    let vault = empty_vault(&dir);
    let input = dir.join("bw.json");
    std::fs::write(
        &input,
        r#"{"encrypted":false,"folders":[],"items":[
            {"type":1,"name":"gh","login":{"username":"a","password":"p",
             "uris":[{"uri":"https://github.com"}]}}]}"#,
    )
    .unwrap();

    let out = run(&vault, &["import", input.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(read_vault(&vault).visible().count(), 1);
    std::fs::remove_dir_all(dir).ok();
}
