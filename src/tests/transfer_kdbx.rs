use super::*;
use keepass::config::{DatabaseConfig, KdfConfig};
use keepass::db::{GroupMut, Value};

fn fast_db() -> Database {
    let mut config = DatabaseConfig::default();
    // The default KDF takes seconds; tests do not need to resist attackers.
    config.kdf_config = KdfConfig::Aes { rounds: 10 };
    Database::with_config(config)
}

fn save(db: &Database, key: DatabaseKey) -> Vec<u8> {
    let mut out = Vec::new();
    db.save(&mut out, key).unwrap();
    out
}

fn password_key(password: &str) -> DatabaseKey {
    DatabaseKey::new().with_password(password)
}

fn sample() -> Database {
    let mut db = fast_db();
    let mut root = db.root_mut();
    root.add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "router");
        e.set_unprotected(fields::USERNAME, "admin");
        e.set_protected(fields::PASSWORD, "p,\"w\"\nd");
        e.set_unprotected(fields::URL, "http://192.168.0.1");
        e.set_unprotected(fields::NOTES, "top shelf");
    });
    root.add_group()
        .edit(|g: &mut GroupMut| g.name = "Internet".into())
        .add_group()
        .edit(|g: &mut GroupMut| g.name = "Shopping".into())
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, "shop");
            e.set_unprotected(fields::USERNAME, "amy");
            e.set_protected(fields::PASSWORD, "pw2");
            e.tags.push("family".into());
        });
    db
}

fn creds(password: &str) -> KdbxCredentials<'_> {
    KdbxCredentials {
        password: Some(password),
        keyfile: None,
    }
}

#[test]
fn entries_groups_and_protected_fields_are_imported() {
    let bytes = save(&sample(), password_key("kp-pass"));
    let parsed = parse_kdbx(&bytes, &creds("kp-pass")).unwrap();
    assert_eq!(parsed.drafts.len(), 2);

    let router = parsed.drafts.iter().find(|d| d.name == "router").unwrap();
    assert_eq!(router.username, "admin");
    assert_eq!(router.password, "p,\"w\"\nd");
    assert_eq!(router.url, "http://192.168.0.1");
    assert_eq!(router.notes, "top shelf");
    assert_eq!(router.tags, "", "root group is not a tag");

    let shop = parsed.drafts.iter().find(|d| d.name == "shop").unwrap();
    assert_eq!(shop.password, "pw2");
    assert_eq!(shop.tags, "Internet/Shopping, family");
}

#[test]
fn wrong_password_is_an_error_and_imports_nothing() {
    let bytes = save(&sample(), password_key("right"));
    let err = parse_kdbx(&bytes, &creds("wrong")).unwrap_err().to_string();
    assert!(err.contains("cannot open the KeePass database"), "{err}");
}

#[test]
fn key_file_alone_and_combined_with_a_password() {
    let keyfile = b"some key file contents".to_vec();
    let db = sample();

    let mut only_file = DatabaseKey::new();
    only_file = only_file.with_keyfile(&mut keyfile.as_slice()).unwrap();
    let bytes = save(&db, only_file);
    let parsed = parse_kdbx(
        &bytes,
        &KdbxCredentials {
            password: None,
            keyfile: Some(&keyfile),
        },
    )
    .unwrap();
    assert_eq!(parsed.drafts.len(), 2);

    let both = password_key("pw")
        .with_keyfile(&mut keyfile.as_slice())
        .unwrap();
    let bytes = save(&db, both);
    // The password alone is not enough.
    assert!(parse_kdbx(&bytes, &creds("pw")).is_err());
    let parsed = parse_kdbx(
        &bytes,
        &KdbxCredentials {
            password: Some("pw"),
            keyfile: Some(&keyfile),
        },
    )
    .unwrap();
    assert_eq!(parsed.drafts.len(), 2);
}

#[test]
fn recycle_bin_entries_are_skipped() {
    let mut db = fast_db();
    let bin_id = {
        let mut root = db.root_mut();
        root.add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "keep");
            e.set_protected(fields::PASSWORD, "1");
        });
        let mut bin = root.add_group();
        bin.name = "Recycle Bin".into();
        bin.add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "trashed");
            e.set_protected(fields::PASSWORD, "2");
        });
        bin.id().uuid()
    };
    db.meta.recyclebin_uuid = Some(bin_id);
    db.meta.recyclebin_enabled = Some(true);

    let bytes = save(&db, password_key("x"));
    let parsed = parse_kdbx(&bytes, &creds("x")).unwrap();
    let names: Vec<_> = parsed.drafts.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["keep"]);
}

#[test]
fn custom_fields_and_otp_are_kept_in_the_notes() {
    let mut db = fast_db();
    db.root_mut().add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "bank");
        e.set_unprotected(fields::NOTES, "branch 4");
        e.set_unprotected("Account", "12345");
        e.set(
            "otp",
            Value::protected("otpauth://totp/bank?secret=ABCDEFGH"),
        );
    });
    let bytes = save(&db, password_key("x"));
    let notes = &parse_kdbx(&bytes, &creds("x")).unwrap().drafts[0].notes;
    assert_eq!(
        notes,
        "branch 4\nAccount: 12345\notp: otpauth://totp/bank?secret=ABCDEFGH"
    );
}

#[test]
fn commas_in_group_names_do_not_split_tags() {
    let mut db = fast_db();
    db.root_mut()
        .add_group()
        .edit(|g: &mut GroupMut| g.name = "Home, Garden".into())
        .add_entry()
        .edit(|e| e.set_unprotected(fields::TITLE, "x"));
    let bytes = save(&db, password_key("p"));
    let draft = &parse_kdbx(&bytes, &creds("p")).unwrap().drafts[0];
    assert_eq!(draft.tag_list(), vec!["Home Garden"]);
}

#[test]
fn non_kdbx_input_and_missing_credentials_are_errors() {
    assert!(parse_kdbx(b"name,password\na,b\n", &creds("x")).is_err());
    assert!(parse_kdbx(&[], &creds("x")).is_err());
    let bytes = save(&sample(), password_key("p"));
    let err = parse_kdbx(&bytes, &KdbxCredentials::default())
        .unwrap_err()
        .to_string();
    assert!(err.contains("password, a key file"), "{err}");
    // An empty password is "no password".
    assert!(parse_kdbx(&bytes, &creds("")).is_err());
}

#[test]
fn corrupted_files_never_panic() {
    let bytes = save(&sample(), password_key("p"));
    let mut state = 0x0bad_cafe_f00d_1234u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..60 {
        let mut damaged = bytes.clone();
        let i = (next() as usize) % damaged.len();
        damaged[i] ^= 1 << (next() % 8);
        if next() % 4 == 0 {
            damaged.truncate((next() as usize) % damaged.len());
        }
        // Either it still decodes (a flipped bit in padding) or it errors.
        let _ = parse_kdbx(&damaged, &creds("p"));
    }
}
