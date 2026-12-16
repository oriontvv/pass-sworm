use super::*;

const R: Uuid = Uuid::from_u128(7);

fn names(vault: &Vault) -> Vec<String> {
    let mut v: Vec<String> = vault.visible().map(|e| e.name.value.clone()).collect();
    v.sort();
    v
}

fn sample_vault() -> Vault {
    let mut vault = Vault::new();
    let mut clock = HlcClock::default();
    vault.add(
        &Draft {
            name: "github".into(),
            username: "alice".into(),
            password: "p,\"ass\"\nword".into(),
            url: "https://github.com".into(),
            notes: "line1\nline2".into(),
            tags: "work, dev".into(),
        },
        clock.tick(),
        R,
    );
    vault.add(
        &Draft {
            name: "aws".into(),
            password: "s3cret".into(),
            ..Default::default()
        },
        clock.tick(),
        R,
    );
    vault
}

#[test]
fn csv_roundtrip_preserves_awkward_characters() {
    let csv = export_csv(&sample_vault()).unwrap();
    let parsed = parse_csv(&csv).unwrap();
    assert_eq!(parsed.drafts.len(), 2);

    let mut fresh = Vault::new();
    import(&mut fresh, parsed, &mut HlcClock::default(), R);
    let github = fresh.visible().find(|e| e.name.value == "github").unwrap();
    assert_eq!(github.password.value, "p,\"ass\"\nword");
    assert_eq!(github.notes.value.as_deref(), Some("line1\nline2"));
    assert_eq!(github.tags.value, vec!["work", "dev"]);
    assert_eq!(github.url.value.as_deref(), Some("https://github.com"));
}

#[test]
fn json_roundtrip() {
    let json = export_json(&sample_vault()).unwrap();
    let parsed = parse_json(&json).unwrap();
    let mut fresh = Vault::new();
    let report = import(&mut fresh, parsed, &mut HlcClock::default(), R);
    assert_eq!(report.added, 2);
    assert_eq!(names(&fresh), vec!["aws", "github"]);
}

#[test]
fn deleted_entries_are_not_exported() {
    let mut vault = sample_vault();
    let id = vault.visible().next().unwrap().id;
    vault.delete(id, HlcClock::default().tick_at(u64::MAX / 2), R);
    assert_eq!(
        parse_csv(&export_csv(&vault).unwrap())
            .unwrap()
            .drafts
            .len(),
        1
    );
}

#[test]
fn chrome_export_columns_are_recognised() {
    let csv = "name,url,username,password,note\n\
               example.com,https://example.com/login,bob,hunter2,my note\n";
    let parsed = parse_csv(csv).unwrap();
    let d = &parsed.drafts[0];
    assert_eq!(d.name, "example.com");
    assert_eq!(d.url, "https://example.com/login");
    assert_eq!(d.username, "bob");
    assert_eq!(d.password, "hunter2");
    assert_eq!(d.notes, "my note");
}

#[test]
fn lastpass_and_keepass_style_headers_are_recognised() {
    let lastpass = "url,username,password,totp,extra,name,grouping,fav\n\
                    https://a.test,u,p,,notes here,site a,Work,0\n";
    let d = &parse_csv(lastpass).unwrap().drafts[0];
    assert_eq!(
        (d.name.as_str(), d.tags.as_str(), d.notes.as_str()),
        ("site a", "Work", "notes here")
    );

    let keepass = "\"Title\",\"User Name\",\"Password\",\"URL\",\"Notes\"\n\
                   \"bank\",\"carol\",\"pw\",\"https://bank.test\",\"\"\n";
    let d = &parse_csv(keepass).unwrap().drafts[0];
    assert_eq!((d.name.as_str(), d.username.as_str()), ("bank", "carol"));
}

#[test]
fn byte_order_mark_and_case_in_headers_are_tolerated() {
    let csv = "\u{feff}Name,USERNAME,Password\nx,y,z\n";
    let parsed = parse_csv(csv).unwrap();
    assert_eq!(parsed.drafts[0].password, "z");
}

#[test]
fn nameless_rows_are_named_after_the_host() {
    let csv = "url,username,password\nhttps://mail.example.org/inbox?x=1,dave,pw\n";
    assert_eq!(parse_csv(csv).unwrap().drafts[0].name, "mail.example.org");
}

#[test]
fn empty_rows_are_skipped_and_counted() {
    let csv = "name,password\nreal,pw\n,\n,\n";
    let parsed = parse_csv(csv).unwrap();
    assert_eq!(parsed.drafts.len(), 1);
    assert_eq!(parsed.skipped, 2);
}

#[test]
fn csv_without_known_columns_is_an_error() {
    let err = parse_csv("foo,bar\n1,2\n").unwrap_err().to_string();
    assert!(err.contains("no recognisable columns"), "{err}");
}

#[test]
fn bitwarden_json_maps_logins_notes_and_folders() {
    let json = r#"{
        "encrypted": false,
        "folders": [{"id": "f1", "name": "Work"}],
        "items": [
            {"type": 1, "name": "gh", "notes": "n", "folderId": "f1",
             "login": {"username": "alice", "password": "pw",
                       "uris": [{"uri": "https://github.com"}]}},
            {"type": 2, "name": "wifi", "notes": "ssid: home"},
            {"type": 3, "name": "visa", "card": {"number": "4111"}}
        ]
    }"#;
    let parsed = parse_json(json).unwrap();
    assert_eq!(parsed.drafts.len(), 2);
    assert_eq!(parsed.skipped, 1, "the card is skipped");
    let gh = &parsed.drafts[0];
    assert_eq!(
        (
            gh.username.as_str(),
            gh.password.as_str(),
            gh.url.as_str(),
            gh.tags.as_str()
        ),
        ("alice", "pw", "https://github.com", "Work")
    );
    assert_eq!(parsed.drafts[1].notes, "ssid: home");
}

#[test]
fn encrypted_bitwarden_export_is_refused() {
    let err = parse_json(r#"{"encrypted": true, "items": []}"#)
        .unwrap_err()
        .to_string();
    assert!(err.contains("encrypted"), "{err}");
}

#[test]
fn unknown_json_shapes_are_errors_not_panics() {
    assert!(parse_json("[]").is_err());
    assert!(parse_json("{}").is_err());
    assert!(parse_json("not json").is_err());
    assert!(parse_json(r#"{"entries": 5}"#).is_err());
    assert!(parse_json(r#"{"version": 9, "entries": []}"#).is_err());
}

#[test]
fn importing_twice_adds_nothing_the_second_time() {
    let csv = export_csv(&sample_vault()).unwrap();
    let mut vault = Vault::new();
    let mut clock = HlcClock::default();

    let first = import(&mut vault, parse_csv(&csv).unwrap(), &mut clock, R);
    let second = import(&mut vault, parse_csv(&csv).unwrap(), &mut clock, R);

    assert_eq!(first.added, 2);
    assert_eq!((second.added, second.duplicates), (0, 2));
    assert_eq!(vault.visible().count(), 2);
}

#[test]
fn same_name_with_a_different_password_is_kept() {
    let mut vault = Vault::new();
    let mut clock = HlcClock::default();
    let a = parse_csv("name,password\nsite,one\n").unwrap();
    let b = parse_csv("name,password\nsite,two\n").unwrap();
    import(&mut vault, a, &mut clock, R);
    let report = import(&mut vault, b, &mut clock, R);
    assert_eq!(report.added, 1);
    assert_eq!(vault.visible().count(), 2);
}

#[test]
fn import_records_ops_so_the_entries_sync() {
    let mut vault = Vault::new();
    let report = import(
        &mut vault,
        parse_csv("name,password\na,1\nb,2\n").unwrap(),
        &mut HlcClock::default(),
        R,
    );
    assert_eq!(report.added, 2);
    assert_eq!(vault.oplog.len(), 2);
}

#[test]
fn import_clock_moves_past_the_existing_log() {
    let mut vault = Vault::new();
    let mut clock = HlcClock::default();
    vault.add(
        &Draft {
            name: "old".into(),
            ..Default::default()
        },
        clock.tick_at(1_000_000),
        R,
    );
    let newest = vault.oplog.iter().map(|op| op.hlc).max().unwrap();

    // A fresh clock (as the CLI creates) starts at zero.
    import(
        &mut vault,
        parse_csv("name,password\nnew,1\n").unwrap(),
        &mut HlcClock::default(),
        R,
    );
    assert!(vault.oplog.iter().skip(1).all(|op| op.hlc > newest));
}

#[test]
fn csv_parser_never_panics_on_junk() {
    let mut state = 0x1234_5678_9abc_def1u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let alphabet: Vec<char> = "ab,\"\n\r ,é\u{feff}=+@".chars().collect();
    for _ in 0..1000 {
        let len = (next() % 80) as usize;
        let text: String = (0..len)
            .map(|_| alphabet[(next() as usize) % alphabet.len()])
            .collect();
        let _ = parse_csv(&text);
        let _ = parse_json(&text);
    }
}
