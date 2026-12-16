use super::*;
use crate::tui::app::tests::unlocked_app;
use crossterm::event::KeyModifiers;
use pass_sworm::format;
use pass_sworm::model::{Draft, Hlc};
use uuid::Uuid;

/// The replica id of the device that `unlocked_app` creates.
fn unlocked_vault_replica() -> Uuid {
    Uuid::from_u128(0xD)
}

fn press(app: &mut App, code: KeyCode) {
    app.update(Msg::Key(KeyEvent::new(code, KeyModifiers::NONE)));
}

fn type_str(app: &mut App, s: &str) {
    for c in s.chars() {
        press(app, KeyCode::Char(c));
    }
}

fn hlc(wall_ms: u64) -> Hlc {
    Hlc {
        wall_ms,
        counter: 0,
    }
}

fn peer_vault_with(name: &str) -> Vault {
    let mut vault = Vault::new();
    vault.add(
        &Draft {
            name: name.into(),
            password: format!("{name}-pw"),
            ..Default::default()
        },
        hlc(50),
        Uuid::from_u128(0xBEEF),
    );
    vault
}

fn done(vault: Vault) -> Msg {
    Msg::SyncDone(Ok(Box::new(SyncResult {
        vault,
        outcome: SyncOutcome {
            sent: 1,
            received: 1,
            applied: 1,
            rejected: 0,
        },
    })))
}

#[test]
fn merge_brings_in_remote_ops_and_is_idempotent() {
    let mut live = Vault::new();
    let remote = peer_vault_with("aws");
    let mut clock = HlcClock::default();

    assert_eq!(merge_synced(&mut live, &remote, &mut clock), 1);
    assert_eq!(live.visible().count(), 1);
    assert_eq!(merge_synced(&mut live, &remote, &mut clock), 0);
    assert_eq!(live.oplog.len(), 1);
    // Local edits made after a sync must sort after what was merged.
    assert!(clock.tick_at(1) > hlc(50));
}

#[test]
fn merge_keeps_local_edits_made_while_the_sync_ran() {
    let (mut app, dir) = unlocked_app();
    let replica = unlocked_vault_replica();
    let copy = app.unlocked.as_ref().unwrap().vault.clone();

    // The sync ran on `copy`; meanwhile the live vault got a local entry.
    app.unlocked.as_mut().unwrap().vault.add(
        &Draft {
            name: "local".into(),
            ..Default::default()
        },
        hlc(10),
        replica,
    );
    let mut synced = copy;
    synced.apply(&peer_vault_with("remote").oplog[0]);

    app.update(done(synced));
    let vault = &app.unlocked.as_ref().unwrap().vault;
    let mut names: Vec<_> = vault.visible().map(|e| e.name.value.as_str()).collect();
    names.sort();
    assert_eq!(names, ["local", "remote"]);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn s_opens_the_prompt_and_esc_closes_it() {
    let (mut app, dir) = unlocked_app();
    press(&mut app, KeyCode::Char('s'));
    assert!(matches!(app.overlay, Some(Overlay::Sync(_))));
    press(&mut app, KeyCode::Esc);
    assert!(app.overlay.is_none());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn an_invalid_endpoint_id_is_reported_and_nothing_starts() {
    let (mut app, dir) = unlocked_app();
    press(&mut app, KeyCode::Char('s'));
    type_str(&mut app, "not-an-id");
    press(&mut app, KeyCode::Enter);

    let Some(Overlay::Sync(sync)) = &app.overlay else {
        panic!("overlay closed");
    };
    assert!(matches!(
        &sync.phase,
        SyncPhase::Prompt { error: Some(e) } if e.contains("endpoint id")
    ));
    assert!(app.sync_task.is_none());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_missing_device_key_is_reported_and_nothing_starts() {
    // The test device has no iroh key.
    let (mut app, dir) = unlocked_app();
    press(&mut app, KeyCode::Char('s'));
    press(&mut app, KeyCode::Enter);

    let Some(Overlay::Sync(sync)) = &app.overlay else {
        panic!("overlay closed");
    };
    assert!(matches!(&sync.phase, SyncPhase::Prompt { error: Some(_) }));
    assert!(app.sync_task.is_none());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_successful_sync_is_merged_persisted_and_shown() {
    let (mut app, dir) = unlocked_app();
    press(&mut app, KeyCode::Char('s'));
    let mut synced = app.unlocked.as_ref().unwrap().vault.clone();
    synced.apply(&peer_vault_with("aws").oplog[0]);

    app.update(done(synced));

    assert_eq!(app.unlocked.as_ref().unwrap().vault.visible().count(), 1);
    let Some(Overlay::Sync(sync)) = &app.overlay else {
        panic!("overlay closed");
    };
    assert!(matches!(&sync.phase, SyncPhase::Done { ok: true, .. }));
    // Written to disk, not just kept in memory.
    let reopened = format::unlock(&app.store.read().unwrap(), "master pw").unwrap();
    assert_eq!(reopened.vault.visible().count(), 1);
    assert!(app.selected.is_some(), "selection moves to a visible entry");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_failed_sync_changes_nothing_and_says_why() {
    let (mut app, dir) = unlocked_app();
    press(&mut app, KeyCode::Char('s'));
    let before = app.store.read().unwrap();

    app.update(Msg::SyncDone(Err("peer is on key epoch 2".into())));

    assert_eq!(app.store.read().unwrap(), before, "vault file untouched");
    let Some(Overlay::Sync(sync)) = &app.overlay else {
        panic!("overlay closed");
    };
    assert!(matches!(
        &sync.phase,
        SyncPhase::Done { ok: false, message } if message.contains("key epoch")
    ));
    assert!(app.status.contains("failed"));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_result_arriving_after_lock_is_dropped() {
    let (mut app, dir) = unlocked_app();
    app.lock();
    app.update(done(peer_vault_with("aws")));
    assert!(app.unlocked.is_none());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn progress_lines_are_shown_and_bounded() {
    let (mut app, dir) = unlocked_app();
    app.overlay = Some(Overlay::Sync(SyncOverlay {
        input: Input::default(),
        phase: SyncPhase::Running {
            listening: true,
            log: Vec::new(),
        },
    }));
    for i in 0..20 {
        app.update(Msg::SyncEvent(format!("line {i}")));
    }
    app.update(Msg::SyncEvent("waiting\nid-on-second-line".into()));

    let Some(Overlay::Sync(SyncOverlay {
        phase: SyncPhase::Running { log, .. },
        ..
    })) = &app.overlay
    else {
        panic!("not running");
    };
    assert_eq!(log.len(), LOG_LINES);
    assert_eq!(log.last().unwrap(), "id-on-second-line");
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn esc_cancels_a_running_sync() {
    let (mut app, dir) = unlocked_app();
    app.overlay = Some(Overlay::Sync(SyncOverlay {
        input: Input::default(),
        phase: SyncPhase::Running {
            listening: false,
            log: Vec::new(),
        },
    }));
    let task = tokio::spawn(std::future::pending::<()>());
    let abort = task.abort_handle();
    app.sync_task = Some(task);

    press(&mut app, KeyCode::Esc);

    assert!(app.overlay.is_none());
    assert!(app.sync_task.is_none());
    tokio::task::yield_now().await;
    assert!(abort.is_finished(), "the background task was aborted");
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn locking_stops_a_running_sync() {
    let (mut app, dir) = unlocked_app();
    let task = tokio::spawn(std::future::pending::<()>());
    let abort = task.abort_handle();
    app.sync_task = Some(task);

    app.lock();

    assert!(app.sync_task.is_none());
    tokio::task::yield_now().await;
    assert!(abort.is_finished());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn the_overlay_renders_in_every_phase() {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    let (mut app, dir) = unlocked_app();
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    let phases = [
        SyncPhase::Prompt { error: None },
        SyncPhase::Prompt {
            error: Some("bad".into()),
        },
        SyncPhase::Running {
            listening: true,
            log: vec!["a".into(), "b".into()],
        },
        SyncPhase::Done {
            message: "ok".into(),
            ok: true,
        },
    ];
    for phase in phases {
        app.overlay = Some(Overlay::Sync(SyncOverlay {
            input: Input::default(),
            phase,
        }));
        terminal.draw(|f| app.draw(f)).unwrap();
    }
    let mut small = Terminal::new(TestBackend::new(20, 8)).unwrap();
    small.draw(|f| app.draw(f)).unwrap();
    std::fs::remove_dir_all(dir).ok();
}
