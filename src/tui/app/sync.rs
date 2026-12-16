//! Syncing with another device from inside the TUI.
//!
//! The sync runs on a *copy* of the vault in a background task, so the UI never
//! blocks and never shares mutable state with the network code. When it
//! finishes, the ops it learned are merged into the live vault. Merging goes
//! through [`Vault::apply`], which is idempotent and order-independent, so the
//! result is the same as if the ops had been typed locally.

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent};
use iroh::EndpointId;

use pass_sworm::model::{HlcClock, Vault};
use pass_sworm::sync::{NetConfig, SyncEvent, SyncMode, SyncOutcome, sync_once};

use super::{App, Msg, Overlay};
use crate::tui::input::Input;

/// How long to wait when we dial, and when we wait to be dialled.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
const LISTEN_TIMEOUT: Duration = Duration::from_secs(300);
/// Lines of progress kept on screen.
const LOG_LINES: usize = 6;

/// What a finished background sync hands back to the UI.
pub struct SyncResult {
    pub vault: Vault,
    pub outcome: SyncOutcome,
}

pub enum SyncPhase {
    /// Asking which peer to use.
    Prompt {
        error: Option<String>,
    },
    Running {
        listening: bool,
        log: Vec<String>,
    },
    Done {
        message: String,
        ok: bool,
    },
}

pub struct SyncOverlay {
    pub input: Input,
    pub phase: SyncPhase,
}

impl SyncOverlay {
    fn new() -> Self {
        Self {
            input: Input::default(),
            phase: SyncPhase::Prompt { error: None },
        }
    }

    fn fail_prompt(&mut self, message: String) {
        self.phase = SyncPhase::Prompt {
            error: Some(message),
        };
    }
}

/// Merge the ops of `synced` into `live`. Returns how many changed `live`.
pub(crate) fn merge_synced(live: &mut Vault, synced: &Vault, clock: &mut HlcClock) -> usize {
    let mut applied = 0;
    for op in &synced.oplog {
        clock.observe(op.hlc);
        if live.apply(op) {
            applied += 1;
        }
    }
    applied
}

impl App {
    pub(super) fn open_sync(&mut self) {
        if self.unlocked.is_some() {
            self.overlay = Some(Overlay::Sync(SyncOverlay::new()));
        }
    }

    /// Returns whether the overlay stays open.
    pub(super) fn sync_key(&mut self, sync: &mut SyncOverlay, key: KeyEvent) -> bool {
        match &sync.phase {
            SyncPhase::Prompt { .. } => match key.code {
                KeyCode::Esc => false,
                KeyCode::Enter => {
                    self.start_sync(sync);
                    true
                }
                _ => {
                    sync.input.handle_key(key);
                    true
                }
            },
            SyncPhase::Running { .. } => {
                if key.code == KeyCode::Esc {
                    self.cancel_sync();
                    self.status = "sync cancelled".into();
                    return false;
                }
                true
            }
            SyncPhase::Done { .. } => {
                !matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q'))
            }
        }
    }

    fn start_sync(&mut self, sync: &mut SyncOverlay) {
        let text = sync.input.value.trim().to_string();
        let mode = if text.is_empty() {
            SyncMode::Listen
        } else {
            match text.parse::<EndpointId>() {
                Ok(id) => SyncMode::Connect(id),
                Err(e) => {
                    sync.fail_prompt(format!("not a valid endpoint id: {e}"));
                    return;
                }
            }
        };
        let secret = match self.device.secret_key() {
            Ok(secret) => secret,
            Err(e) => {
                sync.fail_prompt(format!("no device key: {e:#}"));
                return;
            }
        };
        let Some(unlocked) = self.unlocked.as_ref() else {
            return;
        };

        let mut copy = unlocked.vault.clone();
        let dek = unlocked.dek.clone();
        let (listening, timeout) = match mode {
            SyncMode::Listen => (true, LISTEN_TIMEOUT),
            SyncMode::Connect(_) => (false, CONNECT_TIMEOUT),
        };
        let tx = self.tx.clone();
        self.sync_task = Some(tokio::spawn(async move {
            let events = tx.clone();
            let result = sync_once(
                secret,
                &NetConfig::default(),
                mode,
                &mut copy,
                &dek,
                timeout,
                move |event| {
                    let _ = events.send(Msg::SyncEvent(describe_event(&event)));
                },
            )
            .await;
            let message = match result {
                Ok(outcome) => Ok(Box::new(SyncResult {
                    vault: copy,
                    outcome,
                })),
                Err(e) => Err(format!("{e:#}")),
            };
            let _ = tx.send(Msg::SyncDone(message));
        }));
        sync.input.clear();
        sync.phase = SyncPhase::Running {
            listening,
            log: Vec::new(),
        };
    }

    pub(super) fn cancel_sync(&mut self) {
        if let Some(task) = self.sync_task.take() {
            task.abort();
        }
    }

    pub(super) fn on_sync_event(&mut self, text: String) {
        if let Some(Overlay::Sync(SyncOverlay {
            phase: SyncPhase::Running { log, .. },
            ..
        })) = self.overlay.as_mut()
        {
            log.extend(text.lines().map(str::to_string));
            if log.len() > LOG_LINES {
                log.drain(..log.len() - LOG_LINES);
            }
        }
    }

    pub(super) fn on_sync_done(&mut self, result: Result<Box<SyncResult>, String>) {
        self.sync_task = None;
        let (message, ok) = match result {
            Ok(done) => {
                let Some(unlocked) = self.unlocked.as_mut() else {
                    // Locked while syncing: nothing to merge into. The peer
                    // keeps the ops and offers them again next time.
                    return;
                };
                let applied = merge_synced(&mut unlocked.vault, &done.vault, &mut self.clock);
                let message = format!(
                    "sync complete: {} ({applied} changed here)",
                    done.outcome.describe()
                );
                self.persist(&message);
                (message, true)
            }
            Err(e) => {
                self.status = format!("sync failed: {e}");
                (format!("sync failed: {e}"), false)
            }
        };
        if let Some(Overlay::Sync(sync)) = self.overlay.as_mut() {
            sync.phase = SyncPhase::Done { message, ok };
        }
        self.selected = self.selected.filter(|id| {
            self.unlocked
                .as_ref()
                .and_then(|u| u.vault.get(*id))
                .is_some_and(|e| !e.is_deleted())
        });
        if self.selected.is_none() {
            self.selected = self.first_id();
        }
    }
}

fn describe_event(event: &SyncEvent) -> String {
    match event {
        SyncEvent::RelayUnreachable => {
            "relay is not reachable: only local-network peers can find this device".into()
        }
        SyncEvent::Listening(id) => format!("waiting for a peer. On the other device dial:\n{id}"),
        SyncEvent::Peer(message) => message.clone(),
    }
}

#[cfg(test)]
#[path = "../../tests/tui/app_sync.rs"]
mod tests;
