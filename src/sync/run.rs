//! One complete sync from start to finish: bring up a node, talk to a peer,
//! shut the node down. Shared by the CLI and the TUI so they behave the same.

use std::time::Duration;

use anyhow::Result;
use iroh::{EndpointId, SecretKey};

use crate::crypto::Key;
use crate::model::Vault;

use super::node::{NetConfig, SyncNode};
use super::session::SyncOutcome;

/// Which side of the exchange this device plays.
#[derive(Debug, Clone, Copy)]
pub enum SyncMode {
    /// Dial a peer by its endpoint id.
    Connect(EndpointId),
    /// Wait for a peer to dial us.
    Listen,
}

/// Progress worth showing to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEvent {
    /// The home relay did not come up: only local-network peers can find us.
    RelayUnreachable,
    /// Waiting for a peer; this is the id the other device must dial.
    Listening(EndpointId),
    /// Something that happened while waiting (a peer connected, an attempt failed).
    Peer(String),
}

/// Run one sync and close the node afterwards, on success and on failure.
pub async fn sync_once(
    secret: SecretKey,
    net: &NetConfig,
    mode: SyncMode,
    vault: &mut Vault,
    dek: &Key,
    timeout: Duration,
    mut on_event: impl FnMut(SyncEvent),
) -> Result<SyncOutcome> {
    let node = SyncNode::start(secret, net).await?;
    if !node.wait_online().await {
        on_event(SyncEvent::RelayUnreachable);
    }
    let result = match mode {
        SyncMode::Connect(peer) => node.sync_with(peer, vault, dek, timeout).await,
        SyncMode::Listen => {
            on_event(SyncEvent::Listening(node.id()));
            node.serve(vault, dek, timeout, |message| {
                on_event(SyncEvent::Peer(message.to_string()))
            })
            .await
        }
    };
    node.close().await;
    result
}
