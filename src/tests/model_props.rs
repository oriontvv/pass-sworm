//! Property tests for the merge: whatever order ops arrive in, however often
//! they are replayed, and however they are split between replicas, every
//! replica must end up in the same state.

use super::*;
use proptest::prelude::*;

const ENTRIES: u128 = 3;
const REPLICAS: u128 = 3;

/// The part of the state that must converge. `history` is deliberately left
/// out: it records arrival order, which is allowed to differ.
type Canon = Vec<(
    Uuid,
    (String, (Hlc, Uuid)),
    (String, (Hlc, Uuid)),
    (String, (Hlc, Uuid)),
    (Option<String>, (Hlc, Uuid)),
    (Option<String>, (Hlc, Uuid)),
    (Vec<String>, (Hlc, Uuid)),
    (bool, (Hlc, Uuid)),
)>;

fn canon(vault: &Vault) -> Canon {
    let mut out: Canon = vault
        .entries
        .iter()
        .map(|e| {
            (
                e.id,
                (e.name.value.clone(), e.name.version()),
                (e.username.value.clone(), e.username.version()),
                (e.password.value.clone(), e.password.version()),
                (e.url.value.clone(), e.url.version()),
                (e.notes.value.clone(), e.notes.version()),
                (e.tags.value.clone(), e.tags.version()),
                (e.tombstone.value, e.tombstone.version()),
            )
        })
        .collect();
    out.sort_by_key(|row| row.0);
    out
}

fn small_text() -> impl Strategy<Value = String> {
    prop::sample::select(vec!["", "a", "b", "c", "hunter2"]).prop_map(str::to_string)
}

fn patch() -> impl Strategy<Value = EntryPatch> {
    (
        prop::option::of(small_text()),
        prop::option::of(small_text()),
        prop::option::of(small_text()),
        prop::option::of(prop::option::of(small_text())),
        prop::option::of(prop::option::of(small_text())),
        prop::option::of(prop::collection::vec(small_text(), 0..3)),
    )
        .prop_map(|(name, username, password, url, notes, tags)| EntryPatch {
            name,
            username,
            password,
            url,
            notes,
            tags,
        })
}

/// Ops with unique ids and unique `(hlc, replica)` versions, as a real
/// `HlcClock` guarantees: the counter doubles as a unique sequence number.
fn ops() -> impl Strategy<Value = Vec<Op>> {
    let one = (
        0..REPLICAS,
        1u64..20,
        0..ENTRIES,
        prop::option::weighted(0.8, patch()),
    );
    prop::collection::vec(one, 0..24).prop_map(|specs| {
        specs
            .into_iter()
            .enumerate()
            .map(|(i, (replica, wall_ms, entry, patch))| Op {
                id: Uuid::from_u128(1000 + i as u128),
                replica: Uuid::from_u128(replica + 1),
                seq: i as u64 + 1,
                hlc: Hlc {
                    wall_ms,
                    counter: i as u32,
                },
                action: match patch {
                    Some(patch) => OpAction::Upsert {
                        entry_id: Uuid::from_u128(entry + 1),
                        patch,
                    },
                    None => OpAction::Delete {
                        entry_id: Uuid::from_u128(entry + 1),
                    },
                },
            })
            .collect()
    })
}

fn replay(ops: &[Op]) -> Vault {
    let mut vault = Vault::new();
    for op in ops {
        vault.apply(op);
    }
    vault
}

proptest! {
    /// Commutativity: delivery order does not matter.
    #[test]
    fn reversed_delivery_converges(ops in ops()) {
        let reversed: Vec<Op> = ops.iter().rev().cloned().collect();
        prop_assert_eq!(canon(&replay(&ops)), canon(&replay(&reversed)));
    }

    #[test]
    fn random_permutations_converge(
        (ops, shuffled) in ops().prop_flat_map(|o| (Just(o.clone()), Just(o).prop_shuffle()))
    ) {
        prop_assert_eq!(canon(&replay(&ops)), canon(&replay(&shuffled)));
    }

    /// Idempotence: replaying the whole log changes nothing.
    #[test]
    fn replaying_ops_is_harmless(ops in ops()) {
        let mut vault = replay(&ops);
        let before = canon(&vault);
        let log_len = vault.oplog.len();
        for op in &ops {
            prop_assert!(!vault.apply(op));
        }
        prop_assert_eq!(canon(&vault), before);
        prop_assert_eq!(vault.oplog.len(), log_len);
    }

    /// Two replicas that each saw part of the ops converge after exchanging
    /// what they lack, in either direction.
    #[test]
    fn split_replicas_converge_after_exchange(
        (ops, mask) in ops().prop_flat_map(|o| {
            let n = o.len();
            (Just(o), prop::collection::vec(0u8..3, n))
        })
    ) {
        let mut a = Vault::new();
        let mut b = Vault::new();
        for (op, side) in ops.iter().zip(&mask) {
            // 0: only A, 1: only B, 2: both.
            if *side != 1 { a.apply(op); }
            if *side != 0 { b.apply(op); }
        }
        let from_a = a.oplog.clone();
        let from_b = b.oplog.clone();
        for op in &from_b { a.apply(op); }
        for op in &from_a { b.apply(op); }
        prop_assert_eq!(canon(&a), canon(&b));
        prop_assert_eq!(canon(&a), canon(&replay(&ops)));
    }

    /// A delete is final: once any replica deletes an entry, no ordering of
    /// the other ops brings it back.
    #[test]
    fn deleted_entries_stay_deleted(ops in ops()) {
        let vault = replay(&ops);
        for op in &ops {
            if let OpAction::Delete { entry_id } = &op.action {
                let entry = vault.get(*entry_id);
                prop_assert!(entry.is_some_and(|e| e.is_deleted()),
                    "entry {entry_id} was deleted by {} but is visible", op.id);
            }
        }
    }
}
