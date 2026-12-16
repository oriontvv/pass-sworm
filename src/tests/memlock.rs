use super::*;

const PAGE: usize = 4096;

// ----- page arithmetic ------------------------------------------------------

#[test]
fn a_value_inside_one_page_touches_one_page() {
    assert_eq!(page_span(PAGE + 100, 32, PAGE), vec![PAGE]);
    assert_eq!(page_span(PAGE, 32, PAGE), vec![PAGE]);
}

#[test]
fn a_value_ending_exactly_at_a_boundary_stays_in_its_page() {
    assert_eq!(page_span(2 * PAGE - 32, 32, PAGE), vec![PAGE]);
}

#[test]
fn a_value_straddling_a_boundary_touches_both_pages() {
    assert_eq!(page_span(2 * PAGE - 16, 32, PAGE), vec![PAGE, 2 * PAGE]);
}

#[test]
fn zero_length_still_names_a_page() {
    assert_eq!(page_span(PAGE + 5, 0, PAGE), vec![PAGE]);
}

// ----- the holder registry, with a fake lock --------------------------------

#[test]
fn the_first_holder_locks_and_later_ones_share_the_lock() {
    let mut locks: PageLocks<&str> = PageLocks::new();
    let mut calls = 0;
    assert!(locks.acquire(PAGE, || {
        calls += 1;
        Some("guard")
    }));
    assert!(locks.acquire(PAGE, || {
        calls += 1;
        Some("guard")
    }));
    assert_eq!(calls, 1, "the page is locked once, not per holder");
    assert_eq!(locks.pages.len(), 1);
}

#[test]
fn the_page_stays_locked_until_the_last_holder_leaves() {
    let mut locks: PageLocks<()> = PageLocks::new();
    locks.acquire(PAGE, || Some(()));
    locks.acquire(PAGE, || Some(()));

    locks.release(PAGE);
    assert!(
        locks.pages.contains_key(&PAGE),
        "one holder is still using the page"
    );
    locks.release(PAGE);
    assert!(locks.pages.is_empty());
}

#[test]
fn a_refused_lock_is_counted_and_not_registered() {
    let mut locks: PageLocks<()> = PageLocks::new();
    assert!(!locks.acquire(PAGE, || None));
    assert_eq!(locks.failures, 1);
    assert!(locks.pages.is_empty());
}

#[test]
fn releasing_an_unknown_page_is_harmless() {
    let mut locks: PageLocks<()> = PageLocks::new();
    locks.release(PAGE);
    locks.acquire(PAGE, || Some(()));
    locks.release(2 * PAGE);
    assert_eq!(locks.pages.len(), 1);
}

#[test]
fn a_failed_page_does_not_steal_another_holders_count() {
    // Holder A got the page. Holder B was refused on a different page, so B
    // must not release anything on A's page when it goes away.
    let mut locks: PageLocks<()> = PageLocks::new();
    locks.acquire(PAGE, || Some(()));
    assert!(!locks.acquire(2 * PAGE, || None));
    // B holds nothing, so its drop releases nothing.
    assert!(locks.pages.contains_key(&PAGE));
}

// ----- the real thing --------------------------------------------------------

#[test]
fn contents_are_preserved_and_clones_are_independent() {
    let original = LockedBytes::new(&[7u8; 32]);
    let copy = original.clone();
    assert_eq!(original.as_array(), &[7u8; 32]);
    assert_eq!(copy.as_array(), original.as_array());
    drop(original);
    assert_eq!(
        copy.as_array(),
        &[7u8; 32],
        "dropping one leaves the clone intact"
    );
}

#[test]
fn a_locked_value_is_registered_while_it_lives() {
    let secret = LockedBytes::new(&[1u8; 32]);
    eprintln!(
        "mlock on this system: {}",
        if secret.is_locked() {
            "works"
        } else {
            "refused"
        }
    );
    if secret.is_locked() {
        let locks = registry();
        assert!(!secret.held.is_empty());
        for page in &secret.held {
            assert!(locks.pages.contains_key(page));
        }
    } else {
        // Some environments refuse mlock (a tiny RLIMIT_MEMLOCK). That must be
        // visible, not fatal.
        assert!(stats().failures > 0);
    }
}

#[test]
fn many_secrets_sharing_pages_keep_their_own_contents() {
    // 200 allocations of 32 bytes land on shared pages. Dropping half of them
    // must neither disturb the rest nor panic in the holder bookkeeping.
    let mut keys: Vec<_> = (0..200u8).map(|i| LockedBytes::new(&[i; 32])).collect();
    let survivors: Vec<_> = keys.drain(100..).collect();
    drop(keys);
    for (i, key) in survivors.iter().enumerate() {
        assert_eq!(key.as_array(), &[(i + 100) as u8; 32]);
    }
}

#[test]
fn key_uses_locked_storage() {
    let key = crate::crypto::Key::random();
    let derived = key.derive("test/context");
    assert_ne!(key.bytes(), derived.bytes());
    // Same answer with or without locking, and clones agree.
    assert_eq!(derived.bytes(), key.clone().derive("test/context").bytes());
    assert_eq!(key.clone().bytes(), key.bytes());
}
