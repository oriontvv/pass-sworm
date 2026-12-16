use super::*;
use crate::model::Draft;

fn fast_kdf() -> KdfParams {
    KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

fn sample_vault() -> Vault {
    let mut v = Vault::new();
    v.add(
        &Draft {
            name: "github".into(),
            username: "alice".into(),
            password: "s3cret".into(),
            ..Default::default()
        },
        crate::model::Hlc {
            wall_ms: 1,
            counter: 0,
        },
        uuid::Uuid::from_u128(1),
    );
    v
}

#[test]
fn roundtrip_preserves_entries() {
    let (bytes, _) = create(sample_vault(), "pw", fast_kdf()).unwrap();
    let opened = unlock(&bytes, "pw").unwrap();
    assert_eq!(opened.vault.visible().count(), 1);
    let e = opened.vault.visible().next().unwrap();
    assert_eq!(e.name.value, "github");
    assert_eq!(e.password.value, "s3cret");
}

#[test]
fn wrong_password_is_rejected() {
    let (bytes, _) = create(sample_vault(), "pw", fast_kdf()).unwrap();
    assert!(unlock(&bytes, "pw2").is_err());
}

#[test]
fn every_header_region_is_authenticated() {
    let (bytes, _) = create(sample_vault(), "pw", fast_kdf()).unwrap();
    // Flip one bit in each byte of the header and make sure nothing opens.
    for i in 0..HEADER_LEN {
        let mut tampered = bytes.clone();
        tampered[i] ^= 0x01;
        assert!(
            unlock(&tampered, "pw").is_err(),
            "tampering with byte {i} of the header went unnoticed"
        );
    }
}

#[test]
fn body_tampering_is_rejected() {
    let (bytes, _) = create(sample_vault(), "pw", fast_kdf()).unwrap();
    let mut tampered = bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(unlock(&tampered, "pw").is_err());
}

#[test]
fn downgrading_kdf_parameters_is_rejected() {
    let (bytes, _) = create(sample_vault(), "pw", fast_kdf()).unwrap();
    let mut tampered = bytes.clone();
    // m_cost = 8 KiB instead of 8192 KiB would make brute force cheap.
    tampered[OFF_M_COST..OFF_M_COST + 4].copy_from_slice(&8u32.to_le_bytes());
    assert!(unlock(&tampered, "pw").is_err());
}

#[test]
fn reseal_keeps_dek_and_rotates_body_nonce() {
    let (bytes, opened) = create(sample_vault(), "pw", fast_kdf()).unwrap();
    let again = reseal(&opened.vault, &opened.dek, &opened.header).unwrap();
    let head_a = Header::from_bytes(&bytes[..HEADER_LEN]).unwrap();
    let head_b = Header::from_bytes(&again[..HEADER_LEN]).unwrap();
    assert_ne!(head_a.body_nonce, head_b.body_nonce);
    assert_eq!(head_a.wrapped_dek, head_b.wrapped_dek);
    assert_eq!(head_a.salt, head_b.salt);
    // The re-sealed file still opens with the same password.
    assert!(unlock(&again, "pw").is_ok());
}

#[test]
fn truncated_file_is_rejected() {
    let (bytes, _) = create(sample_vault(), "pw", fast_kdf()).unwrap();
    assert!(unlock(&bytes[..10], "pw").is_err());
    assert!(unlock(&bytes[..HEADER_LEN], "pw").is_err());
}

#[test]
fn change_password_switches_the_password_and_keeps_data_and_dek() {
    let (_, opened) = create(sample_vault(), "old", fast_kdf()).unwrap();
    let bytes = change_password(&opened, "new", fast_kdf()).unwrap();

    assert!(unlock(&bytes, "old").is_err());
    let reopened = unlock(&bytes, "new").unwrap();
    assert_eq!(reopened.vault.visible().count(), 1);
    // Same DEK: already synced ops and other devices stay compatible.
    assert_eq!(reopened.dek.bytes(), opened.dek.bytes());
}

#[test]
fn change_password_uses_fresh_salt_and_key_nonce() {
    let (_, opened) = create(sample_vault(), "old", fast_kdf()).unwrap();
    let bytes = change_password(&opened, "new", fast_kdf()).unwrap();
    let header = Header::from_bytes(&bytes).unwrap();
    assert_ne!(header.salt, opened.header.salt);
    assert_ne!(header.key_nonce, opened.header.key_nonce);
    assert_ne!(header.wrapped_dek, opened.header.wrapped_dek);
}

#[test]
fn change_password_can_upgrade_kdf_params() {
    let (_, opened) = create(sample_vault(), "old", fast_kdf()).unwrap();
    let stronger = KdfParams {
        m_cost_kib: 16 * 1024,
        t_cost: 2,
        p_cost: 1,
    };
    let bytes = change_password(&opened, "new", stronger).unwrap();
    assert_eq!(unlock(&bytes, "new").unwrap().header.kdf, stronger);
}

#[test]
fn change_password_rejects_invalid_kdf_params() {
    let (_, opened) = create(sample_vault(), "old", fast_kdf()).unwrap();
    let bad = KdfParams {
        m_cost_kib: 1,
        t_cost: 0,
        p_cost: 0,
    };
    assert!(change_password(&opened, "new", bad).is_err());
}

#[test]
fn rotate_key_replaces_the_dek_and_bumps_the_epoch() {
    let (old_bytes, mut opened) = create(sample_vault(), "old", fast_kdf()).unwrap();
    let old_dek = opened.dek.clone();
    assert_eq!(opened.vault.epoch, 0);

    let bytes = rotate_key(&mut opened, "new", fast_kdf()).unwrap();

    assert_ne!(opened.dek.bytes(), old_dek.bytes());
    assert_eq!(opened.vault.epoch, 1);
    let reopened = unlock(&bytes, "new").unwrap();
    assert_eq!(reopened.dek.bytes(), opened.dek.bytes());
    assert_eq!(reopened.vault.epoch, 1);
    assert_eq!(reopened.vault.visible().count(), 1);
    // The old file is untouched and still opens with its own password.
    assert!(unlock(&old_bytes, "old").is_ok());
}

#[test]
fn rotated_vault_does_not_open_with_the_old_password() {
    let (_, mut opened) = create(sample_vault(), "old", fast_kdf()).unwrap();
    let bytes = rotate_key(&mut opened, "new", fast_kdf()).unwrap();
    assert!(unlock(&bytes, "old").is_err());
}

#[test]
fn old_dek_cannot_open_the_rotated_body() {
    let (_, mut opened) = create(sample_vault(), "old", fast_kdf()).unwrap();
    let old_dek = opened.dek.clone();
    let bytes = rotate_key(&mut opened, "new", fast_kdf()).unwrap();

    // A revoked device holds the old DEK. Even with it, the new file's body is
    // sealed under a different key.
    let (head, body) = bytes.split_at(HEADER_LEN);
    let header = Header::from_bytes(head).unwrap();
    let old_body_key = old_dek.derive(CTX_ENTRIES);
    assert!(crypto::open(&old_body_key, &header.body_nonce, head, body).is_err());
}

#[test]
fn failed_rotation_leaves_the_opened_vault_unchanged() {
    let (_, mut opened) = create(sample_vault(), "old", fast_kdf()).unwrap();
    let dek = opened.dek.clone();
    let bad = KdfParams {
        m_cost_kib: 1,
        t_cost: 0,
        p_cost: 0,
    };
    assert!(rotate_key(&mut opened, "new", bad).is_err());
    assert_eq!(opened.dek.bytes(), dek.bytes());
    assert_eq!(opened.vault.epoch, 0);
}

/// Cheap deterministic stand-in for a fuzzer, so the property "arbitrary
/// bytes never panic the parser" is checked on every `cargo test`.
#[test]
fn header_parser_never_panics_on_arbitrary_bytes() {
    let (bytes, _) = create(sample_vault(), "pw", fast_kdf()).unwrap();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2000 {
        let mut input = bytes[..HEADER_LEN + 8].to_vec();
        for _ in 0..=(next() % 4) {
            let i = (next() as usize) % input.len();
            input[i] = next() as u8;
        }
        input.truncate((next() as usize) % (input.len() + 1));
        let _ = Header::from_bytes(&input);
    }
    // Fully random buffers of assorted lengths.
    for len in [0, 1, 3, 4, 63, 64, 135, 136, 137, 512] {
        let junk: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let _ = Header::from_bytes(&junk);
        assert!(unlock(&junk, "pw").is_err());
    }
}
