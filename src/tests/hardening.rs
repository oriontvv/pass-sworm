use super::*;

#[test]
fn core_dumps_are_disabled() {
    let result = harden_process();
    assert!(result.core_dumps_disabled);
    let (soft, hard) = rlimit::getrlimit(rlimit::Resource::CORE).unwrap();
    assert_eq!((soft, hard), (0, 0));
}

#[test]
fn hardening_is_idempotent() {
    assert_eq!(harden_process(), harden_process());
}
