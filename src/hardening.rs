//! Process-level hardening: keep secrets out of core dumps and away from
//! other processes' debuggers.
//!
//! Everything here is best effort: a failure is reported to the caller but is
//! never fatal, because a locked-down environment must still be able to run.

/// What [`harden_process`] managed to do.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Hardening {
    /// `RLIMIT_CORE` is now 0, so a crash cannot write the heap to disk.
    pub core_dumps_disabled: bool,
    /// Linux only: `PR_SET_DUMPABLE=0`, which also blocks `ptrace` attach by
    /// other processes of the same user and `/proc/<pid>/mem` reads.
    pub non_dumpable: bool,
}

/// Disable core dumps and ptrace attachment for this process.
///
/// Call it once at startup, before any secret is loaded.
pub fn harden_process() -> Hardening {
    Hardening {
        core_dumps_disabled: disable_core_dumps(),
        non_dumpable: set_non_dumpable(),
    }
}

fn disable_core_dumps() -> bool {
    rlimit::setrlimit(rlimit::Resource::CORE, 0, 0).is_ok()
}

#[cfg(target_os = "linux")]
fn set_non_dumpable() -> bool {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable).is_ok()
}

#[cfg(not(target_os = "linux"))]
fn set_non_dumpable() -> bool {
    false
}

#[cfg(test)]
#[path = "tests/hardening.rs"]
mod tests;
