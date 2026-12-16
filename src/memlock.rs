//! Secret bytes that the OS is asked never to swap out.
//!
//! [`LockedBytes`] keeps its contents in a heap allocation (so the address is
//! stable, unlike a value that moves around the stack) and `mlock`s the page(s)
//! under it for as long as it lives. On drop the bytes are zeroized first and
//! the pages released afterwards.
//!
//! Locking is **best effort**. `RLIMIT_MEMLOCK` can be small and some systems
//! refuse outright; the secret still works, it just is not pinned. Callers can
//! ask [`stats`] whether any attempt failed and tell the user.
//!
//! Two things make this subtle and are handled here:
//! - several secrets can share one page, and `munlock` works on whole pages
//!   without counting. A global registry counts holders per page and only
//!   unlocks a page when the last holder is gone;
//! - a secret may straddle a page boundary, so every page it touches is locked.
//!
//! Only the data key and the keys derived from it are held this way. Entry
//! passwords live in ordinary heap memory (they are zeroized on drop, but may be
//! swapped out while the vault is unlocked).

use std::collections::BTreeMap;
use std::sync::Mutex;

use zeroize::Zeroize;

/// Counts holders per page and owns the page locks.
struct PageLocks<G> {
    pages: BTreeMap<usize, (usize, G)>,
    failures: usize,
}

impl<G> PageLocks<G> {
    const fn new() -> Self {
        Self {
            pages: BTreeMap::new(),
            failures: 0,
        }
    }

    /// Register a holder of `page`, locking it if nobody else did. Returns
    /// whether this holder is now covered by a lock.
    fn acquire(&mut self, page: usize, lock: impl FnOnce() -> Option<G>) -> bool {
        if let Some((holders, _)) = self.pages.get_mut(&page) {
            *holders += 1;
            return true;
        }
        match lock() {
            Some(guard) => {
                self.pages.insert(page, (1, guard));
                true
            }
            None => {
                self.failures += 1;
                false
            }
        }
    }

    /// Drop one holder; the page lock goes away with the last one.
    fn release(&mut self, page: usize) {
        if let Some((holders, _)) = self.pages.get_mut(&page) {
            *holders -= 1;
            if *holders == 0 {
                self.pages.remove(&page);
            }
        }
    }
}

static LOCKS: Mutex<PageLocks<region::LockGuard>> = Mutex::new(PageLocks::new());

fn registry() -> std::sync::MutexGuard<'static, PageLocks<region::LockGuard>> {
    // A panic elsewhere must not stop secrets from being released.
    LOCKS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Snapshot of the process-wide locking state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockStats {
    /// Pages currently held locked.
    pub pages: usize,
    /// Lock attempts the OS refused since the process started.
    pub failures: usize,
}

pub fn stats() -> LockStats {
    let locks = registry();
    LockStats {
        pages: locks.pages.len(),
        failures: locks.failures,
    }
}

/// Start addresses of every page that `len` bytes at `start` touch.
/// `page_size` must be a power of two.
fn page_span(start: usize, len: usize, page_size: usize) -> Vec<usize> {
    let mask = !(page_size - 1);
    let first = start & mask;
    let last = (start + len.max(1) - 1) & mask;
    (first..=last).step_by(page_size).collect()
}

/// `N` secret bytes in locked, zeroized-on-drop memory.
pub struct LockedBytes<const N: usize> {
    data: Box<[u8; N]>,
    /// Pages this value holds; only these are released on drop.
    held: Vec<usize>,
    covered: bool,
}

impl<const N: usize> LockedBytes<N> {
    pub fn new(src: &[u8; N]) -> Self {
        // Allocate first, then copy: no second copy of the secret on the stack.
        let mut data = Box::new([0u8; N]);
        data.copy_from_slice(src);

        let page_size = region::page::size();
        let mut held = Vec::new();
        let mut covered = true;
        let mut locks = registry();
        for page in page_span(data.as_ptr() as usize, N, page_size) {
            let locked = locks.acquire(page, || region::lock(page as *const u8, page_size).ok());
            if locked {
                held.push(page);
            } else {
                covered = false;
            }
        }
        drop(locks);
        Self {
            data,
            held,
            covered,
        }
    }

    pub fn as_array(&self) -> &[u8; N] {
        &self.data
    }

    /// Whether every page holding the bytes is locked in RAM.
    pub fn is_locked(&self) -> bool {
        self.covered
    }
}

impl<const N: usize> Clone for LockedBytes<N> {
    fn clone(&self) -> Self {
        Self::new(&self.data)
    }
}

impl<const N: usize> Drop for LockedBytes<N> {
    fn drop(&mut self) {
        // Wipe while the pages are still locked, then let go of them.
        self.data.as_mut().zeroize();
        let mut locks = registry();
        for page in self.held.drain(..) {
            locks.release(page);
        }
    }
}

#[cfg(test)]
#[path = "tests/memlock.rs"]
mod tests;
