//! Locked memory for the keys the app holds while it is open.
//!
//! The session's vault key and every key in the app keyring (`crate::appkey`)
//! live here between uses, in one region reserved at start, before any vault
//! is opened ([`reserve`]). The region is locked in RAM, so it never reaches
//! swap, and sealed between uses, so a stray read in this process faults
//! instead of finding a key (Windows can only make it read-only).
//!
//! The lock is taken once, at start. An unlock only writes into a slot of
//! memory that is already locked, so it has no case where the system refuses
//! the lock: a refusal at start leaves the app as it was before this module,
//! with its keys on the heap, and says so in the log once.
//!
//! The session and the keyring hold the same workspace's key at once. Equal
//! material is held in one slot, counted by its holders, so there is one copy
//! of a key in the region however many hold it, and none outside it at rest.
//! A holder that needs the key takes a scrubbed copy for the one operation
//! ([`HeldKey::material`]): a derived subkey and SQLCipher's own buffers are
//! as short-lived as before.
//!
//! What it does not stop is set out in the threat model
//! (`docs/threat-model.md`, "In memory"): a process running as root
//! or an administrator, the kernel, and hibernation, whose image holds locked
//! memory too.

use std::sync::Arc;

use zeroize::Zeroizing;

#[cfg(desktop)]
use crate::error::Error;
use crate::error::Result;

/// The longest key material a slot holds: the 88-byte legacy secret, the
/// longest kind there is, with room to spare.
#[cfg(desktop)]
const SLOT_LEN: usize = 128;
/// How many distinct keys the region holds: one per open workspace, with the
/// session's sharing its workspace's slot.
#[cfg(desktop)]
const SLOTS: usize = 64;
/// The whole region: 8 KiB, two pages on x86 and half a page on Apple
/// silicon, inside every default locked-memory limit.
#[cfg(desktop)]
const REGION_LEN: usize = SLOT_LEN * SLOTS;

/// Raise this process's locked-memory limit as far as it may, then reserve
/// and lock the region. Called once, at start, before anything holds a key.
/// A region the system refuses is logged, and the keys go on the heap as
/// they did before.
pub fn reserve() {
    #[cfg(desktop)]
    desktop::reserve();
}

/// One key held by the app: in a slot of the locked region, or on the heap
/// when the app has no region (a phone, or a system that refused it).
/// Cloning it is another holder of the same copy, not a copy.
#[derive(Clone)]
pub struct HeldKey(Inner);

#[derive(Clone)]
enum Inner {
    #[cfg(desktop)]
    Locked(Arc<desktop::Slot>),
    Heap(Arc<Zeroizing<Vec<u8>>>),
}

impl HeldKey {
    /// Hold `material`: in the slot that already holds it if there is one, in
    /// a free slot if not, and on the heap if the app has no region or the
    /// region is full.
    pub fn new(material: &[u8]) -> Self {
        #[cfg(desktop)]
        if let Some(slot) = desktop::hold(material) {
            return Self(Inner::Locked(slot));
        }
        Self(Inner::Heap(Arc::new(Zeroizing::new(material.to_vec()))))
    }

    /// A scrubbed copy of the key, for the one operation that needs it.
    /// Fails only if the system will not unseal the region's own page.
    pub fn material(&self) -> Result<Zeroizing<Vec<u8>>> {
        match &self.0 {
            #[cfg(desktop)]
            Inner::Locked(slot) => slot.material(),
            Inner::Heap(material) => Ok(material.as_ref().clone()),
        }
    }

    /// Whether this is held in the locked region rather than on the heap.
    #[cfg(all(test, desktop))]
    pub fn is_locked(&self) -> bool {
        match &self.0 {
            Inner::Locked(_) => true,
            Inner::Heap(_) => false,
        }
    }

    /// Whether `self` and `other` are one copy of the key.
    #[cfg(all(test, desktop))]
    pub fn shares(&self, other: &HeldKey) -> bool {
        match (&self.0, &other.0) {
            (Inner::Locked(a), Inner::Locked(b)) => Arc::ptr_eq(a, b),
            (Inner::Heap(a), Inner::Heap(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// Whether [`reserve`] got its region.
#[cfg(all(test, desktop))]
pub fn is_reserved() -> bool {
    desktop::is_reserved()
}

#[cfg(desktop)]
fn unsealable(error: impl std::fmt::Display) -> Error {
    log::error!("the locked key region could not be unsealed: {error}");
    Error::Other("the key memory could not be read".into())
}

#[cfg(desktop)]
mod desktop {
    use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

    use memsafe::error::MemoryError;
    use memsafe::Secret;
    use subtle::ConstantTimeEq;
    use zeroize::{Zeroize, Zeroizing};

    use super::{unsealable, REGION_LEN, SLOTS, SLOT_LEN};
    use crate::error::Result;

    static REGION: OnceLock<Mutex<Region>> = OnceLock::new();

    pub(super) fn reserve() {
        if let Err(error) = raise_limit() {
            log::warn!("the locked-memory limit stays as it was: {error}");
        }
        match Region::new() {
            Ok(region) => {
                let _ = REGION.set(Mutex::new(region));
            }
            Err(error) => log::warn!("keys stay on the heap, open to swap: {error}"),
        }
    }

    #[cfg(test)]
    pub(super) fn is_reserved() -> bool {
        REGION.get().is_some()
    }

    pub(super) fn hold(material: &[u8]) -> Option<Arc<Slot>> {
        hold_in(REGION.get()?, material)
    }

    /// The region itself, and which slots hold what.
    pub(super) struct Region {
        page: Secret<REGION_LEN>,
        // Each slot's holders and the length of what it holds. Held weakly,
        // so the last holder to go frees it.
        holders: [Option<(Weak<Slot>, usize)>; SLOTS],
    }

    impl Region {
        pub(super) fn new() -> std::result::Result<Self, MemoryError> {
            Ok(Self {
                page: Secret::new_with(|_| {})?,
                holders: std::array::from_fn(|_| None),
            })
        }
    }

    /// One slot, freed and wiped when its last holder lets it go.
    pub(super) struct Slot {
        region: &'static Mutex<Region>,
        index: usize,
        len: usize,
    }

    impl Slot {
        pub(super) fn material(&self) -> Result<Zeroizing<Vec<u8>>> {
            let mut region = lock(self.region);
            let page = region.page.read().map_err(unsealable)?;
            Ok(Zeroizing::new(slot(&page, self.index)[..self.len].to_vec()))
        }
    }

    impl Drop for Slot {
        fn drop(&mut self) {
            let mut region = lock(self.region);
            match region.page.write() {
                Ok(mut page) => slot_mut(&mut page, self.index).zeroize(),
                // The bytes stay in locked memory, sealed, until the slot is
                // used again or the app exits.
                Err(error) => log::warn!("a freed key slot was not wiped: {error}"),
            }
            region.holders[self.index] = None;
        }
    }

    /// The slot already holding `material`, or a free one written with it.
    /// `None` if it does not fit, the region is full, or the page will not
    /// unseal: the caller holds it on the heap instead.
    pub(super) fn hold_in(region: &'static Mutex<Region>, material: &[u8]) -> Option<Arc<Slot>> {
        if material.len() > SLOT_LEN {
            log::warn!("a key too long for a locked slot is held on the heap");
            return None;
        }
        let mut guard = lock(region);
        let Region { page, holders } = &mut *guard;
        let mut page = match page.write() {
            Ok(page) => page,
            Err(error) => {
                log::warn!("a key is held on the heap, the region would not unseal: {error}");
                return None;
            }
        };
        let mut free = None;
        for (index, holder) in holders.iter().enumerate() {
            let Some((holder, len)) = holder else {
                free.get_or_insert(index);
                continue;
            };
            let held = &slot(&page, index)[..*len];
            // Only a match is upgraded, and it is returned, never dropped
            // here: dropping a last holder runs `Slot::drop`, which waits on
            // this lock. A slot whose last holder is mid-drop fails to upgrade
            // and is neither shared nor reused.
            if bool::from(held.ct_eq(material)) {
                if let Some(existing) = holder.upgrade() {
                    return Some(existing);
                }
            }
        }
        let Some(index) = free else {
            log::warn!("the locked key region is full; a key is held on the heap");
            return None;
        };
        slot_mut(&mut page, index)[..material.len()].copy_from_slice(material);
        let held = Arc::new(Slot {
            region,
            index,
            len: material.len(),
        });
        holders[index] = Some((Arc::downgrade(&held), material.len()));
        Some(held)
    }

    fn lock(region: &Mutex<Region>) -> std::sync::MutexGuard<'_, Region> {
        // Nothing in the region is left half-written by a panic: a slot is
        // filled before it is handed out, and wiped before it is freed.
        region.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn slot(page: &[u8; REGION_LEN], index: usize) -> &[u8] {
        &page[index * SLOT_LEN..][..SLOT_LEN]
    }

    fn slot_mut(page: &mut [u8; REGION_LEN], index: usize) -> &mut [u8] {
        &mut page[index * SLOT_LEN..][..SLOT_LEN]
    }

    /// The soft limit on locked memory up to the hard one, which an
    /// unprivileged process may always do. Linux defaults it to 8 MiB on
    /// current kernels and 64 KiB on older ones.
    #[cfg(unix)]
    fn raise_limit() -> std::io::Result<()> {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // Safety: `limit` is a valid `rlimit` for the call to fill.
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if limit.rlim_cur == limit.rlim_max {
            return Ok(());
        }
        limit.rlim_cur = limit.rlim_max;
        // Safety: `limit` is a valid `rlimit`, read and not kept by the call.
        if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// The working set's minimum and maximum, each raised by the region and
    /// a page of its bookkeeping: `VirtualLock` holds a process to its
    /// minimum working set, which by default leaves room for a few pages.
    #[cfg(windows)]
    fn raise_limit() -> std::io::Result<()> {
        use windows::Win32::System::Threading::{
            GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
        };

        const MORE: usize = REGION_LEN + 4096;
        let (mut min, mut max) = (0, 0);
        // Safety: the pseudo-handle is valid for the life of the process, and
        // `min` and `max` are valid for the call to fill.
        unsafe {
            let process = GetCurrentProcess();
            GetProcessWorkingSetSize(process, &mut min, &mut max)?;
            SetProcessWorkingSetSize(process, min + MORE, max + MORE)?;
        }
        Ok(())
    }

    /// A region of its own for one test, or `None` where the system will not
    /// lock one (an `RLIMIT_MEMLOCK` of zero, say).
    #[cfg(test)]
    pub(super) fn region_for_test() -> Option<&'static Mutex<Region>> {
        let region = Region::new().ok()?;
        Some(Box::leak(Box::new(Mutex::new(region))))
    }

    #[cfg(test)]
    pub(super) fn raw_slot(region: &Mutex<Region>, index: usize) -> Vec<u8> {
        let mut region = lock(region);
        let page = region.page.read().unwrap();
        slot(&page, index).to_vec()
    }

    #[cfg(test)]
    pub(super) fn occupied(region: &Mutex<Region>) -> usize {
        lock(region).holders.iter().flatten().count()
    }
}

#[cfg(all(test, desktop))]
mod tests {
    use super::desktop::{hold_in, occupied, raw_slot, region_for_test};
    use super::*;

    // The tests that need locked memory run where the system grants it. Where
    // it does not, the app holds its keys on the heap, which the last test
    // covers, so these have nothing to check and say so.
    fn region() -> Option<&'static std::sync::Mutex<desktop::Region>> {
        let region = region_for_test();
        if region.is_none() {
            eprintln!("skipped: this system will not lock memory");
        }
        region
    }

    fn held(region: &'static std::sync::Mutex<desktop::Region>, material: &[u8]) -> HeldKey {
        HeldKey(Inner::Locked(hold_in(region, material).expect("a slot")))
    }

    #[test]
    fn a_held_key_reads_back_as_it_was_written() {
        let Some(region) = region() else {
            return;
        };
        let key = held(region, &[7; 32]);
        assert!(key.is_locked());
        assert_eq!(&**key.material().unwrap(), &[7; 32]);
    }

    #[test]
    fn the_same_key_held_twice_is_one_slot() {
        let Some(region) = region() else {
            return;
        };
        let session = held(region, &[1; 32]);
        let keyring = held(region, &[1; 32]);
        assert!(session.shares(&keyring));
        assert_eq!(occupied(region), 1);
        let other = held(region, &[2; 32]);
        assert!(!other.shares(&session));
        assert_eq!(occupied(region), 2);
    }

    #[test]
    fn a_slot_is_wiped_and_freed_with_its_last_holder() {
        let Some(region) = region() else {
            return;
        };
        let first = held(region, &[3; 32]);
        let second = first.clone();
        drop(first);
        assert_eq!(occupied(region), 1, "one holder is left");
        drop(second);
        assert_eq!(occupied(region), 0);
        assert!(raw_slot(region, 0).iter().all(|&byte| byte == 0));
        // The freed slot is the one handed out next, holding only the new key.
        let next = held(region, &[4; 8]);
        assert_eq!(&**next.material().unwrap(), &[4; 8]);
        assert_eq!(&raw_slot(region, 0)[8..], &[0; SLOT_LEN - 8]);
    }

    #[test]
    fn a_full_region_or_a_long_key_is_left_to_the_heap() {
        let Some(region) = region() else {
            return;
        };
        let held: Vec<_> = (0..SLOTS)
            .map(|i| hold_in(region, &(i as u64).to_le_bytes()).expect("a slot"))
            .collect();
        assert!(hold_in(region, b"one more").is_none());
        drop(held);
        assert!(hold_in(region, &[0; SLOT_LEN + 1]).is_none());
        assert!(hold_in(region, &[0; SLOT_LEN]).is_some());
    }

    #[test]
    fn a_key_on_the_heap_reads_back_and_is_shared_by_its_clones() {
        // What a key is held as with no region: the app as it was before.
        let key = HeldKey(Inner::Heap(Arc::new(Zeroizing::new(vec![5; 32]))));
        assert!(key.shares(&key.clone()));
        assert!(!key.is_locked());
        assert_eq!(&**key.material().unwrap(), &[5; 32]);
    }
}
