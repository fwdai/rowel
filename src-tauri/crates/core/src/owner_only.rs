//! Create a file that only its owner can read, on every platform the app
//! writes plaintext secrets on.
//!
//! The restriction is part of the *creation*, never applied afterwards: a file
//! that exists for even a moment under the folder's own permissions can be
//! opened in that moment, and a handle opened then keeps its access whatever
//! the permissions become. Unix has a mode for this (`0600`). Windows has no
//! chmod analog; the equivalent is a *protected* DACL — one that does not
//! inherit from the folder — granting the current user and SYSTEM (which
//! backup, indexing and antivirus services run as) and nobody else, handed to
//! `CreateFile` in the security attributes so the file is born with it.
//!
//! A file someone else made, or that was made before, is narrowed to the same
//! DACL afterwards (`restrict`, Windows): the database an older build left
//! under the folder's permissions, and the `-wal` and `-shm` SQLite creates
//! beside it with no security attributes of its own.
//!
//! The same descriptor is what the broker creates its named pipe under
//! ([`current_user_sddl`]), and a client of that pipe checks the owner it
//! names before it sends anything ([`owned_by_current_user`]).

use std::fs::File;
use std::io;
use std::path::Path;

/// Create `path`, which must not exist yet, for writing — readable by its
/// owner alone from the first instant.
#[cfg(unix)]
pub fn create_new(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Create `path`, which must not exist yet, for writing — readable by its
/// owner alone from the first instant.
///
/// Straight to `CreateFileW`: `std::fs::OpenOptions` has no stable way to pass
/// security attributes, and they have to go in at creation. Exclusive share
/// mode as well, so nothing else can open the file while it is being written —
/// belt and braces over the DACL, which already says the same thing. The
/// handle is handed to `File`, which closes it.
#[cfg(windows)]
pub fn create_new(path: &Path) -> io::Result<File> {
    use std::os::windows::io::FromRawHandle;
    use windows::core::{BOOL, HSTRING};
    use windows::Win32::Foundation::GENERIC_WRITE;
    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE,
    };

    let descriptor = Descriptor::from_sddl(&current_user_sddl()?)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: BOOL(0),
    };
    let name = HSTRING::from(path.as_os_str());
    let handle = unsafe {
        CreateFileW(
            &name,
            GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            Some(&attributes),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(win)?;
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

/// Narrow the file at `path`, made before, to the DACL [`create_new`]
/// creates one under: protected, the current user and SYSTEM. Its owner is
/// left as it is. A handle opened before keeps the access it was opened
/// with.
#[cfg(windows)]
pub fn restrict(path: &Path) -> io::Result<()> {
    use windows::core::HSTRING;
    use windows::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    let descriptor = Descriptor::from_sddl(&current_user_sddl()?)?;
    let name = HSTRING::from(path.as_os_str());
    // Safety: `name` and the DACL, which lives in `descriptor`, outlive the
    // call.
    unsafe {
        SetNamedSecurityInfoW(
            &name,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(descriptor.dacl()?),
            None,
        )
    }
    .ok()
    .map_err(win)
}

// The SDDL for "owned by this user; this user and SYSTEM, full access, nothing
// inherited". `P` marks the DACL protected, which is what stops the folder's
// inheritable entries from being merged into the new object's DACL at
// creation. The owner is named rather than left to the token's default, which
// in an elevated process is the Administrators group, so the object is the
// user's whichever way the process was started.
#[cfg(windows)]
fn owner_only_sddl(user_sid: &str) -> String {
    format!("O:{user_sid}D:P(A;;FA;;;{user_sid})(A;;FA;;;SY)")
}

/// The owner-only descriptor for the current user, as SDDL: what
/// [`create_new`] creates a file under, for an object of another kind (the
/// broker's named pipe).
#[cfg(windows)]
pub fn current_user_sddl() -> io::Result<String> {
    Ok(owner_only_sddl(&current_user_sid()?))
}

/// Whether the object `handle` is open on is owned by the current user, as
/// one created under [`current_user_sddl`] is. Windows lets a process name
/// as an object's owner only its own user or a group its token may assign,
/// so an object another user created does not pass. `handle` needs
/// `READ_CONTROL`, which `GENERIC_READ` carries; anything that stops the owner
/// being read is an error, never a pass.
#[cfg(windows)]
pub fn owned_by_current_user(handle: std::os::windows::io::BorrowedHandle<'_>) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};

    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        GetSecurityInfo(
            HANDLE(handle.as_raw_handle()),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    }
    .ok()
    .map_err(win)?;
    // `owner` points into `descriptor`, so it is read before that is freed.
    let owner = unsafe { sid_string(owner) };
    unsafe {
        LocalFree(Some(HLOCAL(descriptor.0)));
    }
    Ok(owner? == current_user_sid()?)
}

// A Win32 failure as the `io::Error` std would have produced for it, so callers
// can match on `kind()` — `create_temp_sibling` retries on `AlreadyExists`,
// which is `ERROR_FILE_EXISTS` under CREATE_NEW. Such errors arrive as
// `HRESULT_FROM_WIN32` (facility 7, code in the low 16 bits); anything else is
// passed on as text.
#[cfg(windows)]
pub(crate) fn win(e: windows::core::Error) -> io::Error {
    let hresult = e.code().0 as u32;
    if hresult & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((hresult & 0xFFFF) as i32)
    } else {
        io::Error::other(e.to_string())
    }
}

/// A self-relative security descriptor built from SDDL, freed with the
/// `LocalFree` its builder requires.
#[cfg(windows)]
pub(crate) struct Descriptor(windows::Win32::Security::PSECURITY_DESCRIPTOR);

#[cfg(windows)]
impl Descriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        use windows::core::HSTRING;
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::PSECURITY_DESCRIPTOR;

        let sddl = HSTRING::from(sddl);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // Safety: `sddl` outlives the call, and `descriptor` is a local the
        // call fills with an allocation `Drop` frees.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl,
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .map_err(win)?;
        Ok(Self(descriptor))
    }

    fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0 .0
    }

    /// The DACL inside, valid while the descriptor is. A descriptor without
    /// one is an error, never a null DACL: handed to an object, null means
    /// everyone may do anything.
    pub(crate) fn dacl(&self) -> io::Result<*const windows::Win32::Security::ACL> {
        use windows::core::BOOL;
        use windows::Win32::Security::{GetSecurityDescriptorDacl, ACL};

        let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // Safety: `self.0` is a valid descriptor, and the out-pointers are
        // to locals that live through the call.
        unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) }
            .map_err(win)?;
        if !present.as_bool() || dacl.is_null() {
            return Err(io::Error::other("the security descriptor has no DACL"));
        }
        Ok(dacl.cast_const())
    }
}

#[cfg(windows)]
impl Drop for Descriptor {
    fn drop(&mut self) {
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        unsafe {
            LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

// The current user's SID, as the text SDDL wants.
#[cfg(windows)]
pub(crate) fn current_user_sid() -> io::Result<String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(win)?;
        // Sized probe first: it fails with ERROR_INSUFFICIENT_BUFFER and reports
        // the length the real call needs.
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        // `u64` cells, not bytes: TOKEN_USER holds a pointer and has to be read
        // through a pointer-aligned allocation.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let read = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            len,
            &mut len,
        );
        let _ = CloseHandle(token);
        read.map_err(win)?;
        let user = buf.as_ptr().cast::<TOKEN_USER>();
        sid_string((*user).User.Sid)
    }
}

// `sid` as text, as SDDL writes it: one SID, one string, so two SIDs are the
// same exactly when their strings are.
//
// Safety: `sid` points to a valid SID for the length of the call.
#[cfg(windows)]
unsafe fn sid_string(sid: windows::Win32::Security::PSID) -> io::Result<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut text = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &mut text) }.map_err(win)?;
    let string = unsafe { text.to_string() }.map_err(|e| io::Error::other(e.to_string()));
    unsafe {
        LocalFree(Some(HLOCAL(text.0.cast())));
    }
    string
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_file_is_born_owner_readable_only() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret");

        let mut created = create_new(&file).unwrap();
        // Before a byte is written, the mode is already in force.
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        created.write_all(b"s").unwrap();
        drop(created);

        assert_eq!(std::fs::read(&file).unwrap(), b"s");
        // Never over an existing file: the caller picks a fresh sibling name.
        assert_eq!(
            create_new(&file).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::os::windows::io::AsHandle;

    #[test]
    fn the_descriptor_is_owned_by_the_user_and_opens_to_the_user_and_system_alone() {
        assert_eq!(
            owner_only_sddl("S-1-5-21-1-2-3-1001"),
            "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;SY)"
        );
    }

    // The user's whether or not the process is elevated: an elevated token's
    // default owner is the Administrators group, which the descriptor
    // overrides.
    #[test]
    fn a_file_created_owner_only_is_the_current_users() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        drop(create_new(&path).unwrap());
        let file = File::open(&path).unwrap();
        assert!(owned_by_current_user(file.as_handle()).unwrap());
    }

    // Installed by the system, owned by TrustedInstaller: another owner fails
    // the check rather than erroring.
    #[test]
    fn a_system_file_is_not_the_current_users() {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot is set on Windows");
        let path = Path::new(&root).join("System32").join("kernel32.dll");
        let file = File::open(path).unwrap();
        assert!(!owned_by_current_user(file.as_handle()).unwrap());
    }

    // Born and narrowed alike: the folder's inherited entries are gone and
    // the user can still read and write it.
    #[test]
    fn a_file_made_before_is_narrowed_to_the_user_and_system() {
        let dir = tempfile::tempdir().unwrap();
        let born = dir.path().join("born");
        drop(create_new(&born).unwrap());
        dacl::assert_owner_only(&born);

        let made = dir.path().join("made");
        std::fs::write(&made, b"s").unwrap();
        restrict(&made).unwrap();
        dacl::assert_owner_only(&made);
        std::fs::write(&made, b"t").unwrap();
        assert_eq!(std::fs::read(&made).unwrap(), b"t");
    }
}

/// DACLs read back as SDDL, for the tests that check what was set.
#[cfg(all(test, windows))]
pub(crate) mod dacl {
    use super::*;
    use windows::core::{HSTRING, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
    };
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

    /// That the file at `path` has the owner-only DACL: protected, so
    /// nothing is inherited from the folder, and the user and SYSTEM alone.
    pub fn assert_owner_only(path: &Path) {
        let name = HSTRING::from(path.as_os_str());
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // Safety: `name` outlives the call, and `descriptor` is a local the
        // call fills with an allocation freed below.
        unsafe {
            GetNamedSecurityInfoW(
                &name,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                &mut descriptor,
            )
        }
        .ok()
        .unwrap();
        let set = render_and_free(descriptor);
        let expected = parsed(&current_user_sddl().unwrap());
        // `D:P`, or `D:PAI` where the system marks the DACL auto-inherited.
        assert!(set.starts_with("D:P"), "{}: {set}", path.display());
        assert_eq!(aces(&set), aces(&expected), "{}", path.display());
    }

    /// The DACL of the kernel object `handle` is open on.
    pub fn of_handle(handle: HANDLE) -> String {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // Safety: `handle` is open with READ_CONTROL, and `descriptor` is a
        // local the call fills with an allocation freed below.
        unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(&mut descriptor),
            )
        }
        .ok()
        .unwrap();
        render_and_free(descriptor)
    }

    /// The DACL `sddl` describes, written back the way [`of_handle`] writes
    /// one, so the two compare whatever spelling the system prefers.
    pub fn parsed(sddl: &str) -> String {
        render(Descriptor::from_sddl(sddl).unwrap().0)
    }

    /// The entries alone, without the `D:` and the flags before them.
    pub fn aces(sddl: &str) -> &str {
        &sddl[sddl.find('(').unwrap_or(sddl.len())..]
    }

    fn render_and_free(descriptor: PSECURITY_DESCRIPTOR) -> String {
        let text = render(descriptor);
        // Safety: the system allocated `descriptor` for the caller to free,
        // and it is not used again.
        unsafe {
            LocalFree(Some(HLOCAL(descriptor.0)));
        }
        text
    }

    fn render(descriptor: PSECURITY_DESCRIPTOR) -> String {
        let mut text = PWSTR::null();
        // Safety: `descriptor` is valid, and `text` is a local the call
        // fills with an allocation freed below, after it is copied out.
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                None,
            )
        }
        .unwrap();
        let string = unsafe { text.to_string() }.unwrap();
        unsafe {
            LocalFree(Some(HLOCAL(text.0.cast())));
        }
        string
    }
}
