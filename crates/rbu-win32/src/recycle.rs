//! Deletion that acts on the object it checked, never on a path alone.
//!
//! A path is resolved again at every use, so between RBU's safety checks and
//! the removal itself anything along it can be replaced: a parent directory
//! swapped for a junction sends the delete somewhere else entirely. Every
//! removal here goes through handles instead:
//!
//! * the target and each of its ancestors are opened in turn, from the volume
//!   root down, without `FILE_SHARE_DELETE` and with
//!   `FILE_FLAG_OPEN_REPARSE_POINT`. While those handles live no ancestor can
//!   be renamed, deleted or replaced, and each one is checked on its handle to
//!   be no reparse point and a direct child of the handle opened before it.
//! * the Recycle Bin moves the checked object *by handle*, relative to a
//!   pinned Recycle Bin folder, and writes the bin's own metadata, so the
//!   item keeps its name and original location for "Restore";
//! * permanent deletion marks every file for deletion through its handle.
//!
//! What cannot be verified is refused, never worked around: reparse points,
//! network shares (they have no Recycle Bin), volumes without a Recycle Bin
//! folder, and bin folders that other accounts can alter.

use std::ffi::c_void;
use std::io::{Read, Seek, SeekFrom, Write};
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rbu_core::ports::{DeleteMode, FileRemover, RemoveError, RemoveOutcome};
use rbu_core::staging::unique_token;
use rbu_core::util::normalize_path_key;
use windows::core::{Error as CoreError, BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, RtlNtStatusToDosError, ERROR_ACCESS_DENIED, ERROR_SUCCESS, HANDLE,
    HLOCAL, NTSTATUS,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetAce, GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACCESS_ALLOWED_ACE,
    ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FileDispositionInfo, FileDispositionInfoEx,
    GetFileInformationByHandle, GetFinalPathNameByHandleW, SetFileInformationByHandle,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_DISPOSITION_INFO_EX_FLAGS, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_NAME_NORMALIZED, FILE_NAME_OPENED, FILE_RENAME_INFO, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::IO::IO_STATUS_BLOCK;

use crate::error::Win32Error;

/// `FileRenameInformation`, the native rename information class.
const FILE_RENAME_INFORMATION: i32 = 10;

#[link(name = "ntdll")]
unsafe extern "system" {
    /// Renames the object behind `file_handle`, resolving a relative name
    /// against `RootDirectory`. The Win32 wrapper `SetFileInformationByHandle`
    /// reinterprets `FileName` as a DOS path instead, so a relative name with a
    /// directory handle is rejected there as `ERROR_INVALID_PARAMETER`.
    fn NtSetInformationFile(
        file_handle: HANDLE,
        io_status_block: *mut IO_STATUS_BLOCK,
        file_information: *const c_void,
        length: u32,
        file_information_class: i32,
    ) -> NTSTATUS;
}

/// Deletes through handles; see the module notes.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32FileRemover;

impl Win32FileRemover {
    pub fn new() -> Self {
        Self
    }
}

impl FileRemover for Win32FileRemover {
    fn remove(&self, path: &Path, mode: DeleteMode) -> Result<RemoveOutcome, RemoveError> {
        match mode {
            DeleteMode::Permanent => permanent(path).map_err(to_remove_error),
            DeleteMode::RecycleBin => recycle(path).map_err(to_remove_error),
        }
    }
}

/// `DELETE`.
const DELETE: u32 = 0x0001_0000;
/// `FILE_READ_ATTRIBUTES`.
const READ_ATTRIBUTES: u32 = 0x0080;
/// `READ_CONTROL`, needed to read an object's owner and access list.
const READ_CONTROL: u32 = 0x0002_0000;
/// Rights that let an account replace a folder, change who may touch it, or
/// reach what is stored in it.
const TAMPER_MASK: u32 = 0x0001_0000 // DELETE
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x4000_0000 // GENERIC_WRITE
    | 0x1000_0000; // GENERIC_ALL
/// Listing a folder.
const LIST_DIRECTORY: u32 = 0x0000_0001;
/// Creating a file inside a folder.
const ADD_FILE: u32 = 0x0000_0002;
/// Creating a subfolder inside a folder.
const ADD_SUBDIRECTORY: u32 = 0x0000_0004;
/// Traversing a folder to reach an entry in it.
const TRAVERSE: u32 = 0x0000_0020;
/// An entry that applies to future children only.
const INHERIT_ONLY_ACE: u8 = 0x8;

const CREATOR_OWNER: &str = "S-1-3-0";

const LOCAL_SYSTEM: &str = "S-1-5-18";
const LOCAL_ADMINISTRATORS: &str = "S-1-5-32-544";

/// Name prefixes of the bin files this module writes, laid out like the
/// shell's own entries: `$I` holds the metadata the shell reads, `$R` the
/// item itself, and both share the six-character identifier that follows.
const METADATA_PREFIX: &str = "$I";
const DATA_PREFIX: &str = "$R";
const NAME_LENGTH: usize = 6;
const NAME_ATTEMPTS: u32 = 32;

/// Offset of the deletion time inside the metadata file.
const METADATA_TIME_OFFSET: u64 = 16;

fn refuse(message: impl Into<String>) -> Win32Error {
    Win32Error::Windows {
        code: ERROR_ACCESS_DENIED.0 as i32,
        message: message.into(),
    }
}

fn to_remove_error(error: Win32Error) -> RemoveError {
    RemoveError::new(error.code(), error.to_string())
}

pub(crate) struct OwnedHandle(pub(crate) HANDLE);

impl OwnedHandle {
    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was created by this module and is closed once here.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

// SAFETY: a kernel handle may be used from any thread; ownership of this value
// moves with it, so only one thread ever holds it.
unsafe impl Send for OwnedHandle {}

/// Memory the callee allocated with `LocalAlloc`.
struct LocalAllocated(PSECURITY_DESCRIPTOR);

impl Drop for LocalAllocated {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an API documented to allocate with
        // `LocalAlloc`, and it is released exactly once.
        unsafe {
            LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

/// The target plus every directory above it, each held by a handle.
pub(crate) struct Pinned {
    /// Volume root first, direct parent last.
    ancestors: Vec<OwnedHandle>,
    /// The object to remove, opened with `DELETE`.
    target: OwnedHandle,
    is_dir: bool,
}

impl Pinned {
    /// Where the target really sits, the way the shell spells paths.
    fn original_path(&self) -> Result<String, Win32Error> {
        final_path(self.target.raw()).map(|found| plain_path(&found))
    }
}

/// Open the volume root, then each directory down to the target, and check
/// every handle as it arrives.
///
/// Nothing is opened with `FILE_SHARE_DELETE`, so no part of the path can be
/// renamed, deleted or replaced while the [`Pinned`] lives, and every handle
/// is opened with `FILE_FLAG_OPEN_REPARSE_POINT`, so a link is seen as a
/// link. The final path reported for each handle must sit directly inside the
/// one before it: that is what proves no link was travelled on the way down.
fn pin(path: &Path) -> Result<Pinned, Win32Error> {
    pin_with(path, DELETE | READ_ATTRIBUTES)
}

/// Hold a directory, and everything above it, exactly where it is for as long
/// as the caller keeps the result: nothing on the way down can be renamed,
/// deleted or swapped for a link meanwhile. The updater keeps the folder it
/// replaces files in this way.
pub(crate) fn pin_directory(path: &Path) -> Result<Pinned, Win32Error> {
    let pinned = pin_with(path, READ_ATTRIBUTES)?;
    if !pinned.is_dir {
        return Err(refuse(format!(
            "{} is not a folder, so it cannot be held in place",
            path.display()
        )));
    }
    Ok(pinned)
}

fn pin_with(path: &Path, target_access: u32) -> Result<Pinned, Win32Error> {
    if !path.is_absolute() {
        return Err(refuse(format!(
            "refusing to operate on a relative path: {}",
            path.display()
        )));
    }
    let chain: Vec<&Path> = path.ancestors().collect();
    if chain.len() < 2 {
        return Err(refuse(format!(
            "refusing to operate on a volume root: {}",
            path.display()
        )));
    }
    let mut ancestors = Vec::with_capacity(chain.len() - 1);
    let mut parent_key: Option<String> = None;
    for (index, current) in chain.iter().rev().enumerate() {
        let is_target = index + 1 == chain.len();
        let access = if is_target {
            target_access
        } else {
            READ_ATTRIBUTES
        };
        let handle = open(current, access)?;
        let information = information(handle.raw())?;
        let is_reparse = information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
        if is_reparse {
            return Err(refuse(if is_target {
                format!("refusing to remove the reparse point {}", current.display())
            } else {
                format!(
                    "refusing to remove {} through the reparse point {}",
                    path.display(),
                    current.display()
                )
            }));
        }
        let key = normalize_path_key(Path::new(&final_path(handle.raw())?));
        if let Some(parent) = &parent_key {
            if !is_direct_child(&key, parent) {
                return Err(refuse(format!(
                    "{} is no longer inside the directory that was checked",
                    current.display()
                )));
            }
        }
        parent_key = Some(key);
        if is_target {
            return Ok(Pinned {
                ancestors,
                target: handle,
                is_dir: information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
            });
        }
        ancestors.push(handle);
    }
    unreachable!("the chain always ends with the target")
}

/// Hold `path` in place with just enough access to read who owns it and who
/// may change it.
pub(crate) fn open_read_control(path: &Path) -> Result<OwnedHandle, Win32Error> {
    open(path, READ_ATTRIBUTES | READ_CONTROL)
}

/// Open `path` without following a link and without letting it be renamed.
fn open(path: &Path, access: u32) -> Result<OwnedHandle, Win32Error> {
    let wide = wide_path(path);
    // SAFETY: `wide` is null-terminated and alive for the call. No template
    // file is passed; the returned handle is owned by the caller.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }?;
    Ok(OwnedHandle(handle))
}

fn information(handle: HANDLE) -> Result<BY_HANDLE_FILE_INFORMATION, Win32Error> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is live and `information` is a valid out pointer.
    unsafe { GetFileInformationByHandle(handle, &mut information) }?;
    Ok(information)
}

fn is_reparse_point(information: &BY_HANDLE_FILE_INFORMATION) -> bool {
    information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

/// The path the object behind `handle` really sits at, as Windows reports it
/// (`\\?\C:\dir\name`), with every link on the way resolved.
fn final_path(handle: HANDLE) -> Result<String, Win32Error> {
    for mode in [FILE_NAME_NORMALIZED, FILE_NAME_OPENED] {
        let mut buffer = vec![0u16; 512];
        loop {
            // SAFETY: `buffer` is alive and its length is what the call gets.
            let needed = unsafe { GetFinalPathNameByHandleW(handle, &mut buffer, mode) };
            if needed == 0 {
                break;
            }
            if (needed as usize) < buffer.len() {
                buffer.truncate(needed as usize);
                return Ok(String::from_utf16_lossy(&buffer));
            }
            buffer.resize(needed as usize + 1, 0);
        }
    }
    Err(Win32Error::last())
}

/// `\\?\C:\dir` as `C:\dir`, and `\\?\UNC\server\share` as `\\server\share`.
fn plain_path(reported: &str) -> String {
    if let Some(rest) = reported.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    reported
        .strip_prefix(r"\\?\")
        .unwrap_or(reported)
        .to_string()
}

/// Whether `key` names an object directly inside the directory `parent`.
fn is_direct_child(key: &str, parent: &str) -> bool {
    let rest = if parent.ends_with('\\') {
        key.strip_prefix(parent)
    } else {
        key.strip_prefix(parent)
            .and_then(|rest| rest.strip_prefix('\\'))
    };
    match rest {
        Some(rest) => !rest.is_empty() && !rest.contains('\\'),
        None => false,
    }
}

/// The verbatim spelling of an absolute path, which `CreateFileW` takes as
/// is: what is spelled is what gets opened, down to long names.
fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;

    let spelled = path.as_os_str().encode_wide().collect::<Vec<_>>();
    let mut wide = Vec::with_capacity(spelled.len() + 8);
    if spelled.starts_with(&[u16::from(b'\\'), u16::from(b'\\')]) {
        wide.extend(r"\\?\UNC\".encode_utf16());
        wide.extend_from_slice(&spelled[2..]);
    } else {
        wide.extend(r"\\?\".encode_utf16());
        wide.extend_from_slice(&spelled);
    }
    wide.push(0);
    wide
}

// ---------------------------------------------------------------- permanent

fn permanent(path: &Path) -> Result<RemoveOutcome, Win32Error> {
    let pinned = pin(path)?;
    if pinned.is_dir {
        delete_children(path)?;
    }
    delete_object(pinned.target.raw(), pinned.is_dir)?;
    drop(pinned);
    gone(path)?;
    Ok(RemoveOutcome::PermanentlyDeleted)
}

fn gone(path: &Path) -> Result<(), Win32Error> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => Err(Win32Error::Message(format!(
            "{} is still there after it was removed",
            path.display()
        ))),
    }
}

/// Delete everything inside a directory that is held by a verified handle.
///
/// Each child is opened by name under that held parent and checked on its
/// handle before anything is done to it, so a link planted inside the tree is
/// removed as the link it is and never travelled through.
fn delete_children(directory: &Path) -> Result<(), Win32Error> {
    let entries = std::fs::read_dir(directory).map_err(Win32Error::Io)?;
    for entry in entries {
        let child = entry.map_err(Win32Error::Io)?.path();
        let handle = open(&child, DELETE | READ_ATTRIBUTES)?;
        let information = information(handle.raw())?;
        let is_dir = information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
        if is_dir && !is_reparse_point(&information) {
            delete_children(&child)?;
        }
        delete_object(handle.raw(), is_dir)?;
        drop(handle);
    }
    Ok(())
}

/// Mark the object behind a handle for deletion when the handle closes.
///
/// Files go through `FileDispositionInfoEx`, which removes the name at once
/// and ignores a read-only attribute; where that class is unknown the older
/// `FileDispositionInfo` is used. Directories always take the older class,
/// which needs the directory to be empty.
fn delete_object(handle: HANDLE, is_dir: bool) -> Result<(), Win32Error> {
    if !is_dir {
        let info = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
                FILE_DISPOSITION_FLAG_DELETE.0
                    | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0
                    | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0,
            ),
        };
        // SAFETY: `handle` is live and carries `DELETE`; `info` is the
        // structure this information class is documented to take.
        let result = unsafe {
            SetFileInformationByHandle(
                handle,
                FileDispositionInfoEx,
                &info as *const FILE_DISPOSITION_INFO_EX as *const c_void,
                size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
            )
        };
        match result {
            Ok(()) => return Ok(()),
            Err(error) if is_unknown_class(&error) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `handle` is live and carries `DELETE`; for a directory the
    // caller has already emptied it. `info` is the documented structure.
    unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            &info as *const FILE_DISPOSITION_INFO as *const c_void,
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(Into::into)
}

/// `ERROR_INVALID_FUNCTION`, `ERROR_INVALID_PARAMETER`, `ERROR_NOT_SUPPORTED`
/// and `ERROR_INVALID_LEVEL`: the file system does not know the class.
fn is_unknown_class(error: &CoreError) -> bool {
    matches!(error.code().0 as u32 & 0xFFFF, 1 | 50 | 87 | 124)
}

// ------------------------------------------------------------------ recycle

/// The current user's Recycle Bin folder on one volume, held by a handle.
struct RecycleBin {
    /// `X:\$RECYCLE.BIN\<SID>`
    path: PathBuf,
    folder: OwnedHandle,
    /// `X:\$RECYCLE.BIN`
    _root: OwnedHandle,
}

/// Set once the leftovers of an interrupted run have been dealt with.
static FLUSHED: AtomicBool = AtomicBool::new(false);

/// The outcome of one attempt to put an item into the bin under one name.
enum AttemptError {
    /// The name is already taken; another name may work.
    Collision(Win32Error),
    /// The attempt failed for another reason; do not retry.
    Failed(Win32Error),
}

fn is_already_exists(error: &Win32Error) -> bool {
    matches!(error, Win32Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists)
        || matches!(error.code(), 80 | 183)
}

/// A six-character identifier shared by one `$I`/`$R` pair.
fn recycle_suffix() -> String {
    let token = unique_token();
    let mut suffix: String = token.chars().take(NAME_LENGTH).collect();
    suffix.make_ascii_uppercase();
    suffix
}

fn recycle(path: &Path) -> Result<RemoveOutcome, Win32Error> {
    let pinned = pin(path)?;
    let bin = open_recycle_bin(&pinned)?;
    flush_stale(&bin);

    let original = pinned.original_path()?;
    let size = tree_size(path, pinned.is_dir, &information(pinned.target.raw())?);
    let mut last_collision = None;
    for _ in 0..NAME_ATTEMPTS {
        let suffix = recycle_suffix();
        match recycle_into(&bin, &pinned, &original, size, &suffix) {
            Ok(()) => {
                drop(pinned);
                drop(bin);
                gone(path)?;
                return Ok(RemoveOutcome::Recycled);
            }
            Err(AttemptError::Collision(error)) => last_collision = Some(error),
            Err(AttemptError::Failed(error)) => return Err(error),
        }
    }
    Err(last_collision.unwrap_or_else(|| {
        refuse(format!(
            "could not reserve a free Recycle Bin name for {}",
            path.display()
        ))
    }))
}

/// Put one checked object into the verified bin folder under `suffix`.
///
/// The metadata goes first with its time left at zero: an interruption from
/// here on leaves either a dangling metadata file, which `flush_stale`
/// discards, or a complete entry the shell can restore. If the move itself
/// fails, the metadata is removed again and the original is left where it was.
fn recycle_into(
    bin: &RecycleBin,
    pinned: &Pinned,
    original: &str,
    size: u64,
    suffix: &str,
) -> Result<(), AttemptError> {
    let metadata = bin.path.join(format!("{METADATA_PREFIX}{suffix}"));
    let data_name = format!("{DATA_PREFIX}{suffix}");
    if let Err(error) = write_metadata(&metadata, original, size, 0) {
        return Err(if is_already_exists(&error) {
            AttemptError::Collision(error)
        } else {
            AttemptError::Failed(error)
        });
    }
    if let Err(error) = rename_into(pinned.target.raw(), bin.folder.raw(), &data_name) {
        let _ = std::fs::remove_file(&metadata);
        return Err(if is_already_exists(&error) {
            AttemptError::Collision(error)
        } else {
            AttemptError::Failed(error)
        });
    }
    // The handle followed the object, so this is the same one that was checked.
    let target_path = final_path(pinned.target.raw()).map_err(AttemptError::Failed)?;
    let folder_path = final_path(bin.folder.raw()).map_err(AttemptError::Failed)?;
    let inside = is_direct_child(
        &normalize_path_key(Path::new(&target_path)),
        &normalize_path_key(Path::new(&folder_path)),
    );
    if !inside {
        let _ = std::fs::remove_file(&metadata);
        return Err(AttemptError::Failed(Win32Error::Message(format!(
            "{} did not end up inside the Recycle Bin folder",
            original
        ))));
    }
    stamp_time(&metadata, filetime_now()).map_err(AttemptError::Failed)?;
    Ok(())
}

/// The Recycle Bin folder for this user on the target's volume.
///
/// It has to be the same volume, because the item is renamed into it, and it
/// has to be private, because what lands there is handed to nobody: both
/// folders are held by handles for as long as the caller keeps the bin, and
/// the user's folder is refused unless its owner and its access list leave no
/// other account a way to alter it.
fn open_recycle_bin(pinned: &Pinned) -> Result<RecycleBin, Win32Error> {
    let volume = volume_root(pinned)?;
    let root_path = bin_root(&volume);
    let root = open(&root_path, READ_ATTRIBUTES | READ_CONTROL)
        .or_else(|_| open(&root_path, READ_ATTRIBUTES))?;
    if is_reparse_point(&information(root.raw())?) {
        return Err(refuse(format!(
            "the Recycle Bin folder {} is a reparse point",
            root_path.display()
        )));
    }
    // A list this account cannot read is also one no lesser account could
    // have written; any other failure is not ours to judge.
    if let Err(error) = verify_private(root.raw(), user_sid()?, false) {
        if error.code() != ERROR_ACCESS_DENIED.0 as i32 {
            return Err(error);
        }
    }

    let sid = user_sid()?;
    let folder_path = root_path.join(sid);
    let folder_access =
        READ_ATTRIBUTES | READ_CONTROL | LIST_DIRECTORY | ADD_FILE | ADD_SUBDIRECTORY | TRAVERSE;
    let folder = match open(&folder_path, folder_access) {
        Ok(handle) => handle,
        Err(error) if matches!(error.code(), 2 | 3) => {
            create_dir_with(&folder_path, &user_private_sddl(sid))?;
            open(&folder_path, folder_access)?
        }
        Err(error) => {
            return Err(refuse(format!(
                "the Recycle Bin folder {} cannot be used: {}",
                folder_path.display(),
                error
            )));
        }
    };
    if is_reparse_point(&information(folder.raw())?) {
        return Err(refuse(format!(
            "the Recycle Bin folder {} is a reparse point",
            folder_path.display()
        )));
    }
    verify_private(folder.raw(), sid, true)?;
    Ok(RecycleBin {
        path: folder_path,
        folder,
        _root: root,
    })
}

/// The drive the target sits on, as `C:\`. A share has no Recycle Bin.
fn volume_root(pinned: &Pinned) -> Result<PathBuf, Win32Error> {
    let Some(root) = pinned.ancestors.first() else {
        return Err(refuse("refusing to remove a volume root"));
    };
    let root = PathBuf::from(plain_path(&final_path(root.raw())?));
    if !root.is_absolute() || root.starts_with(r"\\") {
        return Err(refuse(format!(
            "the Recycle Bin does not exist on {}",
            root.display()
        )));
    }
    Ok(root)
}

fn bin_root(volume: &Path) -> PathBuf {
    volume.join(r"$RECYCLE.BIN")
}

/// The access list for `X:\$RECYCLE.BIN\<SID>`: this user, `SYSTEM` and the
/// administrators, and nobody else.
fn user_private_sddl(sid: &str) -> String {
    format!("O:{sid}D:P(A;OICI;FA;;;{LOCAL_SYSTEM})(A;OICI;FA;;;{LOCAL_ADMINISTRATORS})(A;OICI;FA;;;{sid})")
}

/// Make a folder with exactly the owner and access list `sddl` spells out,
/// inheriting nothing from wherever it is created. Fails if it exists.
pub(crate) fn create_dir_with(path: &Path, sddl: &str) -> Result<(), Win32Error> {
    let sddl = wide_text(sddl);
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl` is null-terminated; revision 1 is the only one defined.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            1,
            &mut descriptor,
            None,
        )
    }?;
    let _descriptor = LocalAllocated(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: BOOL(0),
    };
    // SAFETY: `attributes` points at `descriptor`, which outlives the call,
    // and the path is null-terminated.
    unsafe { CreateDirectoryW(PCWSTR(wide_path(path).as_ptr()), Some(&attributes)) }
        .map_err(Win32Error::from)
}

/// Refuse an open folder that an account other than this user, `SYSTEM` or
/// the administrators could alter.
///
/// With `strict`, those other accounts may not even add files to it, which is
/// what the user's own bin folder requires. The owner must be one of the
/// three, and the access list must exist: a folder without one grants
/// everyone everything.
pub(crate) fn verify_private(handle: HANDLE, user: &str, strict: bool) -> Result<(), Win32Error> {
    let mut owner = PSID::default();
    let mut list: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `handle` is live and every out pointer is valid for the call.
    let found = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut list),
            None,
            Some(&mut descriptor),
        )
    };
    if found != ERROR_SUCCESS {
        return Err(Win32Error::windows(found.0 as i32));
    }
    let _descriptor = LocalAllocated(descriptor);
    let owner = sid_string(owner)?;
    if !is_trusted(&owner, user) {
        return Err(refuse(format!(
            "a folder that has to be private is owned by {owner}"
        )));
    }

    let mut present = BOOL(0);
    let mut defaulted = BOOL(0);
    let mut entries: *mut ACL = std::ptr::null_mut();
    // SAFETY: `descriptor` is a valid self-relative descriptor and the out
    // pointers are valid for the call.
    unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut entries, &mut defaulted) }?;
    if !present.as_bool() {
        return Err(refuse("a folder that has to be private has no access list"));
    }
    if entries.is_null() {
        return Ok(());
    }
    // SAFETY: `entries` points to an ACL inside `descriptor`, alive while
    // `_descriptor` lives.
    let count = unsafe { (*entries).AceCount };
    let forbidden = TAMPER_MASK
        | if strict {
            ADD_FILE | ADD_SUBDIRECTORY
        } else {
            0
        };
    for index in 0..u32::from(count) {
        let mut ace: *mut c_void = std::ptr::null_mut();
        // SAFETY: `entries` is a valid ACL and `index` is below `AceCount`.
        unsafe { GetAce(entries, index, &mut ace) }?;
        // SAFETY: `GetAce` returned a pointer to the ACE at `index`, which
        // starts with an `ACE_HEADER`.
        // SAFETY: as above; the header is the first four bytes of every ACE.
        let (kind, flags) = unsafe {
            let header = &*ace.cast::<ACE_HEADER>();
            (header.AceType, header.AceFlags)
        };
        if u32::from(kind) != ACCESS_ALLOWED_ACE_TYPE {
            continue;
        }
        // SAFETY: an access-allowed ACE has the `ACCESS_ALLOWED_ACE` layout,
        // whose `SidStart` is the first unit of the trustee's SID.
        let (mask, trustee) = unsafe {
            let allowed = &*ace.cast::<ACCESS_ALLOWED_ACE>();
            (
                allowed.Mask,
                PSID(&allowed.SidStart as *const u32 as *mut c_void),
            )
        };
        let trustee = sid_string(trustee)?;
        // A folder profile grants full control of future children to whoever
        // creates them; on the folder itself that entry gives nobody anything.
        if flags & INHERIT_ONLY_ACE != 0 && trustee == CREATOR_OWNER {
            continue;
        }
        if !is_trusted(&trustee, user) && (mask & forbidden) != 0 {
            return Err(refuse(format!(
                "a folder that has to be private may be altered by {trustee}"
            )));
        }
    }
    Ok(())
}

fn is_trusted(sid: &str, user: &str) -> bool {
    sid == user || sid == LOCAL_SYSTEM || sid == LOCAL_ADMINISTRATORS
}

/// Move the object behind `handle` into the open directory `directory`, under
/// a name relative to that directory. Both ends are handles, so the object
/// that moves is the one that was checked and the place it lands is the
/// folder that was verified, whatever their names resolve to elsewhere.
fn rename_into(handle: HANDLE, directory: HANDLE, name: &str) -> Result<(), Win32Error> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let name_offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let root_offset = std::mem::offset_of!(FILE_RENAME_INFO, RootDirectory);
    let length_offset = std::mem::offset_of!(FILE_RENAME_INFO, FileNameLength);
    // The header, the name, and a NUL terminator all fit in the buffer.
    let length = name_offset + (name.len() + 1) * 2;
    let mut buffer = vec![0u64; length.div_ceil(8)];
    let base = buffer.as_mut_ptr().cast::<u8>();
    // SAFETY: `buffer` is 8-byte aligned and holds at least `length` bytes;
    // every write stays inside its field, `FileNameLength` excludes the NUL
    // that the zeroed buffer supplies after the name, and `ReplaceIfExists`
    // is zero so nothing is overwritten. `handle` is live with `DELETE`, and
    // `directory` is the open, verified bin folder.
    unsafe {
        base.cast::<u32>().write_unaligned(0);
        base.add(root_offset)
            .cast::<HANDLE>()
            .write_unaligned(directory);
        base.add(length_offset)
            .cast::<u32>()
            .write_unaligned((name.len() * 2) as u32);
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            base.add(name_offset).cast::<u16>(),
            name.len(),
        );
        let mut status_block = IO_STATUS_BLOCK::default();
        let status = NtSetInformationFile(
            handle,
            &mut status_block,
            base.cast::<c_void>(),
            length as u32,
            FILE_RENAME_INFORMATION,
        );
        if status.is_err() {
            // SAFETY: a plain status-to-error conversion with no preconditions.
            let code = RtlNtStatusToDosError(status);
            return Err(Win32Error::windows(code as i32));
        }
    }
    Ok(())
}

/// The Recycle Bin's metadata for one item, in the layout the shell reads:
/// format version, original size, deletion time, then the original path as a
/// length in UTF-16 units (terminator included) and the units themselves.
fn metadata_bytes(original: &str, size: u64, deleted_at: i64) -> Vec<u8> {
    let units: Vec<u16> = original.encode_utf16().chain(Some(0)).collect();
    let mut bytes = Vec::with_capacity(28 + units.len() * 2);
    bytes.extend_from_slice(&2u64.to_le_bytes());
    bytes.extend_from_slice(&size.to_le_bytes());
    bytes.extend_from_slice(&deleted_at.to_le_bytes());
    bytes.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn write_metadata(
    path: &Path,
    original: &str,
    size: u64,
    deleted_at: i64,
) -> Result<(), Win32Error> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(Win32Error::Io)?;
    file.write_all(&metadata_bytes(original, size, deleted_at))
        .map_err(Win32Error::Io)?;
    file.sync_all().map_err(Win32Error::Io)
}

/// Record when the item was deleted; a zero there means "in progress".
fn stamp_time(path: &Path, deleted_at: i64) -> Result<(), Win32Error> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(Win32Error::Io)?;
    file.seek(SeekFrom::Start(METADATA_TIME_OFFSET))
        .map_err(Win32Error::Io)?;
    file.write_all(&deleted_at.to_le_bytes())
        .map_err(Win32Error::Io)?;
    file.sync_all().map_err(Win32Error::Io)
}

/// `FILETIME`: 100 ns intervals since 1601-01-01.
fn filetime_now() -> i64 {
    const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (UNIX_EPOCH_FILETIME + since.as_secs() * 10_000_000 + u64::from(since.subsec_nanos()) / 100)
        as i64
}

/// Finish or discard what an interrupted run left in the bin folder.
///
/// A metadata file with a zero time is one this module wrote just before
/// moving an item. If the item arrived, the entry is complete except for the
/// time, which is stamped now; if it did not, the metadata describes nothing
/// and is removed. Entries younger than a day are left alone, so a run in
/// progress in another process is never touched.
fn flush_stale(bin: &RecycleBin) {
    if FLUSHED.swap(true, Ordering::Relaxed) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&bin.path) else {
        return;
    };
    let day_ago = SystemTime::now()
        .checked_sub(Duration::from_secs(24 * 60 * 60))
        .unwrap_or(UNIX_EPOCH);
    let now = filetime_now();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(suffix) = name.strip_prefix(METADATA_PREFIX) else {
            continue;
        };
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.modified().is_ok_and(|modified| modified < day_ago) {
            continue;
        }
        let mut file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(entry.path())
        {
            Ok(file) => file,
            Err(_) => continue,
        };
        let mut time = [0u8; 8];
        let pending = file
            .seek(SeekFrom::Start(METADATA_TIME_OFFSET))
            .and_then(|_| file.read_exact(&mut time))
            .is_ok()
            && time == [0; 8];
        drop(file);
        if !pending {
            continue;
        }
        if bin
            .path
            .join(format!("{DATA_PREFIX}{suffix}"))
            .symlink_metadata()
            .is_ok()
        {
            let _ = stamp_time(&entry.path(), now);
        } else {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The size the shell would record: the file's length, or the total of a
/// directory tree, links counted as nothing.
fn tree_size(path: &Path, is_dir: bool, information: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    if !is_dir {
        return (u64::from(information.nFileSizeHigh) << 32) | u64::from(information.nFileSizeLow);
    }
    fn walk(path: &Path) -> u64 {
        let mut total = 0;
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                let child = entry.path();
                if let Ok(found) = std::fs::symlink_metadata(&child) {
                    if found.file_type().is_dir() {
                        total += walk(&child);
                    } else {
                        total += found.len();
                    }
                }
            }
        }
        total
    }
    walk(path)
}

/// The current user's SID, in string form.
pub(crate) fn user_sid() -> Result<&'static str, Win32Error> {
    static SID: OnceLock<Option<String>> = OnceLock::new();
    let sid = SID.get_or_init(|| {
        let mut token = HANDLE::default();
        // SAFETY: the pseudo-handle is always valid; `token` is an out pointer.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.ok()?;
        let token = OwnedHandle(token);
        let mut buffer = [0u64; 32];
        let mut returned = 0u32;
        // SAFETY: `token` is live, `buffer` is 8-byte aligned and holds a
        // `TOKEN_USER` followed by its SID, and outlives the call; `returned`
        // is a valid out pointer.
        unsafe {
            GetTokenInformation(
                token.raw(),
                TokenUser,
                Some(buffer.as_mut_ptr().cast()),
                (buffer.len() * size_of::<u64>()) as u32,
                &mut returned,
            )
        }
        .ok()?;
        // SAFETY: the call above succeeded, so `buffer` starts with a
        // `TOKEN_USER` whose `Sid` points at the SID that follows it.
        let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        sid_string(sid).ok()
    });
    sid.as_deref()
        .ok_or_else(|| Win32Error::Message("the current user's SID could not be read".into()))
}

fn sid_string(sid: PSID) -> Result<String, Win32Error> {
    let mut text = PWSTR::null();
    // SAFETY: `sid` points at a valid SID; `text` receives a string the callee
    // allocates.
    unsafe { ConvertSidToStringSidW(sid, &mut text) }?;
    // SAFETY: on success the callee stored a null-terminated string in `text`.
    let value = String::from_utf16_lossy(unsafe { text.as_wide() });
    // SAFETY: the string was allocated with `LocalAlloc` and is freed once.
    unsafe { LocalFree(Some(HLOCAL(text.as_ptr().cast()))) };
    Ok(value)
}

fn wide_text(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Junctions need no elevation, unlike symlinks, so this test runs anywhere.
    fn create_junction(link: &Path, target: &Path) -> bool {
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    fn fixture(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rbu-safe-delete-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("fixture dir");
        dir
    }

    /// The bin folder on the fixture's volume, opened the way `recycle` does.
    fn bin_folder_for(path: &Path) -> RecycleBin {
        let pinned = pin(path).expect("pin the fixture");
        open_recycle_bin(&pinned).expect("open the Recycle Bin folder")
    }

    /// Read a metadata file back the way the shell does.
    fn parse_metadata(bytes: &[u8]) -> Option<(u64, i64, String)> {
        if bytes.len() < 28 || bytes[..8] != 2u64.to_le_bytes() {
            return None;
        }
        let size = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let time = i64::from_le_bytes(bytes[16..24].try_into().ok()?);
        let units = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
        if units == 0 {
            return None;
        }
        let end = 28usize.checked_add(units.checked_mul(2)?)?;
        let path_units: Vec<u16> = bytes
            .get(28..end)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .collect();
        if path_units.len() != units || path_units.last() != Some(&0) {
            return None;
        }
        Some((
            size,
            time,
            String::from_utf16_lossy(&path_units[..units - 1]),
        ))
    }

    fn read_metadata(path: &Path) -> (u64, i64, String) {
        let bytes = std::fs::read(path).expect("read metadata");
        parse_metadata(&bytes).expect("valid format version 2 metadata")
    }

    /// The metadata written for `original`, with the item it describes.
    fn metadata_for(bin: &RecycleBin, original: &str) -> (PathBuf, PathBuf) {
        let expected = original.to_lowercase();
        let mut found = None;
        for entry in std::fs::read_dir(&bin.path).expect("list the bin folder") {
            let entry = entry.expect("entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(suffix) = name.strip_prefix(METADATA_PREFIX) else {
                continue;
            };
            if suffix.len() != NAME_LENGTH {
                continue;
            }
            let Ok(bytes) = std::fs::read(entry.path()) else {
                continue;
            };
            let Some((_, _, path)) = parse_metadata(&bytes) else {
                continue;
            };
            if path.to_lowercase() == expected {
                found = Some((
                    entry.path(),
                    bin.path.join(format!("{DATA_PREFIX}{suffix}")),
                ));
            }
        }
        found.unwrap_or_else(|| panic!("no metadata was written for {original}"))
    }

    #[test]
    fn plain_path_strips_the_namespace_prefix() {
        assert_eq!(plain_path(r"\\?\C:\dir\file"), r"C:\dir\file");
        assert_eq!(
            plain_path(r"\\?\UNC\server\share\file"),
            r"\\server\share\file"
        );
        assert_eq!(plain_path(r"C:\plain"), r"C:\plain");
    }

    #[test]
    fn direct_child_needs_exactly_one_more_component() {
        assert!(is_direct_child(r"c:\users", r"c:\"));
        assert!(is_direct_child(r"c:\users\demo", r"c:\users"));
        assert!(!is_direct_child(r"c:\users\demo\a", r"c:\users"));
        assert!(!is_direct_child(r"c:\users2", r"c:\users"));
        assert!(!is_direct_child(r"c:\users", r"c:\users"));
        assert!(!is_direct_child(r"d:\users", r"c:\"));
    }

    #[test]
    fn metadata_matches_the_layout_the_shell_reads() {
        let bytes = metadata_bytes(r"C:\Temp\app", 42, 7);
        assert_eq!(&bytes[..8], &2u64.to_le_bytes());
        assert_eq!(&bytes[8..16], &42u64.to_le_bytes());
        assert_eq!(&bytes[16..24], &7i64.to_le_bytes());
        let units = "C:\\Temp\\app".encode_utf16().chain(Some(0)).count();
        assert_eq!(&bytes[24..28], &(units as u32).to_le_bytes());
        assert_eq!(bytes.len(), 28 + units * 2);
    }

    #[test]
    fn the_bin_root_sits_on_the_targets_volume() {
        assert_eq!(
            bin_root(Path::new(r"D:\")),
            PathBuf::from(r"D:\$RECYCLE.BIN")
        );
    }

    /// The heart of it: while a path is pinned, its directories cannot be
    /// renamed or deleted, so nothing above the target can be swapped.
    #[test]
    fn a_pinned_ancestor_cannot_be_renamed_until_the_pin_is_dropped() {
        let dir = fixture("pin");
        let inner = dir.join("inner");
        std::fs::create_dir(&inner).expect("inner dir");
        let file = inner.join("file.txt");
        std::fs::write(&file, b"x").expect("file");

        let pinned = pin(&file).expect("pin the file");
        assert!(
            std::fs::rename(&inner, dir.join("moved")).is_err(),
            "a pinned directory must not be renameable"
        );
        assert!(
            std::fs::remove_dir(&inner).is_err(),
            "a pinned directory must not be deletable"
        );
        assert!(file.exists());
        drop(pinned);
        std::fs::rename(&inner, dir.join("moved")).expect("renameable once the pin is dropped");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn a_link_on_the_way_down_is_refused_and_its_target_kept() {
        let dir = fixture("ancestor");
        let real = dir.join("real");
        std::fs::create_dir(&real).expect("real dir");
        let sentinel = real.join("keep.txt");
        std::fs::write(&sentinel, b"keep").expect("sentinel");
        let link = dir.join("link");
        assert!(
            create_junction(&link, &real),
            "the fixture needs a junction"
        );

        let through = link.join("keep.txt");
        for mode in [DeleteMode::Permanent, DeleteMode::RecycleBin] {
            let error = Win32FileRemover
                .remove(&through, mode)
                .expect_err("a link in the path must be refused");
            let error = error.to_string();
            assert!(error.contains("through the reparse point"), "{error}");
            assert_eq!(std::fs::read(&sentinel).expect("sentinel kept"), b"keep");
        }
        std::fs::remove_dir(&link).expect("remove the junction itself");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn remove_permanent_refuses_a_junction_instead_of_deleting_its_target() {
        let dir = fixture("junction");
        let target = dir.join("target");
        std::fs::create_dir(&target).expect("target dir");
        let sentinel = target.join("keep.txt");
        std::fs::write(&sentinel, b"keep").expect("sentinel");
        let link = dir.join("link");
        assert!(
            create_junction(&link, &target),
            "the fixture needs a junction"
        );

        let error = Win32FileRemover
            .remove(&link, DeleteMode::Permanent)
            .expect_err("a junction must be refused");
        assert!(error.to_string().contains("reparse point"), "{error}");
        assert!(link.exists(), "the junction itself must survive");
        assert_eq!(
            std::fs::read(&sentinel).expect("sentinel survived"),
            b"keep"
        );
        std::fs::remove_dir(&link).expect("remove the junction itself");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn remove_permanent_refuses_a_file_symlink() {
        use std::os::windows::fs::symlink_file;

        let dir = fixture("symlink");
        let target = dir.join("target.txt");
        std::fs::write(&target, b"keep").expect("target file");
        let link = dir.join("link.txt");
        if symlink_file(&target, &link).is_err() {
            return; // Developer Mode is off.
        }
        let error = Win32FileRemover
            .remove(&link, DeleteMode::Permanent)
            .expect_err("a symlink must be refused");
        assert!(error.to_string().contains("reparse point"), "{error}");
        assert_eq!(std::fs::read(&target).expect("target survived"), b"keep");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn permanent_removes_files_read_only_files_and_trees_without_following_links() {
        let dir = fixture("permanent");
        let file = dir.join("plain.txt");
        std::fs::write(&file, b"x").expect("file");
        assert_eq!(
            Win32FileRemover
                .remove(&file, DeleteMode::Permanent)
                .expect("file removed"),
            RemoveOutcome::PermanentlyDeleted
        );
        assert!(!file.exists());

        let read_only = dir.join("read-only.txt");
        std::fs::write(&read_only, b"x").expect("file");
        let mut permissions = std::fs::metadata(&read_only)
            .expect("metadata")
            .permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&read_only, permissions).expect("read-only");
        Win32FileRemover
            .remove(&read_only, DeleteMode::Permanent)
            .expect("read-only file removed");
        assert!(!read_only.exists());

        let outside = dir.join("outside");
        std::fs::create_dir(&outside).expect("outside dir");
        let sentinel = outside.join("keep.txt");
        std::fs::write(&sentinel, b"keep").expect("sentinel");
        let tree = dir.join("nested");
        std::fs::create_dir_all(tree.join("deeper")).expect("tree");
        std::fs::write(tree.join("deeper").join("payload.bin"), b"x").expect("payload");
        // A link inside the tree goes as a link; what it points at stays.
        assert!(
            create_junction(&tree.join("deeper").join("link"), &outside),
            "the fixture needs a junction"
        );
        assert_eq!(
            Win32FileRemover
                .remove(&tree, DeleteMode::Permanent)
                .expect("tree removed"),
            RemoveOutcome::PermanentlyDeleted
        );
        assert!(!tree.exists());
        assert_eq!(
            std::fs::read(&sentinel).expect("sentinel survived"),
            b"keep"
        );
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    /// The item keeps its name and original location in the bin: the entry
    /// this module writes is one the shell can restore.
    #[test]
    fn recycle_moves_the_checked_object_and_records_where_it_came_from() {
        let dir = fixture("recycle");
        let file = dir.join("notes.txt");
        std::fs::write(&file, b"payload").expect("file");
        let before = pin(&file).expect("pin");
        let identity = information(before.target.raw()).expect("identity");
        let spelled = before.original_path().expect("original path");
        drop(before);

        assert_eq!(
            Win32FileRemover
                .remove(&file, DeleteMode::RecycleBin)
                .expect("file recycled"),
            RemoveOutcome::Recycled
        );
        assert!(!file.exists(), "gone from where it was");

        let bin = bin_folder_for(&dir);
        let (metadata, data) = metadata_for(&bin, &spelled);
        let meta_name = metadata.file_name().unwrap().to_string_lossy().into_owned();
        let data_name = data.file_name().unwrap().to_string_lossy().into_owned();
        let suffix = meta_name
            .strip_prefix("$I")
            .expect("metadata uses the shell's $I prefix");
        assert_eq!(suffix.len(), NAME_LENGTH, "standard six-character name");
        assert_eq!(
            data_name,
            format!("$R{suffix}"),
            "the data file shares the identifier"
        );
        assert!(suffix
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit()));
        let (size, time, original) = read_metadata(&metadata);
        assert_eq!(
            original, spelled,
            "the bin records where the item came from"
        );
        assert_eq!(size, 7);
        assert!(
            time > 0,
            "the deletion time is stamped once the item arrived"
        );
        assert_eq!(
            std::fs::read(&data).expect("the item in the bin"),
            b"payload"
        );
        let moved = open(&data, READ_ATTRIBUTES).expect("open the moved item");
        let after = information(moved.raw()).expect("identity");
        assert_eq!(
            (
                after.dwVolumeSerialNumber,
                after.nFileIndexHigh,
                after.nFileIndexLow
            ),
            (
                identity.dwVolumeSerialNumber,
                identity.nFileIndexHigh,
                identity.nFileIndexLow
            ),
            "the object in the bin is the one that was checked"
        );
        drop(moved);
        drop(bin);
        std::fs::remove_file(&data).expect("cleanup data");
        std::fs::remove_file(&metadata).expect("cleanup metadata");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn recycle_moves_a_whole_tree_and_records_its_size() {
        let dir = fixture("recycle-tree");
        let tree = dir.join("app");
        std::fs::create_dir_all(tree.join("sub")).expect("tree");
        std::fs::write(tree.join("sub").join("data.bin"), vec![0u8; 100]).expect("data");
        std::fs::write(tree.join("readme.txt"), b"hi").expect("readme");

        Win32FileRemover
            .remove(&tree, DeleteMode::RecycleBin)
            .expect("tree recycled");
        assert!(!tree.exists());

        let bin = bin_folder_for(&dir);
        let expected = pin(&dir)
            .expect("pin")
            .original_path()
            .expect("original path");
        let (metadata, data) = metadata_for(&bin, &format!("{expected}\\app"));
        let (size, _, _) = read_metadata(&metadata);
        assert!(data.is_dir(), "the tree moved as one object");
        assert!(data.join("sub").join("data.bin").is_file());
        assert_eq!(size, 102, "100 bytes of data and a 2-byte readme");
        drop(bin);
        std::fs::remove_dir_all(&data).expect("cleanup data");
        std::fs::remove_file(&metadata).expect("cleanup metadata");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn a_metadata_file_whose_item_never_arrived_is_discarded_and_a_complete_one_stamped() {
        let dir = fixture("flush");
        let bin = bin_folder_for(&dir);
        let token = unique_token();
        let dangling = bin.path.join(format!("{METADATA_PREFIX}{token}"));
        write_metadata(&dangling, &dir.to_string_lossy(), 0, 0).expect("dangling metadata");
        let complete_token = unique_token();
        let complete = bin.path.join(format!("{METADATA_PREFIX}{complete_token}"));
        write_metadata(&complete, &dir.to_string_lossy(), 3, 0).expect("pending metadata");
        let data = bin.path.join(format!("{DATA_PREFIX}{complete_token}"));
        std::fs::write(&data, b"abc").expect("item that did arrive");
        let old = SystemTime::now() - Duration::from_secs(2 * 24 * 60 * 60);
        for path in [&dangling, &complete] {
            let file = std::fs::File::options()
                .write(true)
                .open(path)
                .expect("open for timestamps");
            file.set_times(std::fs::FileTimes::new().set_modified(old))
                .expect("age the metadata");
        }

        FLUSHED.store(false, Ordering::Relaxed);
        flush_stale(&bin);

        assert!(!dangling.exists(), "metadata for nothing is removed");
        assert!(read_metadata(&complete).1 > 0, "an arrived item is stamped");
        drop(bin);
        std::fs::remove_file(&data).expect("cleanup data");
        std::fs::remove_file(&complete).expect("cleanup metadata");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    /// The privacy rule is what keeps another account from reaching recycled
    /// items, so it is exercised on a real folder with a real access list.
    #[test]
    fn a_folder_other_accounts_can_alter_is_not_private() {
        let dir = fixture("private");
        let handle = open(&dir, READ_ATTRIBUTES | READ_CONTROL).expect("open the fixture");
        let user = user_sid().expect("sid");
        verify_private(handle.raw(), user, false).expect("a fresh profile folder is private");
        drop(handle);

        let granted = std::process::Command::new("icacls")
            .arg(&dir)
            .args(["/grant", "*S-1-1-0:(OI)(CI)F"])
            .output()
            .expect("icacls");
        assert!(
            granted.status.success(),
            "grant Everyone: {}",
            String::from_utf8_lossy(&granted.stderr)
        );
        let handle = open(&dir, READ_ATTRIBUTES | READ_CONTROL).expect("reopen the fixture");
        let error = verify_private(handle.raw(), user, false)
            .expect_err("Everyone must not be able to alter a private folder");
        assert!(error.to_string().contains("S-1-1-0"), "{error}");
        drop(handle);
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn a_folder_where_everyone_may_add_files_is_not_strictly_private() {
        let dir = fixture("private-add");
        let granted = std::process::Command::new("icacls")
            .arg(&dir)
            .args(["/grant", "*S-1-1-0:(OI)(CI)WD"])
            .output()
            .expect("icacls");
        assert!(
            granted.status.success(),
            "grant Everyone write data: {}",
            String::from_utf8_lossy(&granted.stderr)
        );
        let handle = open(&dir, READ_ATTRIBUTES | READ_CONTROL).expect("open the fixture");
        let user = user_sid().expect("sid");
        let error = verify_private(handle.raw(), user, true)
            .expect_err("Everyone adding files must be refused for the user's bin folder");
        assert!(error.to_string().contains("S-1-1-0"), "{error}");
        drop(handle);
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn a_collision_on_the_data_name_removes_the_metadata_and_keeps_the_original() {
        let dir = fixture("collision");
        let file = dir.join("keep.txt");
        std::fs::write(&file, b"keep").expect("file");
        let pinned = pin(&file).expect("pin");
        let bin = bin_folder_for(&dir);
        let original = pinned.original_path().expect("original path");
        let suffix = "COLLID";
        let occupied = bin.path.join(format!("{DATA_PREFIX}{suffix}"));
        std::fs::write(&occupied, b"another item").expect("occupy the data name");

        let error = recycle_into(&bin, &pinned, &original, 4, suffix)
            .expect_err("an existing $R name must refuse the move");

        assert!(
            matches!(error, AttemptError::Collision(_)),
            "a taken name is a collision the caller may retry"
        );
        let metadata = bin.path.join(format!("{METADATA_PREFIX}{suffix}"));
        assert!(
            !metadata.exists(),
            "metadata for a failed move is removed again"
        );
        assert_eq!(
            std::fs::read(&file).expect("original kept"),
            b"keep",
            "the original stays where it was"
        );
        assert_eq!(
            std::fs::read(&occupied).expect("existing item kept"),
            b"another item"
        );
        drop(pinned);
        drop(bin);
        std::fs::remove_file(&occupied).expect("cleanup data");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn explorer_restores_a_recycled_file_to_its_original_place() {
        let dir = fixture("explorer");
        let name = format!("rbu-restore-{}.txt", unique_token());
        let file = dir.join(&name);
        std::fs::write(&file, b"restore me").expect("file");
        let pinned = pin(&file).expect("pin");
        let original = pinned.original_path().expect("original path");
        drop(pinned);

        assert_eq!(
            Win32FileRemover
                .remove(&file, DeleteMode::RecycleBin)
                .expect("file recycled"),
            RemoveOutcome::Recycled
        );
        assert!(!file.exists(), "gone from where it was");
        let bin = bin_folder_for(&dir);
        let (metadata, data) = metadata_for(&bin, &original);
        assert!(data.is_file(), "the item is in the bin");
        drop(bin);

        let script = r#"
$ErrorActionPreference = 'Stop'
$name = $env:RBU_TEST_RESTORE_NAME
$stem = $env:RBU_TEST_RESTORE_STEM
$shell = New-Object -ComObject Shell.Application
$bin = $shell.Namespace(10)
$item = @($bin.Items()) | Where-Object { $_.Name -ieq $name -or $_.Name -ieq $stem } | Select-Object -First 1
if ($null -eq $item) { throw "recycled item not visible in the Recycle Bin namespace: $name" }
$verb = @($item.Verbs()) | Where-Object { ($_.Name -replace '&', '').Trim() -ieq 'Restore' } | Select-Object -First 1
if ($null -eq $verb) {
    $verbs = (@($item.Verbs()) | ForEach-Object { $_.Name }) -join ', '
    throw "no Restore verb on the recycled item; verbs: $verbs"
}
$verb.DoIt()
"#;
        let stem = name.strip_suffix(".txt").unwrap_or(&name);
        let output = run_shell_script(script, &name, stem);
        assert!(
            output.status.success(),
            "Explorer restore failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !file.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            file.exists(),
            "Explorer did not restore the file to {}; bin metadata {} data {}",
            file.display(),
            metadata.display(),
            data.display()
        );
        assert_eq!(std::fs::read(&file).expect("restored file"), b"restore me");

        let _ = std::fs::remove_file(&metadata);
        let _ = std::fs::remove_file(&data);
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    fn run_shell_script(script: &str, item_name: &str, stem: &str) -> std::process::Output {
        let command = |program: &str| {
            std::process::Command::new(program)
                .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", script])
                .env("RBU_TEST_RESTORE_NAME", item_name)
                .env("RBU_TEST_RESTORE_STEM", stem)
                .output()
        };
        match command("powershell.exe") {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                command("pwsh").expect("run PowerShell for the Explorer restore check")
            }
            other => other.expect("run PowerShell for the Explorer restore check"),
        }
    }

    #[test]
    fn a_folder_made_by_this_module_is_private() {
        let dir = fixture("made");
        let sid = user_sid().expect("sid");
        let folder = dir.join("bin");
        create_dir_with(&folder, &user_private_sddl(sid)).expect("create the folder");
        let handle = open(&folder, READ_ATTRIBUTES | READ_CONTROL).expect("open it");
        verify_private(handle.raw(), sid, true).expect("strictly private");
        drop(handle);
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn hresult_sharing_codes_classify_as_sharing_violations() {
        for code in [0x8007_0020_u32 as i32, 0x8027_0009_u32 as i32] {
            let remove = to_remove_error(Win32Error::Windows {
                code,
                message: "locked".into(),
            });
            assert!(
                remove.is_sharing_violation(),
                "code {code:#010x} must be a sharing violation"
            );
        }
    }
}
