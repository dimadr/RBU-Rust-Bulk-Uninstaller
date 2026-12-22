//! Registry access with explicit 32/64-bit views.

use rbu_core::ports::{
    RegistryData, RegistryError, RegistryHive, RegistryKey, RegistryRawValue, RegistryReader,
    RegistryValue, RegistryValueKind, RegistryView, RegistryWriter,
};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    RtlNtStatusToDosError, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
    ERROR_NO_UNICODE_TRANSLATION, ERROR_SUCCESS, HANDLE, NTSTATUS, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::DELETE;
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_CREATE_SUB_KEY, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_LINK, REG_MULTI_SZ,
    REG_NONE, REG_OPTION_NON_VOLATILE, REG_OPTION_OPEN_LINK, REG_QWORD, REG_SAM_FLAGS, REG_SZ,
    REG_VALUE_TYPE,
};

use crate::error::registry_error;

#[link(name = "ntdll")]
unsafe extern "system" {
    /// Marks the key behind the handle for deletion. The key object disappears
    /// once its last handle closes; every other use of the handle fails from
    /// then on. Unlike `RegDeleteKeyExW` it takes no name, so it always acts on
    /// the key that was opened and verified, never on whatever its name
    /// resolves to at that moment.
    fn NtDeleteKey(key_handle: HANDLE) -> NTSTATUS;
}

/// Registry adapter backed by the Win32 registry API.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32Registry;

impl Win32Registry {
    pub fn new() -> Self {
        Self
    }

    pub(crate) fn query_dword(&self, key: &RegistryKey, name: &str) -> Option<u32> {
        let hkey = open_key(key).ok()?;
        let name_wide = to_wide(name);
        let mut value_type = REG_NONE;
        let mut buf = [0u8; 4];
        let mut size = 4u32;
        // SAFETY: `name_wide` is null-terminated and `buf` holds 4 bytes.
        let result = unsafe {
            RegQueryValueExW(
                hkey.0,
                PCWSTR(name_wide.as_ptr()),
                None,
                Some(&mut value_type as *mut REG_VALUE_TYPE),
                Some(buf.as_mut_ptr()),
                Some(&mut size as *mut u32),
            )
        };
        if result == ERROR_SUCCESS && value_type == REG_DWORD && size == 4 {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }
}

impl RegistryReader for Win32Registry {
    fn subkeys(&self, key: &RegistryKey) -> Result<Vec<String>, RegistryError> {
        let hkey = open_key(key)?;
        let mut names = Vec::new();
        let mut buffer = vec![0u16; 512];
        let mut index = 0u32;

        loop {
            let mut length = buffer.len() as u32;
            // SAFETY: `buffer` is valid for `length` UTF-16 elements. The optional
            // class and timestamp pointers are null, which the API permits.
            let result = unsafe {
                RegEnumKeyExW(
                    hkey.0,
                    index,
                    Some(PWSTR(buffer.as_mut_ptr())),
                    &mut length,
                    None,
                    None,
                    None,
                    None,
                )
            };

            match result {
                ERROR_SUCCESS => {
                    names.push(String::from_utf16_lossy(&buffer[..length as usize]));
                    index += 1;
                }
                ERROR_NO_MORE_ITEMS => break,
                ERROR_MORE_DATA if buffer.len() < 32_768 => {
                    buffer.resize(buffer.len() * 2, 0);
                }
                other => return Err(registry_error(other)),
            }
        }

        Ok(names)
    }

    fn values(&self, key: &RegistryKey) -> Result<Vec<RegistryValue>, RegistryError> {
        let hkey = open_key(key)?;
        let raw = enumerate_raw(hkey.0, false)?;
        Ok(raw
            .into_iter()
            .map(|value| {
                let (kind, data) = decode_value_slice(REG_VALUE_TYPE(value.kind), &value.bytes);
                RegistryValue {
                    name: value.name,
                    kind,
                    data,
                }
            })
            .collect())
    }

    fn raw_values(&self, key: &RegistryKey) -> Result<Vec<RegistryRawValue>, RegistryError> {
        let hkey = open_key(key)?;
        enumerate_raw(hkey.0, true)
    }

    fn key_exists(&self, key: &RegistryKey) -> Result<bool, RegistryError> {
        match open_key(key) {
            Ok(_) => Ok(true),
            Err(error) if error.code == 2 || error.code == 3 => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// Every value of an open key exactly as the registry stores it.
///
/// Backups are built from this, so the type code and bytes pass through
/// undecoded: a `REG_EXPAND_SZ` keeps its `%VAR%` references and a type the
/// decoder does not know keeps its number. With `strict_names`, a name that
/// is not valid UTF-16 is an error instead of a silently respelled one: a
/// backup that cannot spell a value's name could not restore it.
fn enumerate_raw(hkey: HKEY, strict_names: bool) -> Result<Vec<RegistryRawValue>, RegistryError> {
    let mut values = Vec::new();
    let mut name_buf = vec![0u16; 256];
    let mut data_buf = vec![0u8; 512];
    let mut index = 0u32;

    loop {
        let mut name_length = name_buf.len() as u32;
        let mut value_type = REG_NONE;
        let mut data_length = data_buf.len() as u32;
        // SAFETY: `name_buf` and `data_buf` are valid for `name_length` UTF-16
        // units and `data_length` bytes respectively.
        let result = unsafe {
            RegEnumValueW(
                hkey,
                index,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_length,
                None,
                Some(&mut value_type.0),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_length),
            )
        };

        match result {
            ERROR_SUCCESS => {
                let units = &name_buf[..name_length as usize];
                let name = if strict_names {
                    String::from_utf16(units)
                        .map_err(|_| registry_error(ERROR_NO_UNICODE_TRANSLATION))?
                } else {
                    String::from_utf16_lossy(units)
                };
                let len = (data_length as usize).min(data_buf.len());
                values.push(RegistryRawValue {
                    name,
                    kind: value_type.0,
                    bytes: data_buf[..len].to_vec(),
                });
                index += 1;
            }
            ERROR_NO_MORE_ITEMS => break,
            ERROR_MORE_DATA => {
                if (data_length as usize) > data_buf.len() {
                    data_buf.resize(data_length as usize, 0);
                } else if name_buf.len() < 32_768 {
                    name_buf.resize(name_buf.len() * 2, 0);
                } else {
                    return Err(registry_error(result));
                }
            }
            other => return Err(registry_error(other)),
        }
    }

    Ok(values)
}

fn hive_handle(hive: RegistryHive) -> HKEY {
    match hive {
        RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
        RegistryHive::Hkcu => HKEY_CURRENT_USER,
    }
}

fn view_flags(view: RegistryView) -> windows::Win32::System::Registry::REG_SAM_FLAGS {
    match view {
        RegistryView::Native64 => KEY_WOW64_64KEY,
        RegistryView::Native32 => KEY_WOW64_32KEY,
    }
}

fn open_key(key: &RegistryKey) -> Result<OwnedHkey, RegistryError> {
    open_key_with_access(key, KEY_READ)
}

fn open_key_with_access(
    key: &RegistryKey,
    access: REG_SAM_FLAGS,
) -> Result<OwnedHkey, RegistryError> {
    let path = to_wide(&key.path);
    let mut hkey = HKEY::default();
    // SAFETY: `path` is null-terminated for the duration of the call and `hkey`
    // is a valid out pointer. The view is always explicit, never process-default.
    let result = unsafe {
        RegOpenKeyExW(
            hive_handle(key.hive),
            PCWSTR(path.as_ptr()),
            None,
            access | view_flags(key.view),
            &mut hkey,
        )
    };

    if result != ERROR_SUCCESS {
        return Err(registry_error(result));
    }

    Ok(OwnedHkey(hkey))
}

/// Registry adapter that can delete a key tree after a backup exists.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32RegistryWriter;

impl Win32RegistryWriter {
    pub fn new() -> Self {
        Self
    }
}

/// Access rights needed on every key of a tree this module deletes.
///
/// Values are deleted through `RegDeleteTreeW`, which needs `KEY_SET_VALUE`
/// on the key that owns them; subkeys are enumerated and each one is removed
/// through its own handle, which needs `DELETE`. Without those rights a
/// populated key fails with `ERROR_ACCESS_DENIED` (5).
fn delete_tree_access() -> REG_SAM_FLAGS {
    REG_SAM_FLAGS(DELETE.0) | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | KEY_SET_VALUE
}

/// Access rights needed to address a child by name under a verified parent.
fn delete_key_parent_access() -> REG_SAM_FLAGS {
    KEY_QUERY_VALUE
}

const LINK_REFUSAL: &str =
    "refusing to delete a registry key tree that contains or passes through a symbolic link";

impl RegistryWriter for Win32RegistryWriter {
    /// Delete a key tree through handles, never through names.
    ///
    /// Opening a registry path follows symbolic links (`REG_LINK`) on the way,
    /// so a link planted inside a leftover key would send this deletion to
    /// whatever it points at. Every component of the path is therefore opened
    /// by itself with `REG_OPTION_OPEN_LINK` and checked; the handles, not the
    /// path, are what the deletion then goes through.
    fn delete_tree(&self, key: &RegistryKey) -> Result<(), RegistryError> {
        let (parent_path, leaf) = split_key_path(&key.path)
            .ok_or_else(|| RegistryError::new(-1, "refusing to delete a registry hive root"))?;
        let parent = RegistryKey::new(key.hive, key.view, parent_path);
        let parent = open_chain(&parent, delete_key_parent_access())?;
        let target = open_child(parent.0, leaf, key.view, delete_tree_access())?;
        if is_symbolic_link(target.0)? {
            return Err(RegistryError::new(-1, LINK_REFUSAL));
        }
        // Look before deleting: a link anywhere below the target refuses the
        // whole tree while it is still intact.
        if tree_contains_link(target.0, key.view)? {
            return Err(RegistryError::new(-1, LINK_REFUSAL));
        }
        empty_key(target.0, key.view)?;
        delete_key_object(target)
    }
}

/// Open each component of `key` by itself, refusing to pass through a link.
///
/// `REG_OPTION_OPEN_LINK` only applies to the last component of a path, so a
/// multi-component open could still travel through a link in the middle. One
/// component per call closes that gap, and the returned handle belongs to the
/// key object that was checked, whatever its name resolves to afterwards.
fn open_chain(key: &RegistryKey, access: REG_SAM_FLAGS) -> Result<OwnedHkey, RegistryError> {
    let mut current: Option<OwnedHkey> = None;
    for component in key.path.split('\\').filter(|part| !part.is_empty()) {
        let opened = open_child(
            current
                .as_ref()
                .map_or(hive_handle(key.hive), |handle| handle.0),
            component,
            key.view,
            access,
        )?;
        if is_symbolic_link(opened.0)? {
            return Err(RegistryError::new(-1, LINK_REFUSAL));
        }
        current = Some(opened);
    }
    current.ok_or_else(|| RegistryError::new(-1, "refusing to operate on a registry hive root"))
}

/// Open a direct child of `base` without following it if it is a link.
fn open_child(
    base: HKEY,
    name: &str,
    view: RegistryView,
    access: REG_SAM_FLAGS,
) -> Result<OwnedHkey, RegistryError> {
    let name = to_wide(name);
    let mut hkey = HKEY::default();
    // SAFETY: `base` is a live key handle (or a predefined pseudo-handle),
    // `name` is null-terminated for the call and `hkey` is a valid out pointer.
    // `REG_OPTION_OPEN_LINK` keeps a link from being resolved to its target,
    // so the handle names exactly the object that was addressed.
    let result = unsafe {
        RegOpenKeyExW(
            base,
            PCWSTR(name.as_ptr()),
            Some(REG_OPTION_OPEN_LINK.0),
            access | view_flags(view),
            &mut hkey,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(registry_error(result));
    }
    Ok(OwnedHkey(hkey))
}

/// Whether an open key is a registry symbolic link.
///
/// A link keeps the path of its target in a value named `SymbolicLinkValue`
/// of type `REG_LINK`; no ordinary key has one.
fn is_symbolic_link(hkey: HKEY) -> Result<bool, RegistryError> {
    let name = to_wide("SymbolicLinkValue");
    let mut kind = REG_NONE;
    // SAFETY: `hkey` is a live key handle and `name` is null-terminated. Only
    // the value's type is asked for, so a null data pointer and size are fine.
    let result = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut kind as *mut REG_VALUE_TYPE),
            None,
            Some(&mut 0u32),
        )
    };
    match result {
        ERROR_SUCCESS => Ok(kind == REG_LINK),
        ERROR_FILE_NOT_FOUND => Ok(false),
        other => Err(registry_error(other)),
    }
}

/// Whether the open key or anything below it is a symbolic link.
fn tree_contains_link(hkey: HKEY, view: RegistryView) -> Result<bool, RegistryError> {
    if is_symbolic_link(hkey)? {
        return Ok(true);
    }
    for name in subkey_names(hkey)? {
        let child = open_child(hkey, &name, view, delete_tree_access())?;
        if tree_contains_link(child.0, view)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Remove every subkey and value below the open key, leaving it empty.
///
/// Subkeys are enumerated from index 0 because each one disappears before
/// the next pass. A child that cannot be opened and checked stops the walk;
/// a link found here (planted after the pre-scan) is never followed.
fn empty_key(hkey: HKEY, view: RegistryView) -> Result<(), RegistryError> {
    while let Some(name) = subkey_names(hkey)?.first().cloned() {
        let child = open_child(hkey, &name, view, delete_tree_access())?;
        if is_symbolic_link(child.0)? {
            return Err(RegistryError::new(-1, LINK_REFUSAL));
        }
        empty_key(child.0, view)?;
        delete_key_object(child)?;
    }
    // SAFETY: `hkey` is a live key handle with `KEY_SET_VALUE`. A null subkey
    // means the opened key itself; its values are deleted while the handle
    // stays valid. No subkeys are left at this point.
    let result = unsafe { RegDeleteTreeW(hkey, PCWSTR::null()) };
    if result != ERROR_SUCCESS {
        return Err(registry_error(result));
    }
    Ok(())
}

/// Delete the open, emptied key object itself and close the handle.
fn delete_key_object(key: OwnedHkey) -> Result<(), RegistryError> {
    // SAFETY: `key.0` is a live handle carrying `DELETE`. The call only marks
    // the key; it is dropped right after, so the object is removed here unless
    // another process still holds it, in which case it goes when that handle
    // closes, exactly as after `RegDeleteKeyExW`.
    let status = unsafe { NtDeleteKey(HANDLE(key.0 .0)) };
    if status.is_err() {
        // SAFETY: a plain status-to-error conversion with no preconditions.
        return Err(registry_error(WIN32_ERROR(unsafe {
            RtlNtStatusToDosError(status)
        })));
    }
    drop(key);
    Ok(())
}

/// The names of an open key's direct subkeys.
fn subkey_names(hkey: HKEY) -> Result<Vec<String>, RegistryError> {
    let mut names = Vec::new();
    let mut name_buf = vec![0u16; 256];
    let mut index = 0u32;
    loop {
        let mut name_length = name_buf.len() as u32;
        // SAFETY: `name_buf` is valid for `name_length` UTF-16 units and
        // `hkey` is live for the call; the unused output pointers may be null.
        let result = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_length,
                None,
                None,
                None,
                None,
            )
        };
        match result {
            ERROR_SUCCESS => {
                names.push(String::from_utf16_lossy(&name_buf[..name_length as usize]));
                index += 1;
            }
            ERROR_NO_MORE_ITEMS => return Ok(names),
            ERROR_MORE_DATA if name_buf.len() < 32_768 => {
                name_buf.resize(name_buf.len() * 2, 0);
            }
            other => return Err(registry_error(other)),
        }
    }
}

fn split_key_path(path: &str) -> Option<(&str, &str)> {
    path.rsplit_once('\\')
        .filter(|(parent, leaf)| !parent.is_empty() && !leaf.is_empty())
}

/// Raw registry value bytes, kept undecoded so startup entries can be moved
/// between keys without changing their type or data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawRegistryValue {
    pub kind: REG_VALUE_TYPE,
    pub bytes: Vec<u8>,
}

pub(crate) fn read_raw_value(
    hive: RegistryHive,
    view: RegistryView,
    path: &str,
    name: &str,
) -> Result<Option<RawRegistryValue>, RegistryError> {
    let key = RegistryKey::new(hive, view, path);
    match open_key(&key) {
        Ok(hkey) => read_raw_value_from(hkey.0, name),
        Err(error) if error.code == 2 || error.code == 3 => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_raw_value_from(hkey: HKEY, name: &str) -> Result<Option<RawRegistryValue>, RegistryError> {
    let name_wide = to_wide(name);
    let mut value_type = REG_NONE;
    let mut size = 0u32;

    // SAFETY: `name_wide` is null-terminated for the call. Asking for the type
    // and size first is the documented two-call pattern for registry data.
    let result = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(name_wide.as_ptr()),
            None,
            Some(&mut value_type as *mut REG_VALUE_TYPE),
            None,
            Some(&mut size as *mut u32),
        )
    };

    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result != ERROR_SUCCESS {
        return Err(registry_error(result));
    }

    let mut data = vec![0u8; size as usize];
    if size > 0 {
        let mut read = size;
        // SAFETY: `data` has exactly `size` writable bytes and `read` starts at
        // that capacity. `name_wide` stays alive for the duration of the call.
        let result = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(name_wide.as_ptr()),
                None,
                Some(&mut value_type as *mut REG_VALUE_TYPE),
                Some(data.as_mut_ptr()),
                Some(&mut read as *mut u32),
            )
        };

        if result != ERROR_SUCCESS {
            return Err(registry_error(result));
        }

        data.truncate(read as usize);
    }

    Ok(Some(RawRegistryValue {
        kind: value_type,
        bytes: data,
    }))
}

pub(crate) fn write_raw_value(
    hive: RegistryHive,
    view: RegistryView,
    path: &str,
    name: &str,
    kind: REG_VALUE_TYPE,
    bytes: &[u8],
) -> Result<(), RegistryError> {
    let path_wide = to_wide(path);
    let mut hkey = HKEY::default();
    // SAFETY: `path_wide` is null-terminated and `hkey` is a valid out pointer.
    // The explicit view matches the caller's source key.
    let result = unsafe {
        RegCreateKeyExW(
            hive_handle(hive),
            PCWSTR(path_wide.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_CREATE_SUB_KEY | view_flags(view),
            None,
            &mut hkey,
            None,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(registry_error(result));
    }
    let key = OwnedHkey(hkey);

    let name_wide = to_wide(name);
    // SAFETY: `key` is open for writing, `name_wide` is null-terminated, and
    // `bytes` stays alive for the duration of the call.
    let result =
        unsafe { RegSetValueExW(key.0, PCWSTR(name_wide.as_ptr()), None, kind, Some(bytes)) };
    if result != ERROR_SUCCESS {
        return Err(registry_error(result));
    }
    Ok(())
}

pub(crate) fn delete_raw_value(
    hive: RegistryHive,
    view: RegistryView,
    path: &str,
    name: &str,
) -> Result<(), RegistryError> {
    let key = RegistryKey::new(hive, view, path);
    let hkey = match open_key_with_access(&key, KEY_SET_VALUE) {
        Ok(hkey) => hkey,
        Err(error) if error.code == 2 || error.code == 3 => return Ok(()),
        Err(error) => return Err(error),
    };

    let name_wide = to_wide(name);
    // SAFETY: `hkey` is open for KEY_SET_VALUE and `name_wide` is a
    // null-terminated value name owned by this call.
    let result = unsafe { RegDeleteValueW(hkey.0, PCWSTR(name_wide.as_ptr())) };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if result != ERROR_SUCCESS {
        return Err(registry_error(result));
    }
    Ok(())
}

fn decode_value_slice(kind: REG_VALUE_TYPE, bytes: &[u8]) -> (RegistryValueKind, RegistryData) {
    match kind {
        REG_SZ => (
            RegistryValueKind::String,
            RegistryData::String(utf16_string(bytes)),
        ),
        REG_EXPAND_SZ => (
            RegistryValueKind::ExpandString,
            RegistryData::String(expand_environment(&utf16_string(bytes))),
        ),
        REG_DWORD if bytes.len() >= 4 => (
            RegistryValueKind::Dword,
            RegistryData::Dword(u32::from_le_bytes(
                bytes[..4].try_into().expect("length checked"),
            )),
        ),
        REG_QWORD if bytes.len() >= 8 => (
            RegistryValueKind::Qword,
            RegistryData::Qword(u64::from_le_bytes(
                bytes[..8].try_into().expect("length checked"),
            )),
        ),
        REG_MULTI_SZ => (
            RegistryValueKind::MultiString,
            RegistryData::MultiString(multi_string(bytes)),
        ),
        REG_BINARY => (
            RegistryValueKind::Binary,
            RegistryData::Binary(bytes.to_vec()),
        ),
        _ => (
            RegistryValueKind::Other,
            RegistryData::Binary(bytes.to_vec()),
        ),
    }
}

fn utf16_string(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

fn multi_string(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
        .collect();

    units
        .split(|unit| *unit == 0)
        .filter(|part| !part.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

fn expand_environment(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }

    let source = to_wide(input);
    // SAFETY: `source` is null-terminated. A null destination asks the API for
    // the required buffer length.
    let needed = unsafe { ExpandEnvironmentStringsW(PCWSTR(source.as_ptr()), None) };
    if needed == 0 {
        return input.to_string();
    }

    let mut destination = vec![0u16; needed as usize];
    // SAFETY: `destination` is exactly the size reported by the previous call.
    let written = unsafe {
        ExpandEnvironmentStringsW(PCWSTR(source.as_ptr()), Some(destination.as_mut_slice()))
    };

    if written == 0 || written > needed {
        return input.to_string();
    }

    let length = (written as usize - 1).min(destination.len());
    String::from_utf16_lossy(&destination[..length])
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

struct OwnedHkey(HKEY);

impl Drop for OwnedHkey {
    fn drop(&mut self) {
        // SAFETY: this handle was returned by `RegOpenKeyExW` and is owned by
        // this guard, so it is closed exactly once.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Registry::REG_OPTION_CREATE_LINK;

    #[test]
    fn decodes_string_and_trims_terminator() {
        let mut bytes = Vec::new();
        for unit in "Hello".encode_utf16().chain(std::iter::once(0)) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(utf16_string(&bytes), "Hello");
    }

    #[test]
    fn decodes_multi_string() {
        let mut bytes = Vec::new();
        for unit in "one\0two\0\0".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(multi_string(&bytes), vec!["one", "two"]);
    }

    #[test]
    fn unknown_value_type_becomes_binary() {
        let (kind, data) = decode_value_slice(REG_NONE, &[1, 2, 3]);
        assert_eq!(kind, RegistryValueKind::Other);
        assert_eq!(data, RegistryData::Binary(vec![1, 2, 3]));
    }

    #[test]
    fn splits_only_direct_child_paths() {
        assert_eq!(
            split_key_path(r"Software\Microsoft\Uninstall\App"),
            Some((r"Software\Microsoft\Uninstall", "App"))
        );
        assert_eq!(split_key_path("Software"), None);
        assert_eq!(split_key_path(r"Software\"), None);
        assert_eq!(split_key_path(""), None);
    }

    #[test]
    fn writer_refuses_to_delete_a_hive_root() {
        let writer = Win32RegistryWriter::new();
        let key = RegistryKey::new(RegistryHive::Hkcu, RegistryView::Native64, "");
        assert!(writer.delete_tree(&key).is_err());
    }

    #[test]
    fn reads_real_registry_value() {
        let reader = Win32Registry::new();
        let key = RegistryKey::new(
            RegistryHive::Hklm,
            RegistryView::Native64,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        );
        let values = reader.values(&key).expect("read CurrentVersion");
        assert!(values.iter().any(|value| value.name == "ProductName"));
    }

    #[test]
    fn delete_tree_mask_covers_values_and_subkeys() {
        let access = delete_tree_access().0;
        assert_eq!(access & DELETE.0, DELETE.0, "delete_tree needs DELETE");
        assert_eq!(
            access & KEY_SET_VALUE.0,
            KEY_SET_VALUE.0,
            "RegDeleteTreeW removes values, which needs KEY_SET_VALUE"
        );
        assert_eq!(access & KEY_ENUMERATE_SUB_KEYS.0, KEY_ENUMERATE_SUB_KEYS.0);
        assert_eq!(access & KEY_QUERY_VALUE.0, KEY_QUERY_VALUE.0);
    }

    #[test]
    fn delete_key_parent_handle_does_not_request_delete() {
        let access = delete_key_parent_access().0;
        assert_eq!(access, KEY_QUERY_VALUE.0);
        assert_eq!(
            access & DELETE.0,
            0,
            "ancestors are only addressed through, never deleted through"
        );
    }

    /// Regression: `RegDeleteTreeW` failed with `ERROR_ACCESS_DENIED` (5) on a
    /// key holding values when the handle lacked `KEY_SET_VALUE`, so dead-key
    /// removal aborted after a successful backup. Uses a scratch key in the
    /// current user's hive and removes everything it creates.
    #[test]
    fn delete_tree_removes_a_populated_key_with_values_and_a_subkey() {
        let writer = Win32RegistryWriter::new();
        let reader = Win32Registry::new();
        let unique = format!(
            "rbu-win32-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        );
        let root = RegistryKey::new(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            format!(r"Software\{unique}"),
        );
        let key = root.child("Leaf");
        let nested = key.child("Nested");

        // The leaf and root appear as a side effect of creating their values.
        write_raw_value(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &key.path,
            "Ghost",
            REG_SZ,
            &utf16_bytes("Ghost App"),
        )
        .expect("seed a value on the leaf key");
        write_raw_value(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &nested.path,
            "Flag",
            REG_DWORD,
            &7u32.to_le_bytes(),
        )
        .expect("seed a value on the nested key");
        assert!(reader.key_exists(&key).expect("probe leaf"));
        assert!(reader.key_exists(&nested).expect("probe nested"));

        let deleted = writer.delete_tree(&key);
        // Remove the scratch root even when the delete above failed, so a
        // regression cannot leave test keys behind.
        let _ = writer.delete_tree(&root);
        deleted.expect("delete_tree must remove a populated key");

        assert!(!reader.key_exists(&key).expect("probe removed leaf"));
        assert!(!reader.key_exists(&nested).expect("probe removed nested"));
        assert!(!reader.key_exists(&root).expect("probe removed root"));
    }

    /// A scratch root under `HKCU\Software` that no other test or process
    /// can share. Callers remove it with `delete_tree`.
    fn scratch_root(tag: &str) -> RegistryKey {
        RegistryKey::new(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            format!(
                r"Software\rbu-win32-link-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_nanos())
            ),
        )
    }

    /// The native path a registry link points at, `\Registry\User\<SID>\...`.
    fn native_path(key: &RegistryKey) -> String {
        use std::mem::size_of;
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token = HANDLE::default();
        // SAFETY: the pseudo-handle is always valid; `token` is an out pointer.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
            .expect("open own token");
        let mut buffer = [0u64; 32];
        let mut returned = 0u32;
        // SAFETY: `buffer` is 8-byte aligned, large enough for a TOKEN_USER
        // with any SID, and stays alive for the call; `returned` is a valid
        // out pointer.
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buffer.as_mut_ptr().cast()),
                (buffer.len() * size_of::<u64>()) as u32,
                &mut returned,
            )
        }
        .expect("read token user");
        // SAFETY: the call above reported success, so `buffer` starts with a
        // TOKEN_USER whose Sid points at the SID that follows it in `buffer`.
        let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let mut text = PWSTR::null();
        // SAFETY: `sid` points at a valid SID inside `buffer`; `text` is an out
        // pointer that receives a buffer allocated by the callee.
        unsafe { ConvertSidToStringSidW(sid, &mut text) }.expect("render SID");
        // SAFETY: the callee returned a null-terminated string in `text`.
        let sid = String::from_utf16_lossy(unsafe { text.as_wide() });
        // SAFETY: `text` was allocated by the callee with LocalAlloc and is
        // released exactly once.
        unsafe { LocalFree(Some(HLOCAL(text.as_ptr().cast()))) };
        format!(r"\Registry\User\{sid}\{}", key.path)
    }

    /// Create `root\name` as a registry symbolic link to `target`.
    fn create_symbolic_link(root: &RegistryKey, name: &str, target: &str) {
        use windows::Win32::System::Registry::{KEY_ALL_ACCESS, KEY_CREATE_LINK};

        let parent = open_chain(root, KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | KEY_QUERY_VALUE)
            .expect("open the scratch root");
        let mut link = HKEY::default();
        // SAFETY: `parent` is a live key handle, `name` is null-terminated for
        // the call and `link` is a valid out pointer. `REG_OPTION_CREATE_LINK`
        // makes a link object instead of an ordinary key.
        let result = unsafe {
            RegCreateKeyExW(
                parent.0,
                PCWSTR(to_wide(name).as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_CREATE_LINK,
                KEY_ALL_ACCESS,
                None,
                &mut link,
                None,
            )
        };
        assert_eq!(result, ERROR_SUCCESS, "create the link key");
        let link = OwnedHkey(link);
        // A `REG_LINK` value is the raw target path: no NUL terminator.
        let mut target_bytes = Vec::with_capacity(target.len() * 2);
        for unit in target.encode_utf16() {
            target_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        // SAFETY: `link` is the freshly created link key with full access and
        // the value bytes stay alive for the call.
        let result = unsafe {
            RegSetValueExW(
                link.0,
                PCWSTR(to_wide("SymbolicLinkValue").as_ptr()),
                None,
                REG_LINK,
                Some(target_bytes.as_slice()),
            )
        };
        assert_eq!(result, ERROR_SUCCESS, "point the link at its target");
    }

    /// Remove the link object itself (never its target) for test cleanup.
    fn remove_symbolic_link(root: &RegistryKey, name: &str) {
        let link = open_chain(root, delete_key_parent_access())
            .and_then(|parent| open_child(parent.0, name, root.view, delete_tree_access()));
        match link {
            Ok(link) => delete_key_object(link).expect("remove the link object"),
            Err(error) if error.code == 2 || error.code == 3 => {}
            Err(error) => panic!("open the link for cleanup: {error:?}"),
        }
    }

    fn has_value(reader: &Win32Registry, key: &RegistryKey, name: &str) -> bool {
        reader
            .values(key)
            .unwrap_or_else(|error| panic!("read {}: {error:?}", key.path))
            .iter()
            .any(|value| value.name == name)
    }

    /// A link can be planted where a leftover key is expected; deleting
    /// "through" it would delete whatever it points at.
    #[test]
    fn delete_tree_refuses_a_key_that_is_a_link_and_leaves_its_target() {
        let writer = Win32RegistryWriter::new();
        let reader = Win32Registry::new();
        let root = scratch_root("target");
        let real = root.child("Real");
        write_raw_value(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &real.path,
            "Sentinel",
            REG_SZ,
            &utf16_bytes("keep"),
        )
        .expect("seed the link target");
        create_symbolic_link(&root, "Link", &native_path(&real));
        let link = root.child("Link");
        // The fixture only means something if the link really resolves.
        assert!(
            has_value(&reader, &link, "Sentinel"),
            "the link must resolve to Real"
        );

        let error = writer
            .delete_tree(&link)
            .expect_err("a link must not be deleted through");
        assert!(error.message.contains("symbolic link"), "{error:?}");
        assert!(
            has_value(&reader, &real, "Sentinel"),
            "the target must be untouched"
        );
        assert!(
            has_value(&reader, &link, "Sentinel"),
            "the link itself must remain"
        );

        remove_symbolic_link(&root, "Link");
        writer.delete_tree(&root).expect("cleanup");
        assert!(!reader.key_exists(&root).expect("probe root"));
    }

    #[test]
    fn delete_tree_refuses_a_path_that_passes_through_a_link() {
        let writer = Win32RegistryWriter::new();
        let reader = Win32Registry::new();
        let root = scratch_root("ancestor");
        let leaf = root.child("Real").child("Leaf");
        write_raw_value(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &leaf.path,
            "Sentinel",
            REG_SZ,
            &utf16_bytes("keep"),
        )
        .expect("seed the real leaf");
        create_symbolic_link(&root, "Link", &native_path(&root.child("Real")));
        let through = root.child("Link").child("Leaf");
        assert!(
            has_value(&reader, &through, "Sentinel"),
            "the link must resolve to Real"
        );

        let error = writer
            .delete_tree(&through)
            .expect_err("a link in the middle of the path must be refused");
        assert!(error.message.contains("symbolic link"), "{error:?}");
        assert!(
            has_value(&reader, &leaf, "Sentinel"),
            "the real leaf must be untouched"
        );

        remove_symbolic_link(&root, "Link");
        writer.delete_tree(&root).expect("cleanup");
        assert!(!reader.key_exists(&root).expect("probe root"));
    }

    #[test]
    fn delete_tree_refuses_a_tree_with_a_link_inside_before_deleting_anything() {
        let writer = Win32RegistryWriter::new();
        let reader = Win32Registry::new();
        let root = scratch_root("inside");
        let victim = root.child("Victim");
        let target = root.child("Target");
        write_raw_value(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &victim.path,
            "Sentinel",
            REG_SZ,
            &utf16_bytes("keep"),
        )
        .expect("seed the victim");
        write_raw_value(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &target.path,
            "Leftover",
            REG_SZ,
            &utf16_bytes("junk"),
        )
        .expect("seed the target");
        create_symbolic_link(&target, "Hook", &native_path(&victim));
        assert!(
            has_value(&reader, &target.child("Hook"), "Sentinel"),
            "the link must resolve"
        );

        let error = writer
            .delete_tree(&target)
            .expect_err("a link inside the tree must refuse the whole tree");
        assert!(error.message.contains("symbolic link"), "{error:?}");
        assert!(
            has_value(&reader, &target, "Leftover"),
            "nothing of the refused tree may be deleted"
        );
        assert!(
            has_value(&reader, &victim, "Sentinel"),
            "the victim must be untouched"
        );

        remove_symbolic_link(&target, "Hook");
        writer.delete_tree(&root).expect("cleanup");
        assert!(!reader.key_exists(&root).expect("probe root"));
    }

    #[test]
    fn raw_values_keep_the_stored_type_and_unexpanded_bytes() {
        let reader = Win32Registry::new();
        let writer = Win32RegistryWriter::new();
        let root = scratch_root("raw");
        let key = root.child("Key");
        write_raw_value(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &key.path,
            "Path",
            REG_EXPAND_SZ,
            &utf16_bytes(r"%SystemRoot%\System32"),
        )
        .expect("seed REG_EXPAND_SZ");
        write_raw_value(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &key.path,
            "Flags",
            REG_DWORD,
            &0x0102_0304u32.to_le_bytes(),
        )
        .expect("seed REG_DWORD");

        let raw = reader.raw_values(&key).expect("read raw values");
        writer.delete_tree(&root).expect("cleanup");
        let expand = raw.iter().find(|value| value.name == "Path").expect("Path");
        assert_eq!(expand.kind, REG_EXPAND_SZ.0);
        assert_eq!(expand.bytes, utf16_bytes(r"%SystemRoot%\System32"));
        let dword = raw
            .iter()
            .find(|value| value.name == "Flags")
            .expect("Flags");
        assert_eq!(dword.kind, REG_DWORD.0);
        assert_eq!(dword.bytes, 0x0102_0304u32.to_le_bytes());
    }

    fn utf16_bytes(text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for unit in text.encode_utf16().chain(std::iter::once(0)) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }
}
