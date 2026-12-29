//! Windows security helpers: pipe DACL construction and client identity checks.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{
    GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::error::IpcError;

/// Default DACL for the engine pipe.
///
/// * `SY` SYSTEM: full control (service runs as SYSTEM).
/// * `BA` Built-in Administrators: full control.
/// * `IU` Interactive logon users: read/write on the pipe (required to talk).
///
/// Protected (`P`) so no inherited ACEs weaken it. Network logons are not
/// members of `IU`, and the pipe additionally sets `PIPE_REJECT_REMOTE_CLIENTS`.
pub const DEFAULT_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

/// Owned Win32 security descriptor built from an SDDL string.
pub struct SecurityDescriptor {
    ptr: *mut c_void,
}

// SAFETY: the pointer is an immutable Win32 security descriptor allocated by
// the OS; it is safe to share across threads and only freed on drop.
unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    /// Parses an SDDL string into a self-relative security descriptor.
    ///
    /// The SDDL must define an explicit DACL: an empty SDDL or a descriptor
    /// without a DACL would grant everyone access to the pipe.
    pub fn from_sddl(sddl: &str) -> Result<Self, IpcError> {
        let trimmed = sddl.trim();
        if trimmed.is_empty() || !trimmed.contains("D:") || trimmed.contains("NO_ACCESS_CONTROL") {
            return Err(IpcError::Security(
                "SDDL must define an explicit DACL".to_string(),
            ));
        }
        let mut wide: Vec<u16> = trimmed.encode_utf16().collect();
        wide.push(0);
        let mut sd: *mut c_void = std::ptr::null_mut();
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string; `sd` is a valid out pointer.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1, // SDDL_REVISION_1
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(IpcError::Security(format!(
                "invalid security descriptor: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { ptr: sd })
    }

    /// Raw pointer for `SECURITY_ATTRIBUTES::lpSecurityDescriptor`.
    pub fn as_ptr(&self) -> *mut c_void {
        self.ptr
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: pointer came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe {
                LocalFree(self.ptr);
            }
        }
    }
}

/// Builds a `SECURITY_ATTRIBUTES` value that references `sd`.
///
/// The returned struct borrows the descriptor; keep `sd` alive while it is used.
pub fn security_attributes(sd: &SecurityDescriptor) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    }
}

/// Returns the client process id for a connected server-side pipe handle.
///
/// The kernel fills this for the specific pipe instance, so it cannot be spoofed
/// by the client (unlike a pid sent in the message payload).
///
/// # Safety
///
/// `pipe_handle` must be a valid, open handle to the server end of a named
/// pipe instance (for example obtained from `NamedPipeServer::as_raw_handle`)
/// that stays open for the duration of the call.
pub unsafe fn client_process_id(pipe_handle: HANDLE) -> Result<u32, IpcError> {
    let mut pid: u32 = 0;
    // SAFETY: guaranteed by the caller; `pid` is a valid out pointer.
    let ok = unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut pid) };
    if ok == 0 {
        return Err(IpcError::Security(format!(
            "GetNamedPipeClientProcessId failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(pid)
}

/// Checks whether the process token of `pid` is elevated.
pub fn is_process_elevated(pid: u32) -> Result<bool, IpcError> {
    // SAFETY: all handles returned by Win32 are checked and closed below.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(IpcError::Security(format!(
                "OpenProcess({pid}) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        let open_err = std::io::Error::last_os_error();
        CloseHandle(process);
        if opened == 0 {
            return Err(IpcError::Security(format!(
                "OpenProcessToken({pid}) failed: {open_err}"
            )));
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned: u32 = 0;
        let queried = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        let query_err = std::io::Error::last_os_error();
        CloseHandle(token);
        if queried == 0 {
            return Err(IpcError::Security(format!(
                "GetTokenInformation({pid}) failed: {query_err}"
            )));
        }
        Ok(elevation.TokenIsElevated != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_sddl_is_valid() {
        let sd = SecurityDescriptor::from_sddl(DEFAULT_PIPE_SDDL).unwrap();
        assert!(!sd.as_ptr().is_null());
        let attrs = security_attributes(&sd);
        assert_eq!(
            attrs.nLength as usize,
            std::mem::size_of::<SECURITY_ATTRIBUTES>()
        );
        assert!(!attrs.lpSecurityDescriptor.is_null());
    }

    #[test]
    fn invalid_sddl_is_rejected() {
        assert!(SecurityDescriptor::from_sddl("this is not an sddl").is_err());
        // Empty / DACL-less descriptors would grant everyone access and must
        // never be accepted.
        assert!(SecurityDescriptor::from_sddl("").is_err());
        assert!(SecurityDescriptor::from_sddl("   ").is_err());
        assert!(SecurityDescriptor::from_sddl("O:SY").is_err());
        assert!(SecurityDescriptor::from_sddl("D:NO_ACCESS_CONTROL").is_err());
    }

    #[test]
    fn elevation_of_own_process_is_readable() {
        // Must not fail; the actual boolean depends on how tests were launched.
        let elevated = is_process_elevated(std::process::id()).unwrap();
        let _ = elevated;
    }

    #[test]
    fn elevation_of_nonexistent_process_fails() {
        assert!(is_process_elevated(u32::MAX).is_err());
    }
}
