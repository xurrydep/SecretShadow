//! Authenticode signature verification via `WinVerifyTrust`.
//!
//! Design choices:
//! * Verification is offline-friendly: certificate revocation checks are
//!   disabled and URL retrieval is restricted to the local cache
//!   (`WTD_CACHE_ONLY_URL_RETRIEVAL`), so analysing a file never triggers a
//!   silent network request.
//! * `Valid` therefore means: the embedded signature is cryptographically
//!   intact and the certificate chain is trusted on this machine using local
//!   certificate stores/cache. Revocation is *not* evaluated.
//! * Only the embedded (Authenticode) signature is checked; catalog-signed
//!   files report `NotSigned` for the embedded signature.
//! * The signer name is read from the first signer certificate of the embedded
//!   PKCS#7 signature. Failure to read the name never changes the status.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Result of an Authenticode check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Signature intact and chain trusted locally.
    Valid,
    /// No embedded Authenticode signature.
    NotSigned,
    /// Signature present but cryptographically invalid (tampered/mismatch).
    Invalid,
    /// Signature intact but chain is not trusted (unknown root, expired...).
    Untrusted,
    /// Verification could not be completed (unsupported file type, error).
    Unverified,
}

impl SignatureStatus {
    /// Stable string stored in `file_analysis.signature_status` and API payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            SignatureStatus::Valid => "valid",
            SignatureStatus::NotSigned => "not_signed",
            SignatureStatus::Invalid => "invalid",
            SignatureStatus::Untrusted => "untrusted",
            SignatureStatus::Unverified => "unverified",
        }
    }
}

/// Signature verification outcome for one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    /// Signer subject simple display name, when it could be extracted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Raw HRESULT as `0x........` for diagnostics (never shown as a verdict).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_status: Option<String>,
    /// True when the certificate chain is evaluated with local cache only.
    pub offline_chain: bool,
}

impl SignatureInfo {
    fn unverified(hresult: Option<i32>) -> Self {
        Self {
            status: SignatureStatus::Unverified,
            signer: None,
            trust_status: hresult.map(format_hresult),
            offline_chain: true,
        }
    }
}

fn format_hresult(code: i32) -> String {
    format!("0x{:08X}", code as u32)
}

/// Convenience alias for `ss_service` wiring.
pub type Result<T> = std::result::Result<T, std::io::Error>;

/// Verifies the embedded Authenticode signature of `path`.
///
/// Missing files and I/O errors are returned as `Unverified` with no signer;
/// this function never panics and never performs network requests.
pub fn verify_file(path: &Path) -> SignatureInfo {
    if !path.is_file() {
        return SignatureInfo::unverified(None);
    }
    platform::verify(path)
}

/// Maps a raw `WinVerifyTrust` HRESULT to a [`SignatureStatus`].
/// Kept platform independent so it can be unit-tested everywhere.
pub fn classify_hresult(code: i32) -> SignatureStatus {
    let u = code as u32;
    match u {
        0x0000_0000 => SignatureStatus::Valid,
        // No signature / not a signed subject.
        0x800B_0100 | 0x800B_0003 | 0x800B_0001 => SignatureStatus::NotSigned,
        // Digest mismatch, corrupted or wrongly used signature.
        0x8009_6010 | 0x8009_6004 | 0x800B_0110 | 0x8009_6019 => SignatureStatus::Invalid,
        // Chain / trust failures.
        0x800B_0109 | 0x800B_010A | 0x800B_010D | 0x800B_0101 | 0x800B_010C | 0x800B_010E
        | 0x800B_0111 | 0x800B_0112 | 0x8009_2026 => SignatureStatus::Untrusted,
        _ => SignatureStatus::Unverified,
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CertCloseStore,
        CertCompareCertificateName, CertDuplicateCertificateContext, CertEnumCertificatesInStore,
        CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose, CryptQueryObject,
        HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_UICONTEXT,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE, WinVerifyTrustEx,
    };

    use crate::{SignatureInfo, classify_hresult};

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn verify(path: &Path) -> SignatureInfo {
        let path_w = wide(path);
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path_w.as_ptr(),
            hFile: null_mut(),
            pgKnownSubject: null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: null_mut(),
            pSIPClientData: null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: windows_sys::Win32::Security::WinTrust::WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: null_mut(),
            pwszURLReference: null_mut(),
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL
                | WTD_REVOCATION_CHECK_NONE
                | WTD_DISABLE_MD2_MD4,
            dwUIContext: 0 as WINTRUST_DATA_UICONTEXT,
            pSignatureSettings: null_mut(),
        };

        // WinVerifyTrustEx mutates the GUID? It takes a *mut GUID; use a copy.
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let hresult = unsafe { WinVerifyTrustEx(null_mut(), &mut action, &mut data) };

        // Always release the state data allocated by the VERIFY call. The
        // close call's return value is ignored; the verdict is the first one.
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            let _ = WinVerifyTrustEx(null_mut(), &mut action, &mut data);
        }

        let status = classify_hresult(hresult);
        let signer = match status {
            crate::SignatureStatus::NotSigned => None,
            _ => extract_signer(&path_w),
        };
        SignatureInfo {
            status,
            signer,
            trust_status: Some(crate::format_hresult(hresult)),
            offline_chain: true,
        }
    }

    /// Extracts the simple display name of the first signer certificate.
    fn extract_signer(path_w: &[u16]) -> Option<String> {
        unsafe {
            let mut encoding: u32 = 0;
            let mut content_type: u32 = 0;
            let mut format_type: u32 = 0;
            let mut store: HCERTSTORE = null_mut();
            let mut msg: *mut c_void = null_mut();
            let mut context: *mut c_void = null_mut();

            let ok = CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                path_w.as_ptr() as *const c_void,
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &mut encoding,
                &mut content_type,
                &mut format_type,
                &mut store,
                &mut msg,
                &mut context,
            );
            if ok == 0 || store.is_null() || msg.is_null() {
                if !store.is_null() {
                    CertCloseStore(store, 0);
                }
                if !msg.is_null() {
                    CryptMsgClose(msg as *const c_void);
                }
                return None;
            }

            let signer = read_signer_name(store);
            CryptMsgClose(msg as *const c_void);
            let _ = (&encoding, &content_type, &format_type, &context);
            CertCloseStore(store, 0);
            signer
        }
    }

    /// Reads the simple display name of the signer (leaf) certificate from the
    /// certificates embedded in the PKCS#7 message store.
    ///
    /// The leaf certificate is the one whose subject is not the issuer of any
    /// other certificate in the same store. If that cannot be determined (for
    /// example a self-signed signature) the first certificate is used.
    unsafe fn read_signer_name(store: HCERTSTORE) -> Option<String> {
        unsafe {
            // Keep duplicated contexts alive while enumerating.
            let mut certs: Vec<*mut CERT_CONTEXT> = Vec::new();
            let mut current = CertEnumCertificatesInStore(store, null());
            while !current.is_null() && certs.len() < 32 {
                certs.push(CertDuplicateCertificateContext(current));
                current = CertEnumCertificatesInStore(store, current);
            }
            let result = select_leaf(&certs).and_then(read_display_name);
            for cert in certs {
                if !cert.is_null() {
                    CertFreeCertificateContext(cert);
                }
            }
            result
        }
    }

    /// Picks the leaf certificate: a certificate that does not issue any other
    /// certificate in `certs`.
    fn select_leaf(certs: &[*mut CERT_CONTEXT]) -> Option<*mut CERT_CONTEXT> {
        if certs.is_empty() {
            return None;
        }
        let first = *certs.first()?;
        for &candidate in certs {
            if candidate.is_null() {
                continue;
            }
            // SAFETY: contexts come from CertDuplicateCertificateContext and
            // are valid until freed by the caller.
            let (subject, subject_len) = unsafe {
                let info = (*candidate).pCertInfo;
                if info.is_null() {
                    continue;
                }
                (
                    (*info).Subject.pbData as *const c_void,
                    (*info).Subject.cbData,
                )
            };
            let _ = subject_len;
            let mut is_issuer = false;
            for &other in certs {
                if other.is_null() || std::ptr::eq(candidate, other) {
                    continue;
                }
                let same_name = unsafe {
                    let info = (*other).pCertInfo;
                    if info.is_null() {
                        continue;
                    }
                    let mut subject_blob = (*info).Subject;
                    subject_blob.pbData = subject as *mut u8;
                    subject_blob.cbData = subject_len;
                    CertCompareCertificateName(
                        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                        &(*info).Issuer,
                        &subject_blob,
                    ) != 0
                };
                if same_name {
                    is_issuer = true;
                    break;
                }
            }
            if !is_issuer {
                return Some(candidate);
            }
        }
        Some(first)
    }

    fn read_display_name(cert: *mut CERT_CONTEXT) -> Option<String> {
        unsafe {
            let len = CertGetNameStringW(
                cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null(),
                null_mut(),
                0,
            );
            if !(1..=2048).contains(&len) {
                return None;
            }
            let mut name_buf = vec![0u16; len as usize];
            let copied = CertGetNameStringW(
                cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null(),
                name_buf.as_mut_ptr(),
                len,
            );
            if copied <= 1 {
                return None;
            }
            name_buf.truncate((copied - 1) as usize);
            let text = String::from_utf16_lossy(&name_buf).trim().to_string();
            if text.is_empty() { None } else { Some(text) }
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use std::path::Path;

    use crate::SignatureInfo;

    pub fn verify(_path: &Path) -> SignatureInfo {
        SignatureInfo::unverified(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn hresult_classification_covers_common_cases() {
        assert_eq!(classify_hresult(0), SignatureStatus::Valid);
        assert_eq!(
            classify_hresult(0x800B0100u32 as i32),
            SignatureStatus::NotSigned
        );
        assert_eq!(
            classify_hresult(0x800B0003u32 as i32),
            SignatureStatus::NotSigned
        );
        assert_eq!(
            classify_hresult(0x80096010u32 as i32),
            SignatureStatus::Invalid
        );
        assert_eq!(
            classify_hresult(0x800B0109u32 as i32),
            SignatureStatus::Untrusted
        );
        assert_eq!(
            classify_hresult(0x800B0101u32 as i32),
            SignatureStatus::Untrusted
        );
        assert_eq!(
            classify_hresult(0x80004005u32 as i32),
            SignatureStatus::Unverified
        );
    }

    #[test]
    fn missing_file_is_unverified() {
        let info = verify_file(Path::new(r"C:\does\not\exist\nope.exe"));
        assert_eq!(info.status, SignatureStatus::Unverified);
        assert!(info.signer.is_none());
    }

    #[test]
    fn unsigned_text_file_is_not_signed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.txt");
        std::fs::write(&path, b"hello world").unwrap();
        let info = verify_file(&path);
        assert_eq!(info.status, SignatureStatus::NotSigned, "info: {info:?}");
        assert!(info.signer.is_none());
        assert!(info.offline_chain);
    }

    #[test]
    fn system_binaries_verify_as_expected() {
        // These tests exercise the real WinVerifyTrust path on Windows. If the
        // binaries are absent (non-Windows, unusual image) they are skipped.
        let candidates: [PathBuf; 6] = [
            PathBuf::from(r"C:\Windows\System32\kernel32.dll"),
            PathBuf::from(r"C:\Windows\System32\where.exe"),
            PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            PathBuf::from(r"C:\Windows\explorer.exe"),
            PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            PathBuf::from(r"C:\Windows\System32\notepad.exe"),
        ];
        let mut checked = 0;
        let mut valid = 0;
        for path in &candidates {
            if !path.is_file() {
                continue;
            }
            checked += 1;
            let info = verify_file(path);
            eprintln!("{path:?} => {info:?}");
            if info.status == SignatureStatus::Valid {
                valid += 1;
                assert!(
                    info.signer.as_deref().is_some_and(|s| !s.is_empty()),
                    "{path:?} signer name should be extracted: {info:?}"
                );
            }
        }
        if checked == 0 {
            eprintln!("no system binaries available; skipping WinVerifyTrust positive test");
        } else {
            assert!(
                valid > 0,
                "at least one system binary should have a valid embedded signature"
            );
        }
    }

    #[test]
    fn tampered_pe_signature_is_not_valid() {
        // Copy a signed system binary and flip one byte in the middle of the
        // image; the embedded signature must no longer verify as Valid.
        let source = PathBuf::from(r"C:\Windows\System32\kernel32.dll");
        if !source.is_file() {
            eprintln!("kernel32.dll not available; skipping tamper test");
            return;
        }
        let original = verify_file(&source);
        if original.status != SignatureStatus::Valid {
            eprintln!(
                "kernel32.dll is not validly signed on this machine ({original:?}); skipping"
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let tampered = dir.path().join("tampered.exe");
        let mut bytes = std::fs::read(&source).unwrap();
        let len = bytes.len();
        if len < 4096 {
            return;
        }
        // Flip a byte well inside the image (not in the certificate table at the end).
        bytes[len / 3] ^= 0xFF;
        std::fs::write(&tampered, &bytes).unwrap();
        let info = verify_file(&tampered);
        assert_ne!(
            info.status,
            SignatureStatus::Valid,
            "tampered copy must not verify: {info:?}"
        );
        assert!(
            matches!(
                info.status,
                SignatureStatus::Invalid | SignatureStatus::Untrusted
            ),
            "unexpected status for tampered copy: {info:?}"
        );
    }
}
