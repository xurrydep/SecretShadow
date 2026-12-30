//! Magic bytes detection and file format taxonomy.
//!
//! Detection is signature-first: the real type is decided from content, then
//! compared with the file extension by the analysis orchestrator. The table is
//! intentionally small and explicit; unknown content is classified as
//! `unknown_binary`, `text` or `empty` and never produces a verdict by itself.

use serde::{Deserialize, Serialize};

/// Number of leading bytes the detector inspects. Callers should pass at least
/// this many bytes (or the whole file when it is shorter).
pub const MAGIC_PROBE_BYTES: usize = 4096;

/// Content level format family decided from magic bytes / structural probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatKind {
    Pe,
    Zip,
    SevenZip,
    Rar,
    Gzip,
    Bzip2,
    Xz,
    Tar,
    Cab,
    Iso,
    Ole,
    Pdf,
    Rtf,
    Lnk,
    UrlShortcut,
    Xml,
    Html,
    Sqlite,
    Elf,
    MachO,
    Png,
    Jpeg,
    Gif,
    Bmp,
    Webp,
    Ico,
    Mp3,
    Mp4,
    Avi,
    Mkv,
    Wav,
    Ogg,
    Flac,
    Text,
    UnknownBinary,
    Empty,
}

impl FormatKind {
    /// Stable identifier used in API/DB payloads (`real_type` / `format`).
    pub const fn id(self) -> &'static str {
        match self {
            FormatKind::Pe => "pe",
            FormatKind::Zip => "zip",
            FormatKind::SevenZip => "7z",
            FormatKind::Rar => "rar",
            FormatKind::Gzip => "gzip",
            FormatKind::Bzip2 => "bzip2",
            FormatKind::Xz => "xz",
            FormatKind::Tar => "tar",
            FormatKind::Cab => "cab",
            FormatKind::Iso => "iso",
            FormatKind::Ole => "ole",
            FormatKind::Pdf => "pdf",
            FormatKind::Rtf => "rtf",
            FormatKind::Lnk => "lnk",
            FormatKind::UrlShortcut => "url",
            FormatKind::Xml => "xml",
            FormatKind::Html => "html",
            FormatKind::Sqlite => "sqlite",
            FormatKind::Elf => "elf",
            FormatKind::MachO => "macho",
            FormatKind::Png => "png",
            FormatKind::Jpeg => "jpeg",
            FormatKind::Gif => "gif",
            FormatKind::Bmp => "bmp",
            FormatKind::Webp => "webp",
            FormatKind::Ico => "ico",
            FormatKind::Mp3 => "mp3",
            FormatKind::Mp4 => "mp4",
            FormatKind::Avi => "avi",
            FormatKind::Mkv => "matroska",
            FormatKind::Wav => "wav",
            FormatKind::Ogg => "ogg",
            FormatKind::Flac => "flac",
            FormatKind::Text => "text",
            FormatKind::UnknownBinary => "unknown_binary",
            FormatKind::Empty => "empty",
        }
    }

    /// Best-effort MIME type for the detected family.
    pub const fn mime_type(self) -> &'static str {
        match self {
            FormatKind::Pe => "application/vnd.microsoft.portable-executable",
            FormatKind::Zip => "application/zip",
            FormatKind::SevenZip => "application/x-7z-compressed",
            FormatKind::Rar => "application/vnd.rar",
            FormatKind::Gzip => "application/gzip",
            FormatKind::Bzip2 => "application/x-bzip2",
            FormatKind::Xz => "application/x-xz",
            FormatKind::Tar => "application/x-tar",
            FormatKind::Cab => "application/vnd.ms-cab-compressed",
            FormatKind::Iso => "application/x-iso9660-image",
            FormatKind::Ole => "application/x-ole-storage",
            FormatKind::Pdf => "application/pdf",
            FormatKind::Rtf => "application/rtf",
            FormatKind::Lnk => "application/x-ms-shortcut",
            FormatKind::UrlShortcut => "application/x-mswinurl",
            FormatKind::Xml => "application/xml",
            FormatKind::Html => "text/html",
            FormatKind::Sqlite => "application/vnd.sqlite3",
            FormatKind::Elf => "application/x-elf",
            FormatKind::MachO => "application/x-mach-binary",
            FormatKind::Png => "image/png",
            FormatKind::Jpeg => "image/jpeg",
            FormatKind::Gif => "image/gif",
            FormatKind::Bmp => "image/bmp",
            FormatKind::Webp => "image/webp",
            FormatKind::Ico => "image/x-icon",
            FormatKind::Mp3 => "audio/mpeg",
            FormatKind::Mp4 => "video/mp4",
            FormatKind::Avi => "video/x-msvideo",
            FormatKind::Mkv => "video/x-matroska",
            FormatKind::Wav => "audio/wav",
            FormatKind::Ogg => "application/ogg",
            FormatKind::Flac => "audio/flac",
            FormatKind::Text => "text/plain",
            FormatKind::UnknownBinary => "application/octet-stream",
            FormatKind::Empty => "application/x-empty",
        }
    }

    /// True when the family is plain text content (including XML/HTML/URL).
    pub const fn is_text(self) -> bool {
        matches!(
            self,
            FormatKind::Text
                | FormatKind::Xml
                | FormatKind::Html
                | FormatKind::UrlShortcut
                | FormatKind::Rtf
        )
    }

    /// True when the family is an archive/container format.
    pub const fn is_archive(self) -> bool {
        matches!(
            self,
            FormatKind::Zip
                | FormatKind::SevenZip
                | FormatKind::Rar
                | FormatKind::Gzip
                | FormatKind::Bzip2
                | FormatKind::Xz
                | FormatKind::Tar
                | FormatKind::Cab
        )
    }
}

/// Outcome of magic bytes detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Detection {
    pub kind: FormatKind,
    /// Offset of the first recognised signature, when relevant (e.g. PDF header).
    pub signature_offset: Option<usize>,
}

impl Detection {
    fn at(kind: FormatKind, offset: usize) -> Self {
        Self {
            kind,
            signature_offset: Some(offset),
        }
    }

    fn plain(kind: FormatKind) -> Self {
        Self {
            kind,
            signature_offset: None,
        }
    }
}

/// Detects the content family from the leading bytes of a file.
///
/// `bytes` should contain at least [`MAGIC_PROBE_BYTES`] bytes when available;
/// shorter slices are handled without panicking.
pub fn detect(bytes: &[u8]) -> Detection {
    if bytes.is_empty() {
        return Detection::plain(FormatKind::Empty);
    }

    // --- Executables / containers -----------------------------------------
    if bytes.len() >= 2 && &bytes[..2] == b"MZ" && is_pe(bytes) {
        return Detection::at(FormatKind::Pe, 0);
    }
    if is_zip(bytes) {
        return Detection::at(FormatKind::Zip, 0);
    }
    if bytes.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Detection::at(FormatKind::SevenZip, 0);
    }
    if bytes.starts_with(b"Rar!\x1A\x07") {
        return Detection::at(FormatKind::Rar, 0);
    }
    if bytes.starts_with(&[0x1F, 0x8B]) {
        return Detection::at(FormatKind::Gzip, 0);
    }
    if bytes.starts_with(b"BZh") && bytes.len() >= 4 && matches!(bytes[3], b'1'..=b'9') {
        return Detection::at(FormatKind::Bzip2, 0);
    }
    if bytes.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return Detection::at(FormatKind::Xz, 0);
    }
    if bytes.starts_with(b"MSCF") {
        return Detection::at(FormatKind::Cab, 0);
    }
    if bytes.len() >= 262 && &bytes[257..262] == b"ustar" {
        return Detection::at(FormatKind::Tar, 0);
    }
    if bytes.len() > 0x8001 + 5 && &bytes[0x8001..0x8006] == b"CD001" {
        return Detection::at(FormatKind::Iso, 0x8001);
    }
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Detection::at(FormatKind::Ole, 0);
    }
    if bytes.starts_with(&[0x4C, 0x00, 0x00, 0x00])
        && bytes.len() >= 20
        && bytes[4..20]
            == [
                0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x46,
            ]
    {
        return Detection::at(FormatKind::Lnk, 0);
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return Detection::at(FormatKind::Sqlite, 0);
    }
    if bytes.starts_with(b"\x7FELF") {
        return Detection::at(FormatKind::Elf, 0);
    }
    if let Some(offset) = pdf_header_offset(bytes) {
        return Detection::at(FormatKind::Pdf, offset);
    }
    if bytes.starts_with(b"{\\rtf") {
        return Detection::at(FormatKind::Rtf, 0);
    }
    if is_macho(bytes) {
        return Detection::at(FormatKind::MachO, 0);
    }

    // --- Media -------------------------------------------------------------
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Detection::at(FormatKind::Png, 0);
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Detection::at(FormatKind::Jpeg, 0);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Detection::at(FormatKind::Gif, 0);
    }
    if bytes.len() >= 18 && &bytes[..2] == b"BM" {
        // "BM" alone is weak; accept only plausible DIB header sizes.
        let dib = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
        if matches!(dib, 12 | 40 | 52 | 56 | 64 | 108 | 124) {
            return Detection::at(FormatKind::Bmp, 0);
        }
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Detection::at(FormatKind::Webp, 0);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Detection::at(FormatKind::Wav, 0);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"AVI " {
        return Detection::at(FormatKind::Avi, 0);
    }
    if bytes.len() >= 8 && bytes[..8] == [0x1A, 0x45, 0xDF, 0xA3, 0x93, 0x42, 0x82, 0x88] {
        return Detection::at(FormatKind::Mkv, 0);
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return Detection::at(FormatKind::Ico, 0);
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Detection::at(FormatKind::Mp4, 0);
    }
    if bytes.starts_with(b"OggS") {
        return Detection::at(FormatKind::Ogg, 0);
    }
    if bytes.starts_with(b"fLaC") {
        return Detection::at(FormatKind::Flac, 0);
    }
    // --- Textual content ---------------------------------------------------
    if let Some(text) = decode_text_prefix(bytes) {
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        let lower_start: String = trimmed
            .chars()
            .take(256)
            .collect::<String>()
            .to_ascii_lowercase();
        if lower_start.starts_with("[internetshortcut]") {
            return Detection::at(FormatKind::UrlShortcut, 0);
        }
        if lower_start.starts_with("windows registry editor version")
            || lower_start.starts_with("regedit4")
        {
            return Detection::at(FormatKind::Text, 0);
        }
        if lower_start.starts_with("<!doctype html") || lower_start.starts_with("<html") {
            return Detection::at(FormatKind::Html, 0);
        }
        if trimmed.starts_with("<?xml") {
            return Detection::at(FormatKind::Xml, 0);
        }
        return Detection::at(FormatKind::Text, 0);
    }

    // --- MP3 (checked after text because `FF FE` collides with the UTF-16LE
    // byte order mark) -----------------------------------------------------
    if bytes.len() >= 4 && &bytes[..3] == b"ID3" && &bytes[3..4] == b"\x03" {
        return Detection::at(FormatKind::Mp3, 0);
    }
    // MPEG audio frame sync (11 bits set) with a non-reserved version.
    if bytes.len() >= 2
        && bytes[0] == 0xFF
        && (bytes[1] & 0xE0) == 0xE0
        && (bytes[1] & 0x18) != 0x08
    {
        return Detection::at(FormatKind::Mp3, 0);
    }

    Detection::plain(FormatKind::UnknownBinary)
}

/// Finds a `%PDF-` header in the first 1024 bytes (the PDF spec allows leading
/// junk before the header).
pub fn pdf_header_offset(bytes: &[u8]) -> Option<usize> {
    let limit = bytes.len().min(1024);
    bytes[..limit]
        .windows(5)
        .position(|window| window == b"%PDF-")
}

fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
}

fn is_macho(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(..4),
        Some([0xFE, 0xED, 0xFA, 0xCE])
            | Some([0xFE, 0xED, 0xFA, 0xCF])
            | Some([0xCE, 0xFA, 0xED, 0xFE])
            | Some([0xCF, 0xFA, 0xED, 0xFE])
            | Some([0xCA, 0xFE, 0xBA, 0xBE])
    )
}

/// Checks `MZ` + valid `e_lfanew` + `PE\0\0` signature.
pub fn is_pe(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return false;
    }
    let lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    // The PE signature must be inside the file and leave room for COFF header.
    lfanew >= 0x40
        && lfanew.saturating_add(24) <= bytes.len()
        && &bytes[lfanew..lfanew + 4] == b"PE\0\0"
}

/// Returns the offset of the PE header for a valid PE, if any.
pub fn pe_header_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return None;
    }
    let lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if lfanew >= 0x40 && lfanew.saturating_add(24) <= bytes.len() {
        Some(lfanew)
    } else {
        None
    }
}

/// Heuristic binary/text split for content without a known signature.
///
/// Text is accepted when the prefix is valid UTF-8 (after optional BOM removal
/// for UTF-8) or UTF-16 with BOM, contains no NUL bytes and no excessive share
/// of control characters.
fn decode_text_prefix(bytes: &[u8]) -> Option<String> {
    // UTF-16 BOMs
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        return decode_utf16(&bytes[2..], true);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        return decode_utf16(&bytes[2..], false);
    }
    let sample = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    // Only the first chunk decides; incomplete multi-byte sequences at the probe
    // boundary are tolerated by trimming up to 3 trailing bytes. Invalid bytes
    // are rejected outright.
    let cut = sample.len().min(MAGIC_PROBE_BYTES);
    let mut end = cut;
    let text = loop {
        match std::str::from_utf8(&sample[..end]) {
            Ok(text) => break text,
            Err(err) => {
                if err.error_len().is_none() && end == cut && cut < sample.len() && end > 0 {
                    end -= 1;
                    continue;
                }
                if err.error_len().is_none() && end == sample.len() && err.valid_up_to() > 0 {
                    break std::str::from_utf8(&sample[..err.valid_up_to()]).ok()?;
                }
                return None;
            }
        }
    };
    let mut controls = 0usize;
    let mut total = 0usize;
    for ch in text.chars() {
        total += 1;
        if ch == '\0' {
            return None;
        }
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t' | '\u{0C}') {
            controls += 1;
        }
    }
    if total == 0 || controls * 20 > total {
        return None;
    }
    Some(text.to_string())
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> Option<String> {
    let sample = &bytes[..bytes.len().min(MAGIC_PROBE_BYTES)];
    let units: Vec<u16> = sample
        .chunks_exact(2)
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    if units.is_empty() {
        return None;
    }
    let mut controls = 0usize;
    let mut text = String::new();
    let mut decoded = 0usize;
    for ch in char::decode_utf16(units) {
        match ch {
            Ok(c) => {
                if c == '\0' {
                    return None;
                }
                if c.is_control() && !matches!(c, '\n' | '\r' | '\t') {
                    controls += 1;
                }
                text.push(c);
                decoded += 1;
            }
            Err(_) => break,
        }
    }
    if decoded == 0 || controls * 20 > decoded {
        return None;
    }
    Some(text)
}

/// Shannon entropy of `data` in bits per byte (`0.0`..=`8.0`).
/// Empty input returns `0.0`.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Normalises a file extension to lowercase without the leading dot.
/// Returns `None` for files without an extension.
pub fn normalize_extension(ext: &str) -> Option<String> {
    let trimmed = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 16
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(trimmed)
}

/// Extracts and normalises the extension from a file name or path.
pub fn extension_of(path: &str) -> Option<String> {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() && ext.is_empty() {
        return None;
    }
    normalize_extension(ext)
}

/// Extension categories used for routing and mismatch detection.
pub const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "msstyles", "acm", "ax", "mui",
    "pif",
];
pub const SCRIPT_EXTENSIONS: &[&str] = &[
    "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "reg",
    "py", "pyw", "sh", "bash", "pl", "rb", "php", "sct", "inf",
];
pub const OOXML_EXTENSIONS: &[&str] = &[
    "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xlsb", "xltx", "xltm", "pptx", "pptm", "potx",
    "potm", "ppsx", "ppsm",
];
pub const MSIX_EXTENSIONS: &[&str] = &[
    "msix",
    "appx",
    "msixbundle",
    "appxbundle",
    "msixupload",
    "appxupload",
];

/// True when `ext` (normalised) is a Windows executable image extension.
pub fn is_executable_extension(ext: &str) -> bool {
    EXECUTABLE_EXTENSIONS.contains(&ext)
}

/// True when `ext` (normalised) is a script / text command format we analyse.
pub fn is_script_extension(ext: &str) -> bool {
    SCRIPT_EXTENSIONS.contains(&ext)
}

/// True when `ext` (normalised) belongs to an OOXML Office document.
pub fn is_ooxml_extension(ext: &str) -> bool {
    OOXML_EXTENSIONS.contains(&ext)
}

/// True when `ext` (normalised) belongs to an MSIX/APPX package.
pub fn is_msix_extension(ext: &str) -> bool {
    MSIX_EXTENSIONS.contains(&ext)
}

/// Content families accepted for a known extension. `None` means the extension
/// has no expectation (unknown or extension-less files never mismatch).
pub fn expected_kinds(ext: &str) -> Option<&'static [FormatKind]> {
    use FormatKind::*;
    Some(match ext {
        e if is_executable_extension(e) => &[Pe],
        // OLE compound files: legacy Office and Windows Installer databases.
        "msi" | "msp" | "mst" | "doc" | "dot" | "xls" | "xlt" | "xla" | "xlsb" | "ppt" | "pot"
        | "pps" | "ppa" | "msg" | "ole" | "pub" | "vsd" | "mpp" => &[Ole],
        e if is_ooxml_extension(e) || is_msix_extension(e) => &[Zip],
        "zip" | "jar" | "apk" | "xpi" | "nupkg" | "odt" | "ods" | "odp" | "epub" | "whl"
        | "vsix" => &[Zip],
        "7z" => &[SevenZip],
        "rar" => &[Rar],
        "gz" | "tgz" | "gzip" => &[Gzip],
        "bz2" | "tbz2" => &[Bzip2],
        "xz" | "txz" => &[Xz],
        "tar" => &[Tar],
        "cab" => &[Cab],
        "iso" | "img" => &[Iso],
        "pdf" => &[Pdf],
        "rtf" => &[Rtf],
        "lnk" => &[Lnk],
        "url" | "website" | "webloc" => &[UrlShortcut],
        "xml" | "xaml" | "xsl" | "xslt" | "svg" => &[Xml, Text],
        "html" | "htm" | "xhtml" | "mht" | "mhtml" => &[Html, Text, Xml],
        "txt" | "log" | "csv" | "tsv" | "json" | "md" | "ini" | "cfg" | "conf" | "yaml" | "yml"
        | "toml" | "nfo" | "diz" | "eml" | "lst" => &[Text, Xml, Html, UrlShortcut],
        e if is_script_extension(e) => &[Text, Xml, Html],
        "png" | "apng" => &[Png],
        "jpg" | "jpeg" | "jpe" | "jfif" => &[Jpeg],
        "gif" => &[Gif],
        "bmp" | "dib" => &[Bmp],
        "webp" => &[Webp],
        "ico" => &[Ico],
        "mp3" => &[Mp3],
        "mp4" | "m4v" | "m4a" | "mov" | "3gp" => &[Mp4],
        "avi" => &[Avi],
        "mkv" | "webm" => &[Mkv],
        "wav" => &[Wav],
        "ogg" | "oga" | "ogv" => &[Ogg],
        "flac" => &[Flac],
        "db" | "sqlite" | "sqlite3" | "s3db" => &[Sqlite],
        "elf" | "so" => &[Elf],
        _ => return None,
    })
}

/// Interprets `expected_kinds` for a detected kind, treating generic `Text`
/// expectations as any textual content family.
pub fn extension_matches(ext: &str, detected: FormatKind) -> Option<bool> {
    let expected = expected_kinds(ext)?;
    if detected.is_text() && expected.contains(&FormatKind::Text) {
        return Some(true);
    }
    Some(expected.contains(&detected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_empty_and_text_and_binary() {
        assert_eq!(detect(b"").kind, FormatKind::Empty);
        assert_eq!(detect(b"hello world\n").kind, FormatKind::Text);
        assert_eq!(
            detect(&[0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD]).kind,
            FormatKind::UnknownBinary
        );
        assert_eq!(detect(b"<?xml version=\"1.0\"?><a/>").kind, FormatKind::Xml);
        assert_eq!(
            detect(b"<!DOCTYPE html><html></html>").kind,
            FormatKind::Html
        );
        assert_eq!(
            detect(b"[InternetShortcut]\r\nURL=https://x\r\n").kind,
            FormatKind::UrlShortcut
        );
        let utf16le = [0xFF, 0xFE, b'h', 0, b'i', 0];
        assert_eq!(detect(&utf16le).kind, FormatKind::Text);
    }

    #[test]
    fn detects_pe_only_with_pe_header() {
        let mut buf = vec![0u8; 0x100];
        buf[..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert_eq!(detect(&buf).kind, FormatKind::Pe);
        assert!(is_pe(&buf));
        assert_eq!(detect(&buf[..0x82]).kind, FormatKind::UnknownBinary);
        // MZ without PE header stays unknown.
        let mut dos = vec![0u8; 128];
        dos[..2].copy_from_slice(b"MZ");
        assert_eq!(detect(&dos).kind, FormatKind::UnknownBinary);
    }

    #[test]
    fn detects_containers_and_signatures() {
        assert_eq!(detect(b"PK\x03\x04rest").kind, FormatKind::Zip);
        assert_eq!(detect(b"PK\x05\x06").kind, FormatKind::Zip);
        assert_eq!(detect(b"7z\xBC\xAF\x27\x1C").kind, FormatKind::SevenZip);
        assert_eq!(detect(b"Rar!\x1A\x07\x00").kind, FormatKind::Rar);
        assert_eq!(detect(&[0x1F, 0x8B, 0x08, 0x00]).kind, FormatKind::Gzip);
        assert_eq!(detect(b"{\\rtf1 hello}").kind, FormatKind::Rtf);
        assert_eq!(detect(b"%PDF-1.7\n...").kind, FormatKind::Pdf);
        assert_eq!(detect(b"junk%PDF-1.4\n").kind, FormatKind::Pdf);
        assert_eq!(detect(b"junk%PDF-1.4\n").signature_offset, Some(4));
        assert_eq!(detect(b"SQLite format 3\0rest").kind, FormatKind::Sqlite);
        assert_eq!(
            detect(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]).kind,
            FormatKind::Elf
        );
        let mut lnk = vec![0u8; 0x60];
        lnk[..4].copy_from_slice(&[0x4C, 0x00, 0x00, 0x00]);
        lnk[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        assert_eq!(detect(&lnk).kind, FormatKind::Lnk);
        assert_eq!(
            detect(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0]).kind,
            FormatKind::Ole
        );
        let mut iso = vec![0u8; 0x9000];
        iso[0x8001..0x8006].copy_from_slice(b"CD001");
        assert_eq!(detect(&iso).kind, FormatKind::Iso);
        let mut tar = vec![0u8; 300];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(detect(&tar).kind, FormatKind::Tar);
    }

    #[test]
    fn detects_media_signatures() {
        assert_eq!(
            detect(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0]).kind,
            FormatKind::Png
        );
        assert_eq!(detect(&[0xFF, 0xD8, 0xFF, 0xE0]).kind, FormatKind::Jpeg);
        assert_eq!(detect(b"GIF89a...").kind, FormatKind::Gif);
        assert_eq!(
            detect(b"RIFF\x10\x00\x00\x00WEBPVP8 ").kind,
            FormatKind::Webp
        );
        assert_eq!(
            detect(b"RIFF\x10\x00\x00\x00WAVEfmt ").kind,
            FormatKind::Wav
        );
        assert_eq!(detect(b"\x00\x00\x00\x18ftypmp42").kind, FormatKind::Mp4);
        assert_eq!(detect(b"OggS\x00\x02").kind, FormatKind::Ogg);
        assert_eq!(detect(b"fLaC\x00\x00").kind, FormatKind::Flac);
        assert_eq!(detect(b"ID3\x03\x00\x00").kind, FormatKind::Mp3);
        assert_eq!(detect(&[0xFF, 0xFB, 0x90, 0x00]).kind, FormatKind::Mp3);
    }

    #[test]
    fn entropy_is_bounded_and_matches_known_values() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(b"aaaaaaaa"), 0.0);
        assert!((shannon_entropy(&[0u8, 1, 2, 3]) - 2.0).abs() < 1e-9);
        let all: Vec<u8> = (0..=255u8).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn extension_helpers_and_matching() {
        assert_eq!(
            extension_of(r"C:\Users\x\Dosya.TXT").as_deref(),
            Some("txt")
        );
        assert_eq!(extension_of("noext"), None);
        assert_eq!(extension_of("archive.tar.gz").as_deref(), Some("gz"));
        assert_eq!(normalize_extension(".EXE"), Some("exe".to_string()));
        assert_eq!(normalize_extension("bad/ext"), None);
        assert_eq!(normalize_extension(""), None);

        assert_eq!(extension_matches("exe", FormatKind::Pe), Some(true));
        assert_eq!(extension_matches("pdf", FormatKind::Pe), Some(false));
        assert_eq!(extension_matches("ps1", FormatKind::Text), Some(true));
        assert_eq!(extension_matches("xml", FormatKind::Xml), Some(true));
        assert_eq!(extension_matches("docx", FormatKind::Zip), Some(true));
        assert_eq!(extension_matches("doc", FormatKind::Ole), Some(true));
        assert_eq!(extension_matches("xyz", FormatKind::Pe), None);
        assert_eq!(
            extension_matches("url", FormatKind::UrlShortcut),
            Some(true)
        );
        assert_eq!(
            extension_matches("bat", FormatKind::UnknownBinary),
            Some(false)
        );
    }
}
