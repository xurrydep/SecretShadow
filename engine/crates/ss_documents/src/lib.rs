//! Static, non-executing analysers for document and shortcut formats:
//!
//! * OOXML (docx/xlsx/pptx): macros, external relationships, DDE, ActiveX,
//!   embedded objects.
//! * OLE / Compound File Binary (legacy Office documents, MSI databases):
//!   document type, VBA macro streams, embedded object pools.
//! * PDF: lightweight keyword scan (JavaScript, actions, launch, embedded
//!   files, XFA, encryption, object streams, header offset).
//! * Windows Shell Link (`.lnk`): target paths, arguments, show command,
//!   suspicious system-tool targets / UNC paths.
//! * Internet Shortcut (`.url`): URL scheme and host heuristics.
//! * RTF: embedded objects / `\objupdate`.
//! * MSIX/AppX manifest summary.
//!
//! Everything here is read-only and bounded: decompressed zip members are read
//! under a global budget, PDF/RTF byte scans are capped, and LNK parsing is
//! bounds-checked on every offset. No file is executed, extracted to disk or
//! uploaded.

use std::io::{Cursor, Read, Seek};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use ss_core::analysis::{Finding, normalize_findings};
use ss_core::model::Severity;
use ss_magic::{is_executable_extension, is_script_extension};

/// Maximum bytes inspected by the PDF and RTF byte scanners.
pub const MAX_DOC_SCAN_BYTES: usize = 8 * 1024 * 1024;
/// Total decompressed bytes the OOXML/MSIX analysers are allowed to read.
pub const MAX_ZIP_READ_BUDGET: usize = 8 * 1024 * 1024;
/// Per-member read cap for OOXML/MSIX parts.
const MAX_MEMBER_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of zip entries inspected.
const MAX_ZIP_ENTRIES: usize = 20_000;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum DocError {
    #[error("belge ayrıştırılamadı: {0}")]
    Parse(String),
}

fn parse_error(e: impl std::fmt::Display) -> DocError {
    DocError::Parse(e.to_string())
}

// ===========================================================================
// Zip helpers / container classification
// ===========================================================================

/// Lists entry names of a zip container without extracting anything.
pub fn zip_entry_names(bytes: &[u8]) -> Result<Vec<String>, DocError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(parse_error)?;
    let len = archive.len().min(MAX_ZIP_ENTRIES);
    let mut names = Vec::with_capacity(len);
    for i in 0..len {
        match archive.by_index_raw(i) {
            Ok(entry) => names.push(entry.name().to_string()),
            Err(_) => continue,
        }
    }
    Ok(names)
}

/// True when the zip entry list describes an OOXML package.
pub fn detect_ooxml_kind(names: &[String]) -> Option<OoxmlKind> {
    let has_content_types = names
        .iter()
        .any(|n| n.eq_ignore_ascii_case("[Content_Types].xml"));
    if !has_content_types {
        return None;
    }
    let has_prefix = |prefix: &str| {
        names
            .iter()
            .any(|n| n.to_ascii_lowercase().starts_with(prefix))
    };
    let kind = if has_prefix("word/") {
        OoxmlKind::Word
    } else if has_prefix("xl/") {
        OoxmlKind::Excel
    } else if has_prefix("ppt/") {
        OoxmlKind::PowerPoint
    } else if has_prefix("visio/") {
        OoxmlKind::Visio
    } else {
        OoxmlKind::Other
    };
    Some(kind)
}

/// True when the zip entry list describes an MSIX/AppX package.
pub fn detect_msix(names: &[String]) -> bool {
    names
        .iter()
        .any(|n| n.eq_ignore_ascii_case("AppxManifest.xml"))
}

/// True when the zip looks like a plain (non-OOXML, non-MSIX) archive.
pub fn is_plain_zip(names: &[String]) -> bool {
    detect_ooxml_kind(names).is_none() && !detect_msix(names)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OoxmlKind {
    Word,
    Excel,
    PowerPoint,
    Visio,
    Other,
}

impl OoxmlKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            OoxmlKind::Word => "word",
            OoxmlKind::Excel => "excel",
            OoxmlKind::PowerPoint => "powerpoint",
            OoxmlKind::Visio => "visio",
            OoxmlKind::Other => "ooxml",
        }
    }
}

/// Extracts a single zip member under `limit` bytes. Returns `None` when the
/// member is missing, encrypted/unreadable, or larger than `limit`.
fn read_zip_member<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    name: &str,
    limit: usize,
) -> Option<Vec<u8>> {
    let file = archive.by_name(name).ok()?;
    let mut limited = file.take(limit as u64 + 1);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).ok()?;
    if buf.len() > limit {
        return None;
    }
    Some(buf)
}

// ===========================================================================
// OOXML
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct OoxmlSummary {
    pub kind: String,
    pub entry_count: usize,
    pub has_macros: bool,
    pub macro_parts: Vec<String>,
    pub external_relationships: Vec<String>,
    pub has_dde: bool,
    pub has_activex: bool,
    pub has_embedded_objects: bool,
    pub embedded_object_count: usize,
    pub has_embedded_executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OoxmlAnalysis {
    pub summary: OoxmlSummary,
    pub findings: Vec<Finding>,
}

static REL_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<Relationship\b[^>]{0,3000}>"#).expect("valid regex"));
static TARGET_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bTarget\s*=\s*(?:"([^"]*)"|'([^']*)')"#).expect("valid regex")
});
static DDE_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:instrText[^>]*>|instr\s*=\s*["'])[^<"']{0,300}\b(?:DDEAUTO|DDE)\b"#)
        .expect("valid regex")
});

/// Analyses an OOXML package (docx/xlsx/pptx/visio). No data is extracted to
/// disk; selected zip members are read into memory under a shared budget.
pub fn analyze_ooxml(bytes: &[u8]) -> Result<OoxmlAnalysis, DocError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(parse_error)?;
    let len = archive.len().min(MAX_ZIP_ENTRIES);
    let mut names = Vec::with_capacity(len);
    let mut entry_count = 0usize;
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index_raw(i) {
            entry_count += 1;
            if names.len() < len {
                names.push(entry.name().to_string());
            }
        }
    }
    let kind = detect_ooxml_kind(&names).unwrap_or(OoxmlKind::Other);
    let mut summary = OoxmlSummary {
        kind: kind.as_str().to_string(),
        entry_count,
        ..Default::default()
    };
    let mut findings: Vec<Finding> = Vec::new();

    // --- Name-based indicators ------------------------------------------------
    let mut macro_parts: Vec<String> = Vec::new();
    let mut embedded_names: Vec<String> = Vec::new();
    for name in &names {
        let lower = name.to_ascii_lowercase();
        if (lower.ends_with("vbaproject.bin")
            || lower.ends_with("vbadata.xml")
            || lower.contains("/macrosheets/")
            || lower.contains("vbaproject.bin"))
            && macro_parts.len() < 16
            && !macro_parts.contains(name)
        {
            macro_parts.push(name.clone());
        }
        if lower.contains("/activex/") {
            summary.has_activex = true;
        }
        if lower.contains("/embeddings/") && !lower.ends_with('/') {
            summary.embedded_object_count += 1;
            if embedded_names.len() < 32 {
                embedded_names.push(name.clone());
            }
            let ext = ss_magic::extension_of(name);
            if let Some(ext) = ext
                && (is_executable_extension(&ext) || is_script_extension(&ext))
            {
                summary.has_embedded_executable = true;
            }
        }
    }
    summary.has_macros = !macro_parts.is_empty();
    summary.macro_parts = macro_parts.clone();
    summary.has_embedded_objects = summary.embedded_object_count > 0;

    if summary.has_macros {
        findings.push(
            Finding::new(
                "doc.ooxml_macro",
                "document",
                Severity::High,
                "Office belgesinde VBA makrosu",
                "Belge, içinde VBA makro projesi (vbaProject.bin) taşıyor. Makrolar belge açıldığında çalışabilir ve dosya indirme, komut çalıştırma gibi işlemler yapabilir. Belgenin güvenilir bir kaynaktan gelip gelmediği doğrulanmalıdır.",
            )
            .with_evidence(macro_parts.iter().take(3).cloned().collect::<Vec<_>>().join(", ")),
        );
    }
    if summary.has_activex {
        findings.push(
            Finding::new(
                "doc.ooxml_activex",
                "document",
                Severity::Medium,
                "Office belgesinde ActiveX denetimi",
                "Belge ActiveX denetimi parçaları içeriyor. ActiveX denetimleri sistem üzerinde kod çalıştırabilir ve makro olmadan da zararlı amaçla kullanılabilir.",
            )
            .with_evidence("activeX parçaları"),
        );
    }
    if summary.has_embedded_executable {
        findings.push(
            Finding::new(
                "doc.ooxml_embedded_executable",
                "document",
                Severity::High,
                "Belge içinde gömülü çalıştırılabilir/script dosya",
                "Belgeye gömülmüş nesneler arasında çalıştırılabilir veya script uzantılı bir dosya var. Bu, zararlı bir programın belge içinde gizlenerek taşınması anlamına gelebilir. Gömülü nesneler çalıştırılmadan önce ayrıca incelenmelidir.",
            )
            .with_evidence(
                embedded_names
                    .iter()
                    .filter(|n| {
                        ss_magic::extension_of(n).is_some_and(|e| {
                            is_executable_extension(&e) || is_script_extension(&e)
                        })
                    })
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        );
    } else if summary.has_embedded_objects {
        findings.push(
            Finding::new(
                "doc.ooxml_embedded_objects",
                "document",
                Severity::Low,
                "Belge içinde gömülü nesneler",
                "Belge içine gömülmüş OLE/ikili nesneler var. Bu bir grafik veya belge parçası olabileceği gibi çalıştırılabilir bir içerik de taşıyabilir; kaynağı bilinmiyorsa dikkatle açılmalıdır.",
            )
            .with_evidence(format!("{} gömülü nesne", summary.embedded_object_count)),
        );
    }

    // --- Content-based indicators (member reads under a shared budget) --------
    let mut budget = MAX_ZIP_READ_BUDGET;
    let mut external_rels: Vec<String> = Vec::new();
    let mut remote_template_found = false;
    let mut dde_found = false;
    let xml_names: Vec<String> = names
        .iter()
        .filter(|n| {
            let lower = n.to_ascii_lowercase();
            lower.ends_with(".rels")
                || (lower.ends_with(".xml")
                    && (lower.starts_with("word/")
                        || lower.starts_with("xl/")
                        || lower.starts_with("ppt/")))
        })
        .cloned()
        .collect();

    for name in &xml_names {
        if budget == 0 {
            break;
        }
        let lower = name.to_ascii_lowercase();
        let per_member = if lower.ends_with(".rels") {
            512 * 1024
        } else {
            MAX_MEMBER_BYTES
        }
        .min(budget);
        let Some(data) = read_zip_member(&mut archive, name, per_member) else {
            continue;
        };
        budget = budget.saturating_sub(data.len());
        let text = String::from_utf8_lossy(&data);

        if lower.ends_with(".rels") {
            for m in REL_TAG.find_iter(&text).take(256) {
                let tag = m.as_str();
                let tag_lower = tag.to_ascii_lowercase();
                if !tag_lower.contains("targetmode=\"external\"")
                    && !tag_lower.contains("targetmode='external'")
                {
                    continue;
                }
                let target = TARGET_ATTR
                    .captures(tag)
                    .and_then(|c| c.get(1).or_else(|| c.get(2)))
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_default();
                if target.is_empty() {
                    continue;
                }
                if lower.ends_with("settings.xml.rels") {
                    remote_template_found = true;
                }
                if external_rels.len() < 20 && !external_rels.contains(&target) {
                    external_rels.push(target);
                }
            }
        } else if !dde_found && DDE_FIELD.is_match(&text) {
            dde_found = true;
        }
    }

    summary.has_dde = dde_found;
    summary.external_relationships = external_rels.clone();

    if remote_template_found {
        findings.push(
            Finding::new(
                "doc.ooxml_remote_template",
                "document",
                Severity::High,
                "Uzak şablon bağlantısı (remote template)",
                "Belgenin ayarları dışarıdaki bir şablon adresine bağlanıyor. Bu yöntem (remote template injection) belge açıldığında uzaktan zararlı içerik yüklemek için kullanılır.",
            )
            .with_evidence(
                external_rels
                    .iter()
                    .filter(|t| {
                        let t = t.to_ascii_lowercase();
                        t.starts_with("http") || t.starts_with("\\\\") || t.starts_with("file:")
                    })
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        );
    } else if !external_rels.is_empty() {
        findings.push(
            Finding::new(
                "doc.ooxml_external_relationship",
                "document",
                Severity::Medium,
                "Belgede dış kaynak bağlantıları",
                "Belge, paket dışındaki kaynaklara (web adresi, ağ paylaşımı veya yerel dosya) bağlantı kuruyor. Bağlantılı resim veya şablon meşru olabilir; ancak dışarıdan içerik yüklemek için de kullanılır. Adreslerin kaynağı kontrol edilmelidir.",
            )
            .with_evidence(external_rels.iter().take(3).cloned().collect::<Vec<_>>().join(", ")),
        );
    }
    if dde_found {
        findings.push(
            Finding::new(
                "doc.ooxml_dde",
                "document",
                Severity::High,
                "Belgede DDE/DDEAUTO alanı",
                "Belge, dinamik veri değişimi (DDE/DDEAUTO) alanı içeriyor. Bu alanlar onay veya otomatik güncelleme yoluyla başka bir programı çalıştırmak için kullanılabilir; makro içermeyen belgelerde de görülebilir.",
            )
            .with_evidence("DDE alanı tespit edildi"),
        );
    }

    normalize_findings(&mut findings);
    Ok(OoxmlAnalysis { summary, findings })
}

// ===========================================================================
// OLE / CFB (legacy Office + MSI)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct OleSummary {
    /// `msi`, `word`, `excel`, `powerpoint`, `visio` or `ole_unknown`.
    pub document_type: String,
    /// `msi` or `ole_document` (high-level container classification).
    pub container: String,
    pub stream_count: usize,
    /// Sample of stream paths (bounded).
    pub streams: Vec<String>,
    pub has_macros: bool,
    pub macro_streams: Vec<String>,
    pub embedded_object_streams: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OleAnalysis {
    pub summary: OleSummary,
    pub findings: Vec<Finding>,
}

const MAX_OLE_STREAMS_STORED: usize = 64;
const MAX_OLE_ENTRIES_WALKED: usize = 50_000;

/// Analyses an OLE Compound File (legacy Office document or MSI database).
pub fn analyze_ole(bytes: &[u8]) -> Result<OleAnalysis, DocError> {
    let cfb = cfb::OpenOptions::new()
        .open_with(Cursor::new(bytes))
        .map_err(parse_error)?;

    let mut summary = OleSummary {
        document_type: "ole_unknown".to_string(),
        container: "ole_document".to_string(),
        ..Default::default()
    };
    let mut streams: Vec<String> = Vec::new();
    let mut lower_names: Vec<String> = Vec::new();
    let mut macro_streams: Vec<String> = Vec::new();
    let mut embedded_object_streams = 0usize;
    let mut stream_count = 0usize;

    for (index, entry) in cfb.walk().enumerate() {
        if index >= MAX_OLE_ENTRIES_WALKED {
            break;
        }
        if !entry.is_stream() {
            continue;
        }
        stream_count += 1;
        let path = entry.path().to_string_lossy().to_string();
        // Normalise separators: on Windows `Path` prints `\`, on Unix `/`.
        let lower = path.to_ascii_lowercase().replace('\\', "/");
        if lower_names.len() < 256 {
            lower_names.push(lower.clone());
        }
        if streams.len() < MAX_OLE_STREAMS_STORED {
            streams.push(path.clone());
        }
        let basename = lower.rsplit('/').next().unwrap_or(&lower);
        if (basename == "vba"
            || basename == "macros"
            || basename.contains("vbaproject")
            || lower.contains("/vba/")
            || lower.contains("/macros/")
            || basename == "_vba_project")
            && macro_streams.len() < 16
        {
            macro_streams.push(path.clone());
        }
        if lower.contains("objectpool/") {
            embedded_object_streams += 1;
        }
    }

    let has_named = |needle: &str| lower_names.iter().any(|n| n.ends_with(needle));
    let is_msi = has_named("_stringdata")
        || has_named("_stringpool")
        || has_named("_tables")
        || lower_names.iter().any(|n| n.ends_with("!_stringdata"));
    let document_type = if is_msi {
        "msi"
    } else if has_named("worddocument") {
        "word"
    } else if has_named("workbook") || has_named("book") {
        "excel"
    } else if has_named("powerpoint document") {
        "powerpoint"
    } else if has_named("visiodocument") {
        "visio"
    } else {
        "ole_unknown"
    };
    let legacy_office = matches!(document_type, "word" | "excel" | "powerpoint" | "visio");
    summary.document_type = document_type.to_string();
    summary.container = if is_msi { "msi" } else { "ole_document" }.to_string();
    summary.stream_count = stream_count;
    summary.streams = streams;
    summary.embedded_object_streams = embedded_object_streams;
    summary.has_macros = !macro_streams.is_empty() && !is_msi;
    summary.macro_streams = macro_streams.clone();

    let mut findings: Vec<Finding> = Vec::new();
    if summary.has_macros {
        findings.push(
            Finding::new(
                "doc.ole_macro",
                "document",
                Severity::High,
                "Eski Office belgesinde VBA makroları",
                "OLE (eski .doc/.xls/.ppt) belgesi VBA makro akışları içeriyor. Makrolar belge açıldığında çalışabilir; belge güvenilir değilse açılmamalı veya korumalı görünümde incelenmelidir.",
            )
            .with_evidence(
                macro_streams
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        );
    }
    if legacy_office && embedded_object_streams > 0 {
        findings.push(
            Finding::new(
                "doc.ole_embedded_objects",
                "document",
                Severity::Low,
                "OLE belgesinde gömülü nesne havuzu",
                "Belge gömülü OLE nesneleri (ObjectPool) içeriyor. Gömülü nesneler başka belgeler veya çalıştırılabilir içerik taşıyabilir; kaynağı bilinmiyorsa dikkatle açılmalıdır.",
            )
            .with_evidence(format!("{embedded_object_streams} akış")),
        );
    }
    normalize_findings(&mut findings);
    Ok(OleAnalysis { summary, findings })
}

// ===========================================================================
// PDF
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PdfSummary {
    pub header_offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub has_javascript: bool,
    pub javascript_count: usize,
    pub has_open_action: bool,
    pub has_additional_actions: bool,
    pub has_launch_action: bool,
    pub has_embedded_files: bool,
    pub has_uri_actions: bool,
    pub uri_count: usize,
    pub urls: Vec<String>,
    pub has_submit_form: bool,
    pub has_xfa: bool,
    pub has_encrypt: bool,
    pub has_object_streams: bool,
    pub has_acroform: bool,
    pub scanned_bytes: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfAnalysis {
    pub summary: PdfSummary,
    pub findings: Vec<Finding>,
}

static PDF_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s\)\]>\"'<]+"#).expect("valid regex"));

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn count_bytes(hay: &[u8], needle: &[u8], cap: usize) -> usize {
    if needle.is_empty() || needle.len() > hay.len() {
        return 0;
    }
    let mut count = 0;
    let mut start = 0;
    while start + needle.len() <= hay.len() && count < cap {
        match find_bytes(&hay[start..], needle) {
            Some(pos) => {
                count += 1;
                start += pos + needle.len();
            }
            None => break,
        }
    }
    count
}

/// True when `needle` occurs in `hay` and the byte after it is not an ASCII
/// alphanumeric character (so `/JS` does not match `/JavaScript` or `/JSDK`).
fn contains_pdf_name(hay: &[u8], needle: &[u8]) -> bool {
    let mut start = 0;
    while start + needle.len() <= hay.len() {
        let Some(pos) = find_bytes(&hay[start..], needle) else {
            return false;
        };
        let after = start + pos + needle.len();
        if after >= hay.len() || !hay[after].is_ascii_alphanumeric() {
            return true;
        }
        start = start + pos + 1;
    }
    false
}

/// Lightweight PDF keyword scan. Streams are not decompressed; keywords inside
/// compressed object streams (`/ObjStm`) are therefore not visible (documented
/// limitation, reported as an info-level finding).
pub fn analyze_pdf(bytes: &[u8]) -> PdfAnalysis {
    let truncated = bytes.len() > MAX_DOC_SCAN_BYTES;
    let scan = &bytes[..bytes.len().min(MAX_DOC_SCAN_BYTES)];
    let header_offset = find_bytes(scan, b"%PDF-").unwrap_or(0);
    let version = if find_bytes(scan, b"%PDF-").is_some() {
        let end = (header_offset + 5 + 3).min(scan.len());
        let raw = &scan[(header_offset + 5).min(scan.len())..end];
        let v: String = raw
            .iter()
            .take_while(|b| b.is_ascii_digit() || **b == b'.')
            .map(|b| *b as char)
            .collect();
        if v.is_empty() { None } else { Some(v) }
    } else {
        None
    };

    let js_name = contains_pdf_name(scan, b"/JavaScript");
    let js_short = contains_pdf_name(scan, b"/JS");
    let javascript_count = count_bytes(scan, b"/JavaScript", 256) + count_bytes(scan, b"/JS", 256);
    let has_javascript = js_name || js_short;
    let has_open_action = contains_pdf_name(scan, b"/OpenAction");
    let has_additional_actions = contains_pdf_name(scan, b"/AA");
    let has_launch_action = contains_pdf_name(scan, b"/Launch");
    let has_embedded_files =
        contains_pdf_name(scan, b"/EmbeddedFile") || contains_pdf_name(scan, b"/EmbeddedFiles");
    let uri_count = count_bytes(scan, b"/URI", 256);
    let has_uri_actions = uri_count > 0;
    let has_submit_form = contains_pdf_name(scan, b"/SubmitForm");
    let has_xfa = contains_pdf_name(scan, b"/XFA");
    let has_encrypt = contains_pdf_name(scan, b"/Encrypt");
    let has_object_streams = contains_pdf_name(scan, b"/ObjStm");
    let has_acroform = contains_pdf_name(scan, b"/AcroForm");

    let mut urls: Vec<String> = Vec::new();
    if has_uri_actions {
        // Only convert a bounded prefix to text for URL extraction.
        let text_limit = scan.len().min(MAX_DOC_SCAN_BYTES);
        let text = String::from_utf8_lossy(&scan[..text_limit]);
        for m in PDF_URL.find_iter(&text).take(256) {
            let url = m
                .as_str()
                .trim_end_matches(['.', ',', ';', ':', '!'])
                .to_string();
            if !urls.contains(&url) && urls.len() < 10 {
                urls.push(url);
            }
            if urls.len() >= 10 {
                break;
            }
        }
    }

    let summary = PdfSummary {
        header_offset,
        version,
        has_javascript,
        javascript_count,
        has_open_action,
        has_additional_actions,
        has_launch_action,
        has_embedded_files,
        has_uri_actions,
        uri_count,
        urls: urls.clone(),
        has_submit_form,
        has_xfa,
        has_encrypt,
        has_object_streams,
        has_acroform,
        scanned_bytes: scan.len(),
        truncated,
    };

    let mut findings: Vec<Finding> = Vec::new();
    if header_offset > 0 {
        findings.push(
            Finding::new(
                "doc.pdf_header_offset",
                "document",
                Severity::Medium,
                "PDF başlığı dosyanın başında değil",
                "PDF imzası (%PDF-) dosyanın ilk baytlarında değil, daha ileride başlıyor. Bu durum poliglot dosyalarda (aynı dosyanın farklı biçimler gibi görünmesi) veya başlığın gizlenmeye çalışıldığı durumlarda görülür.",
            )
            .with_evidence(format!("%PDF- konumu: {header_offset}. bayt")),
        );
    }
    if has_open_action {
        let combined = has_javascript || has_launch_action || has_uri_actions;
        findings.push(
            Finding::new(
                "doc.pdf_open_action",
                "document",
                if combined { Severity::High } else { Severity::Medium },
                "PDF açılışta otomatik eylem çalıştırıyor",
                "PDF belgesi açıldığında otomatik çalışacak bir eylem (/OpenAction) tanımlıyor. JavaScript, bağlantı veya başlatma eylemiyle birlikteyse belge açılır açılmaz kod çalıştırma veya yönlendirme yapabilir.",
            )
            .with_evidence("/OpenAction"),
        );
    }
    if has_javascript {
        findings.push(
            Finding::new(
                "doc.pdf_javascript",
                "document",
                Severity::High,
                "PDF içinde JavaScript",
                "PDF belgesi JavaScript kodu içeriyor (/JavaScript veya /JS). PDF okuyucuların JavaScript desteği kötüye kullanılarak dosya indirme, komut çalıştırma veya exploit tetikleme girişimleri yapılabilir.",
            )
            .with_evidence(format!("{javascript_count} JavaScript adı")),
        );
    }
    if has_additional_actions {
        findings.push(
            Finding::new(
                "doc.pdf_additional_actions",
                "document",
                Severity::Medium,
                "PDF ek eylemleri (/AA)",
                "PDF belgesi sayfa açma, kapatma veya fare hareketi gibi olaylara bağlı ek eylemler (/AA) tanımlıyor. Bu eylemler kullanıcı etkileşimiyle sessizce tetiklenebilir.",
            )
            .with_evidence("/AA"),
        );
    }
    if has_launch_action {
        findings.push(
            Finding::new(
                "doc.pdf_launch_action",
                "document",
                Severity::High,
                "PDF dış program başlatma eylemi (/Launch)",
                "PDF, bir dış program veya dosya başlatmak için /Launch eylemi içeriyor. Bu, kullanıcıyı yanıltarak zararlı bir uygulamayı çalıştırmak için kullanılan tehlikeli bir özelliktir.",
            )
            .with_evidence("/Launch"),
        );
    }
    if has_embedded_files {
        findings.push(
            Finding::new(
                "doc.pdf_embedded_files",
                "document",
                Severity::Medium,
                "PDF içinde gömülü dosyalar",
                "PDF belgesi içine gömülmüş ek dosyalar içeriyor (/EmbeddedFile). Gömülü dosyalar zararlı programları veya scriptleri belge içinde gizlemek için kullanılır.",
            )
            .with_evidence("/EmbeddedFile"),
        );
    }
    if has_uri_actions {
        findings.push(
            Finding::new(
                "doc.pdf_uri_actions",
                "document",
                Severity::Low,
                "PDF içinde web bağlantıları",
                "PDF belgesi tıklanabilir web bağlantıları (/URI) içeriyor. Bağlantılar zararlı sitelere yönlendirme için kullanılabilir; adreslerin kaynağı kontrol edilmelidir.",
            )
            .with_evidence(
                if urls.is_empty() {
                    format!("{uri_count} /URI eylemi")
                } else {
                    urls.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                },
            ),
        );
    }
    if has_submit_form {
        findings.push(
            Finding::new(
                "doc.pdf_submit_form",
                "document",
                Severity::Medium,
                "PDF form verisini dışarı gönderiyor",
                "PDF belgesi form verilerini bir adrese gönderecek şekilde yapılandırılmış (/SubmitForm). Bu, kullanıcı girdilerini veya belge içeriğini dışarı sızdırmak için kullanılabilir.",
            )
            .with_evidence("/SubmitForm"),
        );
    }
    if has_xfa {
        findings.push(
            Finding::new(
                "doc.pdf_xfa",
                "document",
                Severity::Medium,
                "PDF içinde XFA formu",
                "PDF belgesi dinamik XML form teknolojisi (XFA) içeriyor. XFA formları JavaScript ve dış veri bağlantıları barındırabilir ve bazı okuyucularda ek risk oluşturur.",
            )
            .with_evidence("/XFA"),
        );
    }
    if has_encrypt {
        findings.push(
            Finding::new(
                "doc.pdf_encrypted",
                "document",
                Severity::Info,
                "PDF şifrelenmiş",
                "PDF belgesi şifreli (/Encrypt). Şifreleme parola koruması veya içeriğin kazınması amacıyla kullanılabilir; şifreli akışların içeriği bu statik taramada çözülmez.",
            )
            .with_evidence("/Encrypt"),
        );
    }
    if has_object_streams {
        findings.push(
            Finding::new(
                "doc.pdf_object_streams",
                "document",
                Severity::Info,
                "PDF sıkıştırılmış nesne akışları içeriyor",
                "Belge sıkıştırılmış nesne akışları (/ObjStm) kullanıyor. Bu analiz akışları açmadan yalnızca görünür anahtar kelimeleri tarar; sıkıştırılmış akışların içindeki eylemler bu taramada görünmeyebilir.",
            )
            .with_evidence("/ObjStm"),
        );
    }

    normalize_findings(&mut findings);
    PdfAnalysis { summary, findings }
}

// ===========================================================================
// LNK (Windows Shell Link)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LnkSummary {
    pub flags: u32,
    pub has_id_list: bool,
    pub has_link_info: bool,
    pub is_unicode: bool,
    pub run_as_user: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_base_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_path_suffix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_share: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_target: Option<String>,
    pub show_command: String,
    /// Raw `ShowCommand` value (1 = normal, 3 = maximized, 7 = minimized, 0 = hidden).
    pub show_command_value: u32,
    pub file_size: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LnkAnalysis {
    pub summary: LnkSummary,
    pub findings: Vec<Finding>,
}

const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const LNK_FLAG_ID_LIST: u32 = 0x0001;
const LNK_FLAG_LINK_INFO: u32 = 0x0002;
const LNK_FLAG_NAME: u32 = 0x0004;
const LNK_FLAG_RELATIVE_PATH: u32 = 0x0008;
const LNK_FLAG_WORKING_DIR: u32 = 0x0010;
const LNK_FLAG_ARGUMENTS: u32 = 0x0020;
const LNK_FLAG_ICON_LOCATION: u32 = 0x0040;
const LNK_FLAG_IS_UNICODE: u32 = 0x0080;
const LNK_FLAG_RUN_AS_USER: u32 = 0x2000;

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_ansi_cstr(bytes: &[u8], offset: usize) -> Option<String> {
    let rest = bytes.get(offset..)?;
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some(String::from_utf8_lossy(&rest[..end]).trim().to_string())
}

fn read_utf16_cstr(bytes: &[u8], offset: usize, byte_limit: usize) -> Option<String> {
    let slice = bytes.get(offset..)?;
    let usable = slice.len().min(byte_limit) & !1;
    let mut units = Vec::new();
    let mut i = 0;
    while i + 1 < usable {
        let u = u16::from_le_bytes([slice[i], slice[i + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        i += 2;
    }
    let text = String::from_utf16_lossy(&units).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn read_lnk_string(bytes: &[u8], pos: &mut usize, unicode: bool) -> Option<String> {
    let count = read_u16_le(bytes, *pos)? as usize;
    *pos = pos.checked_add(2)?;
    if count > 32_768 {
        return None;
    }
    let text = if unicode {
        let byte_len = count.checked_mul(2)?;
        let end = pos.checked_add(byte_len)?;
        let slice = bytes.get(*pos..end)?;
        let units: Vec<u16> = slice
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        *pos = end;
        String::from_utf16_lossy(&units)
    } else {
        let end = pos.checked_add(count)?;
        let slice = bytes.get(*pos..end)?;
        *pos = end;
        String::from_utf8_lossy(slice).into_owned()
    };
    let trimmed = text.trim().to_string();
    if trimmed.is_empty() && count == 0 {
        None
    } else {
        Some(trimmed)
    }
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.filter(|v| !v.is_empty())
        .map(|v| v.chars().take(4096).collect())
}

/// Parses and evaluates a Windows Shell Link (`.lnk`).
pub fn analyze_lnk(bytes: &[u8]) -> Result<LnkAnalysis, DocError> {
    if bytes.len() < 0x4C {
        return Err(DocError::Parse("LNK başlığı 76 bayttan kısa".into()));
    }
    let header_size = read_u32_le(bytes, 0).unwrap_or(0);
    if header_size != 0x4C || bytes.get(4..20) != Some(&LNK_CLSID[..]) {
        return Err(DocError::Parse("geçersiz LNK başlığı".into()));
    }
    let flags = read_u32_le(bytes, 0x14).unwrap_or(0);
    let _file_attributes = read_u32_le(bytes, 0x18).unwrap_or(0);
    let file_size = read_u32_le(bytes, 0x34).unwrap_or(0);
    let icon_index = read_u32_le(bytes, 0x38).unwrap_or(0) as i32;
    let show_command_value = read_u32_le(bytes, 0x3C).unwrap_or(1);
    let show_command = match show_command_value {
        0 => "hidden",
        1 => "normal",
        3 => "maximized",
        7 => "minimized",
        _ => "unknown",
    }
    .to_string();

    let mut pos = 0x4Cusize;
    let mut local_base_path: Option<String> = None;
    let mut common_path_suffix: Option<String> = None;
    let mut network_share: Option<String> = None;
    let mut relative_path: Option<String> = None;
    let mut working_dir: Option<String> = None;
    let mut arguments: Option<String> = None;
    let mut icon_location: Option<String> = None;
    let mut description: Option<String> = None;
    let mut env_target: Option<String> = None;

    // LinkTargetIDList
    if flags & LNK_FLAG_ID_LIST != 0 {
        let id_list_size =
            read_u16_le(bytes, pos).ok_or_else(|| parse_error("IDList yok"))? as usize;
        pos = pos
            .checked_add(2)
            .and_then(|p| p.checked_add(id_list_size))
            .filter(|p| *p <= bytes.len())
            .ok_or_else(|| parse_error("IDList sınır dışı"))?;
    }

    // LinkInfo
    if flags & LNK_FLAG_LINK_INFO != 0 {
        let info_size = read_u32_le(bytes, pos).unwrap_or(0) as usize;
        if info_size >= 0x1C && pos.saturating_add(info_size) <= bytes.len() {
            let info = &bytes[pos..pos + info_size];
            let info_header_size = read_u32_le(info, 4).unwrap_or(0) as usize;
            let info_flags = read_u32_le(info, 8).unwrap_or(0);
            let local_base_offset = read_u32_le(info, 16).unwrap_or(0) as usize;
            let cnrl_offset = read_u32_le(info, 20).unwrap_or(0) as usize;
            let suffix_offset = read_u32_le(info, 24).unwrap_or(0) as usize;
            if info_flags & 0x1 != 0 && local_base_offset > 0 && local_base_offset < info_size {
                local_base_path = non_empty(read_ansi_cstr(info, local_base_offset));
            }
            if suffix_offset > 0 && suffix_offset < info_size {
                common_path_suffix = non_empty(read_ansi_cstr(info, suffix_offset));
            }
            if info_header_size >= 0x24 {
                let local_base_unicode = read_u32_le(info, 28).unwrap_or(0) as usize;
                let suffix_unicode = read_u32_le(info, 32).unwrap_or(0) as usize;
                if info_flags & 0x1 != 0 && local_base_unicode > 0 && local_base_unicode < info_size
                {
                    if let Some(s) = read_utf16_cstr(info, local_base_unicode, 2048) {
                        local_base_path = Some(s.chars().take(4096).collect());
                    }
                }
                if suffix_unicode > 0 && suffix_unicode < info_size {
                    if let Some(s) = read_utf16_cstr(info, suffix_unicode, 2048) {
                        common_path_suffix = Some(s.chars().take(4096).collect());
                    }
                }
            }
            if info_flags & 0x2 != 0 && cnrl_offset > 0 && cnrl_offset + 12 <= info_size {
                let net_name_offset = read_u32_le(info, cnrl_offset + 8).unwrap_or(0) as usize;
                if net_name_offset > 0 && cnrl_offset + net_name_offset < info_size {
                    network_share = non_empty(read_ansi_cstr(info, cnrl_offset + net_name_offset));
                }
                if info_header_size >= 0x24 && cnrl_offset + 24 <= info_size {
                    let net_uni = read_u32_le(info, cnrl_offset + 20).unwrap_or(0) as usize;
                    if net_uni > 0 && cnrl_offset + net_uni < info_size {
                        if let Some(s) = read_utf16_cstr(info, cnrl_offset + net_uni, 2048) {
                            network_share = Some(s.chars().take(4096).collect());
                        }
                    }
                }
            }
        }
        pos = pos.saturating_add(info_size);
        if pos > bytes.len() {
            pos = bytes.len();
        }
    }

    // StringData
    let unicode = flags & LNK_FLAG_IS_UNICODE != 0;
    if flags & LNK_FLAG_NAME != 0 {
        description = non_empty(read_lnk_string(bytes, &mut pos, unicode));
    }
    if flags & LNK_FLAG_RELATIVE_PATH != 0 {
        relative_path = non_empty(read_lnk_string(bytes, &mut pos, unicode));
    }
    if flags & LNK_FLAG_WORKING_DIR != 0 {
        working_dir = non_empty(read_lnk_string(bytes, &mut pos, unicode));
    }
    if flags & LNK_FLAG_ARGUMENTS != 0 {
        arguments = non_empty(read_lnk_string(bytes, &mut pos, unicode));
    }
    if flags & LNK_FLAG_ICON_LOCATION != 0 {
        icon_location = non_empty(read_lnk_string(bytes, &mut pos, unicode));
    }

    // ExtraData blocks
    while pos + 4 <= bytes.len() {
        let block_size = read_u32_le(bytes, pos).unwrap_or(0) as usize;
        if block_size < 4 {
            break;
        }
        let block_end = match pos.checked_add(block_size).filter(|e| *e <= bytes.len()) {
            Some(e) => e,
            None => break,
        };
        if block_size >= 8 {
            let sig = read_u32_le(bytes, pos + 4).unwrap_or(0);
            if sig == 0xA000_0001 && block_size >= 0x314 {
                if let Some(s) = read_utf16_cstr(bytes, pos + 8 + 260, 520) {
                    env_target = Some(s.chars().take(4096).collect());
                }
            }
        }
        pos = block_end;
    }

    let target = local_base_path
        .clone()
        .or_else(|| env_target.clone())
        .or_else(|| relative_path.clone())
        .or_else(|| network_share.clone());

    let summary = LnkSummary {
        flags,
        has_id_list: flags & LNK_FLAG_ID_LIST != 0,
        has_link_info: flags & LNK_FLAG_LINK_INFO != 0,
        is_unicode: unicode,
        run_as_user: flags & LNK_FLAG_RUN_AS_USER != 0,
        local_base_path,
        common_path_suffix,
        network_share,
        relative_path,
        working_dir,
        arguments: arguments.clone(),
        icon_location,
        description,
        env_target,
        show_command,
        show_command_value,
        file_size,
        target: target.clone(),
    };

    let mut findings: Vec<Finding> = Vec::new();
    let lower_target = target.as_deref().unwrap_or("").to_ascii_lowercase();
    let target_name = lower_target
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_string();
    let target_ext = ss_magic::extension_of(&target_name).unwrap_or_default();

    if target.as_deref().is_some_and(|t| !t.is_empty()) {
        let system_tools = [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "wmic.exe",
            "schtasks.exe",
            "sc.exe",
            "curl.exe",
            "msiexec.exe",
        ];
        if system_tools.contains(&target_name.as_str()) {
            findings.push(
                Finding::new(
                    "doc.lnk.system_tool_target",
                    "document",
                    Severity::High,
                    "Kısayol bir sistem aracını hedefliyor",
                    "Kısayol dosyası doğrudan komut yorumlayıcısı, PowerShell veya başka bir sistem aracını çalıştırıyor. Bu yöntem, kullanıcıyı yanıltarak zararlı komutlar çalıştırmak için yaygın olarak kullanılır.",
                )
                .with_evidence(target.clone().unwrap_or_default()),
            );
        } else if is_executable_extension(&target_ext) || is_script_extension(&target_ext) {
            let suspicious_location = lower_target.contains("\\temp\\")
                || lower_target.contains("\\appdata\\local\\temp")
                || lower_target.contains("\\users\\public\\")
                || lower_target.contains("\\downloads\\")
                || lower_target.contains("\\programdata\\");
            if suspicious_location {
                findings.push(
                    Finding::new(
                        "doc.lnk.suspicious_target_location",
                        "document",
                        Severity::Medium,
                        "Kısayol geçici/kullanıcı klasöründeki bir dosyayı hedefliyor",
                        "Kısayol, geçici dizin veya indirme klasörü gibi kullanıcı tarafından yazılabilen bir konumdaki çalıştırılabilir dosyayı hedefliyor. Zararlı yazılımlar kısayolları bu tür konumlardaki dosyaları başlatmak için kullanabilir.",
                    )
                    .with_evidence(target.clone().unwrap_or_default()),
                );
            } else {
                findings.push(
                    Finding::new(
                        "doc.lnk.executable_target",
                        "document",
                        Severity::Low,
                        "Kısayol çalıştırılabilir dosyayı hedefliyor",
                        "Kısayol bir çalıştırılabilir veya script dosyasını hedefliyor. Bu, normal uygulama kısayollarında beklenen bir durumdur; hedef dosyanın kaynağı ve imzası ayrıca doğrulanmalıdır.",
                    )
                    .with_evidence(target.clone().unwrap_or_default()),
                );
            }
        }
    }

    let is_unc = |s: &str| s.starts_with("\\\\") || s.starts_with("//");
    if let Some(share) = &summary.network_share
        && is_unc(share)
    {
        findings.push(
            Finding::new(
                "doc.lnk.unc_target",
                "document",
                Severity::Medium,
                "Kısayol ağ paylaşımını (UNC) hedefliyor",
                "Kısayol bir ağ paylaşımındaki (\\\\sunucu\\paylaşım) hedefe işaret ediyor. Meşru kurumsal paylaşımlar olabileceği gibi uzaktaki zararlı bir dosyayı çalıştırmak için de kullanılabilir.",
            )
            .with_evidence(share.clone()),
        );
    } else if (is_unc(&lower_target)
        || is_unc(
            &summary
                .relative_path
                .clone()
                .unwrap_or_default()
                .to_ascii_lowercase(),
        ))
        && summary.network_share.is_none()
    {
        findings.push(
            Finding::new(
                "doc.lnk.unc_target",
                "document",
                Severity::Medium,
                "Kısayol ağ paylaşımını (UNC) hedefliyor",
                "Kısayol bir ağ paylaşımındaki (\\\\sunucu\\paylaşım) hedefe işaret ediyor. Meşru kurumsal paylaşımlar olabileceği gibi uzaktaki zararlı bir dosyayı çalıştırmak için de kullanılabilir.",
            )
            .with_evidence(
                target
                    .clone()
                    .or_else(|| summary.relative_path.clone())
                    .unwrap_or_default(),
            ),
        );
    }

    if let Some(args) = &arguments {
        let lower_args = args.to_ascii_lowercase();
        let suspicious_tokens = [
            "powershell",
            "pwsh",
            " -enc",
            "-encodedcommand",
            "-executionpolicy",
            " -exec bypass",
            "-windowstyle hidden",
            "-w hidden",
            "cmd.exe",
            "cmd /c",
            "cmd /k",
            "wscript",
            "cscript",
            "mshta",
            "certutil",
            "bitsadmin",
            "regsvr32",
            "rundll32",
            "javascript:",
            "vbscript:",
            "http://",
            "https://",
            "\\\\",
            "schtasks",
            "vssadmin",
            "downloadstring",
            "invoke-expression",
            "msiexec",
            "wmic",
        ];
        let matched = suspicious_tokens.iter().any(|t| lower_args.contains(t));
        if matched {
            findings.push(
                Finding::new(
                    "doc.lnk.suspicious_arguments",
                    "document",
                    Severity::High,
                    "Kısayol şüpheli bağımsız değişkenler içeriyor",
                    "Kısayolun başlattığı programın bağımsız değişkenleri komut çalıştırma, gizli pencere, indirme veya sistem aracı kullanımına işaret ediyor. Kısayol dosyaları zararlı komutları kullanıcıya fark ettirmeden çalıştırmak için sıkça kullanılır.",
                )
                .with_evidence(args.clone()),
            );
        } else {
            findings.push(
                Finding::new(
                    "doc.lnk.arguments",
                    "document",
                    Severity::Low,
                    "Kısayol bağımsız değişken içeriyor",
                    "Kısayol, hedef programa bağımsız değişkenler aktarıyor. Bu çoğu zaman zararsızdır (örneğin dosya yolu veya ayar anahtarı) ancak içeriği incelenmelidir.",
                )
                .with_evidence(args.clone()),
            );
        }
    }

    if show_command_value == 0 {
        findings.push(
            Finding::new(
                "doc.lnk.hidden_window",
                "document",
                Severity::Medium,
                "Kısayol gizli pencerede çalıştırıyor",
                "Kısayolun pencere gösterim ayarı 'gizli' (SW_HIDE). Program kullanıcının fark etmeyeceği şekilde arka planda çalıştırılabilir; komut satırı araçlarını başlatan kısayollarda bu durum şüphelidir.",
            )
            .with_evidence("ShowCommand=0 (SW_HIDE)"),
        );
    }

    // Icon index is informational only; keep the parsed value out of findings.
    let _ = icon_index;

    normalize_findings(&mut findings);
    Ok(LnkAnalysis { summary, findings })
}

// ===========================================================================
// Internet Shortcut (.url)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UrlSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UrlAnalysis {
    pub summary: UrlSummary,
    pub findings: Vec<Finding>,
}

fn parse_scheme_and_host(url: &str) -> (Option<String>, Option<String>) {
    let Some(idx) = url.find("://") else {
        // Schemes without `//` such as javascript: or file:C:\...
        let colon = url.find(':').filter(|c| *c > 0 && *c <= 32);
        let scheme = colon.map(|c| url[..c].to_ascii_lowercase());
        return (scheme, None);
    };
    let scheme = url[..idx].to_ascii_lowercase();
    let rest = &url[idx + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_port = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    let host = if host_port.starts_with('[') {
        host_port
            .find(']')
            .map(|e| host_port[..=e].to_string())
            .unwrap_or_else(|| host_port.to_string())
    } else {
        host_port.split(':').next().unwrap_or("").to_string()
    };
    let host = host.to_ascii_lowercase();
    (
        Some(scheme),
        if host.is_empty() { None } else { Some(host) },
    )
}

fn is_ipv4_host(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()))
}

fn is_private_or_loopback_ip(host: &str) -> bool {
    if !is_ipv4_host(host) {
        return false;
    }
    let first = host.split('.').next().and_then(|p| p.parse::<u8>().ok());
    let second = host.split('.').nth(1).and_then(|p| p.parse::<u8>().ok());
    matches!(
        (first, second),
        (Some(10), _)
            | (Some(127), _)
            | (Some(192), Some(168))
            | (Some(172), Some(16..=31))
            | (Some(169), Some(254))
    )
}

/// Parses an Internet Shortcut (`.url`) INI file.
pub fn analyze_url_shortcut(bytes: &[u8]) -> UrlAnalysis {
    let text = String::from_utf8_lossy(bytes);
    let mut summary = UrlSummary::default();
    let mut in_shortcut = false;
    for raw_line in text.lines().take(512) {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_shortcut = line.eq_ignore_ascii_case("[InternetShortcut]");
            continue;
        }
        if !in_shortcut {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().chars().take(4096).collect::<String>();
        match key.trim().to_ascii_lowercase().as_str() {
            "url" => summary.url = Some(value),
            "iconfile" => summary.icon_file = Some(value),
            "workingdirectory" => summary.working_dir = Some(value),
            "hotkey" => summary.hotkey = Some(value),
            "modified" => summary.modified = Some(value),
            _ => {}
        }
    }

    let mut findings: Vec<Finding> = Vec::new();
    if let Some(url) = &summary.url {
        let (scheme, host) = parse_scheme_and_host(url);
        let scheme = scheme.unwrap_or_default();
        let dangerous = matches!(
            scheme.as_str(),
            "javascript"
                | "vbscript"
                | "data"
                | "ms-msdt"
                | "search-ms"
                | "ms-officecmd"
                | "ms-appinstaller"
                | "shell"
        );
        if dangerous {
            findings.push(
                Finding::new(
                    "doc.url_shortcut.suspicious_scheme",
                    "document",
                    Severity::High,
                    "Kısayol tehlikeli bir URL şeması kullanıyor",
                    "İnternet kısayolu tarayıcı yerine doğrudan bir sistem protokolünü (javascript:, ms-msdt:, search-ms: vb.) çağırıyor. Bu tür kısayollar yerel program çalıştırmak veya güvenlik açıklarını tetiklemek için kullanılır.",
                )
                .with_evidence(format!("{scheme}: ...")),
            );
        } else if scheme == "file" {
            findings.push(
                Finding::new(
                    "doc.url_shortcut.file_scheme",
                    "document",
                    Severity::Medium,
                    "Kısayol yerel dosya adresine işaret ediyor",
                    "Kısayol bir web adresi yerine yerel/birleşik adlandırma (UNC) dosya yolunu (file:) hedefliyor. Bu, yerel veya ağdaki bir dosyayı açmak için kullanılabilir.",
                )
                .with_evidence(url.clone()),
            );
        } else if scheme == "http" || scheme == "https" {
            let lower_url = url.to_ascii_lowercase();
            let authority_end = lower_url.find("://").map(|i| i + 3).unwrap_or(0);
            let rest = &lower_url[authority_end..];
            let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let has_userinfo = rest[..authority_end].contains('@');
            if has_userinfo {
                findings.push(
                    Finding::new(
                        "doc.url_shortcut.userinfo",
                        "document",
                        Severity::High,
                        "Adreste kullanıcı bilgisi (@) içeren alan adı",
                        "URL'de '@' işaretinden önce yazılmış bir kullanıcı adı/alan adı bulunuyor. Bu, gerçek hedefi gizleyerek kullanıcıyı güvenilir bir siteye gidiyormuş gibi yanıltmak (kimlik avı) için kullanılır.",
                    )
                    .with_evidence(url.clone()),
                );
            }
            if let Some(host) = &host {
                if is_ipv4_host(host) && !is_private_or_loopback_ip(host) {
                    findings.push(
                        Finding::new(
                            "doc.url_shortcut.raw_ip",
                            "document",
                            Severity::Medium,
                            "Kısayol doğrudan IP adresine bağlanıyor",
                            "İnternet kısayolu alan adı yerine doğrudan bir IP adresi kullanıyor. Bu, alan adı itibar kontrollerini ve engellemeleri aşmak için kullanılabilir.",
                        )
                        .with_evidence(host.clone()),
                    );
                }
                if host.starts_with("xn--") || host.contains(".xn--") {
                    findings.push(
                        Finding::new(
                            "doc.url_shortcut.punycode",
                            "document",
                            Severity::Medium,
                            "Kısayol Punycode (xn--) alan adı kullanıyor",
                            "Alan adı Punycode biçiminde kodlanmış uluslararası karakterler içeriyor. Bu, benzer görünen harflerle sahte alan adları oluşturmak (homograf saldırısı) için kullanılabilir.",
                        )
                        .with_evidence(host.clone()),
                    );
                }
            }
            let path_part = url.find("://").map(|i| &url[i + 3..]).unwrap_or(url);
            let path_only = path_part
                .find(['/', '?', '#'])
                .map(|i| &path_part[i..])
                .unwrap_or("");
            let path_no_query = path_only.split(['?', '#']).next().unwrap_or("");
            if let Some(ext) = ss_magic::extension_of(path_no_query.replace('\\', "/").as_str())
                && (is_executable_extension(&ext) || is_script_extension(&ext))
            {
                findings.push(
                    Finding::new(
                        "doc.url_shortcut.executable_url",
                        "document",
                        Severity::Medium,
                        "Kısayol çalıştırılabilir/script adresine işaret ediyor",
                        "İnternet kısayolu doğrudan çalıştırılabilir veya script uzantılı bir dosya indirmeye yönelik bir adres içeriyor. İndirilen dosyanın çalıştırılması zararlı yazılım bulaşmasına yol açabilir.",
                    )
                    .with_evidence(url.clone()),
                );
            }
        }
    }

    normalize_findings(&mut findings);
    UrlAnalysis { summary, findings }
}

// ===========================================================================
// RTF
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RtfSummary {
    pub object_count: usize,
    pub has_objdata: bool,
    pub has_objupdate: bool,
    pub objclasses: Vec<String>,
    pub scanned_bytes: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RtfAnalysis {
    pub summary: RtfSummary,
    pub findings: Vec<Finding>,
}

static RTF_OBJCLASS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\\objclass\s+([A-Za-z0-9_.\-]{1,64})").expect("valid regex"));
static RTF_OBJ: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\\obj(?:data|update)?\b").expect("valid regex"));
static RTF_OBJUPDATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\\objupdate\b").expect("valid regex"));
static RTF_OBJDATA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\\objdata\b").expect("valid regex"));

/// Lightweight RTF scan for embedded objects and `\objupdate`.
pub fn analyze_rtf(bytes: &[u8]) -> RtfAnalysis {
    let truncated = bytes.len() > MAX_DOC_SCAN_BYTES;
    let scan = &bytes[..bytes.len().min(MAX_DOC_SCAN_BYTES)];
    let text = String::from_utf8_lossy(scan);
    let mut objclasses: Vec<String> = Vec::new();
    for caps in RTF_OBJCLASS.captures_iter(&text).take(32) {
        let class = caps[1].to_string();
        if !objclasses.contains(&class) {
            objclasses.push(class);
        }
    }
    let object_count = RTF_OBJ.find_iter(&text).take(256).count();
    let has_objdata = RTF_OBJDATA.is_match(&text);
    let has_objupdate = RTF_OBJUPDATE.is_match(&text);
    let summary = RtfSummary {
        object_count,
        has_objdata,
        has_objupdate,
        objclasses: objclasses.clone(),
        scanned_bytes: scan.len(),
        truncated,
    };
    let mut findings: Vec<Finding> = Vec::new();
    let dangerous_classes = [
        "ole2link",
        "package",
        "equation.3",
        "word.document",
        "excel.sheet",
        "html",
    ];
    let dangerous = objclasses.iter().any(|c| {
        let lower = c.to_ascii_lowercase();
        dangerous_classes.iter().any(|d| lower.starts_with(d))
    });
    if has_objdata && (dangerous || !objclasses.is_empty()) {
        findings.push(
            Finding::new(
                "doc.rtf_embedded_object",
                "document",
                Severity::Medium,
                "RTF belgesinde gömülü nesne",
                "RTF belgesi gömülü bir OLE nesnesi içeriyor. RTF dosyaları bu nesneler aracılığıyla başka belge veya programların içeriğini taşımak için kullanılabilir; özellikle 'OLE2Link' ve 'Package' nesneleri zararlı dosya indirmede kötüye kullanılır.",
            )
            .with_evidence(objclasses.iter().take(3).cloned().collect::<Vec<_>>().join(", ")),
        );
    }
    if has_objupdate {
        findings.push(
            Finding::new(
                "doc.rtf_objupdate",
                "document",
                Severity::High,
                "RTF \\objupdate otomatik güncelleme",
                "RTF belgesi \\objupdate anahtar sözcüğünü içeriyor; bu, gömülü nesnelerin belge açılırken otomatik olarak güncellenmesini/gösterilmesini sağlar. Zararlı nesnelerin kullanıcı etkileşimi olmadan tetiklenmesinde kullanılır.",
            )
            .with_evidence("\\objupdate"),
        );
    }
    normalize_findings(&mut findings);
    RtfAnalysis { summary, findings }
}

// ===========================================================================
// MSIX / AppX manifest
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MsixSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub executables: Vec<String>,
    pub capabilities: Vec<String>,
    pub has_full_trust: bool,
    pub manifest_found: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MsixAnalysis {
    pub summary: MsixSummary,
    pub findings: Vec<Finding>,
}

static XML_TAG_IDENTITY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<Identity\b[^>]{0,2000}>").expect("valid regex"));
static XML_APP_EXECUTABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<Application\b[^>]{0,2000}?\bExecutable\s*=\s*(?:"([^"]*)"|'([^']*)')"#)
        .expect("valid regex")
});
static XML_CAPABILITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<(?:Capability|rescap:Capability|uap:Capability)\b[^>]{0,500}?\bName\s*=\s*(?:"([^"]*)"|'([^']*)')"#)
        .expect("valid regex")
});

fn xml_attr(tag: &str, name: &str) -> Option<String> {
    let pattern = format!(r#"(?i)\b{name}\s*=\s*(?:"([^"]*)"|'([^']*)')"#);
    let re = Regex::new(&pattern).ok()?;
    let caps = re.captures(tag)?;
    let value = caps.get(1).or_else(|| caps.get(2))?.as_str().trim();
    if value.is_empty() {
        None
    } else {
        Some(value.chars().take(512).collect())
    }
}

/// Reads the MSIX/AppX manifest summary from a package zip.
pub fn analyze_msix(bytes: &[u8]) -> Result<MsixAnalysis, DocError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(parse_error)?;
    let mut findings: Vec<Finding> = Vec::new();
    let mut summary = MsixSummary::default();
    let manifest_bytes = read_zip_member(&mut archive, "AppxManifest.xml", 1024 * 1024);
    if let Some(data) = manifest_bytes {
        summary.manifest_found = true;
        let text = String::from_utf8_lossy(&data);
        if let Some(m) = XML_TAG_IDENTITY.find(&text) {
            let tag = m.as_str();
            summary.name = xml_attr(tag, "Name");
            summary.publisher = xml_attr(tag, "Publisher");
            summary.version = xml_attr(tag, "Version");
        }
        for caps in XML_APP_EXECUTABLE.captures_iter(&text).take(32) {
            if let Some(m) = caps.get(1).or_else(|| caps.get(2)) {
                let exe = m.as_str().trim().to_string();
                if !exe.is_empty() && !summary.executables.contains(&exe) {
                    summary.executables.push(exe);
                }
            }
        }
        for caps in XML_CAPABILITY.captures_iter(&text).take(64) {
            if let Some(m) = caps.get(1).or_else(|| caps.get(2)) {
                let cap = m.as_str().trim().to_string();
                if !cap.is_empty() && !summary.capabilities.contains(&cap) {
                    summary.capabilities.push(cap);
                }
            }
        }
        summary.has_full_trust = summary
            .capabilities
            .iter()
            .any(|c| c.eq_ignore_ascii_case("runFullTrust"));
        if summary.has_full_trust {
            findings.push(
                Finding::new(
                    "doc.msix_full_trust",
                    "document",
                    Severity::Low,
                    "MSIX paketi tam güven (runFullTrust) yetkisi istiyor",
                    "Paket, sınırlı kapsayıcı yerine masaüstü uygulaması olarak tam güvenle (runFullTrust) çalışmayı talep ediyor. Bu birçok normal masaüstü uygulamasında görülür; ancak paketin güvenilirliği ve imzası kontrol edilmelidir.",
                )
                .with_evidence("runFullTrust"),
            );
        }
    } else {
        findings.push(
            Finding::new(
                "doc.msix_manifest_unreadable",
                "document",
                Severity::Low,
                "MSIX bildirimi (AppxManifest.xml) okunamadı",
                "Paket MSIX/AppX olarak tanımlandı ancak bildirim dosyası bulunamadı veya okunamadı (bozuk ya da şifreli olabilir).",
            )
            .with_evidence("AppxManifest.xml"),
        );
    }
    normalize_findings(&mut findings);
    Ok(MsixAnalysis { summary, findings })
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::CompressionMethod;
    use zip::write::SimpleFileOptions;

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, data) in entries {
                writer.start_file(*name, opts).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    // --- Zip classification ---------------------------------------------------

    #[test]
    fn classifies_ooxml_msix_and_plain_zip() {
        let docx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<w:document/>"),
        ]);
        let names = zip_entry_names(&docx).unwrap();
        assert_eq!(detect_ooxml_kind(&names), Some(OoxmlKind::Word));
        assert!(!is_plain_zip(&names));

        let xlsx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("xl/workbook.xml", b"<workbook/>"),
        ]);
        assert_eq!(
            detect_ooxml_kind(&zip_entry_names(&xlsx).unwrap()),
            Some(OoxmlKind::Excel)
        );

        let msix = build_zip(&[("AppxManifest.xml", b"<Package/>")]);
        let msix_names = zip_entry_names(&msix).unwrap();
        assert!(detect_msix(&msix_names));
        assert!(!is_plain_zip(&msix_names));

        let plain = build_zip(&[("readme.txt", b"hello")]);
        let plain_names = zip_entry_names(&plain).unwrap();
        assert!(detect_ooxml_kind(&plain_names).is_none());
        assert!(is_plain_zip(&plain_names));
    }

    // --- OOXML ---------------------------------------------------------------

    #[test]
    fn ooxml_macro_and_embedded_executable_are_flagged() {
        let docm = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<w:document><w:body/></w:document>"),
            ("word/vbaProject.bin", b"macro-bytes"),
            ("word/activeX/activeX1.xml", b"<ax/>"),
            ("word/embeddings/payload.exe", b"MZ"),
        ]);
        let analysis = analyze_ooxml(&docm).unwrap();
        assert!(analysis.summary.has_macros);
        assert!(analysis.summary.has_activex);
        assert!(analysis.summary.has_embedded_objects);
        assert!(analysis.summary.has_embedded_executable);
        assert_eq!(analysis.summary.kind, "word");
        let rule_ids = ids(&analysis.findings);
        assert!(rule_ids.contains(&"doc.ooxml_macro"), "{rule_ids:?}");
        assert!(rule_ids.contains(&"doc.ooxml_activex"), "{rule_ids:?}");
        assert!(
            rule_ids.contains(&"doc.ooxml_embedded_executable"),
            "{rule_ids:?}"
        );
    }

    #[test]
    fn ooxml_detects_external_relationships_and_remote_template() {
        let rels = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="http://198.51.100.4/t.dotm" TargetMode="External"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image1.png"/></Relationships>"#;
        let docx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<w:document/>"),
            ("word/_rels/settings.xml.rels", rels),
        ]);
        let analysis = analyze_ooxml(&docx).unwrap();
        assert_eq!(analysis.summary.external_relationships.len(), 1);
        assert_eq!(
            analysis.summary.external_relationships[0],
            "http://198.51.100.4/t.dotm"
        );
        assert!(ids(&analysis.findings).contains(&"doc.ooxml_remote_template"));

        // An external relationship in a non-settings part is Medium, not High.
        let rels2 = br#"<Relationships><Relationship Id="rId1" Type="image" Target="https://example.test/a.png" TargetMode="External"/></Relationships>"#;
        let docx2 = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<w:document/>"),
            ("word/_rels/document.xml.rels", rels2),
        ]);
        let a2 = analyze_ooxml(&docx2).unwrap();
        assert!(ids(&a2.findings).contains(&"doc.ooxml_external_relationship"));
        assert!(!ids(&a2.findings).contains(&"doc.ooxml_remote_template"));
    }

    #[test]
    fn ooxml_detects_dde_and_clean_document_has_no_findings() {
        let dde_doc = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            (
                "word/document.xml",
                br#"<w:document><w:body><w:instrText> DDEAUTO c:\\windows\\system32\\cmd.exe "/k calc" </w:instrText></w:body></w:document>"#,
            ),
        ]);
        let analysis = analyze_ooxml(&dde_doc).unwrap();
        assert!(analysis.summary.has_dde);
        assert!(ids(&analysis.findings).contains(&"doc.ooxml_dde"));

        let clean = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            (
                "word/document.xml",
                b"<w:document><w:body><w:p><w:r><w:t>Merhaba</w:t></w:r></w:p></w:body></w:document>",
            ),
            ("word/_rels/document.xml.rels", br#"<Relationships><Relationship Id="rId1" Type="styles" Target="styles.xml"/></Relationships>"#),
        ]);
        let a = analyze_ooxml(&clean).unwrap();
        assert!(a.findings.is_empty(), "{:?}", a.findings);
    }

    #[test]
    fn ooxml_rejects_non_zip() {
        assert!(analyze_ooxml(b"not a zip").is_err());
    }

    // --- OLE ------------------------------------------------------------------

    #[test]
    fn ole_detects_legacy_word_with_macros() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.doc");
        {
            let mut comp = cfb::create(&path).unwrap();
            {
                let mut s = comp.create_stream("/WordDocument").unwrap();
                s.write_all(b"word").unwrap();
            }
            comp.create_storage("/VBA").unwrap();
            {
                let mut s = comp.create_stream("/VBA/dir").unwrap();
                s.write_all(b"macro-dir").unwrap();
            }
            {
                let mut s = comp.create_stream("/Data").unwrap();
                s.write_all(b"data").unwrap();
            }
            comp.flush().unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        let analysis = analyze_ole(&bytes).unwrap();
        assert_eq!(analysis.summary.document_type, "word");
        assert_eq!(analysis.summary.container, "ole_document");
        assert!(analysis.summary.has_macros);
        assert!(analysis.summary.stream_count >= 3);
        let rule_ids = ids(&analysis.findings);
        assert!(rule_ids.contains(&"doc.ole_macro"), "{rule_ids:?}");
    }

    #[test]
    fn ole_detects_msi_container_without_macro_findings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.msi");
        {
            let mut comp = cfb::create(&path).unwrap();
            for name in ["/_StringData", "/_StringPool", "/_Tables"] {
                let mut s = comp.create_stream(name).unwrap();
                s.write_all(b"x").unwrap();
            }
            comp.flush().unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        let analysis = analyze_ole(&bytes).unwrap();
        assert_eq!(analysis.summary.document_type, "msi");
        assert_eq!(analysis.summary.container, "msi");
        assert!(!analysis.summary.has_macros);
        assert!(analysis.findings.is_empty(), "{:?}", analysis.findings);
    }

    #[test]
    fn ole_rejects_garbage() {
        assert!(analyze_ole(&[0u8; 128]).is_err());
    }

    // --- PDF ------------------------------------------------------------------

    #[test]
    fn pdf_clean_document_has_no_findings() {
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\ntrailer\n%%EOF";
        let analysis = analyze_pdf(pdf);
        assert_eq!(analysis.summary.version.as_deref(), Some("1.7"));
        assert_eq!(analysis.summary.header_offset, 0);
        assert!(analysis.findings.is_empty(), "{:?}", analysis.findings);
    }

    #[test]
    fn pdf_detects_javascript_launch_openaction_embedded_and_uri() {
        let pdf = b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog /OpenAction 5 0 R /AA << /O 6 0 R >> /AcroForm << /XFA 7 0 R >> >>\nendobj\n5 0 obj\n<< /S /JavaScript /JS (app.alert('x')) >>\nendobj\n6 0 obj\n<< /S /Launch /F (cmd.exe) >>\nendobj\n8 0 obj\n<< /Type /EmbeddedFile /Encrypt 9 0 R /ObjStm 3 0 R /URI (http://198.51.100.20/a) /SubmitForm >>\nendobj\n%%EOF";
        let analysis = analyze_pdf(pdf);
        let s = &analysis.summary;
        assert!(s.has_javascript);
        assert!(s.has_open_action);
        assert!(s.has_additional_actions);
        assert!(s.has_launch_action);
        assert!(s.has_embedded_files);
        assert!(s.has_uri_actions);
        assert_eq!(s.urls, vec!["http://198.51.100.20/a"]);
        assert!(s.has_submit_form);
        assert!(s.has_xfa);
        assert!(s.has_encrypt);
        assert!(s.has_object_streams);
        assert!(s.has_acroform);
        let rule_ids = ids(&analysis.findings);
        for expected in [
            "doc.pdf_open_action",
            "doc.pdf_javascript",
            "doc.pdf_additional_actions",
            "doc.pdf_launch_action",
            "doc.pdf_embedded_files",
            "doc.pdf_uri_actions",
            "doc.pdf_submit_form",
            "doc.pdf_xfa",
            "doc.pdf_encrypted",
            "doc.pdf_object_streams",
        ] {
            assert!(
                rule_ids.contains(&expected),
                "missing {expected}: {rule_ids:?}"
            );
        }
        let open = analysis
            .findings
            .iter()
            .find(|f| f.rule_id == "doc.pdf_open_action")
            .unwrap();
        assert_eq!(open.severity, Severity::High);
    }

    #[test]
    fn pdf_header_offset_is_flagged_and_js_name_is_not_javascript() {
        let mut pdf = b"GIF89a junk prefix ".to_vec();
        pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj << /JSDK /JSTest >>");
        let analysis = analyze_pdf(&pdf);
        assert_eq!(analysis.summary.header_offset, 19);
        assert!(ids(&analysis.findings).contains(&"doc.pdf_header_offset"));
        assert!(!analysis.summary.has_javascript);
    }

    // --- LNK ------------------------------------------------------------------

    fn build_lnk(
        show_command: u32,
        target: &str,
        args: Option<&str>,
        network: Option<&str>,
    ) -> Vec<u8> {
        let mut flags: u32 = 0;
        let mut out = vec![0u8; 0x4C];
        out[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        out[4..20].copy_from_slice(&LNK_CLSID);
        // We build LinkInfo (optionally unicode) and StringData (arguments).
        flags |= LNK_FLAG_LINK_INFO | LNK_FLAG_IS_UNICODE;
        if args.is_some() {
            flags |= LNK_FLAG_ARGUMENTS;
        }
        out[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        out[0x3C..0x40].copy_from_slice(&show_command.to_le_bytes());

        // LinkInfo block
        let mut info = vec![0u8; 0x24];
        let info_header_size = if network.is_some() { 0x24 } else { 0x1C };
        info[4..8].copy_from_slice(&(info_header_size as u32).to_le_bytes());
        let mut info_flags = 0u32;
        if !target.is_empty() {
            info_flags |= 0x1;
        }
        if network.is_some() {
            info_flags |= 0x2;
        }
        info[8..12].copy_from_slice(&info_flags.to_le_bytes());
        if !target.is_empty() {
            let base_off = info.len() as u32;
            info[16..20].copy_from_slice(&base_off.to_le_bytes());
            info.extend_from_slice(target.as_bytes());
            info.push(0);
            let suffix_off = info.len() as u32;
            info[24..28].copy_from_slice(&suffix_off.to_le_bytes());
            info.push(0);
        }
        if let Some(share) = network {
            let cnrl_off = info.len() as u32;
            info[20..24].copy_from_slice(&cnrl_off.to_le_bytes());
            if info.len() < 0x1C {
                info.resize(0x1C, 0);
            }
            let mut cnrl = vec![0u8; 0x14];
            let name_off = 0x14u32;
            cnrl[8..12].copy_from_slice(&name_off.to_le_bytes());
            cnrl.extend_from_slice(share.as_bytes());
            cnrl.push(0);
            let cnrl_len = cnrl.len() as u32;
            cnrl[0..4].copy_from_slice(&cnrl_len.to_le_bytes());
            info.extend_from_slice(&cnrl);
        }
        if info_header_size == 0x24 {
            // No unicode offsets set (zero) - parser falls back to ANSI.
            info.resize(info.len().max(0x24), 0);
        }
        let info_len = info.len() as u32;
        info[0..4].copy_from_slice(&info_len.to_le_bytes());
        out.extend_from_slice(&info);

        if let Some(args) = args {
            let units: Vec<u16> = args.encode_utf16().collect();
            out.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                out.extend_from_slice(&u.to_le_bytes());
            }
        }
        // Terminal ExtraData block
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    #[test]
    fn lnk_parses_benign_shortcut() {
        let lnk = build_lnk(1, r"C:\Program Files\App\app.exe", None, None);
        let analysis = analyze_lnk(&lnk).unwrap();
        assert_eq!(
            analysis.summary.local_base_path.as_deref(),
            Some(r"C:\Program Files\App\app.exe")
        );
        assert_eq!(analysis.summary.show_command, "normal");
        assert!(analysis.summary.arguments.is_none());
        let rule_ids = ids(&analysis.findings);
        assert!(
            rule_ids.contains(&"doc.lnk.executable_target"),
            "{rule_ids:?}"
        );
        assert!(!rule_ids.contains(&"doc.lnk.suspicious_arguments"));
        assert!(!rule_ids.contains(&"doc.lnk.hidden_window"));
    }

    #[test]
    fn lnk_flags_powershell_hidden_unc_and_arguments() {
        let lnk = build_lnk(
            0,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some("-NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgA"),
            None,
        );
        let analysis = analyze_lnk(&lnk).unwrap();
        assert_eq!(analysis.summary.show_command, "hidden");
        assert!(
            analysis
                .summary
                .arguments
                .as_deref()
                .unwrap()
                .contains("-EncodedCommand")
        );
        let rule_ids = ids(&analysis.findings);
        assert!(
            rule_ids.contains(&"doc.lnk.system_tool_target"),
            "{rule_ids:?}"
        );
        assert!(
            rule_ids.contains(&"doc.lnk.suspicious_arguments"),
            "{rule_ids:?}"
        );
        assert!(rule_ids.contains(&"doc.lnk.hidden_window"), "{rule_ids:?}");

        let unc = build_lnk(1, "", None, Some(r"\\fileserver\share\tool.exe"));
        let a = analyze_lnk(&unc).unwrap();
        assert_eq!(
            a.summary.network_share.as_deref(),
            Some(r"\\fileserver\share\tool.exe")
        );
        assert!(ids(&a.findings).contains(&"doc.lnk.unc_target"));
    }

    #[test]
    fn lnk_suspicious_temp_target_and_benign_arguments() {
        let temp = build_lnk(
            1,
            r"C:\Users\exsel\AppData\Local\Temp\dropper.exe",
            None,
            None,
        );
        let a = analyze_lnk(&temp).unwrap();
        assert!(ids(&a.findings).contains(&"doc.lnk.suspicious_target_location"));

        let benign_args = build_lnk(1, r"C:\Tools\viewer.exe", Some("--open notes.txt"), None);
        let b = analyze_lnk(&benign_args).unwrap();
        assert!(ids(&b.findings).contains(&"doc.lnk.arguments"));
        assert!(!ids(&b.findings).contains(&"doc.lnk.suspicious_arguments"));
    }

    #[test]
    fn lnk_rejects_invalid_data() {
        assert!(analyze_lnk(b"short").is_err());
        assert!(analyze_lnk(&[0u8; 100]).is_err());
    }

    // --- URL shortcut ---------------------------------------------------------

    #[test]
    fn url_shortcut_benign_http_has_no_findings() {
        let url = b"[InternetShortcut]\r\nURL=https://www.example.com/docs\r\nIconFile=https://www.example.com/favicon.ico\r\n";
        let analysis = analyze_url_shortcut(url);
        assert_eq!(
            analysis.summary.url.as_deref(),
            Some("https://www.example.com/docs")
        );
        assert_eq!(
            analysis.summary.icon_file.as_deref(),
            Some("https://www.example.com/favicon.ico")
        );
        assert!(analysis.findings.is_empty(), "{:?}", analysis.findings);
    }

    #[test]
    fn url_shortcut_flags_dangerous_schemes_and_phishing_hosts() {
        let js = b"[InternetShortcut]\nURL=javascript:alert(1)\n";
        let a = analyze_url_shortcut(js);
        assert!(ids(&a.findings).contains(&"doc.url_shortcut.suspicious_scheme"));
        let f = &a.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert!(!f.evidence.as_deref().unwrap_or("").contains("alert"));

        let file = b"[InternetShortcut]\nURL=file://server/share/x.exe\n";
        assert!(
            ids(&analyze_url_shortcut(file).findings).contains(&"doc.url_shortcut.file_scheme")
        );

        let phish = b"[InternetShortcut]\r\nURL=https://www.microsoft.com@198.51.100.5/login\r\n";
        let p = analyze_url_shortcut(phish);
        let rule_ids = ids(&p.findings);
        assert!(
            rule_ids.contains(&"doc.url_shortcut.userinfo"),
            "{rule_ids:?}"
        );
        assert!(
            rule_ids.contains(&"doc.url_shortcut.raw_ip"),
            "{rule_ids:?}"
        );

        let puny = b"[InternetShortcut]\nURL=https://xn--paypa-0qa.com/login\n";
        assert!(ids(&analyze_url_shortcut(puny).findings).contains(&"doc.url_shortcut.punycode"));

        let exe = b"[InternetShortcut]\nURL=https://example.test/setup.exe?x=1\n";
        assert!(
            ids(&analyze_url_shortcut(exe).findings).contains(&"doc.url_shortcut.executable_url")
        );
    }

    // --- RTF ------------------------------------------------------------------

    #[test]
    fn rtf_flags_objupdate_and_embedded_object() {
        let rtf = br"{\rtf1\ansi{\object\objemb{\*\objclass OLE2Link}{\*\objdata 0105000002000000}\objupdate}}";
        let analysis = analyze_rtf(rtf);
        assert!(analysis.summary.has_objdata);
        assert!(analysis.summary.has_objupdate);
        assert_eq!(analysis.summary.objclasses, vec!["OLE2Link"]);
        let rule_ids = ids(&analysis.findings);
        assert!(
            rule_ids.contains(&"doc.rtf_embedded_object"),
            "{rule_ids:?}"
        );
        assert!(rule_ids.contains(&"doc.rtf_objupdate"), "{rule_ids:?}");

        let plain = br"{\rtf1\ansi Merhaba dunya}";
        assert!(analyze_rtf(plain).findings.is_empty());
    }

    // --- MSIX -----------------------------------------------------------------

    #[test]
    fn msix_manifest_is_summarised_and_full_trust_flagged() {
        let manifest = br#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities">
  <Identity Name="Contoso.App" Publisher="CN=Contoso" Version="1.2.3.0" ProcessorArchitecture="x64" />
  <Capabilities><rescap:Capability Name="runFullTrust" /></Capabilities>
  <Applications><Application Id="App" Executable="bin\Contoso.exe" EntryPoint="Windows.FullTrustApplication" /></Applications>
</Package>"#;
        let msix = build_zip(&[("AppxManifest.xml", manifest), ("bin/Contoso.exe", b"MZ")]);
        let analysis = analyze_msix(&msix).unwrap();
        let s = &analysis.summary;
        assert!(s.manifest_found);
        assert_eq!(s.name.as_deref(), Some("Contoso.App"));
        assert_eq!(s.publisher.as_deref(), Some("CN=Contoso"));
        assert_eq!(s.version.as_deref(), Some("1.2.3.0"));
        assert_eq!(s.executables, vec![r"bin\Contoso.exe"]);
        assert_eq!(s.capabilities, vec!["runFullTrust"]);
        assert!(s.has_full_trust);
        assert!(ids(&analysis.findings).contains(&"doc.msix_full_trust"));
    }
}
