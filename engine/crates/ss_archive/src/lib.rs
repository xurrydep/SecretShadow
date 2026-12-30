//! Safe archive inventory.
//!
//! Nothing is ever extracted to disk. ZIP entries are first inspected via
//! `by_index_raw` (central directory metadata only, no decompression). ZIP/TAR
//! contents are never unpacked; only nested archives (and small GZIP payloads)
//! are decompressed into memory under explicit caps so their inventory can be
//! inspected as well. All limits are enforced: entry count, total declared
//! expanded size, nesting depth, per-nested-archive bytes and compression
//! ratio heuristics.
//!
//! 7z / RAR / CAB / ISO are identified only; they produce an explicit
//! "unsupported format" finding so the limitation is visible to the user.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek};

use serde::{Deserialize, Serialize};
use ss_core::analysis::{Finding, normalize_findings};
use ss_core::model::Severity;
use ss_magic::{is_executable_extension, is_script_extension};

/// Maximum characters kept for an entry name.
pub const MAX_ARCHIVE_ENTRY_NAME_CHARS: usize = 512;
/// Maximum entries stored in the summary sample.
const MAX_SAMPLE_ENTRIES: usize = 64;
/// Expanded size above which a high compression ratio is treated as a bomb
/// heuristic.
const BOMB_MIN_EXPANDED_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ArchiveError {
    #[error("arşiv ayrıştırılamadı: {0}")]
    Parse(String),
}

/// Resource limits for archive inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Maximum number of entries inspected (across all nesting levels).
    pub max_entries: usize,
    /// Maximum declared total expanded bytes before the archive is flagged.
    pub max_expanded_bytes: u64,
    /// Maximum nesting depth (number of nested archives that are opened).
    pub max_depth: usize,
    /// Maximum bytes read in memory for a single nested archive / gzip payload.
    pub max_nested_bytes: usize,
    /// Compression ratio at or above which (with enough expanded data) a bomb
    /// heuristic finding is emitted.
    pub max_compression_ratio: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_expanded_bytes: 512 * 1024 * 1024,
            max_depth: 3,
            max_nested_bytes: 64 * 1024 * 1024,
            max_compression_ratio: 100,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Zip,
    Tar,
    Gzip,
    SevenZip,
    Rar,
    Cab,
    Iso,
}

impl ArchiveFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::Tar => "tar",
            ArchiveFormat::Gzip => "gzip",
            ArchiveFormat::SevenZip => "7z",
            ArchiveFormat::Rar => "rar",
            ArchiveFormat::Cab => "cab",
            ArchiveFormat::Iso => "iso",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveEntry {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    pub encrypted: bool,
    pub is_dir: bool,
    pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveSummary {
    pub format: String,
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub total_compressed_bytes: u64,
    /// Compressed bytes described by the processed entries (or gzip input).
    pub bytes_inspected: u64,
    pub max_depth_reached: usize,
    /// True when an entry/size limit stopped a full inventory.
    pub truncated: bool,
    pub nested_archives: usize,
    pub nested_formats: Vec<String>,
    pub encrypted_entries: usize,
    pub executable_entries: usize,
    pub macro_document_entries: usize,
    pub path_traversal_entries: usize,
    pub entries_sample: Vec<ArchiveEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gzip_original_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gzip_uncompressed_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveAnalysis {
    pub summary: ArchiveSummary,
    pub findings: Vec<Finding>,
}

// ===========================================================================
// Finding specifications
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Spec {
    rule_id: &'static str,
    severity: Severity,
    title: &'static str,
    explanation: &'static str,
}

const S_TRAVERSAL: Spec = Spec {
    rule_id: "archive.path_traversal",
    severity: Severity::High,
    title: "Arşivde dizin dışına yazma yolu (path traversal)",
    explanation: "Arşiv girdilerinden biri '..' bileşeni içeriyor ve arşiv açıldığında hedef klasörün dışına dosya yazılmasına yol açabilir (Zip Slip). Girdi adı arşivden çıkarılmadan önce mutlaka doğrulanmalıdır.",
};
const S_ABSOLUTE: Spec = Spec {
    rule_id: "archive.absolute_path",
    severity: Severity::Medium,
    title: "Arşiv girdisi mutlak yol içeriyor",
    explanation: "Bir arşiv girdisinin adı sürücü harfi veya kök dizinle başlıyor. Bu tür adlar arşiv açılırken beklenmedik konumlara yazma girişimi için kullanılabilir.",
};
const S_UNC: Spec = Spec {
    rule_id: "archive.unc_path",
    severity: Severity::Medium,
    title: "Arşiv girdisi ağ paylaşımı (UNC) yolunu andırıyor",
    explanation: "Bir arşiv girdisinin adı ağ paylaşımı biçiminde (\\\\sunucu\\paylaşım). Arşiv açma araçları bu yolu yerel bir dosya adı olarak yazabilir veya ağ erişimi tetikleyebilir.",
};
const S_ADS: Spec = Spec {
    rule_id: "archive.alternative_data_stream",
    severity: Severity::Medium,
    title: "Arşiv girdisinde alternatif veri akışı (:) işareti",
    explanation: "Bir arşiv girdisinin adı iki nokta üst üste (:) içeriyor. NTFS alternatif veri akışları (ADS) dosyanın görünen içeriğinin yanında gizli veri saklamak için kullanılabilir.",
};
const S_DOUBLE_EXT: Spec = Spec {
    rule_id: "archive.double_extension",
    severity: Severity::High,
    title: "Arşivde çift uzantılı dosya",
    explanation: "Bir dosya adı zararsız görünen bir belge uzantısından sonra çalıştırılabilir bir uzantıyla bitiyor (ör. fatura.pdf.exe). Bu, kullanıcıyı dosya türü hakkında yanıltmak için yaygın kullanılan bir tekniktir.",
};
const S_EXECUTABLE: Spec = Spec {
    rule_id: "archive.executable_inside",
    severity: Severity::Medium,
    title: "Arşiv içinde çalıştırılabilir veya script dosya",
    explanation: "Arşiv çalıştırılabilir (exe, dll, scr...) veya script (ps1, bat, vbs, js...) uzantılı dosyalar içeriyor. Bu dosyalar arşiv açıldığında kendiliğinden çalışmaz; ancak kullanıcı çalıştırırsa etkin olur. Kaynağı bilinmeyen arşivlerde dikkatli olunmalıdır.",
};
const S_MACRO_DOC: Spec = Spec {
    rule_id: "archive.macro_document_inside",
    severity: Severity::High,
    title: "Arşiv içinde makro etkin Office belgesi",
    explanation: "Arşiv, makro çalıştırabilen bir Office belgesi (docm, xlsm, pptm ve benzeri) içeriyor. Makrolar belge açıldığında zararlı kod çalıştırmak için kullanılabilir; belge arşivden çıkarılıp ayrıca analiz edilmelidir.",
};
const S_LEGACY_OFFICE: Spec = Spec {
    rule_id: "archive.legacy_office_document",
    severity: Severity::Low,
    title: "Arşiv içinde eski biçim Office belgesi",
    explanation: "Arşiv eski OLE biçimli bir Office belgesi (.doc/.xls/.ppt) içeriyor. Bu belgeler VBA makrosu barındırabilir; içeriği arşivden çıkarılmadan makro varlığı doğrulanamaz.",
};
const S_ENCRYPTED: Spec = Spec {
    rule_id: "archive.encrypted_entries",
    severity: Severity::Medium,
    title: "Arşivde şifreli girdiler var",
    explanation: "Arşiv girdileri şifrelenmiş. Şifreli içerik bu statik taramada incelenemez; saldırganlar bu yöntemi güvenlik tarayıcılarından kaçınmak için de kullanır. Parola güvenilir bir kanaldan alınmadıysa arşiv açılmamalıdır.",
};
const S_ENTRY_LIMIT: Spec = Spec {
    rule_id: "archive.entry_limit",
    severity: Severity::Medium,
    title: "Arşiv girdi sayısı sınırını aştı",
    explanation: "Arşiv, güvenli inceleme için belirlenen girdi sayısı sınırından fazlasını içeriyor; kalan girdiler taranmadı. Bu durum kötü niyetli bir arşiv (kaynak tüketimi) olabileceği gibi çok büyük meşru bir arşivden de kaynaklanabilir.",
};
const S_EXPANDED_LIMIT: Spec = Spec {
    rule_id: "archive.expanded_size_limit",
    severity: Severity::High,
    title: "Arşiv açıldığında boyut sınırını aşıyor",
    explanation: "Arşiv girdilerinin bildirilen toplam açılmış boyutu güvenli inceleme sınırını aşıyor veya sıkıştırılmış verinin bildirilen boyuttan fazlasını üretmesi nedeniyle inceleme durduruldu. Bu, zip bombı (decompression bomb) veya aşırı büyük bir arşiv olabilir.",
};
const S_HIGH_RATIO: Spec = Spec {
    rule_id: "archive.high_compression_ratio",
    severity: Severity::High,
    title: "Aşırı yüksek sıkıştırma oranı (zip bombı olabilir)",
    explanation: "Çok küçük sıkıştırılmış veri çok büyük bir açılmış boyuta genişliyor. Bu bir zip bombı (decompression bomb) saldırısına işaret edebilir; güvenlik yazılımlarını veya disk alanını tüketmek için kullanılır. Arşiv otomatik olarak açılmamalıdır.",
};
const S_NESTED_UNSUPPORTED: Spec = Spec {
    rule_id: "archive.unsupported_format",
    severity: Severity::Low,
    title: "Desteklenmeyen arşiv biçimi (yalnızca tanıma)",
    explanation: "Arşiv 7z, RAR, CAB veya ISO gibi bu sürümde içerik listesi çıkarılamayan bir biçimde. Dosya yalnızca tanındı; içeriği taranamadı. Bu bir güvenlik açığı değildir, bilinen bir sınırlamadır.",
};
const S_NESTED_TOO_LARGE: Spec = Spec {
    rule_id: "archive.nested_too_large",
    severity: Severity::Low,
    title: "İç içe arşiv inceleme boyutunu aştı",
    explanation: "Bir arşivin içindeki arşiv dosyası, bellekte açılıp incelenebilecek güvenli boyut sınırından büyük. Bu iç arşivin içeriği taranmadı; ayrı olarak çıkarılıp analiz edilebilir.",
};
const S_MAX_DEPTH: Spec = Spec {
    rule_id: "archive.max_depth",
    severity: Severity::Low,
    title: "İç içe arşiv derinlik sınırına ulaşıldı",
    explanation: "Arşivler yapılandırılmış güvenli iç içe geçme derinliğinden daha fazla katman içeriyor. Daha derin katmanların içeriği taranmadı; bu yapı zararsız olabilir ancak tarayıcıyı yormak için de kullanılabilir.",
};
const S_NESTED_UNREADABLE: Spec = Spec {
    rule_id: "archive.nested_unreadable",
    severity: Severity::Low,
    title: "İç içe arşiv açılamadı",
    explanation: "Bir arşivin içindeki arşiv dosyası okunamadı (bozuk, şifreli veya desteklenmeyen sıkıştırma yöntemi olabilir). İçeriği taranmadı.",
};

// ===========================================================================
// Inspector
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NestedKind {
    Zip,
    Tar,
    Gzip,
    Unsupported,
}

struct Inspector<'a> {
    limits: &'a ArchiveLimits,
    summary: ArchiveSummary,
    evidence: BTreeMap<&'static str, (Spec, Vec<String>)>,
    max_ratio: f64,
}

impl<'a> Inspector<'a> {
    fn new(format: &str, limits: &'a ArchiveLimits) -> Self {
        Self {
            limits,
            summary: ArchiveSummary {
                format: format.to_string(),
                ..Default::default()
            },
            evidence: BTreeMap::new(),
            max_ratio: 0.0,
        }
    }

    fn report(&mut self, spec: Spec, evidence: impl Into<String>) {
        let entry = self
            .evidence
            .entry(spec.rule_id)
            .or_insert_with(|| (spec, Vec::new()));
        let text: String = evidence.into().chars().take(120).collect();
        if entry.1.len() < 3 && !entry.1.contains(&text) {
            entry.1.push(text);
        }
    }

    fn nested_format(&mut self, label: &str) {
        if !self.summary.nested_formats.iter().any(|f| f == label) {
            self.summary.nested_formats.push(label.to_string());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_entry(
        &mut self,
        raw_name: &str,
        size: u64,
        compressed: u64,
        encrypted: bool,
        is_dir: bool,
        depth: usize,
        allow_nested: bool,
    ) -> Option<NestedKind> {
        self.summary.entry_count += 1;
        self.summary.max_depth_reached = self.summary.max_depth_reached.max(depth);
        let name: String = raw_name
            .chars()
            .take(MAX_ARCHIVE_ENTRY_NAME_CHARS)
            .collect();
        let display = clip(&name);
        self.summary.total_uncompressed_bytes =
            self.summary.total_uncompressed_bytes.saturating_add(size);
        self.summary.total_compressed_bytes = self
            .summary
            .total_compressed_bytes
            .saturating_add(compressed);
        self.summary.bytes_inspected = self.summary.bytes_inspected.saturating_add(compressed);

        if !is_dir && compressed > 0 && size > 0 {
            let ratio = size as f64 / compressed as f64;
            if ratio > self.max_ratio {
                self.max_ratio = ratio;
            }
        }
        if self.summary.total_uncompressed_bytes > self.limits.max_expanded_bytes {
            self.summary.truncated = true;
            self.report(
                S_EXPANDED_LIMIT,
                format!(
                    "bildirilen toplam {} bayt",
                    self.summary.total_uncompressed_bytes
                ),
            );
        }

        // --- Path anomalies ---------------------------------------------------
        let normalized = name.replace('\\', "/");
        let trimmed_end = normalized.trim_end_matches('/');
        let has_traversal = trimmed_end.split('/').any(|c| c == "..");
        let is_unc = name.starts_with("\\\\") || normalized.starts_with("//");
        let drive_prefix = normalized.len() >= 2
            && normalized.as_bytes()[0].is_ascii_alphabetic()
            && normalized.as_bytes()[1] == b':';
        let is_absolute = normalized.starts_with('/') || drive_prefix;
        let rest_after_drive = if drive_prefix {
            &normalized[2..]
        } else {
            normalized.as_str()
        };
        let has_ads = rest_after_drive.split('/').any(|c| c.contains(':'));

        if has_traversal {
            self.summary.path_traversal_entries += 1;
            self.report(S_TRAVERSAL, display.clone());
        }
        if is_absolute {
            self.report(S_ABSOLUTE, display.clone());
        }
        if is_unc {
            self.report(S_UNC, display.clone());
        }
        if has_ads {
            self.report(S_ADS, display.clone());
        }

        if self.summary.entries_sample.len() < MAX_SAMPLE_ENTRIES && depth <= 2 {
            self.summary.entries_sample.push(ArchiveEntry {
                name: clip(&name),
                size,
                compressed_size: compressed,
                encrypted,
                is_dir,
                depth,
            });
        }
        if is_dir {
            return None;
        }

        if encrypted {
            self.summary.encrypted_entries += 1;
            self.report(S_ENCRYPTED, format!("{display} ({size} bayt)"));
        }

        // --- Extension based checks -------------------------------------------
        let without_trailing = name.trim_end_matches([' ', '.']);
        let basename = without_trailing
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(without_trailing);
        let ext = ss_magic::extension_of(basename).unwrap_or_default();

        // Double extension: benign looking extension followed by an executable
        // or script extension.
        let parts: Vec<String> = basename
            .to_ascii_lowercase()
            .split('.')
            .map(|s| s.to_string())
            .collect();
        if parts.len() >= 3 {
            let last = parts[parts.len() - 1].as_str();
            let prev = parts[parts.len() - 2].as_str();
            let benign_doc_ext = matches!(
                prev,
                "pdf"
                    | "doc"
                    | "docx"
                    | "xls"
                    | "xlsx"
                    | "ppt"
                    | "pptx"
                    | "jpg"
                    | "jpeg"
                    | "png"
                    | "gif"
                    | "bmp"
                    | "txt"
                    | "csv"
                    | "rtf"
                    | "mp3"
                    | "mp4"
                    | "avi"
                    | "mkv"
                    | "zip"
                    | "rar"
                    | "7z"
                    | "html"
                    | "htm"
                    | "xml"
                    | "json"
                    | "log"
                    | "ini"
                    | "url"
                    | "lnk"
                    | "reg"
            );
            if benign_doc_ext && (is_executable_extension(last) || is_script_extension(last)) {
                self.report(S_DOUBLE_EXT, display.clone());
            }
        }

        if is_executable_extension(&ext) || is_script_extension(&ext) {
            self.summary.executable_entries += 1;
            self.report(S_EXECUTABLE, format!("{display} ({size} bayt)"));
        }

        let is_macro_doc = matches!(
            ext.as_str(),
            "docm" | "xlsm" | "pptm" | "dotm" | "xltm" | "potm" | "xlam" | "ppam" | "sldm"
        );
        if is_macro_doc {
            self.summary.macro_document_entries += 1;
            self.report(S_MACRO_DOC, format!("{display} ({size} bayt)"));
        } else if matches!(ext.as_str(), "doc" | "xls" | "ppt") {
            self.report(S_LEGACY_OFFICE, format!("{display} ({size} bayt)"));
        }

        // --- Nested archives ---------------------------------------------------
        if allow_nested {
            let nested: Option<(NestedKind, &'static str)> = match ext.as_str() {
                "zip" | "jar" => Some((NestedKind::Zip, "zip")),
                "tar" => Some((NestedKind::Tar, "tar")),
                "gz" | "tgz" => Some((NestedKind::Gzip, "gzip")),
                "7z" => Some((NestedKind::Unsupported, "7z")),
                "rar" => Some((NestedKind::Unsupported, "rar")),
                "cab" => Some((NestedKind::Unsupported, "cab")),
                "iso" => Some((NestedKind::Unsupported, "iso")),
                "xz" => Some((NestedKind::Unsupported, "xz")),
                "bz2" => Some((NestedKind::Unsupported, "bz2")),
                _ => None,
            };
            if let Some((kind, label)) = nested {
                self.summary.nested_archives += 1;
                self.nested_format(label);
                if kind == NestedKind::Unsupported {
                    self.report(S_NESTED_UNSUPPORTED, format!("{display} ({label})"));
                    return None;
                }
                if depth >= self.limits.max_depth {
                    self.report(S_MAX_DEPTH, format!("{display} (derinlik {depth})"));
                    return None;
                }
                if size > self.limits.max_nested_bytes as u64 {
                    self.report(S_NESTED_TOO_LARGE, format!("{display} ({size} bayt)"));
                    return None;
                }
                if self.summary.total_uncompressed_bytes.saturating_add(size)
                    > self.limits.max_expanded_bytes
                {
                    self.summary.truncated = true;
                    self.report(S_EXPANDED_LIMIT, format!("iç arşiv {display}"));
                    return None;
                }
                return Some(kind);
            }
        }
        None
    }

    fn finish(mut self) -> (ArchiveSummary, Vec<Finding>) {
        if self.max_ratio >= self.limits.max_compression_ratio as f64
            && self.summary.total_uncompressed_bytes >= BOMB_MIN_EXPANDED_BYTES
        {
            self.report(
                S_HIGH_RATIO,
                format!(
                    "oran ≈ {:.0}:1, açılan {} bayt",
                    self.max_ratio, self.summary.total_uncompressed_bytes
                ),
            );
        }
        let mut findings: Vec<Finding> = Vec::new();
        for (spec, evidences) in self.evidence.values() {
            let mut finding = Finding::new(
                spec.rule_id,
                "archive",
                spec.severity,
                spec.title,
                spec.explanation,
            );
            if !evidences.is_empty() {
                finding = finding.with_evidence(evidences.join(", "));
            }
            findings.push(finding);
        }
        normalize_findings(&mut findings);
        (self.summary, findings)
    }
}

fn clip(text: &str) -> String {
    let mut out: String = text.chars().take(120).collect();
    if text.chars().count() > 120 {
        out.push('…');
    }
    out.replace(['\r', '\n', '\t'], " ")
}

fn looks_like_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
}

fn looks_like_tar(bytes: &[u8]) -> bool {
    bytes.len() >= 512 && &bytes[257..262] == b"ustar"
}

// ===========================================================================
// ZIP
// ===========================================================================

fn read_zip_nested<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    index: usize,
    declared_size: u64,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    // Never decompress more than the smaller of the declared size and cap.
    let limit = (declared_size as usize).min(max_bytes);
    let entry = archive.by_index(index).ok()?;
    let mut buf = Vec::with_capacity(limit.min(1024 * 1024));
    entry.take(limit as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > limit {
        return None;
    }
    Some(buf)
}

fn scan_zip(bytes: &[u8], depth: usize, ins: &mut Inspector) -> Result<(), ArchiveError> {
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| ArchiveError::Parse(e.to_string()))?;
    let total = archive.len();
    for index in 0..total {
        if ins.summary.entry_count >= ins.limits.max_entries {
            ins.summary.truncated = true;
            ins.report(
                S_ENTRY_LIMIT,
                format!("{} girdi sınırı", ins.limits.max_entries),
            );
            break;
        }
        let (name, size, compressed, encrypted) = match archive.by_index_raw(index) {
            Ok(entry) => (
                entry.name().to_string(),
                entry.size(),
                entry.compressed_size(),
                entry.encrypted(),
            ),
            Err(_) => continue,
        };
        let is_dir = name.ends_with('/') || name.ends_with('\\');
        let plan = ins.inspect_entry(&name, size, compressed, encrypted, is_dir, depth, true);
        let Some(kind) = plan else {
            continue;
        };
        let data = read_zip_nested(&mut archive, index, size, ins.limits.max_nested_bytes);
        let Some(data) = data else {
            ins.report(S_NESTED_UNREADABLE, clip(&name));
            continue;
        };
        match kind {
            NestedKind::Zip => {
                if let Err(e) = scan_zip(&data, depth + 1, ins) {
                    ins.report(S_NESTED_UNREADABLE, format!("{}: {e}", clip(&name)));
                }
            }
            NestedKind::Tar => {
                if let Err(e) = scan_tar(&data, depth + 1, ins) {
                    ins.report(S_NESTED_UNREADABLE, format!("{}: {e}", clip(&name)));
                }
            }
            NestedKind::Gzip => {
                if let Err(e) = scan_gzip(&data, depth + 1, ins) {
                    ins.report(S_NESTED_UNREADABLE, format!("{}: {e}", clip(&name)));
                }
            }
            NestedKind::Unsupported => {}
        }
    }
    Ok(())
}

/// Inventories a ZIP archive without extracting anything.
pub fn analyze_zip(bytes: &[u8], limits: &ArchiveLimits) -> Result<ArchiveAnalysis, ArchiveError> {
    let mut ins = Inspector::new("zip", limits);
    scan_zip(bytes, 0, &mut ins)?;
    let (summary, findings) = ins.finish();
    Ok(ArchiveAnalysis { summary, findings })
}

// ===========================================================================
// TAR
// ===========================================================================

fn scan_tar(bytes: &[u8], depth: usize, ins: &mut Inspector) -> Result<(), ArchiveError> {
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    let entries = archive
        .entries()
        .map_err(|e| ArchiveError::Parse(e.to_string()))?;
    for entry in entries {
        if ins.summary.entry_count >= ins.limits.max_entries {
            ins.summary.truncated = true;
            ins.report(
                S_ENTRY_LIMIT,
                format!("{} girdi sınırı", ins.limits.max_entries),
            );
            break;
        }
        let Ok(mut entry) = entry else {
            break;
        };
        let header = entry.header();
        let size = header.size().unwrap_or(0);
        let is_dir = header.entry_type().is_dir();
        let name = entry
            .path()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let plan = ins.inspect_entry(&name, size, size, false, is_dir, depth, true);
        let Some(kind) = plan else {
            continue;
        };
        let limit = (size as usize).min(ins.limits.max_nested_bytes);
        let mut buf = Vec::new();
        if entry
            .by_ref()
            .take(limit as u64 + 1)
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() > limit
        {
            ins.report(S_NESTED_UNREADABLE, clip(&name));
            continue;
        }
        match kind {
            NestedKind::Zip => {
                if let Err(e) = scan_zip(&buf, depth + 1, ins) {
                    ins.report(S_NESTED_UNREADABLE, format!("{}: {e}", clip(&name)));
                }
            }
            NestedKind::Tar => {
                if let Err(e) = scan_tar(&buf, depth + 1, ins) {
                    ins.report(S_NESTED_UNREADABLE, format!("{}: {e}", clip(&name)));
                }
            }
            NestedKind::Gzip => {
                if let Err(e) = scan_gzip(&buf, depth + 1, ins) {
                    ins.report(S_NESTED_UNREADABLE, format!("{}: {e}", clip(&name)));
                }
            }
            NestedKind::Unsupported => {}
        }
    }
    Ok(())
}

/// Inventories an uncompressed TAR archive (headers only).
pub fn analyze_tar(bytes: &[u8], limits: &ArchiveLimits) -> Result<ArchiveAnalysis, ArchiveError> {
    let mut ins = Inspector::new("tar", limits);
    scan_tar(bytes, 0, &mut ins)?;
    let (summary, findings) = ins.finish();
    Ok(ArchiveAnalysis { summary, findings })
}

// ===========================================================================
// GZIP
// ===========================================================================

/// Extracts the optional original file name (FNAME) from a gzip header.
pub fn parse_gzip_name(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 10 || bytes[0] != 0x1f || bytes[1] != 0x8b || bytes[2] != 0x08 {
        return None;
    }
    let flags = bytes[3];
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        let xl = bytes.get(pos..pos + 2)?;
        let xlen = u16::from_le_bytes([xl[0], xl[1]]) as usize;
        pos = pos.checked_add(2 + xlen)?;
    }
    if flags & 0x08 != 0 {
        let rest = bytes.get(pos..)?;
        let end = rest.iter().position(|b| *b == 0)?;
        let name = String::from_utf8_lossy(&rest[..end]).trim().to_string();
        if name.is_empty() {
            return None;
        }
        return Some(name.chars().take(MAX_ARCHIVE_ENTRY_NAME_CHARS).collect());
    }
    None
}

fn scan_gzip(bytes: &[u8], depth: usize, ins: &mut Inspector) -> Result<(), ArchiveError> {
    let original_name = parse_gzip_name(bytes);
    if let Some(name) = &original_name {
        ins.summary.gzip_original_name = Some(name.clone());
    }
    let isize = if bytes.len() >= 4 {
        Some(u32::from_le_bytes([
            bytes[bytes.len() - 4],
            bytes[bytes.len() - 3],
            bytes[bytes.len() - 2],
            bytes[bytes.len() - 1],
        ]) as u64)
    } else {
        None
    };
    ins.summary.gzip_uncompressed_size = isize;
    ins.summary.bytes_inspected = ins
        .summary
        .bytes_inspected
        .saturating_add(bytes.len() as u64);

    let cap = ins
        .limits
        .max_expanded_bytes
        .min(ins.limits.max_nested_bytes as u64) as usize;
    let mut decoder = flate2::read::GzDecoder::new(Cursor::new(bytes));
    let mut decoded = Vec::new();
    decoder
        .by_ref()
        .take(cap as u64 + 1)
        .read_to_end(&mut decoded)
        .map_err(|e| ArchiveError::Parse(format!("gzip açılamadı: {e}")))?;
    if decoded.len() > cap {
        decoded.truncate(cap);
        ins.summary.truncated = true;
        ins.report(
            S_EXPANDED_LIMIT,
            format!("gzip açılan içerik {cap} baytlık inceleme sınırını aştı"),
        );
    }

    let payload_depth = depth + 1;
    let display_name = original_name
        .clone()
        .unwrap_or_else(|| "(gzip içeriği)".to_string());
    if !decoded.is_empty() {
        if compressed_ratio_exceeds(&decoded, bytes.len(), ins.limits.max_compression_ratio)
            && decoded.len() as u64 >= BOMB_MIN_EXPANDED_BYTES
        {
            ins.report(
                S_HIGH_RATIO,
                format!(
                    "gzip oranı ≈ {:.0}:1, açılan {} bayt",
                    decoded.len() as f64 / bytes.len().max(1) as f64,
                    decoded.len()
                ),
            );
        }
        // Inventory the payload as a single entry (without re-treating the
        // gzip itself as a nested archive).
        let _ = ins.inspect_entry(
            &display_name,
            decoded.len() as u64,
            bytes.len() as u64,
            false,
            false,
            payload_depth,
            false,
        );
        if depth < ins.limits.max_depth && looks_like_zip(&decoded) {
            ins.summary.nested_archives += 1;
            ins.nested_format("zip");
            if let Err(e) = scan_zip(&decoded, payload_depth, ins) {
                ins.report(S_NESTED_UNREADABLE, format!("{}: {e}", display_name));
            }
        } else if depth < ins.limits.max_depth && looks_like_tar(&decoded) {
            ins.summary.nested_archives += 1;
            ins.nested_format("tar");
            if let Err(e) = scan_tar(&decoded, payload_depth, ins) {
                ins.report(S_NESTED_UNREADABLE, format!("{}: {e}", display_name));
            }
        } else if ss_magic::is_pe(&decoded) {
            // A PE payload hidden behind a harmless name is worth reporting.
            let has_pe_name = original_name
                .as_deref()
                .and_then(ss_magic::extension_of)
                .is_some_and(|e| is_executable_extension(&e));
            if !has_pe_name {
                ins.report(
                    S_EXECUTABLE,
                    format!("{display_name} (gzip içeriği PE başlığı taşıyor)"),
                );
            }
        }
    }
    Ok(())
}

fn compressed_ratio_exceeds(decoded: &[u8], compressed_len: usize, ratio: u64) -> bool {
    let compressed = compressed_len.max(1) as f64;
    decoded.len() as f64 / compressed >= ratio as f64
}

/// Inspects a gzip stream: the payload is decompressed into memory under a
/// bounded cap (`min(max_expanded_bytes, max_nested_bytes)`), inventoried and
/// recursively scanned when it is itself a ZIP/TAR archive.
pub fn analyze_gzip(bytes: &[u8], limits: &ArchiveLimits) -> Result<ArchiveAnalysis, ArchiveError> {
    let mut ins = Inspector::new("gzip", limits);
    scan_gzip(bytes, 0, &mut ins)?;
    let (summary, findings) = ins.finish();
    Ok(ArchiveAnalysis { summary, findings })
}

// ===========================================================================
// Unsupported formats
// ===========================================================================

/// Produces an identity-only result for formats that are detected but not
/// parsed (7z, RAR, CAB, ISO).
pub fn analyze_unsupported(format: ArchiveFormat) -> ArchiveAnalysis {
    let limits = ArchiveLimits::default();
    let mut ins = Inspector::new(format.as_str(), &limits);
    ins.report(
        S_NESTED_UNSUPPORTED,
        format!("{} arşivi (içerik listesi çıkarılamıyor)", format.as_str()),
    );
    let (summary, findings) = ins.finish();
    ArchiveAnalysis { summary, findings }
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

    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn clean_zip_has_no_findings_and_records_entries() {
        let zip = build_zip(&[("docs/readme.txt", b"hello"), ("docs/notes.txt", b"world")]);
        let analysis = analyze_zip(&zip, &ArchiveLimits::default()).unwrap();
        let s = &analysis.summary;
        assert_eq!(s.format, "zip");
        assert_eq!(s.entry_count, 2);
        assert_eq!(s.total_uncompressed_bytes, 10);
        assert!(!s.truncated);
        assert_eq!(s.entries_sample.len(), 2);
        assert!(analysis.findings.is_empty(), "{:?}", analysis.findings);
    }

    #[test]
    fn zip_flags_path_traversal_absolute_unc_ads_and_double_extension() {
        let zip = build_zip(&[
            ("../../evil.txt", b"x"),
            ("/etc/passwd", b"x"),
            ("C:\\Windows\\System32\\drv.txt", b"x"),
            ("\\\\server\\share\\x.txt", b"x"),
            ("notes.txt:hidden", b"x"),
            ("invoice.pdf.exe", b"MZ"),
        ]);
        let analysis = analyze_zip(&zip, &ArchiveLimits::default()).unwrap();
        let rule_ids = ids(&analysis.findings);
        for expected in [
            "archive.path_traversal",
            "archive.absolute_path",
            "archive.unc_path",
            "archive.alternative_data_stream",
            "archive.double_extension",
            "archive.executable_inside",
        ] {
            assert!(
                rule_ids.contains(&expected),
                "missing {expected}: {rule_ids:?}"
            );
        }
        assert_eq!(analysis.summary.path_traversal_entries, 1);
        assert_eq!(analysis.summary.executable_entries, 1);
        let traversal = analysis
            .findings
            .iter()
            .find(|f| f.rule_id == "archive.path_traversal")
            .unwrap();
        assert_eq!(traversal.severity, Severity::High);
        assert!(traversal.evidence.as_deref().unwrap().contains("evil.txt"));
    }

    #[test]
    fn zip_flags_executables_macro_documents_and_legacy_office() {
        let zip = build_zip(&[
            ("bin/tool.exe", b"MZ"),
            ("scripts/run.ps1", b"Write-Host hi"),
            ("macro.docm", b"PK"),
            ("old.doc", b"\xD0\xCF"),
            ("data.csv", b"a,b"),
        ]);
        let analysis = analyze_zip(&zip, &ArchiveLimits::default()).unwrap();
        let rule_ids = ids(&analysis.findings);
        assert!(
            rule_ids.contains(&"archive.executable_inside"),
            "{rule_ids:?}"
        );
        assert!(
            rule_ids.contains(&"archive.macro_document_inside"),
            "{rule_ids:?}"
        );
        assert!(
            rule_ids.contains(&"archive.legacy_office_document"),
            "{rule_ids:?}"
        );
        assert_eq!(analysis.summary.executable_entries, 2);
        assert_eq!(analysis.summary.macro_document_entries, 1);
    }

    #[test]
    fn nested_zip_is_scanned_recursively_with_depth_limit() {
        let inner = build_zip(&[("payload.exe", b"MZ")]);
        let outer = build_zip(&[("inner.zip", &inner), ("readme.txt", b"hi")]);
        let analysis = analyze_zip(&outer, &ArchiveLimits::default()).unwrap();
        let s = &analysis.summary;
        assert_eq!(s.nested_archives, 1);
        assert_eq!(s.nested_formats, vec!["zip"]);
        assert_eq!(s.entry_count, 3);
        assert_eq!(s.max_depth_reached, 1);
        let rule_ids = ids(&analysis.findings);
        assert!(
            rule_ids.contains(&"archive.executable_inside"),
            "{rule_ids:?}"
        );
        assert!(!rule_ids.contains(&"archive.max_depth"), "{rule_ids:?}");

        // With max_depth 0 the nested archive is not opened and the depth
        // finding is emitted instead.
        let limits = ArchiveLimits {
            max_depth: 0,
            ..Default::default()
        };
        let shallow = analyze_zip(&outer, &limits).unwrap();
        let shallow_ids = ids(&shallow.findings);
        assert!(
            shallow_ids.contains(&"archive.max_depth"),
            "{shallow_ids:?}"
        );
        assert!(
            !shallow_ids.contains(&"archive.executable_inside"),
            "{shallow_ids:?}"
        );
        assert_eq!(shallow.summary.entry_count, 2);
    }

    #[test]
    fn nested_zip_bomb_ratio_does_not_decompress_past_declared_size() {
        // A nested archive whose declared size is small but which actually
        // expands to more than declared must be rejected as unreadable.
        let inner = build_zip(&[("big.bin", &vec![0u8; 4096])]);
        let mut outer = build_zip(&[("inner.zip", &inner)]);
        // Patch the declared uncompressed size (local header and central
        // directory) of inner.zip down to 16 bytes while keeping the compressed
        // data intact, to simulate a lying header.
        let name = b"inner.zip";
        let occurrences: Vec<usize> = outer
            .windows(name.len())
            .enumerate()
            .filter(|(_, w)| *w == name)
            .map(|(i, _)| i)
            .collect();
        for (idx, pos) in occurrences.iter().enumerate() {
            // First occurrence is the local header (name at +30), later ones
            // are central directory entries (name at +46).
            let off = if idx == 0 {
                pos.saturating_sub(8)
            } else {
                pos.saturating_sub(22)
            };
            if off + 4 <= outer.len() {
                outer[off..off + 4].copy_from_slice(&16u32.to_le_bytes());
            }
        }
        let limits = ArchiveLimits {
            max_nested_bytes: 1024,
            ..Default::default()
        };
        let analysis = analyze_zip(&outer, &limits).unwrap();
        // Either the central directory still reports the real size (skipped as
        // too large) or reading stops at the declared size (unreadable); in no
        // case may the full 4 KiB nested content be counted.
        assert!(analysis.summary.total_uncompressed_bytes < 8192);
        let rule_ids = ids(&analysis.findings);
        assert!(
            rule_ids.contains(&"archive.nested_too_large")
                || rule_ids.contains(&"archive.nested_unreadable"),
            "{rule_ids:?}"
        );
    }

    #[test]
    fn entry_limit_truncates_inventory() {
        let zip = build_zip(&[("a.txt", b"1"), ("b.txt", b"2"), ("c.txt", b"3")]);
        let limits = ArchiveLimits {
            max_entries: 2,
            ..Default::default()
        };
        let analysis = analyze_zip(&zip, &limits).unwrap();
        assert!(analysis.summary.truncated);
        assert_eq!(analysis.summary.entry_count, 2);
        assert!(ids(&analysis.findings).contains(&"archive.entry_limit"));
    }

    #[test]
    fn expanded_size_limit_and_ratio_heuristics_are_reported() {
        // 11 MiB of zeros compresses to a few KiB; ratio is far above 100.
        let zeros = vec![0u8; 11 * 1024 * 1024];
        let zip = build_zip(&[("zeros.bin", &zeros)]);
        let analysis = analyze_zip(&zip, &ArchiveLimits::default()).unwrap();
        let rule_ids = ids(&analysis.findings);
        assert!(
            rule_ids.contains(&"archive.high_compression_ratio"),
            "{rule_ids:?}"
        );
        assert_eq!(
            analysis.summary.total_uncompressed_bytes,
            zeros.len() as u64
        );

        // A tight expanded limit is flagged and marks the result truncated.
        let limits = ArchiveLimits {
            max_expanded_bytes: 1024,
            ..Default::default()
        };
        let analysis = analyze_zip(&zip, &limits).unwrap();
        assert!(analysis.summary.truncated);
        assert!(ids(&analysis.findings).contains(&"archive.expanded_size_limit"));
    }

    #[test]
    fn unsupported_7z_reports_explicit_limitation() {
        let analysis = analyze_unsupported(ArchiveFormat::SevenZip);
        assert_eq!(analysis.summary.format, "7z");
        assert_eq!(analysis.summary.entry_count, 0);
        assert!(ids(&analysis.findings).contains(&"archive.unsupported_format"));

        let inner = build_zip(&[("x.txt", b"x")]);
        let outer = build_zip(&[("archive.7z", b"7z\xBC\xAF\x27\x1C"), ("inner.zip", &inner)]);
        let a = analyze_zip(&outer, &ArchiveLimits::default()).unwrap();
        assert_eq!(a.summary.nested_formats, vec!["7z", "zip"]);
        assert!(ids(&a.findings).contains(&"archive.unsupported_format"));
    }

    #[test]
    fn tar_inventory_flags_executables_and_nested_zip() {
        let inner_zip = build_zip(&[("dropper.exe", b"MZ")]);
        let tar_bytes = build_tar(&[
            ("docs/readme.txt", b"hello"),
            ("bin/tool.exe", b"MZ"),
            ("nested.zip", &inner_zip),
        ]);
        let analysis = analyze_tar(&tar_bytes, &ArchiveLimits::default()).unwrap();
        let s = &analysis.summary;
        assert_eq!(s.format, "tar");
        assert_eq!(s.entry_count, 4);
        assert_eq!(s.max_depth_reached, 1);
        assert_eq!(s.nested_archives, 1);
        let rule_ids = ids(&analysis.findings);
        assert!(
            rule_ids.contains(&"archive.executable_inside"),
            "{rule_ids:?}"
        );
        assert!(
            !rule_ids.contains(&"archive.nested_unreadable"),
            "{rule_ids:?}"
        );
    }

    #[test]
    fn gzip_inventories_payload_name_and_flags_pe_hidden_behind_text_name() {
        // Build a tiny fake PE-like payload (MZ + e_lfanew + PE\0\0) under a .txt name.
        let mut payload = vec![0u8; 256];
        payload[..2].copy_from_slice(b"MZ");
        payload[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        payload[0x80..0x84].copy_from_slice(b"PE\0\0");

        let mut encoder = flate2::GzBuilder::new()
            .filename("notes.txt")
            .write(Vec::new(), flate2::Compression::default());
        encoder.write_all(&payload).unwrap();
        let gz = encoder.finish().unwrap();

        let analysis = analyze_gzip(&gz, &ArchiveLimits::default()).unwrap();
        let s = &analysis.summary;
        assert_eq!(s.format, "gzip");
        assert_eq!(s.gzip_original_name.as_deref(), Some("notes.txt"));
        assert_eq!(s.gzip_uncompressed_size, Some(payload.len() as u64));
        assert_eq!(s.entry_count, 1);
        assert_eq!(s.total_uncompressed_bytes, payload.len() as u64);
        let rule_ids = ids(&analysis.findings);
        assert!(
            rule_ids.contains(&"archive.executable_inside"),
            "{rule_ids:?}"
        );
        assert!(!rule_ids.contains(&"archive.double_extension"));
    }

    #[test]
    fn gzip_wrapping_tar_is_recursed() {
        let tar_bytes = build_tar(&[("setup.exe", b"MZ"), ("readme.txt", b"hi")]);
        let mut encoder = flate2::GzBuilder::new()
            .filename("bundle.tar")
            .write(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar_bytes).unwrap();
        let gz = encoder.finish().unwrap();
        let analysis = analyze_gzip(&gz, &ArchiveLimits::default()).unwrap();
        let s = &analysis.summary;
        assert_eq!(s.nested_formats, vec!["tar"]);
        // gzip payload entry + 2 tar entries
        assert_eq!(s.entry_count, 3);
        let rule_ids = ids(&analysis.findings);
        assert!(
            rule_ids.contains(&"archive.executable_inside"),
            "{rule_ids:?}"
        );
    }

    #[test]
    fn gzip_rejects_corrupt_stream() {
        let err = analyze_gzip(b"\x1f\x8b\x08\x00garbage", &ArchiveLimits::default());
        assert!(err.is_err());
    }

    #[test]
    fn zip_rejects_non_zip() {
        assert!(analyze_zip(b"not a zip file", &ArchiveLimits::default()).is_err());
    }
}
