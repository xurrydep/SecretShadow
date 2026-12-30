//! Static analysis of Windows PE executables (EXE/DLL/SYS/...).
//!
//! The parser is `goblin` (pure Rust). All output is a serialisable
//! [`PeSummary`] plus explainable [`Finding`] values; nothing here executes or
//! loads the binary and no bytes are ever written back to disk.

use chrono::{DateTime, Utc};
use goblin::pe::PE;
use serde::{Deserialize, Serialize};
use ss_core::analysis::Finding;
use ss_core::model::Severity;

/// Maximum number of library names and section details kept in the summary.
const MAX_LIBRARIES: usize = 64;
const MAX_SECTIONS: usize = 64;

/// Errors returned when a file cannot be parsed as PE at all.
#[derive(Debug, thiserror::Error)]
pub enum PeError {
    #[error("PE ayrıştırma hatası: {0}")]
    Parse(String),
}

/// Basic information about one PE section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    /// Shannon entropy of the raw section data (0.0..=8.0).
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
    pub readable: bool,
}

/// Serialisable PE metadata stored in `file_analysis.details_json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PeSummary {
    pub machine: String,
    pub is_64_bit: bool,
    pub is_dll: bool,
    pub subsystem: String,
    /// COFF `TimeDateStamp` (Unix seconds, 0 when not set).
    pub timestamp: u32,
    /// RFC 3339 compile time derived from `timestamp` when plausible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_time: Option<String>,
    pub entry_point_rva: u32,
    pub image_base: u64,
    /// True when the CLR runtime header is present (.NET managed image).
    pub is_dotnet: bool,
    /// True when an Attribute Certificate Table entry (Authenticode) exists.
    pub has_signature_directory: bool,
    /// Size of the certificate table entry in bytes.
    pub certificate_size: u32,
    pub aslr: bool,
    pub dep: bool,
    pub cfg: bool,
    pub high_entropy_va: bool,
    pub sections: Vec<SectionInfo>,
    pub libraries: Vec<String>,
    pub imported_functions: usize,
    pub exported_functions: usize,
    /// Section that contains the entry point, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_section: Option<String>,
    /// Bytes after the last section (excluding the certificate table).
    pub overlay_size: u64,
    /// True when the section table exceeded [`MAX_SECTIONS`] and was clipped.
    pub sections_truncated: bool,
}

/// Result of a PE analysis: summary + findings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeAnalysis {
    pub summary: PeSummary,
    pub findings: Vec<Finding>,
}

const SUSPICIOUS_SECTION_NAMES: &[&str] = &[
    "upx0",
    "upx1",
    "upx2",
    "upx!",
    "aspack",
    ".aspack",
    ".adata",
    "mpress1",
    "mpress2",
    ".mpress1",
    ".mpress2",
    ".petite",
    ".themida",
    ".vmp0",
    ".vmp1",
    ".enigma1",
    ".enigma2",
    "pec2",
    "pec1",
    "pecompact",
    ".packed",
    ".nsp0",
    ".nsp1",
    ".nsp2",
    ".y0da",
    ".rlpack",
    "kkrunchy",
];

const INJECTION_APIS: &[&str] = &[
    "writeprocessmemory",
    "createremotethread",
    "createremotethreadex",
    "ntwritevirtualmemory",
    "ntcreatethreadex",
    "rtlcreateuserthread",
    "queueuserapc",
    "setthreadcontext",
    "virtualallocex",
    "virtualprotectex",
    "ntunmapviewofsection",
    "zwunmapviewofsection",
];

const DOWNLOAD_APIS: &[&str] = &[
    "urldownloadtofilea",
    "urldownloadtofilew",
    "urldownloadtocachefilea",
    "urldownloadtocachefilew",
    "internetopenurla",
    "internetopenurlw",
    "internetreadfile",
    "winhttpopen",
    "winhttpconnect",
    "winhttpsendrequest",
    "winhttpreaddata",
];

const INPUT_CAPTURE_APIS: &[&str] = &[
    "getasynckeystate",
    "setwindowshookexa",
    "setwindowshookexw",
    "getkeyboardstate",
    "getforegroundwindow",
];

const SHELL_LOAD_APIS: &[&str] = &[
    "winexec",
    "shellexecutea",
    "shellexecutew",
    "shellexecuteexa",
    "shellexecuteexw",
    "loadlibrarya",
    "loadlibraryw",
    "loadlibraryexa",
    "loadlibraryexw",
    "getprocaddress",
    "ldrloaddll",
    "ldrgetprocedureaddress",
];

/// Analyses PE bytes. Returns [`PeError::Parse`] when the bytes are not a
/// parseable PE image.
pub fn analyze(bytes: &[u8]) -> Result<PeAnalysis, PeError> {
    let pe = PE::parse(bytes).map_err(|e| PeError::Parse(e.to_string()))?;

    let mut findings = Vec::new();
    let coff = &pe.header.coff_header;

    let machine = machine_name(coff.machine);
    let mut subsystem = "unknown".to_string();
    let mut timestamp = coff.time_date_stamp;
    let mut aslr = false;
    let mut dep = false;
    let mut cfg = false;
    let mut high_entropy_va = false;
    let mut certificate_size = 0u32;
    let mut certificate_offset = None;
    let mut is_dotnet = pe.clr_data.is_some();

    if let Some(optional) = &pe.header.optional_header {
        let win = &optional.windows_fields;
        subsystem = subsystem_name(win.subsystem);
        let dll_chars = win.dll_characteristics;
        aslr = dll_chars & 0x0040 != 0;
        dep = dll_chars & 0x0100 != 0;
        cfg = dll_chars & 0x4000 != 0;
        high_entropy_va = dll_chars & 0x0020 != 0;
        if optional
            .data_directories
            .get_clr_runtime_header()
            .is_some_and(|d| d.size > 0 || d.virtual_address > 0)
        {
            is_dotnet = true;
        }
        if let Some(dir) = optional.data_directories.get_certificate_table() {
            certificate_size = dir.size;
            if dir.size > 0 {
                certificate_offset = Some(u64::from(dir.virtual_address));
            }
        }
    }
    if timestamp == 0 {
        timestamp = coff.time_date_stamp;
    }
    // IMAGE_FILE_DLL (0x2000) in the COFF characteristics field.
    let is_dll = pe.is_lib || (coff.characteristics & 0x2000 != 0);
    let is_64_bit = pe.is_64;

    // --- Sections ----------------------------------------------------------
    let mut sections = Vec::new();
    let sections_truncated = pe.sections.len() > MAX_SECTIONS;
    let mut last_raw_end: u64 = 0;
    let mut entry_section = None;
    let mut entry_rva = pe.entry;
    if entry_rva == 0 && pe.header.optional_header.is_some() {
        entry_rva = pe
            .header
            .optional_header
            .as_ref()
            .map(|o| o.standard_fields.address_of_entry_point)
            .unwrap_or(0);
    }

    for section in pe.sections.iter().take(MAX_SECTIONS) {
        let name = display_section_name(section);
        let start = section.pointer_to_raw_data as usize;
        let size = section.size_of_raw_data as usize;
        let data: &[u8] = if start < bytes.len() {
            let end = start.saturating_add(size).min(bytes.len());
            &bytes[start..end]
        } else {
            &[]
        };
        let entropy = ss_magic_entropy(data);
        let executable = section.characteristics & 0x2000_0000 != 0;
        let readable = section.characteristics & 0x4000_0000 != 0;
        let writable = section.characteristics & 0x8000_0000 != 0;
        let raw_end = (section.pointer_to_raw_data as u64)
            .saturating_add(u64::from(section.size_of_raw_data));
        last_raw_end = last_raw_end.max(raw_end);

        let virtual_end = section
            .virtual_address
            .saturating_add(section.virtual_size.max(section.size_of_raw_data));
        if entry_rva >= section.virtual_address && entry_rva < virtual_end {
            entry_section = Some(name.clone());
        }

        // Findings that depend on raw bytes.
        if size >= 4096 && entropy >= 7.2 {
            findings.push(
                Finding::new(
                    "pe.high_entropy_section",
                    "pe",
                    Severity::Medium,
                    "Yüksek entropili bölüm",
                    "Bu bölümün içeriği neredeyse rastgele görünüyor; paketlenmiş veya şifrelenmiş kod olabilir. Tek başına zararlı olduğunu kanıtlamaz.",
                )
                .with_evidence(format!("{name}: entropi {entropy:.2}, {size} bayt")),
            );
        }
        if executable && writable {
            findings.push(
                Finding::new(
                    "pe.rwx_section",
                    "pe",
                    Severity::High,
                    "Yazılabilir ve çalıştırılabilir bölüm",
                    "Bölüm hem yazılabilir hem çalıştırılabilir (RWX). Bu, kendi kendini değiştiren kod veya bellek içi kod enjeksiyonu için kullanılan güçlü bir şüphe göstergesidir.",
                )
                .with_evidence(format!("{name}: {:#010x}", section.characteristics)),
            );
        }
        let lower_name = name.to_ascii_lowercase();
        if SUSPICIOUS_SECTION_NAMES.contains(&lower_name.as_str()) {
            findings.push(
                Finding::new(
                    "pe.packed_section_name",
                    "pe",
                    Severity::Medium,
                    "Paketleyici bölüm adı",
                    "Bölüm adı bilinen bir paketleyiciye (UPX, Themida, VMProtect vb.) işaret ediyor. Paketlenmiş dosyalar statik incelemeyi zorlaştırmak için kullanılır.",
                )
                .with_evidence(&name),
            );
        }
        if name.is_empty() || name.chars().any(|c| !c.is_ascii_graphic()) {
            findings.push(
                Finding::new(
                    "pe.section_name_anomaly",
                    "pe",
                    Severity::Low,
                    "Olağan dışı bölüm adı",
                    "Bir bölümün adı boş veya yazdırılamaz karakterler içeriyor; bu durum başlıkta oynanmış olabileceğini gösterir.",
                )
                .with_evidence(format!("{name:?}")),
            );
        }

        if sections.len() < MAX_SECTIONS {
            sections.push(SectionInfo {
                name,
                virtual_size: section.virtual_size,
                raw_size: section.size_of_raw_data,
                entropy,
                executable,
                writable,
                readable,
            });
        }
    }

    // Entry point outside every section (and not zero).
    if entry_rva != 0 && entry_section.is_none() && !pe.sections.is_empty() {
        findings.push(
            Finding::new(
                "pe.entrypoint_outside_sections",
                "pe",
                Severity::Medium,
                "Giriş noktası hiçbir bölümün içinde değil",
                "Çalıştırma giriş noktası (entry point) bölüm tablosundaki hiçbir bölüme denk gelmiyor. Bu genellikle bozuk veya kasıtlı olarak değiştirilmiş bir başlığa işaret eder.",
            )
            .with_evidence(format!("entry RVA {entry_rva:#x}")),
        );
    }

    // --- Imports -----------------------------------------------------------
    let mut imported_names: Vec<String> = Vec::new();
    for import in &pe.imports {
        let name = import.name.to_string();
        if !name.is_empty() && !imported_names.contains(&name) && imported_names.len() < 4096 {
            imported_names.push(name);
        }
    }
    let imported_functions = pe.imports.len();
    let mut libraries: Vec<String> = Vec::new();
    for lib in &pe.libraries {
        let lib_name = lib.to_string();
        if !libraries.contains(&lib_name) && libraries.len() < MAX_LIBRARIES {
            libraries.push(lib_name);
        }
    }

    let lower_imports: Vec<String> = imported_names
        .iter()
        .map(|n| n.to_ascii_lowercase())
        .collect();
    check_import_group(
        &mut findings,
        &lower_imports,
        INJECTION_APIS,
        "pe.import_process_injection",
        Severity::High,
        "Süreç enjeksiyonu API'leri",
        "İçe aktarılan işlevler başka süreçlere kod yazma veya uzaktan iş parçacığı başlatma yeteneği veriyor. Zararlı yazılımlarda yaygın olmakla birlikte hata ayıklayıcı ve güvenlik araçları da bu API'leri kullanabilir.",
    );
    check_import_group(
        &mut findings,
        &lower_imports,
        DOWNLOAD_APIS,
        "pe.import_download",
        Severity::Medium,
        "Ağ üzerinden dosya indirme API'leri",
        "İçe aktarılan işlevler internetten içerik indirebilir. Meşru güncelleyiciler de bu API'leri kullanır; indirme davranışı diğer göstergelerle birlikte değerlendirilmelidir.",
    );
    check_import_group(
        &mut findings,
        &lower_imports,
        INPUT_CAPTURE_APIS,
        "pe.import_input_capture",
        Severity::Medium,
        "Klavye/fare izleme veya kanca API'leri",
        "İçe aktarılan işlevler tuş vuruşlarını izleyebilir veya sistem genelinde pencere kancası kurabilir. Bu, kimlik bilgisi hırsızlığında kullanılan bir tekniktir.",
    );
    check_import_group(
        &mut findings,
        &lower_imports,
        SHELL_LOAD_APIS,
        "pe.import_shell_load",
        Severity::Low,
        "Dinamik yükleme / kabuk başlatma API'leri",
        "İçe aktarılan işlevler çalışma anında kitaplık yükleyebilir veya başka bir program başlatabilir. Birçok meşru programda bulunur; bilgi amaçlıdır.",
    );

    if imported_functions == 0 && !pe.exports.is_empty() {
        // Export-only DLLs exist; nothing suspicious by itself.
    }

    // --- Overlay -----------------------------------------------------------
    let file_len = bytes.len() as u64;
    let mut overlay_size = file_len.saturating_sub(last_raw_end.max(pe.size as u64));
    if let Some(cert_off) = certificate_offset
        && cert_off >= last_raw_end
        && file_len >= cert_off.saturating_add(u64::from(certificate_size))
    {
        // The certificate table lives in the overlay area; it is expected.
        overlay_size = overlay_size.saturating_sub(u64::from(certificate_size));
    }
    if overlay_size > 512 {
        findings.push(
            Finding::new(
                "pe.overlay_data",
                "pe",
                Severity::Low,
                "Bölümlerin sonunda ek veri (overlay)",
                "Dosyanın son bölümünden sonra PE yapısına dahil olmayan veri bulunuyor. Bu bazen kurulum arşivi veya dijital imza için normaldir; ancak gizlenmiş ikinci bir dosya da olabilir.",
            )
            .with_evidence(format!("{overlay_size} bayt ek veri")),
        );
    }

    // --- Compile timestamp -------------------------------------------------
    let now_ts = Utc::now().timestamp();
    let compile_time = if timestamp > 0
        && (timestamp as i64) > 315_532_800
        && (timestamp as i64) < now_ts + 86_400
    {
        DateTime::<Utc>::from_timestamp(i64::from(timestamp), 0)
            .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    } else {
        None
    };
    if timestamp != 0 && compile_time.is_none() && (timestamp as i64) < now_ts + 86_400 {
        findings.push(
            Finding::new(
                "pe.timestamp_anomaly",
                "pe",
                Severity::Low,
                "Olağan dışı derleme zaman damgası",
                "PE başlığındaki derleme zaman damgası gerçekçi bir tarihe karşılık gelmiyor (1970-1980 arası veya NULL). Bu, sahte zaman damgası veya üretim aracı kaynaklı olabilir.",
            )
            .with_evidence(format!("TimeDateStamp={timestamp}")),
        );
    }

    let summary = PeSummary {
        machine,
        is_64_bit,
        is_dll,
        subsystem,
        timestamp,
        compile_time,
        entry_point_rva: entry_rva,
        image_base: pe.image_base,
        is_dotnet,
        has_signature_directory: certificate_offset.is_some(),
        certificate_size,
        aslr,
        dep,
        cfg,
        high_entropy_va,
        sections,
        libraries,
        imported_functions,
        exported_functions: pe.exports.len(),
        entry_section,
        overlay_size,
        sections_truncated,
    };

    Ok(PeAnalysis { summary, findings })
}

fn check_import_group(
    findings: &mut Vec<Finding>,
    lower_imports: &[String],
    group: &[&str],
    rule_id: &str,
    severity: Severity,
    title: &str,
    explanation: &str,
) {
    let mut matched: Vec<&str> = Vec::new();
    for api in group {
        if lower_imports.iter().any(|name| name == api) {
            matched.push(api);
        }
    }
    if !matched.is_empty() {
        matched.truncate(12);
        findings.push(
            Finding::new(rule_id, "pe", severity, title, explanation)
                .with_evidence(matched.join(", ")),
        );
    }
}

fn display_section_name(section: &goblin::pe::section_table::SectionTable) -> String {
    if let Some(real) = &section.real_name {
        return real.clone();
    }
    let bytes = &section.name;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}

fn machine_name(machine: u16) -> String {
    match machine {
        0x014c => "x86".to_string(),
        0x8664 => "x86_64".to_string(),
        0xaa64 => "arm64".to_string(),
        0x01c0 | 0x01c4 => "arm".to_string(),
        0x0200 => "ia64".to_string(),
        other => format!("unknown(0x{other:04x})"),
    }
}

fn subsystem_name(subsystem: u16) -> String {
    match subsystem {
        1 => "native".to_string(),
        2 => "windows_gui".to_string(),
        3 => "windows_cui".to_string(),
        5 => "os2_cui".to_string(),
        7 => "posix_cui".to_string(),
        9 => "windows_ce_gui".to_string(),
        10 => "efi_application".to_string(),
        11 => "efi_boot_service_driver".to_string(),
        12 => "efi_runtime_driver".to_string(),
        13 => "efi_rom".to_string(),
        14 => "xbox".to_string(),
        16 => "windows_boot_application".to_string(),
        other => format!("unknown({other})"),
    }
}

/// Local copy of the entropy formula to avoid a dependency cycle with
/// `ss_magic` (kept numerically identical; see tests).
fn ss_magic_entropy(data: &[u8]) -> f64 {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_pe_bytes() {
        let err = analyze(b"not a pe file at all").unwrap_err();
        assert!(matches!(err, PeError::Parse(_)));
    }

    #[test]
    fn entropy_matches_reference_values() {
        assert_eq!(ss_magic_entropy(b""), 0.0);
        assert_eq!(ss_magic_entropy(b"aaaa"), 0.0);
        assert!((ss_magic_entropy(&[0u8, 1, 2, 3]) - 2.0).abs() < 1e-9);
    }
}
