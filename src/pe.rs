use goblin::container::Container;
use goblin::pe::data_directories::DataDirectory;
use goblin::pe::header::Header;
use goblin::pe::options::ParseOptions;
use goblin::pe::section_table::SectionTable;
use goblin::pe::utils::find_offset;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use crate::capabilities::{CapabilitySummary, lookup_api, summarize_capabilities};
use crate::hash::entropy_from_bytes;

pub(crate) const MAX_PE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SECTIONS: usize = 96;
const MAX_SECTION_SCAN_BYTES: u64 = MAX_PE_BYTES as u64;
const MAX_IMPORT_DESCRIPTORS: usize = 256;
const MAX_THUNKS_PER_DLL: usize = 4096;
const MAX_IMPORT_NAMES: usize = 16_384;
const MAX_IMPORT_NAME_BYTES: usize = 512;
const MAX_WARNINGS: usize = 32;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Clone)]
pub(crate) struct PeAnomaly {
    pub(crate) code: &'static str,
    pub(crate) description: String,
    pub(crate) severity: u8,
}

impl PeAnomaly {
    pub(crate) fn new(code: &'static str, description: impl Into<String>, severity: u8) -> Self {
        Self {
            code,
            description: description.into(),
            severity,
        }
    }
}

#[derive(Clone)]
pub(crate) struct SectionInfo {
    pub(crate) name: String,
    pub(crate) virtual_address: u32,
    pub(crate) virtual_size: u32,
    pub(crate) raw_size: u32,
    pub(crate) characteristics: u32,
    pub(crate) entropy: Option<f64>,
    pub(crate) anomalies: Vec<PeAnomaly>,
}

pub(crate) struct PeInfo {
    pub(crate) is_64: bool,
    pub(crate) machine: u16,
    pub(crate) subsystem: u16,
    pub(crate) timestamp: u32,
    pub(crate) entry_point: u64,
    pub(crate) image_base: u64,
    pub(crate) suspicious_imports: Vec<String>,
    pub(crate) capabilities: Vec<CapabilitySummary>,
    pub(crate) import_count: usize,
    pub(crate) sections: Vec<SectionInfo>,
    pub(crate) anomalies: Vec<PeAnomaly>,
    pub(crate) packed: bool,
    pub(crate) warnings: Vec<String>,
}

pub(crate) fn read_pe_prefix(path: &Path, file_size: u64) -> io::Result<Vec<u8>> {
    let cap = file_size.min(MAX_PE_BYTES as u64) as usize;
    let file = File::open(path)?;
    let mut prefix = Vec::with_capacity(cap);

    file.take(cap as u64).read_to_end(&mut prefix)?;
    Ok(prefix)
}

pub(crate) fn parse_pe(prefix: &[u8]) -> Result<PeInfo, String> {
    let header = Header::parse(prefix).map_err(|e| e.to_string())?;
    if header.signature != 0x0000_4550 {
        return Err("missing PE signature".to_string());
    }

    let optional = header
        .optional_header
        .as_ref()
        .ok_or_else(|| "PE has no optional header".to_string())?;
    let is_64 = optional.container().map_err(|e| e.to_string())? == Container::Big;
    let mut offset = header.dos_header.pe_pointer as usize
        + goblin::pe::header::SIZEOF_PE_MAGIC
        + goblin::pe::header::SIZEOF_COFF_HEADER
        + header.coff_header.size_of_optional_header as usize;
    let all_sections = header
        .coff_header
        .sections(prefix, &mut offset)
        .map_err(|e| e.to_string())?;

    let mut warnings = Vec::new();
    let mut anomalies = Vec::new();

    if all_sections.len() > MAX_SECTIONS {
        push_warning(
            &mut warnings,
            format!(
                "PE declares {} sections; only the first {MAX_SECTIONS} are inspected",
                all_sections.len()
            ),
        );
        anomalies.push(PeAnomaly::new(
            "too_many_sections",
            "The PE section table declares more sections than Windows normally allows.",
            6,
        ));
    }

    let inspect_sections = &all_sections[..all_sections.len().min(MAX_SECTIONS)];
    let (sections, section_anomalies, packed) =
        analyze_sections(prefix, inspect_sections, &mut warnings);
    anomalies.extend(section_anomalies);

    let mut import_count = 0;
    let suspicious_imports = match optional.data_directories.get_import_table() {
        Some(directory) if directory.virtual_address != 0 && directory.size != 0 => parse_imports(
            prefix,
            inspect_sections,
            directory,
            is_64,
            optional.windows_fields.file_alignment,
            &mut warnings,
            &mut import_count,
        ),
        _ => Vec::new(),
    };
    let capabilities = summarize_capabilities(&suspicious_imports);

    Ok(PeInfo {
        is_64,
        machine: header.coff_header.machine,
        subsystem: optional.windows_fields.subsystem,
        timestamp: header.coff_header.time_date_stamp,
        entry_point: optional.standard_fields.address_of_entry_point,
        image_base: optional.windows_fields.image_base,
        suspicious_imports,
        capabilities,
        import_count,
        sections,
        anomalies,
        packed,
        warnings,
    })
}

fn analyze_sections(
    bytes: &[u8],
    sections: &[SectionTable],
    warnings: &mut Vec<String>,
) -> (Vec<SectionInfo>, Vec<PeAnomaly>, bool) {
    let mut result = Vec::with_capacity(sections.len());
    let mut budget = MAX_SECTION_SCAN_BYTES;
    let mut budget_exhausted = false;
    let mut packed = false;

    for section in sections {
        let name = section_name(section);
        let mut anomalies = Vec::new();

        if section.characteristics & IMAGE_SCN_MEM_WRITE != 0
            && section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
        {
            anomalies.push(PeAnomaly::new(
                "writable_executable_section",
                format!("Section {name} is both writable and executable."),
                8,
            ));
        }

        if is_packer_name(&name) {
            packed = true;
            anomalies.push(PeAnomaly::new(
                "suspicious_section_name",
                format!("Section name {name} matches a known packer or protector."),
                7,
            ));
        }

        let entropy = read_section_entropy(
            bytes,
            section,
            &name,
            warnings,
            &mut budget,
            &mut budget_exhausted,
        );

        if let Some(value) = entropy
            && value > HIGH_ENTROPY_THRESHOLD
        {
            packed = true;
            anomalies.push(PeAnomaly::new(
                "high_entropy_section",
                format!(
                    "Section {name} has entropy {value:.2}, above the {HIGH_ENTROPY_THRESHOLD:.1} threshold."
                ),
                7,
            ));
        }

        result.push(SectionInfo {
            name,
            virtual_address: section.virtual_address,
            virtual_size: section.virtual_size,
            raw_size: section.size_of_raw_data,
            characteristics: section.characteristics,
            entropy,
            anomalies,
        });
    }

    let aggregate = aggregate_anomalies(&result);
    (result, aggregate, packed)
}

fn read_section_entropy(
    bytes: &[u8],
    section: &SectionTable,
    name: &str,
    warnings: &mut Vec<String>,
    budget: &mut u64,
    budget_exhausted: &mut bool,
) -> Option<f64> {
    let raw_size = section.size_of_raw_data as u64;
    if raw_size == 0 {
        return None;
    }

    let raw_offset = section.pointer_to_raw_data as u64;
    let Some(raw_end) = raw_offset.checked_add(raw_size) else {
        push_warning(warnings, format!("Section {name} raw range overflowed"));
        return None;
    };

    let available_end = raw_end.min(bytes.len() as u64);
    if raw_offset >= available_end {
        push_warning(
            warnings,
            format!("Section {name} raw data lies outside the inspected PE prefix"),
        );
        return None;
    }

    if *budget == 0 {
        if !*budget_exhausted {
            push_warning(
                warnings,
                "section entropy budget exhausted; remaining sections were skipped",
            );
            *budget_exhausted = true;
        }
        return None;
    }

    let available = available_end - raw_offset;
    let take = available.min(*budget);
    let slice = &bytes[raw_offset as usize..(raw_offset + take) as usize];
    *budget -= take;

    if take < raw_size {
        push_warning(
            warnings,
            format!("Section {name} entropy uses a truncated {take}-byte window"),
        );
    }

    Some(entropy_from_bytes(slice))
}

fn section_name(section: &SectionTable) -> String {
    if let Some(name) = &section.real_name {
        return name.clone();
    }

    let end = section
        .name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(section.name.len());
    String::from_utf8_lossy(&section.name[..end]).to_string()
}

fn is_packer_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "upx", "aspack", "themida", "vmp", "packed", "enigma", "mpress", "petite",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn aggregate_anomalies(sections: &[SectionInfo]) -> Vec<PeAnomaly> {
    let mut aggregate: BTreeMap<&'static str, PeAnomaly> = BTreeMap::new();

    for section in sections {
        for anomaly in &section.anomalies {
            let entry = aggregate.entry(anomaly.code).or_insert_with(|| {
                PeAnomaly::new(
                    anomaly.code,
                    aggregate_description(anomaly.code),
                    anomaly.severity,
                )
            });
            entry.severity = entry.severity.max(anomaly.severity);
        }
    }

    aggregate.into_values().collect()
}

fn aggregate_description(code: &str) -> &'static str {
    match code {
        "high_entropy_section" => "One or more sections have entropy above 7.2.",
        "writable_executable_section" => "One or more sections are both writable and executable.",
        "suspicious_section_name" => "One or more section names match a known packer or protector.",
        _ => "A PE section has an unusual property.",
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_imports(
    bytes: &[u8],
    sections: &[SectionTable],
    import_dir: &DataDirectory,
    is_64: bool,
    file_alignment: u32,
    warnings: &mut Vec<String>,
    import_count: &mut usize,
) -> Vec<String> {
    let options = ParseOptions {
        resolve_rva: true,
        parse_attribute_certificates: false,
    };
    let mut found = Vec::new();

    let Some(import_offset) = find_offset(
        import_dir.virtual_address as usize,
        sections,
        file_alignment,
        &options,
    ) else {
        push_warning(
            warnings,
            format!(
                "import directory RVA 0x{:x} is not mapped",
                import_dir.virtual_address
            ),
        );
        return found;
    };

    let descriptor_cap =
        (import_dir.size as usize / IMPORT_DESCRIPTOR_SIZE).min(MAX_IMPORT_DESCRIPTORS);
    if descriptor_cap == 0 {
        push_warning(warnings, "import directory is too small for a descriptor");
        return found;
    }

    'descriptors: for index in 0..descriptor_cap {
        let Some(descriptor_offset) = import_offset.checked_add(index * IMPORT_DESCRIPTOR_SIZE)
        else {
            push_warning(warnings, "import descriptor offset overflowed");
            break;
        };
        let Some(descriptor) =
            bytes.get(descriptor_offset..descriptor_offset + IMPORT_DESCRIPTOR_SIZE)
        else {
            push_warning(warnings, "import descriptor table is truncated");
            break;
        };
        if descriptor.iter().all(|&byte| byte == 0) {
            break;
        }

        let original_first_thunk = read_u32_at(bytes, descriptor_offset).unwrap_or(0);
        let first_thunk = read_u32_at(bytes, descriptor_offset + 16).unwrap_or(0);
        let lookup_rva = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };
        if lookup_rva == 0 {
            continue;
        }

        let Some(thunk_offset) =
            find_offset(lookup_rva as usize, sections, file_alignment, &options)
        else {
            push_warning(
                warnings,
                format!("import lookup table RVA 0x{lookup_rva:x} is not mapped"),
            );
            continue;
        };

        let thunk_size = if is_64 { 8 } else { 4 };
        let ordinal_flag = if is_64 { 1u64 << 63 } else { 1u64 << 31 };

        for thunk_index in 0..MAX_THUNKS_PER_DLL {
            let Some(thunk_offset) = thunk_offset.checked_add(thunk_index * thunk_size) else {
                break;
            };
            let value = if is_64 {
                match read_u64_at(bytes, thunk_offset) {
                    Some(value) => value,
                    None => {
                        push_warning(warnings, "import thunk table is truncated");
                        break;
                    }
                }
            } else {
                match read_u32_at(bytes, thunk_offset) {
                    Some(value) => value as u64,
                    None => {
                        push_warning(warnings, "import thunk table is truncated");
                        break;
                    }
                }
            };

            if value == 0 {
                break;
            }
            if value & ordinal_flag != 0 {
                continue;
            }

            if *import_count >= MAX_IMPORT_NAMES {
                push_warning(
                    warnings,
                    format!("import name cap of {MAX_IMPORT_NAMES} reached"),
                );
                break 'descriptors;
            }

            let name_rva = (value & 0x7fff_ffff) as u32;
            match read_import_name(bytes, name_rva as usize, sections, file_alignment, &options) {
                Ok(name) => {
                    *import_count += 1;
                    if lookup_api(name).is_some() && !found.iter().any(|seen| seen == name) {
                        found.push(name.to_string());
                    }
                }
                Err(error) => push_warning(
                    warnings,
                    format!("cannot read import name at RVA 0x{name_rva:x}: {error}"),
                ),
            }
        }
    }

    found
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn read_import_name<'a>(
    bytes: &'a [u8],
    name_rva: usize,
    sections: &[SectionTable],
    file_alignment: u32,
    options: &ParseOptions,
) -> Result<&'a str, String> {
    let hint_offset = find_offset(name_rva, sections, file_alignment, options)
        .ok_or_else(|| "RVA is not mapped to a section".to_string())?;
    let name_offset = hint_offset
        .checked_add(2)
        .ok_or_else(|| "import name offset overflowed".to_string())?;
    read_c_string(bytes, name_offset)
}

fn read_c_string(bytes: &[u8], offset: usize) -> Result<&str, String> {
    let tail = bytes
        .get(offset..)
        .ok_or_else(|| "import name offset is out of bounds".to_string())?;
    let window = &tail[..tail.len().min(MAX_IMPORT_NAME_BYTES)];
    let end = window
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| "import name is unterminated or too long".to_string())?;
    std::str::from_utf8(&window[..end]).map_err(|e| e.to_string())
}

fn push_warning(warnings: &mut Vec<String>, message: impl Into<String>) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(message.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::minimal_pe;

    fn section_with(
        name: &str,
        raw_size: u32,
        raw_offset: u32,
        characteristics: u32,
    ) -> SectionTable {
        let mut section = SectionTable {
            virtual_size: raw_size,
            size_of_raw_data: raw_size,
            pointer_to_raw_data: raw_offset,
            characteristics,
            ..SectionTable::default()
        };
        let name_bytes = name.as_bytes();
        let len = name_bytes.len().min(section.name.len());
        section.name[..len].copy_from_slice(&name_bytes[..len]);
        section
    }

    #[test]
    fn rejects_non_pe_input() {
        assert!(parse_pe(b"this is not a PE file").is_err());
    }

    #[test]
    fn parses_minimal_pe_with_imports() {
        let info = parse_pe(&minimal_pe(false)).expect("synthetic PE should parse");

        assert!(!info.is_64);
        assert_eq!(info.machine, 0x14c);
        assert_eq!(info.subsystem, 3);
        assert_eq!(info.entry_point, 0x1000);
        assert_eq!(info.sections.len(), 1);
        assert_eq!(info.sections[0].name, ".text");
        assert!(info.sections[0].entropy.is_some());
        assert_eq!(info.import_count, 2);
        assert_eq!(
            info.suspicious_imports
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["VirtualAllocEx", "WriteProcessMemory"]
        );
        assert_eq!(info.capabilities.len(), 1);

        let capability = &info.capabilities[0];
        assert_eq!(capability.category, "Process Injection");
        assert_eq!(capability.severity, 9);
        assert_eq!(capability.mitre, vec!["T1055"]);
        assert_eq!(
            capability.apis,
            vec![
                "VirtualAllocEx".to_string(),
                "WriteProcessMemory".to_string()
            ]
        );
        assert!(!info.packed);
        assert!(info.anomalies.is_empty());
        assert!(info.warnings.is_empty());
    }

    #[test]
    fn parses_minimal_packed_pe() {
        let info = parse_pe(&minimal_pe(true)).expect("synthetic packed PE should parse");

        assert!(info.packed);
        assert_eq!(info.sections.len(), 2);
        let packed = info
            .sections
            .iter()
            .find(|section| section.name == ".packed")
            .expect("packed section should be present");
        assert!(packed.entropy.is_some_and(|value| value > 7.2));
        assert_eq!(
            packed.characteristics & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE),
            IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE
        );
        for code in [
            "high_entropy_section",
            "writable_executable_section",
            "suspicious_section_name",
        ] {
            assert!(
                info.anomalies.iter().any(|anomaly| anomaly.code == code),
                "missing anomaly {code}"
            );
        }
        assert_eq!(info.import_count, 2);
        assert_eq!(info.capabilities.len(), 1);
    }

    #[test]
    fn bounded_reads_reject_short_buffers() {
        assert_eq!(read_u32_at(&[1, 2, 3, 4], 0), Some(0x0403_0201));
        assert_eq!(read_u32_at(&[1, 2, 3], 0), None);
        assert_eq!(read_u64_at(&[0; 8], 0), Some(0));
        assert_eq!(read_u64_at(&[0; 7], 0), None);
    }

    #[test]
    fn import_names_are_bounded_and_utf8() {
        assert_eq!(read_c_string(b"abc\0tail", 0), Ok("abc"));
        assert!(read_c_string(b"abc", 0).is_err());
        assert!(read_c_string(b"\xff\0", 0).is_err());
        assert!(read_c_string(b"abc", 4).is_err());

        let long = vec![b'a'; MAX_IMPORT_NAME_BYTES];
        assert!(read_c_string(&long, 0).is_err());
    }

    #[test]
    fn sections_with_high_entropy_and_wx_flags_are_flagged() {
        let mut bytes = Vec::new();
        for value in 0..=255u8 {
            bytes.push(value);
        }
        let section = section_with(
            ".packed",
            bytes.len() as u32,
            0,
            IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
        );
        let mut warnings = Vec::new();

        let (sections, anomalies, packed) = analyze_sections(&bytes, &[section], &mut warnings);

        assert!(packed);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].entropy, Some(8.0));
        assert!(
            sections[0]
                .anomalies
                .iter()
                .any(|item| item.code == "high_entropy_section")
        );
        assert!(
            sections[0]
                .anomalies
                .iter()
                .any(|item| item.code == "writable_executable_section")
        );
        assert!(
            anomalies
                .iter()
                .any(|item| item.code == "suspicious_section_name")
        );
    }

    #[test]
    fn empty_section_has_no_entropy_and_no_anomaly() {
        let section = section_with(".bss", 0, 0, 0);
        let mut warnings = Vec::new();

        let (sections, anomalies, packed) = analyze_sections(&[], &[section], &mut warnings);

        assert!(!packed);
        assert_eq!(sections[0].entropy, None);
        assert!(sections[0].anomalies.is_empty());
        assert!(anomalies.is_empty());
    }
}

#[cfg(all(test, windows))]
mod pe_tests {
    use super::*;

    #[test]
    fn parses_own_test_binary() {
        let exe = std::env::current_exe().unwrap();
        let size = std::fs::metadata(&exe).unwrap().len();
        let prefix = read_pe_prefix(&exe, size).unwrap();
        let info = parse_pe(&prefix).unwrap();

        assert_eq!(info.is_64, cfg!(target_pointer_width = "64"));
        assert!(info.warnings.len() <= MAX_WARNINGS);
        assert!(!info.sections.is_empty());
        assert!(info.suspicious_imports.len() <= info.import_count.max(1));
        assert!(info.anomalies.len() <= 16);
    }
}
