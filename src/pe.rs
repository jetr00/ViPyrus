use goblin::container::Container;
use goblin::pe::data_directories::DataDirectory;
use goblin::pe::header::Header;
use goblin::pe::options::ParseOptions;
use goblin::pe::section_table::SectionTable;
use goblin::pe::utils::find_offset;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

pub(crate) const MAX_PE_BYTES: usize = 64 * 1024 * 1024;
const MAX_IMPORT_DESCRIPTORS: usize = 256;
const MAX_THUNKS_PER_DLL: usize = 4096;
const MAX_IMPORT_NAME_BYTES: usize = 512;
const MAX_WARNINGS: usize = 32;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;

const DANGEROUS_APIS: &[&str] = &[
    "VirtualAlloc",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "VirtualProtect",
    "InternetOpenA",
    "NtUnmapViewOfSection",
    "CryptAcquireContextW",
    "CryptEncrypt",
    "FindFirstFileW",
    "FindNextFileW",
    "DeleteFileW",
    "HttpSendRequestA",
    "GetClipboardData",
    "RegOpenKeyExA",
    "InternetConnectA",
];

pub(crate) struct PeInfo {
    pub(crate) is_64: bool,
    pub(crate) suspicious_imports: Vec<String>,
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
    let sections = header
        .coff_header
        .sections(prefix, &mut offset)
        .map_err(|e| e.to_string())?;

    let mut warnings = Vec::new();
    let suspicious_imports = match optional.data_directories.get_import_table() {
        Some(directory) if directory.virtual_address != 0 && directory.size != 0 => parse_imports(
            prefix,
            &sections,
            directory,
            is_64,
            optional.windows_fields.file_alignment,
            &mut warnings,
        ),
        _ => Vec::new(),
    };

    Ok(PeInfo {
        is_64,
        suspicious_imports,
        warnings,
    })
}

fn parse_imports(
    bytes: &[u8],
    sections: &[SectionTable],
    import_dir: &DataDirectory,
    is_64: bool,
    file_alignment: u32,
    warnings: &mut Vec<String>,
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

    for index in 0..descriptor_cap {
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

            let name_rva = (value & 0x7fff_ffff) as u32;
            match read_import_name(bytes, name_rva as usize, sections, file_alignment, &options) {
                Ok(name) => {
                    if DANGEROUS_APIS.contains(&name)
                        && !found.iter().any(|seen| seen.as_str() == name)
                    {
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

    #[test]
    fn rejects_non_pe_input() {
        assert!(parse_pe(b"this is not a PE file").is_err());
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
        assert!(info.suspicious_imports.len() <= DANGEROUS_APIS.len());
    }
}
