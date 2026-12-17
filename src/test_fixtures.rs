//! Test-only builders for small, valid PE files.
//!
//! These fixtures keep PE parsing coverage available on Linux CI without
//! committing an executable sample or depending on the host interpreter.

const PE_OFFSET: usize = 0x80;
const OPTIONAL_OFFSET: usize = PE_OFFSET + 4 + 20;
const OPTIONAL_SIZE: usize = 0xE0;
const SECTION_TABLE_OFFSET: usize = OPTIONAL_OFFSET + OPTIONAL_SIZE;
const HEADERS_SIZE: usize = 0x200;

const TEXT_RVA: u32 = 0x1000;
const TEXT_RAW: usize = 0x200;
const TEXT_SIZE: usize = 0x200;

const PACKED_RVA: u32 = 0x2000;
const PACKED_RAW: usize = 0x400;
const PACKED_SIZE: usize = 0x200;

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_bytes(bytes: &mut [u8], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

#[allow(clippy::too_many_arguments)]
fn write_section(
    bytes: &mut [u8],
    table_offset: usize,
    name: &str,
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
    characteristics: u32,
) {
    write_bytes(bytes, table_offset, name.as_bytes());
    write_u32(bytes, table_offset + 8, virtual_size);
    write_u32(bytes, table_offset + 12, virtual_address);
    write_u32(bytes, table_offset + 16, raw_size);
    write_u32(bytes, table_offset + 20, raw_offset);
    write_u32(bytes, table_offset + 36, characteristics);
}

/// Build a minimal PE32 executable that imports two process-injection APIs.
///
/// When `include_packed_section` is true, a writable/executable `.packed`
/// section containing high-entropy data is added after `.text`.
pub(crate) fn minimal_pe(include_packed_section: bool) -> Vec<u8> {
    let section_count = if include_packed_section { 2 } else { 1 };
    let file_size = if include_packed_section {
        PACKED_RAW + PACKED_SIZE
    } else {
        TEXT_RAW + TEXT_SIZE
    };
    let mut bytes = vec![0u8; file_size];

    // DOS header and PE signature.
    write_bytes(&mut bytes, 0, b"MZ");
    write_u32(&mut bytes, 0x3c, PE_OFFSET as u32);
    write_bytes(&mut bytes, PE_OFFSET, b"PE\0\0");

    // COFF file header.
    let coff = PE_OFFSET + 4;
    write_u16(&mut bytes, coff, 0x14c); // IMAGE_FILE_MACHINE_I386
    write_u16(&mut bytes, coff + 2, section_count);
    write_u16(&mut bytes, coff + 16, OPTIONAL_SIZE as u16);
    write_u16(&mut bytes, coff + 18, 0x0102); // executable image, 32-bit

    // PE32 optional header.
    let optional = OPTIONAL_OFFSET;
    write_u16(&mut bytes, optional, 0x10b); // PE32
    write_u32(&mut bytes, optional + 4, TEXT_SIZE as u32);
    write_u32(&mut bytes, optional + 16, TEXT_RVA);
    write_u32(&mut bytes, optional + 20, TEXT_RVA);
    write_u32(&mut bytes, optional + 24, TEXT_RVA);
    write_u32(&mut bytes, optional + 28, 0x40_0000);
    write_u32(&mut bytes, optional + 32, 0x1000);
    write_u32(&mut bytes, optional + 36, 0x200);
    write_u16(&mut bytes, optional + 40, 6);
    write_u16(&mut bytes, optional + 48, 6);
    write_u32(
        &mut bytes,
        optional + 56,
        if include_packed_section {
            0x3000
        } else {
            0x2000
        },
    );
    write_u32(&mut bytes, optional + 60, HEADERS_SIZE as u32);
    write_u16(&mut bytes, optional + 68, 3); // console subsystem
    write_u32(&mut bytes, optional + 72, 0x10_0000);
    write_u32(&mut bytes, optional + 76, 0x1000);
    write_u32(&mut bytes, optional + 80, 0x10_0000);
    write_u32(&mut bytes, optional + 84, 0x1000);
    write_u32(&mut bytes, optional + 92, 16);

    // Import table data directory (index 1).
    write_u32(&mut bytes, optional + 104, TEXT_RVA);
    write_u32(&mut bytes, optional + 108, 40);

    write_section(
        &mut bytes,
        SECTION_TABLE_OFFSET,
        ".text",
        TEXT_RVA,
        TEXT_SIZE as u32,
        TEXT_RAW as u32,
        TEXT_SIZE as u32,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
    );

    if include_packed_section {
        write_section(
            &mut bytes,
            SECTION_TABLE_OFFSET + 40,
            ".packed",
            PACKED_RVA,
            PACKED_SIZE as u32,
            PACKED_RAW as u32,
            PACKED_SIZE as u32,
            IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        );
        for (index, byte) in bytes[PACKED_RAW..PACKED_RAW + PACKED_SIZE]
            .iter_mut()
            .enumerate()
        {
            *byte = index as u8;
        }
    }

    // Import descriptor: ILT RVA, name RVA, and IAT RVA.
    write_u32(&mut bytes, TEXT_RAW, 0x1040);
    write_u32(&mut bytes, TEXT_RAW + 12, 0x1080);
    write_u32(&mut bytes, TEXT_RAW + 16, 0x1040);

    // Import lookup table and DLL/function names.
    write_u32(&mut bytes, 0x240, 0x10a0);
    write_u32(&mut bytes, 0x244, 0x10b0);
    write_u32(&mut bytes, 0x248, 0);
    write_bytes(&mut bytes, 0x280, b"KERNEL32.dll\0");
    write_u16(&mut bytes, 0x2a0, 0);
    write_bytes(&mut bytes, 0x2a2, b"VirtualAllocEx\0");
    write_u16(&mut bytes, 0x2b0, 0);
    write_bytes(&mut bytes, 0x2b2, b"WriteProcessMemory\0");

    bytes
}
