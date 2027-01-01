use serde::Serialize;
use sha2::{Digest, Sha256};
use std::ops::Range;

type Parsed<T> = Result<T, &'static str>;

#[derive(Serialize)]
pub struct Section {
    name: String,
    rva: usize,
    virtual_size: usize,
    offset: usize,
    raw_size: usize,
    permissions: String,
    sha256: Option<String>,
}

#[derive(Serialize)]
pub struct Certificates {
    offset: usize,
    size: usize,
    entries: usize,
    pub pkcs7_entries: usize,
}

#[derive(Serialize)]
pub struct Image {
    format: &'static str,
    machine: &'static str,
    machine_id: u16,
    subsystem: &'static str,
    subsystem_id: u16,
    image_base: String,
    image_size: usize,
    entry_rva: usize,
    entry_offset: Option<usize>,
    entry_section: Option<String>,
    pub certificates: Certificates,
    pub sbat: Vec<crate::sbat::Component>,
    pub sbat_error: Option<&'static str>,
    section_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sections: Vec<Section>,
    pub warnings: Vec<&'static str>,
}

pub fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn bytes(data: &[u8], offset: usize, len: usize) -> Parsed<&[u8]> {
    let end = offset.checked_add(len).ok_or("offset overflow")?;
    data.get(offset..end).ok_or("truncated PE structure")
}

fn word(data: &[u8], offset: usize) -> Parsed<u16> {
    Ok(u16::from_le_bytes(
        bytes(data, offset, 2)?.try_into().unwrap(),
    ))
}

fn dword(data: &[u8], offset: usize) -> Parsed<usize> {
    Ok(u32::from_le_bytes(bytes(data, offset, 4)?.try_into().unwrap()) as usize)
}

fn reserve(ranges: &mut Vec<Range<usize>>, start: usize, size: usize, limit: usize) -> Parsed<()> {
    if size == 0 {
        return Ok(());
    }
    let end = start.checked_add(size).ok_or("range overflow")?;
    if end > limit {
        return Err("range exceeds file or image");
    }
    if ranges.iter().any(|r| r.start < end && start < r.end) {
        return Err("overlapping PE ranges");
    }
    ranges.push(start..end);
    Ok(())
}

fn certificates(data: &[u8], dirs: &[u8], raw: &mut Vec<Range<usize>>) -> Parsed<Certificates> {
    let mut table = Certificates {
        offset: 0,
        size: 0,
        entries: 0,
        pkcs7_entries: 0,
    };
    if dirs.len() < 40 {
        return Ok(table);
    }
    table.offset = dword(dirs, 32)?;
    table.size = dword(dirs, 36)?;
    if table.offset == 0 && table.size == 0 {
        return Ok(table);
    }
    if table.offset % 8 != 0 || table.size < 8 || table.size % 8 != 0 {
        return Err("invalid certificate table bounds");
    }
    reserve(raw, table.offset, table.size, data.len())?;
    let mut rest = bytes(data, table.offset, table.size)?;
    while !rest.is_empty() {
        let length = dword(rest, 0)?;
        if length <= 8 || length > rest.len() || table.entries >= 256 {
            return Err("invalid certificate length or too many records");
        }
        if word(rest, 6)? == 2 && matches!(word(rest, 4)?, 0x100 | 0x200) {
            table.pkcs7_entries += 1;
        }
        table.entries += 1;
        rest = rest
            .get(length.next_multiple_of(8)..)
            .ok_or("truncated certificate padding")?;
    }
    Ok(table)
}

pub fn parse(data: &[u8], summary: bool) -> Parsed<Image> {
    if !data.starts_with(b"MZ") {
        return Err("missing DOS signature");
    }
    let pe = dword(data, 0x3c)?;
    if pe < 64 || bytes(data, pe, 4)? != b"PE\0\0" {
        return Err("invalid PE signature or offset");
    }
    let coff = bytes(data, pe + 4, 20)?;
    let machine_id = word(coff, 0)?;
    let machine = match machine_id {
        0x14c => "x86",
        0x8664 => "x86_64",
        0xaa64 => "aarch64",
        0x1c2 => "arm",
        0x5064 => "riscv64",
        0x0ebc => "ebc",
        _ => "other",
    };
    let section_count = word(coff, 2)? as usize;
    if !(1..=96).contains(&section_count) {
        return Err("section count outside 1..96");
    }
    let opt = bytes(data, pe + 24, word(coff, 16)? as usize)?;
    let (format, dir_offset, base) = match word(opt, 0)? {
        0x10b => ("PE32", 96, dword(opt, 28)? as u64),
        0x20b => (
            "PE32+",
            112,
            u64::from_le_bytes(bytes(opt, 24, 8)?.try_into().unwrap()),
        ),
        _ => return Err("unsupported optional header"),
    };
    let count = dword(opt, dir_offset - 4)?;
    let dirs = bytes(
        opt,
        dir_offset,
        count.checked_mul(8).ok_or("directory size overflow")?,
    )?;
    let entry_rva = dword(opt, 16)?;
    let image_size = dword(opt, 56)?;
    let header_size = dword(opt, 60)?;
    let subsystem_id = word(opt, 68)?;
    let subsystem = match subsystem_id {
        10 => "efi_application",
        11 => "efi_boot_service_driver",
        12 => "efi_runtime_driver",
        13 => "efi_rom",
        _ => "other",
    };
    let table = pe + 24 + opt.len();
    let headers = bytes(data, table, section_count * 40)?;
    if header_size < table + headers.len() || header_size > data.len() || header_size > image_size {
        return Err("invalid PE header extent");
    }
    let mut raw = Vec::new();
    let mut mapped = Vec::new();
    raw.push(0..header_size);
    mapped.push(0..header_size);
    let certificates = certificates(data, dirs, &mut raw)?;
    let mut warnings = Vec::new();
    if subsystem == "other" {
        warnings.push("NON_EFI_SUBSYSTEM");
    }
    if machine == "other" {
        warnings.push("UNRECOGNIZED_MACHINE");
    }
    if matches!(
        (machine_id, format),
        (0x14c, "PE32+") | (0x8664 | 0xaa64, "PE32")
    ) {
        warnings.push("MACHINE_FORMAT_MISMATCH");
    }
    let mut sections = Vec::new();
    let mut entry_section = None;
    let mut entry_offset = None;
    let mut writable_code = false;
    let mut sbat = Vec::new();
    let mut sbat_error = None;
    for h in headers.as_chunks::<40>().0 {
        let name: String = h[..8]
            .iter()
            .take_while(|&&v| v != 0)
            .map(|&v| {
                if (32..=126).contains(&v) {
                    v as char
                } else {
                    '?'
                }
            })
            .collect();
        let virtual_size = dword(h, 8)?;
        let rva = dword(h, 12)?;
        let raw_size = dword(h, 16)?;
        let offset = dword(h, 20)?;
        let flags = dword(h, 36)?;
        let extent = if virtual_size == 0 {
            raw_size
        } else {
            virtual_size
        };
        reserve(&mut raw, offset, raw_size, data.len())?;
        reserve(&mut mapped, rva, extent, image_size)?;
        if name == ".sbat" {
            if sbat_error.is_some() || !sbat.is_empty() {
                sbat.clear();
                sbat_error = Some("ambiguous SBAT sections");
            } else {
                let contents = bytes(data, offset, raw_size.min(extent))?;
                match crate::sbat::parse(contents) {
                    Ok(rows) => sbat = rows,
                    Err(error) => sbat_error = Some(error),
                }
            }
        }
        let execute = flags & 0x20000000 != 0;
        let read = flags & 0x40000000 != 0;
        let write = flags & 0x80000000 != 0;
        writable_code |= write && execute;
        if entry_rva >= rva && entry_rva - rva < extent {
            entry_section = Some(name.clone());
            if entry_rva - rva < raw_size {
                entry_offset = Some(offset + (entry_rva - rva));
            } else {
                warnings.push("ENTRY_NO_FILE_BYTES");
            }
            if !execute {
                warnings.push("ENTRY_NOT_EXECUTABLE");
            }
        }
        if !summary {
            let permissions = [
                if read { 'R' } else { '-' },
                if write { 'W' } else { '-' },
                if execute { 'X' } else { '-' },
            ]
            .iter()
            .collect();
            let sha256 = if raw_size == 0 {
                None
            } else {
                Some(hash(bytes(data, offset, raw_size)?))
            };
            sections.push(Section {
                name,
                rva,
                virtual_size,
                offset,
                raw_size,
                permissions,
                sha256,
            });
        }
    }
    if entry_section.is_none() {
        warnings.push("ENTRY_OUTSIDE_SECTIONS");
    }
    if writable_code {
        warnings.push("WRITABLE_EXECUTABLE_SECTION");
    }
    Ok(Image {
        format,
        machine,
        machine_id,
        subsystem,
        subsystem_id,
        image_base: format!("0x{base:x}"),
        image_size,
        entry_rva,
        entry_offset,
        entry_section,
        certificates,
        sbat,
        sbat_error,
        section_count,
        sections,
        warnings,
    })
}
