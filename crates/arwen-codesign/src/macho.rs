//! Reading the parts of a Mach-O file that signing needs: the header and the
//! `LC_SEGMENT`, `LC_SEGMENT_64` and `LC_CODE_SIGNATURE` load commands.
//!
//! Every read is bounds-checked, so malformed input returns an error rather
//! than panicking.

use std::str;

use crate::error::{MalformedError, SignError};

pub(crate) const MH_MAGIC: u32 = 0xfeed_face;
pub(crate) const MH_MAGIC_64: u32 = 0xfeed_facf;
pub(crate) const FAT_MAGIC: u32 = 0xcafe_babe;
pub(crate) const FAT_MAGIC_64: u32 = 0xcafe_babf;

pub(crate) const LC_SEGMENT: u32 = 0x1;
pub(crate) const LC_SEGMENT_64: u32 = 0x19;
pub(crate) const LC_CODE_SIGNATURE: u32 = 0x1d;

/// The `filetype` of a main executable.
pub(crate) const MH_EXECUTE: u32 = 0x2;

/// The size of an `LC_CODE_SIGNATURE` load command
/// (`linkedit_data_command`).
pub(crate) const LC_CODE_SIGNATURE_SIZE: usize = 16;

/// The largest `sizeofcmds` accepted. Real load commands take tens of KiB;
/// the limit keeps [`crate::StreamingSigner`] from buffering without bound on
/// corrupt input.
pub(crate) const MAX_LOAD_COMMANDS_SIZE: usize = 16 * 1024 * 1024;

/// The byte order of a binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    /// Least significant byte first, as on x86-64 and arm64.
    Little,
    /// Most significant byte first, as in fat headers.
    Big,
}

impl Endian {
    fn u32_from_bytes(self, bytes: [u8; 4]) -> u32 {
        match self {
            Endian::Little => u32::from_le_bytes(bytes),
            Endian::Big => u32::from_be_bytes(bytes),
        }
    }

    fn u64_from_bytes(self, bytes: [u8; 8]) -> u64 {
        match self {
            Endian::Little => u64::from_le_bytes(bytes),
            Endian::Big => u64::from_be_bytes(bytes),
        }
    }

    fn u32_to_bytes(self, value: u32) -> [u8; 4] {
        match self {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        }
    }

    fn u64_to_bytes(self, value: u64) -> [u8; 8] {
        match self {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        }
    }
}

/// The kind of a Mach-O file, read from its magic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachOKind {
    /// A 32-bit binary for one architecture.
    Thin32 {
        /// The byte order of the binary.
        endian: Endian,
    },
    /// A 64-bit binary for one architecture.
    Thin64 {
        /// The byte order of the binary.
        endian: Endian,
    },
    /// A fat (universal) binary with slices for several architectures.
    Fat,
    /// A fat binary with 64-bit offsets (`FAT_MAGIC_64`).
    Fat64,
}

impl MachOKind {
    /// Whether the binary is for one architecture, rather than fat.
    pub fn is_thin(&self) -> bool {
        match self {
            MachOKind::Thin32 { .. } | MachOKind::Thin64 { .. } => true,
            MachOKind::Fat | MachOKind::Fat64 => false,
        }
    }

    /// The size of the header: `mach_header`, `mach_header_64` or
    /// `fat_header`.
    pub(crate) fn header_size(&self) -> usize {
        match self {
            MachOKind::Thin32 { .. } => 28,
            MachOKind::Thin64 { .. } => 32,
            MachOKind::Fat | MachOKind::Fat64 => 8,
        }
    }
}

/// Returns the kind of Mach-O file that `bytes`, the start of a file, begins.
///
/// Returns `None` when `bytes` is shorter than four bytes or does not start
/// with a Mach-O magic.
pub fn macho_kind(bytes: &[u8]) -> Option<MachOKind> {
    let magic: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    let little = u32::from_le_bytes(magic);
    let big = u32::from_be_bytes(magic);
    if little == MH_MAGIC_64 {
        Some(MachOKind::Thin64 {
            endian: Endian::Little,
        })
    } else if big == MH_MAGIC_64 {
        Some(MachOKind::Thin64 {
            endian: Endian::Big,
        })
    } else if little == MH_MAGIC {
        Some(MachOKind::Thin32 {
            endian: Endian::Little,
        })
    } else if big == MH_MAGIC {
        Some(MachOKind::Thin32 {
            endian: Endian::Big,
        })
    } else if big == FAT_MAGIC {
        Some(MachOKind::Fat)
    } else if big == FAT_MAGIC_64 {
        Some(MachOKind::Fat64)
    } else {
        None
    }
}

fn unexpected_end(field: &'static str) -> SignError {
    MalformedError::UnexpectedEnd { field }.into()
}

/// Returns the `N` bytes of `data` at `offset`, naming `field` in the error
/// when `data` is too short.
fn read_bytes<const N: usize>(
    data: &[u8],
    offset: usize,
    field: &'static str,
) -> Result<[u8; N], SignError> {
    offset
        .checked_add(N)
        .and_then(|end| data.get(offset..end))
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| unexpected_end(field))
}

/// Reads the `u32` `field` at `offset`.
pub(crate) fn read_u32(
    data: &[u8],
    offset: usize,
    endian: Endian,
    field: &'static str,
) -> Result<u32, SignError> {
    Ok(endian.u32_from_bytes(read_bytes(data, offset, field)?))
}

/// Reads the `u64` `field` at `offset`.
pub(crate) fn read_u64(
    data: &[u8],
    offset: usize,
    endian: Endian,
    field: &'static str,
) -> Result<u64, SignError> {
    Ok(endian.u64_from_bytes(read_bytes(data, offset, field)?))
}

fn write_bytes(data: &mut [u8], offset: usize, bytes: &[u8]) -> Result<(), SignError> {
    offset
        .checked_add(bytes.len())
        .and_then(|end| data.get_mut(offset..end))
        .ok_or_else(|| unexpected_end("load commands"))?
        .copy_from_slice(bytes);
    Ok(())
}

/// Writes `value` at `offset`.
pub(crate) fn write_u32(
    data: &mut [u8],
    offset: usize,
    value: u32,
    endian: Endian,
) -> Result<(), SignError> {
    write_bytes(data, offset, &endian.u32_to_bytes(value))
}

/// Writes `value` at `offset`.
pub(crate) fn write_u64(
    data: &mut [u8],
    offset: usize,
    value: u64,
    endian: Endian,
) -> Result<(), SignError> {
    write_bytes(data, offset, &endian.u64_to_bytes(value))
}

/// An `LC_CODE_SIGNATURE` load command.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CodeSignatureCommand {
    /// The file offset of the load command.
    pub command_offset: usize,
    /// The file offset of the signature (`dataoff`).
    pub data_offset: u32,
    /// The size of the signature region (`datasize`).
    pub data_size: u32,
}

/// The load command of the `__LINKEDIT` segment.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LinkeditCommand {
    /// The file offset of the load command.
    pub command_offset: usize,
    /// The file offset of the segment (`fileoff`).
    pub file_offset: u64,
    /// The size of the segment in the file (`filesize`).
    pub file_size: u64,
}

/// What signing needs from the header and load commands of a thin binary.
#[derive(Debug, Clone)]
pub(crate) struct LoadInfo {
    pub endian: Endian,
    pub is_64bit: bool,
    /// The number of load commands (`ncmds`).
    pub command_count: u32,
    /// The size of the load commands (`sizeofcmds`).
    pub commands_size: usize,
    pub is_executable: bool,
    pub code_signature: Option<CodeSignatureCommand>,
    pub linkedit: Option<LinkeditCommand>,
    pub text_file_offset: u64,
    pub text_file_size: u64,
    /// The lowest non-zero file offset of a section. The load commands can
    /// grow up to here.
    pub first_section_offset: u64,
}

impl LoadInfo {
    /// The size of the header.
    pub fn header_size(&self) -> usize {
        if self.is_64bit {
            32
        } else {
            28
        }
    }

    /// The file offset where the load commands end.
    pub fn load_commands_end(&self) -> usize {
        self.header_size() + self.commands_size
    }

    /// How many bytes at the start of the file signing has to patch: the
    /// load commands, plus room for an `LC_CODE_SIGNATURE` command when the
    /// binary has none.
    pub fn required_prefix_len(&self) -> usize {
        match self.code_signature {
            Some(_) => self.load_commands_end(),
            None => self.load_commands_end() + LC_CODE_SIGNATURE_SIZE,
        }
    }
}

/// Parses the header and returns the kind of file and the size of its load
/// commands, which is 0 for fat binaries.
///
/// `data` must hold the whole header.
pub(crate) fn parse_header(data: &[u8]) -> Result<(MachOKind, usize), SignError> {
    let kind = macho_kind(data).ok_or(SignError::NotMachO)?;
    match kind {
        MachOKind::Fat | MachOKind::Fat64 => Ok((kind, 0)),
        MachOKind::Thin32 { endian } | MachOKind::Thin64 { endian } => {
            if data.len() < kind.header_size() {
                return Err(unexpected_end("Mach-O header"));
            }
            let size = read_u32(data, 20, endian, "sizeofcmds")? as usize;
            if size > MAX_LOAD_COMMANDS_SIZE {
                return Err(MalformedError::LoadCommandsTooLarge { size }.into());
            }
            Ok((kind, size))
        }
    }
}

/// Parses the header and load commands of a thin binary.
///
/// `data` must hold at least the header and load commands; the rest is
/// ignored.
pub(crate) fn parse_load_info(data: &[u8]) -> Result<LoadInfo, SignError> {
    let (kind, commands_size) = parse_header(data)?;
    let (is_64bit, endian) = match kind {
        MachOKind::Thin64 { endian } => (true, endian),
        MachOKind::Thin32 { endian } => (false, endian),
        MachOKind::Fat => return Err(MalformedError::UnexpectedFatBinary.into()),
        MachOKind::Fat64 => return Err(SignError::Fat64Unsupported),
    };
    let header_size = kind.header_size();
    let command_count = read_u32(data, 16, endian, "ncmds")?;
    let file_type = read_u32(data, 12, endian, "filetype")?;

    let commands_end = header_size + commands_size;
    if data.len() < commands_end {
        return Err(unexpected_end("load commands"));
    }

    let mut info = LoadInfo {
        endian,
        is_64bit,
        command_count,
        commands_size,
        is_executable: file_type == MH_EXECUTE,
        code_signature: None,
        linkedit: None,
        text_file_offset: 0,
        text_file_size: 0,
        first_section_offset: u64::MAX,
    };

    let mut offset = header_size;
    for _ in 0..command_count {
        let command = read_u32(data, offset, endian, "load command type")?;
        let size = read_u32(data, offset + 4, endian, "load command size")? as usize;
        if size < 8 || offset + size > commands_end {
            return Err(MalformedError::InvalidLoadCommandSize { offset, size }.into());
        }

        match command {
            LC_CODE_SIGNATURE => {
                if size < LC_CODE_SIGNATURE_SIZE {
                    return Err(MalformedError::CodeSignatureCommandTooSmall.into());
                }
                info.code_signature = Some(CodeSignatureCommand {
                    command_offset: offset,
                    data_offset: read_u32(data, offset + 8, endian, "code signature dataoff")?,
                    data_size: read_u32(data, offset + 12, endian, "code signature datasize")?,
                });
            }
            LC_SEGMENT_64 | LC_SEGMENT => {
                parse_segment(data, offset, size, command == LC_SEGMENT_64, &mut info)?;
            }
            _ => {}
        }

        offset += size;
    }

    // Without sections, the load commands can grow up to __LINKEDIT, which
    // always follows them.
    if info.first_section_offset == u64::MAX {
        info.first_section_offset = info
            .linkedit
            .map_or(commands_end as u64, |linkedit| linkedit.file_offset);
    }

    Ok(info)
}

/// Records the `__LINKEDIT` and `__TEXT` segments and the lowest section
/// offset of the segment load command at `offset` in `info`.
fn parse_segment(
    data: &[u8],
    offset: usize,
    command_size: usize,
    is_64bit: bool,
    info: &mut LoadInfo,
) -> Result<(), SignError> {
    let endian = info.endian;
    // segment_command{,_64}: cmd, cmdsize, segname[16], vmaddr, vmsize,
    // fileoff, filesize (u32 or u64 each), maxprot, initprot, nsects, flags.
    let (segment_command_size, section_size) = if is_64bit { (72, 80) } else { (56, 68) };
    if command_size < segment_command_size {
        return Err(MalformedError::SegmentCommandTooSmall.into());
    }
    let name = data
        .get(offset + 8..offset + 24)
        .ok_or_else(|| unexpected_end("segment name"))?;
    let name = str::from_utf8(name).unwrap_or("").trim_end_matches('\0');

    let (file_offset, file_size, section_count) = if is_64bit {
        (
            read_u64(data, offset + 40, endian, "segment fileoff")?,
            read_u64(data, offset + 48, endian, "segment filesize")?,
            read_u32(data, offset + 64, endian, "segment nsects")?,
        )
    } else {
        (
            u64::from(read_u32(data, offset + 32, endian, "segment fileoff")?),
            u64::from(read_u32(data, offset + 36, endian, "segment filesize")?),
            read_u32(data, offset + 48, endian, "segment nsects")?,
        )
    };

    match name {
        "__LINKEDIT" => {
            info.linkedit = Some(LinkeditCommand {
                command_offset: offset,
                file_offset,
                file_size,
            });
        }
        "__TEXT" => {
            info.text_file_offset = file_offset;
            info.text_file_size = file_size;
        }
        _ => {}
    }

    let section_count = section_count as usize;
    if section_count
        .checked_mul(section_size)
        .and_then(|size| size.checked_add(segment_command_size))
        .is_none_or(|size| size > command_size)
    {
        return Err(MalformedError::TooManySections {
            segment: name.to_owned(),
        }
        .into());
    }
    // The `offset` field of section{,_64}.
    let section_offset_field = if is_64bit { 48 } else { 40 };
    for index in 0..section_count {
        let section = offset + segment_command_size + index * section_size;
        let section_offset = read_u32(
            data,
            section + section_offset_field,
            endian,
            "section offset",
        )?;
        if section_offset > 0 {
            info.first_section_offset = info.first_section_offset.min(u64::from(section_offset));
        }
    }

    Ok(())
}

/// Adds an `LC_CODE_SIGNATURE` load command in the padding after the load
/// commands of `prefix`, and updates `ncmds` and `sizeofcmds`.
///
/// Returns the file offset of the new command. Its `datasize` is 0; the
/// caller sets it.
pub(crate) fn insert_code_signature_command(
    prefix: &mut [u8],
    info: &LoadInfo,
    data_offset: u32,
) -> Result<usize, SignError> {
    let endian = info.endian;
    let insert_at = info.load_commands_end();
    let insert_end = insert_at + LC_CODE_SIGNATURE_SIZE;

    if insert_end as u64 > info.first_section_offset {
        return Err(SignError::InsufficientHeaderPadding);
    }
    if insert_end > prefix.len() {
        return Err(MalformedError::LoadCommandsPastEnd.into());
    }

    write_u32(prefix, insert_at, LC_CODE_SIGNATURE, endian)?;
    write_u32(prefix, insert_at + 4, LC_CODE_SIGNATURE_SIZE as u32, endian)?;
    write_u32(prefix, insert_at + 8, data_offset, endian)?;
    write_u32(prefix, insert_at + 12, 0, endian)?;

    // `ncmds` and `sizeofcmds` are at the same offsets in 32- and 64-bit
    // headers.
    write_u32(prefix, 16, info.command_count + 1, endian)?;
    write_u32(
        prefix,
        20,
        (info.commands_size + LC_CODE_SIGNATURE_SIZE) as u32,
        endian,
    )?;

    Ok(insert_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_magics() {
        assert_eq!(
            macho_kind(&[0xcf, 0xfa, 0xed, 0xfe]),
            Some(MachOKind::Thin64 {
                endian: Endian::Little
            })
        );
        assert_eq!(
            macho_kind(&[0xfe, 0xed, 0xfa, 0xcf]),
            Some(MachOKind::Thin64 {
                endian: Endian::Big
            })
        );
        assert_eq!(
            macho_kind(&[0xce, 0xfa, 0xed, 0xfe]),
            Some(MachOKind::Thin32 {
                endian: Endian::Little
            })
        );
        assert_eq!(macho_kind(&[0xca, 0xfe, 0xba, 0xbe]), Some(MachOKind::Fat));
        assert_eq!(
            macho_kind(&[0xca, 0xfe, 0xba, 0xbf]),
            Some(MachOKind::Fat64)
        );
        assert_eq!(macho_kind(&[0x7f, b'E', b'L', b'F']), None);
        assert_eq!(macho_kind(&[0xcf]), None);
        assert_eq!(macho_kind(&[]), None);
    }

    #[test]
    fn truncated_input_does_not_panic() {
        // A magic and nothing else.
        let data = [0xcf, 0xfa, 0xed, 0xfe];
        assert!(parse_load_info(&data).is_err());

        // A header that declares load commands that are not there.
        let mut data = vec![0u8; 32];
        data[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        data[16..20].copy_from_slice(&5u32.to_le_bytes()); // ncmds
        data[20..24].copy_from_slice(&1024u32.to_le_bytes()); // sizeofcmds
        assert!(parse_load_info(&data).is_err());
    }

    #[test]
    fn zero_sized_load_command_is_rejected() {
        // The first load command has `cmdsize` 0, which must not loop or
        // panic.
        let mut data = vec![0u8; 64];
        data[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        data[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds
        data[20..24].copy_from_slice(&32u32.to_le_bytes()); // sizeofcmds
        assert!(matches!(
            parse_load_info(&data),
            Err(SignError::Malformed(
                MalformedError::InvalidLoadCommandSize {
                    offset: 32,
                    size: 0
                }
            ))
        ));
    }
}
