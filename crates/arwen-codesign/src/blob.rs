//! Reading existing signatures. Every read is bounds-checked, and data that
//! is not a valid signature reads as absent.

use crate::constants::{
    CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_ENTITLEMENTS, CSMAGIC_EMBEDDED_SIGNATURE,
    CSSLOT_CODEDIRECTORY, CSSLOT_ENTITLEMENTS, CS_LINKER_SIGNED,
};
use crate::macho;

/// An entry in the index of a SuperBlob.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BlobEntry {
    /// The slot the blob fills, such as [`CSSLOT_CODEDIRECTORY`].
    pub slot: u32,
    /// The offset of the blob from the start of the SuperBlob.
    pub offset: usize,
}

fn read_be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

/// Returns the index entries of a SuperBlob, or `None` when `signature` is
/// not one.
pub(crate) fn iter_superblob(signature: &[u8]) -> Option<impl Iterator<Item = BlobEntry> + '_> {
    if read_be_u32(signature, 0)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return None;
    }
    let count = read_be_u32(signature, 8)? as usize;
    Some((0..count).filter_map(move |index| {
        let entry = 12 + index * 8;
        Some(BlobEntry {
            slot: read_be_u32(signature, entry)?,
            offset: read_be_u32(signature, entry + 4)? as usize,
        })
    }))
}

/// Returns the magic and the bytes, including the 8-byte header, of the blob
/// in `slot` of a SuperBlob.
pub(crate) fn find_blob(signature: &[u8], slot: u32) -> Option<(u32, &[u8])> {
    let entry = iter_superblob(signature)?.find(|entry| entry.slot == slot)?;
    let magic = read_be_u32(signature, entry.offset)?;
    let length = read_be_u32(signature, entry.offset + 4)? as usize;
    if length < 8 {
        return None;
    }
    let blob = signature.get(entry.offset..entry.offset.checked_add(length)?)?;
    Some((magic, blob))
}

/// Returns the CodeDirectory of a SuperBlob.
fn code_directory(signature: &[u8]) -> Option<&[u8]> {
    let (magic, code_directory) = find_blob(signature, CSSLOT_CODEDIRECTORY)?;
    (magic == CSMAGIC_CODEDIRECTORY).then_some(code_directory)
}

/// Returns the entitlements plist of a SuperBlob.
pub(crate) fn entitlements_from_superblob(signature: &[u8]) -> Option<Vec<u8>> {
    let (magic, blob) = find_blob(signature, CSSLOT_ENTITLEMENTS)?;
    if magic != CSMAGIC_EMBEDDED_ENTITLEMENTS {
        return None;
    }
    Some(blob.get(8..)?.to_vec())
}

/// Returns the identifier in the CodeDirectory of a SuperBlob.
pub(crate) fn identifier_from_superblob(signature: &[u8]) -> Option<String> {
    let code_directory = code_directory(signature)?;
    let identifier = code_directory.get(read_be_u32(code_directory, 20)? as usize..)?;
    let length = identifier.iter().position(|&byte| byte == 0)?;
    String::from_utf8(identifier[..length].to_vec()).ok()
}

/// Whether the CodeDirectory of a SuperBlob has [`CS_LINKER_SIGNED`] set.
pub(crate) fn linker_signed_from_superblob(signature: &[u8]) -> bool {
    code_directory(signature)
        .and_then(|code_directory| read_be_u32(code_directory, 12))
        .is_some_and(|flags| flags & CS_LINKER_SIGNED != 0)
}

/// Returns the signature SuperBlob of a thin binary.
pub(crate) fn signature_of(data: &[u8]) -> Option<&[u8]> {
    if !macho::macho_kind(data)?.is_thin() {
        return None;
    }
    let code_signature = macho::parse_load_info(data).ok()?.code_signature?;
    if code_signature.data_size == 0 {
        return None;
    }
    let start = code_signature.data_offset as usize;
    data.get(start..start.checked_add(code_signature.data_size as usize)?)
}

/// Returns the entitlements plist in the signature of a thin Mach-O binary.
///
/// Returns `None` for fat binaries, unsigned binaries and signatures without
/// entitlements. Pass the result as [`crate::Entitlements::Custom`] to keep
/// the entitlements with [`crate::StreamingSigner`].
pub fn extract_entitlements(data: &[u8]) -> Option<Vec<u8>> {
    entitlements_from_superblob(signature_of(data)?)
}

/// Returns the identifier in the signature of a thin Mach-O binary.
///
/// Returns `None` for fat and unsigned binaries. Pass the result as
/// [`crate::Identifier::Custom`] to keep the identifier with
/// [`crate::StreamingSigner`].
pub fn extract_identifier(data: &[u8]) -> Option<String> {
    identifier_from_superblob(signature_of(data)?)
}

/// Whether a thin Mach-O binary has a signature made by the linker
/// ([`CS_LINKER_SIGNED`]).
///
/// Returns `false` for unsigned binaries, fat binaries and data that is not
/// Mach-O.
pub fn is_linker_signed(data: &[u8]) -> bool {
    signature_of(data).is_some_and(linker_signed_from_superblob)
}
