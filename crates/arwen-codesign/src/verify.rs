//! Checking ad-hoc signatures without Apple's tools.
//!
//! [`verify`] recomputes every page hash and special slot hash of a signed
//! binary and checks the layout the kernel requires. Tests use it to check
//! signatures on any platform, and signing pipelines can use it to check
//! their output.

use sha2::{Digest, Sha256};

use crate::blob;
use crate::constants::{
    CSMAGIC_CODEDIRECTORY, CSSLOT_CODEDIRECTORY, CSSLOT_ENTITLEMENTS, CS_HASHTYPE_SHA256,
};
use crate::error::{SignError, VerificationError};
use crate::layout::HASH_SIZE;
use crate::macho::{self, Endian, MachOKind};

/// A valid signature.
#[derive(Debug, Clone)]
pub struct SignatureInfo {
    /// The identifier.
    pub identifier: String,
    /// The CodeDirectory flags, such as
    /// [`CS_ADHOC`](crate::constants::CS_ADHOC).
    pub flags: u32,
    /// The offset of the signature. The page hashes cover every byte before
    /// it.
    pub code_limit: u64,
    /// The number of page hashes.
    pub code_slot_count: u32,
    /// The number of special slots, which hash blobs such as the
    /// entitlements.
    pub special_slot_count: u32,
    /// The SHA-256 hash of the CodeDirectory, its "cdhash".
    pub cd_hash: [u8; HASH_SIZE],
    /// Whether the signature has entitlements.
    pub has_entitlements: bool,
}

/// Checks the signature of a Mach-O binary, or of each slice of a fat
/// binary, and returns one [`SignatureInfo`] per signature.
///
/// A signature is valid when:
/// * it ends the file, and so does the `__LINKEDIT` segment;
/// * its page hashes cover everything before it, and match;
/// * its special slot hashes match the blobs they cover.
///
/// Only SHA-256 signatures can be checked.
pub fn verify(data: &[u8]) -> Result<Vec<SignatureInfo>, SignError> {
    match macho::macho_kind(data).ok_or(SignError::NotMachO)? {
        MachOKind::Fat64 => Err(SignError::Fat64Unsupported),
        MachOKind::Fat => {
            let count = macho::read_u32(data, 4, Endian::Big, "fat arch count")? as usize;
            let mut infos = Vec::with_capacity(count);
            for index in 0..count {
                let entry = 8 + index * 20;
                let offset =
                    macho::read_u32(data, entry + 8, Endian::Big, "fat slice offset")? as usize;
                let size =
                    macho::read_u32(data, entry + 12, Endian::Big, "fat slice size")? as usize;
                let slice = offset
                    .checked_add(size)
                    .and_then(|end| data.get(offset..end))
                    .ok_or(VerificationError::FatSlicePastEnd { index })?;
                let info = verify_thin(slice).map_err(|error| VerificationError::FatSlice {
                    index,
                    source: Box::new(error),
                })?;
                infos.push(info);
            }
            Ok(infos)
        }
        MachOKind::Thin32 { .. } | MachOKind::Thin64 { .. } => Ok(vec![verify_thin(data)?]),
    }
}

fn verify_thin(data: &[u8]) -> Result<SignatureInfo, SignError> {
    let info = macho::parse_load_info(data)?;
    let code_signature = info.code_signature.ok_or(VerificationError::Unsigned)?;
    let linkedit = info.linkedit.ok_or(SignError::MissingLinkedit)?;

    let file_size = data.len() as u64;
    let signature_offset = u64::from(code_signature.data_offset);
    let signature_end = signature_offset + u64::from(code_signature.data_size);
    if signature_end != file_size {
        return Err(VerificationError::SignatureNotAtEnd {
            end: signature_end,
            file_size,
        }
        .into());
    }
    if linkedit.file_offset.checked_add(linkedit.file_size) != Some(file_size) {
        return Err(VerificationError::LinkeditNotAtEnd.into());
    }
    let signature = &data[code_signature.data_offset as usize..];

    let superblob_length = macho::read_u32(signature, 4, Endian::Big, "SuperBlob length")?;
    if superblob_length > code_signature.data_size {
        return Err(VerificationError::SuperBlobTooLarge.into());
    }

    let (magic, code_directory) = blob::find_blob(signature, CSSLOT_CODEDIRECTORY)
        .ok_or(VerificationError::MissingCodeDirectory)?;
    if magic != CSMAGIC_CODEDIRECTORY {
        return Err(VerificationError::InvalidCodeDirectoryMagic.into());
    }

    let read = |offset: usize, field: &'static str| {
        macho::read_u32(code_directory, offset, Endian::Big, field)
    };
    let version = read(8, "CodeDirectory version")?;
    if version < 0x20100 {
        return Err(VerificationError::UnsupportedVersion { version }.into());
    }
    let flags = read(12, "flags")?;
    let hash_offset = read(16, "hashOffset")? as usize;
    let identifier_offset = read(20, "identOffset")? as usize;
    let special_slot_count = read(24, "nSpecialSlots")?;
    let code_slot_count = read(28, "nCodeSlots")?;
    let code_limit = u64::from(read(32, "codeLimit")?);
    let [hash_size, hash_type, _platform, page_size_log2] = code_directory
        .get(36..40)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .ok_or(VerificationError::CodeDirectoryTooSmall)?;

    if hash_type != CS_HASHTYPE_SHA256 {
        return Err(VerificationError::UnsupportedHashType { hash_type }.into());
    }
    if usize::from(hash_size) != HASH_SIZE {
        return Err(VerificationError::UnexpectedHashSize { size: hash_size }.into());
    }
    if page_size_log2 == 0 || page_size_log2 > 31 {
        return Err(VerificationError::InvalidPageSize {
            log2: page_size_log2,
        }
        .into());
    }
    let page_size = 1usize << page_size_log2;

    if code_limit != signature_offset {
        return Err(VerificationError::CodeLimitMismatch {
            code_limit,
            signature_offset,
        }
        .into());
    }
    let page_count = code_limit.div_ceil(page_size as u64);
    if u64::from(code_slot_count) != page_count {
        return Err(VerificationError::CodeSlotCountMismatch {
            slots: code_slot_count,
            pages: page_count,
        }
        .into());
    }

    let identifier = code_directory
        .get(identifier_offset..)
        .ok_or(VerificationError::IdentifierOutOfBounds)?;
    let identifier_length = identifier
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(VerificationError::IdentifierNotTerminated)?;
    let identifier = String::from_utf8_lossy(&identifier[..identifier_length]).into_owned();

    let special_slots_size = special_slot_count as usize * HASH_SIZE;
    if hash_offset < special_slots_size {
        return Err(VerificationError::SpecialSlotsOutOfBounds.into());
    }
    let code_hashes = code_directory
        .get(hash_offset..hash_offset + code_slot_count as usize * HASH_SIZE)
        .ok_or(VerificationError::CodeHashesOutOfBounds)?;

    // `code_limit` equals the signature offset, which lies within `data`.
    let pages = data[..code_limit as usize].chunks(page_size);
    for (page_index, (page, stored)) in pages.zip(code_hashes.chunks(HASH_SIZE)).enumerate() {
        if Sha256::digest(page).as_slice() != stored {
            return Err(VerificationError::CodePageMismatch { page: page_index }.into());
        }
    }

    let mut has_entitlements = false;
    for entry in blob::iter_superblob(signature).ok_or(VerificationError::InvalidSuperBlob)? {
        if entry.slot == 0 || entry.slot > special_slot_count {
            continue;
        }
        let (_, covered) = blob::find_blob(signature, entry.slot)
            .ok_or(VerificationError::BlobOutOfBounds { slot: entry.slot })?;
        if entry.slot == CSSLOT_ENTITLEMENTS {
            has_entitlements = true;
        }
        // Special slot N is stored N hashes before the page hashes.
        let stored_offset = hash_offset - entry.slot as usize * HASH_SIZE;
        if Sha256::digest(covered).as_slice()
            != &code_directory[stored_offset..stored_offset + HASH_SIZE]
        {
            return Err(VerificationError::SpecialSlotMismatch { slot: entry.slot }.into());
        }
    }

    Ok(SignatureInfo {
        identifier,
        flags,
        code_limit,
        code_slot_count,
        special_slot_count,
        cd_hash: Sha256::digest(code_directory).into(),
        has_entitlements,
    })
}
