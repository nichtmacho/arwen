//! The layout of a new signature, and writing its SuperBlob.
//!
//! The layout depends only on the signing options and the code limit, the
//! offset where the signature starts. So the patched load commands and the
//! size of the output are known before any page is hashed, which is what lets
//! [`crate::StreamingSigner`] sign in one pass.

use sha2::{Digest, Sha256};

use crate::constants::{
    CSMAGIC_BLOBWRAPPER, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_ENTITLEMENTS,
    CSMAGIC_EMBEDDED_SIGNATURE, CSMAGIC_REQUIREMENTS, CSSLOT_CODEDIRECTORY, CSSLOT_ENTITLEMENTS,
    CSSLOT_REQUIREMENTS, CSSLOT_SIGNATURESLOT, CS_ADHOC, CS_EXECSEG_MAIN_BINARY,
    CS_HASHTYPE_SHA256, CS_LINKER_SIGNED, CS_PAGE_SIZE, CS_PAGE_SIZE_LOG2, CS_RUNTIME, CS_VERSION,
};
use crate::error::{MalformedError, SignError, TooLargeError};
use crate::macho::LoadInfo;

/// The size of the header of a version `0x20400` CodeDirectory.
const CODE_DIRECTORY_HEADER_SIZE: usize = 88;

/// The size of an empty Requirements blob: magic, length and count.
const REQUIREMENTS_BLOB_SIZE: usize = 12;

/// The size of an empty CMS signature blob: magic and length.
const CMS_BLOB_SIZE: usize = 8;

/// The space reserved after the SuperBlob. `codesign --sign -` reserves the
/// same, so signing its output again keeps the file size.
const ALLOCATION_SLACK: usize = 1024;

/// The page size the `__LINKEDIT` `vmsize` is rounded up to: 16 KiB, the
/// largest page size of x86-64 and arm64, as `codesign` does.
const SEGMENT_PAGE_SIZE: u64 = 0x4000;

/// The size of a SHA-256 digest.
pub(crate) const HASH_SIZE: usize = 32;

/// What a new signature holds, with any preserved metadata already read
/// from the existing signature.
#[derive(Debug, Clone)]
pub(crate) struct SignatureContent {
    pub identifier: String,
    pub entitlements: Option<Vec<u8>>,
    pub hardened_runtime: bool,
    pub linker_signed: bool,
}

/// The layout of a new signature.
#[derive(Debug, Clone)]
pub(crate) struct Layout {
    /// The file offset of the signature. The page hashes cover every byte
    /// before it.
    pub code_limit: u64,
    /// The number of 4 KiB pages before the code limit.
    pub code_slot_count: usize,
    /// The number of special slots, which hash blobs such as the
    /// entitlements.
    special_slot_count: u32,
    /// The CodeDirectory flags, such as [`CS_ADHOC`].
    flags: u32,
    exec_segment_base: u64,
    exec_segment_limit: u64,
    exec_segment_flags: u64,
    /// The identifier, without its NUL terminator.
    identifier: Vec<u8>,
    /// The entitlements plist.
    entitlements: Option<Vec<u8>>,
    /// The size of the SuperBlob.
    blob_size: usize,
    /// The size of the signature region: the SuperBlob followed by zeros.
    /// `LC_CODE_SIGNATURE` records this as `datasize`.
    pub allocated_size: usize,
}

impl Layout {
    /// Computes the layout of a signature with `content` at `code_limit` in
    /// the binary described by `info`.
    pub fn compute(
        info: &LoadInfo,
        code_limit: u64,
        content: &SignatureContent,
    ) -> Result<Layout, SignError> {
        let too_large = || TooLargeError::SignatureOffset { offset: code_limit };
        if code_limit > u64::from(u32::MAX) {
            return Err(too_large().into());
        }
        let code_slot_count =
            usize::try_from(code_limit.div_ceil(CS_PAGE_SIZE as u64)).map_err(|_| too_large())?;

        let mut flags = CS_ADHOC;
        if content.hardened_runtime {
            flags |= CS_RUNTIME;
        }
        if content.linker_signed {
            flags |= CS_LINKER_SIGNED;
        }

        let mut layout = Layout {
            code_limit,
            code_slot_count,
            special_slot_count: match content.entitlements {
                Some(_) => CSSLOT_ENTITLEMENTS,
                None => CSSLOT_REQUIREMENTS,
            },
            flags,
            exec_segment_base: info.text_file_offset,
            exec_segment_limit: info.text_file_size,
            exec_segment_flags: if info.is_executable {
                CS_EXECSEG_MAIN_BINARY
            } else {
                0
            },
            identifier: content.identifier.as_bytes().to_vec(),
            entitlements: content.entitlements.clone(),
            blob_size: 0,
            allocated_size: 0,
        };
        layout.blob_size = layout.superblob_header_size()
            + layout.code_directory_size()
            + REQUIREMENTS_BLOB_SIZE
            + layout.entitlements_blob_size()
            + CMS_BLOB_SIZE;
        layout.allocated_size = (layout.blob_size + ALLOCATION_SLACK).next_multiple_of(16);

        if code_limit
            .checked_add(layout.allocated_size as u64)
            .is_none_or(|end| end > u64::from(u32::MAX))
        {
            return Err(TooLargeError::SignatureEnd.into());
        }
        Ok(layout)
    }

    /// Gives the signature region exactly `allocated_size` bytes, so that it
    /// replaces an existing region of that size without moving anything.
    ///
    /// Fails with [`SignError::SignatureDoesNotFit`] when the SuperBlob is
    /// larger.
    pub fn with_allocated_size(self, allocated_size: usize) -> Result<Layout, SignError> {
        if allocated_size < self.blob_size {
            return Err(SignError::SignatureDoesNotFit {
                needed: self.blob_size,
                available: allocated_size,
            });
        }
        Ok(Layout {
            allocated_size,
            ..self
        })
    }

    fn blob_count(&self) -> usize {
        match self.entitlements {
            Some(_) => 4,
            None => 3,
        }
    }

    /// The size of the SuperBlob header and its index.
    fn superblob_header_size(&self) -> usize {
        12 + self.blob_count() * 8
    }

    fn code_directory_size(&self) -> usize {
        CODE_DIRECTORY_HEADER_SIZE
            + self.identifier.len()
            + 1
            + self.special_slot_count as usize * HASH_SIZE
            + self.code_slot_count * HASH_SIZE
    }

    fn entitlements_blob_size(&self) -> usize {
        self.entitlements
            .as_ref()
            .map_or(0, |entitlements| 8 + entitlements.len())
    }

    /// The size of the signed binary.
    pub fn signed_file_size(&self) -> u64 {
        self.code_limit + self.allocated_size as u64
    }

    /// Returns the `filesize` and `vmsize` of a `__LINKEDIT` segment at
    /// `linkedit_file_offset` that ends with the signature.
    pub fn linkedit_sizes(&self, linkedit_file_offset: u64) -> Result<(u64, u64), SignError> {
        let file_size = self
            .signed_file_size()
            .checked_sub(linkedit_file_offset)
            .ok_or(MalformedError::LinkeditAfterSignature)?;
        Ok((file_size, file_size.next_multiple_of(SEGMENT_PAGE_SIZE)))
    }

    /// Writes the signature region: the SuperBlob, padded with zeros to
    /// [`Layout::allocated_size`].
    ///
    /// `page_hashes` holds the SHA-256 digest of each of the
    /// [`Layout::code_slot_count`] pages, in order.
    pub fn build_blob(&self, page_hashes: &[u8]) -> Vec<u8> {
        debug_assert_eq!(page_hashes.len(), self.code_slot_count * HASH_SIZE);

        let code_directory_offset = self.superblob_header_size();
        let requirements_offset = code_directory_offset + self.code_directory_size();
        let entitlements_offset = requirements_offset + REQUIREMENTS_BLOB_SIZE;
        let cms_offset = entitlements_offset + self.entitlements_blob_size();

        let mut blob = Vec::with_capacity(self.allocated_size);
        // Every value fits in a u32, because the signature ends below 4 GiB.
        let put_u32 = |blob: &mut Vec<u8>, value: usize| {
            blob.extend_from_slice(&(value as u32).to_be_bytes());
        };

        // SuperBlob header and index.
        put_u32(&mut blob, CSMAGIC_EMBEDDED_SIGNATURE as usize);
        put_u32(&mut blob, self.blob_size);
        put_u32(&mut blob, self.blob_count());
        put_u32(&mut blob, CSSLOT_CODEDIRECTORY as usize);
        put_u32(&mut blob, code_directory_offset);
        put_u32(&mut blob, CSSLOT_REQUIREMENTS as usize);
        put_u32(&mut blob, requirements_offset);
        if self.entitlements.is_some() {
            put_u32(&mut blob, CSSLOT_ENTITLEMENTS as usize);
            put_u32(&mut blob, entitlements_offset);
        }
        put_u32(&mut blob, CSSLOT_SIGNATURESLOT as usize);
        put_u32(&mut blob, cms_offset);

        // CodeDirectory, version 0x20400.
        let identifier_offset = CODE_DIRECTORY_HEADER_SIZE;
        let hash_offset = identifier_offset
            + self.identifier.len()
            + 1
            + self.special_slot_count as usize * HASH_SIZE;
        put_u32(&mut blob, CSMAGIC_CODEDIRECTORY as usize);
        put_u32(&mut blob, self.code_directory_size());
        put_u32(&mut blob, CS_VERSION as usize);
        put_u32(&mut blob, self.flags as usize);
        put_u32(&mut blob, hash_offset);
        put_u32(&mut blob, identifier_offset);
        put_u32(&mut blob, self.special_slot_count as usize);
        put_u32(&mut blob, self.code_slot_count);
        put_u32(&mut blob, self.code_limit as usize);
        blob.extend_from_slice(&[
            HASH_SIZE as u8,
            CS_HASHTYPE_SHA256,
            0, // platform
            CS_PAGE_SIZE_LOG2,
        ]);
        put_u32(&mut blob, 0); // spare2
        put_u32(&mut blob, 0); // scatterOffset
        put_u32(&mut blob, 0); // teamOffset
        put_u32(&mut blob, 0); // spare3
        blob.extend_from_slice(&0u64.to_be_bytes()); // codeLimit64
        blob.extend_from_slice(&self.exec_segment_base.to_be_bytes());
        blob.extend_from_slice(&self.exec_segment_limit.to_be_bytes());
        blob.extend_from_slice(&self.exec_segment_flags.to_be_bytes());
        blob.extend_from_slice(&self.identifier);
        blob.push(0);

        // Special slots, from the highest slot down to slot 1. Slots
        // without a blob hold zeros.
        for slot in (1..=self.special_slot_count).rev() {
            let hash = match (slot, &self.entitlements) {
                (CSSLOT_ENTITLEMENTS, Some(entitlements)) => entitlements_blob_hash(entitlements),
                (CSSLOT_REQUIREMENTS, _) => empty_requirements_hash(),
                _ => [0; HASH_SIZE],
            };
            blob.extend_from_slice(&hash);
        }
        blob.extend_from_slice(page_hashes);

        debug_assert_eq!(blob.len(), requirements_offset);
        blob.extend_from_slice(&empty_requirements_blob());

        if let Some(entitlements) = &self.entitlements {
            debug_assert_eq!(blob.len(), entitlements_offset);
            put_u32(&mut blob, CSMAGIC_EMBEDDED_ENTITLEMENTS as usize);
            put_u32(&mut blob, 8 + entitlements.len());
            blob.extend_from_slice(entitlements);
        }

        debug_assert_eq!(blob.len(), cms_offset);
        put_u32(&mut blob, CSMAGIC_BLOBWRAPPER as usize);
        put_u32(&mut blob, CMS_BLOB_SIZE);

        debug_assert_eq!(blob.len(), self.blob_size);
        blob.resize(self.allocated_size, 0);
        blob
    }
}

fn empty_requirements_blob() -> [u8; REQUIREMENTS_BLOB_SIZE] {
    let mut blob = [0u8; REQUIREMENTS_BLOB_SIZE];
    blob[..4].copy_from_slice(&CSMAGIC_REQUIREMENTS.to_be_bytes());
    blob[4..8].copy_from_slice(&(REQUIREMENTS_BLOB_SIZE as u32).to_be_bytes());
    blob
}

fn empty_requirements_hash() -> [u8; HASH_SIZE] {
    Sha256::digest(empty_requirements_blob()).into()
}

fn entitlements_blob_hash(entitlements: &[u8]) -> [u8; HASH_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update(CSMAGIC_EMBEDDED_ENTITLEMENTS.to_be_bytes());
    hasher.update(((8 + entitlements.len()) as u32).to_be_bytes());
    hasher.update(entitlements);
    hasher.finalize().into()
}
