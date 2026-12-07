//! Errors returned by signing and verification.

use std::io;

/// An error from signing or verifying a binary.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SignError {
    /// Reading or writing the binary failed.
    #[error(transparent)]
    Io(#[from] io::Error),

    /// The input does not start with a Mach-O or fat binary magic.
    #[error("not a Mach-O binary")]
    NotMachO,

    /// The binary is malformed.
    #[error("malformed Mach-O binary: {0}")]
    Malformed(#[from] MalformedError),

    /// [`crate::StreamingSigner`] cannot sign fat binaries, because it would
    /// need the signed size of each slice before writing it. Use
    /// [`crate::adhoc_sign`] or [`crate::adhoc_sign_file`] instead.
    #[error("fat (universal) binaries cannot be signed while streaming")]
    FatBinaryNotStreamable,

    /// Fat binaries with 64-bit offsets (`FAT_MAGIC_64`) are not supported.
    #[error("fat binaries with 64-bit offsets are not supported")]
    Fat64Unsupported,

    /// [`crate::StreamingSigner`] cannot preserve the identifier or
    /// entitlements, because the existing signature is at the end of its
    /// input. Read them first with [`crate::extract_identifier`] and
    /// [`crate::extract_entitlements`], and pass them as
    /// [`crate::Identifier::Custom`] and [`crate::Entitlements::Custom`].
    #[error("the streaming signer cannot preserve the identifier or entitlements")]
    CannotPreserveWhenStreaming,

    /// [`crate::adhoc_sign_in_place`] cannot sign the binary without
    /// changing its layout. Use [`crate::adhoc_sign_file`] or
    /// [`crate::adhoc_sign`] instead.
    #[error("cannot sign in place: {0}")]
    InPlaceUnsupported(#[from] InPlaceError),

    /// The new signature is larger than the region of the existing one, so
    /// [`crate::adhoc_sign_in_place`] would have to grow the file. Use
    /// [`crate::adhoc_sign_file`] or [`crate::adhoc_sign`] instead.
    #[error("the new signature needs {needed} bytes, but only {available} bytes are allocated")]
    SignatureDoesNotFit {
        /// The size of the new signature.
        needed: usize,
        /// The size of the existing signature region.
        available: usize,
    },

    /// The binary has no `__LINKEDIT` segment to hold the signature.
    #[error("the binary has no __LINKEDIT segment")]
    MissingLinkedit,

    /// The binary is unsigned and has too little padding after its load
    /// commands to add an `LC_CODE_SIGNATURE` command. Relinking it with
    /// `-Wl,-headerpad,0x100` adds room.
    #[error(
        "not enough padding after the load commands to add LC_CODE_SIGNATURE; \
         relink the binary with `-Wl,-headerpad,0x100`"
    )]
    InsufficientHeaderPadding,

    /// The input ended before the end of the part the signature covers.
    #[error("the input ended after {got} bytes, but at least {expected} bytes are needed")]
    TruncatedInput {
        /// The minimum size of the input.
        expected: u64,
        /// The size of the input.
        got: u64,
    },

    /// The binary is too large for the fields of the Mach-O format.
    #[error("binary too large to sign: {0}")]
    TooLarge(#[from] TooLargeError),

    /// The signature is invalid.
    #[error("signature verification failed: {0}")]
    VerificationFailed(#[from] VerificationError),
}

impl SignError {
    /// Converts the error into an [`io::Error`]. I/O errors are returned
    /// as they are; others become [`io::ErrorKind::InvalidData`] errors that
    /// wrap the [`SignError`].
    pub fn into_io_error(self) -> io::Error {
        match self {
            SignError::Io(error) => error,
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        }
    }
}

/// What is wrong with a malformed binary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MalformedError {
    /// The binary ends inside a field.
    #[error("unexpected end of data while reading the {field}")]
    UnexpectedEnd {
        /// The field that is cut off.
        field: &'static str,
    },

    /// The load commands are larger than any real binary's.
    #[error("the load commands take {size} bytes, more than the supported maximum")]
    LoadCommandsTooLarge {
        /// The size of the load commands (`sizeofcmds`).
        size: usize,
    },

    /// A thin binary was expected, but the input is a fat binary.
    #[error("expected a thin Mach-O binary, found a fat binary")]
    UnexpectedFatBinary,

    /// A load command has a size that is too small or runs past the load
    /// commands.
    #[error("the load command at offset {offset} has an invalid size of {size} bytes")]
    InvalidLoadCommandSize {
        /// The file offset of the load command.
        offset: usize,
        /// The size the load command declares.
        size: usize,
    },

    /// The `LC_CODE_SIGNATURE` load command is too small.
    #[error("the LC_CODE_SIGNATURE load command is too small")]
    CodeSignatureCommandTooSmall,

    /// A segment load command is too small.
    #[error("a segment load command is too small")]
    SegmentCommandTooSmall,

    /// A segment declares more sections than its load command holds.
    #[error("segment {segment} declares more sections than fit in its load command")]
    TooManySections {
        /// The name of the segment.
        segment: String,
    },

    /// The load commands run past the end of the binary.
    #[error("the load commands extend past the end of the binary")]
    LoadCommandsPastEnd,

    /// The end of the `__LINKEDIT` segment does not fit in 64 bits.
    #[error("the end of the __LINKEDIT segment overflows")]
    LinkeditOverflow,

    /// The `__LINKEDIT` segment starts after the signature.
    #[error("the __LINKEDIT segment starts after the code signature")]
    LinkeditAfterSignature,

    /// The signature would overlap the load commands.
    #[error("the code signature overlaps the load commands")]
    SignatureOverlapsLoadCommands,

    /// The existing signature is larger than any real signature.
    #[error("the existing code signature is {size} bytes")]
    ExistingSignatureTooLarge {
        /// The size of the existing signature region.
        size: u32,
    },

    /// A fat binary has no slices or too many.
    #[error("the fat binary declares {count} architecture slices")]
    FatArchCount {
        /// The number of slices it declares.
        count: usize,
    },

    /// A slice of a fat binary has an alignment beyond 2^30.
    #[error("fat slice {index} has an invalid alignment of 2^{alignment}")]
    FatSliceAlignment {
        /// The index of the slice.
        index: usize,
        /// The alignment, as a power of two.
        alignment: u32,
    },

    /// A slice of a fat binary runs past the end of the file.
    #[error("fat slice {index} extends past the end of the file")]
    FatSlicePastEnd {
        /// The index of the slice.
        index: usize,
    },
}

/// What is too large for the fields of the Mach-O format.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TooLargeError {
    /// The signature would start beyond 4 GiB.
    #[error("the code signature would start at offset {offset}, beyond 4 GiB")]
    SignatureOffset {
        /// The offset the signature would start at.
        offset: u64,
    },

    /// The signature would end beyond 4 GiB.
    #[error("the code signature would end beyond 4 GiB")]
    SignatureEnd,

    /// The `__LINKEDIT` segment of a 32-bit binary would exceed 4 GiB.
    #[error("the __LINKEDIT segment of a 32-bit binary would exceed 4 GiB")]
    Linkedit,

    /// The signed fat binary would exceed 4 GiB.
    #[error("the signed fat binary would exceed 4 GiB")]
    FatBinary,
}

/// Why [`crate::adhoc_sign_in_place`] cannot sign a binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InPlaceError {
    /// Signing a fat binary can move its slices.
    #[error("fat (universal) binaries are not supported")]
    FatBinary,

    /// The binary has no signature whose region could be reused.
    #[error("the binary has no code signature to replace")]
    Unsigned,

    /// The signature does not end at the end of the file, so it is not the
    /// region a new signature has to fill.
    #[error("the code signature does not end at the end of the file")]
    SignatureNotAtEnd,
}

/// Why a signature is invalid.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VerificationError {
    /// The binary has no `LC_CODE_SIGNATURE` load command.
    #[error("the binary has no LC_CODE_SIGNATURE load command")]
    Unsigned,

    /// The signature region does not end at the end of the file.
    #[error("the signature region ends at {end}, but the file is {file_size} bytes")]
    SignatureNotAtEnd {
        /// Where the signature region ends.
        end: u64,
        /// The size of the file.
        file_size: u64,
    },

    /// The `__LINKEDIT` segment does not end at the end of the file.
    #[error("the __LINKEDIT segment does not end at the end of the file")]
    LinkeditNotAtEnd,

    /// The SuperBlob is larger than the signature region.
    #[error("the SuperBlob is larger than the signature region")]
    SuperBlobTooLarge,

    /// The SuperBlob is not valid.
    #[error("the signature is not a valid SuperBlob")]
    InvalidSuperBlob,

    /// The signature has no CodeDirectory.
    #[error("the signature has no CodeDirectory")]
    MissingCodeDirectory,

    /// The CodeDirectory has the wrong magic.
    #[error("the CodeDirectory has the wrong magic")]
    InvalidCodeDirectoryMagic,

    /// The CodeDirectory is too small for its header.
    #[error("the CodeDirectory is too small")]
    CodeDirectoryTooSmall,

    /// The CodeDirectory has a version older than `0x20100`.
    #[error("unsupported CodeDirectory version {version:#x}")]
    UnsupportedVersion {
        /// The version of the CodeDirectory.
        version: u32,
    },

    /// The signature does not use SHA-256.
    #[error("only SHA-256 signatures can be verified, not hash type {hash_type}")]
    UnsupportedHashType {
        /// The hash type of the CodeDirectory.
        hash_type: u8,
    },

    /// The hash size does not match SHA-256.
    #[error("unexpected hash size {size}")]
    UnexpectedHashSize {
        /// The hash size of the CodeDirectory.
        size: u8,
    },

    /// The page size is 1 byte or larger than 2 GiB.
    #[error("invalid page size 2^{log2}")]
    InvalidPageSize {
        /// The page size, as a power of two.
        log2: u8,
    },

    /// The page hashes do not end where the signature starts.
    #[error(
        "the code limit ({code_limit}) does not match the signature offset ({signature_offset})"
    )]
    CodeLimitMismatch {
        /// The code limit of the CodeDirectory.
        code_limit: u64,
        /// The offset of the signature.
        signature_offset: u64,
    },

    /// There are not as many page hashes as pages.
    #[error("there are {slots} page hashes for {pages} pages")]
    CodeSlotCountMismatch {
        /// The number of page hashes.
        slots: u32,
        /// The number of pages.
        pages: u64,
    },

    /// The identifier lies outside the CodeDirectory.
    #[error("the identifier lies outside the CodeDirectory")]
    IdentifierOutOfBounds,

    /// The identifier has no NUL terminator.
    #[error("the identifier is not NUL-terminated")]
    IdentifierNotTerminated,

    /// The special slot hashes start before the CodeDirectory.
    #[error("the special slot hashes start before the CodeDirectory")]
    SpecialSlotsOutOfBounds,

    /// The page hashes lie outside the CodeDirectory.
    #[error("the page hashes lie outside the CodeDirectory")]
    CodeHashesOutOfBounds,

    /// A page does not match its hash.
    #[error("code page {page} does not match its hash")]
    CodePageMismatch {
        /// The index of the page.
        page: usize,
    },

    /// A blob that a special slot covers lies outside the signature.
    #[error("the blob in slot {slot} lies outside the signature")]
    BlobOutOfBounds {
        /// The slot of the blob.
        slot: u32,
    },

    /// A blob does not match the hash in its special slot.
    #[error("the blob in slot {slot} does not match its hash")]
    SpecialSlotMismatch {
        /// The slot of the blob.
        slot: u32,
    },

    /// A slice of a fat binary runs past the end of the file.
    #[error("fat slice {index} extends past the end of the file")]
    FatSlicePastEnd {
        /// The index of the slice.
        index: usize,
    },

    /// A slice of a fat binary failed to verify.
    #[error("fat slice {index}: {source}")]
    FatSlice {
        /// The index of the slice.
        index: usize,
        /// Why the slice failed to verify.
        source: Box<SignError>,
    },
}
