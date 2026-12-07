//! Ad-hoc code signing of Mach-O binaries, as `codesign --force --sign -`
//! does, on any platform.
//!
//! Patching a signed binary invalidates its signature, and macOS on arm64
//! refuses to run a binary with an invalid signature. Package installers that
//! patch binaries have to sign them again; this crate does it without
//! starting a `codesign` process per binary.
//!
//! * [`adhoc_sign`] signs a binary in memory, including each slice of a fat
//!   binary.
//! * [`adhoc_sign_file`] signs a file and replaces it atomically.
//! * [`adhoc_sign_in_place`] re-signs a signed binary through any
//!   [`Read`](std::io::Read) + [`Write`](std::io::Write) +
//!   [`Seek`](std::io::Seek), writing only the blocks that change, so a
//!   reflinked copy keeps sharing the rest with its original.
//! * [`StreamingSigner`] signs a binary while it is written through it, so a
//!   caller can patch and sign in one pass.
//! * [`verify`] checks a signature.
//!
//! # Example
//!
//! ```no_run
//! use arwen_codesign::{adhoc_sign_file, AdhocSignOptions, Entitlements, Identifier};
//!
//! // `codesign --force --sign - --preserve-metadata=identifier,entitlements`
//! let options = AdhocSignOptions::new(Identifier::Preserve { fallback: "libfoo.dylib" })
//!     .with_entitlements(Entitlements::Preserve);
//! adhoc_sign_file(std::path::Path::new("libfoo.dylib"), &options)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Cargo features
//!
//! * `parallel` hashes pages on the rayon thread pool in [`adhoc_sign`].
//!   It helps when signing a few large binaries, not when the caller
//!   already signs many binaries in parallel.
//! * `asm` uses assembly SHA-256, which needs a C toolchain.
//!
//! # Differences from `codesign`
//!
//! Signing a binary without entitlements or hardened runtime gives the same
//! bytes as `codesign --sign -`. The signature is a version `0x20400`
//! CodeDirectory with SHA-256 page hashes, an empty Requirements blob and an
//! empty CMS blob. The output differs from `codesign`'s, but is still valid,
//! when:
//!
//! * the binary has entitlements: they are stored as a plist only, without
//!   the DER form `codesign` adds since macOS 12;
//! * hardened runtime is enabled: the CodeDirectory stays at version
//!   `0x20400`, without the runtime version field of version `0x20500`;
//! * `codesign` reserved more room than the 1 KiB `codesign --sign -`
//!   reserves, as it does for signatures with a certificate.

mod blob;
mod error;
mod layout;
mod macho;
mod sign;
mod verify;

pub use blob::{extract_entitlements, extract_identifier, is_linker_signed};
pub use error::{InPlaceError, MalformedError, SignError, TooLargeError, VerificationError};
pub use macho::{macho_kind, Endian, MachOKind};
pub use sign::{adhoc_sign, adhoc_sign_file, adhoc_sign_in_place, StreamingSigner};
pub use verify::{verify, SignatureInfo};

/// Magic numbers, slot indices and flags of code signatures.
pub mod constants {
    /// The magic of an embedded signature SuperBlob.
    pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade0cc0;
    /// The magic of a CodeDirectory.
    pub const CSMAGIC_CODEDIRECTORY: u32 = 0xfade0c02;
    /// The magic of a Requirements blob.
    pub const CSMAGIC_REQUIREMENTS: u32 = 0xfade0c01;
    /// The magic of a blob wrapper, which holds the CMS signature.
    pub const CSMAGIC_BLOBWRAPPER: u32 = 0xfade0b01;
    /// The magic of entitlements as a plist.
    pub const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade7171;
    /// The magic of entitlements in DER.
    pub const CSMAGIC_EMBEDDED_ENTITLEMENTS_DER: u32 = 0xfade7172;
    /// The slot of the CodeDirectory.
    pub const CSSLOT_CODEDIRECTORY: u32 = 0;
    /// The special slot of the Info.plist.
    pub const CSSLOT_INFOSLOT: u32 = 1;
    /// The special slot of the Requirements.
    pub const CSSLOT_REQUIREMENTS: u32 = 2;
    /// The special slot of the plist entitlements.
    pub const CSSLOT_ENTITLEMENTS: u32 = 5;
    /// The special slot of the DER entitlements.
    pub const CSSLOT_ENTITLEMENTS_DER: u32 = 7;
    /// The slot of the CMS signature.
    pub const CSSLOT_SIGNATURESLOT: u32 = 0x10000;
    /// The hash type of SHA-256.
    pub const CS_HASHTYPE_SHA256: u8 = 2;
    /// The flag of an ad-hoc signature.
    pub const CS_ADHOC: u32 = 0x0002;
    /// The flag of hardened runtime (`codesign --options runtime`).
    pub const CS_RUNTIME: u32 = 0x10000;
    /// The flag of a signature made by the linker.
    pub const CS_LINKER_SIGNED: u32 = 0x20000;
    /// The exec segment flag of a main executable.
    pub const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;
    /// The size of a hashed page.
    pub const CS_PAGE_SIZE: usize = 4096;
    /// The size of a hashed page, as a power of two.
    pub const CS_PAGE_SIZE_LOG2: u8 = 12;
    /// The CodeDirectory version this crate writes.
    pub const CS_VERSION: u32 = 0x20400;
}

/// Which entitlements a new signature holds.
#[derive(Debug, Clone, Default)]
pub enum Entitlements<'a> {
    /// No entitlements.
    #[default]
    None,
    /// The entitlements of the existing signature, as
    /// `codesign --preserve-metadata=entitlements` keeps them. A binary
    /// without them gets none.
    ///
    /// [`StreamingSigner`] does not support this; pass the result of
    /// [`extract_entitlements`] as [`Entitlements::Custom`] instead.
    Preserve,
    /// This entitlements plist.
    Custom(&'a [u8]),
}

/// Which identifier a new signature holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identifier<'a> {
    /// This identifier. `codesign --sign -` uses the file name.
    Custom(&'a str),
    /// The identifier of the existing signature, as
    /// `codesign --preserve-metadata=identifier` keeps it.
    ///
    /// [`StreamingSigner`] does not support this; pass the result of
    /// [`extract_identifier`] as [`Identifier::Custom`] instead.
    Preserve {
        /// The identifier of a binary without a signature.
        fallback: &'a str,
    },
}

impl<'a> From<&'a str> for Identifier<'a> {
    fn from(identifier: &'a str) -> Self {
        Identifier::Custom(identifier)
    }
}

impl<'a> From<&'a String> for Identifier<'a> {
    fn from(identifier: &'a String) -> Self {
        Identifier::Custom(identifier)
    }
}

/// What a new signature holds.
///
/// # Example
///
/// ```
/// use arwen_codesign::{AdhocSignOptions, Entitlements, Identifier};
///
/// let options = AdhocSignOptions::new(Identifier::Preserve { fallback: "com.example.myapp" })
///     .with_hardened_runtime()
///     .with_entitlements(Entitlements::Preserve);
/// ```
#[derive(Debug, Clone)]
pub struct AdhocSignOptions<'a> {
    /// The identifier.
    pub identifier: Identifier<'a>,
    /// Whether to enable hardened runtime (`codesign --options runtime`).
    pub hardened_runtime: bool,
    /// The entitlements.
    pub entitlements: Entitlements<'a>,
    /// Whether to mark the signature as made by the linker
    /// ([`CS_LINKER_SIGNED`](constants::CS_LINKER_SIGNED)). `codesign` does
    /// not set this, even when it re-signs a binary the linker signed.
    pub linker_signed: bool,
}

impl<'a> AdhocSignOptions<'a> {
    /// Creates options with `identifier` and no entitlements, hardened
    /// runtime or linker flag. A `&str` becomes an [`Identifier::Custom`].
    pub fn new(identifier: impl Into<Identifier<'a>>) -> Self {
        Self {
            identifier: identifier.into(),
            hardened_runtime: false,
            entitlements: Entitlements::None,
            linker_signed: false,
        }
    }

    /// Enables hardened runtime.
    pub fn with_hardened_runtime(mut self) -> Self {
        self.hardened_runtime = true;
        self
    }

    /// Sets the entitlements.
    pub fn with_entitlements(mut self, entitlements: Entitlements<'a>) -> Self {
        self.entitlements = entitlements;
        self
    }

    /// Marks the signature as made by the linker.
    pub fn with_linker_signed(mut self) -> Self {
        self.linker_signed = true;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_builder() {
        let options = AdhocSignOptions::new("com.example.test");
        assert_eq!(options.identifier, Identifier::Custom("com.example.test"));
        assert!(!options.hardened_runtime);
        assert!(!options.linker_signed);

        let options = AdhocSignOptions::new("com.example.test")
            .with_hardened_runtime()
            .with_linker_signed();
        assert!(options.hardened_runtime);
        assert!(options.linker_signed);
    }
}
