//! Signing: in memory, while streaming, as a file replaced atomically, and in
//! place.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::mem;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::blob;
use crate::constants::CS_PAGE_SIZE;
use crate::error::{InPlaceError, MalformedError, SignError, TooLargeError};
use crate::layout::{Layout, SignatureContent, HASH_SIZE};
use crate::macho::{self, CodeSignatureCommand, Endian, LoadInfo, MachOKind};
use crate::{AdhocSignOptions, Entitlements, Identifier};

/// The I/O buffer size of [`adhoc_sign_file`] and [`adhoc_sign_in_place`].
/// It is a multiple of [`CS_PAGE_SIZE`], so a full buffer holds whole pages.
const FILE_BUFFER_SIZE: usize = 256 * 1024;

/// The block size [`adhoc_sign_in_place`] compares and writes in. It is the
/// block size of APFS and the usual one of btrfs and XFS, so a block that is
/// not written stays shared with the file it was cloned from.
const IN_PLACE_BLOCK_SIZE: u64 = 4096;

/// The largest existing signature that is read. Real signatures take at most
/// a few MiB.
const MAX_EXISTING_SIGNATURE_SIZE: u32 = 16 * 1024 * 1024;

/// The largest number of slices accepted in a fat binary.
const MAX_FAT_ARCHES: usize = 128;

/// Returns what a new signature holds, reading preserved metadata from
/// `existing`, the current signature.
fn signature_content(options: &AdhocSignOptions<'_>, existing: Option<&[u8]>) -> SignatureContent {
    let identifier = match options.identifier {
        Identifier::Custom(identifier) => identifier.to_owned(),
        Identifier::Preserve { fallback } => existing
            .and_then(blob::identifier_from_superblob)
            .unwrap_or_else(|| fallback.to_owned()),
    };
    let entitlements = match &options.entitlements {
        Entitlements::None => None,
        Entitlements::Custom(entitlements) => Some(entitlements.to_vec()),
        Entitlements::Preserve => existing.and_then(blob::entitlements_from_superblob),
    };
    SignatureContent {
        identifier,
        entitlements,
        hardened_runtime: options.hardened_runtime,
        linker_signed: options.linker_signed,
    }
}

/// The layout of a new signature and what the input must hold for it.
struct Prepared {
    layout: Layout,
    /// The input must be at least this long: up to the existing signature,
    /// or to the end of `__LINKEDIT` for unsigned binaries.
    min_input: u64,
}

/// Updates the load commands in `prefix` for a new signature with `content`,
/// and returns its layout.
///
/// `prefix` is the start of the binary and is at least
/// [`LoadInfo::required_prefix_len`] bytes long. A signed binary gets its
/// new signature where the old one starts; an unsigned binary gets a new
/// `LC_CODE_SIGNATURE` command and a signature after `__LINKEDIT`. With
/// `allocated_size`, the signature region gets that size instead of the
/// computed one.
fn prepare(
    prefix: &mut [u8],
    info: &LoadInfo,
    content: &SignatureContent,
    allocated_size: Option<usize>,
) -> Result<Prepared, SignError> {
    let endian = info.endian;
    let linkedit = info.linkedit.ok_or(SignError::MissingLinkedit)?;

    let (command_offset, code_limit, min_input) = match info.code_signature {
        Some(code_signature) => {
            let offset = u64::from(code_signature.data_offset);
            (code_signature.command_offset, offset, offset)
        }
        None => {
            let linkedit_end = linkedit
                .file_offset
                .checked_add(linkedit.file_size)
                .ok_or(MalformedError::LinkeditOverflow)?;
            // Aligned to 16 bytes, as `codesign_allocate` does.
            let code_limit = linkedit_end.next_multiple_of(16);
            let data_offset = u32::try_from(code_limit)
                .map_err(|_| TooLargeError::SignatureOffset { offset: code_limit })?;
            let command_offset = macho::insert_code_signature_command(prefix, info, data_offset)?;
            (command_offset, code_limit, linkedit_end)
        }
    };

    if code_limit < info.required_prefix_len() as u64 {
        return Err(MalformedError::SignatureOverlapsLoadCommands.into());
    }

    let mut layout = Layout::compute(info, code_limit, content)?;
    if let Some(allocated_size) = allocated_size {
        layout = layout.with_allocated_size(allocated_size)?;
    }

    // Both fit in a u32: `Layout::compute` checks the code limit and the
    // computed allocation, and a reused allocation was read from a u32.
    macho::write_u32(prefix, command_offset + 8, code_limit as u32, endian)?;
    macho::write_u32(
        prefix,
        command_offset + 12,
        layout.allocated_size as u32,
        endian,
    )?;

    // The kernel requires __LINKEDIT to end with the file.
    let (file_size, vm_size) = layout.linkedit_sizes(linkedit.file_offset)?;
    if info.is_64bit {
        macho::write_u64(prefix, linkedit.command_offset + 32, vm_size, endian)?;
        macho::write_u64(prefix, linkedit.command_offset + 48, file_size, endian)?;
    } else {
        let vm_size = u32::try_from(vm_size).map_err(|_| TooLargeError::Linkedit)?;
        let file_size = u32::try_from(file_size).map_err(|_| TooLargeError::Linkedit)?;
        macho::write_u32(prefix, linkedit.command_offset + 24, vm_size, endian)?;
        macho::write_u32(prefix, linkedit.command_offset + 36, file_size, endian)?;
    }

    Ok(Prepared { layout, min_input })
}

/// The state of a [`StreamingSigner`] once it has written the load
/// commands.
struct Streaming {
    layout: Layout,
    min_input: u64,
    /// The hash of the current page so far.
    hasher: Sha256,
    page_hashes: Vec<u8>,
    /// The number of input bytes hashed and written.
    position: u64,
}

impl Streaming {
    fn new(prepared: Prepared) -> Self {
        let capacity = prepared.layout.code_slot_count * HASH_SIZE;
        Streaming {
            layout: prepared.layout,
            min_input: prepared.min_input,
            hasher: Sha256::new(),
            page_hashes: Vec::with_capacity(capacity),
            position: 0,
        }
    }

    /// Hashes `chunk` and writes it to `inner`. Bytes from the code limit
    /// on, which belong to the old signature, are dropped.
    fn feed(&mut self, inner: &mut impl Write, mut chunk: &[u8]) -> io::Result<()> {
        let limit = self.layout.code_limit;
        let page_size = CS_PAGE_SIZE as u64;
        while !chunk.is_empty() && self.position < limit {
            let page_end = (self.position - self.position % page_size + page_size).min(limit);
            let length = usize::try_from(page_end - self.position)
                .unwrap_or(usize::MAX)
                .min(chunk.len());
            let (page_part, rest) = chunk.split_at(length);
            self.hasher.update(page_part);
            inner.write_all(page_part)?;
            self.position += length as u64;
            if self.position == page_end {
                self.page_hashes
                    .extend_from_slice(&self.hasher.finalize_reset());
            }
            chunk = rest;
        }
        Ok(())
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "a signer has one state, which is not worth a heap allocation"
)]
enum State {
    /// Collecting the header and load commands.
    Buffering(Vec<u8>),
    /// Writing and hashing pages.
    Streaming(Streaming),
}

/// Signs a thin Mach-O binary while it is written through it.
///
/// The signer writes everything it is given to the inner writer, with the
/// load commands updated for the new signature, and hashes each 4 KiB page
/// on the way. [`finish`](Self::finish) then writes the signature. An
/// existing signature at the end of the input is dropped.
///
/// This lets a caller patch and sign a binary in one pass over it, instead
/// of writing it and then rewriting it to sign it.
///
/// The signer fails with [`SignError::FatBinaryNotStreamable`] for fat
/// binaries; sign those with [`adhoc_sign`]. It cannot read the existing
/// signature, so [`StreamingSigner::new`] rejects [`Identifier::Preserve`]
/// and [`Entitlements::Preserve`]; read them first with
/// [`extract_identifier`](crate::extract_identifier) and
/// [`extract_entitlements`](crate::extract_entitlements).
///
/// # Example
///
/// ```no_run
/// use std::io::Write;
/// use arwen_codesign::{AdhocSignOptions, StreamingSigner};
///
/// let input = std::fs::File::open("libfoo.dylib")?;
/// let output = std::fs::File::create("signed/libfoo.dylib")?;
///
/// let options = AdhocSignOptions::new("libfoo.dylib");
/// let mut signer = StreamingSigner::new(std::io::BufWriter::new(output), &options)?;
/// std::io::copy(&mut std::io::BufReader::new(input), &mut signer)?;
/// signer.finish()?.flush()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct StreamingSigner<W: Write> {
    inner: W,
    content: SignatureContent,
    state: State,
}

impl<W: Write> StreamingSigner<W> {
    /// Creates a signer that writes the signed binary to `inner`.
    ///
    /// Fails with [`SignError::CannotPreserveWhenStreaming`] when `options`
    /// preserve the identifier or entitlements.
    pub fn new(inner: W, options: &AdhocSignOptions<'_>) -> Result<Self, SignError> {
        let preserves_identifier = match options.identifier {
            Identifier::Custom(_) => false,
            Identifier::Preserve { .. } => true,
        };
        let preserves_entitlements = match options.entitlements {
            Entitlements::None | Entitlements::Custom(_) => false,
            Entitlements::Preserve => true,
        };
        if preserves_identifier || preserves_entitlements {
            return Err(SignError::CannotPreserveWhenStreaming);
        }
        Ok(StreamingSigner {
            inner,
            content: signature_content(options, None),
            state: State::Buffering(Vec::new()),
        })
    }

    fn process(&mut self, data: &[u8]) -> Result<(), SignError> {
        match &mut self.state {
            State::Buffering(buffer) => {
                buffer.extend_from_slice(data);
                self.try_start()
            }
            State::Streaming(streaming) => Ok(streaming.feed(&mut self.inner, data)?),
        }
    }

    /// Starts streaming once the buffer holds the load commands.
    fn try_start(&mut self) -> Result<(), SignError> {
        let State::Buffering(buffer) = &mut self.state else {
            return Ok(());
        };
        let Some(info) = parse_buffered_load_info(buffer)? else {
            return Ok(());
        };
        let mut prefix = mem::take(buffer);
        let rest = prefix.split_off(info.required_prefix_len());
        let prepared = prepare(&mut prefix, &info, &self.content, None)?;
        let mut streaming = Streaming::new(prepared);
        streaming.feed(&mut self.inner, &prefix)?;
        streaming.feed(&mut self.inner, &rest)?;
        self.state = State::Streaming(streaming);
        Ok(())
    }

    /// Writes the signature and returns the inner writer, without flushing
    /// it.
    ///
    /// Fails with [`SignError::TruncatedInput`] when the input ended before
    /// the existing signature, or before the end of `__LINKEDIT` of an
    /// unsigned binary.
    pub fn finish(self) -> Result<W, SignError> {
        let mut inner = self.inner;
        let mut streaming = match self.state {
            State::Buffering(buffer) => return Err(incomplete_header_error(&buffer)),
            State::Streaming(streaming) => streaming,
        };
        if streaming.position < streaming.min_input {
            return Err(SignError::TruncatedInput {
                expected: streaming.min_input,
                got: streaming.position,
            });
        }

        // An unsigned binary is padded with zeros to its 16-byte aligned
        // signature offset.
        let zeros = [0u8; 16];
        while streaming.position < streaming.layout.code_limit {
            let length = (streaming.layout.code_limit - streaming.position).min(16) as usize;
            streaming.feed(&mut inner, &zeros[..length])?;
        }

        inner.write_all(&streaming.layout.build_blob(&streaming.page_hashes))?;
        Ok(inner)
    }

    /// Returns the inner writer without writing the signature. What has been
    /// written is not a valid binary.
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for StreamingSigner<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.process(data).map_err(SignError::into_io_error)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Parses the load commands of a thin binary once `buffer`, the start of
/// the binary, holds everything [`prepare`] patches. Returns `None` while it
/// does not.
fn parse_buffered_load_info(buffer: &[u8]) -> Result<Option<LoadInfo>, SignError> {
    if buffer.len() < 4 {
        return Ok(None);
    }
    let kind = macho::macho_kind(buffer).ok_or(SignError::NotMachO)?;
    match kind {
        MachOKind::Fat => return Err(SignError::FatBinaryNotStreamable),
        MachOKind::Fat64 => return Err(SignError::Fat64Unsupported),
        MachOKind::Thin32 { .. } | MachOKind::Thin64 { .. } => {}
    }
    if buffer.len() < kind.header_size() {
        return Ok(None);
    }
    let (_, commands_size) = macho::parse_header(buffer)?;
    if buffer.len() < kind.header_size() + commands_size {
        return Ok(None);
    }
    let info = macho::parse_load_info(buffer)?;
    if buffer.len() < info.required_prefix_len() {
        return Ok(None);
    }
    Ok(Some(info))
}

/// The error for an input that ended in `buffer`, before its load commands
/// were complete.
fn incomplete_header_error(buffer: &[u8]) -> SignError {
    if macho::macho_kind(buffer).is_none() {
        return SignError::NotMachO;
    }
    let expected = match macho::parse_header(buffer) {
        Ok((kind, commands_size)) => (kind.header_size() + commands_size) as u64,
        Err(_) => 32,
    };
    SignError::TruncatedInput {
        expected,
        got: buffer.len() as u64,
    }
}

/// Returns the SHA-256 digests of the 4 KiB pages of `data`, concatenated.
/// With the `parallel` feature, the pages are hashed on the rayon thread
/// pool.
fn hash_pages(data: &[u8]) -> Vec<u8> {
    let page_count = data.len().div_ceil(CS_PAGE_SIZE);

    #[cfg(feature = "parallel")]
    {
        use rayon::prelude::*;
        let mut hashes = vec![0u8; page_count * HASH_SIZE];
        data.par_chunks(CS_PAGE_SIZE)
            .zip(hashes.par_chunks_mut(HASH_SIZE))
            .for_each(|(page, hash)| hash.copy_from_slice(&Sha256::digest(page)));
        hashes
    }

    #[cfg(not(feature = "parallel"))]
    {
        let mut hashes = Vec::with_capacity(page_count * HASH_SIZE);
        for page in data.chunks(CS_PAGE_SIZE) {
            hashes.extend_from_slice(&Sha256::digest(page));
        }
        hashes
    }
}

/// Signs a thin binary in memory.
fn sign_thin(mut data: Vec<u8>, options: &AdhocSignOptions<'_>) -> Result<Vec<u8>, SignError> {
    let content = signature_content(options, blob::signature_of(&data));
    let info = macho::parse_load_info(&data)?;
    let prefix = data
        .get_mut(..info.required_prefix_len())
        .ok_or(MalformedError::LoadCommandsPastEnd)?;
    let Prepared { layout, min_input } = prepare(prefix, &info, &content, None)?;
    if (data.len() as u64) < min_input {
        return Err(SignError::TruncatedInput {
            expected: min_input,
            got: data.len() as u64,
        });
    }

    let code_limit =
        usize::try_from(layout.code_limit).map_err(|_| TooLargeError::SignatureOffset {
            offset: layout.code_limit,
        })?;
    // Drop the old signature, or pad an unsigned binary to its aligned
    // signature offset.
    data.resize(code_limit, 0);
    let page_hashes = hash_pages(&data);
    data.extend_from_slice(&layout.build_blob(&page_hashes));
    Ok(data)
}

/// An entry of the header of a fat binary (`fat_arch`).
#[derive(Debug, Clone, Copy)]
struct FatArch {
    cpu_type: u32,
    cpu_subtype: u32,
    offset: u32,
    size: u32,
    /// The alignment of the slice, as a power of two.
    alignment: u32,
}

/// Signs each slice of a fat binary, and lays the slices out again with
/// their alignments, because signing changes their sizes.
fn sign_fat(data: &[u8], options: &AdhocSignOptions<'_>) -> Result<Vec<u8>, SignError> {
    let count = macho::read_u32(data, 4, Endian::Big, "fat arch count")? as usize;
    if count == 0 || count > MAX_FAT_ARCHES {
        return Err(MalformedError::FatArchCount { count }.into());
    }

    let mut arches = Vec::with_capacity(count);
    let mut signed = Vec::with_capacity(count);
    for index in 0..count {
        let entry = 8 + index * 20;
        let read = |offset: usize, field: &'static str| {
            macho::read_u32(data, entry + offset, Endian::Big, field)
        };
        let arch = FatArch {
            cpu_type: read(0, "fat cputype")?,
            cpu_subtype: read(4, "fat cpusubtype")?,
            offset: read(8, "fat slice offset")?,
            size: read(12, "fat slice size")?,
            alignment: read(16, "fat slice alignment")?,
        };
        if arch.alignment > 30 {
            return Err(MalformedError::FatSliceAlignment {
                index,
                alignment: arch.alignment,
            }
            .into());
        }
        let start = arch.offset as usize;
        let slice = start
            .checked_add(arch.size as usize)
            .and_then(|end| data.get(start..end))
            .ok_or(MalformedError::FatSlicePastEnd { index })?;
        signed.push(sign_thin(slice.to_vec(), options)?);
        arches.push(arch);
    }

    let mut offsets = Vec::with_capacity(count);
    let mut end = (8 + count * 20) as u64;
    for (arch, slice) in arches.iter().zip(&signed) {
        let offset = end.next_multiple_of(1u64 << arch.alignment);
        end = offset + slice.len() as u64;
        if end > u64::from(u32::MAX) {
            return Err(TooLargeError::FatBinary.into());
        }
        offsets.push(offset);
    }

    // Offsets and sizes fit in a u32, because the binary ends below 4 GiB.
    let mut output = Vec::with_capacity(end as usize);
    output.extend_from_slice(&macho::FAT_MAGIC.to_be_bytes());
    output.extend_from_slice(&(count as u32).to_be_bytes());
    for ((arch, slice), offset) in arches.iter().zip(&signed).zip(&offsets) {
        for value in [
            arch.cpu_type,
            arch.cpu_subtype,
            *offset as u32,
            slice.len() as u32,
            arch.alignment,
        ] {
            output.extend_from_slice(&value.to_be_bytes());
        }
    }
    for (slice, offset) in signed.iter().zip(&offsets) {
        output.resize(*offset as usize, 0);
        output.extend_from_slice(slice);
    }
    Ok(output)
}

/// Ad-hoc signs a Mach-O binary in memory and returns the signed binary.
///
/// Signs every slice of a fat binary.
///
/// # Example
///
/// ```no_run
/// use arwen_codesign::{adhoc_sign, AdhocSignOptions, Entitlements};
///
/// let data = std::fs::read("libfoo.dylib")?;
/// let options = AdhocSignOptions::new("libfoo.dylib")
///     .with_entitlements(Entitlements::Preserve);
/// let signed = adhoc_sign(data, &options)?;
/// std::fs::write("libfoo.dylib", signed)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn adhoc_sign(data: Vec<u8>, options: &AdhocSignOptions<'_>) -> Result<Vec<u8>, SignError> {
    match macho::macho_kind(&data).ok_or(SignError::NotMachO)? {
        MachOKind::Fat => sign_fat(&data, options),
        MachOKind::Fat64 => Err(SignError::Fat64Unsupported),
        MachOKind::Thin32 { .. } | MachOKind::Thin64 { .. } => sign_thin(data, options),
    }
}

/// Reads into `buffer` until it is full or the input ends, and returns the
/// number of bytes read.
fn read_up_to(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut read = 0;
    while read < buffer.len() {
        match reader.read(&mut buffer[read..])? {
            0 => break,
            count => read += count,
        }
    }
    Ok(read)
}

/// Reads the header and load commands of the thin binary `file`, which is
/// `file_len` bytes long. Returns them with what they describe.
fn read_load_info(
    file: &mut (impl Read + Seek),
    file_len: u64,
) -> Result<(LoadInfo, Vec<u8>), SignError> {
    let mut header = [0u8; 32];
    file.seek(SeekFrom::Start(0))?;
    let read = read_up_to(file, &mut header)?;
    let (kind, commands_size) = macho::parse_header(&header[..read])?;
    let prefix_len = kind.header_size() + commands_size;
    if prefix_len as u64 > file_len {
        return Err(SignError::TruncatedInput {
            expected: prefix_len as u64,
            got: file_len,
        });
    }
    let mut prefix = vec![0u8; prefix_len];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut prefix)?;
    let info = macho::parse_load_info(&prefix)?;
    Ok((info, prefix))
}

/// Reads the signature region that `code_signature` describes.
fn read_signature(
    file: &mut (impl Read + Seek),
    code_signature: CodeSignatureCommand,
) -> Result<Vec<u8>, SignError> {
    if code_signature.data_size > MAX_EXISTING_SIGNATURE_SIZE {
        return Err(MalformedError::ExistingSignatureTooLarge {
            size: code_signature.data_size,
        }
        .into());
    }
    let mut signature = vec![0u8; code_signature.data_size as usize];
    file.seek(SeekFrom::Start(u64::from(code_signature.data_offset)))?;
    file.read_exact(&mut signature)?;
    Ok(signature)
}

/// Ad-hoc signs the Mach-O binary at `path` and replaces it atomically.
///
/// Writes the signed binary to a temporary file next to `path`, gives it the
/// permissions of the original and renames it over `path`, so a crash never
/// leaves a partly signed binary. Thin binaries stream through a
/// [`StreamingSigner`]; fat binaries are signed in memory.
///
/// The new file shares no blocks with files `path` was cloned from; to keep
/// them shared, use [`adhoc_sign_in_place`].
///
/// # Example
///
/// ```no_run
/// use arwen_codesign::{adhoc_sign_file, AdhocSignOptions, Entitlements};
///
/// let options = AdhocSignOptions::new("libfoo.dylib")
///     .with_entitlements(Entitlements::Preserve);
/// adhoc_sign_file(std::path::Path::new("libfoo.dylib"), &options)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn adhoc_sign_file(path: &Path, options: &AdhocSignOptions<'_>) -> Result<(), SignError> {
    let mut file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;

    let mut magic = [0u8; 4];
    let read = read_up_to(&mut file, &mut magic)?;
    let kind = macho::macho_kind(&magic[..read]).ok_or(SignError::NotMachO)?;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;

    match kind {
        MachOKind::Fat64 => return Err(SignError::Fat64Unsupported),
        MachOKind::Fat => {
            let mut data = Vec::with_capacity(metadata.len() as usize);
            file.seek(SeekFrom::Start(0))?;
            file.read_to_end(&mut data)?;
            temporary
                .as_file_mut()
                .write_all(&adhoc_sign(data, options)?)?;
        }
        MachOKind::Thin32 { .. } | MachOKind::Thin64 { .. } => {
            // The streaming signer cannot read the existing signature, so
            // read what is preserved first.
            let preserves = match (options.identifier, &options.entitlements) {
                (Identifier::Preserve { .. }, _) | (_, Entitlements::Preserve) => true,
                (Identifier::Custom(_), Entitlements::None | Entitlements::Custom(_)) => false,
            };
            let existing = if preserves {
                let (info, _) = read_load_info(&mut file, metadata.len())?;
                info.code_signature
                    .map(|code_signature| read_signature(&mut file, code_signature))
                    .transpose()?
            } else {
                None
            };
            let content = signature_content(options, existing.as_deref());
            let resolved = AdhocSignOptions {
                identifier: Identifier::Custom(&content.identifier),
                hardened_runtime: content.hardened_runtime,
                linker_signed: content.linker_signed,
                entitlements: match &content.entitlements {
                    Some(entitlements) => Entitlements::Custom(entitlements),
                    None => Entitlements::None,
                },
            };

            file.seek(SeekFrom::Start(0))?;
            let writer = io::BufWriter::with_capacity(FILE_BUFFER_SIZE, temporary.as_file_mut());
            let mut signer = StreamingSigner::new(writer, &resolved)?;
            let mut reader = io::BufReader::with_capacity(FILE_BUFFER_SIZE, &mut file);
            io::copy(&mut reader, &mut signer)?;
            signer.finish()?.flush()?;
        }
    }

    // `NamedTempFile` creates the file with mode 0600, which would drop the
    // executable bit.
    temporary
        .as_file()
        .set_permissions(metadata.permissions())?;
    temporary
        .persist(path)
        .map_err(|error| SignError::Io(error.error))?;
    Ok(())
}

/// Ad-hoc signs an already signed thin Mach-O binary in place, writing only
/// the 4 KiB blocks whose contents change.
///
/// The new signature takes the region of the old one, so the file keeps its
/// length and layout. The function hashes every page, then compares the
/// load commands and the new signature with what `file` holds, and writes
/// only the blocks that differ. When `file` is a reflink (copy-on-write
/// clone), the blocks it does not write stay shared with the original.
/// Re-signing after patching a few bytes usually writes one block of page
/// hashes.
///
/// `file` is anything readable, writable and seekable, such as a
/// [`File`](std::fs::File), or a [`Cursor`](std::io::Cursor) over a buffer or
/// a writable memory map. It is read in large chunks, so it needs no
/// `BufReader`, and the writes go to separate places, so a `BufWriter`
/// gains nothing.
///
/// Nothing is written until the new signature is complete. When the layout
/// would have to change, `file` is left as it is and the function fails
/// with:
///
/// * [`SignError::InPlaceUnsupported`] for fat binaries, unsigned binaries
///   and signatures that do not end the file;
/// * [`SignError::SignatureDoesNotFit`] when the new signature is larger
///   than the old region, such as for a longer identifier, new entitlements,
///   or a linker signature, which has no spare room. A signature made by
///   `codesign --sign -` or this crate always fits when the identifier and
///   entitlements are preserved.
///
/// Sign such binaries with [`adhoc_sign_file`] or [`adhoc_sign`].
///
/// # Example
///
/// ```no_run
/// use arwen_codesign::{adhoc_sign_in_place, AdhocSignOptions, Entitlements, Identifier};
///
/// let mut file = std::fs::OpenOptions::new()
///     .read(true)
///     .write(true)
///     .open("libfoo.dylib")?;
/// let options = AdhocSignOptions::new(Identifier::Preserve { fallback: "libfoo.dylib" })
///     .with_entitlements(Entitlements::Preserve);
/// adhoc_sign_in_place(&mut file, &options)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn adhoc_sign_in_place<F: Read + Write + Seek>(
    file: &mut F,
    options: &AdhocSignOptions<'_>,
) -> Result<(), SignError> {
    let file_len = file.seek(SeekFrom::End(0))?;
    file.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 4];
    let read = read_up_to(file, &mut magic)?;
    match macho::macho_kind(&magic[..read]).ok_or(SignError::NotMachO)? {
        MachOKind::Fat => return Err(InPlaceError::FatBinary.into()),
        MachOKind::Fat64 => return Err(SignError::Fat64Unsupported),
        MachOKind::Thin32 { .. } | MachOKind::Thin64 { .. } => {}
    }

    let (info, old_prefix) = read_load_info(file, file_len)?;
    let code_signature = info.code_signature.ok_or(InPlaceError::Unsigned)?;
    if u64::from(code_signature.data_offset) + u64::from(code_signature.data_size) != file_len {
        return Err(InPlaceError::SignatureNotAtEnd.into());
    }
    let old_signature = read_signature(file, code_signature)?;

    let content = signature_content(options, Some(&old_signature));
    let mut prefix = old_prefix.clone();
    let Prepared { layout, .. } = prepare(&mut prefix, &info, &content, Some(old_signature.len()))?;
    let page_hashes = hash_file_pages(file, &prefix, layout.code_limit)?;
    let signature = layout.build_blob(&page_hashes);

    write_changed_blocks(file, 0, &old_prefix, &prefix)?;
    write_changed_blocks(file, layout.code_limit, &old_signature, &signature)?;
    Ok(())
}

/// Hashes the pages of `file` before `code_limit`, as they will be once its
/// start is replaced by `prefix`.
fn hash_file_pages(
    file: &mut (impl Read + Seek),
    prefix: &[u8],
    code_limit: u64,
) -> io::Result<Vec<u8>> {
    let mut page_hashes = Vec::new();
    let mut buffer = vec![0u8; FILE_BUFFER_SIZE];
    let mut position = 0u64;
    file.seek(SeekFrom::Start(0))?;
    while position < code_limit {
        let length = usize::try_from(code_limit - position)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        let chunk = &mut buffer[..length];
        file.read_exact(chunk)?;
        if let Some(replacement) = usize::try_from(position)
            .ok()
            .and_then(|start| prefix.get(start..))
        {
            let replaced = replacement.len().min(length);
            chunk[..replaced].copy_from_slice(&replacement[..replaced]);
        }
        page_hashes.extend_from_slice(&hash_pages(chunk));
        position += length as u64;
    }
    Ok(page_hashes)
}

/// Writes `new` at `offset` in `file`, skipping each [`IN_PLACE_BLOCK_SIZE`]
/// block that is equal in `old`, what `file` holds there now.
fn write_changed_blocks(
    file: &mut (impl Write + Seek),
    offset: u64,
    old: &[u8],
    new: &[u8],
) -> io::Result<()> {
    let mut start = 0;
    while start < new.len() {
        let offset_in_block = (offset + start as u64) % IN_PLACE_BLOCK_SIZE;
        let end = new
            .len()
            .min(start + (IN_PLACE_BLOCK_SIZE - offset_in_block) as usize);
        let block = &new[start..end];
        if old.get(start..end) != Some(block) {
            file.seek(SeekFrom::Start(offset + start as u64))?;
            file.write_all(block)?;
        }
        start = end;
    }
    Ok(())
}
