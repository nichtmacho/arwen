//! Tests of signing and verification.
//!
//! The fixtures in `tests/data/macho/codesign` include binaries that Apple's
//! `codesign` signed (`test_exe_adhoc`, `test_exe_hardened` and the
//! `conda-repackaged` binaries) and one the linker signed. [`verify`] is
//! checked against those, and the signers are checked with [`verify`] and
//! against `codesign`'s bytes.

use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use arwen_codesign::constants::{CS_ADHOC, CS_LINKER_SIGNED, CS_RUNTIME};
use arwen_codesign::{
    adhoc_sign, adhoc_sign_file, adhoc_sign_in_place, extract_entitlements, extract_identifier,
    is_linker_signed, verify, AdhocSignOptions, Entitlements, Identifier, InPlaceError, SignError,
    StreamingSigner, VerificationError,
};
use rstest::rstest;

fn data_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/data/macho/codesign")
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(data_dir().join(name)).unwrap()
}

const TEST_ENTITLEMENTS: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
"#;

/// Signs `data` with a [`StreamingSigner`], writing `chunk_size` bytes at a
/// time.
fn streaming_sign(data: &[u8], options: &AdhocSignOptions<'_>, chunk_size: usize) -> Vec<u8> {
    let mut signer = StreamingSigner::new(Vec::new(), options).unwrap();
    for chunk in data.chunks(chunk_size) {
        signer.write_all(chunk).unwrap();
    }
    signer.finish().unwrap()
}

// ---------------------------------------------------------------------------
// Verification of binaries that `codesign` and the linker signed. The other
// tests rely on `verify` accepting exactly these.
// ---------------------------------------------------------------------------

#[rstest]
#[case::codesign_adhoc("test_exe_adhoc", "com.test.exe", CS_ADHOC)]
#[case::codesign_hardened("test_exe_hardened", "com.test.exe", CS_ADHOC | CS_RUNTIME)]
#[case::linker_signed(
    "test_exe_linker_signed",
    "test_exe_linker_signed",
    CS_ADHOC | CS_LINKER_SIGNED
)]
#[case::conda_bzip2("conda-repackaged/bzip2", "bzip2", CS_ADHOC)]
#[case::conda_openssl("conda-repackaged/openssl", "openssl", CS_ADHOC)]
#[case::conda_zstd("conda-repackaged/zstd", "zstd", CS_ADHOC)]
#[case::conda_ruby("conda-repackaged/ruby", "ruby", CS_ADHOC)]
#[case::conda_xmllint("conda-repackaged/xmllint", "xmllint", CS_ADHOC)]
#[case::conda_patchelf("conda-repackaged/patchelf", "patchelf", CS_ADHOC)]
#[case::conda_maturin("conda-repackaged/maturin", "maturin", CS_ADHOC)]
#[case::conda_python("conda-repackaged/python3.13", "python3", CS_ADHOC)]
fn verify_accepts_apple_signed_fixtures(
    #[case] name: &str,
    #[case] identifier: &str,
    #[case] flags: u32,
) {
    let data = fixture(name);
    let infos = verify(&data).unwrap();
    assert_eq!(infos.len(), 1);
    // `codesign` sometimes derives a hash-suffixed identifier from the file
    // name (e.g. "patchelf-55554944..."), so only compare the prefix.
    assert!(
        infos[0].identifier == identifier
            || infos[0].identifier.starts_with(&format!("{identifier}-")),
        "unexpected identifier {:?}",
        infos[0].identifier
    );
    assert_eq!(infos[0].flags, flags);
}

#[test]
fn verify_rejects_tampered_binary() {
    let mut data = fixture("test_exe_adhoc");
    // Flip a byte in the middle of the code (well before the signature).
    data[0x2000] ^= 0xff;
    let err = verify(&data).unwrap_err();
    assert!(
        matches!(
            err,
            SignError::VerificationFailed(VerificationError::CodePageMismatch { page: 2 })
        ),
        "{err}"
    );
}

#[test]
fn verify_rejects_unsigned_binary() {
    assert!(verify(&fixture("test_exe_unsigned")).is_err());
}

/// Signing a binary that `codesign --sign -` signed, with the same
/// identifier, gives back exactly the same file. Unlike checks with
/// [`verify`], this cannot pass when the signer and verifier share a
/// mistake. `xmllint` and `patchelf` are left out: `codesign` reserved more
/// room for their signatures than `--sign -` does.
#[rstest]
#[case::bzip2("conda-repackaged/bzip2")]
#[case::openssl("conda-repackaged/openssl")]
#[case::zstd("conda-repackaged/zstd")]
#[case::ruby("conda-repackaged/ruby")]
fn resigning_reproduces_codesign_output_byte_for_byte(#[case] name: &str) {
    let original = fixture(name);
    // Use the identifier codesign embedded, so the only variable left is our
    // signature generation.
    let identifier = verify(&original).unwrap()[0].identifier.clone();

    let resigned = adhoc_sign(original.clone(), &AdhocSignOptions::new(&identifier)).unwrap();

    assert_eq!(
        resigned.len(),
        original.len(),
        "{name}: re-signed size differs from codesign output"
    );
    assert!(
        resigned == original,
        "{name}: re-signed bytes differ from codesign output (first diff at {:?})",
        resigned.iter().zip(&original).position(|(a, b)| a != b)
    );
}

/// The SuperBlob, without the zeros after it, is the same as `codesign`'s.
#[rstest]
#[case::bzip2("conda-repackaged/bzip2")]
#[case::openssl("conda-repackaged/openssl")]
#[case::zstd("conda-repackaged/zstd")]
#[case::ruby("conda-repackaged/ruby")]
fn signature_content_matches_codesign(#[case] name: &str) {
    let original = fixture(name);
    let identifier = verify(&original).unwrap()[0].identifier.clone();
    let resigned = adhoc_sign(original.clone(), &AdhocSignOptions::new(&identifier)).unwrap();

    let (orig_off, orig_content) = signature_content(&original);
    let (mine_off, mine_content) = signature_content(&resigned);
    // Everything before the signature (header, load commands, code) must match.
    assert_eq!(
        &original[..orig_off],
        &resigned[..mine_off],
        "{name}: code region before the signature differs"
    );
    assert_eq!(
        orig_content, mine_content,
        "{name}: signature content differs from codesign"
    );
}

/// Returns the offset and the SuperBlob, without the zeros after it, of the
/// signature of a thin little-endian 64-bit binary.
fn signature_content(data: &[u8]) -> (usize, &[u8]) {
    let le32 = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
    let be32 = |o: usize| u32::from_be_bytes(data[o..o + 4].try_into().unwrap());
    assert_eq!(le32(0), 0xfeed_facf, "expected a thin LE 64-bit Mach-O");
    let ncmds = le32(16);
    let mut offset = 32usize;
    for _ in 0..ncmds {
        let cmd = le32(offset);
        let cmdsize = le32(offset + 4) as usize;
        if cmd == 0x1d {
            // LC_CODE_SIGNATURE
            let sig_off = le32(offset + 8) as usize;
            let content_len = be32(sig_off + 4) as usize; // SuperBlob.length
            return (sig_off, &data[sig_off..sig_off + content_len]);
        }
        offset += cmdsize;
    }
    panic!("binary has no LC_CODE_SIGNATURE");
}

// ---------------------------------------------------------------------------
// In-memory signing.
// ---------------------------------------------------------------------------

#[rstest]
#[case::adhoc("test_exe_adhoc")]
#[case::hardened("test_exe_hardened")]
#[case::linker_signed("test_exe_linker_signed")]
#[case::unsigned("test_exe_unsigned")]
#[case::bzip2("conda-repackaged/bzip2")]
#[case::openssl("conda-repackaged/openssl")]
#[case::zstd("conda-repackaged/zstd")]
#[case::ruby("conda-repackaged/ruby")]
#[case::xmllint("conda-repackaged/xmllint")]
#[case::patchelf("conda-repackaged/patchelf")]
#[case::python("conda-repackaged/python3.13")]
#[case::maturin("conda-repackaged/maturin")]
fn adhoc_sign_produces_verifiable_signature(#[case] name: &str) {
    let data = fixture(name);
    let options = AdhocSignOptions::new("test.identifier");
    let signed = adhoc_sign(data, &options).unwrap();

    let infos = verify(&signed).unwrap();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].identifier, "test.identifier");
    assert_eq!(infos[0].flags, CS_ADHOC);
    assert_eq!(infos[0].special_slot_count, 2);
    assert!(!infos[0].has_entitlements);
}

#[test]
fn signing_is_idempotent() {
    let options = AdhocSignOptions::new("stable.identifier");
    let once = adhoc_sign(fixture("conda-repackaged/bzip2"), &options).unwrap();
    let twice = adhoc_sign(once.clone(), &options).unwrap();
    assert_eq!(
        once, twice,
        "re-signing with identical options must be a no-op"
    );
}

#[test]
fn signing_with_hardened_runtime_sets_flag() {
    let options = AdhocSignOptions::new("test").with_hardened_runtime();
    let signed = adhoc_sign(fixture("test_exe_adhoc"), &options).unwrap();
    assert_eq!(verify(&signed).unwrap()[0].flags, CS_ADHOC | CS_RUNTIME);
}

#[test]
fn signing_with_linker_signed_sets_flag() {
    let options = AdhocSignOptions::new("test").with_linker_signed();
    let signed = adhoc_sign(fixture("test_exe_linker_signed"), &options).unwrap();
    assert_eq!(
        verify(&signed).unwrap()[0].flags,
        CS_ADHOC | CS_LINKER_SIGNED
    );
    assert!(is_linker_signed(&signed));
}

#[test]
fn custom_entitlements_roundtrip() {
    let options = AdhocSignOptions::new("test.entitled")
        .with_entitlements(Entitlements::Custom(TEST_ENTITLEMENTS));
    let signed = adhoc_sign(fixture("test_exe_adhoc"), &options).unwrap();

    let infos = verify(&signed).unwrap();
    assert!(infos[0].has_entitlements);
    assert_eq!(infos[0].special_slot_count, 5);
    assert_eq!(
        extract_entitlements(&signed).as_deref(),
        Some(TEST_ENTITLEMENTS)
    );
}

#[test]
fn preserve_entitlements_keeps_existing_ones() {
    // First embed entitlements, then re-sign with `Preserve`.
    let entitled = adhoc_sign(
        fixture("test_exe_adhoc"),
        &AdhocSignOptions::new("first").with_entitlements(Entitlements::Custom(TEST_ENTITLEMENTS)),
    )
    .unwrap();

    let resigned = adhoc_sign(
        entitled,
        &AdhocSignOptions::new("second").with_entitlements(Entitlements::Preserve),
    )
    .unwrap();

    assert_eq!(verify(&resigned).unwrap()[0].identifier, "second");
    assert_eq!(
        extract_entitlements(&resigned).as_deref(),
        Some(TEST_ENTITLEMENTS)
    );
}

/// `Preserve` keeps identifiers that differ from the file name, such as
/// patchelf's, which ends in a hash.
#[rstest]
#[case::patchelf("conda-repackaged/patchelf")]
#[case::python("conda-repackaged/python3.13")]
#[case::fat("test_exe_fat")]
fn preserve_identifier_keeps_existing_one(#[case] name: &str) {
    let original = fixture(name);
    let identifiers: Vec<_> = verify(&original)
        .unwrap()
        .into_iter()
        .map(|info| info.identifier)
        .collect();
    let options = AdhocSignOptions::new(Identifier::Preserve {
        fallback: "fallback",
    });
    let signed = adhoc_sign(original, &options).unwrap();
    let signed_identifiers: Vec<_> = verify(&signed)
        .unwrap()
        .into_iter()
        .map(|info| info.identifier)
        .collect();
    assert_eq!(signed_identifiers, identifiers);
}

#[test]
fn preserve_identifier_on_unsigned_binary_uses_fallback() {
    let data = fixture("test_exe_unsigned");
    assert_eq!(extract_identifier(&data), None);
    let options = AdhocSignOptions::new(Identifier::Preserve {
        fallback: "fallback",
    });
    let signed = adhoc_sign(data, &options).unwrap();
    assert_eq!(extract_identifier(&signed).as_deref(), Some("fallback"));
}

#[test]
fn preserve_entitlements_on_binary_without_them_is_none() {
    let signed = adhoc_sign(
        fixture("test_exe_adhoc"),
        &AdhocSignOptions::new("test").with_entitlements(Entitlements::Preserve),
    )
    .unwrap();
    assert!(!verify(&signed).unwrap()[0].has_entitlements);
}

#[test]
fn is_linker_signed_fixture() {
    assert!(is_linker_signed(&fixture("test_exe_linker_signed")));
    assert!(!is_linker_signed(&fixture("test_exe_adhoc")));
    assert!(!is_linker_signed(&fixture("test_exe_unsigned")));
    assert!(!is_linker_signed(b"not a binary"));
}

// ---------------------------------------------------------------------------
// Fat (universal) binaries.
// ---------------------------------------------------------------------------

#[test]
fn fat_binary_is_signed_per_slice() {
    let data = fixture("test_exe_fat");
    let options = AdhocSignOptions::new("fat.test");
    let signed = adhoc_sign(data, &options).unwrap();

    let infos = verify(&signed).unwrap();
    assert!(infos.len() >= 2, "expected at least two slices");
    for info in &infos {
        assert_eq!(info.identifier, "fat.test");
        assert_eq!(info.flags, CS_ADHOC);
    }
}

#[test]
fn fat_binary_streaming_is_rejected() {
    let data = fixture("test_exe_fat");
    let mut signer = StreamingSigner::new(Vec::new(), &AdhocSignOptions::new("fat.test")).unwrap();
    let err = signer.write_all(&data).unwrap_err();
    let err = err.into_inner().unwrap().downcast::<SignError>().unwrap();
    assert!(matches!(*err, SignError::FatBinaryNotStreamable), "{err}");
}

// ---------------------------------------------------------------------------
// Streaming gives the same bytes as signing in memory, however the input is
// split.
// ---------------------------------------------------------------------------

#[rstest]
#[case::adhoc("test_exe_adhoc")]
#[case::linker_signed("test_exe_linker_signed")]
#[case::unsigned("test_exe_unsigned")]
#[case::bzip2("conda-repackaged/bzip2")]
#[case::openssl("conda-repackaged/openssl")]
#[case::python("conda-repackaged/python3.13")]
fn streaming_matches_in_memory(#[case] name: &str) {
    let data = fixture(name);
    let options = AdhocSignOptions::new("stream.test");
    let in_memory = adhoc_sign(data.clone(), &options).unwrap();
    verify(&in_memory).unwrap();

    // Sizes around page boundaries, and single bytes, which split the header.
    for chunk_size in [1usize, 7, 1000, 4095, 4096, 4097, 65536, data.len()] {
        let streamed = streaming_sign(&data, &options, chunk_size);
        assert_eq!(
            in_memory, streamed,
            "streaming output differs from in-memory output for {name} with chunk size {chunk_size}"
        );
    }
}

#[test]
fn streaming_with_custom_entitlements_matches_in_memory() {
    let data = fixture("test_exe_adhoc");
    let options = AdhocSignOptions::new("stream.entitled")
        .with_entitlements(Entitlements::Custom(TEST_ENTITLEMENTS));
    let in_memory = adhoc_sign(data.clone(), &options).unwrap();
    let streamed = streaming_sign(&data, &options, 8192);
    assert_eq!(in_memory, streamed);
    assert!(verify(&streamed).unwrap()[0].has_entitlements);
}

#[test]
fn streaming_rejects_preserve_options() {
    let preserve_entitlements =
        AdhocSignOptions::new("test").with_entitlements(Entitlements::Preserve);
    let preserve_identifier = AdhocSignOptions::new(Identifier::Preserve { fallback: "test" });
    for options in [preserve_entitlements, preserve_identifier] {
        assert!(matches!(
            StreamingSigner::new(Vec::new(), &options),
            Err(SignError::CannotPreserveWhenStreaming)
        ));
    }
}

#[test]
fn streaming_rejects_truncated_input() {
    let data = fixture("test_exe_adhoc");
    let options = AdhocSignOptions::new("test");

    // Cut off in the middle of the code pages.
    let mut signer = StreamingSigner::new(Vec::new(), &options).unwrap();
    signer.write_all(&data[..8192]).unwrap();
    assert!(matches!(
        signer.finish(),
        Err(SignError::TruncatedInput { .. })
    ));

    // Cut off in the middle of the header.
    let mut signer = StreamingSigner::new(Vec::new(), &options).unwrap();
    signer.write_all(&data[..16]).unwrap();
    assert!(matches!(
        signer.finish(),
        Err(SignError::TruncatedInput { .. })
    ));

    // Empty input.
    let signer = StreamingSigner::new(Vec::new(), &options).unwrap();
    assert!(matches!(signer.finish(), Err(SignError::NotMachO)));
}

// ---------------------------------------------------------------------------
// File-based signing.
// ---------------------------------------------------------------------------

#[rstest]
#[case::adhoc("test_exe_adhoc")]
#[case::unsigned("test_exe_unsigned")]
#[case::fat("test_exe_fat")]
#[case::python("conda-repackaged/python3.13")]
fn sign_file_matches_in_memory(#[case] name: &str) {
    let data = fixture(name);
    let options = AdhocSignOptions::new(Identifier::Preserve {
        fallback: "file.test",
    })
    .with_entitlements(Entitlements::Preserve);
    let in_memory = adhoc_sign(data.clone(), &options).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("binary");
    std::fs::write(&path, &data).unwrap();
    adhoc_sign_file(&path, &options).unwrap();

    let on_disk = std::fs::read(&path).unwrap();
    assert_eq!(in_memory, on_disk);
    verify(&on_disk).unwrap();
}

#[cfg(unix)]
#[test]
fn sign_file_preserves_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("binary");
    std::fs::write(&path, fixture("test_exe_adhoc")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();

    adhoc_sign_file(&path, &AdhocSignOptions::new("test")).unwrap();

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755, "executable bit must survive signing");
}

#[test]
fn sign_file_rejects_non_macho() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not-a-binary");
    std::fs::write(&path, b"#!/bin/sh\necho hello\n").unwrap();
    assert!(matches!(
        adhoc_sign_file(&path, &AdhocSignOptions::new("test")),
        Err(SignError::NotMachO)
    ));
    // The file must be left untouched.
    assert_eq!(std::fs::read(&path).unwrap(), b"#!/bin/sh\necho hello\n");
}

// ---------------------------------------------------------------------------
// In-place signing.
// ---------------------------------------------------------------------------

/// The options of
/// `codesign --sign - --force --preserve-metadata=identifier,entitlements`.
fn preserving_options() -> AdhocSignOptions<'static> {
    AdhocSignOptions::new(Identifier::Preserve {
        fallback: "fallback",
    })
    .with_entitlements(Entitlements::Preserve)
}

/// Returns a fixture with a byte of its code changed, as prefix replacement
/// changes binaries, so its signature is invalid.
fn patched_fixture(name: &str) -> Vec<u8> {
    let mut data = fixture(name);
    data[0x2000] ^= 0xff;
    assert!(verify(&data).is_err());
    data
}

/// An in-memory file that records the offset and length of each write.
struct RecordingFile {
    inner: Cursor<Vec<u8>>,
    writes: Vec<(u64, usize)>,
}

impl RecordingFile {
    fn new(data: Vec<u8>) -> Self {
        RecordingFile {
            inner: Cursor::new(data),
            writes: Vec::new(),
        }
    }
}

impl Read for RecordingFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for RecordingFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.writes
            .push((self.inner.position() - written as u64, written));
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for RecordingFile {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// `codesign --sign -` reserves as much room as a new signature gets, so
/// signing in place gives the same file as signing in memory.
#[rstest]
#[case::bzip2("conda-repackaged/bzip2")]
#[case::openssl("conda-repackaged/openssl")]
#[case::zstd("conda-repackaged/zstd")]
#[case::ruby("conda-repackaged/ruby")]
fn sign_in_place_matches_in_memory(#[case] name: &str) {
    let patched = patched_fixture(name);
    let in_memory = adhoc_sign(patched.clone(), &preserving_options()).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("binary");
    std::fs::write(&path, &patched).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    adhoc_sign_in_place(&mut file, &preserving_options()).unwrap();
    drop(file);

    let on_disk = std::fs::read(&path).unwrap();
    assert!(on_disk == in_memory, "{name}: in-place output differs");
    assert_eq!(
        verify(&on_disk).unwrap()[0].identifier,
        verify(&fixture(name)).unwrap()[0].identifier
    );
}

/// A signature region larger than a new signature needs is reused, with the
/// file length and identifier unchanged.
#[rstest]
#[case::xmllint("conda-repackaged/xmllint")]
#[case::patchelf("conda-repackaged/patchelf")]
#[case::python("conda-repackaged/python3.13")]
#[case::hardened("test_exe_hardened")]
fn sign_in_place_reuses_a_larger_allocation(#[case] name: &str) {
    let patched = patched_fixture(name);
    let mut file = Cursor::new(patched.clone());
    adhoc_sign_in_place(&mut file, &preserving_options()).unwrap();
    let signed = file.into_inner();

    assert_eq!(signed.len(), patched.len());
    assert_eq!(
        verify(&signed).unwrap()[0].identifier,
        verify(&fixture(name)).unwrap()[0].identifier
    );
}

/// Signing after a one-byte patch writes only the block with the changed
/// page hash, and signing a valid binary writes nothing.
#[rstest]
#[case::bzip2("conda-repackaged/bzip2")]
#[case::openssl("conda-repackaged/openssl")]
#[case::zstd("conda-repackaged/zstd")]
#[case::ruby("conda-repackaged/ruby")]
fn sign_in_place_writes_only_changed_blocks(#[case] name: &str) {
    let mut unchanged = RecordingFile::new(fixture(name));
    adhoc_sign_in_place(&mut unchanged, &preserving_options()).unwrap();
    assert_eq!(unchanged.writes, []);

    let patched = patched_fixture(name);
    let code_limit = verify(&fixture(name)).unwrap()[0].code_limit;
    let mut file = RecordingFile::new(patched.clone());
    adhoc_sign_in_place(&mut file, &preserving_options()).unwrap();

    // The 32-byte hash slot lies in one 4 KiB block, or straddles two.
    assert!(!file.writes.is_empty());
    let written: usize = file.writes.iter().map(|(_, len)| len).sum();
    assert!(written <= 2 * 4096, "{name}: wrote {written} bytes");
    for &(offset, len) in &file.writes {
        assert!(offset >= code_limit, "{name}: wrote code at {offset}");
        assert!(len <= 4096 && offset / 4096 == (offset + len as u64 - 1) / 4096);
    }
    verify(file.inner.get_ref()).unwrap();
}

/// Signs `data` in place, and returns the error after checking that nothing
/// was written.
fn sign_in_place_err(data: Vec<u8>, options: &AdhocSignOptions<'_>) -> SignError {
    let mut file = RecordingFile::new(data.clone());
    let err = adhoc_sign_in_place(&mut file, options).unwrap_err();
    assert_eq!(file.writes, []);
    assert!(file.inner.into_inner() == data);
    err
}

#[test]
fn sign_in_place_rejects_layout_changes_without_writing() {
    let options = preserving_options();
    let unsigned = sign_in_place_err(fixture("test_exe_unsigned"), &options);
    assert!(
        matches!(
            unsigned,
            SignError::InPlaceUnsupported(InPlaceError::Unsigned)
        ),
        "{unsigned}"
    );
    let fat = sign_in_place_err(fixture("test_exe_fat"), &options);
    assert!(
        matches!(fat, SignError::InPlaceUnsupported(InPlaceError::FatBinary)),
        "{fat}"
    );
    let not_macho = sign_in_place_err(b"#!/bin/sh\necho hello\n".to_vec(), &options);
    assert!(matches!(not_macho, SignError::NotMachO), "{not_macho}");
}

/// A signature larger than the existing region would have to grow the file.
#[test]
fn sign_in_place_rejects_signature_that_does_not_fit() {
    // The linker reserves no room beyond its own, smaller signature.
    let linker_signed = sign_in_place_err(fixture("test_exe_linker_signed"), &preserving_options());
    assert!(
        matches!(linker_signed, SignError::SignatureDoesNotFit { .. }),
        "{linker_signed}"
    );

    let identifier = "a".repeat(2048);
    let grown = sign_in_place_err(
        patched_fixture("conda-repackaged/bzip2"),
        &AdhocSignOptions::new(&identifier),
    );
    assert!(
        matches!(grown, SignError::SignatureDoesNotFit { .. }),
        "{grown}"
    );
}

// ---------------------------------------------------------------------------
// Robustness: malformed input must error, never panic.
// ---------------------------------------------------------------------------

#[test]
fn malformed_input_errors_instead_of_panicking() {
    let options = AdhocSignOptions::new("test");

    // Truncations of a real binary at every interesting boundary.
    let data = fixture("test_exe_adhoc");
    for len in [0, 1, 3, 4, 8, 27, 28, 31, 32, 100, 4096] {
        let truncated = data[..len].to_vec();
        assert!(
            adhoc_sign(truncated, &options).is_err(),
            "truncation to {len} bytes must error"
        );
    }

    // Garbage with a valid magic.
    let mut garbage = vec![0u8; 1024];
    garbage[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    garbage[16..20].copy_from_slice(&1000u32.to_le_bytes()); // ncmds
    garbage[20..24].copy_from_slice(&u32::MAX.to_le_bytes()); // sizeofcmds
    assert!(adhoc_sign(garbage, &options).is_err());

    // Random bytes fed to the verifier.
    assert!(verify(b"\xcf\xfa\xed\xfe garbage").is_err());
    assert!(verify(&[]).is_err());
}

#[test]
fn unsigned_binary_gains_a_signature() {
    let data = fixture("test_exe_unsigned");
    let signed = adhoc_sign(data.clone(), &AdhocSignOptions::new("fresh")).unwrap();
    assert!(signed.len() > data.len());
    let infos = verify(&signed).unwrap();
    assert_eq!(infos[0].identifier, "fresh");
}
