# arwen-codesign

Fast, pure-Rust ad-hoc code signing for Mach-O binaries — the equivalent of
`codesign --force --sign -` — usable from any host platform.

This crate was originally part of [goblin-ext](https://github.com/wolfv/goblin-ext) and has been migrated into the arwen workspace.

## Features

- Ad-hoc signing of thin **and fat (universal)** Mach-O binaries
- **Streaming signer** (`StreamingSigner`): sign a binary in a single pass
  while it is being written — ideal for installer pipelines that transform
  and re-sign thousands of binaries (~1.3 GB/s single-threaded, hundreds of
  times faster than spawning `/usr/bin/codesign`)
- **Signature verification** (`verify`): re-check every page hash and
  structural invariant on any host platform, no macOS required
- **In-place re-signing** (`adhoc_sign_in_place`): replace an existing
  signature through any `Read + Write + Seek`, writing only the 4 KiB blocks
  whose contents change, so a reflinked (copy-on-write) file keeps sharing
  every other block with its source
- Identifier and entitlements preservation
  (`--preserve-metadata=identifier,entitlements`) or custom values
- Hardened runtime (`CS_RUNTIME`) and linker-signed (`CS_LINKER_SIGNED`) flags
- Signing unsigned binaries (inserts `LC_CODE_SIGNATURE` into header padding)
- Atomic in-place file signing that preserves file permissions
- Both 32-bit and 64-bit binaries; bounds-checked parsing that never panics
  on malformed input
- Optional `parallel` feature (rayon page hashing) and `asm` feature
  (assembly SHA-256)

## Usage

### Basic Ad-hoc Signing

```rust,ignore
use arwen_codesign::{adhoc_sign, AdhocSignOptions};

let signed = adhoc_sign(data, &AdhocSignOptions::new("com.example.myapp"))?;
```

### With Hardened Runtime and Preserved Entitlements

```rust,ignore
use arwen_codesign::{adhoc_sign, AdhocSignOptions, Entitlements};

let options = AdhocSignOptions::new("com.example.myapp")
    .with_hardened_runtime()
    .with_entitlements(Entitlements::Preserve);
let signed = adhoc_sign(data, &options)?;
```

### File-based API (streaming, atomic replace)

```rust,ignore
use arwen_codesign::{adhoc_sign_file, AdhocSignOptions, Entitlements};
use std::path::Path;

let options = AdhocSignOptions::new("com.example.myapp")
    .with_entitlements(Entitlements::Preserve);
adhoc_sign_file(Path::new("/path/to/binary"), &options)?;
```

### In-place re-signing (only changed blocks are written)

```rust,ignore
use arwen_codesign::{adhoc_sign_in_place, AdhocSignOptions, Entitlements, Identifier};

// Equivalent to
// `codesign --force --sign - --preserve-metadata=identifier,entitlements`.
let options = AdhocSignOptions::new(Identifier::Preserve { fallback: "my_binary" })
    .with_entitlements(Entitlements::Preserve);
let mut file = std::fs::OpenOptions::new().read(true).write(true).open("my_binary")?;
match adhoc_sign_in_place(&mut file, &options) {
    Ok(()) => {}
    // Unsigned or fat binaries, or a signature that outgrew its allocation,
    // need the file layout to change.
    Err(SignError::InPlaceUnsupported(_) | SignError::SignatureDoesNotFit { .. }) => {
        adhoc_sign_file(Path::new("my_binary"), &options)?
    }
    Err(err) => return Err(err.into()),
}
```

### Single-pass transform + sign pipelines

```rust,ignore
use std::io::Write;
use arwen_codesign::{AdhocSignOptions, StreamingSigner};

let output = std::fs::File::create("signed_binary")?;
let mut signer = StreamingSigner::new(std::io::BufWriter::new(output),
                                      &AdhocSignOptions::new("my_binary"))?;
// Write the (possibly transformed) binary through the signer...
signer.write_all(&patched_bytes)?;
// ...and finish to append the signature.
signer.finish()?.flush()?;
```

### Verification

```rust,ignore
let infos = arwen_codesign::verify(&signed_bytes)?;
assert_eq!(infos[0].identifier, "com.example.myapp");
```

## Testing

Rust integration tests live in `tests/codesign.rs` and validate the verifier
against binaries signed by Apple's real `codesign` tool, then validate all
signing paths (in-memory, streaming, file-based) against the verifier — on
any host platform.

Python tests are available in the workspace `tests/python_integration/codesign/`:

- `test_codesign.py` - Comprehensive tests comparing against Apple's codesign tool

Test assets are located in `tests/data/macho/codesign/` and include various signed/unsigned Mach-O binaries:
- `test_exe_adhoc` - Ad-hoc signed executable
- `test_exe_fat` - Universal/fat binary
- `test_exe_hardened` - Executable with hardened runtime
- `test_exe_linker_signed` - Linker-signed executable
- `test_exe_unsigned` - Unsigned executable
- `conda-repackaged/*` - Real-world binaries re-signed by codesign after prefix patching

## License

MIT
