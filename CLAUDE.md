# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`enprot` is the Engyon Protected Text (EPT) command-line tool — a confidentiality processor for text/source files. It parses host-language comments containing `BEGIN`/`END`/`STORED`/`ENCRYPTED`/`DATA` directives (between configurable left/right separators, default `// <(` … `)>`), then performs four idempotent transformations on the named segments: **store** (sanitize to CAS), **fetch** (restore from CAS), **encrypt**, and **decrypt**. The same document can be round-tripped; transformations are keyed by WORD.

It depends on **Botan 3** (CI builds against 3.7.0; Homebrew ships 3.12.0) as the underlying crypto provider via the `botan` crate (`botan3` + `pkg-config` features). The `aes-256-gcm-siv` cipher is provided by the RustCrypto `aes-gcm-siv` crate because Botan does not implement RFC 8452. AES-256-SIV is the default AEAD; SHA-3 / Argon2 / Scrypt / PBKDF2 are used for hashing and KDF. Deterministic AEAD variants (`aes-256-gcm-det`, `aes-256-gcm-siv-det`) derive the nonce from plaintext via HKDF + HMAC so identical plaintexts produce identical ciphertexts (CAS dedup).

It also depends on **librnp** (the OpenPGP C library from Ribose) via `rnp-rs` for OpenPGP signature support. Install via `brew install rnp` (macOS), `apt install librnp-dev` (Debian/Ubuntu), or build from source. `ci/install.sh` handles Linux + macOS; `ci/install.ps1` builds Botan + json-c + librnp (and their transitive deps bzip2, zlib) from source on Windows MSVC. If `brew install rnp` reports conflicts, run `brew link --overwrite rnp` to expose headers under `$(brew --prefix)/include/rnp/`.

### Windows MSVC build notes

`ci/install.ps1` builds the full C dependency stack from source:
- **bzip2 1.0.8** — compiled with `cl /MT` + `lib /OUT:bzip2.lib` (Chocolatey's bzip2 ships only the exe + DLL, not a `.lib`).
- **zlib 1.3.1** — CMake with `BUILD_SHARED_LIBS=OFF`; `zlibstatic.lib` is renamed to `zlib.lib` so both rnp's `find_package(ZLIB)` and enprot's `static=zlib` link directive resolve.
- **Botan 3** — `configure.py --build-targets=static --msvc-runtime=MT` (static archive, no `botan-3.dll`).
- **json-c 0.17** — CMake with `BUILD_SHARED_LIBS=OFF`.
- **librnp 0.19.0-rc.2** — CMake, `--target librnp` only (CLI tools skipped). Uses tronkko/dirent for POSIX dir API on MSVC. `cmake --install` partially fails (tries to install unbuilt `rnp.exe`) — tolerated.

The `botan` crate dependency is split per target in `Cargo.toml`: Unix uses `pkg-config`, Windows uses `static` (no pkg-config, which isn't available on Windows runners). `build.rs` emits `cargo:rustc-link-lib` for json-c/sexpp/bzip2/zlib. `RUSTFLAGS=-L native=$PREFIX/lib` is set globally via `GITHUB_ENV` so botan-sys can resolve `botan-3.lib` during its own build script.

## Build & test

Requires Botan 3 and librnp installed on the system (`brew install botan rnp` on macOS — run `brew link --overwrite rnp` if it conflicts; see `ci/install.sh` for the Linux build from source). Then:

```sh
PKG_CONFIG_PATH="$(brew --prefix)/lib/pkgconfig" cargo build        # debug (macOS)
PKG_CONFIG_PATH="$(brew --prefix)/lib/pkgconfig" cargo build --release
cargo test                                                          # full suite
cargo test <name>                                                   # single test by name substring
cargo fmt --all --check                                             # CI format gate
cargo clippy --all-targets -- -D warnings                           # CI lint gate
```

The Cargo workspace has three members: the root crate `enprot`, `enprot-ffi`, and `enprot-mcp`. `default-members = [".", "enprot-ffi"]`, so plain `cargo test` covers the root crate + FFI; use `--workspace` (or `-p enprot-mcp`) to include the MCP crate. The `enprot` binary is gated on the default `cli` feature; an LSP server binary lives in `src/bin/enprot-lsp/`.

Feature flags (see `Cargo.toml`):
- `cli` (default) — clap CLI + shell completions; required by the `enprot` bin.
- `sigstore` — Sigstore keyless signing for CHAIN anchors (`src/sigstore.rs`).
- `cas-s3` / `cas-ipfs` / `cas-rekor` — networked CAS backends behind the `CasStore` trait (`src/cas/`).
- `async-pipeline` — async pipeline twins (`src/etree/async_pipeline.rs`).
- `pure-rust-crypto` — no-Botan SHA3-256 + AES-256-SIV.
- `telemetry` — OpenTelemetry export (`src/telemetry.rs`).
- `wasm` — WASM build target; `vendored-rnp` — build librnp from source via `rnp-src`.

Docs site (`docs/` — Astro 7, deployed to GitHub Pages by `.github/workflows/deploy-docs.yml`):

```sh
cd docs && npm ci
npm run dev      # local dev server
npm run build    # astro build + pagefind index → dist/
```

On macOS with Homebrew librnp, test binaries need `DYLD_LIBRARY_PATH` to find `librnp.0.dylib` at runtime:

```sh
PKG_CONFIG_PATH="$(brew --prefix)/lib/pkgconfig" DYLD_LIBRARY_PATH="$(brew --prefix)/lib" cargo test
```

Integration tests in `tests/cli/*` invoke the built binary via `assert_cmd` (`Command::cargo_bin("enprot")`), so the binary must compile before tests run. Most tests copy a fixture out of `sample/` or `test-data/` into a tempdir before running.

CI runs both `cargo fmt --all --check` and `cargo clippy --all-targets -- -D warnings` as required gates. Additional CI jobs: typos spell check (`typos.toml`), security audit (`cargo-audit` + `cargo-deny` via `deny.toml`), and concurrency cancellation to save CI minutes.

### Pre-commit hook

A local pre-commit hook mirrors the CI checks (fmt, clippy, typos). Install it once:

```sh
cp .githooks/pre-commit .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
```

Skip temporarily with `SKIP_PRECOMMIT=1 git commit ...`.

## CLI

The CLI is subcommand-style (issue #22): `enprot {encrypt,decrypt,store,fetch,encrypt-store,passthrough}`. Each subcommand takes WORDs via `-w`/`--word` (repeatable, also comma-separated) and input files as positional args. Common options (`-v`, `-k`, `-c`, `--policy`, etc.) have `global = true` and work before or after the subcommand name. Encrypt-specific options (`--pbkdf`, `--cipher`, etc.) live under the `encrypt` and `encrypt-store` subcommands.

`app_main` returns `Result<()>`; `main.rs` translates errors to `eprintln!` + `exit(1)`.

## Architecture

The data flow is strictly: **parse → transform → write**, repeated once per input file. The pipeline lives in `src/etree/` (module split: `mod.rs` for the node/directive types and `ParseOps`, plus `parse.rs`, `transform.rs`, `write.rs`, `visitor.rs`, `blob.rs`, and the streaming/async variants in `streaming.rs` and `async_pipeline.rs`) and operates on the `TextTree` (`Vec<TextNode>`). `app_main` in `src/lib.rs` is the orchestrator.

### `TextTree` / `TextNode` (etree/mod.rs)

The intermediate representation. Fourteen node kinds, grouped by role:
- Transport: `Plain(String)` (host-language text, preserved verbatim) and `Data(Vec<u8>)` (raw ciphertext bytes, serialized as base64 across multiple `DATA` lines, 48 bytes per line).
- Regions (the only kinds with children): `BeginEnd { keyw, txt }` — a BEGIN/END segment; transformation decisions key off `keyw` — and `Encrypted { keyw, txt, extfields }` — must contain exactly one `Data` or `Stored` child; `extfields` carries PHC-encoded `pbkdf:` and `cipher:` metadata so encrypted blobs are self-describing.
- Pointers: `Stored { keyw, cas }` — a CAS pointer; `keyw` is `"ct"` when the stored blob is ciphertext — and `Include { hash }`.
- Chain anchor: `Chain { extfields }` — a signed DAG node (see `src/ledger/`).
- Merge residue: `Conflict { keyw, .. }`.
- Integrity/key-binding directives: `Immutable`, `Muted`, `Key`, `Unkey`, `Cert`, `Uncert` — passed through unchanged by the confidentiality transforms.

### `etree::visitor` (etree/visitor.rs)

The single deep traversal — the only place that knows which node kinds descend. `visit` (read-only pre-order), `visit_depth` (same walk carrying nesting depth, for the list/inspect renderers), and `visit_mut` (rewriting walks: migrate-keys, rotate). Visitors return `Control::Continue`/`Prune`. Flat top-level iteration is deliberately NOT routed through it, and `transform()` owns its recursion because it is a reconstruction fold — both decisions are recorded in `docs/adr/0001-flat-iteration-is-not-traversal.md`. Domain vocabulary lives in `CONTEXT.md`.

`parse()` (in `etree/parse.rs`) is line-oriented: lines not starting (after whitespace) with the left separator are folded into the preceding `Plain`; matching lines are dispatched via the `Directive` enum in `etree/mod.rs` (`Begin`/`End`/`Data`/`Stored`/`Encrypted`, plus `Chain`, `Conflict`/`Ours`/`Theirs`, `Include`, `Immutable`/`Mutable`/`Muted`, `Key`/`Unkey`, `Cert`/`Uncert`; `Directive::from_keyword` parses, `Directive::keyword` serializes). `tree_write()` (in `etree/write.rs`) is the inverse unparser (returns `Result<()>`; IO errors propagate). `transform()` (in `etree/transform.rs`) is where store/fetch/encrypt/decrypt actually mutate the tree; it dispatches per node kind to `transform_begin_end` / `transform_encrypted` / `transform_stored` and recurses.

### `ParseOps` (etree/mod.rs)

Single mutable struct threaded through every phase. **Decomposed** (audit A1) into three inner structs:

```rust
pub struct Separators { pub left: String, pub right: String }
pub struct Transforms {
    pub store: HashSet<String>, pub fetch: HashSet<String>,
    pub encrypt: HashSet<String>, pub decrypt: HashSet<String>,
}
pub struct CryptoConfig {
    pub policy: Box<dyn CryptoPolicy>,
    pub pbkdfopts: PBKDFOptions,
    pub cipheropts: CipherOptions,
    pub rng: Option<botan::RandomNumberGenerator>,
    pub pbkdf_cache: Option<PBKDFCache>,
}

pub struct ParseOps {
    pub max_depth: usize,
    pub separators: Separators,
    pub transforms: Transforms,
    pub passwords: HashMap<String, String>,
    pub fname: String,
    pub casdir: PathBuf,
    pub verbose: bool,
    pub crypto: CryptoConfig,
    pub level: usize,
}
```

Field access is through the nested paths: `paops.separators.left`, `paops.transforms.store`, `paops.crypto.rng`, `paops.crypto.policy`, etc. Pass `&*paops.crypto.policy` to get `&dyn CryptoPolicy`.

### CLI layout (src/cli/)

Each subcommand is a handler module with its `clap` `Args` struct beside it (`audit_cmd.rs`, `cap.rs`, `cas_cmd.rs`, `chain_head_cmd.rs`, `doctor.rs`, `init.rs`, `inspect.rs`, `list.rs`, `merge_cmd.rs`, `migrate_keys.rs`, `pki_cmd.rs`, `provenance_cmd.rs`, `rotate.rs`, `sbom_cmd.rs`, `smudge.rs`, `verify.rs`, `verify_chain.rs`); `mod.rs` holds the top-level `Cli`/`CommonArgs` structs, the `Command` subcommand enum, and dispatch; `common.rs` is the `CommonArgs` → `ParseOps` resolution seam (`resolve_policy`, `apply_common`, `apply_config`); `pipeline.rs` pairs input files to outputs and runs the core transforms; `validate.rs` is semantic validation of resolved config (called from `common.rs`); `color.rs` handles terminal colour.

### Beyond the core pipeline

`src/ledger/` (chain anchors: `anchor.rs` sign/verify, `dag.rs` the parent-checked DAG), `src/merge/` (the region-based merge driver behind `enprot merge`/git merge-file), `src/resolve/` (the `CONFLICT` resolver behind `enprot resolve`), `src/escrow.rs` (CEK wrapping with password + ML-KEM recovery + OpenPGP recipient paths — `--recovery-key`, `--pgp-pubkey`; powers `enprot rotate`), `src/kemenc.rs` (ML-KEM encryption to recipient pubkeys), `src/capability.rs`/`cappolicy.rs` (capability ledger policy), `src/extfield.rs` (typed extfield views — raw string keys are nameable only there), `src/cas/` (LocalCas plus s3/ipfs/rekor backends behind the `CasStore` trait), `src/policy/` (the `CryptoPolicy` trait + NIST profile), `src/pki.rs` (Ed25519 / ML-DSA / ML-KEM public-key primitives), `src/openpgp.rs` (OpenPGP signatures via rnp-rs), `src/provider.rs` (`SignerProvider` abstraction — `PemSigner` today), `src/signer.rs` (hardware-backed signer trait — PKCS#11/TPM/Secure Enclave tiers), `src/sigstore.rs` (keyless signing, `sigstore` feature), `src/merkle.rs` (Merkle tree over CAS leaves), `src/provenance/` (SLSA-style manifest + attestation), `src/scm/` (supply-chain manifest), `src/audit.rs` (operational audit trail), `src/telemetry.rs` (OpenTelemetry export, `telemetry` feature), `src/output.rs` (JSON envelope with `$schema`), `src/sbom.rs`, `src/i18n.rs` (compile-time locale catalogs), `src/pure_rust_crypto.rs`, `src/plugin.rs`, and the standalone LSP server in `src/bin/enprot-lsp/`.

### Error handling (src/error.rs)

`Result<T>` is `std::result::Result<T, Error>` where `Error` is a `thiserror::Error` enum with 24 variants. Every public function returns `Result<T>`; no `Result<T, &'static str>` anywhere. `From<std::io::Error>`, `From<botan::Error>`, and `From<hex::FromHexError>` are implemented so `?` works at IO/FFI boundaries.

Structured variants include `CasHashInvalid`, `CasHashMismatch`, `CasNotFound`, `CasUnsupported`, `CipherUnknown`, `AeadFailed`, `InvalidArg`, `Extfield`, `SignatureVerify`, `BlockShape`, `ConflictResolve`. The remaining `String`-carrying variants (`Botan`, `Hex`, `Base64`, `Policy`, `Phc`, `Json`, `Cas`, `Msg`) wrap external library errors or aggregate messages. The FFI classifier (`enprot-ffi/src/lib.rs`) maps each variant to one of `ENPROT_ERR_{PARSE,CRYPTO,IO,INVALID}`.

### Crypto stack

- `src/crypto.rs` — hash/PBKDF wrappers over Botan. `phf` maps translate internal names to Botan's spelling. Also exposes `hkdf_sha256` and `hmac_sha256` for the deterministic AEAD variants. All functions take `&dyn CryptoPolicy` (not `&Box<dyn …>`).
- `src/cipher.rs` — `SymmetricCipher` trait with **two backends** behind one trait:
  - `BotanCipher` for `aes-256-siv` and `aes-256-gcm` (Botan 3).
  - `AesGcmSivCipher` for `aes-256-gcm-siv` via the RustCrypto `aes-gcm-siv` crate. **Botan does not implement RFC 8452 AES-GCM-SIV in any version** — there is no `gcm_siv` module to enable.
  - `encryption(alg)` / `decryption(alg)` strip the `-det` suffix before dispatching. The cipher wire format (`format_cipher_extfield` / `parse_cipher_extfield` / `DEFAULT_CIPHER_ALG`) lives here too.
  - Trait methods take `&mut self` because botan 0.11+ requires it.
- `src/pbkdf.rs` — `derive_key()` with three modes: `legacy` (plain SHA3-512 truncation, deprecated), timed (msec → Botan picks params), and manual (`--pbkdf-params`). `format_phc` / `parse_phc` are the PHC wire-format helpers.
- `src/cas.rs` — content-addressed storage via the `CasStore` trait (save/load/contains/list/delete). `LocalCas` is the filesystem backend with atomic writes (temp + rename + fsync). `MemoryCas` for tests. Filename = SHA3-256 hex; `save()` is idempotent. CLI subcommands: `enprot cas {verify, gc, list}`.
- `src/compress.rs` — optional zlib compression before encryption (`--compress` flag). Only compresses if smaller; records `compress:zlib` extfield.
- `src/extfield.rs` — typed extfield system. Write-side: `EncryptedExtField`/`AnchorExtField` enums with `insert_into()`. Read-side: `EncryptedExtFields`/`AnchorExtFields` zero-cost views with typed accessors. Raw string keys exist only here.
- `src/prot.rs` — high-level `encrypt()`/`decrypt()`, decomposed into focused helpers: `compute_iv` (det/random/SIV modes), `derive_decrypt_key` (PHC/legacy), `recover_key` (HKDF for det), `apply_compression`. `encrypt()` validates cipher alg against policy BEFORE backend creation, then handles IV. `decrypt()` takes `Option<&str>` for extfield values (idiomatic).
- `src/password.rs` — TTY-aware password reading. Interactive uses `prompt_password` (echo suppression); piped uses `prompt_password_with_config`. Repeat-verification is skipped when stdin isn't a TTY.

### Policy layer (src/policy/)

`CryptoPolicy` trait (`mod.rs`) gates every crypto call via `check_hash` / `check_pbkdf` / `check_cipher_alg` / `check_cipher` and supplies defaults. `check_cipher_alg` has a default impl that strips the `-det` suffix before delegating to `check_cipher_alg_impl`. The NIST policy uses an `AlgKind` enum (not stringly-typed) for the cipher/hash/pbkdf distinction. `--fips` forces NIST; on Linux also auto-engages from `/proc/sys/crypto/fips_enabled`.

### Deterministic AEAD (#39)

`aes-256-gcm-det` and `aes-256-gcm-siv-det` derive the IV from plaintext via:
1. `enc_key = HKDF-SHA256(master_key, "enprot-enc", 32)`
2. `iv_key = HKDF-SHA256(master_key, "enprot-iv", 32)`
3. `iv = HMAC-SHA256(iv_key, plaintext)[..12]`

Same `(password, plaintext)` → same ciphertext → CAS dedup works for encrypted segments.

## Testing conventions

- **Unit tests** (`#[cfg(test)] mod tests` inside `src/etree/mod.rs` and `src/cipher.rs`) cover crypto primitives with known-answer vectors.
- **Integration tests** in `tests/cli/*.rs` (wired through `tests/cli/mod.rs`; the `integration` target is `tests/tests.rs`) drive the compiled binary end-to-end with `assert_cmd`; one module per subcommand/feature (`cipher`, `deterministic`, `encrypt_decrypt`, `encrypt_store`, `json_output`, `merge_driver`, `rotate`, `scm`, `verify_chain`, …). `tests/cli/snapshots/` holds `insta` snapshots for JSON/text output.
- **Property tests** in `tests/proptest_roundtrip.rs` and `tests/proptest_invariants.rs` — 256 random inputs per property; round-trip + determinism for the `-det` variants plus store/fetch and CAS invariants.
- **Conformance** — `tests/rsd-conformance/` (RSD format fixtures) and `tests/cross-version/` (wire-format compatibility across enprot versions).
- **Fuzzing** — `fuzz/` (cargo-fuzz; targets `parse_no_panic`, `parse_extfields`, `cas_hash_validation`, `conflict_well_formed`, `merge_driver`, `separator_round_trip`; weekly CI in `.github/workflows/fuzz.yml`).
- **Benches** — `benches/` (criterion: `crypto`, `cas`, `merkle`, `parser`, `comparison`, `parallel_scaling`, `sigstore`, plus the `memory` dhat binary).
- The traversal contract (ordering, nesting, which kinds descend, depth numbering) is tested once in `src/etree/visitor.rs`; visitors test only their match logic.
- **Golden files** in `test-data/` encode wire-format contracts.
- Tests use real Botan, real `ParseOps`, real files. No mocks.

## Release / packaging

Releases are tag-driven. release-plz (`.github/workflows/release.yml`) runs on every push to `main` and creates a release PR with version bump + changelog. When that PR is merged, release-plz publishes to crates.io and pushes a `v`-prefixed tag (e.g., `v0.5.1`). The tag push triggers `.github/workflows/deploy.yml` which cross-compiles binaries for 6 targets (x86_64 + aarch64 × linux-musl/apple-darwin/windows), generates man page + shell completions, and publishes to GitHub Releases + Snap Store. The deploy workflow also supports `workflow_dispatch` for manually rebuilding a specific tag. Dependabot keeps cargo + GHA deps current.

## OHOS (OpenHarmony) cross-compile

`.github/workflows/ohos.yml` builds enprot for `aarch64-unknown-linux-ohos`. Two related triples are in play:

- **Rust target**: `aarch64-unknown-linux-ohos` (with `unknown` vendor — Rust requires it).
- **NDK triple**: `aarch64-linux-ohos` (no vendor). Used for the sysroot path, `--target=` flag, and NDK install name. The clang binary itself is named after the Rust triple (`aarch64-unknown-linux-ohos-clang++`).

The pipeline:

1. `ci/setup-ohos-ndk.sh` — downloads `ohos-sdk-public` + `LLVM-19` from the OpenHarmony daily_build API, extracts both, replaces the SDK's MULTIARCH sysroot with a relative symlink to the LLVM-19 PER-ARCH sysroot (the two-sysroots problem; see `docs/ohos-porting-guide.md`).
2. `ci/build-botan-ohos.sh` — cross-compiles Botan 3 statically via `configure.py` with `--cc-bin=$NDK/llvm/bin/aarch64-unknown-linux-ohos-clang++` + `--cc-abi-flags="--target=aarch64-linux-ohos --sysroot=..."`. Static build avoids `.so` code-signing.
3. `cargo build --target aarch64-unknown-linux-ohos --release` — sets `PKG_CONFIG_PATH`, `PKG_CONFIG_ALLOW_CROSS=1`, `PKG_CONFIG_SYSROOT_DIR` (pointing at `llvm-19/sysroot/<ndk-triple>`), and `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_*` env vars for the linker.
4. Verification in `ghcr.io/hqzing/dockerharmony:latest` (real OHOS userland via qemu binfmt) using `ci/ohos-smoke.c` (Botan hash + AEAD round-trip via the C FFI).

The NDK (~4 GB) is cached across CI runs via `actions/cache@v4` keyed on the setup script's hash. The workflow is `continue-on-error: true` until the cross-compilation is verified green; drop the flag and add `ohos` to required status checks once stable.

## Upgrade history

The codebase went through Botan 2 → Botan 3 (PR #57), clap 2 → clap 4 subcommands (PR #62), and an architecture audit (PRs #67-#82) that decomposed `ParseOps`, split `etree.rs` into a module, extracted the password module, typed the cipher wire format, added property-based tests, and moved `app_main` to return `Result`. Plans in `TODO.upgrade/` and `TODO.audit/`.
