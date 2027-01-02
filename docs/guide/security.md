# Dependencies and security status

This page lists every cryptographic and support crate lunecrypto depends on, and says what is
known about its audit status. It is written to be checked, not
to reassure: a claim has a source that was read, or it says "not verified". `cargo xtask docs
--check` fails when the table disagrees with `cargo metadata` (a crate in use without a row,
a row marked `in use` for a crate that is absent, a wrong version).

lunecrypto is a thin wrapper over these crates. It does not implement a cipher, a hash or a
signature itself, and the facade (`lunecrypto`) is the only API an application imports.
Several crates below have no independent audit. The user accepted that with mitigations
(decision D7): every unaudited crate is listed here, the default key encapsulation is a hybrid
so that a classical primitive must also break, test vectors come from upstream, and every
lunecrypto wire format carries a suite id so that a weak primitive can be replaced.

## Dependency table

Status `in use` means the crate is in the dependency tree of the current source. A version is
the one resolved in `Cargo.lock`. Licenses are those reported by crates.io for that version. A
README is quoted as it stands on the cited URL on the read date, which may be newer than the
version in use; where a row says the crates.io copy, the README shipped in that exact version was
read. Last full re-read of every row: 2026-11-25 (version 1.0.0).

<!-- deps-table:start -->
| Crate | Version | License | Purpose | Audit status | Status |
|---|---|---|---|---|---|
| `chacha20poly1305` | 0.11.0 | Apache-2.0 OR MIT | XChaCha20-Poly1305 AEAD (default AEAD); IETF ChaCha20-Poly1305 (96-bit nonce) for the MLS provider's suite `0x0003`, not offered by `aead` | README states one security audit by NCC Group with no significant findings (https://raw.githubusercontent.com/RustCrypto/AEADs/master/chacha20poly1305/README.md, read 2026-11-25). The report was read (https://web.archive.org/web/20240108154854/https://research.nccgroup.com/wp-content/uploads/2020/02/NCC_Group_MobileCoin_RustCrypto_AESGCM_ChaCha20Poly1305_Implementation_Review_2020-02-12_v1.0.pdf, read 2026-11-25): version 1.0 of 13 February 2020, five person-days in December 2019 on RustCrypto/AEADs at git commit a15698f, no vulnerability found; it predates the crate version in use, so this version is not shown to be covered. | in use |
| `aes-gcm` | 0.11.1 | Apache-2.0 OR MIT | AES-256-GCM AEAD (explicit); AES-128-GCM for the MLS provider's suite `0x0001`, not offered by `aead`; named inside `hpke` as the AEAD of `pairing`'s suite (export only, nothing is sealed) | README states one security audit by NCC Group with no significant findings (https://raw.githubusercontent.com/RustCrypto/AEADs/master/aes-gcm/README.md, read 2026-11-25). The report was read (https://web.archive.org/web/20240108154854/https://research.nccgroup.com/wp-content/uploads/2020/02/NCC_Group_MobileCoin_RustCrypto_AESGCM_ChaCha20Poly1305_Implementation_Review_2020-02-12_v1.0.pdf, read 2026-11-25): version 1.0 of 13 February 2020, five person-days in December 2019 on RustCrypto/AEADs at git commit a15698f, no vulnerability found; it predates the crate version in use, so this version is not shown to be covered. | in use |
| `sha2` | 0.11.1 | MIT OR Apache-2.0 | SHA-256 and SHA-512; SHA-384 inside `hpke`'s HKDF-SHA384 for `pairing` | No audit stated in the README (https://raw.githubusercontent.com/RustCrypto/hashes/master/sha2/README.md, read 2026-11-25). Not verified elsewhere. | in use |
| `sha3` | 0.12.0 | MIT OR Apache-2.0 | SHA-3 / SHAKE | No audit stated in the README (https://raw.githubusercontent.com/RustCrypto/hashes/master/sha3/README.md, read 2026-11-25). Not verified elsewhere. | in use |
| `sha1` | 0.11.0 | MIT OR Apache-2.0 | SHA-1, only inside legacy HMAC-SHA-1 (`mac::legacy_hmac_sha1`, for one-time codes); there is no SHA-1 hash API | The README warns that SHA-1 is cryptographically broken and that the crate is provided for legacy interoperability only; no audit stated (https://raw.githubusercontent.com/RustCrypto/hashes/master/sha1/README.md, read 2026-12-31). Not verified elsewhere. | in use |
| `hmac` | 0.13.0 | MIT OR Apache-2.0 | HMAC-SHA-256, HMAC-SHA-512 and legacy HMAC-SHA-1 (one-time codes) | No audit stated in the README (https://raw.githubusercontent.com/RustCrypto/MACs/master/hmac/README.md, read 2026-11-25). Not verified elsewhere. | in use |
| `hkdf` | 0.13.0 | MIT OR Apache-2.0 | HKDF-SHA-256; HKDF-SHA384 inside `hpke` for `pairing` | No audit stated in the README (https://raw.githubusercontent.com/RustCrypto/KDFs/master/hkdf/README.md, read 2026-11-25). Not verified elsewhere. | in use |
| `argon2` | 0.6.0 | MIT OR Apache-2.0 | Argon2 password hashing | No audit stated in the README (https://raw.githubusercontent.com/RustCrypto/password-hashes/master/argon2/README.md, read 2026-11-25). Not verified elsewhere. | in use |
| `blake3` | 1.8.7 | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | BLAKE3 hash (`pure` feature, no C code) | No audit stated in the README (https://raw.githubusercontent.com/BLAKE3-team/BLAKE3/master/README.md, read 2026-11-25). Not verified elsewhere. | in use |
| `ed25519-dalek` | 3.0.0 | BSD-3-Clause | Ed25519 signatures | Quarkslab audited the dalek libraries in 2019 (https://blog.quarkslab.com/security-audit-of-dalek-libraries.html, read 2026-11-25): curve25519-dalek in depth, ed25519-dalek and x25519-dalek only a quick look; no crate versions are stated there, so 3.0.0 is not shown to be covered. The crate README states no audit (https://raw.githubusercontent.com/dalek-cryptography/curve25519-dalek/main/ed25519-dalek/README.md, read 2026-11-25). | in use |
| `x25519-dalek` | 3.0.0 | BSD-3-Clause | X25519 key agreement | Quarkslab audited the dalek libraries in 2019 (https://blog.quarkslab.com/security-audit-of-dalek-libraries.html, read 2026-11-25): curve25519-dalek in depth, ed25519-dalek and x25519-dalek only a quick look; no crate versions are stated there, so 3.0.0 is not shown to be covered. The crate README states no audit (https://raw.githubusercontent.com/dalek-cryptography/curve25519-dalek/main/x25519-dalek/README.md, read 2026-11-25). | in use |
| `p256` | 0.14.0 | Apache-2.0 OR MIT | NIST P-256, only for ES256 (`sign::ecdsa_p256`), which is there for compatibility and is not a choice for a new design (decision D131) | Not audited. The README shipped in the 0.14.0 crate, read 2026-12-31: "The elliptic curve arithmetic contained in this crate has never been independently audited!" and "USE AT YOUR OWN RISK!". The README on the repository's master branch carries a notice (https://raw.githubusercontent.com/RustCrypto/elliptic-curves/master/p256/README.md, read 2026-12-31): "December 2026 security notice", "We are assessing public reports about the security of P-256. As a precaution, we recommend against choosing P-256 for new applications." The notice says the reports give too little detail to estimate the cost of a new attack. | in use |
| `ecdsa` | 0.17.1 | Apache-2.0 OR MIT | The ECDSA signing and verification that `p256` runs | Not audited. The README shipped in the 0.17.1 crate, read 2026-12-31: "The ECDSA implementation contained in this crate has never been independently audited for security!" The signing nonce comes from `rfc6979` 0.6.0, which does not erase its working state, so nonce material stays in memory after a signature; its README states no audit (shipped README, read 2026-12-31). | in use |
| `primeorder` | 0.14.0 | Apache-2.0 OR MIT | The curve arithmetic under `p256` | Not audited. The README shipped in the 0.14.0 crate, read 2026-12-31: "The elliptic curve arithmetic contained in this crate has never been independently audited!" The field arithmetic below it is `primefield` 0.14.0, whose README states no audit, and `crypto-bigint` 0.7.12, whose README says it was audited by NCC Group with no significant findings and that "the implementation has diverged significantly since the last audit" (shipped READMEs, read 2026-12-31). | in use |
| `crypto-bigint` | 0.7.12 | Apache-2.0 OR MIT | Big-integer arithmetic under `p256` and `ecdsa` (through `elliptic-curve`, `primefield` and `rfc6979`); not named by lunecrypto | Audited, then changed a lot. The README shipped in the 0.7.12 crate, read 2026-12-31: "This crate has been audited by NCC Group with no significant findings." and "Note that the implementation has diverged significantly since the last audit." The version in use is not shown to be covered. | in use |
| `ml-kem` | 0.3.7 | Apache-2.0 OR MIT | ML-KEM (FIPS 203) key encapsulation, including ML-KEM-1024 inside `hpke` for `pairing` | Not audited. The README says: "The implementation contained in this crate has never been independently audited!" (https://raw.githubusercontent.com/RustCrypto/KEMs/master/ml-kem/README.md, read 2027-01-02). | in use |
| `ml-dsa` | 0.1.3 | Apache-2.0 OR MIT | ML-DSA (FIPS 204) signatures | Not audited. The README shipped in the 0.1.3 crate, read 2026-12-31: "The implementation contained in this crate has never been independently audited!" | in use |
| `x-wing` | 0.1.1 | Apache-2.0 OR MIT | X-Wing hybrid KEM (X25519 + ML-KEM-768); the X-Wing specification is still an individual Internet-Draft | Not audited. The README says: "The implementation contained in this crate has never been independently audited!" (https://raw.githubusercontent.com/RustCrypto/KEMs/master/x-wing/README.md, read 2026-11-25). | in use |
| `hpke` | 0.15.1 | MIT/Apache-2.0 | HPKE (RFC 9180) for `sealed` and `kex` (X-Wing); PSK mode with ML-KEM-1024, HKDF-SHA384 and AES-256-GCM (export only) for `pairing`; DHKEM(X25519, HKDF-SHA256) with AES-128-GCM and with ChaCha20-Poly1305, and `DeriveKeyPair`, for the MLS provider's suites `0x0001` and `0x0003` | No paid audit. The README says: "To the authors' knowledge, nobody has performed a paid audit of this crate", and quotes an internal Cloudflare review of version 0.8, which is not independent and not this version (https://raw.githubusercontent.com/rozbb/rust-hpke/master/README.md, read 2026-11-25). | in use |
| `hpke` | 0.14.1 | MIT/Apache-2.0 | vodozemac's own HPKE module (its QR-code login), not called by lunecrypto; present only because vodozemac 0.11.2 requires it (the duplicate-version skip is in `deny.toml`, see "Duplicate hpke (D23)") | No paid audit stated: the 0.15.1 row's README quote is for the crate in general; the 0.14.1 README (the copy published on crates.io, read 2026-11-25) has the same "Audit History" text. Not verified elsewhere. | in use |
| `vodozemac` | 0.11.2 | Apache-2.0 | Olm Double Ratchet for sessions (`lunecrypto-session` only, in its `olm` module); features `low-level-api` (and `wasm_js` on wasm32-unknown-unknown); `libolm-compat`, `precomputed-tables`, `insecure-pk-encryption` and `experimental-session-config` are off and `cargo xtask boundaries` fails if one comes on | The README states "one security audit by Least Authority, with no significant findings" (the crate README as published on crates.io at 0.11.2, read 2026-11-25). The report was read (https://matrix.org/media/Least%20Authority%20-%20Matrix%20vodozemac%20Final%20Audit%20Report.pdf, read 2026-11-25): Least Authority, final report of 30 March 2022, the vodozemac repository only (revisions 7c11a50 and, for the verification, 57d8d87; the language bindings are out of scope). Its own status table leaves three of 18 items unresolved: issue I (keys in memory not safe against swap access and side channels), issue J (the 8-byte MAC, see D67 below) and suggestion 8. It is four years older than 0.11.2 and `Session::from_root_key_material` (added in 0.11.0, the changelog's PR 341), so the constructor lunecrypto uses is not covered by it. 0.11.2's changelog lists three security fixes (GHSA-pqp6-f7wc-6498, medium; GHSA-mxcm-mrw6-c446 and GHSA-v27v-f96q-qhjq, low); the pinned version has them. The PQXDH composition on top is lunecrypto's own and unaudited (see "Scoped exception to the audited-crates rule (D12)"). | in use |
| `chacha20` | 0.10.2 | MIT OR Apache-2.0 | ChaCha20 stream cipher and the `ChaCha20Rng` used by the Rng bridge | README states one security audit by NCC Group with no significant findings, citing the same report as the AEAD crates (https://raw.githubusercontent.com/RustCrypto/stream-ciphers/master/chacha20/README.md, read 2026-11-25). The report was read (https://web.archive.org/web/20240108154854/https://research.nccgroup.com/wp-content/uploads/2020/02/NCC_Group_MobileCoin_RustCrypto_AESGCM_ChaCha20Poly1305_Implementation_Review_2020-02-12_v1.0.pdf, read 2026-11-25): it covers `chacha20` at stream-ciphers git commit 1235638 (December 2019), found no vulnerability, and does not mention a random number generator, so the `rng` feature and this version are not shown to be covered. | in use |
| `getrandom` | 0.4.3 | MIT OR Apache-2.0 | Operating-system randomness (`crypto.getRandomValues` on wasm32-unknown-unknown) | No audit stated in the README (https://raw.githubusercontent.com/rust-random/getrandom/master/README.md, read 2026-11-25). Not verified elsewhere. | in use |
| `wasm-bindgen` | 0.2.130 | MIT OR Apache-2.0 | JavaScript interop for the WASM binding (`lunecrypto-wasm` only); glue code, no cryptography | No audit stated in the README (the crate README as published on crates.io at 0.2.130, read 2026-11-25). Not verified elsewhere. | in use |
| `js-sys` | 0.3.107 | MIT OR Apache-2.0 | JavaScript built-in types (`Uint8Array`, `Error`) for the WASM binding (`lunecrypto-wasm` only); glue code, no cryptography | No audit stated in the README (the crate README as published on crates.io at 0.3.107, read 2026-11-25). Not verified elsewhere. | in use |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT | Zeroing secrets on drop | No audit stated in the README (https://raw.githubusercontent.com/RustCrypto/utils/master/zeroize/README.md, read 2026-11-25). Not verified elsewhere. | in use |
| `subtle` | 2.6.1 | BSD-3-Clause | Constant-time comparison | Quarkslab checked `subtle` (source and generated assembly for trivial time leaks, nightly-2019-06-11) in the 2019 dalek audit (https://blog.quarkslab.com/security-audit-of-dalek-libraries.html, read 2026-11-25); the crate version is not stated, so 2.6.1 is not shown to be covered. The README states no audit (https://raw.githubusercontent.com/dalek-cryptography/subtle/main/README.md, read 2026-11-25). | in use |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 | JSON for the stored form of the Olm session state (`lunecrypto-session`), for the MLS storage values (`lunecrypto-mls`, as openmls writes them; step 4), and tooling in `xtask` and the testkit; not a cryptographic algorithm | No audit stated in the README (the crate README as published on crates.io at 1.0.157, read 2026-12-30). Not verified elsewhere. | in use |
| `openmls` | 0.10.0 | MIT | MLS (RFC 9420) group engine for `lunecrypto-mls` (named only in its `openmls` module), run over a provider built on lunecrypto's own primitives, never over openmls's stock providers (decision D14); no default features, `js` on wasm32-unknown-unknown only; the draft features (`virtual-clients-draft`, `targeted-messages-draft`, `extensions-draft`, `draft-ietf-mls-pq-ciphersuites`), `test-utils`, `libcrux-provider`, `sqlite-provider`, `fork-resolution`, `async`, `migration-import`, `unchecked-conversions`, `0-8-1-storage-format` and `generate-kats` are off and `cargo xtask boundaries` fails if one comes on | The crate README states no audit (https://raw.githubusercontent.com/openmls/openmls/openmls-v0.10.0/README.md, read 2026-12-31). The project's blog reports an independent audit by SRLabs, funded by the Sovereign Tech Agency (https://blog.openmls.tech/posts/2026-05-27-independent-audit/, dated 2026-05-27, read 2026-11-25): 8 issues, one rated High (improper authentication of MACs), fixed in releases the post names as "8.1 and 7.3" (read as 0.8.1 and 0.7.3, not verified), and one Low issue still open when it was written. The report was read (https://blog.openmls.tech/SRL-OpenMLS_security_assurance_assessment.pdf, linked from that post, read 2026-11-25): SRLabs, version 1.2 of 11 March 2026, twelve weeks from 16 October 2025, the `openmls`, `traits` and `basic_credential` crates up to commit a3402f2 of 22 October 2025. The `openmls-v0.10.0` tag is 300 commits after that commit (GitHub compare API, read 2026-12-31), so 0.10.0 is not shown to be covered. Its status table: eight issues, one High (S3-7, MAC verification accepts truncated or empty tags) and three Medium, all marked mitigated; S1-3 (Low, state and storage provider can desynchronise) acknowledged; S0-1 (Info, unbounded allocations) risk accepted. The blog post's open Low issue is therefore not identified in the report; its state is not verified. The repository lists seven security advisories (https://github.com/openmls/openmls/security/advisories, read 2026-12-31 through the GitHub API); each one names a patched version at or below 0.9.2, so all are older than 0.10.0, among them GHSA-gc79-23g3-8g52 (patched 0.9.1), GHSA-p276-g3f3-wwgh and GHSA-94v4-rg25-x625 (both patched 0.9.2, published 2026-10-22). They were published between 2025-09-26 and 2026-10-22, so more are to be expected; a bump of openmls is its own commit. | in use |
| `openmls_traits` | 0.7.0 | MIT | The provider traits (`OpenMlsCrypto`, `OpenMlsRand`, `StorageProvider`) that `lunecrypto-mls` implements over lunecrypto's primitives (decisions D85, D86); no feature of lunecrypto's is on (`default` is empty and comes from openmls itself); `cargo xtask boundaries` fails if another one comes on | No audit stated in its README (https://raw.githubusercontent.com/openmls/openmls/openmls-v0.10.0/traits/README.md, read 2026-12-31). It is part of the openmls repository; the SRLabs report named under `openmls` lists the `traits` crate in scope (medium priority) at the commit named there, so it is not shown to cover version 0.7.0. | in use |
| `tls_codec` | 0.5.0 | Apache-2.0 OR MIT | TLS presentation-language encoding (RFC 8446 with the extensions MLS needs) that openmls uses for every MLS message; transitive, brought in by openmls and re-exported by it, so lunecrypto does not name it. It parses untrusted network bytes inside openmls; lunecrypto caps every input before parsing (decision D89) | No audit stated in the README (https://raw.githubusercontent.com/RustCrypto/formats/master/tls_codec/README.md, read 2026-11-25). Not verified elsewhere. | in use |
| `rayon` | 1.12.0 | MIT OR Apache-2.0 | Data parallelism; a required dependency of openmls 0.10.0, which encrypts update-path nodes in `par_iter` on native targets (sequential on wasm32), so commit bytes are not reproducible under a fixed Rng there (decision D95). Transitive; lunecrypto does not name it | No audit stated in the README (https://raw.githubusercontent.com/rayon-rs/rayon/main/README.md, read 2026-11-25). Not verified elsewhere. | in use |
| `web-time` | 1.1.0 | MIT OR Apache-2.0 | `std::time` replacement for wasm32-unknown-unknown, switched on by openmls's `js` feature (key-package lifetimes and secret-tree timestamps read it); transitive, present only in the wasm32 graph | No audit stated in the README (https://raw.githubusercontent.com/daxpedda/web-time/main/README.md, read 2026-11-25). Not verified elsewhere. | in use |
<!-- deps-table:end -->

openmls's stock providers (`openmls_rust_crypto`, `openmls_basic_credential`, `openmls_memory_storage`, `openmls_libcrux_crypto`) and the crates behind them (`hpke-rs`, `fpe`) are never dependencies of any lunecrypto crate: `cargo xtask boundaries` fails if one is in the resolved graph. The M6 plan probed `cargo deny check` with `openmls_rust_crypto` added and reports three advisories and the MPL-2.0 licence (decision D14); that probe was not re-run for this page. lunecrypto's own provider for openmls is covered by the primitives' vectors and by the upstream openmls test suite run against it (`scripts/mls-upstream-check.sh`, outside the gate); the section "Groups: MLS (M6)" below says what that evidence is and what it is not.

The `hpke` crate builds its X-Wing KEM only when both its `mlkem` and `x25519` features are on, so both are enabled. This also brings in `turboshake` 0.7.1 and `shake` (SHAKE-based KDFs that lunecrypto's suites do not use). Its DHKEM(X25519) code serves only the MLS provider's two HPKE suites, which have no lunecrypto suite id and are not offered by `sealed`, `kex` or `pairing`. Its `aes` feature (the same `aes-gcm` 0.11.1 as the row above) serves those MLS suites' AES-128-GCM and, under suite id `0x0006`, the AES-256-GCM of `pairing`'s HPKE suite, which only exports secrets.

### Newer releases and advisories (read 2026-11-25)

- **Advisories.** `cargo deny check advisories` against the RustSec database fetched on
  2026-11-25 reports none for any crate in the table, at the versions in `Cargo.lock`. No pinned
  version is yanked (crates.io, queried per version on the same day).
- **Advisories, rows added since.** `cargo deny check advisories` on 2026-12-31 reports none, at
  the versions in `Cargo.lock`, which includes the rows added after 2026-11-25 (`sha1`, `p256`,
  `ecdsa`, `primeorder`, `crypto-bigint`). The rest of this section was not re-checked.
- **RUSTSEC-2026-0620 (read 2026-12-05).** `curve25519-dalek` 5.0.0 (reached through
  `ed25519-dalek`, `x25519-dalek`, `hpke` and `vodozemac`) computed wrong results for scalar
  multiplication on an attacker-chosen point, on the AVX-512 backend only. No lunecrypto build
  turns that backend on, and the lock now holds 5.1.0, the first fixed release.
- **Newer releases.** crates.io's newest stable release of every crate in the table was the version
  in use (the two `hpke` rows are the 0.15.1 pin and vodozemac's 0.14.1), except for the MLS engine,
  which was moved later: `openmls` to 0.10.0 and `openmls_traits` to 0.7.0 on 2026-12-31. vodozemac
  has since released 0.12.0 (below). A bump is never made without reading the changelog.
- **The move to openmls 0.10.0 (changelog read 2026-12-31).** Its advisory entries
  (GHSA-p276-g3f3-wwgh, GHSA-94v4-rg25-x625, GHSA-gc79-23g3-8g52) are the ones already patched in
  0.9.1 and 0.9.2, and the repository lists no advisory beyond the seven counted above. The changelog
  also says that 0.10.0 no longer leaves some old private encryption keys in storage (keys of its own
  update leaf nodes, of past epochs after a removal, and of replaced groups), and that it does not
  remove the ones an earlier version already left there: group state exported by an earlier lunecrypto
  may still hold such keys. The release raises the minimum Rust version to 1.94 (decisions D143,
  D144).
- **vodozemac 0.12.0 (released 2026-12-02, changelog read 2027-01-01).** It adds
  `Session::from_root_key_material_inbound` (the receiving counterpart lunecrypto needs, see D25
  below). lunecrypto stays on 0.11.2, which does not have it and does not depend on it: the 0.12.0
  changelog lists no security fix, and the release needs Rust 1.96, above lunecrypto's 1.94.
- **The move to ml-kem 0.3.7 (changelog read 2027-01-02).** 0.3.5 and 0.3.7 each have a security
  entry about secret-dependent timing. 0.3.5 replaces a long multiplication on a secret-derived
  coefficient in `Compress_d`, whose timing depends on the operands on Arm Cortex-M3, with 32-bit
  multiplies. 0.3.7 uses fixed-iteration multiplication for secret coefficients on plain RV32I,
  where the compiler's software multiply can otherwise expose secret-dependent timing during
  encapsulation and decapsulation. 0.3.8 (released 2026-12-12) exists and was not taken: its
  changelog lists no security fix.

## Mitigations

- **Hybrid key encapsulation by default.** `kem::encapsulate` is X-Wing (X25519 with
  ML-KEM-768), so both must break. Signatures are not hybrid in this release (decision D21): the
  default `sign::sign` is ML-DSA-65 alone, and `sign::ed25519` is the classical alternative (see
  below), which NIST deprecated on 2026-12-30 and disallows for new signatures after 2027 (next
  section); ML-DSA is the replacement.
- **Upstream vectors.** Known answers come from Wycheproof and NIST ACVP files vendored
  byte-for-byte with a pinned commit and hash (`crates/lunecrypto-testkit/vectors/manifest.toml`,
  checked by `cargo xtask vectors verify`). Our own goldens are checked against an independent
  reference.
- **Suite ids.** Every wire format carries a two-byte suite id (see [formats](formats.md)), so
  an algorithm can be replaced by a new id without breaking readers of the old one.
- **One crate names each vendor.** `cargo xtask boundaries` fails if a vendor crate is named
  outside its adapter module, so a backend can be swapped behind the core traits.
- **Supply chain.** `cargo deny check` (advisories, licenses, sources, no duplicate versions)
  is part of the gate.

## NIST deprecation of P-256 and Ed25519 (2026-12-30)

NIST's page on cryptographic transitions (https://csrc.nist.gov/projects/crypto-transitions, last
updated 2026-12-30, read 2026-12-31) says that "elliptic-curve cryptography on curves smaller than
384 bits, including P-256 and Ed25519, is deprecated" and recommends migrating off these curves
now. After 2027-12-31 they are disallowed, except for legacy use: verifying signatures and
recomputing keys for information that is already protected. A joint statement of the same day
(https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography,
read 2026-12-31) names them too. No attack is published. X25519 is not named there; it is also a
curve smaller than 384 bits, so the general sentence covers it as written.

What this touches in lunecrypto:

- **Ed25519 signatures (`sign::ed25519`) and ES256 (`sign::ecdsa_p256`).** For anything new use
  ML-DSA (`sign`), one of the standards NIST names as the target. Its crate here has never been
  independently audited (next section).
- **Sessions.** Identities and bundle signatures are Ed25519 (with X25519 for key agreement). The
  first key agreement also uses ML-KEM-1024, so its confidentiality is post-quantum; the
  authentication and the ratchet after the first message are classical. No other identity type is
  offered (see [Moving sessions and groups off Ed25519](#moving-sessions-and-groups-off-ed25519)).
- **MLS groups.** Both suites use X25519 and Ed25519, so a group has no post-quantum protection at
  all. No other suite is offered (see the same section).
- **Raw X25519 (`kex::x25519`).** The defaults of `kem`, `sealed` and `kex` use X-Wing, which
  combines X25519 with ML-KEM-768, so an attacker must break both.

Nothing is removed or switched off: these are frozen 1.0 interfaces and formats, and a caller has
to choose.

## Moving sessions and groups off Ed25519

Session and group identities are Ed25519, and lunecrypto offers no other identity for either. This
is where the standards stand, which way lunecrypto means to go, and what an application does today.

- **What NIST permits.** NIST's transition timelines
  (https://csrc.nist.gov/projects/crypto-transitions/timelines, updated 2026-12-30, read
  2026-12-31) say of elliptic-curve key agreement: "After initiation is disallowed, the scheme can
  still be one input to an approved composite (hybrid) key-establishment technique, such as one
  that combines it with ML-KEM, as long as another input comes from an approved key-establishment
  scheme." Of Ed25519 they say: "After signature generation is disallowed, the algorithm can still
  be one component of a dual signature, as long as at least one other component algorithm is
  approved for signature generation." So a dual (hybrid) signature is permitted and not required.
  X25519 is not named on that page: that the hybrid rule also covers it, as in X-Wing, is
  lunecrypto's reading and not NIST's words.
- **Sessions.** PQXDH (Revision 3, last updated 2024-01-23,
  https://signal.org/docs/specifications/pqxdh/, read 2026-12-31) says in section 4.1:
  "Authentication in PQXDH is not quantum-secure." and "Post-quantum secure deniable mutual
  authentication is an open research problem which we hope to address with a future revision of
  this protocol." Section 4.8 says it is "tempting to consider adding a post-quantum identity key"
  that signs the post-quantum prekeys, "but it does not provide mutual authentication". So session
  identities stay as they are, and lunecrypto does not make up its own replacement.
- **Which way sessions go.** The direction for two parties is a post-quantum MLS group of two, once
  lunecrypto offers a post-quantum group suite. It is a direction, not a feature: this version has
  nothing of it and no date is set. Such a group is not the same thing as a session: every MLS
  message is signed, so a recipient can prove who wrote it, and a message is much larger (a 5-byte
  message took 2506 bytes with the draft suite below and 150 bytes with `0x0003`, measured with
  openmls 0.10.0 on 2026-12-31). Sessions stay and keep working.
- **Groups.** The IETF draft draft-ietf-mls-pq-ciphersuites-09 (2026-12-23, read 2026-12-31)
  defines suite `0x0020`: key agreement with X25519 and ML-KEM-768 together, ML-DSA-44
  signatures, ChaCha20-Poly1305 and SHA-384. It is a draft. IANA's MLS registry (last updated
  2025-11-17, read 2026-12-31) has assigned neither that number nor any post-quantum suite, and
  lunecrypto does not offer it. openmls 0.10.0 has the draft's numbers behind a feature that
  lunecrypto keeps off. Work on the suite starts only when both of these hold: IANA lists
  `0x0020`, and draft-ietf-hpke-pq, which defines the suite's key derivation (its revision -05 of
  2026-07-06 is a working group draft), has IESG approval. No date is promised.

**What to do today.** A move would give every member a new key, and a new key means a new
fingerprint. The frozen 1.0 interfaces and stored forms hold an Ed25519 key, so a post-quantum
identity could only come as new types with new groups; nothing would convert a session or a group
you have.

- Keep the way you hand out and check fingerprints repeatable: you will have to run it again for
  every contact. A new fingerprint sent inside an already verified session or group is only as
  trustworthy as Ed25519 is on that day.
- Store, with each fingerprint, which algorithm it belongs to.
- Never accept a changed fingerprint silently.
- Once a peer has a post-quantum fingerprint on file, refuse its classical one. Otherwise an
  attacker who can forge Ed25519 signatures pushes you back to it.

A signature of your own, outside sessions and groups, can move today: use ML-DSA (`sign`).

## Unaudited post-quantum crates

`ml-kem`, `ml-dsa` and `x-wing` state in their READMEs that they have never been independently
audited (rows above). The defaults of `kem` (X-Wing) and `sign` (ML-DSA-65) run on them. What
that means for a user of the library:

- **`kem` is hybrid, `sign` and `pairing` are not.** If `ml-kem` has a flaw, X-Wing's X25519 half
  still protects the shared secret. `pairing` has no classical key exchange (it runs ML-KEM-1024
  alone): its keys also depend on the 48-byte shared secret, so an attacker who does not know that
  secret still cannot compute them, and one who knows it (saw the QR code) and can break ML-KEM
  can. If `ml-dsa` has a flaw, `sign::sign` has no classical fallback:
  choose `sign::ed25519` where you want a classical signature with some audit history (the
  `dalek` crates had a 2019 audit, see their rows; it is not shown to cover the version in use),
  or where size matters (64-byte signatures and 32-byte keys, against 3309 and 1952 bytes for
  ML-DSA-65).
  NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027 (section
  above), so use it only where a protocol or a constraint leaves no room for ML-DSA, the
  replacement.
- **X-Wing's specification is an individual Internet-Draft**
  (draft-connolly-cfrg-xwing-kem, latest version -11 when this page was written), not an RFC.
  The bytes lunecrypto writes match the draft's published test vectors. If a later draft changes
  them, that is a new algorithm under a new suite id in a later format; the current one is never
  changed silently. A modified X-Wing or ML-KEM ciphertext of the right length is not an error:
  decapsulation returns an unrelated secret (implicit rejection), as the standards specify.
- **Test coverage comes from upstream vectors**, vendored with a pinned commit and hash: NIST
  ACVP and Wycheproof for ML-KEM and ML-DSA, the X-Wing draft's own vectors, Wycheproof for
  Ed25519 and X25519, and the Argon2 reference implementation's known answers. That shows the
  implementation matches the standard on those inputs; it is not an audit.

## Strictness choices

Where a standard leaves a choice, lunecrypto takes the stricter one, so that a weak input fails
instead of giving a value that looks fine:

- **X25519 refuses a low-order peer key (D46).** `kex::x25519::diffie_hellman` returns
  `Rejected` when the shared secret would be all zeros (RFC 7748 §6.1 permits the check). The
  X-Wing decapsulation does not apply this check, because the draft's combiner and test vectors
  assume it does not.
- **Ed25519 verification is strict (D47).** `sign::ed25519::verify` refuses a signature whose
  public key or `R` has small order, and one whose `S` is not canonical, both of which some
  other implementations accept. A signature that a less strict verifier accepts may therefore be
  `Rejected` here. Signing is unaffected: signatures made here are standard RFC 8032
  signatures.
- **ML-DSA signs hedged (D45)** with fresh randomness per signature; a failing randomness
  source gives `Error::Rng` and no signature.

## ES256: ECDSA P-256, for compatibility only (D131)

`lunecrypto::sign::ecdsa_p256` (ECDSA over P-256 with SHA-256, COSE algorithm -7; C
`lc_sign_ecdsa_p256_*`, Go `sign/ecdsap256`, JavaScript `EcdsaP256*`) exists only because some
protocols and relying parties require ES256, for example a passkey for a site that offers no
ML-DSA algorithm. It is never a default and not a choice for a new design: it is not post-quantum,
NIST deprecated its curve (above), and the README of the `p256` repository recommends against P-256
for new applications (row above). It has no feature switch: every build of lunecrypto, the C
library, the Go package and the JavaScript package contains it (decision D132).

- **Not audited.** The `p256` 0.14.0 README says: "The elliptic curve arithmetic contained in this
  crate has never been independently audited!" The `ecdsa` 0.17.1 README says: "The ECDSA
  implementation contained in this crate has never been independently audited for security!" (both
  shipped in those crates, read 2026-12-31). `crypto-bigint`, under both, was audited by NCC Group,
  but its README says that "the implementation has diverged significantly since the last audit"
  (row above).
- **Timing.** Constant-time behaviour is a goal of the vendor, not something proven, and lunecrypto
  has not measured it. The `p256` README says the crate is designed for it but "has not been
  thoroughly assessed to ensure that generated assembly is constant time on common CPU
  architectures"; the `ecdsa` README says timing variability can exist in a concrete curve
  implementation; `crypto-bigint` says its constant-time behaviour assumes an optimized build with
  `debug-assertions` and `overflow-checks` off, which is Cargo's release default (same READMEs,
  read 2026-12-31).
- **Nonce material is not wiped.** Signing is hedged (RFC 6979 plus 32 fresh random bytes), but
  `rfc6979` 0.6.0 does not erase its generator state, and the nonce bytes derived from it are not
  wiped either. Someone who reads that memory and has a signature can compute the private key.
  What is wiped of the key itself, per language, is in [bindings](bindings.md).
- **Low `s` on signing, both on verification.** `sign` always returns a low `s`; `verify` accepts a
  low or a high one, because other signers may produce either. A signature is therefore not a
  unique identifier: never use one as a key, a nonce or a replay marker.
- **Checks.** A key exists only after its bytes have been checked (a scalar in range, or a point on
  the curve in the 65-byte uncompressed form), and a signature must be strict DER of at most 72
  bytes. The tests use the RFC 6979 known answers, Wycheproof and a Go standard library reference.
  That shows correct results on those inputs; it is not an audit and says nothing about timing or
  memory attacks.

## What `sealed` and `kex` add (D51, D53)

`sealed` (encrypt to a public key) and `kex` (agree a key with a context) compose no protocol
of lunecrypto's own. Both are HPKE (RFC 9180) in base mode with the suite X-Wing, HKDF-SHA256
and ChaCha20-Poly1305, run entirely by the `hpke` crate. lunecrypto adds only a fixed
`info` label and a header on the sealed box (see [formats](formats.md)); `kex` is HPKE's
secret export with the caller's `context`. The suite is proven by known
answers published with the standards (vendored from the `hpke` crate's repository, which copies the
IETF files; the IETF repositories grant no public licence): the hpke-pq draft vector for exactly this suite (seal and open byte for byte through
the adapter's own functions) and RFC 9180's DHKEM(X25519) vector for the HKDF-SHA256 and
ChaCha20-Poly1305 layer, plus an independent Go implementation (`crypto/hpke`) that opens every
sealed golden and reproduces every kex golden. The honest limits: `hpke` has no paid audit;
its X-Wing KEM follows the individual draft draft-ietf-hpke-pq (the suite id in the sealed
box means a later draft that changes the bytes is a new id); neither `sealed` nor `kex`
authenticates the sender, and `kex` confirms nothing to either side. Raw `kem` shares its
secret with `sealed` and `kex` for the same ciphertext, so use a separate X-Wing key for raw
`kem` (see [rules](rules.md)).

## Argon2id verification bounds (D43)

`password::verify` does not trust the stored PHC string: it parses the string itself and refuses
it before any Argon2 work unless the algorithm is exactly `argon2id` (version 0x13), the
parameters are `m`, `t`, `p` only, and 8·p ≤ m ≤ 262144 KiB (256 MiB), t ≤ 16, p ≤ 16, salt 8
to 48 bytes, hash 16 to 64 bytes, string at most 256 bytes (full table in
[formats](formats.md)). This closes two attacks that a verifier driven by the string would
allow: a stored string that asks for gigabytes of memory (a denial of service on the login
path) and one that names a weaker algorithm (`argon2i`, `argon2d`). The limit has a cost: a
string made with parameters beyond these bounds, for example m = 1 GiB, is `Rejected`, not
verified. `password::hash` uses m = 19456 KiB, t = 2, p = 1, always inside the bounds.

## Bindings: C, Go and JavaScript (D60-D62)

The C ABI (`lunecrypto-ffi`), the Go module and the WASM package (`lunecrypto-wasm`) add no
cryptography and no cryptographic dependency: every call ends in the same facade functions, and
randomness is always the operating system's. They add code that handles pointers, lengths and bytes
from outside, so what they add to the trusted base is their memory handling and the language
runtimes. Read [bindings](bindings.md) for the rules; the facts that matter for security are:

- **The C ABI is the one place with `unsafe` (D15).** `lunecrypto-ffi` is the only crate allowed
  `unsafe`, in one module tree (`abi`), and every `unsafe` block carries a `// SAFETY:` comment,
  checked by lint. Every function checks its inputs before it reads them: a byte input is NULL only
  with length 0, a length above `PTRDIFF_MAX` or an overflowing sum is refused, an output is sized
  from public lengths before any cryptographic work, and a failed call writes nothing to the output;
  it reports the required length when the buffer is too small and 0 otherwise. Outputs may overlap byte inputs (inputs are read first); `out_len`, struct
  outputs and the outputs of one call must not overlap, and that is the caller's responsibility
  (undefined behaviour otherwise). The ABI has no global state and does not unwind.
  `lc_wipe` does nothing for a length above `PTRDIFF_MAX` or a NULL pointer.
- **Peer input fails closed with one code.** A signature, ciphertext, box, key or PHC string of the
  wrong length or encoding is `Rejected` (code 1), the same as a failed check, in every language;
  `InvalidParameter` is only for the caller's own mistakes.
- **Go and JavaScript copy secrets into garbage-collected heaps, and cannot reliably wipe them.**
  Go: `Wipe()` and `lunecrypto.Wipe` zero the memory they are given, but the runtime may have copied
  it earlier and the collector does not erase freed memory. JavaScript: a key class keeps its bytes
  in wasm memory and zeroizes them on `free()`; every secret a call returns is a `Uint8Array` copy
  in the JavaScript heap, and every input is copied into a zeroizing buffer in wasm memory. In both,
  a wipe reaches only the copy you hold. If a memory-reading attacker is in your threat model, use
  the C binding for key handling.
- **No guarantee beyond what the underlying crates give.** The bindings inherit every statement on
  this page: the unaudited post-quantum crates, the Argon2id bounds, the strictness choices. The
  ABI and the packages have had no independent review.
- **Supply chain.** The WASM package adds two crates (`wasm-bindgen`, `js-sys`; rows above) and
  two JavaScript development dependencies (`playwright-core` for the browser test and `typescript`
  for the examples), exactly pinned with committed lockfiles; neither ships to a user of the
  package. The Go module has no dependency outside the standard library.

## Scoped exception to the audited-crates rule (D12)

The repository rule is to write no cryptographic primitive or protocol of its own and to wrap
existing crates; not all of them are audited (the table above says which). The user lifted the
first part for one composition, in these words:

> **Exception (D12, user, 2026-11-21).** `lunecrypto-session` may compose the PQXDH key agreement (Signal spec Revision 3) from lunecrypto's own primitives and hand its output to vodozemac's `low-level-api` session constructors. The exception covers exactly four things in that one crate: the PQXDH computation, its prekey-bundle and initial-message formats, the key schedule from PQXDH's `SK` into vodozemac root-key material, and the prekey store. It does not cover a new primitive (an in-house XEdDSA would need its own user decision; see D24), any change to or fork of vodozemac's ratchet, any other protocol or construction anywhere else in lunecrypto, or `kex`/`sealed`/MLS. The composition is unaudited. The public security page and the module docs say so.

The vodozemac line: vodozemac's README states "one security audit by Least Authority, with no
significant findings"
(https://raw.githubusercontent.com/matrix-org/vodozemac/main/README.md, read 2026-11-25). The
report (linked from the README, read 2026-11-25) is the final report of 30 March 2022, on the
vodozemac repository only, and it leaves three of its 18 items unresolved (see the table row). The
`low-level-api` constructors that this composition uses are newer than it:
`Session::from_root_key_material` was added in 0.11.0 (2026-09-11; the changelog's 0.11.0 section,
https://raw.githubusercontent.com/matrix-org/vodozemac/main/CHANGELOG.md, read 2026-11-25), and
`from_root_key_material_inbound` came in 0.12.0 (2026-12-02, read 2027-01-01), not in 0.11.2.
They are not covered by the audit. vodozemac 0.11.2 is a dependency of `lunecrypto-session` (row above); its
public API is `lunecrypto::session` (feature `session`), described in "Sessions: PQXDH and the
Double Ratchet (M5)" below.

## Scoped exception for pairing (D118)

A second lift of the same rule, for one composition, in these words:

> **Exception (D118, user, 2026-12-30).** `lunecrypto_core::pairing` may split the output of RFC 9180 HPKE PSK mode into six keys. The exception covers exactly: the message header and `info` string, the six export contexts (a fixed label and a 64-byte transcript hash) passed to HPKE's own Export, and the two confirmation tags HMAC-SHA-256(confirmation key, transcript hash). It does not cover a new primitive or KDF, a pairing protocol (QR code, transcript contents, expiry, approval, counters), or any change to `kex`, `sealed`, sessions or MLS. The composition is unaudited; the security page and the module docs say so.

## Pairing: HPKE PSK mode with ML-KEM-1024

`lunecrypto::pairing` (task `pair-devices`) lets two devices that share a 48-byte random secret
agree on keys, confirm each other and keep a key for reconnecting. The exchange and its key
schedule are HPKE (RFC 9180) in PSK mode, run by the `hpke` crate with ML-KEM-1024 (`0x0042`),
HKDF-SHA384 (`0x0002`) and the AES-256-GCM id (`0x0002`); nothing is sealed, only HPKE's `Export`
is used. The bytes are in [formats](formats.md), "Pairing message v1"; the application's duties
are in [rules](rules.md), "Pairing".

- **It is unaudited.** The header, the `info` string, the six export contexts and the two tags
  are lunecrypto's own, and nobody outside this project has reviewed them. `hpke` has no paid
  audit and `ml-kem` has never been independently audited (rows above).
- **ML-KEM in HPKE is an Internet-Draft** (draft-ietf-hpke-pq), not an RFC. If a later draft
  changes the bytes, that is a new suite id; the frozen one is never changed.
- **ML-KEM-1024 alone, not a hybrid.** See "Unaudited post-quantum crates" above for what the
  shared secret adds and what it does not.
- **What is checked.** The `hpke` suite is checked against the hpke-pq draft's vector for these
  three algorithms, which is in base mode, and PSK mode against RFC 9180's `mode_psk` vectors for
  X25519. **We found no published PSK-mode vector for ML-KEM-1024**: the hpke-pq vectors vendored
  here are all base mode.
- **What the two references prove.** `reference/pairing_v1/` (Go standard library) has its own
  RFC 9180 PSK key schedule, which first reproduces all 32 `mode_psk` entries of the RFC 9180
  vectors and, in base mode, gives the same result as Go's `crypto/hpke` for this suite; it then
  recomputes every value of the pairing goldens with Go's ML-KEM. `reference/pairing_v1_hpkejs/`
  (hpke-js) is a second implementation of the whole of HPKE PSK mode with ML-KEM-1024, which also
  recomputes every value. Each also initiates exchanges of its own that the library accepts.
  Both were written from the format text, not from the Rust code. They show that the bytes match
  that text and three implementations of HPKE agree; they do not show the composition is secure.
- **What pairing does not give.** No pairing protocol: not the QR code, not what the transcript
  holds, no expiry, no approval step, no replay counter. A peer is trusted only as far as the
  one-time secret and the transcript the application hashes. It authenticates nobody who does not
  hold the secret, and everybody who does.
- **It does not tell the two devices apart.** The transcript or the `context` must also name which
  device is the initiator and which the responder, each side filling in its own role from its own
  identity, or one device always initiates for a given key. Otherwise a device that can take both
  roles can be relayed into pairing with itself, and `confirm` succeeds.
- **A short comparison code can be ground.** Someone who saw the one-time secret (photographed the
  QR code) can sit between the devices and try keys until a short code matches. The library cannot
  fix that: the application needs a long code, or a commitment to nonces made before the code is
  shown. The code's format belongs to the application. Showing the public key or its SHA-512 hash
  with the one-time secret, and having the initiator check it, stops someone who saw only the QR
  code from answering in the responder's place; they can still initiate, so keep the long code or
  the commitment.
- **No key before the code is accepted.** In a first pairing, a responder that reaches the
  confirmed state may be talking to someone who saw the QR code. Until the user accepts the
  comparison code, use only the comparison secret, and neither use nor store the send, receive or
  saved key. The types cannot enforce this.
- **One message per one-time secret.** The responder accepts one message per one-time secret, and
  does so before it reveals its nonce. The library enforces one message per `Responder`; not making
  a second `Responder` for the same secret, and the order of the nonce, are the application's job.
- **A stolen saved key.** A saved key may be used for many reconnects. The application either keeps
  one and ignores the new ones, or rotates to the new one after each reconnect. Both ways use fresh
  ML-KEM keys each time (a new `Responder` per reconnect), so a saved key stolen later does not
  open recorded earlier connections. Keeping one is simple and the two sides cannot get out of
  step, but a stolen key lets the thief pose as either device until the devices pair again.
  Rotating makes an old copy useless once both sides have moved on, but if a connection drops at
  the end one side may hold the new key and the other the old one, so the application must keep the
  old key until a reconnect with the new one is confirmed. A one-time secret stays limited to one
  pairing.

## Sessions: PQXDH and the Double Ratchet (M5)

`lunecrypto::session` (feature `session`; C `lc_session_*`; Go `session`; JavaScript
`SessionAccount`, `Session`) starts a conversation with PQXDH (Signal, Revision 3) and runs it with
vodozemac's Olm Double Ratchet. The key agreement, its bundle and message formats, the key
schedule into vodozemac and the prekey store are lunecrypto's own composition under the D12
exception above. **That composition is unaudited and has had no independent review; its formats are
frozen at 1.0** (a change is a new suite id). It rests on lunecrypto's own X25519,
ML-KEM-1024, HKDF-SHA-256, Ed25519 and XChaCha20-Poly1305 (rows above, with their statuses) and
on vodozemac for the ratchet. The byte-level definition is in [formats](formats.md), suite
`0x0004`. What it gives and what it does not:

- **Confidentiality of the key agreement is post-quantum; authentication is not.** The shared
  secret mixes X25519 and ML-KEM-1024, so recording traffic now and breaking X25519 later does
  not reveal it. Identities and bundle signatures are Ed25519 and X25519: a quantum adversary who
  breaks them can impersonate a party in a new conversation, though not read past ones (PQXDH
  §4.8). The ratchet after the first message is classical (X25519, Olm). NIST deprecated Ed25519
  on 2026-12-30 and disallows new signatures with it after 2027 (see "NIST deprecation of P-256
  and Ed25519"); ML-DSA is the replacement for signatures, and session identities do not offer
  it. What to do about it: [Moving sessions and groups off
  Ed25519](#moving-sessions-and-groups-off-ed25519).
- **A bundle proves nothing about whose it is.** Its signatures are made by the identity key
  inside it. A server can substitute its own bundle unless the initiator compares the identity
  fingerprint over a channel the server does not control (PQXDH §4.1); the API makes you build a
  `TrustedIdentity` for that reason, and the rules page says when to.

The deviations from the specifications, each a decision of the milestone:

- **Two-key identities (D24).** PQXDH specifies XEdDSA, signing with the X25519 identity key.
  lunecrypto uses an Ed25519 signing key and an X25519 key under one 65-byte identity, which also
  avoids the key reuse that the specification's own proof excludes. Cost: no wire interoperability
  with Signal's bundles (not a goal). No new primitive was written for it.
- **Olm's `KDF_RK` is copied (D25).** vodozemac 0.11.2 has no receiver-side constructor for a
  PQXDH start (0.12.0 adds one, see "Newer releases and advisories"). Bob's accept builds an Olm
  session from
  the PQXDH-derived root key with a placeholder chain, and Alice runs one Olm `KDF_RK` step
  herself (HKDF-SHA-256, info `OLM_RATCHET`) before handing the result to vodozemac. That is the
  published Double Ratchet initialisation (Revision 4 §3.3, §7.1) with Olm's KDF, but lunecrypto's
  copy of Olm's KDF is valid for vodozemac 0.11.2 only. vodozemac is pinned exactly, the round-trip
  tests and the goldens fail on drift, and every vodozemac bump re-runs the premise probes and the
  reference. Bob's placeholder chain never leaves `accept`.
- **An 8-byte Olm MAC (D67).** The ratchet runs vodozemac's default Olm v1 configuration (AES-256-CBC,
  HMAC-SHA-256 truncated to 8 bytes, as all of Matrix does): an online forgery succeeds with
  probability 2^-64 per attempt. The 32-byte `version_2` is behind vodozemac's
  `experimental-session-config` feature and is not used. The initial box keeps a full 16-byte tag.
- **Replay of last-resort messages is bounded, not free (D73).** A message to a one-time bundle
  spends its one-time keys and cannot be replayed. A message to the last-resort bundle uses no
  one-time key, so the account records its ephemeral key and refuses a repeat (PQXDH §4.2), at
  most 4096 entries per signed prekey. When the set is full such messages are refused until
  `rotate_signed_prekeys`, and `needs_rotation()` says so: a peer can therefore use up the
  last-resort capacity, which is a denial of service traded against unbounded storage and
  against replay. Keep one-time bundles in stock and rotate.
- **Randomness is not fully injectable (D75, hard rule 7 exception).** lunecrypto draws every
  identity, prekey, ephemeral key and nonce from the injected `Rng`. vodozemac draws each ratchet
  key itself, from `rand::rng()`, whenever a ratchet activates: each side's first `encrypt` after
  it has received. That cannot be replaced without patching vodozemac, which D12 forbids. So a
  session's replies are not reproducible in a test, in any language.
- **The golden boundary (D80).** `session_v1.json` pins bytes up to either side's first send after
  a receive, and an independent Python implementation recomputes the key agreement and opens
  every box. Replies and everything after them are pinned only by a fixture recorded once by the
  real producer and checked by decrypting it, never by comparing a fresh run. The part of the
  ratchet after the first reply therefore has no producer-equal vector.
- **Persistence is atomic only if you make it so.** An account and a session export to encrypted
  envelopes (formats, kinds `0x04` and `0x05`) under a key you hold. `accept` changes the account
  in memory; if the export is not stored before the plaintext is acted on, a crash lets the same
  message be accepted again, and an older export brings back spent one-time keys or repeats
  session keys. The library has no storage callback; the requirement is in the docs of `accept`
  and `export` and in the rules page.
- **Message bytes are not canonical.** The ratchet crate checks its MAC over the fields it
  re-encodes, so an inserted unknown field still decrypts (it adds no plaintext and no forgery).
  Use your own message ids. A stricter parse would change no format, so it can come in a 1.x
  release; until then do not rely on message bytes being unique. Out-of-order delivery is
  limited by vodozemac: at most 40 skipped message keys are kept and a gap above 2000 is
  refused.
- **The session pickle is vodozemac's JSON.** A different vodozemac version may not read it; the
  exact pin is part of the format.

The bindings add no cryptography to this: C, Go and JavaScript call the same facade module and
copy every secret output from zeroizing types. Byte inputs differ: the JavaScript binding copies
each one into a zeroizing buffer in wasm memory, while C and Go read the caller's buffer in place
(the caller owns that memory and wipes it; see [bindings](bindings.md)). What they
add is handle management (see [bindings](bindings.md)): a double free or a use after free in C is
undefined behaviour, and Go and JavaScript cannot wipe the copies their runtimes made.

## Groups: MLS (M6)

`lunecrypto::mls` (feature `mls`; C `lc_mls_*`; Go `mls`; JavaScript `MlsClient`, `MlsGroup`,
`MlsPendingJoin`) runs MLS groups (RFC 9420) on openmls 0.10.0, over a crypto provider that
lunecrypto writes over its own primitives (decision D14: openmls's stock providers are never
dependencies). **The glue between lunecrypto and openmls (the provider, the storage, the trust
gates, the envelopes) is lunecrypto's own, has had no independent review and is unaudited, and its
envelope layouts are frozen at 1.0.** openmls's own audit status is in the table above
and is not shown to cover this version or this glue. What it gives and what it does not:

- **Suites.** The default is `0x0003`
  (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`); `0x0001`
  (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, RFC 9420's mandatory suite) is supported to
  join and create groups that need it. Every other suite is refused. **Neither is post-quantum**:
  a quantum adversary who breaks X25519 or Ed25519 reads recorded groups and can impersonate
  members. No post-quantum MLS suite ships: the IETF draft that defines them
  (draft-ietf-mls-pq-ciphersuites) is not an RFC yet, the IANA registry had none of its suites on
  2026-12-31, and lunecrypto keeps openmls's feature for them off. A group therefore has no post-quantum protection at all, and NIST deprecated the
  curves of both suites' signatures and key agreement on 2026-12-30 and disallows new Ed25519
  signatures after 2027; ML-DSA is the replacement, which MLS here does not offer (see "NIST
  deprecation of P-256 and Ed25519", and [Moving sessions and groups off
  Ed25519](#moving-sessions-and-groups-off-ed25519)).
- **MLS authenticates keys, not people.** A key package, a Welcome or a commit proves only that
  it is signed by the key inside it. Every trust decision therefore takes a fingerprint you learned
  out of band, and the library compares it in constant time: `TrustedKeyPackage::verify` before an
  add, `PendingJoin::accept` for the inviter, `Group::merge_staged` for every member a commit adds
  or whose credential or key it changes (the committer's own path update included). There is no
  default and no way around them in any language.
- **The joiner's trust model.** A joiner verifies only the inviter, the signer of the Welcome's
  group information. Every other member is on the inviter's word: the inviter added each through
  its own `verify`. `PendingJoin::members` returns every member's fingerprint before `accept`, and
  `Group::members` after it; an app that needs the whole roster verified compares those lists with
  its directory before `accept` (the `create-group` examples do, in all four languages). No roster
  gate is offered in v1: it would force every joiner to know the full roster in advance. A removed
  member keeps what it already had; removal protects later epochs only. The delivery service must
  order commits, and a commit and its Welcome must travel together.
- **What the upstream suite does not exercise: the provider's signing.** openmls's own tests sign
  with `openmls_basic_credential`, which calls ed25519-dalek directly, never the provider's
  `sign`. So the green upstream run is not evidence for signing. Evidence for signing comes from
  elsewhere: the offline `crypto-basics` vectors, which run SignWithLabel and VerifyWithLabel
  through the provider for suites 1 and 3, and the harness's interop crate, in which lunecrypto's
  side signs through its own signer and the provider and stock openmls verifies, and the reverse,
  for both suites. Verification is strict (the provider refuses small-order keys and non-canonical
  signatures).
- **Reproducibility has limits (decision D95).** Every random draw (signing keys, HPKE
  encapsulations, openmls's own draws, envelope nonces) comes from the injected `Rng`, and the
  `_with_rng` twins make tests deterministic as far as that goes. Two things still vary the bytes:
  openmls reads the clock (the group state carries an `added_at` timestamp; key package and leaf
  lifetimes are read to the second), and on native targets openmls encrypts update-path nodes on a
  thread pool, so the order of draws, and with it a commit with an update path and everything
  derived from it, follows the scheduler. Key packages, commits, Welcomes, messages and envelopes
  are therefore never byte-equal between two runs, between native and wasm, or between languages.
  The goldens pin only the deterministic producers (member fingerprints, the envelope header and
  parser negatives made from recorded bytes); everything else is covered by a fixture recorded
  once and checked by import and process, and by round trips that assert behaviour. Stored X25519
  private keys are in the clamped form of the `hpke` crate; only public keys are exchanged.
- **Groups hold up to 1000 members, and an invitation holds at most 512 KiB of group information
  (decision D142).** An add that would take a group past 1000 members, or make the group information
  in its Welcome longer than 512 KiB, is `InvalidParameter` and leaves the group unchanged, with
  nothing to send. The group information holds the whole ratchet tree, with every member's identity.
  When one member adds everyone at once, 1000 members fit with identities of up to 356 bytes, and
  439 members with identities of 1024 bytes; both are tested to export and import again, as are
  1000 members with identities of 10 bytes. The tree grows as members commit: once every member has
  committed, 1000 members fit with identities of up to about 270 bytes. Joining
  applies the same 512 KiB, so **a larger group made by another implementation cannot be joined**.
  Commits are not checked for the number of members (`process` does not count them), because
  refusing one member's commit would split the group; the 16 MiB parse cap of a commit stands.
  Why the bound is this small: a joiner decodes parts of a Welcome before it can check who sent it,
  so a hostile Welcome costs memory and time on every attempt, although it is `Rejected`. Two bounds
  limit that, the 512 KiB of group information and 2 MiB for the whole Welcome (one for 999 new
  members takes 642,124 bytes at the group information bound). What it costs, measured on a Mac mini
  (release build, memory of the whole process):
  - **Anyone** can pad the list of new members, which is decoded first: about 57 MB and 35 ms.
  - **Someone who holds one of your key packages** can also make you decode a ratchet tree. A tree of
    blank nodes and a padded list, both at their bounds, cost about 176 MB and 0.1 s; other tree
    shapes take about 0.24 s with about 78 MB.
  - A longer Welcome, or a message of another type given to `join`, is refused before it is decoded.
    So is every message given to `process` that is not a `PrivateMessage`. A `PrivateMessage` of
    16 MiB from outside the group costs about 39 MB, itself included, and 2 ms. What a member of the
    group encrypts is decoded in full, up to that 16 MiB cap, before its signature is checked.

  A future post-quantum suite needs a bound of its own, because its tree is several times larger.
  Technically, the group information goes into the HPKE `info` input of the Welcome's encryption,
  so the DHKEM suites MLS uses accept an `info` of up to 512 KiB; the sealed box, `kex` and pairing
  keep 65530. RFC 9180 itself allows far more with HKDF, and the `hpke` crate's 65535-byte limit
  applies only to its SHAKE key derivation, which lunecrypto does not use. The work of one add grows
  with the number of new members times the size of the group: adding 999 members at once hashes
  about 180 MB with identities of 10 bytes and about 520 MB with identities of 356 bytes.
  **A peer still on lunecrypto 1.0.0** cannot join once the group information in the Welcome is over
  65530 bytes, so update every member before a group grows large. Measured with identities of 10
  bytes, that is about 245 members in a group where every member has committed, and about 360 in
  one that a single member filled at once; longer identities reach it with fewer members. 1.0.0
  members already in the group stay in it and can send, receive and commit updates, but cannot add
  members.
- **The conformance harness (decision D96).** `scripts/mls-upstream-check.sh` is not part of the
  gate and needs the network. It clones openmls at tag `openmls-v0.10.0`, proves the clone's `openmls/src`,
  `traits/src` and `openmls_test/src` equal the crates.io packages, builds a shim named
  `openmls_rust_crypto` over lunecrypto's provider (the same `RustCryptoMls` instantiation the
  facade ships, reachable only through a feature, `upstream-harness`, that `cargo xtask boundaries`
  proves is on in no workspace graph), and runs openmls's whole test suite, every KAT included,
  once with the stock provider (the baseline) and once with the shim. Two upstream tests are
  patched, each patch checked by hash. The encryption KAT runs every vector without asking the
  provider which suites it supports, so `scripts/mls-upstream/kat_encryption.patch` adds that
  filter and counts the vectors that ran. One group test compares the whole store through a public
  map that only openmls's own store has, so `scripts/mls-upstream/mls_group.patch` compares
  lunecrypto's store with a method that exists only under the harness feature; what the test
  asserts is the same. The stock provider has two suites that lunecrypto does not support, P256
  (`0x0002`) and P384 (`0x0007`). Their copies of each test are excluded by the full suite name,
  and the run fails if the baseline has no test of an excluded suite; there is no other skip
  list. The shim passes when its passing set is the baseline's minus those names, exactly, with
  at least one test run for each of `0x0001` and `0x0003`, the encryption KAT's count equal to
  the number of `0x0001` and `0x0003` vectors in the file, one `openmls_traits` in the tree, the
  harness lock aligned with the repository's `Cargo.lock`, and the two-provider interop passing
  in both roles, including, for suite `0x0003`, a Welcome whose HPKE `info` is over 65536 bytes
  (D142). A test that fails against the stock provider too is reported as upstream-red, never
  skipped. At the first run (M6 step 0) the baseline passed 912 tests and the shim 641, the 274
  absent names all being P256. The latest result is the log of the `mls-upstream` job in CI and
  is recorded for each milestone when its final tip is run; a change to openmls, the provider or
  the primitives re-runs it.
- **The vendored vectors and their licence (decision D99).** `crypto-basics.json`, the one MLS
  test-vector file the offline gate reads, is vendored under
  `crates/lunecrypto-testkit/vectors/mlswg/` from openmls v0.9.2 (commit
  `8a8f83b4b61fc45f28facec25e914992b3465de6`), together with openmls's `LICENSE` (MIT); the vectors
  originate from the mlswg repository, which states no licence of its own. The manifest records
  the URL, commit and sha256 of both files. The other 18 KAT files need openmls internals and run
  only in the harness, from the clone.
- **openmls can panic on bad input, and lunecrypto does not hide it (decision D98).** The rules
  against `unwrap` and `panic!` bind lunecrypto's code, not openmls's. lunecrypto checks the length
  of every input (at most 1 MiB for a key package, 2 MiB for a Welcome, 16 MiB for a commit or
  another group message) and its message type before parsing, refuses any other as `Rejected`, and
  runs a deterministic mutation test (at least 10,000 single-byte and truncation mutations per input
  kind) that must end in `Ok` or `Err`. A panic found is reported upstream and to the user; it is
  never wrapped in `catch_unwind`. In WebAssembly a panic is an opaque trap that ends the module.
- **What the bindings copy.** The JavaScript binding copies every byte input into a zeroizing
  buffer in wasm memory. The C and Go bindings read the caller's buffer in place (the caller owns
  and wipes it). Bytes the library produces and that are secret (a decrypted plaintext) are copies
  in the caller's memory: `lc_wipe` in C, `lunecrypto.Wipe` in Go, `fill(0)` in JavaScript. In C
  and Go the produced bytes sit in the handle's zeroizing outbox until the next producing call or
  the free; the wrappers read the outbox only after a success status, so a failed call never hands
  out an earlier plaintext. The handle rules are in [bindings](bindings.md).

## Stability at 1.0 (decision D108, D109)

Version 1.0.0 freezes the interfaces and the formats. The public Rust API of `lunecrypto`,
`lunecrypto-core`, `lunecrypto-session` and `lunecrypto-mls`, the C ABI, the Go packages and the
JavaScript/TypeScript surface only gain items in 1.x: a name, a signature or a behaviour that
exists is not removed or changed, and a break needs a new major version. Every wire format is
versioned and frozen: its golden vectors never change, and a change is a new version byte or a new
suite id that readers of the old one can still tell apart. A raised minimum Rust version is a minor
release. What the freeze does not do is audit anything: the unaudited rows above and the
unaudited compositions (D12 sessions, the MLS glue, D118 pairing, which was added after 1.0.0) stay unaudited, and a flaw in a dependency
is fixed by a bump (its own commit and release), never by a quiet change of a format.
The gate enforces this: `cargo xtask api --check` compares the public Rust items, the C header,
the Go packages, the TypeScript declarations and the SHA-256 of every golden file with the
snapshots in `api/`, and with the frozen copy in `api/baseline-1.0.0/`, and fails when anything
frozen is removed or changed.
Known, parked and still possible in a later 1.x without a format change: the stricter parse of
session messages (the "Message bytes are not canonical" item above). The larger MLS group limit
came in 1.1.0 (D142).

## Duplicate hpke (D23)

vodozemac 0.11.2 depends on `hpke` 0.14.1 while lunecrypto pins `hpke` 0.15.1, so two versions
of `hpke` are in the graph (one row each in the table above). `deny.toml` has one `bans.skip`
entry for `hpke@0.14.1`, as vodozemac's transitive dependency only; advisory and license checks
still run on both versions. The skip is dropped when the vodozemac release that lunecrypto pins
depends on `hpke` 0.15. lunecrypto never calls vodozemac's HPKE module.
