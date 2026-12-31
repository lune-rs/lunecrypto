//! lunecrypto-testkit — test support shared by the workspace: deterministic test Rngs,
//! generic contract suites, and runners over the vendored upstream test vectors.
//! Never published.
//!
//! - [`rng`]: [`rng::FixedRng`] (frozen algorithm; goldens depend on it),
//!   [`rng::FailingRng`], [`rng::CountingRng`].
//! - [`contract`]: suites generic over the core SPI traits. A backend's integration test
//!   instantiates each suite for its own types.
//! - [`wycheproof`], [`acvp`], [`blake3_vectors`], [`xwing`] and [`argon2_kat`]: runners that consume every case of a
//!   vendored vector file and end by checking their totals against the file.
//! - [`hmac_rfc`]: the published HMAC-SHA-1 and HMAC-SHA-512 cases of RFC 2202 and RFC 4231.
//! - [`hpke_vectors`]: the parser of the two HPKE vector files; its runners are in the
//!   backend adapter's tests, which call the adapter's inner functions (D55).
//! - [`vectors`]: where the vendored files live.
//! - [`cross_language`]: the library-written vector file that the Rust, C, Go and JS
//!   bindings all run (D63).
//!
//! Pattern for M2: a new algorithm adds one `contract` function (or a case in an existing
//! one), one runner over its vector file, and one integration test in the backend that
//! calls both.

pub mod acvp;
pub mod argon2_kat;
pub mod blake3_vectors;
pub mod contract;
pub mod cross_language;
pub mod goldens;
pub mod hmac_rfc;
pub mod hpke_vectors;
pub mod rng;
pub mod vectors;
pub mod wycheproof;
pub mod xwing;
