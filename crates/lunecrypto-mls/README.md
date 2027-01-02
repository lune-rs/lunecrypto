# lunecrypto-mls

MLS (RFC 9420) groups of lunecrypto, over openmls. The glue between lunecrypto and openmls is
lunecrypto's own and is unaudited. MLS groups are not post-quantum.

**Use [`lunecrypto`](https://crates.io/crates/lunecrypto) with the feature `mls` instead.**

The feature `upstream-harness` is for the project's own conformance run against openmls's test
suite. It is unsupported and outside the 1.x freeze.

Audit status of every dependency: the [security page](https://github.com/lune-rs/lunecrypto/blob/main/docs/guide/security.md).

## License

MIT or Apache-2.0, at your option: [LICENSE-MIT](https://github.com/lune-rs/lunecrypto/blob/main/LICENSE-MIT), [LICENSE-APACHE](https://github.com/lune-rs/lunecrypto/blob/main/LICENSE-APACHE).
