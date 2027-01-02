# Releasing

For the maintainer. A version on crates.io is permanent: it can be yanked, never replaced or reused.

## Prepare

- Set the version in `Cargo.toml` (package version and the internal `=` requirements), `Cargo.lock`,
  `bindings/js/package.json` and `bindings/js/README.md`. For a new minor version also set the example
  in `docs/guide/bindings.md`, then run `cargo xtask docs`.
- Write the notes in `docs/releases/<tag>.md`. They do not say that the version is on crates.io
  before it is. The version lines in `README.md` say "released": change them after the upload.

## Release

1. Merge, push `main` and wait for green CI on that commit.
2. Push the annotated tag `v<version>`. It starts two workflows:
   [`release.yml`](../.github/workflows/release.yml) makes the public GitHub release without waiting,
   and [`publish-crates.yml`](../.github/workflows/publish-crates.yml) waits for an approval.
3. Approve the `crates-io` deployment. Only the maintainer approves, never an agent or a script, and
   only a run with a green `check` job on the intended commit.
4. Check the new version on crates.io and docs.rs.

## When it fails

- CI not green yet, or an upload that stopped part-way: re-run the failed jobs (finished crates are
  skipped).
- A fault in the commit: a new patch version, never a moved tag.
- An old run still waiting for approval: reject it, or it may hold back the next one.

A new crate needs a first publish by hand and its own Trusted Publishing setup on crates.io (workflow
`publish-crates.yml`, environment `crates-io`) before a tag includes it.

The automatic crates.io upload has not been used yet; remove this sentence after the first release.
