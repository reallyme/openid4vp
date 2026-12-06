# Rust Publishing

This repository owns the versioned OpenID4VP schema, generated Rust protobuf
bindings, strict proto/domain codecs, Rust-native protocol logic, and
framework-neutral protocol adapters. The crates are versioned in lockstep; a
published leaf crate is an implementation boundary, not an independently
versioned compatibility promise.

## Package Ownership

The following Rust crates are the complete approved crates.io publish set for
the current release:

| Package | Owner | Public role |
| --- | --- | --- |
| `reallyme-openid4vp-proto` | `reallyme/openid4vp` | Canonical generated message and ProtoJSON contract. |
| `reallyme-openid4vp-dcql` | `reallyme/openid4vp` | Standalone DCQL validation and evaluation. |
| `reallyme-openid4vp-types` | `reallyme/openid4vp` | Rust-native validated OpenID4VP domain types. |
| `reallyme-openid4vp-dc-api` | `reallyme/openid4vp` | Digital Credentials API and ISO/IEC 18013-7 handover types. |
| `reallyme-openid4vp-formats` | `reallyme/openid4vp` | Wallet presentation-format adapters. |
| `reallyme-openid4vp-wallet` | `reallyme/openid4vp` | Wallet request verification and response construction boundary. |
| `reallyme-openid4vp-profiles` | `reallyme/openid4vp` | Shared OpenID4VP presentation-profile adapter. |
| `reallyme-openid4vp-verifier` | `reallyme/openid4vp` | Verifier request and response validation boundary. |
| `reallyme-openid4vp-http` | `reallyme/openid4vp` | Framework-neutral HTTP transport adapter traits. |
| `reallyme-openid4vp-proto-codec` | `reallyme/openid4vp` | Strict protobuf/domain conversion boundary. |
| `reallyme-openid4vp-runtime` | `reallyme/openid4vp` | Runtime protobuf operations and transport adapters. |
| `reallyme-openid4vp` | `reallyme/openid4vp` | Public feature-gated protocol facade. |

The conformance and fuzz packages remain `publish = false`. Swift,
Kotlin/Android, FFI/JNI, and
application-facing SDK facades—including the `@reallyme/identity`
TypeScript/Wasm package—belong to `reallyme/identity`; they consume this
repository's generated contract and must not redefine its DTOs.

The transport-neutral service declarations live beside the message schema.
This workspace contains no Connect transport implementation. Platform-facing
clients and SDK facades consume the generated messages without redefining their
fields or JSON representation.

## Release Order

The exact release order is enforced by release tooling:

1. `reallyme-openid4vp-proto` 0.4.3
2. `reallyme-openid4vp-dcql` 0.4.3
3. `reallyme-openid4vp-types` 0.4.3
4. `reallyme-openid4vp-dc-api` 0.4.3
5. `reallyme-openid4vp-formats` 0.4.3
6. `reallyme-openid4vp-wallet` 0.4.3
7. `reallyme-openid4vp-profiles` 0.4.3
8. `reallyme-openid4vp-verifier` 0.4.3
9. `reallyme-openid4vp-http` 0.4.3
10. `reallyme-openid4vp-proto-codec` 0.4.3
11. `reallyme-openid4vp-runtime` 0.4.3
12. `reallyme-openid4vp` 0.4.3

Adding or publishing any other crate requires a separately reviewed policy and
release-tooling change. Cargo metadata alone cannot expand the publish set.

## Current Gate

The manifests accept compatible patch releases from SSI 0.8.4, JOSE 0.8.3, COSE 0.5.2,
Codec 0.4.7, Crypto 0.5.3, and ZK API 0.4.2. The reviewed lockfile selections are listed under
[registry dependency constraints](#registry-dependency-constraints).

The approved release set is the 12 packages listed above. They must pass package-local
inspection, generated-source freshness where applicable, and locked dry-run
verification. Open sourcing the repository does not itself upload or release a
crate.

Every external dependency selected by the lockfiles must be available in the
crates.io index before package preflight. The Buffa runtime and types stay on
the exact protobuf generator release. The release gate rejects source
checkouts, local patches, and Git substitutions.

The conformance and fuzz packages retain `publish = false`. The release inspector rejects
an unexpected publishable package, an unapproved version, a public crate whose
`rust-version` is not `1.100`, or a different publication order.

Before changing a publish flag, require all of the following:

```sh
scripts/check-openid4vp-format.sh
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
node scripts/check-proto-first-boundaries.mjs
cargo fetch --locked
# v0.9.17: https://github.com/reallyme/release-readiness/releases/tag/v0.9.17
RELEASE_READINESS_PUBLIC_REPO=true \
  npm exec --yes --package=github:reallyme/release-readiness#a7af720ced150139e99c8655d160c89c25ee6fdc -- \
  reallyme-release-readiness
RELEASE_VERSION=0.4.3 node scripts/publish-crates-in-order.mjs inspect --allow-dirty
```

The inspector derives dependency order from Cargo metadata and runs a locked
crates.io dry run for the approved workspace crates. Cargo builds them against
candidate workspace dependencies in its temporary registry overlay. The
inspector then materializes the archives, lists their files, and checks each
extracted package with all features, including compilation of its test
targets. CI and release preflight run the same command without `--allow-dirty`.

## Publication

The two-workflow release process binds publication to reviewed source and
package bytes:

1. Commit the release version to every workspace package manifest, all internal
   dependency requirements, both lockfiles, and the default version displayed
   by **Crates Package Preflight**. Only the 12 approved public crates are
   packaged and uploaded.
2. Push that exact commit to `main`.
3. Dispatch **Crates Package Preflight** with the release version and full
   source SHA.
4. Review the successful package summary, the exact archived `.crate` files,
   their SHA-256 hashes, and the GitHub provenance attestations. The preflight
   also records the shared CI receipt and the exact first-attempt CI and
   secret-scan run IDs that validated the release commit. Protobuf and bounded
   fuzz checks belong to the shared CI run.
5. Dispatch **Crates.io Release** with the version and source SHA from the
   successful preflight summary.
6. The release verifies provenance and archive bytes, creates or verifies the
   immutable `reallyme-openid4vp-v<version>` tag and a draft GitHub release,
   then publishes the reviewed bytes in dependency order.
7. After all crates are downloaded back from crates.io and verified
   byte-for-byte, the workflow attaches the attestation, reviewed archives,
   and publication ledger and finalizes the GitHub release.

Both dispatches take a version and source SHA. The release checks the supplied
version against the public manifests and requires a successful first-attempt
preflight. A changed commit or version requires a new preflight.

Publication uses the `crates-io` GitHub environment as the credential boundary.
Store the narrowly scoped crates.io token only as the environment secret named
`CARGO_REGISTRY_TOKEN`. Only the publish job enters that environment, after the
exact commit and reviewed package evidence have been verified. The workflow
deliberately does not request an OIDC token and does not use crates.io Trusted Publishing.
The token must never be stored in repository configuration, caches, logs, or
release artifacts.

For local review only:

```sh
RELEASE_VERSION=0.4.3 node scripts/publish-crates-in-order.mjs order
RELEASE_VERSION=0.4.3 node scripts/publish-crates-in-order.mjs inspect --allow-dirty
review_tools=$(mktemp -d)
python3 -m venv "$review_tools"
"$review_tools/bin/python" -m pip install --only-binary=:all: --require-hashes \
  -r scripts/protobuf-requirements.lock
OPENID4VP_RELEASE_PYTHON="$review_tools/bin/python" node --test scripts/*.test.mjs
```

Local inspection is not release authorization. An already-published version is
accepted only when its crates.io archive is byte-for-byte identical to the
reviewed preflight archive. The credential-bearing job re-verifies the
attestation, regenerates each crate, and rejects any size or SHA-256 mismatch
before every upload attempt. The preflight attestation and publication ledger
use the release protobuf schema and retain their established JSON layouts.
The atomic publication ledger records pending,
attempting, newly published, and verified-existing states so a partial registry
release can be recovered without accepting different source bytes.

## Registry dependency constraints

The 0.4.3 lockfiles resolve SSI 0.8.4, JOSE 0.8.3, COSE 0.5.2, Codec 0.4.7,
Crypto 0.5.3, ReallyMe Buffa 0.1.3, and ZK API 0.4.2.
The public crates support Rust 1.100. Release tooling uses Rust 1.100.1.

The table records upstream constraints on the reviewed dependency graph.
The release checks audit both lockfiles against RustSec independently.

| Retained release | Latest stable | Published constraint |
| --- | --- | --- |
| `allocator-api2 0.2.22` | `0.4.0` | `hashbrown 0.17.2` requires `^0.2.9`. |
| `asn1-rs-derive 0.6.0` | `0.7.0` | `asn1-rs 0.7.2` requires `^0.6`. |
| `asn1-rs-impl 0.2.0` | `0.3.0` | `asn1-rs 0.7.2` requires `^0.2`. |
| `base-x 0.2.11` | `0.3.0` | `multibase 0.9.3` requires `^0.2.7`. |
| `const-str 0.4.3` | `1.1.0` | `base256emoji 1.0.2` requires `^0.4.3`. |
| `constant_time_eq 0.4.2` | `0.6.2` | `blake2b_simd 1.0.5` and `blake2s_simd 1.0.5` require `^0.4.2`. |
| `crypto-common 0.1.7` | `0.2.2` | `digest 0.10.7` requires `^0.1.3`. |
| `digest 0.10.7` | `0.11.3` | `ark-ff 0.6.0` and `ark-serialize 0.6.0` require `^0.10`. |
| `educe 0.6.0` | `0.8.2` | `ark-ec 0.6.0` requires `^0.6.0`. |
| `generic-array 0.14.7` | `1.4.5` | `crypto-common 0.1.7` requires exactly `0.14.7`, which also excludes `0.14.9`. |
| `getrandom 0.2.17` | `0.4.3` | `rand_core 0.6.4` requires `^0.2`. |
| `itertools 0.14.0` | `0.15.0` | `ark-ec 0.6.0` requires `^0.14`. |
| `nom 7.1.3` | `8.0.0` | `x509-parser 0.18.1` requires `^7.0`. |
| `num-bigint 0.4.8` | `0.5.1` | `ark-ff 0.6.0` requires `^0.4`. |
| `r-efi 6.0.0` | `7.2.0` | `getrandom 0.4.3` requires `^6`. |
| `rand 0.8.8` | `0.10.4` | `ark-std 0.6.0` requires `^0.8`. |
| `rand_chacha 0.3.1` | `0.10.0` | `rand 0.8.8` requires `^0.3.0`. |
| `rand_core 0.6.4` | `0.10.1` | `rand 0.8.8` requires `^0.6.0`. |
| `rusticata-macros 4.1.0` | `5.0.0` | `x509-parser 0.18.1` requires `^4.0`. |
| `sha3 0.11.0` | `0.12.0` | `multihash-codetable 0.2.2` requires `^0.11`. |
| `syn 2.0.119` | `3.0.10` | `zeroize_derive 1.5.0` and upstream macros require `^2`. |
| `synstructure 0.13.2` | `0.14.0` | `asn1-rs-derive 0.6.0` requires `^0.13`. |
| `wasi 0.11.1+wasi-snapshot-preview1` | `0.14.7+wasi-0.2.4` | `getrandom 0.2.17` requires `^0.11`. |
