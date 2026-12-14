<div align="center">

# ReallyMe OpenID4VP

**OpenID4VP infrastructure for verifiers, wallets, and EUDI ecosystems**

[![OpenID4VP 1.0 Final](https://img.shields.io/badge/OpenID4VP-1.0%20Final-0f766e)](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html)
[![HAIP 1.0 Final](https://img.shields.io/badge/HAIP-1.0%20Final-0f766e)](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html)
[![crates.io](https://img.shields.io/crates/v/reallyme-openid4vp.svg)](https://crates.io/crates/reallyme-openid4vp)
[![MSRV](https://img.shields.io/badge/MSRV-1.100-475569)](Cargo.toml)
[![Security Policy](https://img.shields.io/badge/security-policy-0f766e)](SECURITY.md)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

Identity · [SSI](https://github.com/reallyme/ssi) · [OpenID4VCI](https://github.com/reallyme/openid4vci) · **OpenID4VP** · Wallet · [ZK](https://github.com/reallyme/zk)

</div>

`reallyme-openid4vp` provides the protocol infrastructure for presenting digital
credentials using **OpenID for Verifiable Presentations 1.0 (OpenID4VP)** and
the **OpenID4VC High Assurance Interoperability Profile (HAIP) 1.0**.

It supports both sides of the presentation exchange: verifiers that construct
presentation requests and validate presentation responses, and wallets that
validate requests, evaluate DCQL queries, select credentials, and prepare
presentations.

The protocol core is independent of HTTP frameworks, persistence, key
management, network access, and platform SDKs. Those capabilities are supplied
through explicit interfaces, keeping the protocol core portable across server,
native, and WebAssembly environments.

## Quick start

For direct DCQL validation and wallet-side evaluation, add the standalone crate.

```toml
[dependencies]
reallyme-openid4vp-dcql = "0.5.0"
serde_json = "1"
```

The parser treats the Verifier's DCQL query as untrusted input. The evaluator
matches it against the Wallet's credential inventory for End-User review.

```rust
use reallyme_openid4vp_dcql::{
    evaluate_query, CredentialCandidate, CredentialFormat, DcqlError, DcqlQuery,
    EvaluationCredential,
};
use serde_json::{json, Map};

fn main() -> Result<(), DcqlError> {
    let query = DcqlQuery::from_json_slice(
        br#"{
          "credentials": [{
            "id": "pid",
            "format": "dc+sd-jwt",
            "meta": {"vct_values": ["https://credentials.example/pid"]}
          }]
        }"#,
    )?;
    let candidate = CredentialCandidate {
        id: EvaluationCredential::new("wallet-credential".to_owned())?,
        format: CredentialFormat::new(CredentialFormat::DC_SD_JWT.to_owned())?,
        meta: Map::from_iter([(
            "vct_values".to_owned(),
            json!(["https://credentials.example/pid"]),
        )]),
        claims: json!({"age_over_18": true}),
        // This candidate can produce a cryptographic Holder Binding proof.
        cryptographic_holder_binding: true,
    };
    let _evaluation = evaluate_query(&query, &[candidate])?;
    Ok(())
}
```

## Capabilities

| Area | Support |
| --- | --- |
| Protocol | OpenID4VP 1.0 Final |
| Security profile | HAIP 1.0 Final |
| Protocol endpoints | Verifier and Wallet |
| Query language | DCQL |
| Response modes | `direct_post` and `direct_post.jwt` |
| Credential formats | SD-JWT VC and mdoc through ReallyMe SSI |
| Request security | JAR, `request_uri`, transaction data, client identifier prefixes, and verifier attestation |
| Digital Credentials API | Browser API and ISO/IEC 18013-7 handover |
| Platforms | Native Rust and `wasm32-unknown-unknown` |
| Interfaces | Rust APIs, protobuf operations, ProtoJSON, and optional HTTP framing |

The Verifier requests and validates presentations. The Holder uses the Wallet
to manage and present credentials, and the Wallet obtains the End-User's consent
for disclosure. The Credential Issuer issues credentials whose claims describe
a credential subject. Holder Binding, also called Key Binding, demonstrates
legitimate possession under the presentation format's rules.
[OpenID4VP 1.0 terminology](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-2) ·
[User consent](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-15.1)

In EUDI Wallet registration, the wallet user controls the wallet unit. A
wallet-relying party relies on wallet units to provide services and can act as
the Verifier in an OpenID4VP exchange.
[Commission Implementing Regulation (EU) 2025/848, Article 2](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A32025R0848)

## Architecture

```text
                                 ReallyMe Identity
                              application-facing SDKs
                                         │
                                         ▼
┌──────────────────────┐  ┌──────────────────────────────┐
│ Host capabilities    │  │ ReallyMe OpenID4VP           │
│ network/HTTP runtime ├─►│ verifier · wallet · profiles │
│ storage · keys · UI  │  │ HTTP framing · protobuf      │
│ trust evidence       │  └──────────────┬───────────────┘
└──────────────────────┘                 │
                                         ▼
                                   ReallyMe SSI
                      credentials · status · trust primitives
```

Credential-format primitives, identity envelopes, claims, status, and trust
primitives are provided by [`reallyme/ssi`](https://github.com/reallyme/ssi).
COSE and JOSE structures are provided by
[`reallyme/cose`](https://github.com/reallyme/cose) and
[`reallyme/jose`](https://github.com/reallyme/jose), while cryptographic
operations are provided by
[`reallyme/crypto`](https://github.com/reallyme/crypto). Wallet inventory,
consent, lifecycle, persistence policy, durable presentation state, and audit
policy are owned by ReallyMe Wallet.

Optional HTTP adapters provide OpenID4VP routing and framing. Hosts inject
the network client, storage, key access, and trust evidence.

Generated protobuf messages and generated ProtoJSON form the stable transport
contract consumed by ReallyMe Identity. JSON-native protocol values such as
DCQL and presentation payloads remain canonical JSON bytes inside those
messages. ReallyMe Identity owns platform packaging and composes the Rust
components into application-facing SDKs.

### Security properties

Request Object verification is network-free. Hosts resolve external metadata
and inject trusted keys, verifier-attestation evidence, and metadata-reference
evidence. Service hosts also own key resolution for encrypted responses; the
protocol engine does not acquire ambient network or keystore access.

Successful HTTP verification crosses a typed durable-store boundary and
returns only a single-use `response_code`; the legacy caller-owned proto
validation operation is retained for wire compatibility but rejects
authorization. The Digital Credentials API request boundary is available,
but response authorization is not enabled without the server-owned session
lifecycle required for authorization. Constrained mdoc queries and responses
without proven `SessionTranscript` inputs also fail closed.

ZK-enabled products compose their prover and linked-library verifier outside
this repository. For direct or private credential presentations, the wallet
passes an API-owned five-proof package through
`prepare_zk_presentation_from_status_qualified_bundle` with a verified request
receipt. The verifier injects `ZkHolderBindingVerifier` with claim and
issuer-status proof verifiers, trusted issuer keys, and an independently
authenticated current issuer-status authority. It verifies the four claim
proofs, the fifth issuer-signed validity and hidden-index status proof, their
exact credential join, the active nonce, audience, transaction data, and the
verifier clock. A missing proof or verifier fails closed. Separate
verified bundles remain separate disclosures: the response verifier does not
currently establish that all bundles used one private persona. The typed
verified claim offers a compatible-session presenting-key comparison for
Identity composition; a false result is inconclusive when transaction data,
expiry, profile, or hash lane differs.

## Which layer should I use?

| Goal | Start here |
| --- | --- |
| Build an application with ReallyMe | Use the application-facing ReallyMe Identity SDK. |
| Own wallet state, consent, lifecycle, persistence policy, and audit policy | Use ReallyMe Wallet. |
| Evaluate DCQL in a Rust service | Use `reallyme-openid4vp-dcql`. |
| Validate or generate OpenID4VP wire documents | Use `reallyme-openid4vp-types`. |
| Integrate the canonical protobuf contract | Use `reallyme-openid4vp-proto`. |
| Integrate wallet-side request verification and response construction | Use `reallyme-openid4vp-wallet`. |
| Compose the complete Rust protocol surface | Use the feature-gated `reallyme-openid4vp` facade. |
| Integrate one focused verifier, profile, transport, codec, or runtime boundary | Use its corresponding `reallyme-openid4vp-*` crate. |

## Repository structure

| Path | Purpose |
| --- | --- |
| `crates/openid4vp` | Feature-gated Rust facade and SDK-facing policy surface. |
| `crates/dcql` | Standalone DCQL model, validation, and evaluation engine. |
| `crates/types` | Final request, response, metadata, transaction, and problem types. |
| `crates/verifier` | Verifier request, session, response, and injected format-verification boundary. |
| `crates/wallet` | Wallet request parsing, trust evidence, and validation boundaries. |
| `crates/dc-api` | Digital Credentials API and ISO/IEC 18013-7 handover support. |
| `crates/formats` | Presentation-format adapters for SD-JWT VC, mdoc, and ZK entries. |
| `crates/profiles` | HAIP and eIDAS-aligned presentation profiles. |
| `crates/proto`, `crates/proto-codec` | Canonical generated contracts and bounded domain mappings. |
| `crates/runtime`, `crates/http` | Transport-neutral operations and optional HTTP framing. |
| `conformance`, `formal`, `vectors` | Executable evidence, symbolic session models, and portable fixtures. |

### Package availability

The crates.io publication surface contains exactly these packages:

| Package | Purpose |
| --- | --- |
| [`reallyme-openid4vp-dcql`](https://crates.io/crates/reallyme-openid4vp-dcql) | Bounded DCQL model, validation, and wallet-side evaluation. |
| [`reallyme-openid4vp-types`](https://crates.io/crates/reallyme-openid4vp-types) | Validated OpenID4VP 1.0 wire types and protocol errors. |
| [`reallyme-openid4vp-proto`](https://crates.io/crates/reallyme-openid4vp-proto) | Canonical generated protobuf and ProtoJSON contract. |
| [`reallyme-openid4vp-dc-api`](https://crates.io/crates/reallyme-openid4vp-dc-api) | Digital Credentials API and ISO/IEC 18013-7 handover types. |
| [`reallyme-openid4vp-formats`](https://crates.io/crates/reallyme-openid4vp-formats) | Wallet presentation-format adapters and validation boundaries. |
| [`reallyme-openid4vp-wallet`](https://crates.io/crates/reallyme-openid4vp-wallet) | Wallet-side request verification and response construction. |
| [`reallyme-openid4vp-profiles`](https://crates.io/crates/reallyme-openid4vp-profiles) | Shared presentation profiles. |
| [`reallyme-openid4vp-verifier`](https://crates.io/crates/reallyme-openid4vp-verifier) | Verifier request and response validation boundary. |
| [`reallyme-openid4vp-http`](https://crates.io/crates/reallyme-openid4vp-http) | Framework-neutral HTTP transport adapter traits. |
| [`reallyme-openid4vp-proto-codec`](https://crates.io/crates/reallyme-openid4vp-proto-codec) | Strict protobuf/domain conversion boundary. |
| [`reallyme-openid4vp-runtime`](https://crates.io/crates/reallyme-openid4vp-runtime) | Runtime protobuf operations and transport adapters. |
| [`reallyme-openid4vp`](https://crates.io/crates/reallyme-openid4vp) | Feature-gated facade for coherent protocol composition. |

The conformance and fuzz packages are workspace tooling with publishing disabled.

## Conformance

The repository targets the OpenID4VP 1.0 final specification and the HAIP 1.0
Final Specification.
Conformance coverage includes verifier and wallet profiles across SD-JWT VC,
ISO mDL, `direct_post.jwt`, and `dc_api.jwt`.

Testing includes OIDF role adapters, reusable vectors and requirement maps,
EUDI/EWC fixtures, negative cases, property tests, coverage-instrumented fuzz
targets, and symbolic session models. This is engineering coverage, not a
claim of an OpenID Foundation certification.

The [conformance runbook](conformance/README.md) documents live-suite execution,
the pinned OIDF suite revision, and downstream orchestration boundaries. The
[formal verification suite](formal/README.md) covers symbolic session binding,
repeatable Request Object retrieval, and the verifier session-store contract
for replay prevention and browser follow-back.

## Documentation

| Topic | Reference |
| --- | --- |
| Specification coverage and verification | [Compliance map](contracts/compliance-map.md) |
| Security and privacy analysis | [Threat model](docs/threat-model.md) |
| Platform DTO and fixture contract | [Platform binding contract](docs/platform-binding-contract.md) |

## Development

Development, release packaging, and primary CI use the pinned Rust 1.100.1
toolchain in `rust-toolchain.toml`. The twelve public crates declare Rust 1.100
as their minimum supported version; a separate job checks the exact publish
set at that version.

Both Cargo lockfiles record the selected releases and checksums for registry
dependencies. CI verifies locked resolution for the library and fuzz workspaces.

Run the repository gate and core workspace checks before submitting changes:

```sh
scripts/check-openid4vp-format.sh
cargo fetch --locked
# v0.9.18: https://github.com/reallyme/release-readiness/tree/v0.9.18
RELEASE_READINESS_PUBLIC_REPO=true \
  npm exec --yes --package=github:reallyme/release-readiness#edded9c6625f9fca72dd523fa900989e261f8a5d -- \
  reallyme-release-readiness
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo check --target wasm32-unknown-unknown --no-default-features --features wasm \
  -p reallyme-openid4vp-types \
  -p reallyme-openid4vp-dc-api \
  -p reallyme-openid4vp-formats \
  -p reallyme-openid4vp-verifier \
  -p reallyme-openid4vp-wallet \
  -p reallyme-openid4vp-proto-codec \
  -p reallyme-openid4vp-runtime \
  -p reallyme-openid4vp
cargo deny check
```

ReallyMe Identity composes these Rust libraries into its combined Wasm build
and owns the application-facing `@reallyme/identity` package.

Protobuf changes also require the generated-freshness gate. Run the checks in
[formal verification](formal/README.md) when changing the formal models.

For release verification, run `node scripts/publish-crates-in-order.mjs inspect`.
Package preflight checks the locked dependency graph and lists and tests the
normalized archives. The release workflow verifies the approved archives before
uploading them to crates.io with the repository's registry token.

## Security

Follow the [security policy](SECURITY.md) when reporting a vulnerability. Do
not include credentials, presentation payloads, private keys, access tokens, or
production wallet and verifier data in reports.

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.

Third-party material retains its own terms and notices. The
[conformance guide](conformance/README.md#eudi-and-ewc-references) identifies the
upstream sources used for interoperability coverage.

## Copyright and Trademarks

Copyright © 2026 by ReallyMe Technologies Limited.

The ReallyMe trademark is owned by ReallyMe LLC.
