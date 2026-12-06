# Changelog

## 0.4.3

- Support deployment-selected ML-DSA-87 issuer authentication for mdoc.
  Use the retained DCQL document type to select the issuer profile and
  preserve the independent opt-in for mDL age matching.
- Verify EUDI coverage against compiled test harnesses. Exercise final-spec
  DCQL selection and the wallet's EWC Direct Post response construction.
- Verify normalized workspace crates together in a locked Cargo dry run.

## 0.4.2

- Retain authenticated SD-JWT X.509 issuer evidence through holder-binding
  verification and the runtime’s committed authorization response. The receipt
  contains the leaf-first DER chain, signed credential expiry, trusted
  observation time, and the exclusive freshness deadline when status was
  verified. Credentials at or past their signed expiry have no active receipt.
- Expose the SHA-256 digest of the exact issuer-signed compact JWS. The digest
  stays stable across different disclosures and fresh holder proofs for that
  issuer-signed credential.
- Use SSI 0.8.4, JOSE 0.8.3, COSE 0.5.2, Codec 0.4.7, Crypto 0.5.3,
  and ZK API 0.4.2 as the dependency minimums.
- Use Release Readiness 0.9.17 to enforce explicit caret requirements while
  keeping the Buffa lockfiles aligned with the exact protobuf generator.

## 0.4.1

- Retain the authenticated DID client identifier and the SHA-256 digest of the
  request-signing key in the verified Wallet Request Object. Applications can
  bind disclosure policy to that receipt.
- Verify that a signed native Direct Post request produces the existing
  authorization response with the requested presentation and state.
- Allow compatible patch releases of SSI and ZK API while retaining the
  reviewed versions in both lockfiles.
- Run the release privacy check after the source checkout so workspace cleanup
  cannot remove its runner.

## 0.4.0

- Generate the release attestation, publication ledger, conformance vector
  metadata, and ISO transport evidence contracts from protobuf. Retain the
  existing JSON formats and opaque protocol test inputs.
- Use protobuf contracts for OIDF runner results, profile policy, and CI
  evidence. The Rust holder-binding JSON API uses ProtoJSON, including arrays
  for audiences and base64 strings for transaction-data digests.
- Share the verifier evidence export, certification index, and wallet conformance
  launch contracts with the Python driver through generated protobuf descriptors.
  Preserve the deployed control-plane JSON spellings. The Rust
  `ProblemDetails` and `ProblemKind` serializers use canonical protobuf enum names.
- Adopt Release Readiness 0.9.13 for shared CI and exact-source release receipts.
- Use published SSI 0.8.0, JOSE 0.8.0, COSE 0.5.1, Codec 0.4.7, Crypto 0.5.1,
  and ZK API 0.4.1. Wallet and verifier integrations use the backend-neutral
  persona credential evidence interfaces from the ZK API.
- Replace direct upstream Buffa dependencies and generators with ReallyMe
  Buffa 0.1.3. Generate guarded owners and borrowed views natively, enforce
  strict ProtoJSON, and retire the local post-generation hardener.
- Raise the public-crate MSRV to Rust 1.100 and pin the maintainer toolchain
  to 1.100.1. Public cryptographic dependency types follow the upgraded crates.
- Refresh both Cargo lockfiles, OIDF Python hashes, reference-source pins,
  workflow actions and build-tool pins. Mark changed upstream test mappings
  for review without asserting unverified coverage.
- Update the Jiff family to 1.1.0 and replace the yanked `pin-project-lite`
  0.2.18 with 0.2.19 in the workspace lockfile.
- Keep Kani harnesses in separate test source files and verify proof receipts
  for complete harness execution and satisfied cover properties.

## 0.3.0

- Enforce final-spec nonce and state syntax, transaction-data query binding,
  verifier key-ID uniqueness, and complete encryption-capability validation.
- Validate DCQL format advertisements and the final-spec algorithm capability
  shapes before accepting or signing Request Objects.
- Add the `verifier_info` request field with strict empty-array handling and
  per-signature binding for multi-signed requests. Retain authenticated X.509
  signer provenance and ignore unauthenticated requester identity fields in
  unsigned Digital Credentials API requests.
- Add structural ETSI TS 119 472-2 registration checks. Signature, registration
  status, requester association, and disclosure authorization remain host
  responsibilities.
- Add ZK bundle and common-credential-root presentation adapters with request
  binding, issuer-validity policy, authenticated status, and rollback-floor
  interfaces. The adapters use ZK API 0.3.0.
- Retain verifier-owned request timestamps and apply endpoint-specific form
  limits to presentation responses.
- Update the credential and cryptographic dependency baseline, including SSI
  0.6.1 and COSE 0.2.10. Raise the minimum supported Rust version to 1.99.
- Update OIDF compatibility coverage to the pinned `release-v5.3.4` suite and
  strengthen executable EUDI coverage and claims-path regression cases.

The 0.3 release updates the Rust ZK adapter APIs and the JSON presentation
format. Each proof stage identifies its artifact digest by construction,
using the `artifact_identity` member in the JSON presentation. Protobuf
retains the original manifest digest, proof, and public input tags and adds a
separate artifact-set digest field. Regenerate platform bindings from the 0.3
schema before using artifact-set presentations.
