# Formal Verification

The models cover OpenID4VP protocol composition and verifier state transitions.
Conformance vectors, property tests, and fuzzing exercise concrete parsers,
cryptographic adapters, and wire encodings.

## Models

| Model | Scope | Checked properties |
| --- | --- | --- |
| [`tamarin/openid4vp_session_binding.spthy`](tamarin/openid4vp_session_binding.spthy) | Signed Request Object, holder-bound presentation, verifier session consumption, and hosted `request_uri` | Wallet presentation follows authentication of the exact Request Object context. Acceptance requires a wallet presentation for the exact retained tuple or prior holder-key compromise. A verifier session cannot accept twice, and a hosted Request Object can be fetched repeatedly. |
| [`tla/VerifierSessionStore.tla`](tla/VerifierSessionStore.tla) | Atomic verifier-session reservation, release, commit, and browser follow-back | Current lease required for release and commit, same-session validation receipt, at most one immutable commit, and one-time redemption bound to the initiating browser and deadline |

The Tamarin model uses symbolic signatures with a trusted verifier signing
key. It includes reachability lemmas for honest acceptance and repeatable
Request Object retrieval. The holder signature authenticates the nonce,
audience, and credential. The verifier checks the outer session routing
and response state separately.

## Rust Proofs

The [wallet subject-binding harness](../crates/wallet/src/jar_client_identifier_proof_tests.rs)
checks the production trust requirement used by the shared signed Request
Object authorization path. Kani checks every supported prefix and the
missing identifier case, with and without a matching trust subject. DID and
federation require a match at this gate. Separate checks enforce the trust
requirements for the other prefixes.

[Wallet regression tests](../crates/wallet/src/jar_tests.rs) exercise exact
subject and prefix matching through direct and transported signed requests.

The [inline transport harness](../crates/wallet/src/transport_proof_tests.rs)
checks all parsed identifier prefixes, missing and malformed identifiers,
metadata-reference and wallet-nonce presence, and both settings of the
deployment signature policy. Inline classification requires explicit
permission and refuses signed trust profiles, the reserved browser-origin
prefix, metadata references, and wallet nonces.
The [unsigned DC API harness](../crates/wallet/src/unsigned_dc_api_request_proof_tests.rs)
checks all response modes and combinations of endpoint, wallet nonce, and
metadata-reference presence. Only the two browser response modes may use the
unsigned receipt path, with no explicit endpoint, POST wallet nonce, or
metadata reference. The harnesses cover the wallet policy decisions.
[Parser tests](../crates/dc-api/src/request_tests.rs) separately check that the
unsigned DC API protocol rejects a `request` wrapper and continues to ignore
`client_id` and `expected_origins` as required by Appendix A.2.

The [retrieved Request Object harnesses](../crates/wallet/src/jar_transport_binding_proof_tests.rs)
check the exact full wire `client_id` and both value and presence of
`wallet_nonce` before the wallet issues a verified request receipt.
The client identifier model varies both fields among two prefixed
identifiers and an unprefixed variant. The nonce comparison checks
arbitrary byte strings up to 17 bytes. [Wallet regressions](../crates/wallet/src/jar_tests.rs)
exercise these checks on the signed-request transport.

The [HTTP peer-binding harness](../crates/http/src/resolve_request_uri_proof_tests.rs)
checks that the approved DNS answers are all in the configured network class
and that the observed connection used one of those exact addresses. It
models up to three answers drawn from two public addresses, a private
address, and loopback. [HTTP regressions](../crates/http/src/resolve_request_uri_tests.rs)
cover the production DNS answer budget, IPv6 policy, an unapproved public
peer, and a reported redirect.

The [verifier holder-binding harness](../crates/verifier/src/holder_binding_proof_tests.rs)
checks the gate that binds decoded holder-proof claims to the retained session.
The proof requires a nonempty nonce that exactly matches the retained nonce
and an audience entry equal to the full wire client identifier, or
`origin:<browser origin>` when the session has a DC API origin. It uses an
X.509 client identifier and an HTTPS browser origin with a nondefault port,
lists of zero to three modeled audience values, a symbolic 16-byte retained
nonce, and symbolic proof nonces of zero to 16 bytes. The proof covers the
claim comparison. [Response tests](../crates/verifier/src/response_tests.rs)
exercise the call from response validation with a fixture that supplies
authenticated claims. Expiration, cryptographic verification, response
state, and transaction-data binding are outside this harness.

The [response state harness](../crates/verifier/src/response_state_proof_tests.rs)
checks the production gate that compares the retained session `state`
with the response `state`. Both may be absent. When both are present, the
retained value must meet the minimum length and OAuth binding syntax and the
response must echo it byte for byte. Either one-sided omission returns
`SessionMismatch`. Kani checks the length, presence, and exact comparison
gate for independent byte sequences from zero to 17 bytes. This covers
both sides of the 16-byte minimum and an otherwise exact echo with extra
bytes. [Response tests](../crates/verifier/src/response_tests.rs)
exercise the full validator, including the retained value's syntax check.

The [transaction-data harnesses](../crates/verifier/src/transaction_data_binding_proof_tests.rs)
check that authenticated holder-proof digests equal the retained sequence
for the selected credential query in order, count, and bytes. The sequence
harness models two query IDs, up to three retained rows, and up to three
claimed digests using small symbolic identifiers to represent digest equality. The
byte comparison harness checks a single pair of arbitrary 32-byte digests
through the production constant-time comparison. The proofs cover
interleaved queries, duplicate digests, and
rejection of reordered, missing, extra, and cross-query digests. SHA-256
is the supported algorithm. Omitting the claim uses that default when the
query has retained digests. With no retained digests for the selected query,
the digest list must be empty and the algorithm claim must be absent.
The [SD-JWT algorithm harness](../crates/formats/src/transaction_data_algorithm_proof_tests.rs)
checks that an explicit wire name yields typed SHA-256 evidence only when
it is exactly `sha-256`, using arbitrary byte strings up to eight bytes.
[Response tests](../crates/verifier/src/response_transaction_data_tests.rs)
exercise the production path with two credential queries and fixture claims
from the format-verifier boundary. Hash computation and signature verification
are outside the harness.

The ZK response envelope has one transaction-digest slot. The
[ZK digest harness](../crates/verifier/src/zk_transaction_data_proof_tests.rs)
models three rows with arbitrary 32-byte digests. The selected query gets
no digest for zero matching rows, the exact bytes for one match, and an error
for multiple matches even when they carry identical bytes. The
[ZK issuer-status harness](../crates/verifier/src/zk_issuer_status_freshness_proof_tests.rs)
checks that the signed refresh deadline and local maximum age are exclusive,
that future observations are rejected, and that an overflowing deadline
fails closed. Both signature admission and reuse of retained status apply
the same freshness check. [Status regressions](../crates/verifier/src/zk_holder_binding_common_credential_root_status_tests.rs)
exercise the check before the rollback floor can be advanced.

The [DCQL selection harness](../crates/dcql/src/query_selection_proof_tests.rs)
checks the credential-query coverage rule shared by wallet selection and
verifier response validation. Its independent reference forms every union
obtained by choosing one complete alternative per required set and checks
whether the selected IDs contain one of those unions. It models three known
IDs, one unknown ID, and either no credential sets or two sets with two
nonempty alternatives each. Required flags, alternatives, and selections
vary independently. Without sets, all three known IDs must be selected.
Unknown IDs are rejected even when the required sets are satisfied.
The proof covers selection coverage for validated queries. Credential
contents and claim evidence are checked by the format adapters.

The SD-JWT proofs cover the query check after the adapter verifies the issuer
signature, disclosure digests, and Key Binding JWT. The adapter takes holder
binding from the authenticated issuer payload's `cnf.jwk` and uses the
resolved claims and credential type from the verified presentation. The
[DCQL requirement harnesses](../crates/dcql/src/credential_requirements_proof_tests.rs)
check the shared matcher with symbolic format, holder-binding, type, and
claim match results, including a two-claim alternative. Separate harnesses
check propagation of evaluation errors, missing claim paths,
resolved-value matching with boolean constraints and null values, and
[exact credential-type membership](../crates/dcql/src/sd_jwt_metadata_proof_tests.rs)
in a three-entry allowlist model. JSON path traversal and signature verification
are exercised by the [signed SD-JWT regression](../crates/formats/src/sd_jwt_query_tests.rs)
with a missing disclosure, a satisfiable alternative, a JSON type mismatch,
and a different requested format.

The [mdoc harnesses](../crates/verifier/src/mdoc_query_evidence_proof_tests.rs)
check the verifier's query gate after issuer and device authentication.
One checks exact document type across zero, one, or two verified documents.
The other models up to two required paths and two issuer-authenticated
disclosures. Each required namespace and element must come from the same
disclosure on document zero. Queries with claim-set alternatives, value
constraints, or trusted-authority constraints fail closed. The models
exercise prefix and case variants of identifier strings. [mdoc verifier
tests](../crates/verifier/src/mdoc_holder_binding_tests.rs) exercise the
mapping from query and verification-result fields to those checks.

The [mdoc transcript harnesses](../crates/verifier/src/mdoc_session_transcript_proof_tests.rs)
check selection of the exact retained request fields for every response mode.
Direct post uses the full wire client identifier, nonce, and response URI.
DC API uses the browser origin and nonce. The key slot requires the retained
32-byte JWK thumbprint in JWT modes and CBOR null in plaintext modes.
The comparison harness checks all bytes at the canonical redirect and DC API
transcript lengths and supplied lengths from zero through 61 bytes. Acceptance
requires the supplied and independently rebuilt bytes to equal the retained
transcript. [Verifier regressions](../crates/verifier/src/mdoc_holder_binding_tests.rs)
exercise the actual CBOR encoder and SHA-256 with the published encrypted
vectors and independently encoded plaintext counterparts.
[OpenID4VP Appendix B.2.6](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#appendix-B.2.6)

The [wallet response harness](../crates/wallet/src/build_authorization_response_proof_tests.rs)
checks how the builder moves validated pairs into the typed `vp_token`
that JSON serialization consumes. It models up to three presentations,
two query IDs, and independent verification and coverage decisions. A
successful response contains exactly the validated keys and per-key
values, preserving input order and duplicates. A rejected presentation
or failed coverage returns an error before the response becomes available
for serialization. The [serialization regression](../crates/wallet/src/build_authorization_response_tests.rs)
tests the full builder with an adapter that checks exact transaction data
in request order. It checks canonical JSON bytes and ordinary JSON for
interleaved compact and JSON-native presentations. Kani checks the typed
handoff with bounded groups and modeled verification outcomes. The
regression exercises the production map and JSON encoders.

The [wallet encryption harnesses](../crates/wallet/src/response_encryption_proof_tests.rs)
check the mode gate shared by JWE encryption and mdoc key thumbprinting.
They cover every response mode and omission. Only `direct_post.jwt` and
`dc_api.jwt` reach encryption preparation. The key-selection model covers
zero to three candidates with symbolic usability and identifier equality.
It checks that missing, invalid, or duplicate identifiers reject the whole
set before key decoding and that the first usable key supplies its exact
identifier. The recipient model uses arbitrary 32-byte coordinates and
checks that JWE and RFC 7638 thumbprinting draw from the same SEC1 point.
[Encryption regressions](../crates/wallet/src/encrypt_authorization_response_with_jose_tests.rs)
exercise real ECDH-ES decryption, protected `kid` validation, and the
handover thumbprint for both JWT modes. They also compare thumbprinting
against the OpenID4VP mdoc handover example.

The hosted `direct_post.jwt` proofs cover the runtime after form decoding.
The [body harness](../crates/runtime/src/direct_post_jwt_body_proof_tests.rs)
rejects plaintext `vp_token` and mixed success/error envelopes. The
[hosted session harness](../crates/runtime/src/direct_post_jwt_session_proof_tests.rs)
passes the same route key to session reservation and the decryption
context. Missing hosted context or a failed reservation prevents decryption.
The [direct JWE resolver harness](../crates/runtime/src/direct_jwe_key_scope_proof_tests.rs)
requires an exact scope match before passing key material to JOSE.
The [error state harness](../crates/runtime/src/authorization_error_state_proof_tests.rs)
checks exact byte and presence matching for state values up to 17 bytes,
including both omissions and either one-sided omission.
[Runtime regressions](../crates/runtime/src/verify_runtime_jwt_tests.rs)
exercise percent-decoded and duplicate form fields, the permitted plaintext
error fallback, and real JWE decryption with a protected `kid` that names
a different session. Host-provided resolvers receive the verified route
context and enforce their own key-storage policy.

The [request-binding freshness harness](../crates/verifier/src/binding_freshness_proof_tests.rs)
checks all three independent 64-bit timestamps. The clock and request time
must be nonzero. The request time may equal the verification time, which
must strictly precede expiry. [Binding tests](../crates/verifier/src/binding_tests.rs)
exercise the concrete endpoint validators.

The [protobuf operation harness](../crates/proto-codec/src/operation_boundary_proof_tests.rs)
checks the shared admission gate after binary or ProtoJSON decoding. It
covers arbitrary 32-bit versions, missing operations, reserved authorization
operations, and normalization failures. Only present non-authorizing
operations in version 1 reach normalization. [Wire regressions](../crates/proto-codec/tests/operation_tests.rs)
exercise both encodings with an Authorization Response operation.

The JOSE adapter checks that each trust receipt authorizes the same key bytes
passed to JWS verification. Its Kani harnesses exercise the production
comparisons and their acceptance conditions.

| Harness | Checked property |
| --- | --- |
| [DID and federation](../crates/wallet/src/client_identifier_binding_proof_tests.rs) | An exact subject match and equality of both SHA-256 key digests are required. Kani checks arbitrary 32-byte digests and both subject-match outcomes. |
| [Verifier attestation](../crates/wallet/src/verifier_attestation_proof_tests.rs) | The confirmation key matches the verification key and the clock is nonzero and strictly before expiration. Kani checks arbitrary key bytes and lengths through 65 bytes and arbitrary modeled clock values. |
| [X.509 leaf key](../crates/wallet/src/endpoint_binding_digest_proof_tests.rs) | The verification key is nonempty and exactly equals the trusted leaf key. Kani checks arbitrary key bytes and lengths through 65 bytes. |

The 65-byte bound covers compressed and uncompressed SEC1 P-256 key lengths.
The key harnesses verify functional equality and rejection conditions.
[JOSE regression tests](../crates/wallet/src/verify_signed_request_object_signing_key_tests.rs)
exercise correctly signed requests with matching and mismatched receipts.

The wallet checks verifier attestation claims after signature verification
when the Request Object uses the `verifier_attestation` prefix. The
[claim binding harness](../crates/wallet/src/verifier_attestation_proof_tests.rs)
checks that the unprefixed signed client identifier equals the attestation
subject and that a present `redirect_uris` claim requires a signed
`redirect_uri` that exactly equals a list entry. Kani models optional claim
presence, symbolic claim lengths and bytes up to four bytes, and lists of
one to three entries. [Signed Request Object tests](../crates/wallet/src/verify_signed_request_object_attestation_tests.rs)
check full URIs, transport parity, and the distinction between `redirect_uri`
and `response_uri`. The attestation issuer, signature, and key authentication
are supplied by the host verifier. The separate key harness above checks
confirmation key equality and expiration in the JOSE adapter.

The [X.509 chain harness](../crates/wallet/src/endpoint_binding_chain_proof_tests.rs)
checks the comparison required before the wallet issues an X.509 trust receipt.
The trusted chain and the decoded signed `x5c` chain must have the same number
of certificates and identical DER bytes in leaf-first order. Kani models all
chain lengths from one to eight, the production count limit, with arbitrary
certificate bytes and lengths from one to eight bytes per certificate.
[Signed Request Object tests](../crates/wallet/src/verify_signed_request_object_x509_chain_tests.rs)
exercise the JOSE integration with exact, substituted, reordered, omitted, and
appended certificates while keeping the leaf and signing key fixed. The
substitution changes the final byte of an intermediate at the production
per-certificate size limit. Signature verification, certificate path
validation, trust resolution, and timing behavior are outside these proofs.

## Session Store Model

The TLC configuration explores three sessions, two workers, two browser
bindings, and up to two distinct leases per session. One session exposes its
result immediately upon commit. The other two require follow-back with
different browsers. The model explores stale and cross-session leases,
cross-session validation receipts, wrong-browser redemption, and expiration
before or after commit.

Each TLA+ action models one atomic operation of
[`VerifierSessionStore`](../crates/runtime/src/consume_verifier_session.rs).
A failed commit is a state-preserving step. A response code represents a
unique lookup of the committed row. The clock is abstracted as an event that
closes a session's redemption window. The model treats validation receipts as
authentic inputs from the runtime and assumes atomic, durable adapter
operations. Concrete storage, restart recovery, lease and code generation,
and exact timestamp comparisons require adapter tests. The repository's
[runtime follow-back tests](../crates/runtime/src/verify_runtime_follow_back_tests.rs)
exercise successful redemption, wrong-browser and replay rejection,
expiration, and retry after atomic commit failure through the HTTP entry
point with a test store.

The plain and encrypted direct-post handlers use the same
[reservation flow](../crates/runtime/src/handle_direct_post.rs).
The [transition harnesses](../crates/runtime/src/response_session_transitions_proof_tests.rs)
check the runtime sequence for symbolic validation, commit, and release
outcomes. The flow maps to the model as follows.

| Model operation | Runtime behavior |
| --- | --- |
| `Reserve` | The store returns a fresh lease and its retained session snapshot. A snapshot that differs from the route's loaded session is released before validation. |
| `Commit` | Validation uses the reserved snapshot. Only a successful validation can reach commit, which uses that same lease and its session to publish the result and response code. |
| `CommitError` then `Release` | A failing commit leaves the row unchanged by contract. The runtime asks the store to release the same lease. Decryption, validation, and success-response preparation failures go directly to release. A store error during release is returned to the caller. |
| `HoldsReservation` | Both release and commit require the active lease ID. The test store covers an old lease against a new lease for the same snapshot, followed by a successful commit with the current lease. |

The durable commit precedes delivery of the HTTP response and optional
evidence recording. Those operations cannot reopen a committed session.

## Checking

From the repository root, use Tamarin 1.12.0 and Maude 3.5.1 on `PATH`,
and a Java runtime with [TLA+ tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4).
Set `TLA2TOOLS_JAR` to the path of the downloaded `tla2tools.jar`.

```sh
scripts/check-formal-models.sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar scripts/check-verifier-session-store.sh
```

The [formal CI job](../.github/workflows/ci.yml) verifies tool downloads by
SHA-256 and runs both commands. Tamarin must verify its six expected lemmas.
TLC must finish exploring the configured state space with all invariants and
temporal properties satisfied.

The Rust proof jobs use [Kani 0.68.0](https://github.com/model-checking/kani/releases/tag/kani-0.68.0)
and its pinned compiler. They discover and run every harness in each
listed package. Wallet and verifier each have a 50-minute job budget
because their X.509 and mdoc checks dominate solver time. Other packages
have 30 minutes including tool setup. The aggregate check requires every
package to succeed. A timeout leaves the proof incomplete and fails the
aggregate check. With the pinned version installed, use these commands
from the repository root.

```sh
cargo kani -p reallyme-openid4vp-wallet --features jose
cargo kani -p reallyme-openid4vp-verifier
cargo kani -p reallyme-openid4vp-formats
cargo kani -p reallyme-openid4vp-http
cargo kani -p reallyme-openid4vp-dcql
cargo kani -p reallyme-openid4vp-runtime
cargo kani -p reallyme-openid4vp-proto-codec
```

## Deployment Proof Obligations

Check the concrete durable `VerifierSessionStore` against the model once the
adapter and its persistence semantics are available. Cover concurrent updates,
crash recovery, and cancellation or lease expiry when supported by the adapter.

The wallet host owns user consent. Its proof needs to bind approval to the
verifier, request, and permitted claims, check that the actual presentation
discloses only the approved scope, and enforce single-use approval where
required. The protocol response builder checks the supplied presentations
against the retained request and transaction data.

The concrete HTTP fetcher must connect only to approved addresses, enforce
the body limit while streaming, disable redirects, preserve the URI host for
TLS verification, and report the actual connected peer. The protocol checks
use that reported peer.
