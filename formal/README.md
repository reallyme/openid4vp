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

## Rust proofs

Kani checks properties of the production boundaries, including request
authentication, endpoint policy, bounded parsing, credential selection,
holder binding, and verifier session transitions. The
[proof runner](../scripts/check-rust-proofs.sh) discovers each harness and
runs it with the package features selected in CI. The crate-level tests
exercise the same boundaries with concrete inputs.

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
listed package. A timeout leaves the proof incomplete and fails the aggregate check.
With the pinned version installed, use these commands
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
