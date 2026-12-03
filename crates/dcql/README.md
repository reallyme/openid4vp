# ReallyMe OpenID4VP DCQL

Standalone Rust model, validator, and evaluation engine for Digital Credentials
Query Language as used by OpenID4VP 1.0 final.

This crate is intentionally protocol-focused: it validates DCQL structures,
evaluates credential-query matches, and reports typed errors without depending
on wallet storage, verifier transport, JOSE, credential envelopes, or ZK
backends.

## Authenticated format sources

`evaluate_credential_source` accepts a borrowed `CredentialQuerySource` after
its format adapter authenticates the actual credential. It reuses DCQL metadata,
path/reference validation and complete claim-set selection without requiring a
credential JSON tree. A `QueryEvaluationBudget` spans all credentials in a
response, and callback work cannot replenish an exhausted budget. A successful
selection exposes only the selected query claims; it is not an issuer-trust or
cryptographic receipt.

Authority values reach the source as typed, canonical AKI bytes or trust-list /
federation identifiers. The source must match independent authenticated evidence.
Missing evidence does not match, and selection hints never replace issuer trust.

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
