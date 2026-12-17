// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DCQL query model, validation, and wallet-side evaluation.
//!
//! The crate intentionally has no OpenID4VP transport dependencies. It models
//! the OpenID4VP 1.0 final DCQL structures and evaluates them against an
//! injected inventory of wallet credentials.
//!
//! Serde implementations in this crate exist only for bounded internal
//! protocol parsing. They are not stable SDK DTO contracts. Cross-language and
//! SDK boundaries use the generated DCQL messages and the bounded protobuf codec.

mod define_evaluation_source;
mod error;
mod evaluate;
mod evaluate_source;
mod match_authority_source;
mod model;
mod model_debug;
mod path;
mod validate;
mod zeroize_json;

pub use define_evaluation_source::{
    CredentialQuerySelection, CredentialQuerySource, QueryEvaluationBudget, QueryEvaluationWork,
    TrustedAuthority,
};
pub use error::{DcqlError, DcqlErrorReason};
pub use evaluate::{
    credential_satisfies_query, evaluate_query, evaluate_query_with_types, sd_jwt_satisfies_query,
    validate_query_selection, CredentialCandidate, CredentialMatch, CredentialSelection,
    Evaluation, EvaluationCredential, SelectedClaims,
};
pub use evaluate_source::{
    evaluate_credential_source, explain_credential_source_match, CredentialMismatch,
    CredentialSourceMatch,
};
pub use model::{
    ClaimQuery, ClaimSet, ClaimValue, ClaimsPath, ClaimsPathComponent, CredentialFormat,
    CredentialQuery, CredentialSetQuery, DcqlQuery, QueryId, TrustedAuthorityQuery,
    MAX_DCQL_JSON_BYTES,
};
pub use path::{process_json_claims_path, ProcessedClaimValues};
pub use validate::{validate_credential_query, validate_query};
