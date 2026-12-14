// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::WalletAuthorizationRequest;
use reallyme_openid4vp_dcql::{evaluate_query, CredentialCandidate, DcqlError, Evaluation};

/// Evaluate the Verifier's DCQL query against credentials available to the Wallet.
///
/// The resulting matches are inputs to the Wallet's End-User consent flow.
pub fn prepare_consent_data(
    verified_request: &impl WalletAuthorizationRequest,
    candidates: &[CredentialCandidate],
) -> Result<Evaluation, DcqlError> {
    evaluate_query(&verified_request.request().dcql_query, candidates)
}
