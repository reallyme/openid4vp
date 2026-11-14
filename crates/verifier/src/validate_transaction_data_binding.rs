// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_dcql::QueryId;
use reallyme_openid4vp_types::TransactionDataHashAlgorithm;
use subtle::ConstantTimeEq;

use crate::{HolderBindingClaims, RequestBinding, VerifierError, VerifierErrorReason};

pub(crate) fn validate_transaction_data_binding(
    binding: &RequestBinding,
    query_id: &QueryId,
    claims: &HolderBindingClaims,
) -> Result<(), VerifierError> {
    validate_ordered_transaction_data(
        binding.transaction_data_bindings.iter().map(|binding| {
            (
                binding.query_id.as_str(),
                binding.algorithm,
                &binding.digest,
            )
        }),
        query_id.as_str(),
        &claims.transaction_data_hashes,
        claims.transaction_data_hashes_alg,
    )
}

fn validate_ordered_transaction_data<'a>(
    retained: impl IntoIterator<Item = (&'a str, TransactionDataHashAlgorithm, &'a [u8; 32])>,
    selected_query: &str,
    claimed_digests: &[[u8; 32]],
    claimed_algorithm: Option<TransactionDataHashAlgorithm>,
) -> Result<(), VerifierError> {
    // OpenID4VP defines SHA-256 as the default when the proof omits the
    // algorithm member. An explicit value must still match every ordered item.
    let effective_algorithm = claimed_algorithm.unwrap_or(TransactionDataHashAlgorithm::Sha256);
    let mut claimed = claimed_digests.iter();
    let mut has_retained_digest = false;

    // Only a retained row for this query consumes a holder digest. Walking
    // both sequences in order preserves duplicates and detects missing entries.
    for (retained_query, algorithm, digest) in retained {
        if retained_query != selected_query {
            continue;
        }
        let Some(actual) = claimed.next() else {
            return Err(invalid_binding());
        };
        if algorithm != effective_algorithm || !bool::from(actual.ct_eq(digest)) {
            return Err(invalid_binding());
        }
        has_retained_digest = true;
    }
    if claimed.next().is_some() || (!has_retained_digest && claimed_algorithm.is_some()) {
        return Err(invalid_binding());
    }
    Ok(())
}

fn invalid_binding() -> VerifierError {
    VerifierError::new(VerifierErrorReason::InvalidBinding)
}

#[cfg(kani)]
#[path = "transaction_data_binding_proofs.rs"]
mod proofs;
