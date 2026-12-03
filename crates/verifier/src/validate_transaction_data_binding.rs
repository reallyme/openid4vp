// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_dcql::QueryId;
use reallyme_openid4vp_types::TransactionDataHashAlgorithm;

use crate::compare_secret::constant_time_bytes_eq;
use crate::{HolderBindingClaims, RequestBinding, VerifierError, VerifierErrorReason};

pub(crate) fn validate_transaction_data_binding(
    binding: &RequestBinding,
    query_id: &QueryId,
    claims: &HolderBindingClaims,
) -> Result<(), VerifierError> {
    validate_ordered_transaction_digests(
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

pub(crate) fn validate_ordered_transaction_digests<'a>(
    retained: impl IntoIterator<Item = (&'a str, TransactionDataHashAlgorithm, &'a [u8; 32])>,
    selected_query: &str,
    claimed_digests: &[[u8; 32]],
    claimed_algorithm: Option<TransactionDataHashAlgorithm>,
) -> Result<(), VerifierError> {
    validate_ordered_transaction_data(
        retained,
        selected_query,
        claimed_digests,
        claimed_algorithm,
        |actual, expected| constant_time_bytes_eq(actual, expected),
    )
}

// Keep ordering and query selection independent of how digest equality is
// established so the proof can explore every sequence with a small domain.
fn validate_ordered_transaction_data<'a, D: 'a>(
    retained: impl IntoIterator<Item = (&'a str, TransactionDataHashAlgorithm, &'a D)>,
    selected_query: &str,
    claimed_digests: &[D],
    claimed_algorithm: Option<TransactionDataHashAlgorithm>,
    digest_matches: impl Fn(&D, &D) -> bool,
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
        if algorithm != effective_algorithm || !digest_matches(actual, digest) {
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
#[path = "transaction_data_binding_proof_tests.rs"]
mod proofs;
