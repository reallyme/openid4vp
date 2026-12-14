// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::session;
use crate::{
    diagnose_authorization_response_with_options, HolderBindingClaims,
    HolderBindingVerificationContext, HolderBindingVerifier, ResponseValidationOptions,
    TransactionDataBinding, VerifiedDisclosureSet, VerifiedHolderBinding, VerifiedTrustProvenance,
    VerifierError, VerifierErrorReason,
};
use reallyme_openid4vp_dcql::QueryId;
use reallyme_openid4vp_types::{
    AuthorizationResponse, PresentationValue, TransactionDataHashAlgorithm,
};
use std::collections::BTreeMap;
use zeroize::Zeroize;

#[test]
fn response_requires_ordered_authenticated_digests_for_each_query() {
    use TransactionDataHashAlgorithm::Sha256;

    let mut session = session();
    let pid = QueryId::parse("pid").expect("test query id is valid");
    let address = QueryId::parse("address").expect("test query id is valid");
    let mut address_query = session.dcql_query.credentials[0].clone();
    address_query.id = address.clone();
    session.dcql_query.credentials.push(address_query);
    session.binding.transaction_data_bindings = [
        (pid.clone(), [7; 32]),
        (address.clone(), [9; 32]),
        (pid.clone(), [8; 32]),
    ]
    .into_iter()
    .map(|(query_id, digest)| TransactionDataBinding {
        query_id,
        algorithm: Sha256,
        digest,
    })
    .collect();
    // Both queries are present in the response. Each proof must use its own
    // projection of the retained transaction order.
    let response = AuthorizationResponse {
        vp_token: BTreeMap::from([
            (pid, vec![PresentationValue::Compact("pid".to_owned())]),
            (
                address,
                vec![PresentationValue::Compact("address".to_owned())],
            ),
        ]),
        state: session.state.clone(),
    };

    for (digests, algorithm, expected_error) in [
        (vec![[7; 32], [8; 32]], None, None),
        (vec![[7; 32], [8; 32]], Some(Sha256), None),
        (
            vec![[8; 32], [7; 32]],
            None,
            Some(VerifierErrorReason::InvalidBinding),
        ),
        (
            vec![[7; 32], [9; 32]],
            None,
            Some(VerifierErrorReason::InvalidBinding),
        ),
        (
            vec![[7; 32]],
            None,
            Some(VerifierErrorReason::InvalidBinding),
        ),
        (
            vec![[7; 32], [8; 32], [9; 32]],
            Some(Sha256),
            Some(VerifierErrorReason::InvalidBinding),
        ),
    ] {
        let verifier = TransactionClaimsVerifier { digests, algorithm };
        let result = diagnose_authorization_response_with_options(
            &session,
            &response,
            10,
            ResponseValidationOptions {
                holder_binding_verifier: Some(&verifier),
            },
        );
        assert_eq!(result.err().map(VerifierError::reason), expected_error);
    }
}

struct TransactionClaimsVerifier {
    digests: Vec<[u8; 32]>,
    algorithm: Option<TransactionDataHashAlgorithm>,
}

impl Drop for TransactionClaimsVerifier {
    fn drop(&mut self) {
        self.digests.zeroize();
    }
}

impl HolderBindingVerifier for TransactionClaimsVerifier {
    fn verify_holder_binding(
        &self,
        _presentation: &PresentationValue,
        context: HolderBindingVerificationContext<'_>,
    ) -> Result<VerifiedHolderBinding, VerifierError> {
        let (digests, algorithm) = match context.credential_query().id.as_str() {
            "pid" => (self.digests.clone(), self.algorithm),
            "address" => (vec![[9; 32]], Some(TransactionDataHashAlgorithm::Sha256)),
            _ => return Err(VerifierError::new(VerifierErrorReason::InvalidBinding)),
        };
        Ok(VerifiedHolderBinding::new(
            HolderBindingClaims {
                audience: vec!["x509_san_dns:verifier.example".to_owned()],
                nonce: "0123456789abcdef".to_owned(),
                expiration_unix: 90,
                issued_at_unix: 10,
                sd_hash: None,
                transaction_data_hashes: digests,
                transaction_data_hashes_alg: algorithm,
            },
            VerifiedDisclosureSet::Derived,
            VerifiedTrustProvenance::VerifiedDerivedProof,
        ))
    }
}
