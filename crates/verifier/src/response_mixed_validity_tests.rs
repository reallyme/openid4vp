// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    diagnose_authorization_response_with_options, session, AuthorizationResponse,
    CredentialSetQuery, FixtureHolderBindingVerifier, HolderBindingVerificationContext,
    HolderBindingVerifier, PresentationValue, QueryId, ResponseValidationOptions, SessionRecord,
    VerifiedHolderBinding, VerifierError, VerifierErrorReason,
};

struct MixedVerifier;

impl HolderBindingVerifier for MixedVerifier {
    fn verify_holder_binding(
        &self,
        presentation: &PresentationValue,
        context: HolderBindingVerificationContext<'_>,
    ) -> Result<VerifiedHolderBinding, VerifierError> {
        match presentation {
            PresentationValue::Compact(value) if value == "verified-revoked" => {
                Err(VerifierError::new(VerifierErrorReason::CredentialRevoked)
                    .with_sd_jwt_presentation_rejection(true))
            }
            PresentationValue::Compact(value) if value == "unconfirmed-revocation" => {
                Err(VerifierError::new(VerifierErrorReason::CredentialRevoked))
            }
            _ => FixtureHolderBindingVerifier.verify_holder_binding(presentation, context),
        }
    }
}

fn validate(
    session: &SessionRecord,
    response: &AuthorizationResponse,
) -> Result<crate::NonAuthorizingResponseDiagnostics, VerifierError> {
    diagnose_authorization_response_with_options(
        session,
        response,
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&MixedVerifier),
        },
    )
}

#[test]
fn discards_only_after_binding_and_rechecks_required_alternatives() {
    let mut session = session();
    let pid = session.dcql_query.credentials[0].id.clone();
    let mut backup = session.dcql_query.credentials[0].clone();
    backup.id = QueryId::parse("backup").expect("valid fixture query");
    session.dcql_query.credentials.push(backup.clone());
    let response = AuthorizationResponse {
        state: session.state.clone(),
        vp_token: [
            (
                pid.clone(),
                vec![PresentationValue::Compact("valid".into())],
            ),
            (
                backup.id.clone(),
                vec![PresentationValue::Compact("verified-revoked".into())],
            ),
        ]
        .into_iter()
        .collect(),
    };

    session.dcql_query.credential_sets = Some(vec![CredentialSetQuery {
        required: true,
        options: vec![vec![pid.clone()], vec![backup.id.clone()]],
    }]);
    let verified = validate(&session, &response).expect("the surviving alternative is complete");
    assert_eq!(verified.verified_presentations().len(), 1);
    assert_eq!(verified.verified_presentations()[0].query_id(), &pid);

    session.dcql_query.credential_sets = Some(vec![CredentialSetQuery {
        required: true,
        options: vec![vec![pid, backup.id]],
    }]);
    let error = validate(&session, &response).expect_err("a required query lost its only match");
    assert_eq!(error.reason(), VerifierErrorReason::CredentialRevoked);
}

#[test]
fn unconfirmed_binding_and_nonmatching_transport_reject_the_response() {
    let mut session = session();
    let pid = session.dcql_query.credentials[0].id.clone();
    session.dcql_query.credentials[0].multiple = true;
    for (mode, rejected) in [
        (
            reallyme_openid4vp_types::ResponseMode::DirectPost,
            "unconfirmed-revocation",
        ),
        (
            reallyme_openid4vp_types::ResponseMode::DirectPostJwt,
            "verified-revoked",
        ),
    ] {
        session.response_mode = mode;
        let response = AuthorizationResponse::single(
            pid.clone(),
            vec![
                PresentationValue::Compact("valid".into()),
                PresentationValue::Compact(rejected.into()),
            ],
            session.state.clone(),
        )
        .expect("valid fixture response shape");
        let error = validate(&session, &response).expect_err("no presentation may be discarded");
        assert_eq!(error.reason(), VerifierErrorReason::CredentialRevoked);
    }
}
