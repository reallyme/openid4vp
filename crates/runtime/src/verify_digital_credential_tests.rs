// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::super::{
    authorization_request, compact_jwe_dir_a128gcm, dc_api_authorization_response_to_proto,
    encrypted_dc_api_authorization_response_to_proto, pb, DcApiResponseOneof, FixedClock,
    FixtureAuthorizationState, FixtureSessionStore, FixtureSigner, TEST_JWE_KEY,
};
use super::{signed_for, signed_presentation};
use crate::AuthorizationRequestLaunchStoreRecord;
use crate::{
    AuthorizationRequestLaunchStore, DigitalCredentialSession,
    JoseAuthorizationResponseJwtDecryptor, RuntimeError, RuntimeErrorReason,
    SessionBoundDirectJweKeyResolver, VerifierRuntimeConfig, VerifierRuntimeService,
    VerifierSessionStore,
};
use buffa::Message;
use reallyme_openid4vp_dc_api::{DcApiAuthorizationResponse, EncryptedDcApiAuthorizationResponse};
use reallyme_openid4vp_dcql::QueryId;
use reallyme_openid4vp_formats::sd_jwt::SdJwtIssuerKeySource::Resolved;
use reallyme_openid4vp_types::{
    AuthorizationRequestObject, AuthorizationResponse, PresentationValue, ResponseMode,
};
use std::sync::Arc;
use url::Url;

const ORIGIN: &str = "https://rp.example";
const AUDIENCE: &str = "origin:https://rp.example";

impl AuthorizationRequestLaunchStore for FixtureSessionStore {
    fn store_authorization_request_launch(
        &self,
        record: AuthorizationRequestLaunchStoreRecord<'_>,
    ) -> Result<(), RuntimeError> {
        let mut state = self.state.lock().expect("store");
        // The fixture begins with an unused, non-browser slot.
        if record.session_key != "session"
            || !matches!(&*state, FixtureAuthorizationState::Live(v, 0) if v.binding.dc_api_origin.is_none())
        {
            return Err(RuntimeError::new(RuntimeErrorReason::LaunchStoreFailed));
        }
        *state = FixtureAuthorizationState::Live(record.session, 0);
        Ok(())
    }
}

fn request(mode: ResponseMode) -> AuthorizationRequestObject {
    let mut plan = authorization_request();
    plan.response_uri = None;
    plan.response_mode = Some(mode);
    plan.expected_origins = Some(vec![ORIGIN.to_owned()]);
    plan.state = None;
    plan
}

fn service(key: &'static str) -> VerifierRuntimeService {
    let (issuer, _, _) = signed_presentation(0, Resolved);
    VerifierRuntimeService::new(
        VerifierRuntimeConfig::new()
            .with_signer(Arc::new(FixtureSigner))
            .with_holder_binding_verifier(Arc::new(issuer))
            .with_response_jwt_decryptor(Arc::new(JoseAuthorizationResponseJwtDecryptor::new(
                SessionBoundDirectJweKeyResolver::direct_post(&TEST_JWE_KEY, key),
            ))),
    )
}

fn response(mode: ResponseMode, audience: &str, nonce: &str, index: u32, iv: u8) -> Vec<u8> {
    let (_, compact, _) = signed_for(index, Resolved, audience, nonce);
    let data = AuthorizationResponse::single(
        QueryId::parse("pid").expect("query"),
        vec![PresentationValue::Compact(compact)],
        None,
    )
    .expect("valid response");
    let response = if mode == ResponseMode::DcApiJwt {
        let jwt = compact_jwe_dir_a128gcm(
            &TEST_JWE_KEY,
            &[iv; 12],
            &serde_json::to_vec(&data).expect("wallet response"),
        )
        .expect("encrypted response");
        DcApiResponseOneof::Encrypted(Box::new(encrypted_dc_api_authorization_response_to_proto(
            &EncryptedDcApiAuthorizationResponse::new(jwt).expect("compact"),
        )))
    } else {
        DcApiResponseOneof::Plaintext(Box::new(
            dc_api_authorization_response_to_proto(&DcApiAuthorizationResponse { data })
                .expect("mapped response"),
        ))
    };
    pb::DecodeDcApiAuthorizationResponseRequest {
        response: Some(response),
    }
    .try_encode_to_vec()
    .expect("encoded")
}

#[test]
fn authenticated_browser_response_requires_exact_origin_fresh_holder_and_one_live_session() {
    for (mode, other) in [
        (ResponseMode::DcApi, ResponseMode::DcApiJwt),
        (ResponseMode::DcApiJwt, ResponseMode::DcApi),
    ] {
        let verifier = service("session");
        let origin = Url::parse(ORIGIN).expect("origin").origin();
        let store = FixtureSessionStore::new();
        let host = DigitalCredentialSession {
            session_key: "session",
            origin: &origin,

            clock: &FixedClock(10),
        };
        verifier
            .launch_digital_credential(&host, &store, request(mode))
            .expect("signed launch");
        assert!(verifier
            .launch_digital_credential(&host, &store, request(mode))
            .is_err());
        let active = store.load_session("session").expect("session");
        let nonce = &active.binding.nonce;
        assert_ne!(nonce, "0123456789abcdef");
        let wrong = Url::parse("https://other.example").expect("other").origin();
        let valid = response(mode, AUDIENCE, nonce, 0, 44);
        for invalid in [
            response(other, AUDIENCE, nonce, 0, 45),
            response(mode, "x509_san_dns:verifier.example", nonce, 0, 46),
            response(mode, AUDIENCE, "0123456789abcdef", 0, 47),
            response(mode, AUDIENCE, nonce, 1, 48),
            [valid.as_slice(), valid.as_slice()].concat(),
            vec![0u8; 131073],
            Vec::new(),
        ] {
            assert!(verifier
                .complete_digital_credential(&host, &store, &invalid)
                .is_err());
        }
        for unauthorized in [
            DigitalCredentialSession {
                origin: &wrong,
                ..host
            },
            DigitalCredentialSession {
                session_key: "wrong",
                ..host
            },
            DigitalCredentialSession {
                clock: &FixedClock(100),
                ..host
            },
        ] {
            assert!(verifier
                .complete_digital_credential(&unauthorized, &store, &valid)
                .is_err());
        }
        if mode == ResponseMode::DcApiJwt {
            assert!(service("other")
                .complete_digital_credential(&host, &store, &valid)
                .is_err());
        }
        assert!(store.persisted_outcome().is_none());
        verifier
            .complete_digital_credential(&host, &store, &valid)
            .expect("one authorized result");
        let (_, result, _) = store.persisted_outcome().expect("committed");
        assert_eq!(result.presentations().len(), 1);
        assert!(verifier
            .complete_digital_credential(&host, &store, &valid)
            .is_err());
    }
}

#[test]
fn only_a_signed_single_origin_browser_plan_can_launch() {
    let verifier = service("session");
    let origin = Url::parse(ORIGIN).expect("origin").origin();
    let store = FixtureSessionStore::new();
    let host = DigitalCredentialSession {
        session_key: "session",
        origin: &origin,

        clock: &FixedClock(10),
    };
    for origins in [
        None,
        Some(vec![]),
        Some(vec!["https://other.example".to_owned()]),
        Some(vec![ORIGIN.to_owned(), ORIGIN.to_owned()]),
    ] {
        let mut plan = request(ResponseMode::DcApi);
        plan.expected_origins = origins;
        assert!(verifier
            .launch_digital_credential(&host, &store, plan)
            .is_err());
    }
    let mut plan = request(ResponseMode::DcApi);
    plan.state = Some("fedcba9876543210".to_owned());
    assert!(verifier
        .launch_digital_credential(&host, &store, plan)
        .is_err());
    assert!(verifier
        .launch_digital_credential(&host, &store, request(ResponseMode::DirectPost))
        .is_err());
    let mut plan = request(ResponseMode::DcApi);
    plan.dcql_query.credentials[0].require_cryptographic_holder_binding = false;
    assert!(verifier
        .launch_digital_credential(&host, &store, plan)
        .is_err());
    let insecure = Url::parse("http://rp.example").expect("other").origin();
    assert!(verifier
        .launch_digital_credential(
            &DigitalCredentialSession {
                origin: &insecure,
                ..host
            },
            &store,
            request(ResponseMode::DcApi)
        )
        .is_err());
    assert!(store
        .load_session("session")
        .expect("unused")
        .binding
        .dc_api_origin
        .is_none());
}
