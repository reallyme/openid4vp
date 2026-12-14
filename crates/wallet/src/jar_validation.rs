// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Validate wallet-enforced OpenID4VP Request Object claims.
pub fn validate_wallet_request_object(
    request: &AuthorizationRequestObject,
    expected_origin: Option<&str>,
    now_unix: u64,
) -> Result<(), WalletError> {
    validate_wallet_request_object_with_transaction_data_policy(
        request,
        expected_origin,
        now_unix,
        WalletTransactionDataPolicy::deny_all(),
    )
}

/// Validate a Request Object with an explicit transaction-data allowlist.
pub fn validate_wallet_request_object_with_transaction_data_policy(
    request: &AuthorizationRequestObject,
    expected_origin: Option<&str>,
    now_unix: u64,
    transaction_data_policy: WalletTransactionDataPolicy<'_>,
) -> Result<(), WalletError> {
    let evidence = WalletRequestTrustEvidence::default();
    validate_wallet_request_object_with_evidence_and_transaction_data_policy(
        request,
        expected_origin,
        now_unix,
        &evidence,
        transaction_data_policy,
    )
}

/// Validate wallet-enforced OpenID4VP Request Object claims with trust evidence.
pub fn validate_wallet_request_object_with_trust(
    request: &AuthorizationRequestObject,
    expected_origin: Option<&str>,
    now_unix: u64,
    verifier_attestation: Option<&VerifiedVerifierAttestation>,
    request_signing_public_key: &[u8],
) -> Result<(), WalletError> {
    if let Some(attestation) = verifier_attestation {
        validate_verifier_attestation_binding(
            request,
            attestation,
            request_signing_public_key,
            now_unix,
        )?;
    }
    let evidence = WalletRequestTrustEvidence {
        client_identifier_binding: None,
        verifier_attestation: verifier_attestation.cloned(),
        client_metadata_reference: None,
        x509_certificate_binding: None,
    };
    validate_wallet_request_object_with_evidence(request, expected_origin, now_unix, &evidence)
}

/// Validate wallet-enforced OpenID4VP Request Object claims with trust evidence.
pub fn validate_wallet_request_object_with_evidence(
    request: &AuthorizationRequestObject,
    expected_origin: Option<&str>,
    now_unix: u64,
    evidence: &WalletRequestTrustEvidence,
) -> Result<(), WalletError> {
    validate_wallet_request_object_with_evidence_and_transaction_data_policy(
        request,
        expected_origin,
        now_unix,
        evidence,
        WalletTransactionDataPolicy::deny_all(),
    )
}

/// Validate wallet claims, trust evidence, and application transaction semantics.
pub fn validate_wallet_request_object_with_evidence_and_transaction_data_policy(
    request: &AuthorizationRequestObject,
    expected_origin: Option<&str>,
    now_unix: u64,
    evidence: &WalletRequestTrustEvidence,
    transaction_data_policy: WalletTransactionDataPolicy<'_>,
) -> Result<(), WalletError> {
    validate_wallet_request_object_with_evidence_and_policies(
        request,
        expected_origin,
        now_unix,
        evidence,
        WalletRequestTemporalPolicy::production(),
        transaction_data_policy,
    )
}

fn validate_wallet_request_object_with_evidence_and_policies(
    request: &AuthorizationRequestObject,
    expected_origin: Option<&str>,
    now_unix: u64,
    evidence: &WalletRequestTrustEvidence,
    temporal_policy: WalletRequestTemporalPolicy,
    transaction_data_policy: WalletTransactionDataPolicy<'_>,
) -> Result<(), WalletError> {
    let Some(client_id) = request.client_id.as_ref() else {
        return Err(WalletError::new(
            WalletErrorReason::InvalidClientIdentifierPrefix,
        ));
    };

    match client_id.prefix() {
        ClientIdentifierPrefix::None => {
            let policy = WalletClientIdentifierPolicy::production();
            if !policy.pre_registered_supported() {
                return Err(WalletError::new(
                    WalletErrorReason::UnsupportedClientIdentifierMode,
                ));
            }
        }
        ClientIdentifierPrefix::Origin => {
            return Err(WalletError::new(
                WalletErrorReason::UnsupportedClientIdentifierMode,
            ));
        }
        ClientIdentifierPrefix::RedirectUri => {
            return Err(WalletError::new(
                WalletErrorReason::InvalidClientIdentifierPrefix,
            ));
        }
        ClientIdentifierPrefix::OpenIdFederation
        | ClientIdentifierPrefix::DecentralizedIdentifier => {}
        ClientIdentifierPrefix::X509SanDns | ClientIdentifierPrefix::X509Hash => {}
        ClientIdentifierPrefix::VerifierAttestation => {
            let Some(attestation) = evidence.verifier_attestation.as_ref() else {
                return Err(WalletError::new(
                    WalletErrorReason::InvalidVerifierAttestation,
                ));
            };
            validate_verifier_attestation_claim_binding(request, attestation)?;
        }
    }
    validate_response_endpoint_binding(
        request,
        client_id,
        evidence.x509_certificate_binding.as_ref(),
    )?;

    if request.exp.is_some_and(|exp| exp <= now_unix) {
        return Err(WalletError::new(WalletErrorReason::RequestObjectExpired));
    }

    if request.nonce.is_empty()
        || reallyme_openid4vp_types::validate_oauth_binding_value(&request.nonce).is_err()
        || (!matches!(
            request.response_mode,
            Some(reallyme_openid4vp_types::ResponseMode::DcApi | reallyme_openid4vp_types::ResponseMode::DcApiJwt)
        ) && request.state.as_deref().is_some_and(|state| {
            reallyme_openid4vp_types::validate_oauth_binding_value(state).is_err()
        }))
    {
        return Err(WalletError::new(WalletErrorReason::InvalidRequestObject));
    }

    reallyme_openid4vp_dcql::validate_query(&request.dcql_query)
        .map_err(|_| WalletError::new(WalletErrorReason::InvalidRequestObject))?;

    if let Some(entries) = request.verifier_info.as_ref() {
        if entries.is_empty()
            || entries.len() > reallyme_openid4vp_types::MAX_VERIFIER_INFO_ENTRIES
        {
            return Err(WalletError::new(WalletErrorReason::InvalidRequestObject));
        }
        for entry in entries {
            entry
                .validate()
                .map_err(|_| WalletError::new(WalletErrorReason::InvalidRequestObject))?;
            if entry.credential_ids().is_some_and(|ids| {
                ids.iter().any(|id| {
                    !request
                        .dcql_query
                        .credentials
                        .iter()
                        .any(|query| query.id.as_str() == id)
                })
            }) {
                return Err(WalletError::new(WalletErrorReason::InvalidRequestObject));
            }
        }
    }

    if let Some(iat) = request.iat {
        let latest_iat = now_unix
            .checked_add(temporal_policy.max_future_iat_skew_seconds)
            .ok_or_else(|| WalletError::new(WalletErrorReason::InvalidRequestObject))?;
        if iat > latest_iat {
            return Err(WalletError::new(
                WalletErrorReason::RequestObjectIssuedInFuture,
            ));
        }
    }

    transaction_data_policy.validate(request)?;

    validate_client_metadata_reference_binding(
        request,
        evidence.client_metadata_reference.as_ref(),
        now_unix,
    )?;
    let effective_metadata = request.client_metadata.as_ref().or_else(|| {
        request
            .client_metadata_uri
            .as_ref()
            .and(evidence.client_metadata_reference.as_ref())
            .map(|reference| &reference.metadata)
    });
    if let Some(metadata) = effective_metadata {
        metadata
            .validate_for_dcql(&request.dcql_query)
            .map_err(|_| WalletError::new(WalletErrorReason::InvalidVerifierMetadata))?;
    }

    let is_dc_api = matches!(
        request.response_mode,
        Some(
            reallyme_openid4vp_types::ResponseMode::DcApi
                | reallyme_openid4vp_types::ResponseMode::DcApiJwt
        )
    );
    if is_dc_api != expected_origin.is_some() {
        return Err(WalletError::new(WalletErrorReason::InvalidPlatformOrigin));
    }

    if let Some(origin) = expected_origin {
        let Some(expected_origins) = request.expected_origins.as_ref() else {
            return Err(WalletError::new(WalletErrorReason::ExpectedOriginMismatch));
        };
        if !expected_origins.iter().any(|expected| expected == origin) {
            return Err(WalletError::new(WalletErrorReason::ExpectedOriginMismatch));
        }
    }

    Ok(())
}

fn validate_client_identifier_trust_binding(
    client_id: Option<&ClientIdentifier>,
    trusted_client_id: Option<&ClientIdentifier>,
) -> Result<(), WalletError> {
    let has_matching_client_id =
        client_id.is_some_and(|client_id| trusted_client_id == Some(client_id));
    validate_client_identifier_trust_policy(
        client_id.map(ClientIdentifier::prefix),
        has_matching_client_id,
    )
}

fn validate_client_identifier_trust_policy(
    prefix: Option<ClientIdentifierPrefix>,
    has_matching_client_id: bool,
) -> Result<(), WalletError> {
    let Some(prefix) = prefix else {
        return Err(WalletError::new(
            WalletErrorReason::InvalidClientIdentifierPrefix,
        ));
    };
    if matches!(
        prefix,
        ClientIdentifierPrefix::OpenIdFederation | ClientIdentifierPrefix::DecentralizedIdentifier
    ) && !has_matching_client_id
    {
        return Err(WalletError::new(
            WalletErrorReason::InvalidClientIdentifierTrustBinding,
        ));
    }
    Ok(())
}

/// Enforce that a transport-level `client_id` matches signed Request Object claims.
pub fn validate_transport_client_id_binding(
    expected_client_id: Option<&str>,
    request: &AuthorizationRequestObject,
) -> Result<(), WalletError> {
    let signed = request
        .client_id
        .as_ref()
        .map(|identifier| Zeroizing::new(identifier.to_wire_value()));
    validate_transport_client_id_wire(expected_client_id, signed.as_ref().map(|id| id.as_str()))
}

fn validate_transport_client_id_wire(
    expected: Option<&str>,
    signed: Option<&str>,
) -> Result<(), WalletError> {
    match (expected, signed) {
        (Some(expected), Some(signed)) if expected == signed => Ok(()),
        _ => Err(WalletError::new(WalletErrorReason::TransportClientIdentifierMismatch)),
    }
}

/// Enforce that POST `request_uri` wallet_nonce is echoed by the signed Request Object.
pub fn validate_transport_wallet_nonce_binding(
    expected_wallet_nonce: Option<&str>,
    request: &AuthorizationRequestObject,
) -> Result<(), WalletError> {
    validate_transport_wallet_nonce_bytes(
        expected_wallet_nonce.map(str::as_bytes),
        request.wallet_nonce.as_deref().map(str::as_bytes),
    )
}

fn validate_transport_wallet_nonce_bytes(
    expected: Option<&[u8]>,
    signed: Option<&[u8]>,
) -> Result<(), WalletError> {
    match (expected, signed) {
        (Some(expected), Some(actual)) if bool::from(expected.ct_eq(actual)) => Ok(()),
        (Some(_), Some(_)) | (Some(_), None) => Err(WalletError::new(
            WalletErrorReason::TransportWalletNonceMismatch,
        )),
        (None, Some(_)) => Err(WalletError::new(WalletErrorReason::UnexpectedWalletNonce)),
        (None, None) => Ok(()),
    }
}

#[cfg(kani)]
#[path = "jar_transport_binding_proof_tests.rs"]
mod transport_binding_proofs;
