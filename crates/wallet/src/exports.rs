// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

pub use build_authorization_response::{
    build_authorization_response, TransactionDataPresentationVerificationContext,
    TransactionDataPresentationVerifier, WalletSelectedPresentation, WalletSelectedPresentationSet,
};
pub use client_identifier_binding::{VerifiedClientIdentifierBinding, VerifiedDidRequestSigner};
#[cfg(feature = "jose")]
pub use encrypt_authorization_response_with_jose::{
    encrypt_authorization_response_with_jose, response_encryption_key_thumbprint_sha256,
};
pub use endpoint_binding_policy::validate_response_endpoint_binding;
pub use error::{WalletError, WalletErrorReason};
pub use jar::{
    RejectionBinding, RequestErrorCode, RequestRejection,
    validate_transport_client_id_binding, validate_wallet_request_object,
    validate_wallet_request_object_with_evidence,
    validate_wallet_request_object_with_evidence_and_transaction_data_policy,
    validate_wallet_request_object_with_transaction_data_policy,
    validate_wallet_request_object_with_trust, verify_request_transport,
    verify_request_transport_with_transaction_data_policy, verify_signed_request_object,
    verify_signed_request_object_with_transaction_data_policy, RequestObjectSignatureVerifier,
    VerifiedRequestObject, VerifiedWalletRequest, VerifiedX509RequestSigner,
    WalletAuthorizationRequest, WalletClientIdentifierPolicy, WalletRequestTrustEvidence,
};
pub use metadata_reference::{
    validate_client_metadata_reference_binding, VerifiedClientMetadataReference,
};
pub use multisigned_request_object::{
    authenticate_multisigned_rejection,
    verify_multisigned_request_object,
    verify_multisigned_request_object_with_transaction_data_policy,
    MultiSignedRequestObjectSignatureVerifier, MAX_MULTISIGNED_REQUEST_OBJECT_BYTES,
    MAX_MULTISIGNED_REQUEST_OBJECT_SIGNATURES,
};
pub use platform_origin::{VerifiedPlatformOrigin, WalletInvocationContext};
pub use prepare_consent_data::prepare_consent_data;
pub use prepare_zk_prepared_persona::{
    prepare_zk_prepared_persona_request, prepare_zk_prepared_persona_response,
    prepare_zk_prepared_persona_unsigned_dc_api_request,
    prepare_zk_prepared_persona_unsigned_dc_api_response, WalletPreparedPersonaRequest,
    ZkPersonaCredentialEvidencePresentationProvider,
};
pub use prepare_zk_presentation::{
    prepare_zk_presentation, prepare_zk_presentation_from_bundle,
    prepare_zk_presentation_from_common_credential_root,
    prepare_zk_presentation_from_status_qualified_bundle, WalletCommonCredentialRootPresentation,
    WalletCommonCredentialRootProof,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use select_mdl_disclosures::{select_mdl_disclosures, SelectedMdlDisclosures, VerifiedMdoc};
pub use transaction_data_policy::WalletTransactionDataPolicy;
pub use transport::{
    parse_authorization_request_transport, AuthorizationRequestTransport, RequestTransportPolicy,
};
pub use unsigned_dc_api_request::{
    validate_unsigned_dc_api_request,
    validate_unsigned_dc_api_request_with_transaction_data_policy, UnsignedDcApiTimeHint,
    VerifiedUnsignedDcApiRequest,
};
pub use validate_endpoint_binding::{
    BoundedX509CertificateChain, TrustedX509RequestObjectSigner, VerifiedX509CertificateBinding,
    X509RequestObjectTrustDecision, X509RequestObjectTrustPurpose, X509TrustDecisionContext,
    X509TrustIndeterminateReason, X509TrustRejectionReason, MAX_X509_CERTIFICATE_DER_BYTES,
    MAX_X509_CHAIN_CERTIFICATES, MAX_X509_CHAIN_DER_BYTES, MAX_X509_DNS_SAN_BYTES,
    MAX_X509_DNS_SAN_NAMES,
};
pub use verifier_attestation::{
    validate_verifier_attestation_binding, VerifiedVerifierAttestation,
};
#[cfg(feature = "jose")]
pub use verify_nested_request_object_with_jose::JoseNestedRequestObjectVerifier;
#[cfg(feature = "jose")]
pub use verify_signed_request_object_with_jose::{
    JoseRequestObjectVerification, JoseRequestObjectVerificationResolver,
    JoseSignedRequestObjectVerifier,
};
