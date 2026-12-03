// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet-side OpenID4VP request verification and response construction boundary.
mod build_authorization_response;
mod client_identifier_binding;
#[cfg(feature = "jose")]
mod encrypt_authorization_response_with_jose;
mod endpoint_binding_policy;
mod error;
mod jar;
mod metadata_reference;
mod multisigned_request_object;
mod platform_origin;
mod prepare_consent_data;
mod prepare_zk_prepared_persona;
mod prepare_zk_presentation;
#[cfg(any(feature = "native", feature = "wasm"))]
mod select_mdl_disclosures;
mod transaction_data_policy;
mod transport;
mod unsigned_dc_api_request;
mod validate_endpoint_binding;
mod validate_response_selection;
mod verifier_attestation;
#[cfg(feature = "jose")]
mod verify_nested_request_object_with_jose;
#[cfg(feature = "jose")]
mod verify_signed_request_object_with_jose;

include!("exports.rs");
