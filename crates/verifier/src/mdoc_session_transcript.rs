// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_dc_api::{
    build_dc_api_session_transcript, build_redirect_session_transcript,
    CanonicalMdocHandoverCborEncoder, HandoverKind, OpenId4VpDcApiHandover,
    OpenId4VpRedirectHandover,
};
use reallyme_openid4vp_types::ResponseMode;
use zeroize::Zeroizing;

use super::invalid_binding;
use crate::compare_secret::constant_time_bytes_eq;
use crate::session::MDOC_RESPONSE_KEY_THUMBPRINT_BYTES;
use crate::{HolderBindingVerificationContext, VerifierError};

/// Supplies the exact ISO SessionTranscript retained for an active verifier session.
///
/// The deployment retains the canonical bytes alongside its one-time session.
/// Redirect and Digital Credentials API handovers commit to different request
/// fields, which must come from the saved binding when validating a response.
pub trait MdocSessionTranscriptProvider: Send + Sync {
    /// Return zeroizing canonical SessionTranscript CBOR for this session.
    fn session_transcript(
        &self,
        context: HolderBindingVerificationContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, VerifierError>;

    /// Verify that the supplied transcript is the retained transcript and that
    /// its canonical reconstruction uses this session's exact request binding.
    ///
    /// Implementations must compare canonical bytes in constant time.
    fn validate_session_binding(
        &self,
        context: HolderBindingVerificationContext<'_>,
        session_transcript_cbor: &[u8],
    ) -> Result<(), VerifierError>;
}

/// Production provider that validates the transcript against persisted session binding.
#[derive(Debug, Clone, Copy, Default)]
pub struct RetainedMdocSessionTranscriptProvider;

impl MdocSessionTranscriptProvider for RetainedMdocSessionTranscriptProvider {
    fn session_transcript(
        &self,
        context: HolderBindingVerificationContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, VerifierError> {
        let retained = context
            .session()
            .mdoc_session_transcript
            .as_ref()
            .ok_or_else(invalid_binding)?;
        Ok(Zeroizing::new(retained.as_bytes().to_vec()))
    }

    fn validate_session_binding(
        &self,
        context: HolderBindingVerificationContext<'_>,
        session_transcript_cbor: &[u8],
    ) -> Result<(), VerifierError> {
        let session = context.session();
        let retained = session
            .mdoc_session_transcript
            .as_ref()
            .ok_or_else(invalid_binding)?;
        let inputs = select_handover_inputs(RetainedHandoverFields {
            mode: session.response_mode,
            client_id: &session.binding.client_id,
            nonce: &session.binding.nonce,
            response_uri: session.binding.response_uri.as_deref(),
            origin: session.binding.dc_api_origin.as_deref(),
            thumbprint: retained.response_key_thumbprint_sha256(),
        })?;
        let rebuilt = match inputs {
            HandoverInputs::Redirect {
                client_id,
                nonce,
                response_uri,
                thumbprint,
            } => build_redirect_session_transcript(
                OpenId4VpRedirectHandover {
                    client_id: client_id.clone(),
                    nonce: nonce.to_owned(),
                    jwk_thumbprint_sha256: thumbprint.copied(),
                    response_uri: response_uri.to_owned(),
                },
                &CanonicalMdocHandoverCborEncoder,
            ),
            HandoverInputs::DcApi {
                origin,
                nonce,
                thumbprint,
            } => build_dc_api_session_transcript(
                OpenId4VpDcApiHandover {
                    origin: origin.to_owned(),
                    nonce: nonce.to_owned(),
                    jwk_thumbprint_sha256: thumbprint.copied(),
                },
                &CanonicalMdocHandoverCborEncoder,
            ),
        }
        .map_err(|_| invalid_binding())?;
        validate_transcripts(
            retained.as_bytes(),
            session_transcript_cbor,
            rebuilt.as_bytes(),
        )
    }
}

struct RetainedHandoverFields<'a, C> {
    mode: ResponseMode,
    client_id: &'a C,
    nonce: &'a str,
    response_uri: Option<&'a str>,
    origin: Option<&'a str>,
    thumbprint: Option<&'a [u8; MDOC_RESPONSE_KEY_THUMBPRINT_BYTES]>,
}

#[cfg_attr(kani, derive(Debug, PartialEq, Eq))]
enum HandoverInputs<'a, C> {
    Redirect {
        client_id: &'a C,
        nonce: &'a str,
        response_uri: &'a str,
        thumbprint: Option<&'a [u8; MDOC_RESPONSE_KEY_THUMBPRINT_BYTES]>,
    },
    DcApi {
        origin: &'a str,
        nonce: &'a str,
        thumbprint: Option<&'a [u8; MDOC_RESPONSE_KEY_THUMBPRINT_BYTES]>,
    },
}

fn select_handover_inputs<C>(
    fields: RetainedHandoverFields<'_, C>,
) -> Result<HandoverInputs<'_, C>, VerifierError> {
    let (kind, encrypted) = match fields.mode {
        ResponseMode::DirectPost => (HandoverKind::Redirect, false),
        ResponseMode::DirectPostJwt => (HandoverKind::Redirect, true),
        ResponseMode::DcApi => (HandoverKind::DigitalCredentialsApi, false),
        ResponseMode::DcApiJwt => (HandoverKind::DigitalCredentialsApi, true),
        ResponseMode::Fragment | ResponseMode::FormPost => return Err(invalid_binding()),
    };

    // The encryption-key slot commits to the reserved response key only in
    // the encrypted modes. Plaintext transcripts encode that slot as null.
    if fields.thumbprint.is_some() != encrypted {
        return Err(invalid_binding());
    }
    match kind {
        HandoverKind::Redirect => Ok(HandoverInputs::Redirect {
            client_id: fields.client_id,
            nonce: fields.nonce,
            response_uri: fields.response_uri.ok_or_else(invalid_binding)?,
            thumbprint: fields.thumbprint,
        }),
        HandoverKind::DigitalCredentialsApi => Ok(HandoverInputs::DcApi {
            origin: fields.origin.ok_or_else(invalid_binding)?,
            nonce: fields.nonce,
            thumbprint: fields.thumbprint,
        }),
    }
}

fn validate_transcripts(
    retained: &[u8],
    supplied: &[u8],
    rebuilt: &[u8],
) -> Result<(), VerifierError> {
    // Device authentication must consume the bytes committed at launch,
    // and those bytes must still represent this exact retained binding.
    if constant_time_bytes_eq(retained, supplied) & constant_time_bytes_eq(retained, rebuilt) {
        Ok(())
    } else {
        Err(invalid_binding())
    }
}

#[cfg(kani)]
#[path = "mdoc_session_transcript_proof_tests.rs"]
mod proofs;
