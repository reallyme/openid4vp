// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_jose::jwe::{
    encrypt_compact_jwe_bytes, CompactJweEncryptRequest, JweContentEncryptionAlgorithm,
    P256EcdhEsJweKeyEncryptor,
};
use reallyme_openid4vp_types::{
    canonical_authorization_response_bytes, AuthorizationRequestObject, AuthorizationResponse,
    ResponseMode,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{WalletAuthorizationRequest, WalletError, WalletErrorReason};

const MAX_ENCRYPTION_KEYS: usize = 16;
const P256_COORDINATE_BYTES: usize = 32;
const P256_UNCOMPRESSED_PUBLIC_KEY_BYTES: usize = 65;
const SEC1_UNCOMPRESSED_POINT_TAG: u8 = 0x04;
const P256_COORDINATE_BASE64URL_BYTES: usize = 43;
const MAX_KEY_ID_BYTES: usize = 256;
const MAX_CONTENT_ENCRYPTION_ALGORITHMS: usize = 8;

/// Encrypt a `direct_post.jwt` or `dc_api.jwt` response under verifier metadata.
///
/// Key selection skips unrelated or malformed JWKs, as required when a JWKS
/// contains multiple purposes, but fails closed if no usable P-256 ECDH-ES key
/// remains. The protected header carries the selected `kid` and `cty=json`.
pub fn encrypt_authorization_response_with_jose(
    verified_request: &impl WalletAuthorizationRequest,
    response: &AuthorizationResponse,
) -> Result<String, WalletError> {
    with_response_encryption_key(verified_request.request(), |selected, metadata| {
        let enc = select_content_encryption_algorithm(
            metadata.get("encrypted_response_enc_values_supported"),
        )?;
        let plaintext =
            canonical_authorization_response_bytes(response).map_err(|_| encryption_failed())?;
        let (kid, public_key) = selected.jwe_recipient();
        let encryption_request = CompactJweEncryptRequest::new(&plaintext, enc)
            .with_kid(kid)
            .with_cty("json");
        let mut key_encryptor = P256EcdhEsJweKeyEncryptor::new(public_key);
        let mut random = reallyme_crypto::csprng::OsSecureRandom;
        encrypt_compact_jwe_bytes(&encryption_request, &mut key_encryptor, &mut random)
            .map_err(|_| encryption_failed())
    })
}

/// Return the raw RFC 7638 SHA-256 thumbprint for an encrypted response mode.
///
/// ISO mdoc handover construction and response JWE encryption must select the
/// same verifier key. Keeping selection in this module prevents a caller from
/// committing one key to `SessionTranscript` and encrypting the response to a
/// different key when a JWKS contains multiple entries.
pub fn response_encryption_key_thumbprint_sha256(
    verified_request: &impl WalletAuthorizationRequest,
) -> Result<[u8; 32], WalletError> {
    with_response_encryption_key(verified_request.request(), |selected, _| {
        selected.thumbprint_sha256()
    })
}

fn with_response_encryption_key<T>(
    request: &AuthorizationRequestObject,
    use_key: impl FnOnce(&UsableP256EncryptionKey<'_>, &Map<String, Value>) -> Result<T, WalletError>,
) -> Result<T, WalletError> {
    with_encrypted_response_mode(request.response_mode, || {
        let metadata = response_encryption_metadata(request)?;
        let selected = select_response_encryption_key(metadata)?;
        use_key(&selected, metadata)
    })
}

fn with_encrypted_response_mode<T>(
    mode: Option<ResponseMode>,
    use_encryption: impl FnOnce() -> Result<T, WalletError>,
) -> Result<T, WalletError> {
    match mode {
        Some(ResponseMode::DirectPostJwt | ResponseMode::DcApiJwt) => use_encryption(),
        Some(
            ResponseMode::DirectPost
            | ResponseMode::DcApi
            | ResponseMode::Fragment
            | ResponseMode::FormPost,
        )
        | None => Err(WalletError::new(WalletErrorReason::UnsupportedFeature)),
    }
}

fn response_encryption_metadata(
    request: &AuthorizationRequestObject,
) -> Result<&Map<String, Value>, WalletError> {
    request
        .client_metadata
        .as_ref()
        .and_then(|metadata| metadata.raw.as_object())
        .ok_or_else(missing_metadata)
}

fn select_response_encryption_key(
    metadata: &Map<String, Value>,
) -> Result<UsableP256EncryptionKey<'_>, WalletError> {
    let keys = metadata
        .get("jwks")
        .and_then(Value::as_object)
        .and_then(|jwks| jwks.get("keys"))
        .and_then(Value::as_array)
        .ok_or_else(missing_metadata)?;
    select_key_with_unique_id(
        keys,
        |candidate| {
            candidate
                .as_object()
                .and_then(|key| string_member(key, "kid"))
                .filter(|kid| valid_key_id(kid))
        },
        UsableP256EncryptionKey::decode,
    )
}

fn select_key_with_unique_id<'a, C, I: Copy + Eq, K>(
    keys: &'a [C],
    key_id: impl Fn(&'a C) -> Option<I>,
    decode: impl Fn(&'a C, I) -> Result<K, WalletError>,
) -> Result<K, WalletError> {
    if keys.is_empty() || keys.len() > MAX_ENCRYPTION_KEYS {
        return Err(missing_metadata());
    }
    // Validate identifiers across the entire set, including keys for other
    // purposes. A repeated kid makes the protected response header ambiguous
    // even when the wallet can select a usable encryption key deterministically.
    // Retain each validated identifier for its original row.
    let mut identifiers = [None; MAX_ENCRYPTION_KEYS];
    for (index, candidate) in keys.iter().enumerate() {
        let kid = key_id(candidate).ok_or_else(invalid_key)?;
        if identifiers[..index].contains(&Some(kid)) {
            return Err(invalid_key());
        }
        identifiers[index] = Some(kid);
    }
    keys.iter()
        .zip(identifiers.iter().copied())
        .find_map(|(candidate, kid)| decode(candidate, kid?).ok())
        .ok_or_else(invalid_key)
}

struct UsableP256EncryptionKey<'a> {
    public_key_sec1: Zeroizing<[u8; P256_UNCOMPRESSED_PUBLIC_KEY_BYTES]>,
    kid: &'a str,
}

impl ZeroizeOnDrop for UsableP256EncryptionKey<'_> {}

impl<'a> UsableP256EncryptionKey<'a> {
    fn decode(value: &Value, kid: &'a str) -> Result<Self, WalletError> {
        let value = value.as_object().ok_or_else(invalid_key)?;
        if string_member(value, "kty") != Some("EC")
            || string_member(value, "crv") != Some("P-256")
            || string_member(value, "alg") != Some("ECDH-ES")
            || value
                .get("use")
                .is_some_and(|use_| use_.as_str() != Some("enc"))
            || value.contains_key("d")
        {
            return Err(invalid_key());
        }
        let x = decode_coordinate(value, "x")?;
        let y = decode_coordinate(value, "y")?;
        let key = Self::from_coordinates(kid, &x, &y)?;
        reallyme_crypto::p256::compress_public_key(key.public_key_sec1.as_slice())
            .map_err(|_| invalid_key())?;
        Ok(key)
    }

    fn from_coordinates(
        kid: &'a str,
        x: &[u8; P256_COORDINATE_BYTES],
        y: &[u8; P256_COORDINATE_BYTES],
    ) -> Result<Self, WalletError> {
        let mut public_key_sec1 = Zeroizing::new([0; P256_UNCOMPRESSED_PUBLIC_KEY_BYTES]);
        let (tag, coordinates) = public_key_sec1.split_first_mut().ok_or_else(invalid_key)?;
        let ([point_x, point_y], []) = coordinates.as_chunks_mut::<P256_COORDINATE_BYTES>() else {
            return Err(invalid_key());
        };
        *tag = SEC1_UNCOMPRESSED_POINT_TAG;
        *point_x = *x;
        *point_y = *y;
        Ok(Self {
            public_key_sec1,
            kid,
        })
    }

    fn jwe_recipient(&self) -> (&str, &[u8; P256_UNCOMPRESSED_PUBLIC_KEY_BYTES]) {
        (self.kid, &self.public_key_sec1)
    }

    fn thumbprint_coordinates(&self) -> Result<[&[u8; P256_COORDINATE_BYTES]; 2], WalletError> {
        let (_, coordinates) = self.public_key_sec1.split_first().ok_or_else(invalid_key)?;
        let ([x, y], []) = coordinates.as_chunks::<P256_COORDINATE_BYTES>() else {
            return Err(invalid_key());
        };
        Ok([x, y])
    }

    fn thumbprint_sha256(&self) -> Result<[u8; 32], WalletError> {
        // RFC 7638 uses lexically ordered required members. Base64url has
        // no JSON escape characters, so only the SEC1 point feeds x and y.
        let [x, y] = self.thumbprint_coordinates()?;
        let mut digest = Sha256::new();
        digest.update(br#"{"crv":"P-256","kty":"EC","x":""#);
        digest.update(Zeroizing::new(bytes_to_base64url(x)).as_bytes());
        digest.update(br#"","y":""#);
        digest.update(Zeroizing::new(bytes_to_base64url(y)).as_bytes());
        digest.update(br#""}"#);
        Ok(digest.finalize().into())
    }
}

fn select_content_encryption_algorithm(
    advertised: Option<&Value>,
) -> Result<JweContentEncryptionAlgorithm, WalletError> {
    let Some(advertised) = advertised else {
        return Ok(JweContentEncryptionAlgorithm::A128Gcm);
    };
    let values = advertised.as_array().ok_or_else(unsupported_algorithm)?;
    if values.is_empty() || values.len() > MAX_CONTENT_ENCRYPTION_ALGORITHMS {
        return Err(unsupported_algorithm());
    }
    let mut supports_a128_gcm = false;
    let mut supports_a256_gcm = false;
    for value in values {
        match value.as_str() {
            Some("A256GCM") => supports_a256_gcm = true,
            Some("A128GCM") => supports_a128_gcm = true,
            Some(_) => {}
            None => return Err(unsupported_algorithm()),
        }
    }
    // Validate every member before applying local algorithm preference. An
    // early preferred match must not hide a malformed trailing capability.
    if supports_a256_gcm {
        Ok(JweContentEncryptionAlgorithm::A256Gcm)
    } else if supports_a128_gcm {
        Ok(JweContentEncryptionAlgorithm::A128Gcm)
    } else {
        Err(unsupported_algorithm())
    }
}

fn valid_key_id(kid: &str) -> bool {
    !kid.is_empty() && kid.len() <= MAX_KEY_ID_BYTES && !kid.chars().any(char::is_control)
}

fn string_member<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    object.get(name).and_then(Value::as_str)
}

fn decode_coordinate(
    object: &Map<String, Value>,
    name: &str,
) -> Result<Zeroizing<[u8; P256_COORDINATE_BYTES]>, WalletError> {
    let encoded = string_member(object, name).ok_or_else(invalid_key)?;
    if encoded.len() != P256_COORDINATE_BASE64URL_BYTES {
        return Err(invalid_key());
    }
    let decoded = Zeroizing::new(base64url_to_bytes(encoded).map_err(|_| invalid_key())?);
    let coordinate = decoded.as_slice().try_into().map_err(|_| invalid_key())?;
    Ok(Zeroizing::new(coordinate))
}

const fn missing_metadata() -> WalletError {
    WalletError::new(WalletErrorReason::MissingResponseEncryptionMetadata)
}

const fn unsupported_algorithm() -> WalletError {
    WalletError::new(WalletErrorReason::UnsupportedResponseEncryptionAlgorithm)
}

const fn invalid_key() -> WalletError {
    WalletError::new(WalletErrorReason::InvalidResponseEncryptionKey)
}

const fn encryption_failed() -> WalletError {
    WalletError::new(WalletErrorReason::ResponseEncryptionFailed)
}

#[cfg(kani)]
#[path = "response_encryption_proof_tests.rs"]
mod proofs;

#[cfg(test)]
#[path = "encrypt_authorization_response_with_jose_tests.rs"]
mod tests;
