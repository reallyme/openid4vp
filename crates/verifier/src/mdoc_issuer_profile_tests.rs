// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_cose::{
    cose_key_from_signature_public_bytes, cose_key_to_vec, CoseSignatureAlgorithm,
};
use reallyme_crypto::{
    core::Algorithm,
    dispatch::{derive_keypair, generate_keypair},
};
use reallyme_mdoc::{
    build_mdoc_device_response_cbor, build_mso_mdoc, BuildMdocDeviceResponseInput,
    CoseDeviceAuthSigner, CoseX5ChainIssuerAuthSigner, MdocElement, MdocIssueConfig, ValidityInfo,
};
use reallyme_openid4vp_dcql::{ClaimQuery, ClaimValue, CredentialFormat};
use reallyme_openid4vp_formats::mdoc::{
    MdocCertificatePathValidation, MdocIssuerCertificateResolver,
    MdocMlDsa87IssuerCertificatePathValidation,
};
use reallyme_openid4vp_types::PresentationValue;

use super::{session, FixedTranscript, VALID_STATUS};
use crate::{
    HolderBindingVerificationContext, HolderBindingVerifier, MdocHolderBindingVerifier,
    SessionRecord, VerifiedDisclosureSet, VerifiedHolderBinding, VerifiedTrustProvenance,
    VerifierError, VerifierErrorReason,
};

const PRIVATE_TYPE: &str = "org.example.test.credential.1";
const MDL_TYPE: &str = "org.iso.18013.5.1.mDL";
const MDL_NAMESPACE: &str = "org.iso.18013.5.1";
const TRANSCRIPT: &[u8] = &[0x83, 0xf6, 0xf6, 0x80];
const NOW: u64 = 1_800_000_200;
const SIGNED: u64 = NOW - 20;
const VALID_UNTIL: u64 = NOW + 300;
const SSI_TEST_ISSUER_SEED: [u8; 32] = [0x1b; 32];
const TEST_CLASSICAL_LEAF: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];

struct TestIssuerProfile<'a> {
    ml_dsa_document_type: Option<&'a str>,
    ml_dsa_path: Option<&'a Fixture>,
    classical_path: Option<&'a Fixture>,
}

impl MdocIssuerCertificateResolver for TestIssuerProfile<'_> {
    fn uses_ml_dsa_87_issuer(&self, document_type: &str) -> bool {
        self.ml_dsa_document_type == Some(document_type)
    }

    fn validate_issuer_certificate_path(
        &self,
        path: &[Vec<u8>],
        signed: u64,
    ) -> Option<MdocCertificatePathValidation> {
        let fixture = self.classical_path?;
        if path != [fixture.leaf.as_slice()] || signed != SIGNED {
            return None;
        }
        Some(MdocCertificatePathValidation {
            public_key: fixture.public_key.clone(),
            not_before_unix: SIGNED,
            not_after_unix: VALID_UNTIL,
            iaca_not_before_unix: SIGNED,
            iaca_not_after_unix: VALID_UNTIL,
        })
    }

    fn validate_ml_dsa_87_issuer_path(
        &self,
        path: &[Vec<u8>],
        signed: u64,
        now: u64,
    ) -> Option<MdocMlDsa87IssuerCertificatePathValidation> {
        let fixture = self.ml_dsa_path?;
        // The fixture is the test trust pin. The verifier must forward the
        // original leaf, MSO signing time, and trusted presentation time.
        if path != [fixture.leaf.as_slice()] || signed != SIGNED || now != NOW {
            return None;
        }
        Some(MdocMlDsa87IssuerCertificatePathValidation {
            public_key_raw: fixture.public_key.clone().into(),
            not_before_unix: SIGNED,
            not_after_unix: VALID_UNTIL,
            issuing_path_not_before_unix: SIGNED,
            issuing_path_not_after_unix: VALID_UNTIL,
        })
    }
}

struct Fixture {
    presentation: PresentationValue,
    leaf: Vec<u8>,
    public_key: Vec<u8>,
}

fn issue(
    suite: CoseSignatureAlgorithm,
    document_type: &str,
    namespace: &str,
    element: &str,
) -> Fixture {
    let algorithm = suite
        .crypto_algorithm()
        .expect("test suite uses one primitive");
    let (issuer_public, issuer_private, leaf) = if algorithm == Algorithm::MlDsa87 {
        let (public, private) = derive_keypair(algorithm, &SSI_TEST_ISSUER_SEED)
            .expect("derive the synthetic SSI fixture issuer key");
        let leaf = base64url_to_bytes(SSI_TEST_ISSUER_LEAF).expect("decode the test leaf");
        (public, private, leaf)
    } else {
        let (public, private) = generate_keypair(algorithm).expect("generate the test issuer key");
        (public, private, TEST_CLASSICAL_LEAF.to_vec())
    };
    let (device_public, device_private) =
        generate_keypair(algorithm).expect("generate the test holder key");
    let device_key = cose_key_from_signature_public_bytes(suite, &device_public)
        .expect("encode the holder's public COSE key");
    let config = MdocIssueConfig::new(
        document_type,
        ValidityInfo {
            signed: SIGNED,
            valid_from: SIGNED,
            valid_until: VALID_UNTIL,
            expected_update: None,
        },
        cose_key_to_vec(&device_key)
            .expect("encode device COSE key")
            .to_vec(),
    );
    let (issuer_signed, _) = build_mso_mdoc(
        &config,
        &[MdocElement {
            namespace: namespace.to_owned(),
            element_identifier: element.to_owned(),
            element_value_cbor: vec![0xf5],
            random: Vec::new(),
        }],
        &CoseX5ChainIssuerAuthSigner {
            algorithm: suite,
            private_key: &issuer_private,
            kid: None,
            x5chain_der: std::slice::from_ref(&leaf),
        },
    )
    .expect("issue the test credential");
    let response = build_mdoc_device_response_cbor(
        BuildMdocDeviceResponseInput {
            issuer_signed,
            session_transcript_cbor: TRANSCRIPT.to_vec(),
            device_name_spaces_cbor: None,
            issuer_namespaces: None,
        },
        &CoseDeviceAuthSigner {
            alg: algorithm,
            private_key: &device_private,
            kid: None,
        },
    )
    .expect("sign the test DeviceResponse");
    Fixture {
        presentation: PresentationValue::Compact(bytes_to_base64url(&response)),
        leaf,
        public_key: issuer_public.to_vec(),
    }
}

fn request(document_type: &str) -> SessionRecord {
    let mut session = session(CredentialFormat::MSO_MDOC);
    session.binding.request_time_unix = SIGNED;
    session.binding.expiry_unix = VALID_UNTIL;
    session.dcql_query.credentials[0]
        .meta
        .insert("doctype_value".to_owned(), serde_json::json!(document_type));
    session
}

fn verify(
    verifier: &MdocHolderBindingVerifier<'_>,
    fixture: &Fixture,
    session: &SessionRecord,
    now: u64,
) -> Result<VerifiedHolderBinding, VerifierError> {
    let context =
        HolderBindingVerificationContext::new(session, &session.dcql_query.credentials[0], now);
    verifier.verify_holder_binding(&fixture.presentation, context)
}

#[test]
fn issuer_profile_requires_deployment_opt_in_and_current_trust() {
    let fixture = issue(
        CoseSignatureAlgorithm::MlDsa87,
        PRIVATE_TYPE,
        "example",
        "eligible",
    );
    let session = request(PRIVATE_TYPE);
    let mut profile = TestIssuerProfile {
        ml_dsa_document_type: None,
        ml_dsa_path: Some(&fixture),
        classical_path: None,
    };
    let verifier = MdocHolderBindingVerifier::new(&profile, &FixedTranscript, &VALID_STATUS);
    assert_eq!(
        verify(&verifier, &fixture, &session, NOW)
            .expect_err("ML-DSA-87 requires opt-in")
            .reason(),
        VerifierErrorReason::InvalidBinding,
    );

    profile.ml_dsa_document_type = Some(PRIVATE_TYPE);
    let verifier = MdocHolderBindingVerifier::new(&profile, &FixedTranscript, &VALID_STATUS);
    let verified = verify(&verifier, &fixture, &session, NOW).expect("trusted private profile");
    assert_eq!(
        verified.trust_provenance(),
        VerifiedTrustProvenance::MdocIssuerCertificate
    );
    assert!(
        matches!(verified.disclosures(), VerifiedDisclosureSet::Mdoc(claims)
        if claims.len() == 1 && claims[0].element_identifier == "eligible")
    );
    assert_eq!(
        verify(&verifier, &fixture, &session, NOW + 1)
            .expect_err("trust is stale")
            .reason(),
        VerifierErrorReason::InvalidBinding,
    );

    const OTHER_TYPE: &str = "org.example.test.other.1";
    profile.ml_dsa_document_type = Some(OTHER_TYPE);
    let verifier = MdocHolderBindingVerifier::new(&profile, &FixedTranscript, &VALID_STATUS);
    assert_eq!(
        verify(&verifier, &fixture, &request(OTHER_TYPE), NOW)
            .expect_err("signed type differs")
            .reason(),
        VerifierErrorReason::VpTokenQueryMismatch,
    );
}

#[test]
fn selected_ml_dsa_profile_rejects_a_trusted_classical_issuer() {
    let classical = issue(
        CoseSignatureAlgorithm::Es256,
        PRIVATE_TYPE,
        "example",
        "eligible",
    );
    let session = request(PRIVATE_TYPE);
    let mut profile = TestIssuerProfile {
        ml_dsa_document_type: None,
        ml_dsa_path: None,
        classical_path: Some(&classical),
    };
    let verifier = MdocHolderBindingVerifier::new(&profile, &FixedTranscript, &VALID_STATUS);
    verify(&verifier, &classical, &session, NOW).expect("the classical profile trusts this issuer");

    profile.ml_dsa_document_type = Some(PRIVATE_TYPE);
    let verifier = MdocHolderBindingVerifier::new(&profile, &FixedTranscript, &VALID_STATUS);
    assert_eq!(
        verify(&verifier, &classical, &session, NOW)
            .expect_err("only the selected suite is allowed")
            .reason(),
        VerifierErrorReason::InvalidBinding,
    );
}

#[test]
fn mdl_age_matching_requires_its_own_opt_in_under_ml_dsa_87() {
    let fixture = issue(
        CoseSignatureAlgorithm::MlDsa87,
        MDL_TYPE,
        MDL_NAMESPACE,
        "age_over_21",
    );
    let mut session = request(MDL_TYPE);
    let claim: ClaimQuery = serde_json::from_value(serde_json::json!({
        "path": [MDL_NAMESPACE, "age_over_18"],
    }))
    .expect("parse a typed age claim");
    session.dcql_query.credentials[0].claims = Some(vec![claim]);
    let profile = TestIssuerProfile {
        ml_dsa_document_type: Some(MDL_TYPE),
        ml_dsa_path: Some(&fixture),
        classical_path: None,
    };
    let verifier = MdocHolderBindingVerifier::new(&profile, &FixedTranscript, &VALID_STATUS);
    assert_eq!(
        verify(&verifier, &fixture, &session, NOW)
            .expect_err("age substitution requires opt-in")
            .reason(),
        VerifierErrorReason::VpTokenQueryMismatch,
    );

    let verifier = verifier.with_mdl_age_substitution();
    let verified = verify(&verifier, &fixture, &session, NOW).expect("signed age substitute");
    assert!(
        matches!(verified.disclosures(), VerifiedDisclosureSet::Mdoc(claims)
        if claims.len() == 1 && claims[0].element_identifier == "age_over_21")
    );
    session.dcql_query.credentials[0]
        .claims
        .as_mut()
        .expect("age claim exists")[0]
        .values = Some(vec![ClaimValue::Boolean(false)]);
    assert_eq!(
        verify(&verifier, &fixture, &session, NOW)
            .expect_err("the disclosed answer is true")
            .reason(),
        VerifierErrorReason::VpTokenQueryMismatch,
    );
}

// Synthetic leaf from the published reallyme-mdoc 0.8.4 issuer suite fixtures.
const SSI_TEST_ISSUER_LEAF: &str = concat!(
    "MIILgDCCCyagAwIBAgIBAjAKBggqhkjOPQQDAjAqMSgwJgYDVQQDDB9TeW50aGV0aWMgbWRvYyBNTC1EU0EgVGVz",
    "dCBSb290MB4XDTI1MDEwMTAwMDAwMFoXDTM1MDEwMTAwMDAwMFowLDEqMCgGA1UEAwwhU3ludGhldGljIG1kb2Mg",
    "TUwtRFNBIFRlc3QgSXNzdWVyMIIKMjALBglghkgBZQMEAxMDggohAAThc3Gu7Hin883nNCHOUOEazFwWRl-",
    "F6sERH_7Y47nX1clwqHmR1kv7zFbknwQnFb3_rVqR6h_ZMb-QuAh9xFd2e_Q2Hg74FSiQuIdxQNaDt6UgCgrhGwU",
    "8rjNXjfBOEUzwZFYta7Lr9v7N_xs4pzLT03VtnIH3u-593r31fu4X99qJ2uwhwKd08gYj02hLdR5QgdUEFvK-xFY",
    "nZaWmU5DqJ2NOnWNO0CzG4WmAGoSo55dvEpX8JpIgt_qV_33VrYbd0xzPAueVpDV0J_K4myGCd4VPQK7-",
    "oL47tentwXofyoQEm0JCBwKa4F7paWYljfYY6_NJblgSEREksvKreFECnyIDt4fqSPViB7cspS0Lorkjy73ZWng8",
    "xYNG8kSiZq3QHTcsGULe2IFMD6PUTS00GLAqbNFnl7CD3m1CLxf0uIUK4rICTf4NyS9K1bMpUKBZhVPL-",
    "IO6o9Fq89DQmOrYqvTpm86_O-UjMjFY1_Gd4qxvGohvlZzJ4AU4YkscCLrMTM0GFV3FPyZYL9Vn8-",
    "Kq0TZ7ugoXePNfC54W-L0NbDx5D85mTieVdnXPELPqeA-SGHpHQlxce0waaoRnaD63gCTkxqaRUG0w5Ia7u0bZd2",
    "ehB3i_SZYKSOBSHwzbW5gF69X1Yf4JmWWsGeMkaJeoLh3DO0ezPFbSo74VwCZ85rQRYrKOciiMTwhGhBL-",
    "_Wh_g19cydpfI3Q8JdxAt3Ri1JpU32apOq-t8EIM--",
    "EBXUSU_bwtYz0DqC8vWkCfJY50PLeliZU6QvdGOejNiiVfdVJ3fMWti9UjKDIwJa-ixDIvU9h_WbzcQVhNSyLPJq",
    "Zc7CcidKFLrtkO3G5l3bw8aOzxWk2i2BcXysO2V5sgmLq1kYmmAJfMilhauiwFErDvbR_WMOHnEXvUN4xo7LgleP",
    "357-yHLnoAjtSblooMuFozfmzLhMzumLVbIa2D-",
    "UncO6QfMnOHinXzumJHL7odxU_5cJ7G54KbmXEX1dXvHOpEVtK3dH0h0XBLCGfUSew1JqtBPJN2683WqRZUKPfo9",
    "uOoSvDfvzEIX0Jm9RkIcZIsyEwIwYfTUKP8Co_lKKKg06Hw2xYJPERRzk7UV2stqoWEFaLAXCKaWyJyJLcb57E4F",
    "WifuXbgJfZfdRInGNNprLhaIZR-TY_0kFVWkJJJIYvuAryhwpSGtIX9B_QaalfWTuespawtkr-Ps26q2azZRNmNu",
    "RkN3cvkyBKrBx_BW6U8VFrsaSiK5oe7una_cKD2miSeM7JPiigytBmk7NrNQAy8E9CQbw3ljHWHt9Ypyek4W5omv",
    "2ULyPa4HQ_OXy2ItJmKYwwlbBfZdYDobS2zbNiTcKr1sP-suE_Rt3sqVymms9HlQDV9_fNLX68gJQYYx-",
    "jXSNOhZjeV-OTo6QmWla97XHDIFiW0Syfep4i4uoboBuy7LAhbQTMxjiNkCxzxweM1o7rzxnpuKPrd4l0HKk-",
    "NRrBNkcPZaeLnWu-GbkZ74DPI3Qiiksnr_FFp46YEx867E1br9EOvgzMcvCNofaGxV8iAvTiSyQoNk_hfJLaKsSn",
    "S9MGLYDXFQvSUE6WHfeHKfeqbgtrRYzVApX3XOu98bHhOIhGYTXiFwR54VsyRiOY3Foh2TPtokaR-",
    "KMyMaSv8fDAwOW4tEUOIvaO791vQuRiS2eLNS-yyyI5VbBaxjYvGNzF3DyRT7D0RM9ZBX2QGsPGeXKMdQ4LzHkBW",
    "HSGkrkXwNt9dGIpca5RyHu_5Ce_v7GNlcrOzO9BDlKr5CMgqGtnoPs4bu8lWpgBHmUO9T0uVV5ExxDkvo_dEyZtF",
    "PoWFs7TqC32iOcBSavlTkhyh0IeEYV7xv0_a7RovFf70eOrZbjaBxfsUTORa57o_JAfgy7nG_-wvNh0gErcZPCVS",
    "DwSCLgShX4HOJXGOXXCDHPDWTwXDEUm84tqEgxfBTstW4TmkBAL33_OQylhtgIxgBVHseVXVnv7KM59Ki-",
    "PjvHMSEsIqmdUR_Cg_RDB0AHrmsVaHrEtjKOx0aFkUM-tzB9XfWA1y7TyS9QeWak-",
    "81rK6w_4HwP1U2B9K6hsY7KCvtKzmHiaIRNRLIrNCf3kVWCgZ4MVaGAib1JRXETHlXRLmBZtNVyTUlIR4PN2bJ4G",
    "baf-6aaU--ytckTYSQEycXaCOeIEcQXpf7KFSB_lYwyh_DhsJ7ZIA-euHEX0VEelgCFba6cEoWtH4zrqOThGT7Y2",
    "NUQrb6MF6tF8NrznLdr9vMsOFistBRN1lSklRNWpK8eoIFLOUd3bQtUqoyMlV70dkQWaPM4VrB3SuDlD24xDVwGg",
    "f7NgjILHRjO3E9PKfQdQZ3-",
    "Ya5w_su6i0Iw8BwrmmpwrT8NAtnXpP5ZsvI69aMldE8rvKD3W7TTRRLU8HVfspTbfsn4j06l-",
    "PTLQBTfC1qHETsZBQTTmPV8j4a0dRvuuqFU49AXpMQh1eIRedfoD1ATypOplvNpf71Ef4ANmyqOoSneWl-",
    "D7Tgu6NedKExsTLJCO52AVGuvu0T4DAtXpPoP6SfaoO-ZHfeLuSxa-xO8V9QQG2pB-bQZ8ftXy00mCbiaKdGYvrp",
    "U1a4UAE0Erlppv1agpMrvPIcmbBnn0Z2hJPqXCuhwW4mSgJqSo8rt6sDEVCoEdEfy00qu4kKZ3TkV-",
    "axblank1RZsMEIS8E8KAwocdvZlMYC-Gjr3Le5qRcXILAQjSHaKktTZEBtxzF9x3Q4e0ih3P_CDyuT_KMGEqhDL9",
    "MKVEEaprZxuiU__CsOI3zWlWMqbGZK3NkPJOl9dDRTY7repeNhK6dmcQwv8J1rIsI6S9mVSmvsfDLKvIBMeSjecs",
    "gZa09edjkaaHi3lHr7pxyO7RusC4EuGDdeSBHm2xXcX7LNQ0YiR88GHU2iQ8ot4fYG33TnjBNAa5Vhube7UGr5Yu",
    "jyYVGkGpB9Y56UdPMpZ8ThAHNEN1QGndoNf_6YkpniBzSG-",
    "TxI2PAlcYl6SeFqBFduJyF7NTTCkeqdDas0aHKFWzBq7t-v5vq-wg3tS9fOx17ZI06EWKi7jYClgWpHK-",
    "MfOQiVg1LbTBLS0HA1fUWmbGBcYWLgaX-hDH8fGDEKONX-4-",
    "u3_WOKYu98x1MZbUCukyO4YvKc7iUYBnH4iHk0DAVzvwUzdP5q7uRPbTPffNB_9HarS6ZRcy1XC9cDXNdBprPVTh",
    "sahZtAKRxBY794Ssp08MiU1zSV2b5JZMwkTY-",
    "d5hKRRlTbqhhCzwsQ6Y06KoK4Ca0tkrGG9H9NAZ6bN6GVFl_sUZRxXxfwLupG-B280Hg74cUXGP3a8Bhq5GR-",
    "CQn-cvPCrPkhc2LxzFKWTXLuGKywSz_WjyO783OvXA1y-",
    "GWOvnlpWxV1RpCmHBmhRCDHi6qILvW_qakpYNInyS8FeiLCtJldiQeKAeP1TxF-0lgPF_2uH0utL6DC-",
    "HTRt2z1vOn3DW-RLSedaNgMF4wDAYDVR0TAQH_BAIwADAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0OBBYEFDclnAcUMs",
    "Y1Q8k5ZwswUy7EbSmeMB8GA1UdIwQYMBaAFOj7PM6dRsiwZCOlboT7PlILYVucMAoGCCqGSM49BAMCA0gAMEUCIQ",
    "CpIqjkZ_OIEVZt1l2I_QEIytrJ_VAZV3agoXVXatxjNAIgOLjsdPm95TKoWXstW5YtipzHlV2RbLLlpN9Pm64DUB",
    "M",
);
