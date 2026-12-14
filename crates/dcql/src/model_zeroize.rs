// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::zeroize_json::zeroize_json_value;

use super::{ClaimValue, ClaimsPath, ClaimsPathComponent, CredentialQuery, DcqlQuery};

impl Zeroize for DcqlQuery {
    fn zeroize(&mut self) {
        for credential in &mut self.credentials {
            zeroize_credential_query(credential);
        }
        self.credentials.clear();
        if let Some(credential_sets) = self.credential_sets.as_mut() {
            for credential_set in credential_sets.iter_mut() {
                for option in &mut credential_set.options {
                    for query_id in option.iter_mut() {
                        query_id.0.zeroize();
                    }
                    option.clear();
                }
                credential_set.options.clear();
                credential_set.required.zeroize();
            }
            credential_sets.clear();
        }
        self.credential_sets = None;
    }
}

impl Drop for DcqlQuery {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DcqlQuery {}

fn zeroize_credential_query(credential: &mut CredentialQuery) {
    credential.id.0.zeroize();
    credential.format.0.zeroize();
    credential.multiple.zeroize();
    let meta = core::mem::take(&mut credential.meta);
    for (mut key, mut value) in meta {
        key.zeroize();
        zeroize_json_value(&mut value);
    }
    if let Some(authorities) = credential.trusted_authorities.as_mut() {
        for authority in authorities.iter_mut() {
            authority.authority_type.zeroize();
            authority.values.zeroize();
        }
        authorities.clear();
    }
    credential.trusted_authorities = None;
    credential.require_cryptographic_holder_binding.zeroize();
    if let Some(claims) = credential.claims.as_mut() {
        for claim in claims.iter_mut() {
            if let Some(id) = claim.id.as_mut() {
                id.0.zeroize();
            }
            zeroize_claims_path(&mut claim.path);
            if let Some(values) = claim.values.as_mut() {
                for value in values.iter_mut() {
                    if let ClaimValue::String(value) = value {
                        value.zeroize();
                    }
                }
                values.clear();
            }
            claim.values = None;
            claim.intent_to_retain.zeroize();
        }
        claims.clear();
    }
    credential.claims = None;
    if let Some(claim_sets) = credential.claim_sets.as_mut() {
        for claim_set in claim_sets.iter_mut() {
            for id in &mut claim_set.0 {
                id.0.zeroize();
            }
            claim_set.0.clear();
        }
        claim_sets.clear();
    }
    credential.claim_sets = None;
}

fn zeroize_claims_path(path: &mut ClaimsPath) {
    for component in &mut path.0 {
        if let ClaimsPathComponent::Name(name) = component {
            name.zeroize();
        }
    }
    path.0.clear();
}
