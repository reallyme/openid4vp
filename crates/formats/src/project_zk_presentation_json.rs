// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Enumeration;
use reallyme_codec::base64::{base64_to_bytes, bytes_to_base64};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use serde::Deserialize;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::report_zk_error::{ZkFormatError, ZkFormatErrorReason};
use crate::zeroize_json::zeroize_json_value;

use super::MAX_ZK_PRESENTATION_PROOF_BYTES;

const PROFILE_PREFIX: &str = "ZK_PRESENTATION_PROFILE_";
const SUITE_PREFIX: &str = "ZK_PRESENTATION_PROOF_SUITE_";
const STAGE_PREFIX: &str = "ZK_PRESENTATION_STAGE_KIND_";
// The deepest deployed member is an octet inside a stage's artifact identity.
const MAX_LEGACY_JSON_DEPTH: usize = 8;

fn invalid() -> ZkFormatError {
    ZkFormatError::new(ZkFormatErrorReason::InvalidPresentationEncoding)
}

struct Scratch(Value);
impl Drop for Scratch {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

/// Preserve the deployed vp_token spellings and octet arrays while deriving
/// field presence and validation from the generated protobuf message.
pub(super) fn encode(message: &pb::ZkPresentation) -> Result<Value, ZkFormatError> {
    let mut scratch = Scratch(serde_json::to_value(message).map_err(|_| invalid())?);
    snake_names(&mut scratch.0);
    let envelope = scratch.0.as_object_mut().ok_or_else(invalid)?;
    outgoing_enum(envelope, "profile", PROFILE_PREFIX)?;
    outgoing_enum(envelope, "proof_suite", SUITE_PREFIX)?;
    envelope
        .entry("derived_claims")
        .or_insert_with(|| Value::Array(Vec::new()));
    let binding = object_field(envelope, "binding")?;
    binding
        .entry("transaction_data_hash")
        .or_insert(Value::Null);
    project_binding(binding, to_octets)?;
    for stage in stages(envelope)? {
        outgoing_enum(stage, "stage", STAGE_PREFIX)?;
        project_stage_bytes(stage, to_octets)?;
        let (field, kind) = if stage.contains_key("artifact_set_identity_sha256") {
            ("artifact_set_identity_sha256", "artifact_set")
        } else {
            ("artifact_manifest_sha256", "manifest")
        };
        let mut digest = Scratch(stage.remove(field).ok_or_else(invalid)?);
        to_octets(&mut digest.0)?;
        stage.insert(
            "artifact_identity".into(),
            Value::Object(Map::from_iter([
                ("kind".into(), Value::String(kind.into())),
                ("sha256".into(), core::mem::take(&mut digest.0)),
            ])),
        );
    }
    Ok(core::mem::take(&mut scratch.0))
}

pub(super) fn decode(value: &Value) -> Result<pb::ZkPresentation, ZkFormatError> {
    // ProtoJSON already uses the canonical representation. The historical
    // OpenID object is recognizable by its snake-case proof-suite member.
    if value.get("proof_suite").is_none_or(|suite| {
        suite
            .as_str()
            .is_some_and(|name| name.starts_with(SUITE_PREFIX))
            || suite.is_number()
    }) {
        return pb::ZkPresentation::deserialize(value).map_err(|_| invalid());
    }
    // This API also accepts values constructed by Rust callers. Check depth
    // before cloning so even an unknown member cannot trigger deep recursion.
    validate_legacy_shape(value, 0)?;
    let mut scratch = Scratch(value.clone());
    let envelope = scratch.0.as_object_mut().ok_or_else(invalid)?;
    incoming_enum::<pb::ZkPresentationProfile>(envelope, "profile", PROFILE_PREFIX)?;
    incoming_enum::<pb::ZkPresentationProofSuite>(envelope, "proof_suite", SUITE_PREFIX)?;
    project_binding(object_field(envelope, "binding")?, from_octets)?;
    for stage in stages(envelope)? {
        incoming_enum::<pb::ZkPresentationStageKind>(stage, "stage", STAGE_PREFIX)?;
        project_stage_bytes(stage, from_octets)?;
        let mut artifact = Scratch(stage.remove("artifact_identity").ok_or_else(invalid)?);
        let object = artifact.0.as_object_mut().ok_or_else(invalid)?;
        if object.len() != 2 {
            return Err(invalid());
        }
        let field = match object.get("kind").and_then(Value::as_str) {
            Some("manifest") => "artifact_manifest_sha256",
            Some("artifact_set") => "artifact_set_identity_sha256",
            _ => return Err(invalid()),
        };
        if stage.contains_key(field) {
            return Err(invalid());
        }
        let mut digest = Scratch(object.remove("sha256").ok_or_else(invalid)?);
        from_octets(&mut digest.0)?;
        stage.insert(field.into(), core::mem::take(&mut digest.0));
    }
    pb::ZkPresentation::deserialize(&scratch.0).map_err(|_| invalid())
}

fn object_field<'a>(
    object: &'a mut Map<String, Value>,
    field: &str,
) -> Result<&'a mut Map<String, Value>, ZkFormatError> {
    object
        .get_mut(field)
        .and_then(Value::as_object_mut)
        .ok_or_else(invalid)
}

fn stages(
    object: &mut Map<String, Value>,
) -> Result<impl Iterator<Item = &mut Map<String, Value>>, ZkFormatError> {
    let array = object
        .get_mut("stages")
        .and_then(Value::as_array_mut)
        .ok_or_else(invalid)?;
    // Validate the complete collection before projecting it so a malformed
    // stage cannot disappear through an iterator adaptor.
    if array.iter().any(|stage| !stage.is_object()) {
        return Err(invalid());
    }
    Ok(array.iter_mut().filter_map(Value::as_object_mut))
}

fn project_binding(
    binding: &mut Map<String, Value>,
    transcode: fn(&mut Value) -> Result<(), ZkFormatError>,
) -> Result<(), ZkFormatError> {
    for field in ["nonce_hash", "audience_hash"] {
        transcode(binding.get_mut(field).ok_or_else(invalid)?)?;
    }
    if let Some(value) = binding
        .get_mut("transaction_data_hash")
        .filter(|value| !value.is_null())
    {
        transcode(value)?;
    }
    Ok(())
}

fn project_stage_bytes(
    stage: &mut Map<String, Value>,
    transcode: fn(&mut Value) -> Result<(), ZkFormatError>,
) -> Result<(), ZkFormatError> {
    for field in ["proof", "public_inputs"] {
        transcode(stage.get_mut(field).ok_or_else(invalid)?)?;
    }
    Ok(())
}

fn to_octets(value: &mut Value) -> Result<(), ZkFormatError> {
    let encoded = value.as_str().ok_or_else(invalid)?;
    let bytes = Zeroizing::new(base64_to_bytes(encoded).map_err(|_| invalid())?);
    let array = Value::Array(bytes.iter().copied().map(Value::from).collect());
    zeroize_json_value(value);
    *value = array;
    Ok(())
}

fn from_octets(value: &mut Value) -> Result<(), ZkFormatError> {
    let array = value.as_array().ok_or_else(invalid)?;
    if array.len() > MAX_ZK_PRESENTATION_PROOF_BYTES {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(array.len())
        .map_err(|_| invalid())?;
    for octet in array {
        let octet = octet.as_u64().ok_or_else(invalid)?;
        bytes.push(u8::try_from(octet).map_err(|_| invalid())?);
    }
    zeroize_json_value(value);
    *value = Value::String(bytes_to_base64(&bytes));
    Ok(())
}

fn validate_legacy_shape(value: &Value, depth: usize) -> Result<(), ZkFormatError> {
    if depth > MAX_LEGACY_JSON_DEPTH {
        return Err(invalid());
    }
    let child_depth = depth.checked_add(1).ok_or_else(invalid)?;
    match value {
        Value::Array(elements) if elements.len() <= MAX_ZK_PRESENTATION_PROOF_BYTES => elements
            .iter()
            .try_for_each(|element| validate_legacy_shape(element, child_depth)),
        Value::Array(_) => Err(invalid()),
        Value::Object(members) => members
            .values()
            .try_for_each(|member| validate_legacy_shape(member, child_depth)),
        _ => Ok(()),
    }
}

fn legacy_enum_name(name: &str, prefix: &str) -> Option<String> {
    let suffix = name.strip_prefix(prefix)?;
    let mut chars = suffix.chars().peekable();
    let mut result = String::new();
    while let Some(character) = chars.next() {
        // The deployed Rust Serde spelling leaves digits adjacent to their
        // label, while protobuf enum identifiers separate them with underscores.
        if character != '_' || !chars.peek().is_some_and(char::is_ascii_digit) {
            result.push(character.to_ascii_lowercase());
        }
    }
    Some(result)
}

fn outgoing_enum(
    object: &mut Map<String, Value>,
    field: &str,
    prefix: &str,
) -> Result<(), ZkFormatError> {
    let value = object.get_mut(field).ok_or_else(invalid)?;
    let name = value
        .as_str()
        .and_then(|name| legacy_enum_name(name, prefix))
        .ok_or_else(invalid)?;
    *value = Value::String(name);
    Ok(())
}

fn incoming_enum<E: Enumeration + 'static>(
    object: &mut Map<String, Value>,
    field: &str,
    prefix: &str,
) -> Result<(), ZkFormatError> {
    let value = object.get_mut(field).ok_or_else(invalid)?;
    let name = value.as_str().ok_or_else(invalid)?;
    let variant = E::values()
        .iter()
        .find(|variant| legacy_enum_name(variant.proto_name(), prefix).as_deref() == Some(name))
        .ok_or_else(invalid)?;
    *value = Value::String(variant.proto_name().into());
    Ok(())
}

fn snake_names(value: &mut Value) {
    match value {
        Value::Object(object) => {
            for (name, mut member) in core::mem::take(object) {
                snake_names(&mut member);
                let mut field = String::new();
                for letter in name.chars() {
                    if letter.is_ascii_uppercase() {
                        field.push('_');
                    }
                    field.push(letter.to_ascii_lowercase());
                }
                object.insert(field, member);
            }
        }
        Value::Array(values) => values.iter_mut().for_each(snake_names),
        _ => {}
    }
}
