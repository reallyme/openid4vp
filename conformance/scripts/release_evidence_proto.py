# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Validate and serialize repository release records using the Buf descriptor."""

import json
import sys

from google.protobuf import json_format
from google.protobuf.descriptor import FieldDescriptor

from control_proto_json import enum_for_label, legacy_enum_name
from verifier_control_proto import verifier_message

MAX_EVIDENCE_BYTES = 16_384
MAX_PRECISE_JSON_INTEGER = (1 << 53) - 1
UINT32_MAX = (1 << 32) - 1
MESSAGES = {
    "attestation": "CratesPreflightAttestation",
    "ledger": "CratesPublicationLedger",
}
# Legacy JSON uses an explicit null for unpublished archive digests.
NULLABLE_FIELD = "reallyme.openid4vp.v1.CratePublicationEntry.archive_sha256"


class ReleaseEvidenceError(ValueError):
    """Invalid release evidence without values from the input document."""


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReleaseEvidenceError("duplicate_field")
        result[key] = value
    return result


def reject_constant(_value):
    raise ReleaseEvidenceError("invalid_number")


def from_legacy_value(value, field):
    if value is None and field.full_name == NULLABLE_FIELD:
        return None
    if field.type == FieldDescriptor.TYPE_MESSAGE:
        return from_legacy_object(value, field.message_type)
    if field.type == FieldDescriptor.TYPE_ENUM:
        member = enum_for_label(field.enum_type, value)
        if member is None or member.number == 0:
            raise ReleaseEvidenceError("invalid_enum")
        return member.name
    if field.type in (FieldDescriptor.TYPE_UINT32, FieldDescriptor.TYPE_UINT64):
        maximum = UINT32_MAX if field.type == FieldDescriptor.TYPE_UINT32 else MAX_PRECISE_JSON_INTEGER
        if type(value) is not int or not 0 <= value <= maximum:
            raise ReleaseEvidenceError("invalid_integer")
        return value
    if field.type == FieldDescriptor.TYPE_STRING and isinstance(value, str) and value:
        return value
    raise ReleaseEvidenceError("invalid_field_value")


def from_legacy_object(value, descriptor):
    if not isinstance(value, dict) or value.keys() != {field.json_name for field in descriptor.fields}:
        raise ReleaseEvidenceError("invalid_fields")
    converted = {}
    for field in descriptor.fields:
        field_value = value[field.json_name]
        if field.is_repeated:
            if not isinstance(field_value, list):
                raise ReleaseEvidenceError("invalid_repeated_field")
            converted[field.json_name] = [from_legacy_value(item, field) for item in field_value]
        else:
            converted[field.json_name] = from_legacy_value(field_value, field)
    return converted


def to_legacy_value(value, field):
    if field.type == FieldDescriptor.TYPE_MESSAGE:
        return to_legacy_object(value, field.message_type)
    if field.type == FieldDescriptor.TYPE_ENUM:
        return legacy_enum_name(field.enum_type.values_by_name[value])
    if field.type == FieldDescriptor.TYPE_UINT64:
        # GitHub run IDs were JSON numbers in the original signed envelope.
        return int(value)
    return value


def to_legacy_object(value, descriptor):
    # Field order comes from the schema and retains the published JSON layout.
    converted = {}
    for field in descriptor.fields:
        name = field.json_name
        if field.full_name == NULLABLE_FIELD and name not in value:
            converted[name] = None
        elif field.is_repeated:
            converted[name] = [to_legacy_value(item, field) for item in value[name]]
        else:
            converted[name] = to_legacy_value(value[name], field)
    return converted


def encode_release_record(kind: str, data: bytes) -> bytes:
    if not 0 < len(data) <= MAX_EVIDENCE_BYTES or kind not in MESSAGES:
        raise ReleaseEvidenceError("invalid_input")
    message = verifier_message(MESSAGES[kind])()
    try:
        legacy = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields,
                            parse_constant=reject_constant)
        projected = from_legacy_object(legacy, message.DESCRIPTOR)
        json_format.ParseDict(projected, message)
        canonical = json_format.MessageToDict(message, always_print_fields_with_no_presence=True)
        rendered = json.dumps(to_legacy_object(canonical, message.DESCRIPTOR), indent=2) + "\n"
        encoded = rendered.encode("ascii")
    except ReleaseEvidenceError:
        raise
    except (UnicodeError, ValueError, RecursionError, json_format.Error):
        raise ReleaseEvidenceError("invalid_record") from None
    if len(encoded) > MAX_EVIDENCE_BYTES:
        raise ReleaseEvidenceError("invalid_output_size")
    return encoded


def main() -> int:
    if len(sys.argv) != 2:
        return 2
    try:
        result = encode_release_record(sys.argv[1], sys.stdin.buffer.read(MAX_EVIDENCE_BYTES + 1))
        sys.stdout.buffer.write(result)
    except (ReleaseEvidenceError, OSError):
        # The parent reports a fixed error. Values from rejected input stay private.
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
