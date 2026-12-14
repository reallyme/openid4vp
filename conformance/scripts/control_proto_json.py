# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Load generated control-plane messages and project their deployed JSON."""

import json
from pathlib import Path

from google.protobuf import descriptor_pb2, descriptor_pool, json_format, message_factory
from google.protobuf.descriptor import FieldDescriptor


def load_pool(filename):
    descriptor = Path(__file__).with_name(filename).read_text(encoding="ascii")
    schema = descriptor_pb2.FileDescriptorSet.FromString(bytes.fromhex(descriptor))
    pool = descriptor_pool.DescriptorPool()
    for dependency in schema.file:
        pool.Add(dependency)
    return pool


def message_class(pool, name):
    return message_factory.GetMessageClass(pool.FindMessageTypeByName(name))


def legacy_enum_name(value):
    prefix = value.type.values_by_number[0].name.removesuffix("_UNSPECIFIED") + "_"
    return value.name.removeprefix(prefix).lower()


def enum_for_label(enum, label):
    if not isinstance(label, str):
        return None
    return next((value for value in enum.values if legacy_enum_name(value) == label), None)


def decode_projected_json(payload, message):
    return json_format.ParseDict(project_fields(payload, message.DESCRIPTOR, False), message)


def encode_projected_json(message, *, enum_label=legacy_enum_name):
    payload = project_fields(json_format.MessageToDict(message), message.DESCRIPTOR, True, enum_label)
    return (json.dumps(payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
            + "\n").encode("ascii")


def project_fields(payload, descriptor, to_legacy, enum_label=legacy_enum_name):
    if not isinstance(payload, dict):
        raise json_format.ParseError("expected a control message object")
    fields_by_json_name = {field.json_name: field for field in descriptor.fields}
    transformed = {}
    for name, value in payload.items():
        field = fields_by_json_name.get(name) or descriptor.fields_by_name.get(name)
        if field is None:
            raise json_format.ParseError("unknown control message field")
        if field.json_name in transformed:
            raise json_format.ParseError("duplicate control message field")
        if field.type == FieldDescriptor.TYPE_MESSAGE and field.message_type.GetOptions().map_entry:
            if not isinstance(value, dict):
                raise json_format.ParseError("expected a control message map")
            entry = field.message_type.fields_by_name["value"]
            value = {key: project_value(item, entry, to_legacy, enum_label)
                     for key, item in value.items()}
        elif field.is_repeated:
            if not isinstance(value, list):
                raise json_format.ParseError("expected a repeated control message field")
            value = [project_value(item, field, to_legacy, enum_label) for item in value]
        else:
            value = project_value(value, field, to_legacy, enum_label)
        transformed[field.json_name] = value
    return transformed


def project_value(value, field, to_legacy, enum_label):
    if value is None:
        return value
    if field.type == FieldDescriptor.TYPE_MESSAGE:
        return project_fields(value, field.message_type, to_legacy, enum_label)
    if field.type != FieldDescriptor.TYPE_ENUM:
        return value
    if isinstance(value, int):
        if isinstance(value, bool) or value not in field.enum_type.values_by_number:
            raise json_format.ParseError("unknown control message enum value")
        return value
    if not isinstance(value, str):
        raise json_format.ParseError("invalid control message enum value")
    if to_legacy:
        member = field.enum_type.values_by_name.get(value)
        if member is None:
            raise json_format.ParseError("unknown control message enum name")
        return enum_label(member)
    member = field.enum_type.values_by_name.get(value) or enum_for_label(field.enum_type, value)
    if member is None:
        raise json_format.ParseError("unknown control message enum name")
    return member.name
