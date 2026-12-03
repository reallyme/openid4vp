# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Read and write the protobuf-owned OIDF certification JSON profile."""

import json
import os
import re
import stat
import tempfile
from pathlib import Path

from google.protobuf import json_format

from control_proto_json import decode_projected_json, encode_projected_json, enum_for_label
from verifier_control_proto import verifier_message

MAX_CERTIFICATION_JSON_BYTES = 2_000_000
MAX_RUNNER_JSON_BYTES = 16 * 1024
OIDF_INSTANCE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
COMMIT_ID = re.compile(r"[0-9a-f]{40}")
MAX_UINT32 = (1 << 32) - 1

CertificationMatrix = verifier_message("OidfCertificationMatrix")
RunnerResult = verifier_message("OidfRunnerResult")
CompatibilityReceipt = verifier_message("OidfCompatibilityReceipt")


class ContractFailure(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def strict_json(data: bytes, maximum: int):
    if len(data) > maximum:
        raise ContractFailure("certification_json_too_large")
    try:
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=reject_duplicates,
            parse_constant=reject_non_finite,
        )
    except (UnicodeError, ValueError, RecursionError):
        raise ContractFailure("certification_json_invalid") from None


def reject_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ContractFailure("certification_json_duplicate_field")
        obj[key] = value
    return obj


def reject_non_finite(_value):
    raise ContractFailure("certification_json_invalid_number")


def read_bounded(path: Path, maximum: int) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
                raise ContractFailure("certification_file_invalid")
            content = file.read(maximum + 1)
    except OSError:
        raise ContractFailure("certification_file_unreadable") from None
    if len(content) > maximum:
        raise ContractFailure("certification_json_too_large")
    return content


def parse_message(payload, message):
    try:
        return decode_projected_json(payload, message)
    except (json_format.ParseError, RecursionError, ValueError):
        raise ContractFailure("certification_schema_invalid") from None


def read_matrix_document(path: Path):
    payload = strict_json(read_bounded(path, MAX_CERTIFICATION_JSON_BYTES), MAX_CERTIFICATION_JSON_BYTES)
    document = parse_message(payload, CertificationMatrix())
    if type(payload.get("schema_version")) is not int or document.schema_version != 1:
        raise ContractFailure("matrix_shape_invalid")
    # Policy checks use the reviewed JSON presentation, including explicit empty
    # lists. The generated message admits every field before any policy reads it.
    return payload, document


def enum_number(message, field: str, label: str) -> int:
    descriptor = message.DESCRIPTOR.fields_by_name[field].enum_type
    value = enum_for_label(descriptor, label)
    if value is None or value.number == 0:
        raise ContractFailure("certification_enum_invalid")
    return value.number


def write_json_bytes(path: Path, content: bytes) -> None:
    temporary = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".oidf-result-", delete=False) as file:
            temporary = file.name
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
        temporary = None
    except OSError:
        raise ContractFailure("result_write_failed") from None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def write_runner_result(
    path: Path, status: str, reason: str, triggered: int | None,
    profile_id: str | None = None, plan_instance_id: str | None = None,
    *, plan_id: str | None = None,
) -> None:
    if triggered is not None and (
        type(triggered) is not int or not 0 <= triggered <= MAX_UINT32
    ):
        raise ContractFailure("certification_count_invalid")
    report = RunnerResult(
        status=enum_number(RunnerResult, "status", status),
        reason=enum_number(RunnerResult, "reason", reason),
    )
    for name, value in (
        ("triggered_modules", triggered), ("profile_id", profile_id),
        ("plan_instance_id", plan_instance_id), ("plan_id", plan_id),
    ):
        if value is not None:
            try:
                setattr(report, name, value)
            except (TypeError, ValueError):
                raise ContractFailure("certification_result_invalid") from None
    encoded = encode_projected_json(report)
    if len(encoded) > MAX_RUNNER_JSON_BYTES:
        raise ContractFailure("certification_json_too_large")
    write_json_bytes(path, encoded)


def read_runner_result(path: Path):
    payload = strict_json(read_bounded(path, MAX_RUNNER_JSON_BYTES), MAX_RUNNER_JSON_BYTES)
    report = parse_message(payload, RunnerResult())
    if (
        not report.status
        or not report.reason
        or (
            report.HasField("triggered_modules")
            and type(payload.get("triggered_modules")) is not int
        )
    ):
        raise ContractFailure("certification_result_invalid")
    return report


def read_runner_coverage(path: Path, expected: int, profile_id: str) -> str:
    report = read_runner_result(path)
    if (
        expected <= 0
        or report.status != enum_number(RunnerResult, "status", "passed")
        or report.reason != enum_number(RunnerResult, "reason", "flow_driver_completed")
        or not report.HasField("triggered_modules")
        or report.triggered_modules != expected
        or report.profile_id != profile_id
        or OIDF_INSTANCE_ID_PATTERN.fullmatch(report.plan_instance_id) is None
    ):
        raise ContractFailure("runner_coverage_mismatch")
    return report.plan_instance_id


def write_compatibility_receipt(path: Path, matrix: Path, repository: str, suite: str) -> None:
    if COMMIT_ID.fullmatch(repository) is None or COMMIT_ID.fullmatch(suite) is None:
        raise ContractFailure("compatibility_revision_invalid")
    _, policy = read_matrix_document(matrix)
    if suite != policy.suite.commit:
        raise ContractFailure("compatibility_suite_revision_mismatch")
    report = CompatibilityReceipt(
        schema_version=1,
        scope=enum_number(CompatibilityReceipt, "scope", "protocol_compatibility"),
        status=enum_number(CompatibilityReceipt, "status", "validated"),
        repository_revision=repository,
        suite_revision=suite,
        profile_inventory_count=len(policy.profiles),
        oidf_plan_execution=False,
        certification_evidence=False,
    )
    write_json_bytes(path, encode_projected_json(report))


def write_discovery_document(path: Path, message_name: str, payload: dict) -> None:
    report = parse_message(payload, verifier_message(message_name)())
    projected = json.loads(encode_projected_json(report))
    retain_empty_members(projected, payload)
    contents = (json.dumps(projected, indent=2) + "\n").encode("utf-8")
    write_json_bytes(path, contents)


def retain_empty_members(projected, original) -> None:
    """Preserve the discovery profile's explicit nulls and empty collections."""
    if isinstance(projected, dict) and isinstance(original, dict):
        for name, value in original.items():
            if name in projected:
                retain_empty_members(projected[name], value)
            elif value is None or value == [] or value == {}:
                projected[name] = value
    elif isinstance(projected, list) and isinstance(original, list):
        for child, source in zip(projected, original, strict=True):
            retain_empty_members(child, source)
