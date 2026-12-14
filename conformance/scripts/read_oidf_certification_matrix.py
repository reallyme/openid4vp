#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Read validated scalar data from the public OIDF protocol-profile matrix."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

from oidf_certification_contract import ContractFailure, read_matrix_document

SAFE_IDENTIFIER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
SAFE_COMMIT = re.compile(r"[0-9a-f]{40}")


class MatrixFailure(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def main() -> int:
    parser = argparse.ArgumentParser(description="Read the OIDF protocol-profile matrix.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    commit_parser = subparsers.add_parser("commit")
    commit_parser.add_argument("matrix")
    inventory_parser = subparsers.add_parser("inventory")
    inventory_parser.add_argument("matrix")
    profiles_parser = subparsers.add_parser("profiles")
    profiles_parser.add_argument("matrix")
    profiles_parser.add_argument("--role", required=True, choices=("verifier", "wallet"))
    profiles_parser.add_argument("--profile")
    profiles_parser.add_argument("--include-credential-format", action="store_true")
    profiles_parser.add_argument("--include-response-mode", action="store_true")
    args = parser.parse_args()

    try:
        matrix = read_matrix(Path(args.matrix))
        if args.command == "commit":
            print(read_commit(matrix))
        elif args.command == "inventory":
            verify_inventory(matrix)
        elif args.command == "profiles":
            write_profiles(
                matrix,
                args.role,
                args.profile,
                args.include_credential_format,
                args.include_response_mode,
            )
        else:
            raise MatrixFailure("matrix_command_invalid")
        return 0
    except MatrixFailure as error:
        print(error.reason, file=sys.stderr)
        return 2


def read_matrix(path: Path) -> dict[str, Any]:
    try:
        policy, _ = read_matrix_document(path)
        return policy
    except ContractFailure as error:
        reason = "matrix_shape_invalid" if error.reason == "matrix_shape_invalid" else "matrix_file_invalid"
        raise MatrixFailure(reason) from None


def verify_inventory(matrix: dict[str, Any]) -> None:
    profiles = matrix.get("profiles", [])
    identifiers = {safe_identifier(profile.get("id")) for profile in profiles}
    verifier_count = sum(profile.get("role") == "verifier" for profile in profiles)
    wallet_count = sum(profile.get("role") == "wallet" for profile in profiles)
    if len(profiles) != 6 or len(identifiers) != 6 or verifier_count != 2 or wallet_count != 4:
        raise MatrixFailure("matrix_inventory_invalid")


def read_commit(matrix: dict[str, Any]) -> str:
    suite = matrix.get("suite")
    if not isinstance(suite, dict):
        raise MatrixFailure("matrix_shape_invalid")
    commit = suite.get("commit")
    if not isinstance(commit, str) or SAFE_COMMIT.fullmatch(commit) is None:
        raise MatrixFailure("matrix_commit_invalid")
    return commit


def write_profiles(
    matrix: dict[str, Any],
    role: str,
    selected_profile_id: str | None = None,
    include_credential_format: bool = False,
    include_response_mode: bool = False,
) -> None:
    profiles = matrix.get("profiles")
    if not isinstance(profiles, list):
        raise MatrixFailure("matrix_shape_invalid")
    count = 0
    if selected_profile_id is not None:
        selected_profile_id = safe_identifier(selected_profile_id)
    for profile in profiles:
        if not isinstance(profile, dict) or profile.get("role") != role:
            continue
        profile_id = safe_identifier(profile.get("id"))
        if selected_profile_id is not None and profile_id != selected_profile_id:
            continue
        plan_id = safe_identifier(profile.get("plan_id"))
        expression = safe_expression(profile.get("expression"))
        module_count = expected_module_count(profile)
        fields: list[str | int] = [profile_id, plan_id, expression, module_count]
        if include_credential_format:
            if role != "wallet":
                raise MatrixFailure("matrix_credential_format_role_invalid")
            fields.append(profile_credential_format(profile))
        if include_response_mode:
            if role != "wallet":
                raise MatrixFailure("matrix_response_mode_role_invalid")
            fields.append(profile_response_mode(profile))
        print("\t".join(str(field) for field in fields))
        count += 1
    if count == 0:
        raise MatrixFailure("matrix_role_profiles_missing")


def profile_credential_format(profile: dict[str, Any]) -> str:
    return profile_variant_value(
        profile,
        "credential_format",
        {"sd_jwt_vc", "iso_mdl"},
        "matrix_credential_format_invalid",
        "matrix_credential_format_ambiguous",
    )


def profile_response_mode(profile: dict[str, Any]) -> str:
    return profile_variant_value(
        profile,
        "response_mode",
        {"direct_post.jwt", "dc_api.jwt"},
        "matrix_response_mode_invalid",
        "matrix_response_mode_ambiguous",
    )


def profile_variant_value(
    profile: dict[str, Any],
    key: str,
    supported: set[str],
    invalid_reason: str,
    ambiguous_reason: str,
) -> str:
    groups = profile.get("expected_groups")
    if not isinstance(groups, list) or not groups:
        raise MatrixFailure("matrix_shape_invalid")
    values: set[str] = set()
    for group in groups:
        if not isinstance(group, dict):
            raise MatrixFailure("matrix_shape_invalid")
        variants = group.get("variants")
        if not isinstance(variants, dict):
            raise MatrixFailure("matrix_shape_invalid")
        value = variants.get(key)
        if not isinstance(value, str) or value not in supported:
            raise MatrixFailure(invalid_reason)
        values.add(value)
    if len(values) != 1:
        raise MatrixFailure(ambiguous_reason)
    return values.pop()


def expected_module_count(profile: dict[str, Any]) -> int:
    groups = profile.get("expected_groups")
    if not isinstance(groups, list) or not groups:
        raise MatrixFailure("matrix_shape_invalid")
    count = 0
    for group in groups:
        if not isinstance(group, dict):
            raise MatrixFailure("matrix_shape_invalid")
        modules = group.get("modules")
        if not isinstance(modules, list) or not modules:
            raise MatrixFailure("matrix_shape_invalid")
        for module_id in modules:
            safe_identifier(module_id)
        count += len(modules)
    return count


def safe_identifier(value: Any) -> str:
    if not isinstance(value, str) or SAFE_IDENTIFIER.fullmatch(value) is None:
        raise MatrixFailure("matrix_identifier_invalid")
    return value


def safe_expression(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or "\t" in value
        or "\n" in value
        or "\r" in value
    ):
        raise MatrixFailure("matrix_expression_invalid")
    return value


if __name__ == "__main__":
    sys.exit(main())
