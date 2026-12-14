#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Schema-backed certification artifact commands for the shell runners and CI."""

import argparse
import sys
from pathlib import Path

from oidf_certification_contract import (
    ContractFailure,
    MAX_RUNNER_JSON_BYTES,
    parse_message,
    read_runner_coverage,
    strict_json,
    write_compatibility_receipt,
    write_runner_result,
)
from verifier_control_proto import verifier_message
from wallet_control_proto import wallet_message


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("write-plan")
    plan.add_argument("output", type=Path)
    plan.add_argument("profile")
    plan.add_argument("plan")
    plan.add_argument("status")
    plan.add_argument("reason")
    plan.add_argument("count", nargs="?", type=int)
    coverage = commands.add_parser("coverage")
    coverage.add_argument("input", type=Path)
    coverage.add_argument("count", type=int)
    coverage.add_argument("profile")
    health = commands.add_parser("health")
    health.add_argument("role", choices=("verifier", "wallet"))
    receipt = commands.add_parser("compatibility")
    receipt.add_argument("output", type=Path)
    receipt.add_argument("matrix", type=Path)
    receipt.add_argument("repository_revision")
    receipt.add_argument("suite_revision")

    args = parser.parse_args()
    try:
        if args.command == "write-plan":
            write_runner_result(
                args.output, args.status, args.reason, args.count, args.profile,
                plan_id=args.plan,
            )
        elif args.command == "coverage":
            print(read_runner_coverage(args.input, args.count, args.profile))
        elif args.command == "health":
            response = (verifier_message("VerifierControlHealth") if args.role == "verifier"
                        else wallet_message("OidfHarnessHealthResponse"))
            payload = strict_json(sys.stdin.buffer.read(MAX_RUNNER_JSON_BYTES + 1), MAX_RUNNER_JSON_BYTES)
            if not parse_message(payload, response()).composed_flow_driver_enabled:
                raise ContractFailure("composed_flow_driver_unavailable")
        elif args.command == "compatibility":
            write_compatibility_receipt(
                args.output, args.matrix, args.repository_revision, args.suite_revision,
            )
    except ContractFailure as error:
        print(error.reason, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
