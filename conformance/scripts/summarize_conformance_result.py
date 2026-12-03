#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Write a non-PII Markdown summary for conformance result JSON files."""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from control_proto_json import legacy_enum_name
from oidf_certification_contract import ContractFailure, read_runner_result


@dataclass(frozen=True)
class ResultRecord:
    path: str
    status: str
    reason: str
    plan_id: str | None
    profile_id: str | None
    triggered_modules: int | None


class SummaryFailure(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Summarize OpenID4VP conformance JSON result files.",
    )
    parser.add_argument("paths", nargs="+", help="result JSON files")
    parser.add_argument(
        "--output",
        default=os.environ.get("GITHUB_STEP_SUMMARY"),
        help="Markdown output path; defaults to GITHUB_STEP_SUMMARY",
    )
    args = parser.parse_args()
    try:
        records = [read_result(path) for path in args.paths]
        summary = build_summary(records)
        if args.output:
            append_summary(args.output, summary)
        else:
            print(summary, end="")
        return 0
    except SummaryFailure as error:
        print(error.reason, file=sys.stderr)
        return 2


def read_result(path: str) -> ResultRecord:
    try:
        report = read_runner_result(Path(path))
    except ContractFailure as error:
        raise SummaryFailure(error.reason) from None
    fields = report.DESCRIPTOR.fields_by_name
    status = fields["status"].enum_type.values_by_number[report.status]
    reason = fields["reason"].enum_type.values_by_number[report.reason]
    return ResultRecord(
        path=path,
        status=legacy_enum_name(status),
        reason=legacy_enum_name(reason),
        plan_id=report.plan_id if report.HasField("plan_id") else None,
        profile_id=report.profile_id if report.HasField("profile_id") else None,
        triggered_modules=report.triggered_modules if report.HasField("triggered_modules") else None,
    )


def build_summary(records: list[ResultRecord]) -> str:
    if len(records) == 0:
        raise SummaryFailure("no_result_files")
    lines = [
        "## OpenID4VP Conformance",
        "",
        "| Result file | Plan | Profile | Status | Reason | Triggered modules |",
        "| --- | --- | --- | --- | --- | ---: |",
    ]
    for record in records:
        lines.append(
            "| {path} | {plan} | {profile} | {status} | {reason} | {triggered} |".format(
                path=markdown_escape(os.path.basename(record.path)),
                plan=markdown_escape(record.plan_id or "-"),
                profile=markdown_escape(record.profile_id or "-"),
                status=markdown_escape(record.status),
                reason=markdown_escape(record.reason),
                triggered="-" if record.triggered_modules is None else str(record.triggered_modules),
            )
        )
    lines.append("")
    return "\n".join(lines)


def markdown_escape(value: str) -> str:
    return value.replace("|", "\\|")


def append_summary(path: str, summary: str) -> None:
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(summary)
    except OSError as exc:
        raise SummaryFailure("summary_file_unwritable") from exc


if __name__ == "__main__":
    sys.exit(main())
