#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

schema=crates/proto/proto/reallyme/openid4vp/v1/openid4vp_application.proto
certification_schema=crates/proto/proto/reallyme/openid4vp/v1/openid4vp_certification.proto
conformance_schema=crates/proto/proto/reallyme/openid4vp/v1/openid4vp_conformance.proto
release_schema=crates/proto/proto/reallyme/openid4vp/v1/openid4vp_release.proto
output=conformance/scripts/openid4vp_application.pb.hex
descriptor=$(mktemp)
trap 'rm -f -- "$descriptor"' EXIT

# The driver loads this descriptor through the protobuf runtime. Keep the
# generated descriptor tied to the same Buf schema used by the Rust host.
buf build --as-file-descriptor-set --exclude-source-info \
  --path "$schema" --path "$certification_schema" \
  --path "$conformance_schema" --path "$release_schema" -o "$descriptor"
hex_descriptor=$(node --input-type=module -e '
  import { readFileSync } from "node:fs";
  const rows = readFileSync(process.argv[1]).toString("hex").match(/.{1,80}/g) ?? [];
  process.stdout.write(rows.join("\n"));
' "$descriptor")

if [[ "${1:-}" == --check ]]; then
  printf '%s\n' "$hex_descriptor" | diff -u "$output" -
else
  printf '%s\n' "$hex_descriptor" > "$output"
fi
