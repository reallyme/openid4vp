#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

if ! command -v java >/dev/null 2>&1; then
  echo "session store model check failed: Java is not installed" >&2
  exit 1
fi

if [[ ! -f "${TLA2TOOLS_JAR:-}" || ! -r "${TLA2TOOLS_JAR:-}" ]]; then
  echo "session store model check failed: set TLA2TOOLS_JAR to a readable tla2tools.jar" >&2
  exit 1
fi

model_dir="$(dirname "$0")/../formal/tla"
readonly model_dir
state_dir="$(mktemp -d)"
trap 'rm -rf -- "${state_dir}"' EXIT

# Keep the model check independent of Cargo and propagate TLC failures to CI.
java -Xmx1g -XX:+UseParallelGC -cp "${TLA2TOOLS_JAR}" tlc2.TLC \
  -workers 2 -metadir "${state_dir}" \
  -config "${model_dir}/VerifierSessionStore.cfg" \
  "${model_dir}/VerifierSessionStore.tla"
