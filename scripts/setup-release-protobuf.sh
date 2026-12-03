#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
runner_venv="${RUNNER_TEMP:?}/openid4vp-release-protobuf"
python3 -m venv "$runner_venv"
"$runner_venv/bin/python" -m pip install --disable-pip-version-check --no-input \
  --only-binary=:all: --require-hashes -r "$repository_root/scripts/protobuf-requirements.lock"
printf 'OPENID4VP_RELEASE_PYTHON=%s\n' "$runner_venv/bin/python" >> "${GITHUB_ENV:?}"
