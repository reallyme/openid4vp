#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly repository_root
cd "${repository_root}"
for executable in protoc-gen-reallyme-buffa protoc-gen-reallyme-buffa-packaging; do
  if [[ "$("${executable}" --version)" != "${executable} 0.1.3" ]]; then
    printf 'The published ReallyMe Buffa 0.1.3 generators are required.\n' >&2
    exit 1
  fi
done
generation_root="$(mktemp -d /tmp/reallyme-openid4vp-proto.XXXXXX)"

cleanup_generation_root() {
  case "${generation_root}" in
    /tmp/reallyme-openid4vp-proto.*)
      rm -rf -- "${generation_root}"
      ;;
    *)
      return 1
      ;;
  esac
}
trap cleanup_generation_root EXIT

# Buffa packaging discovers adjacent ReallyMe crates when generation runs in a
# multi-repository checkout. Isolating the module prevents a schema update in
# OpenID4VP from rewriting or requiring write access to sibling repositories.
mkdir -p "${generation_root}/crates/proto"
cp -R \
  "${repository_root}/crates/proto/proto" \
  "${generation_root}/crates/proto/proto"
cp "${repository_root}/buf.yaml" "${generation_root}/buf.yaml"
cp "${repository_root}/buf.gen.yaml" "${generation_root}/buf.gen.yaml"

(
  cd "${generation_root}"
  # Validate the complete descriptor set before invoking code generators. This
  # prevents a generator-specific parser from becoming the schema validator.
  buf build .
  buf lint
  buf generate
)

readonly generated_relative_root="crates/proto/src/generated/buffa"
# Publish the complete native generator output and remove stale generated files.
rm -rf -- "${repository_root}/${generated_relative_root}"
cp -R "${generation_root}/${generated_relative_root}" "${repository_root}/${generated_relative_root}"
find "${repository_root}/${generated_relative_root}" -name '*.rs' -print0 |
  xargs -0 rustfmt --edition 2021
