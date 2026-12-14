#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

readonly repository_format='^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$'
readonly version_format='^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$'
readonly sha_format='^[0-9a-f]{40}$'
if [[ ! "${GITHUB_REPOSITORY:-}" =~ $repository_format ||
      ! "${RELEASE_VERSION:-}" =~ $version_format ||
      ! "${RELEASE_SHA:-}" =~ $sha_format ]]; then
  echo "Invalid GitHub release identity" >&2
  exit 1
fi
readonly release_tag="reallyme-openid4vp-v${RELEASE_VERSION}"
script_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
node "$script_directory/verify-publication-ledger.mjs"

verify_release_tag() {
  local actual_commit
  actual_commit="$(gh api "repos/$GITHUB_REPOSITORY/commits/$release_tag" --jq '.sha')"
  if [[ "$actual_commit" != "$RELEASE_SHA" ]]; then
    echo "GitHub release tag differs from the reviewed commit" >&2
    return 1
  fi
}

expected_assets=(
  crates-preflight.json
  crates-publication-ledger.json
  "reallyme-openid4vp-proto-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-dcql-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-types-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-dc-api-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-formats-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-wallet-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-profiles-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-verifier-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-http-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-proto-codec-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-runtime-${RELEASE_VERSION}.crate"
  "reallyme-openid4vp-${RELEASE_VERSION}.crate"
)
verify_release_tag
release="$(gh release view "$release_tag" --repo "$GITHUB_REPOSITORY" --json databaseId,isDraft)"
release_id="$(jq -er '.databaseId | select(type == "number" and . > 0 and . == floor)' <<<"$release")"
is_draft="$(jq -er '.isDraft | select(type == "boolean") | tostring' <<<"$release")"
expected_digests="$({
  for asset_name in "${expected_assets[@]}"; do
    evidence="release-evidence/$asset_name"
    if [[ ! -f "$evidence" || -L "$evidence" ]]; then
      echo "Reviewed release file is missing or invalid: $asset_name" >&2
      exit 1
    fi
    digest_line="$(sha256sum -- "$evidence")" || exit 1
    printf '%s\tsha256:%s\n' "$asset_name" "${digest_line%% *}"
  done
} | jq -Rcs 'split("\n") | map(select(length > 0) | split("\t") | {(.[0]): .[1]}) | add')"

read_reviewed_assets() {
  # Release drafts can contain assets attached outside preflight, even under an expected name.
  gh api --paginate --slurp "repos/$GITHUB_REPOSITORY/releases/$release_id/assets?per_page=100" |
    jq -cse --argjson expected "$expected_digests" '
      if length != 1 or (.[0] | type) != "array" or (.[0] | all(.[]; type == "array") | not) then
        error("invalid release asset response")
      else
        reduce (.[0][] | .[]) as $asset ({};
          if ($asset | type) != "object" or ($asset.name | type) != "string" then
            error("invalid release asset metadata")
          elif has($asset.name) or $asset.state != "uploaded" or
               ($expected[$asset.name] | type) != "string" or $asset.digest != $expected[$asset.name] then
            error("release contains an unreviewed or incomplete asset")
          else
            .[$asset.name] = $asset.digest
          end
        )
      end'
}

existing_assets="$(read_reviewed_assets)"
if [[ "$is_draft" == 'true' ]]; then
  for asset_name in "${expected_assets[@]}"; do
    if ! jq -e --arg name "$asset_name" 'has($name)' <<<"$existing_assets" >/dev/null; then
      gh release upload "$release_tag" --repo "$GITHUB_REPOSITORY" "release-evidence/$asset_name"
    fi
  done
  existing_assets="$(read_reviewed_assets)"
fi
if ! jq -e --argjson expected "$expected_digests" '. == $expected' <<<"$existing_assets" >/dev/null; then
  echo "$release_tag is missing reviewed release evidence" >&2
  exit 1
fi
if [[ "$is_draft" == 'true' ]]; then
  verify_release_tag
  # Publish the database ID whose assets were verified, even if the tag lookup changes.
  published_release="$(gh api --method PATCH "repos/$GITHUB_REPOSITORY/releases/$release_id" -F draft=false)"
  jq -e --argjson id "$release_id" --arg tag "$release_tag" \
    '.id == $id and .tag_name == $tag and .draft == false' <<<"$published_release" >/dev/null
  published_assets="$(read_reviewed_assets)"
  jq -e --argjson expected "$expected_digests" '. == $expected' <<<"$published_assets" >/dev/null
fi
