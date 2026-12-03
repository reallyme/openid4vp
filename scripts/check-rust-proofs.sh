#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
component="${PROOF_COMPONENT:?a proof component is required}"
args=(-p "reallyme-openid4vp-${component}" --jobs 2 --output-format terse)
case "${component}" in
  wallet) args+=(--features jose) ;;
  verifier|runtime|formats|http|proto-codec|dcql) ;;
  *) printf '%s\n' 'unsupported proof component' >&2; exit 1 ;;
esac

proof_output="$(mktemp)"
trap 'rm -f "$proof_output"' EXIT
CARGO_NET_OFFLINE=true cargo kani "${args[@]}" | tee "$proof_output"
# A successful process with no discovered harnesses is incomplete verification.
# Covers keep the checked models reachable and must all be satisfied.
python3 - "$proof_output" <<'PYTHON'
from pathlib import Path
import re
import sys

output = Path(sys.argv[1]).read_text()
summary = re.findall(
    r"Complete - ([0-9]+) successfully verified harnesses, ([0-9]+) failures, ([0-9]+) total[.]",
    output,
)
if len(summary) != 1:
    raise SystemExit("missing proof summary")
verified, failures, total = map(int, summary[0])
if verified == 0 or failures != 0 or verified != total:
    raise SystemExit("proof suite is incomplete")
for matched, count in re.findall(r"([0-9]+) of ([0-9]+) cover properties satisfied", output):
    if matched != count:
        raise SystemExit("a required proof cover is unsatisfied")
if re.search(r"VERIFICATION:- FAILED|undetermined|analysis incomplete", output):
    raise SystemExit("proof suite reported an incomplete result")
PYTHON
