// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const script = fileURLToPath(new URL("./check-rust-proofs.sh", import.meta.url));
const complete = "Complete - 2 successfully verified harnesses, 0 failures, 2 total.\n";

function verify(report, exit = "0", component = "dcql") {
  const fixture = mkdtempSync(join(tmpdir(), "openid4vp-proof-check-"));
  try {
    writeFileSync(join(fixture, "cargo"), `#!${process.execPath}
process.stdout.write(process.env.PROOF_REPORT);
process.exit(Number(process.env.PROOF_EXIT));
`, { mode: 0o700 });
    return spawnSync("bash", [script], {
      encoding: "utf8",
      env: { ...process.env, PATH: `${fixture}:${process.env.PATH}`, PROOF_COMPONENT: component,
        PROOF_REPORT: report, PROOF_EXIT: exit },
    });
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
}

test("a complete proof receipt requires successful harnesses and satisfied covers", () => {
  const result = verify(`${complete}2 of 2 cover properties satisfied\n`);
  assert.equal(result.status, 0, result.stderr);
});

test("empty, failed, truncated and unreachable proof results fail closed", () => {
  for (const report of [
    "", "Complete - 0 successfully verified harnesses, 0 failures, 0 total.\n",
    "Complete - 1 successfully verified harnesses, 1 failures, 2 total.\n",
    "Complete - 1 successfully verified harnesses, 0 failures, 2 total.\n",
    `${complete}${complete}`, `${complete}1 of 2 cover properties satisfied\n`,
    `${complete}VERIFICATION:- FAILED\n`, `${complete}analysis incomplete\n`,
  ]) {
    const result = verify(report);
    assert.notEqual(result.status, 0, report);
  }
  assert.notEqual(verify(complete, "1").status, 0);
  assert.notEqual(verify(complete, "0", "unknown").status, 0);
});
