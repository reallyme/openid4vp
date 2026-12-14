#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const failures = [];

function read(path) {
  return readFileSync(resolve(repoRoot, path), "utf8");
}

function requireText(path, needle) {
  if (!read(path).includes(needle)) {
    failures.push(`${path}: missing required proto-first marker ${JSON.stringify(needle)}`);
  }
}

function rejectText(path, needle) {
  if (read(path).includes(needle)) {
    failures.push(`${path}: forbidden proto-first boundary text ${JSON.stringify(needle)}`);
  }
}

function rustFiles(directory) {
  const absolute = resolve(repoRoot, directory);
  const files = [];
  for (const entry of readdirSync(absolute)) {
    const path = resolve(absolute, entry);
    const stat = statSync(path);
    if (stat.isDirectory()) {
      files.push(...rustFiles(`${directory}/${entry}`));
    } else if (entry.endsWith(".rs")) {
      files.push(`${directory}/${entry}`);
    }
  }
  return files;
}

function productionRustSource(path) {
  const source = read(path);
  const testModule = source.indexOf("#[cfg(test)]");
  return testModule === -1 ? source : source.slice(0, testModule);
}

function isSeparateRustTest(path) {
  const fileName = path.slice(path.lastIndexOf("/") + 1);
  return (
    path.includes("/tests/") ||
    fileName === "test.rs" ||
    fileName === "tests.rs" ||
    fileName.endsWith("_test.rs") ||
    fileName.endsWith("_tests.rs")
  );
}

function rejectDirectJsonCalls(paths, allowlist) {
  const forbidden = [
    "serde_json::from_",
    "serde_json::to_",
    "serde_json::json!",
  ];
  for (const path of paths) {
    if (allowlist.has(path) || isSeparateRustTest(path)) {
      continue;
    }
    const source = productionRustSource(path);
    for (const needle of forbidden) {
      // The prepared request hashes an already validated DCQL model through
      // JCS. Admit that one transcript serialization, while still rejecting
      // any other direct JSON call in the file.
      const checkedSource = path === "crates/formats/src/zk_prepared_request.rs"
        ? source.replace("serde_json::to_value(input.query)", "")
        : path === "crates/formats/src/zk_presentation.rs"
          ? source.replace("serde_json::to_value(zk_presentation_to_proto(&presentation))", "")
          : source;
      if (checkedSource.includes(needle)) {
        failures.push(`${path}: direct JSON boundary call ${JSON.stringify(needle)}`);
      }
    }
  }
}

rejectText("Cargo.toml", "connectrpc");
rejectText("Cargo.toml", "\n[package]\n");
requireText("Cargo.toml", '"crates/openid4vp"');
requireText("crates/openid4vp/Cargo.toml", 'name = "reallyme-openid4vp"');
requireText("crates/openid4vp/Cargo.toml", "publish = true");
rejectText("crates/proto/Cargo.toml", "connectrpc");
rejectText("crates/runtime/Cargo.toml", "connectrpc");
rejectText("crates/runtime/src/report_runtime_error.rs", "ConnectServer");
rejectText("crates/runtime/src/map_runtime_error_reason.rs", "ConnectServer");
rejectText("buf.gen.yaml", "protoc-gen-connect");
requireText("buf.gen.yaml", "protoc-gen-reallyme-buffa");
requireText("buf.gen.yaml", "unknown_fields=false");
requireText("buf.gen.yaml", "borrowed_views_only_in=.reallyme.openid4vp.v1");
requireText("buf.gen.yaml", "deny_unknown_json_fields=true");
rejectText("scripts/regenerate-openid4vp-proto.sh", "harden-generated");
rejectText(
  "crates/proto/proto/reallyme/openid4vp/v1/openid4vp.proto",
  "service OpenId4Vp",
);
requireText(
  "crates/proto/proto/reallyme/openid4vp/v1/openid4vp_service.proto",
  "service OpenId4VpVerifierService",
);

if (existsSync(resolve(repoRoot, "protos/reallyme/openid4vp/v1/openid4vp.proto"))) {
  failures.push("noncanonical protos/reallyme/openid4vp/v1/openid4vp.proto is outside the canonical repository layout");
}
if (existsSync(resolve(repoRoot, "crates/proto/openid4vp"))) {
  failures.push("noncanonical nested crates/proto/openid4vp directory is outside the canonical repository layout");
}
if (existsSync(resolve(repoRoot, "crates/proto/codec"))) {
  failures.push("noncanonical nested crates/proto/codec directory is outside the canonical repository layout");
}
if (existsSync(resolve(repoRoot, "crates/proto/src/generated/connect"))) {
  failures.push("message-only proto crate must not contain generated Connect Rust");
}
if (existsSync(resolve(repoRoot, "crates/proto-codec/tests/fixtures"))) {
  failures.push("shared contract fixtures must remain in the root vectors directory");
}
if (existsSync(resolve(repoRoot, "conformance/vectors"))) {
  failures.push("reusable protocol vectors must remain in the root vectors directory");
}
if (existsSync(resolve(repoRoot, "LICENSE"))) {
  failures.push("single-license root LICENSE file is outside the canonical repository layout");
}
if (existsSync(resolve(repoRoot, "NOTICE"))) {
  failures.push("repository NOTICE file is outside the canonical repository layout");
}
for (const crateDirectory of [
  "crates/openid4vp",
  "crates/proto",
  "crates/proto-codec",
  "crates/types",
  "crates/dcql",
  "crates/verifier",
  "crates/wallet",
  "crates/dc-api",
  "crates/formats",
  "crates/profiles",
  "crates/runtime",
  "crates/http",
]) {
  if (existsSync(resolve(repoRoot, crateDirectory, "LICENSE"))) {
    failures.push(`${crateDirectory}/LICENSE: per-crate license copy is outside the canonical repository layout`);
  }
  if (existsSync(resolve(repoRoot, crateDirectory, "NOTICE"))) {
    failures.push(`${crateDirectory}/NOTICE: per-crate NOTICE file is outside the canonical repository layout`);
  }
}

for (const vectorPath of [
  "vectors/openid4vp-malicious-json.json",
  "vectors/dc-api/openid4vp-browser-request.json",
  "vectors/mdoc/annex-b-handover.json",
]) {
  if (!existsSync(resolve(repoRoot, vectorPath))) {
    failures.push(`${vectorPath}: required reusable protocol vector is missing`);
  }
}

rejectDirectJsonCalls(
  rustFiles("crates/runtime/src"),
  new Set(),
);
rejectDirectJsonCalls(
  rustFiles("crates/proto-codec/src"),
  new Set([
    "crates/proto-codec/src/encode_message.rs",
    "crates/proto-codec/src/sensitive_json.rs",
  ]),
);
rejectDirectJsonCalls(
  rustFiles("crates/types/src"),
  new Set(["crates/types/src/transaction_data.rs"]),
);
rejectDirectJsonCalls(
  rustFiles("crates/dcql/src"),
  new Set(["crates/dcql/src/model.rs"]),
);
rejectDirectJsonCalls(
  rustFiles("crates/formats/src"),
  new Set([
    "crates/formats/src/zk_prepared_persona.rs",
  ]),
);
for (const directory of [
  "crates/dc-api/src",
  "crates/http/src",
  "crates/profiles/src",
  "crates/verifier/src",
  "crates/wallet/src",
]) {
  rejectDirectJsonCalls(rustFiles(directory), new Set());
}

const applicationSchema =
  "crates/proto/proto/reallyme/openid4vp/v1/openid4vp_application.proto";
for (const message of [
  "VerifierLaunchRequest", "VerifierLaunchResponse", "VerifierStoreSnapshot",
  "VerifiedAuthorizationRecord", "VerifierEvidenceRecord",
  "PreparedPersonaPresentationTransport", "VerifierEvidenceExport",
  "VerifierEvidenceIndex", "VerifierEvidenceHttpError", "VerifierControlHealth",
]) {
  requireText(applicationSchema, `message ${message} {`);
}
for (const [file, required] of [
  ["handle_authorization_request_launch.rs", "openid4vp_proto_from_json::<pb::VerifierLaunchRequest>"],
  ["build_authorization_request_launch_response.rs", "pb::VerifierLaunchResponse"],
  ["build_problem_response.rs", "openid4vp_proto_to_json(problem)"],
]) {
  const path = `crates/runtime/src/${file}`;
  requireText(path, required);
  for (const marker of [
    "encode_bounded_json", "decode_bounded_json", "derive(Deserialize",
    "derive(Serialize", "INTERNAL_PROBLEM_JSON",
  ]) {
    rejectText(path, marker);
  }
}
requireText("crates/formats/src/zk_presentation.rs", "serde_json::to_value(zk_presentation_to_proto(&presentation))");
requireText("crates/formats/src/zk_presentation.rs", "pb::ZkPresentation::deserialize(json)");
requireText("crates/formats/src/zk_presentation.rs", "proto_to_zk_presentation(&message)");
if (existsSync(resolve(repoRoot, "crates/formats/src/project_zk_presentation_json.rs"))) {
  failures.push("the ReallyMe ZK presentation must use generated ProtoJSON");
}
for (const file of ["convert.rs", "map_session_binding.rs"]) {
  const path = `crates/proto-codec/src/${file}`;
  requireText(path, "dcql_query: MessageField::some(dcql_query_to_proto(");
  requireText(path, "dcql_query_json: Default::default()");
  requireText(path, "decode_dcql_query(");
}
requireText("crates/proto-codec/src/map_dcql.rs", "(Some(_), _) => return Err(OpenId4VpProtoError::InvalidField)");
requireText("crates/proto/proto/reallyme/openid4vp/v1/openid4vp_conformance.proto", "message ConformanceVectorSuite {");
requireText("conformance/src/parse.rs", "let suite: pb::ConformanceVectorSuite");
rejectText("conformance/src/parse.rs", "serde_json::Value");
const evidenceCodec = "crates/proto-codec/src/encode_verifier_evidence_json.rs";
requireText(evidenceCodec, "openid4vp_proto_to_json(message)");
rejectText(evidenceCodec, "serde_json::Value");
rejectText(evidenceCodec, "to_ascii_lowercase");
requireText("crates/formats/src/zk_prepared_persona.rs", "pb::PreparedPersonaPresentationTransport");
rejectText("crates/formats/src/zk_presentation_types.rs", "Serialize,");
rejectText("crates/formats/src/zk_presentation_types.rs", "Deserialize)");
requireText("conformance/scripts/drive_oidf_verifier_flow.py", "json_format.MessageToJson(payload)");
requireText("conformance/scripts/drive_oidf_verifier_flow.py", "json_format.ParseDict(parsed, VerifierLaunchResponse())");
const evidenceCollector = "conformance/scripts/collect_oidf_verifier_evidence.py";
for (const marker of [
  "VerifierEvidenceContext(", "VerifierEvidenceIndex(", "VerifierEvidenceExport()",
  "encode_projected_json(report)", "decode_projected_json(evidence,",
]) {
  requireText(evidenceCollector, marker);
}
rejectText(evidenceCollector, "json.dumps");
const walletDriver = "conformance/scripts/drive_oidf_wallet_flow.py";
for (const marker of [
  "WalletLaunchRequest(", "encode_wallet_launch(", "encode_wallet_browser_launch(",
  "decode_wallet_launch_record(payload)",
]) {
  requireText(walletDriver, marker);
}
rejectText(walletDriver, "json.dumps");
requireText("conformance/scripts/wallet_control_proto.py", 'load_pool("oidf_wallet_control.pb.hex")');
for (const filename of [
  "conformance/scripts/oidf_wallet_control.pb.hex",
  "conformance/scripts/test_control_proto_boundaries.py",
  "crates/runtime/src/build_verifier_evidence_http_tests.rs",
]) {
  if (!existsSync(resolve(repoRoot, filename))) {
    failures.push(`${filename}: shared protobuf contract coverage is missing`);
  }
}
const problemDetails = "crates/types/src/problem_details.rs";
requireText(problemDetails, "pb::ProblemDetails::from(self).serialize(serializer)");
requireText(problemDetails, "pb::ProblemKind::from(*self).serialize(serializer)");
if (/derive\([^\n]*\b(?:Serialize|Deserialize)\b[^\n]*\)\]\s*pub (?:struct ProblemDetails|enum ProblemKind)\s*\{/u.test(read(problemDetails))) {
  failures.push(`${problemDetails}: public problem details must delegate to the generated protobuf serializer`);
}
const certificationSchema =
  "crates/proto/proto/reallyme/openid4vp/v1/openid4vp_certification.proto";
for (const type of ["OidfRunnerResult", "OidfCertificationMatrix", "OidfCompatibilityReceipt", "OidfDiscoveryReport"]) {
  requireText(certificationSchema, `message ${type} {`);
}
for (const role of ["wallet", "verifier"]) {
  const driver = `conformance/scripts/drive_oidf_${role}_flow.py`;
  requireText(driver, "write_runner_result(Path(path)");
  rejectText(driver, "json.dump");
  const runner = `conformance/scripts/run_oidf_${role}_plan.sh`;
  requireText(runner, "oidf_certification_result.py");
  requireText(runner, 'coverage "${result_file}"');
  rejectText(runner, "jq");
}
for (const name of [
  "read_oidf_certification_matrix.py", "verify_oidf_certification_target.py",
  "collect_oidf_verifier_evidence.py", "assert_oidf_results.py",
]) {
  requireText(`conformance/scripts/${name}`, "read_matrix_document(");
}
requireText("conformance/scripts/discover_oidf_openid4vp.py", "write_discovery_document(");
rejectText("conformance/scripts/discover_oidf_openid4vp.py", "json.dump");
const resultSummary = "conformance/scripts/summarize_conformance_result.py";
requireText(resultSummary, "read_runner_result(Path(path))");
rejectText(resultSummary, "json.load");
rejectText(resultSummary, "KNOWN_STATUSES");
requireText(".github/workflows/conformance.yml", "oidf_certification_result.py compatibility");
rejectText(".github/workflows/conformance.yml", "jq -n");
requireText(".github/workflows/protobuf-ci.yml", "test_oidf_certification_contract.py");
requireText(".github/workflows/protobuf-ci.yml", "conformance/scripts/generate_control_fixtures.py");
requireText(".github/workflows/conformance.yml", "cargo test --locked -p reallyme-openid4vp-conformance --all-features");
const holderBinding = "crates/verifier/src/holder_binding.rs";
requireText(holderBinding, "pb::HolderBindingClaims::from(self).serialize(serializer)");
requireText(holderBinding, "pb::HolderBindingClaims::deserialize(deserializer)");
rejectText(holderBinding, "deserialize_audience");
if (/derive\([^\n]*\b(?:Serialize|Deserialize)\b[^\n]*\)\]\s*pub struct HolderBindingClaims\s*\{/u.test(read(holderBinding))) {
  failures.push(`${holderBinding}: holder claims must use the generated protobuf serializer`);
}
requireText(".github/workflows/protobuf-ci.yml", "generate-verifier-control-descriptor.sh --check");
requireText(".github/workflows/rust-ci.yml", "unittest discover -s conformance/scripts");

requireText("crates/dcql/src/model.rs", "canonicalize_json_text");
requireText("crates/dcql/src/model.rs", "MAX_DCQL_JSON_BYTES");
requireText("crates/dcql/src/model.rs", "DuplicateJsonKey");
requireText("crates/dcql/src/model_zeroize.rs", "impl ZeroizeOnDrop for DcqlQuery");
requireText("crates/types/src/transaction_data.rs", "canonicalize_json_text");
requireText("crates/types/src/transaction_data.rs", "canonicalize_trusted_json_value");
requireText("crates/types/src/transaction_data.rs", "MAX_TRANSACTION_DATA_JSON_BYTES");
requireText("crates/types/src/transaction_data.rs", "Zeroizing<Vec<u8>>");
rejectText("crates/types/src/transaction_data.rs", "fn canonicalize_json_with_depth");
rejectText("crates/types/src/transaction_data.rs", "serde_json::from_slice");
requireText(
  "crates/types/src/define_metadata.rs",
  "impl ZeroizeOnDrop for ClientMetadata",
);
requireText(
  "crates/types/src/request.rs",
  "impl ZeroizeOnDrop for AuthorizationRequestObject",
);
requireText("crates/formats/src/zk_presentation.rs", "validate_zk_presentation_shape");
requireText(
  "crates/proto/proto/reallyme/openid4vp/v1/openid4vp.proto",
  "ZkPresentation zk = 3;",
);
requireText("crates/formats/src/zk_presentation_types.rs", "impl ZeroizeOnDrop for ZkPresentation");
requireText(
  "crates/verifier/src/binding.rs",
  "impl ZeroizeOnDrop for RequestBinding",
);
requireText(
  "crates/verifier/src/holder_binding.rs",
  "impl ZeroizeOnDrop for HolderBindingClaims",
);
requireText(
  "crates/verifier/src/jar.rs",
  "impl ZeroizeOnDrop for CompactJwt",
);
requireText(
  "crates/verifier/src/session.rs",
  "impl ZeroizeOnDrop for SessionRecord",
);
requireText(
  "crates/wallet/src/transport.rs",
  "impl ZeroizeOnDrop for AuthorizationRequestTransport",
);
requireText(
  "crates/wallet/src/verify_nested_request_object_with_jose.rs",
  "Result<Zeroizing<Vec<u8>>, WalletError>",
);
requireText(
  "crates/http/src/build_request_uri_http_request.rs",
  "impl ZeroizeOnDrop for RequestUriHttpRequest",
);
requireText(
  "crates/http/src/resolve_request_uri.rs",
  "impl ZeroizeOnDrop for RequestObjectHttpResponse",
);
requireText(
  "crates/http/src/resolve_request_uri.rs",
  "impl ZeroizeOnDrop for RequestUriResolutionPolicy",
);
requireText(
  "crates/runtime/src/load_request_object.rs",
  "impl ZeroizeOnDrop for HostedRequestObject",
);
requireText(
  "crates/runtime/src/handle_authorization_request_launch.rs",
  "impl ZeroizeOnDrop for AuthorizationRequestLaunchHttpRequest",
);
requireText(
  "crates/runtime/src/prepare_authorization_request_launch.rs",
  "impl ZeroizeOnDrop for AuthorizationRequestLaunchRequest",
);
requireText(
  "crates/runtime/src/prepare_authorization_request_launch.rs",
  "impl ZeroizeOnDrop for AuthorizationRequestLaunch",
);
rejectText(
  "crates/runtime/src/route_verifier_http.rs",
  "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum VerifierHttpEndpoint",
);
for (const fixture of [
  "authorization-request.json",
  "authorization-response.json",
  "problem-details.json",
  "dc-api-request-options.json",
  "build-authorization-request.json",
  "validate-authorization-response.json",
  "malicious-duplicate-field.json",
  "malicious-unknown-enum.json",
]) {
  const path = `vectors/protojson/${fixture}`;
  if (!existsSync(resolve(repoRoot, path))) {
    failures.push(`${path}: required generated ProtoJSON fixture is missing`);
  }
}

for (const fixture of [
  "authorization-request.pb.hex",
  "authorization-response.pb.hex",
  "problem-details.pb.hex",
  "build-authorization-request.pb.hex",
]) {
  const path = `vectors/protobuf/${fixture}`;
  if (!existsSync(resolve(repoRoot, path))) {
    failures.push(`${path}: required protobuf wire fixture is missing`);
  }
}
requireText(
  "crates/proto-codec/tests/protojson_fixtures.rs",
  "protobuf_wire_fixtures_match_protojson_contracts",
);

const releaseSchema = "crates/proto/proto/reallyme/openid4vp/v1/openid4vp_release.proto";
requireText(releaseSchema, "message CratesPreflightAttestation {");
requireText(releaseSchema, "message CratesPublicationLedger {");
requireText("conformance/scripts/release_evidence_proto.py", "json_format.ParseDict(projected, message)");
requireText("scripts/write_release_attestation.mjs", 'encodeReleaseRecord("attestation", attestation)');
requireText("scripts/verify_release_attestation.mjs", 'readReleaseRecord("attestation", path)');
requireText("scripts/publish-crates-in-order.mjs", 'encodeReleaseRecord("ledger", publicationLedger)');
requireText(".github/workflows/crates-release.yml", "bash scripts/finalize-github-release.sh");
requireText("scripts/finalize-github-release.sh", "verify-publication-ledger.mjs");
rejectText("scripts/verify_release_attestation.mjs", "const ATTESTATION_KEYS");
rejectText("scripts/write_release_attestation.mjs", "JSON.stringify(attestation");
rejectText("scripts/publish-crates-in-order.mjs", "JSON.stringify(publicationLedger");

const vectorSchema = "crates/proto/proto/reallyme/openid4vp/v1/openid4vp_conformance.proto";
requireText(vectorSchema, "message ConformanceVector {");
requireText(vectorSchema, "message X509RequestBindingVectors {");
requireText(vectorSchema, "message IsoTransportEvidence {");
requireText("conformance/src/parse.rs", "fn parse_vector(vector: &pb::ConformanceVector)");
requireText("conformance/tests/vectors_tests.rs", "let vectors: pb::X509RequestBindingVectors");
rejectText("conformance/src/vector.rs", "serde::");
rejectText("conformance/tests/vectors_tests.rs", "struct X509BindingVectors");
const isoEvidenceExample = "crates/dc-api/examples/generate_iso_transport_evidence.rs";
requireText(isoEvidenceExample, "Result<pb::IsoTransportEvidence, EvidenceErrorReason>");
rejectText(isoEvidenceExample, "#[derive(Serialize)]");

for (const fuzzArtifact of [
  "fuzz/fuzz_targets/problem_details_proto_json.rs",
  "fuzz/fuzz_targets/service_envelope_proto_json.rs",
  "fuzz/corpus/problem_details_proto_json/problem-details.json",
  "fuzz/corpus/service_envelope_proto_json/build-authorization-request.json",
  "fuzz/corpus/service_envelope_proto_json/validate-authorization-response.json",
]) {
  if (!existsSync(resolve(repoRoot, fuzzArtifact))) {
    failures.push(`${fuzzArtifact}: required generated ProtoJSON fuzz artifact is missing`);
  }
}
requireText(
  "fuzz/fuzz_targets/problem_details_proto_json.rs",
  "pb::ProblemDetails",
);
requireText(
  "fuzz/fuzz_targets/service_envelope_proto_json.rs",
  "pb::BuildAuthorizationRequestRequest",
);
requireText("scripts/run-fuzz-smoke.sh", '"problem_details_proto_json"');
requireText("scripts/run-fuzz-smoke.sh", '"service_envelope_proto_json"');

for (const domainCrate of [
  "crates/types/src/lib.rs",
  "crates/dcql/src/lib.rs",
  "crates/dc-api/src/lib.rs",
  "crates/formats/src/lib.rs",
]) {
  requireText(domainCrate, "Serde implementations in this crate");
  requireText(domainCrate, "SDK DTO contracts");
}
requireText("README.md", "Generated protobuf messages and generated ProtoJSON");
requireText("README.md", "[MIT License](LICENSE-MIT)");
requireText("README.md", "[Apache License, Version 2.0](LICENSE-APACHE)");
requireText("Cargo.toml", 'license = "MIT OR Apache-2.0"');
requireText("LICENSE-MIT", "MIT License");
requireText("LICENSE-APACHE", "Apache License");
requireText("README.md", "ReallyMe Identity");
rejectText("README.md", "https://github.com/reallyme/identity");
rejectText("README.md", "https://github.com/reallyme/wallet");
rejectText("README.md", "identity-sdk");
requireText("conformance/README.md", "Live plan execution requires a host-supplied verifier or wallet.");
requireText(
  ".github/workflows/rust-ci.yml",
  "node scripts/publish-crates-in-order.mjs inspect",
);
requireText(
  ".github/workflows/crates-package-preflight.yml",
  "node scripts/publish-crates-in-order.mjs inspect",
);
requireText(
  ".github/workflows/rust-ci.yml",
  "scripts/check-openid4vp-format.sh",
);
requireText("scripts/check-openid4vp-format.sh", "reallyme-openid4vp-conformance");
requireText(
  "README.md",
  "node scripts/publish-crates-in-order.mjs inspect",
);
requireText("scripts/publish-crates-in-order.mjs", '"--locked"');
requireText("docs/platform-binding-contract.md", "vectors/protobuf");
for (const publishableCrate of [
  "crates/dcql/Cargo.toml",
  "crates/types/Cargo.toml",
  "crates/proto/Cargo.toml",
  "crates/dc-api/Cargo.toml",
  "crates/formats/Cargo.toml",
  "crates/wallet/Cargo.toml",
  "crates/profiles/Cargo.toml",
  "crates/verifier/Cargo.toml",
  "crates/http/Cargo.toml",
  "crates/proto-codec/Cargo.toml",
  "crates/runtime/Cargo.toml",
  "crates/openid4vp/Cargo.toml",
]) {
  requireText(publishableCrate, "publish = true");
}
requireText("conformance/Cargo.toml", "publish = false");
requireText("fuzz/Cargo.toml", "publish = false");

if (failures.length !== 0) {
  console.error("proto-first boundary checks failed:");
  for (const failure of failures) {
    console.error(`- ${failure}`);
  }
  process.exit(1);
}

console.log("proto-first boundary checks passed");
