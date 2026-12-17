# Changelog

## 0.5.1

- Match issuer-authenticated SD-JWT VC additional types in wallet selection
  and verifier checks, retaining exact, case-sensitive comparisons.
- Encode standard DCQL SD-JWT and mdoc metadata as generated protobuf
  messages through the existing wire field. Reject ambiguous inputs and
  preserve compatibility with 0.5.0 readers.

## 0.5.0

- Provide verifier and wallet protocol support for OpenID4VP 1.0 Final and HAIP
  1.0 Final, including DCQL, signed Request Objects, and direct post responses.
- Support SD-JWT VC and mdoc through injected credential adapters, and provide
  Digital Credentials API request handling and ISO/IEC 18013-7 handover.
- Publish versioned protobuf schemas, generated Rust and ProtoJSON bindings,
  bounded domain conversions, and a feature-gated Rust facade.
- Include protocol vectors, an OpenID Foundation compatibility harness, and
  formal models for request binding and verifier session state.
