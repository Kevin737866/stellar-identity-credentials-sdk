# W3C Verifiable Credentials data-model conformance

This page states exactly what the SDK implements of the
[VC Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/) and
[1.1](https://www.w3.org/TR/vc-data-model-1.1/), how the on-chain record maps
onto it, and what is left to the holder's agent. Implementation:
`sdk/src/vcDataModel.ts`. Tests: `sdk/src/__tests__/vcDataModel.test.ts`.

## Two representations

| | On-chain record | Data-model credential |
|---|---|---|
| Where | `VerifiableCredential` in `src/lib.rs`, `VerifiableCredential` in `sdk/src/types.ts` | `W3CVerifiableCredential` in `sdk/src/vcDataModel.ts` (exported from the package as `VcDataModelCredential`) |
| Shape | Opaque claim bytes + a type vector + timestamps | JSON document with `@context`, `issuer`, `credentialSubject`, … |
| Conformant | **No.** It is a compact registry entry, not a data-model document. | Yes, for the parts listed below. |

The on-chain record is what the contract stores and what revocation and expiry
are checked against. It is **not** a W3C credential and should not be handed to
a standard verifier. Use `toW3CCredential()` to obtain the data-model form, and
`fromW3CCredential()` to go back.

## Mapping

| On-chain field | Data-model property (2.0) | 1.1 | Notes |
|---|---|---|---|
| — | `@context` = [`https://www.w3.org/ns/credentials/v2`, …] | `https://www.w3.org/2018/credentials/v1` | Pinned, see below. Extra contexts via `additionalContexts`. |
| `id` | `id` | `id` | A bare id becomes `urn:stellar:credential:<id>`; ids that are already URLs are kept. |
| `type` | `type` | `type` | `VerifiableCredential` is moved first; duplicates removed. |
| `issuer` (G… address) | `issuer` = `did:stellar:G…` | same | |
| `subject` (G… address) | `credentialSubject.id` = `did:stellar:G…` | same | |
| `credential_data` (JSON object) | other `credentialSubject` claims | same | Must be a JSON object and must not contain `id`. |
| `issuance_date` | `validFrom` | `issuanceDate` | `timestampUnit`: `'ms'` (SDK default) or `'s'` (ledger seconds). |
| `expiration_date` | `validUntil` | `expirationDate` | |
| `revocation` | `credentialStatus` `{ type: "StellarCredentialStatus", revocationReference }` | same | SDK-specific status type. |
| `schema_id` | not mapped | | Not exposed by the TypeScript record type. |
| `proof` | not mapped | | The on-chain proof is an issuer signature over the raw claim bytes, not a data-model proof. Secure the data-model form instead (below). |

The mapping is lossless for every field it covers: `fromW3CCredential(toW3CCredential(r))`
returns `r` (with `type` in canonical order), which the round-trip tests assert
for both versions and both timestamp units.

## Contexts, pinned by version

The SDK emits only these base contexts, vendored in `sdk/contexts/` and pinned
by SHA-256. The digests are the ones published by the W3C; the test suite
fails if a vendored copy drifts.

| URL | Version | SHA-256 |
|---|---|---|
| `https://www.w3.org/ns/credentials/v2` | 2.0 | `59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734` |
| `https://www.w3.org/2018/credentials/v1` | 1.1 | `ab4ddd9a531758807a79a5b450510d61ae8d147eab966cc9a200c07095b0cdcc` |

Claims in `credentialSubject` are not given term definitions by the SDK. In 2.0
they fall under the base context's `@vocab`
(`https://www.w3.org/ns/credentials/issuer-dependent#`); issuers who need
globally meaningful terms should pass their own context in `additionalContexts`.

## Canonical serialisation

`canonicalize()` implements RFC 8785 (JSON Canonicalization Scheme): members
sorted by UTF-16 code units, ECMAScript number and string forms, no whitespace.
It is the byte form for signing data-model documents and is tested against the
RFC 8785 sample vectors. The SDK does not perform JSON-LD expansion or RDF
canonicalisation (RDFC-1.0).

## Validation

`validateW3CCredential()` and `validateW3CPresentation()` enforce the normative
statements that can be checked on the compact JSON form:

- `@context` is an ordered set whose first item is the version's base context; other items are URLs or objects.
- `id` (when present) is a single URL.
- `type` is present and contains `VerifiableCredential` / `VerifiablePresentation`.
- `issuer` is a URL or an object whose `id` is a URL; `holder` likewise when present.
- `credentialSubject` is present, each subject is a non-empty object, and its `id` (when present) is a URL.
- 2.0: `validFrom` / `validUntil` are XML Schema `dateTimeStamp`. 1.1: `issuanceDate` is required and is a `dateTime`.
- `credentialStatus`, `credentialSchema` (with required `id`), `proof`, `evidence`, `termsOfUse`, `refreshService` entries have a `type`.
- `name` / `description` are strings or language value objects.
- Presentations: every embedded credential is validated; `EnvelopedVerifiableCredential` entries must use a `data:` URL; string entries are treated as secured credentials.

Conformance vectors live in `sdk/src/__tests__/vectors/vc-data-model.json`: the
positive vectors are examples from the W3C specifications, and each negative
vector exercises one MUST statement and cites its section.

## Securing and independent verification

`createCredentialJwt()` / `createPresentationJwt()` secure **VC 1.1** documents
as VC-JWTs with EdDSA (Ed25519), using the issuer's Stellar key. The test suite
verifies the result with [`did-jwt-vc`](https://github.com/decentralized-identity/did-jwt-vc),
an independent library, resolving `did:stellar` to the document produced by
`stellarDidDocument()` (one `Ed25519VerificationKey2018` key, `#key-1`). A
credential signed with the wrong key is rejected by that library.

## Not implemented

These are out of scope for the SDK and are the holder's or verifier's agent's
responsibility, or are not yet supported:

- Securing VC 2.0 documents (VC-JOSE-COSE, SD-JWT, or Data Integrity cryptosuites such as `eddsa-rdfc-2022` / `eddsa-jcs-2022`).
- JSON-LD expansion, RDF canonicalisation and term-definition checks.
- Fetching and checking `credentialSchema` (JSON Schema) and `credentialStatus` lists (e.g. Bitstring Status List). The `StellarCredentialStatus` entry is checked against the on-chain registry by `CredentialClient.verifyCredential()`.
- `refreshService`, `termsOfUse`, `evidence` semantics (only their shape is validated).
- Multi-subject credentials on-chain (`fromW3CCredential()` refuses them).
- `DataPortabilityManager` (data portability export) produces its own VC 1.1-shaped package and is not changed here; run `validateW3CCredential()` on its output if conformance matters.
- `CredentialClient.createPresentation()` still returns the legacy proprietary shape; use `toW3CPresentation()` for a data-model presentation.
