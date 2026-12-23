# DID interop support

The supported Stellar DID identifier is `did:stellar:<G-address>`. It does not
include a network segment or path suffix. The SDK's `DIDClient` and
`DIDResolver` resolve documents from the Soroban DIDRegistry contract selected
by the configured Stellar network. TOML enrichment and HTTP fallback are
opt-in resolver modes; Horizon is not used as the DID document source.

This repository does not ship a NestJS Universal Resolver driver and does not
implement DIDComm messaging. The orphaned NestJS driver and Rust DIDComm
example have been removed so samples do not imply those transports are
available. Applications can integrate their own resolver service or messaging
transport around the SDK's canonical DID format.
