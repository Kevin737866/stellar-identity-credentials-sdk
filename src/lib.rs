extern crate alloc;

pub mod admin;
pub mod admin_multisig;
pub mod audit_trail;
pub mod batch_optimizer;
pub mod compliance_filter;
pub mod contract_telemetry;
pub mod contract_upgrade;
pub mod contract_version;
pub mod credential_issuer;
pub mod credential_offer;
pub mod did_recovery;
pub mod did_registry;
pub mod event_index;
pub mod gas_benchmark;
pub mod rate_limiter;
pub mod reputation_oracle;
pub mod reputation_score;
pub mod schema_registry;
pub mod status_list;
pub mod storage_gc;
pub mod storage_optimization;
pub mod validation;
pub mod zk_attestation;

#[cfg(test)]
mod e2e_identity_lifecycle;
#[cfg(test)]
mod e2e_testnet;
#[cfg(test)]
mod fuzz_test_script;
#[cfg(test)]
mod integration_tests;

use soroban_sdk::{contract, contractimpl, contracttype, Address, Bytes, BytesN, Env, Symbol, Vec};

pub use admin::AdminError;
pub use admin_multisig::AdminMultiSig;
pub use admin_multisig::AdminMultiSigConfig;
pub use admin_multisig::AdminMultiSigError;
pub use admin_multisig::AdminOperation;
pub use admin_multisig::AdminOperationStatus;
pub use admin_multisig::AdminSigner;
pub use compliance_filter::ComplianceFilter;
pub use compliance_filter::RiskAssessment;
pub use compliance_filter::RiskFactor;
pub use compliance_filter::RiskLevel;
pub use contract_telemetry::ContractTelemetry;
pub use contract_telemetry::HealthReport;
pub use contract_telemetry::HealthStatus;
pub use contract_telemetry::MetricBucket;
pub use contract_telemetry::MetricsSnapshot;
pub use contract_telemetry::OperationRecord;
pub use contract_telemetry::TelemetryError;
pub use contract_upgrade::VersionRecord;
pub use contract_version::CompatibilityReport;
pub use contract_version::ContractVersion;
pub use contract_version::ContractVersionInfo;
pub use contract_version::SemanticVersion;
pub use contract_version::VersionError;
pub use contract_version::VersionHistoryEntry;
pub use contract_version::VERSION_MAJOR;
pub use contract_version::VERSION_MINOR;
pub use contract_version::VERSION_PATCH;
pub use compliance_filter::ComplianceRuleCondition;
pub use compliance_filter::RuleViolation;
pub use compliance_filter::ComplianceEvaluationInput;
pub use compliance_filter::ComplianceEvaluationResult;
pub use compliance_filter::IncrementalUpdate;
pub use compliance_filter::SanctionsListSource;
pub use compliance_filter::SanctionsListSyncState;
pub use compliance_filter::TravelRuleAuditRecord;
pub use compliance_filter::TravelRuleInfo;
pub use credential_issuer::CredentialIssuer;
pub use credential_offer::CredentialOffer;
pub use credential_offer::CredentialOfferContract;
pub use credential_offer::CredentialOfferError;
pub use credential_offer::OfferStatus;
pub use credential_offer::OfferStatusCode;
pub use credential_offer::PaginatedOffers;
pub use did_recovery::DIDRecovery;
pub use did_recovery::DIDRecoveryError;
pub use did_recovery::GuardianRecord;
pub use did_recovery::RecoveryConfig;
pub use did_recovery::RecoveryMethod;
pub use did_recovery::RecoveryRequest;
pub use did_recovery::RecoveryRequestStatus;
pub use did_registry::DIDRegistry;
pub use did_registry::MultiSigConfig;
pub use did_registry::PendingMultiSigOperation;
pub use did_registry::Signer;
pub use event_index::EventFilter;
pub use event_index::EventRecord;
pub use event_index::EventStreamPage;
pub use event_index::IndexedEventType;
pub use event_index::PaginatedEvents;
pub use rate_limiter::RateLimitConfig;
pub use rate_limiter::RateLimitError;
pub use rate_limiter::RateLimitStatus;
pub use reputation_oracle::DisputeStatus;
pub use reputation_oracle::OracleDataFeed;
pub use reputation_oracle::OracleDispute;
pub use reputation_oracle::OracleRecord;
pub use reputation_oracle::OracleStatus;
pub use reputation_oracle::PaginatedFeeds;
pub use reputation_oracle::ReputationOracle;
pub use reputation_oracle::ReputationOracleError;
pub use reputation_score::ReputationScore;
pub use reputation_score::ReputationTier;
pub use reputation_score::TierRequirements;
pub use reputation_score::TierThresholds;
pub use schema_registry::CredentialSchemaRegistry;
pub use status_list::BitstringStatusList;
pub use status_list::StatusListError;
pub use status_list::StatusListMeta;
pub use storage_gc::BatchGcResult;
pub use storage_gc::GcCandidate;
pub use storage_gc::GcError;
pub use storage_gc::GcResult;
pub use storage_gc::StorageDomain;
pub use storage_gc::StorageGarbageCollector;
pub use zk_attestation::CombinedDisclosureProof;
pub use zk_attestation::PredicateInfo;
pub use zk_attestation::PredicateType;
pub use zk_attestation::SelectiveDisclosureProof;
pub use zk_attestation::SupportedCurve;
pub use zk_attestation::ZKAttestationContract;
pub use zk_attestation::ZKAttestationContractClient;
pub use zk_attestation::ZKAttestationRecord;
pub use zk_attestation::CleanupSummary;
pub use zk_attestation::MultiRangeProof;
pub use zk_attestation::ProofRenewalRecord;
pub use zk_attestation::RangeAssertion;

#[contracttype]
#[derive(Clone)]
pub struct DIDDocument {
    pub id: Bytes,
    pub controller: Address,
    pub verification_method: Vec<VerificationMethod>,
    pub authentication: Vec<Bytes>,
    pub service: Vec<Service>,
    pub created: u64,
    pub updated: u64,
    pub deactivated: bool,
}

#[contracttype]
#[derive(Clone)]
pub struct CredentialSchema {
    pub id: Bytes,
    pub issuer: Address,
    pub version: u32,
    pub definition: Bytes,
    pub created: u64,
    pub updated: u64,
}

#[contracttype]
#[derive(Clone)]
pub struct VerificationMethod {
    pub id: Bytes,
    pub type_: Bytes,
    pub controller: Address,
    pub public_key: BytesN<32>,
}

#[contracttype]
#[derive(Clone)]
pub struct Service {
    pub id: Bytes,
    pub type_: Bytes,
    pub endpoint: Bytes,
}

/// On-chain credential record. This is a compact registry entry (opaque claim
/// bytes plus a type vector), not a W3C VC data-model document; the SDK maps it
/// to and from the data model in `sdk/src/vcDataModel.ts` (see
/// `docs/vc-data-model-conformance.md`).
#[contracttype]
#[derive(Clone)]
pub struct VerifiableCredential {
    pub id: Bytes,
    pub issuer: Address,
    pub subject: Address,
    pub type_: Vec<Bytes>,
    pub credential_data: Bytes,
    pub issuance_date: u64,
    pub expiration_date: Option<u64>,
    pub schema_id: Option<Bytes>,
    pub revocation: Option<Bytes>,
    pub proof: Option<Bytes>,
}

// ---------------------------------------------------------------------------
// Pagination (#56)
// ---------------------------------------------------------------------------

#[contracttype]
#[derive(Clone, Debug)]
pub struct PaginatedCredentials {
    pub data: Vec<Bytes>,
    pub page: u32,
    pub total: u32,
    pub has_more: bool,
}

#[contracttype]
#[derive(Clone, Debug)]
pub struct PaginatedAddresses {
    pub data: Vec<Address>,
    pub page: u32,
    pub total: u32,
    pub has_more: bool,
}

#[contracttype]
#[derive(Clone, Debug)]
pub struct PaginatedCircuits {
    pub data: Vec<Symbol>,
    pub page: u32,
    pub total: u32,
    pub has_more: bool,
}

#[contracttype]
#[derive(Clone, Debug)]
pub struct PaginatedReputationHistory {
    pub data: Vec<reputation_score::ReputationHistoryEntry>,
    pub page: u32,
    pub total: u32,
    pub has_more: bool,
}

pub const DEFAULT_PAGE_SIZE: u32 = 10;
pub const MAX_PAGE_SIZE: u32 = 50;

pub fn clamp_page_size(page_size: u32) -> u32 {
    if page_size == 0 {
        DEFAULT_PAGE_SIZE
    } else if page_size > MAX_PAGE_SIZE {
        MAX_PAGE_SIZE
    } else {
        page_size
    }
}

// ---------------------------------------------------------------------------
// Storage key namespacing (#58) — avoids collisions across contracts
// ---------------------------------------------------------------------------
//
// Storage layout (instance storage of `StellarIdentity`):
//
// The `initialize` entry point writes the address of each sub-contract under a
// short `Symbol` key, while the getters read them back under the `StorageKey`
// enum variant. Both encodings must stay in lockstep: renaming a variant or a
// symbol silently orphans the stored address (the getter returns `None`).
//
//   Symbol key            | StorageKey variant      | Getter
//   ----------------------+-------------------------+--------------------------------
//   "did_registry"        | DidRegistry             | get_did_registry_address
//   "credential_issuer"   | CredentialIssuer        | get_credential_issuer_address
//   "schema_registry"     | SchemaRegistry          | get_schema_registry_address
//   "reputation_score"    | ReputationScore         | get_reputation_score_address
//   "zk_attestation"      | ZkAttestation           | get_zk_attestation_address
//   "compliance_filter"   | ComplianceFilter        | get_compliance_filter_address
//
// `PresentationManager` is reserved for the presentation manager address and is
// not written by `initialize` (no presentation manager argument yet).
//
// Any change to this table must be accompanied by an upgrade test proving that
// pre-existing records remain readable (see `upgrade_storage_layout_tests`).

#[contracttype]
#[derive(Clone)]
pub enum StorageKey {
    DidRegistry,
    CredentialIssuer,
    SchemaRegistry,
    PresentationManager,
    ReputationScore,
    ZkAttestation,
    ComplianceFilter,
}

// ---------------------------------------------------------------------------
// Verifiable Presentation (W3C) — #95
// ---------------------------------------------------------------------------

#[contracttype]
#[derive(Clone)]
pub struct VerifiablePresentation {
    pub id: Bytes,
    pub holder: Address,
    pub credentials: Vec<Bytes>,
    pub type_: Vec<Bytes>,
    pub proof: Option<Bytes>,
    pub created: u64,
    pub expires_at: Option<u64>,
}

#[contracttype]
#[derive(Clone)]
pub struct PresentationRequest {
    pub id: Bytes,
    pub verifier: Address,
    pub query: Vec<Bytes>,
    pub challenge: Bytes,
    pub domain: Option<Bytes>,
    pub expires_at: Option<u64>,
    pub created: u64,
}

#[contracttype]
#[derive(Clone)]
pub struct PresentationResponse {
    pub request_id: Bytes,
    pub presentation_id: Bytes,
    pub responder: Address,
    pub created: u64,
}

#[contract]
pub struct StellarIdentity;

#[contractimpl]
impl StellarIdentity {
    pub fn initialize(
        env: Env,
        did_registry_address: Address,
        credential_issuer_address: Address,
        schema_registry_address: Address,
        presentation_manager_address: Address,
        reputation_score_address: Address,
        zk_attestation_address: Address,
        compliance_filter_address: Address,
    ) {
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "did_registry"), &did_registry_address);
        env.storage().instance().set(
            &Symbol::new(&env, "credential_issuer"),
            &credential_issuer_address,
        );
        env.storage().instance().set(
            &Symbol::new(&env, "schema_registry"),
            &schema_registry_address,
        );
        env.storage().instance().set(
            &Symbol::new(&env, "reputation_score"),
            &reputation_score_address,
        );
        env.storage().instance().set(
            &Symbol::new(&env, "zk_attestation"),
            &zk_attestation_address,
        );
        env.storage().instance().set(
            &Symbol::new(&env, "compliance_filter"),
            &compliance_filter_address,
        );
    }

    pub fn get_did_registry_address(env: Env) -> Option<Address> {
        env.storage().instance().get(&StorageKey::DidRegistry)
    }

    pub fn get_credential_issuer_address(env: Env) -> Option<Address> {
        env.storage().instance().get(&StorageKey::CredentialIssuer)
    }

    pub fn get_schema_registry_address(env: Env) -> Option<Address> {
        env.storage()
            .instance()
            .get(&Symbol::new(&env, "schema_registry"))
    }

    pub fn get_reputation_score_address(env: Env) -> Option<Address> {
        env.storage().instance().get(&StorageKey::ReputationScore)
    }

    pub fn get_zk_attestation_address(env: Env) -> Option<Address> {
        env.storage().instance().get(&StorageKey::ZkAttestation)
    }

    pub fn get_compliance_filter_address(env: Env) -> Option<Address> {
        env.storage().instance().get(&StorageKey::ComplianceFilter)
    }
}

#[cfg(test)]
mod storage_layout_tests {
    use super::*;
    use soroban_sdk::testutils::Address as _;

    /// Every address written by `initialize` must be readable by its getter.
    /// This catches a renamed `StorageKey` variant or `Symbol` key, which would
    /// otherwise silently orphan the stored address.
    #[test]
    fn initialize_keys_are_readable_by_getters() {
        let env = Env::default();
        let contract_id = env.register(StellarIdentity, ());
        let client = StellarIdentityClient::new(&env, &contract_id);

        let did_registry = Address::generate(&env);
        let credential_issuer = Address::generate(&env);
        let schema_registry = Address::generate(&env);
        let presentation_manager = Address::generate(&env);
        let reputation_score = Address::generate(&env);
        let zk_attestation = Address::generate(&env);
        let compliance_filter = Address::generate(&env);

        client.initialize(
            &did_registry,
            &credential_issuer,
            &schema_registry,
            &presentation_manager,
            &reputation_score,
            &zk_attestation,
            &compliance_filter,
        );

        assert_eq!(client.get_did_registry_address(), Some(did_registry));
        assert_eq!(
            client.get_credential_issuer_address(),
            Some(credential_issuer)
        );
        assert_eq!(client.get_schema_registry_address(), Some(schema_registry));
        assert_eq!(
            client.get_reputation_score_address(),
            Some(reputation_score)
        );
        assert_eq!(client.get_zk_attestation_address(), Some(zk_attestation));
        assert_eq!(
            client.get_compliance_filter_address(),
            Some(compliance_filter)
        );
    }

    /// The `Symbol` keys written by `initialize` must match the `StorageKey`
    /// variants read by the getters. A mismatch here is exactly the failure mode
    /// that a key rename introduces.
    #[test]
    fn symbol_keys_match_storage_key_variants() {
        let env = Env::default();
        let contract_id = env.register(StellarIdentity, ());
        let client = StellarIdentityClient::new(&env, &contract_id);

        let addr = Address::generate(&env);
        client.initialize(&addr, &addr, &addr, &addr, &addr, &addr, &addr);

        env.as_contract(&contract_id, || {
            let instance = env.storage().instance();
            assert_eq!(
                instance.get::<_, Address>(&Symbol::new(&env, "did_registry")),
                instance.get::<_, Address>(&StorageKey::DidRegistry)
            );
            assert_eq!(
                instance.get::<_, Address>(&Symbol::new(&env, "credential_issuer")),
                instance.get::<_, Address>(&StorageKey::CredentialIssuer)
            );
            assert_eq!(
                instance.get::<_, Address>(&Symbol::new(&env, "schema_registry")),
                instance.get::<_, Address>(&StorageKey::SchemaRegistry)
            );
            assert_eq!(
                instance.get::<_, Address>(&Symbol::new(&env, "reputation_score")),
                instance.get::<_, Address>(&StorageKey::ReputationScore)
            );
            assert_eq!(
                instance.get::<_, Address>(&Symbol::new(&env, "zk_attestation")),
                instance.get::<_, Address>(&StorageKey::ZkAttestation)
            );
            assert_eq!(
                instance.get::<_, Address>(&Symbol::new(&env, "compliance_filter")),
                instance.get::<_, Address>(&StorageKey::ComplianceFilter)
            );
        });
    }
}
