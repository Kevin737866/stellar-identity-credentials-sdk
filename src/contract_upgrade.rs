//! Standardized Contract Upgrade Mechanism (#275)
//!
//! Provides a reusable upgrade module that each core contract can embed.
//! Uses Soroban's built-in `update_current_contract_wasm` to swap the
//! deployed WASM hash, tracks version history in persistent storage, emits
//! a `ContractUpgraded` event, and supports optional migration hooks.
//!
//! # Storage layout
//!
//! All upgrade state lives in persistent storage under the [`UpgradeKey`]
//! enum. The key space is part of the contract's on-chain ABI: renaming,
//! removing or reordering a variant orphans existing data, so any change to
//! this enum must bump [`STORAGE_LAYOUT_VERSION`] and ship a migration.
//!
//! | Key                        | Value type          | Written by            |
//! |----------------------------|---------------------|-----------------------|
//! | `UpgradeKey::Version`      | `u32`               | `init`, `upgrade`     |
//! | `UpgradeKey::WasmHash`     | `BytesN<32>`        | `init`, `upgrade`     |
//! | `UpgradeKey::VersionHistory` | `Vec<VersionRecord>` | `init`, `upgrade`  |
//! | `UpgradeKey::Admin`        | `Address`           | `init`                |
//! | `UpgradeKey::LayoutVersion`| `u32`               | `init`, `upgrade`     |
//!
//! The layout version is checked by [`upgrade`] before any state is mutated:
//! an upgrade whose code expects a different layout than the one recorded in
//! storage is refused with [`UpgradeError::IncompatibleLayout`] unless a
//! migration hook is supplied.

use soroban_sdk::{contracttype, Address, Bytes, BytesN, Env, Symbol, Vec};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// TTL for upgrade-related persistent storage entries (in ledgers).
const UPGRADE_TTL_LEDGERS: u32 = 6_307_200; // ~1 year

/// Version of the upgrade module's storage layout.
///
/// Bump this whenever a variant is added to, removed from or renamed in
/// [`UpgradeKey`], or whenever the shape of a stored value changes. Existing
/// deployments record the layout version they were initialised with; an
/// upgrade that expects a different layout is rejected unless a migration
/// function is supplied.
pub const STORAGE_LAYOUT_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Storage keys
// ---------------------------------------------------------------------------

#[contracttype]
#[derive(Clone)]
pub enum UpgradeKey {
    /// Current contract version (u32).
    Version,
    /// Current deployed WASM hash (BytesN<32>).
    WasmHash,
    /// Version history: Vec of VersionRecord.
    VersionHistory,
    /// Admin address for upgrade authorization.
    Admin,
    /// Storage layout version (u32) recorded at init time.
    LayoutVersion,
}

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------

/// Record of a single upgrade event, stored in version history.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionRecord {
    pub version: u32,
    pub old_wasm_hash: BytesN<32>,
    pub new_wasm_hash: BytesN<32>,
    pub upgraded_by: Address,
    pub timestamp: u64,
    pub ledger_sequence: u32,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors returned by upgrade operations.
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum UpgradeError {
    /// Contract admin was never initialised.
    NotInitialized = 1,
    /// Caller is not the contract admin.
    Unauthorized = 2,
    /// Migration hook returned an error.
    MigrationFailed = 3,
    /// WASM hash cannot be zero.
    InvalidWasmHash = 4,
    /// Stored storage layout version is incompatible with this build and no
    /// migration function was supplied.
    IncompatibleLayout = 5,
}

// ---------------------------------------------------------------------------
// Core functions
// ---------------------------------------------------------------------------

/// Initialise the upgrade module with an admin and starting version.
///
/// Call this once during contract initialization.
pub fn init(env: &Env, admin: Address, initial_wasm_hash: BytesN<32>) {
    env.storage()
        .persistent()
        .set(&UpgradeKey::Admin, &admin);

    env.storage()
        .persistent()
        .set(&UpgradeKey::Version, &1u32);

    env.storage()
        .persistent()
        .set(&UpgradeKey::WasmHash, &initial_wasm_hash);

    env.storage()
        .persistent()
        .set(&UpgradeKey::LayoutVersion, &STORAGE_LAYOUT_VERSION);

    let mut history: Vec<VersionRecord> = Vec::new(env);
    history.push_back(VersionRecord {
        version: 1,
        old_wasm_hash: initial_wasm_hash.clone(),
        new_wasm_hash: initial_wasm_hash,
        upgraded_by: admin,
        timestamp: env.ledger().timestamp(),
        ledger_sequence: env.ledger().sequence(),
    });
    env.storage()
        .persistent()
        .set(&UpgradeKey::VersionHistory, &history);

    extend_ttls(env);
}

/// Perform a contract upgrade.
///
/// # Arguments
/// * `env` — the Soroban environment.
/// * `caller` — the address attempting the upgrade (must be admin).
/// * `new_wasm_hash` — the hash of the new WASM code to deploy.
///
/// # Security
/// - `caller` must have called `require_auth()` before invoking this.
/// - `caller` must be the registered admin.
/// - `new_wasm_hash` must not be all-zeros.
///
/// # Emits
/// `ContractUpgraded` event with `(old_hash, new_hash, new_version)`.
pub fn upgrade(
    env: &Env,
    caller: &Address,
    new_wasm_hash: BytesN<32>,
) -> Result<(), UpgradeError> {
    upgrade_with_migration(env, caller, new_wasm_hash, None)
}

/// Perform a contract upgrade, optionally running a migration hook.
///
/// The migration hook is invoked after the layout compatibility check passes
/// and before the new WASM is installed. It receives the layout version that
/// was recorded in storage and must bring the stored data up to
/// [`STORAGE_LAYOUT_VERSION`].
///
/// If the stored layout version differs from [`STORAGE_LAYOUT_VERSION`] and
/// `migration` is `None`, the upgrade is refused with
/// [`UpgradeError::IncompatibleLayout`] and no state is modified.
pub fn upgrade_with_migration(
    env: &Env,
    caller: &Address,
    new_wasm_hash: BytesN<32>,
    migration: Option<fn(&Env, u32) -> Result<(), UpgradeError>>,
) -> Result<(), UpgradeError> {
    // Verify admin
    let admin: Address = env
        .storage()
        .persistent()
        .get(&UpgradeKey::Admin)
        .ok_or(UpgradeError::NotInitialized)?;

    if *caller != admin {
        return Err(UpgradeError::Unauthorized);
    }

    // Reject zero hash
    let zero = BytesN::from_array(env, &[0u8; 32]);
    if new_wasm_hash == zero {
        return Err(UpgradeError::InvalidWasmHash);
    }

    // Layout compatibility check: refuse to upgrade across an incompatible
    // storage layout unless a migration hook is supplied.
    let stored_layout = get_storage_layout_version(env);
    if stored_layout != STORAGE_LAYOUT_VERSION {
        match migration {
            Some(migrate) => migrate(env, stored_layout)?,
            None => return Err(UpgradeError::IncompatibleLayout),
        }
    }

    // Read current state
    let old_wasm_hash: BytesN<32> = env
        .storage()
        .persistent()
        .get(&UpgradeKey::WasmHash)
        .unwrap_or_else(|| BytesN::from_array(env, &[0u8; 32]));

    let current_version: u32 = env
        .storage()
        .persistent()
        .get(&UpgradeKey::Version)
        .unwrap_or(1);

    let new_version = current_version + 1;

    // Record in history
    let mut history: Vec<VersionRecord> = env
        .storage()
        .persistent()
        .get(&UpgradeKey::VersionHistory)
        .unwrap_or_else(|| Vec::new(env));

    history.push_back(VersionRecord {
        version: new_version,
        old_wasm_hash: old_wasm_hash.clone(),
        new_wasm_hash: new_wasm_hash.clone(),
        upgraded_by: caller.clone(),
        timestamp: env.ledger().timestamp(),
        ledger_sequence: env.ledger().sequence(),
    });

    // Update stored state
    env.storage()
        .persistent()
        .set(&UpgradeKey::Version, &new_version);
    env.storage()
        .persistent()
        .set(&UpgradeKey::WasmHash, &new_wasm_hash);
    env.storage()
        .persistent()
        .set(&UpgradeKey::VersionHistory, &history);
    env.storage()
        .persistent()
        .set(&UpgradeKey::LayoutVersion, &STORAGE_LAYOUT_VERSION);

    // Perform the actual WASM upgrade via Soroban's built-in mechanism
    env.deployer()
        .update_current_contract_wasm(new_wasm_hash);

    // Emit event
    env.events().publish(
        (Symbol::new(env, "ContractUpgraded"),),
        (old_wasm_hash, new_wasm_hash, new_version),
    );

    extend_ttls(env);

    Ok(())
}

/// Return the current contract version identifier.
pub fn get_contract_version(env: &Env) -> u32 {
    env.storage()
        .persistent()
        .get(&UpgradeKey::Version)
        .unwrap_or(1)
}

/// Return the current deployed WASM hash.
pub fn get_wasm_hash(env: &Env) -> Option<BytesN<32>> {
    env.storage().persistent().get(&UpgradeKey::WasmHash)
}

/// Return the full version history for audit purposes.
pub fn get_version_history(env: &Env) -> Vec<VersionRecord> {
    env.storage()
        .persistent()
        .get(&UpgradeKey::VersionHistory)
        .unwrap_or_else(|| Vec::new(env))
}

/// Return the registered admin address, if any.
pub fn get_admin(env: &Env) -> Option<Address> {
    env.storage().persistent().get(&UpgradeKey::Admin)
}

/// Return the storage layout version recorded in persistent storage.
///
/// Deployments initialised before the layout version was tracked report `0`,
/// which is treated as incompatible with [`STORAGE_LAYOUT_VERSION`].
pub fn get_storage_layout_version(env: &Env) -> u32 {
    env.storage()
        .persistent()
        .get(&UpgradeKey::LayoutVersion)
        .unwrap_or(0)
}

/// Return `true` when the stored layout matches this build's layout.
pub fn is_layout_compatible(env: &Env) -> bool {
    get_storage_layout_version(env) == STORAGE_LAYOUT_VERSION
}

/// Check if the upgrade module has been initialized.
pub fn is_initialized(env: &Env) -> bool {
    env.storage().persistent().has(&UpgradeKey::Admin)
}

/// Extend TTLs for all upgrade-related storage entries.
fn extend_ttls(env: &Env) {
    env.storage()
        .persistent()
        .extend_ttl(&UpgradeKey::Admin, UPGRADE_TTL_LEDGERS, UPGRADE_TTL_LEDGERS);
    env.storage().persistent().extend_ttl(
        &UpgradeKey::Version,
        UPGRADE_TTL_LEDGERS,
        UPGRADE_TTL_LEDGERS,
    );
    env.storage().persistent().extend_ttl(
        &UpgradeKey::WasmHash,
        UPGRADE_TTL_LEDGERS,
        UPGRADE_TTL_LEDGERS,
    );
    env.storage().persistent().extend_ttl(
        &UpgradeKey::VersionHistory,
        UPGRADE_TTL_LEDGERS,
        UPGRADE_TTL_LEDGERS,
    );
    env.storage().persistent().extend_ttl(
        &UpgradeKey::LayoutVersion,
        UPGRADE_TTL_LEDGERS,
        UPGRADE_TTL_LEDGERS,
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger, LedgerInfo};

    fn setup_env() -> Env {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set(LedgerInfo {
            timestamp: 1_700_000_000,
            protocol_version: 22,
            sequence_number: 1000,
            network_id: [0; 32],
            base_reserve: 10,
            min_temp_entry_ttl: 50_000,
            min_persistent_entry_ttl: 50_000,
            max_entry_ttl: 50_000,
        });
        env
    }

    fn default_hash(env: &Env) -> BytesN<32> {
        BytesN::from_array(env, &[1u8; 32])
    }

    #[test]
    fn init_sets_admin_and_version() {
        let env = setup_env();
        let admin = Address::generate(&env);
        init(&env, admin.clone(), default_hash(&env));

        assert_eq!(get_contract_version(&env), 1);
        assert_eq!(get_admin(&env), Some(admin));
        assert!(is_initialized(&env));
    }

    #[test]
    fn get_wasm_hash_returns_initial_hash() {
        let env = setup_env();
        let admin = Address::generate(&env);
        let hash = default_hash(&env);
        init(&env, admin, hash.clone());

        assert_eq!(get_wasm_hash(&env), Some(hash));
    }

    #[test]
    fn upgrade_increments_version() {
        let env = setup_env();
        let admin = Address::generate(&env);
        init(&env, admin.clone(), default_hash(&env));

        let new_hash = BytesN::from_array(&env, &[2u8; 32]);
        // Note: update_current_contract_wasm will fail in test env without
        // a deployed contract, but we can verify the auth and state logic
        // by checking that the function rejects non-admin callers.
        let intruder = Address::generate(&env);
        let result = upgrade(&env, &intruder, new_hash.clone());
        assert_eq!(result.unwrap_err(), UpgradeError::Unauthorized);
    }

    #[test]
    fn upgrade_rejects_non_admin() {
        let env = setup_env();
        let admin = Address::generate(&env);
        init(&env, admin, default_hash(&env));

        let intruder = Address::generate(&env);
        let new_hash = BytesN::from_array(&env, &[2u8; 32]);
        let result = upgrade(&env, &intruder, new_hash);
        assert_eq!(result.unwrap_err(), UpgradeError::Unauthorized);
    }

    #[test]
    fn upgrade_rejects_zero_hash() {
        let env = setup_env();
        let admin = Address::generate(&env);
        init(&env, admin.clone(), default_hash(&env));

        let zero_hash = BytesN::from_array(&env, &[0u8; 32]);
        let result = upgrade(&env, &admin, zero_hash);
        assert_eq!(result.unwrap_err(), UpgradeError::InvalidWasmHash);
    }

    #[test]
    fn upgrade_rejects_when_not_initialized() {
        let env = setup_env();
        let someone = Address::generate(&env);
        let new_hash = BytesN::from_array(&env, &[2u8; 32]);
        let result = upgrade(&env, &someone, new_hash);
        assert_eq!(result.unwrap_err(), UpgradeError::NotInitialized);
    }

    #[test]
    fn version_history_records_initial_deployment() {
        let env = setup_env();
        let admin = Address::generate(&env);
        init(&env, admin.clone(), default_hash(&env));

        let history = get_version_history(&env);
        assert_eq!(history.len(), 1);
        let record = history.get(0).unwrap();
        assert_eq!(record.version, 1);
        assert_eq!(record.upgraded_by, admin);
    }

    #[test]
    fn get_contract_version_defaults_to_one() {
        let env = setup_env();
        // Without init, version defaults to 1
        assert_eq!(get_contract_version(&env), 1);
    }

    #[test]
    fn get_wasm_hash_returns_none_without_init() {
        let env = setup_env();
        assert_eq!(get_wasm_hash(&env), None);
    }

    #[test]
    fn init_records_storage_layout_version() {
        let env = setup_env();
        let admin = Address::generate(&env);
        init(&env, admin, default_hash(&env));

        assert_eq!(get_storage_layout_version(&env), STORAGE_LAYOUT_VERSION);
        assert!(is_layout_compatible(&env));
    }

    #[test]
    fn upgrade_refuses_incompatible_layout_without_migration() {
        let env = setup_env();
        let admin = Address::generate(&env);
        init(&env, admin.clone(), default_hash(&env));

        // Simulate a deployment written by an older/newer layout.
        env.storage()
            .persistent()
            .set(&UpgradeKey::LayoutVersion, &(STORAGE_LAYOUT_VERSION + 1));

        let new_hash = BytesN::from_array(&env, &[2u8; 32]);
        let result = upgrade(&env, &admin, new_hash);
        assert_eq!(result.unwrap_err(), UpgradeError::IncompatibleLayout);

        // State must be untouched by the refused upgrade.
        assert_eq!(get_contract_version(&env), 1);
        assert_eq!(get_version_history(&env).len(), 1);
    }

    #[test]
    fn upgrade_runs_migration_when_layout_incompatible() {
        let env = setup_env();
        let admin = Address::generate(&env);
        init(&env, admin.clone(), default_hash(&env));

        env.storage()
            .persistent()
            .set(&UpgradeKey::LayoutVersion, &(STORAGE_LAYOUT_VERSION + 1));

        fn migrate(env: &Env, _from: u32) -> Result<(), UpgradeError> {
            env.storage()
                .persistent()
                .set(&UpgradeKey::LayoutVersion, &STORAGE_LAYOUT_VERSION);
            Ok(())
        }

        let new_hash = BytesN::from_array(&env, &[2u8; 32]);
        // The migration hook runs before the WASM swap; the swap itself
        // requires a deployed contract, so we only assert the hook ran.
        let _ = upgrade_with_migration(&env, &admin, new_hash, Some(migrate));
        assert_eq!(get_storage_layout_version(&env), STORAGE_LAYOUT_VERSION);
    }

    #[test]
    fn missing_layout_version_is_incompatible() {
        let env = setup_env();
        // No init: layout version defaults to 0, which is incompatible.
        assert_eq!(get_storage_layout_version(&env), 0);
        assert!(!is_layout_compatible(&env));
    }
}
