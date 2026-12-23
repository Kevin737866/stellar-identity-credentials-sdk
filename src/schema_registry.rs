use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, Address, Bytes, Env, Symbol,
};

use crate::pause;
use crate::CredentialSchema;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum SchemaRegistryError {
    AlreadyExists = 1,
    NotFound = 2,
    Unauthorized = 3,
    InvalidFormat = 4,
    ContractPaused = 5,
}

#[contract]
pub struct CredentialSchemaRegistry;

#[contracttype]
#[derive(Clone)]
pub enum SchemaKey {
    Version(Bytes),
    Schema(Bytes, u32),
}

#[contractimpl]
impl CredentialSchemaRegistry {
    const MAX_SCHEMA_ID_LENGTH: u32 = 128;
    const MAX_DEFINITION_LENGTH: u32 = 10240;

    /// Register a new credential schema.
    pub fn register_schema(
        env: Env,
        issuer: Address,
        schema_id: Bytes,
        definition: Bytes,
    ) -> Result<(), SchemaRegistryError> {
        pause::require_not_paused(&env).map_err(|_| SchemaRegistryError::ContractPaused)?;
        issuer.require_auth();

        if schema_id.len() > Self::MAX_SCHEMA_ID_LENGTH {
            return Err(SchemaRegistryError::InvalidFormat);
        }

        if definition.len() > Self::MAX_DEFINITION_LENGTH {
            return Err(SchemaRegistryError::InvalidFormat);
        }

        let version_key = Self::get_version_key(&env, &schema_id, 1);
        if env.storage().persistent().has(&version_key) {
            return Err(SchemaRegistryError::AlreadyExists);
        }

        let now = env.ledger().timestamp();
        let schema = CredentialSchema {
            id: schema_id.clone(),
            issuer: issuer.clone(),
            version: 1,
            definition,
            created: now,
            updated: now,
            authorized_issuers: None,
        };

        env.storage().persistent().set(&version_key, &schema);

        // Store current version
        env.storage()
            .persistent()
            .set(&SchemaKey::Version(schema_id.clone()), &1u32);

        Ok(())
    }

    /// Update an existing credential schema, incrementing its version.
    pub fn update_schema(
        env: Env,
        issuer: Address,
        schema_id: Bytes,
        definition: Bytes,
    ) -> Result<(), SchemaRegistryError> {
        pause::require_not_paused(&env).map_err(|_| SchemaRegistryError::ContractPaused)?;
        issuer.require_auth();

        let current_version: u32 = env
            .storage()
            .persistent()
            .get(&SchemaKey::Version(schema_id.clone()))
            .ok_or(SchemaRegistryError::NotFound)?;

        let last_version_key = Self::get_version_key(&env, &schema_id, current_version);
        let last_schema: CredentialSchema = env
            .storage()
            .persistent()
            .get(&last_version_key)
            .ok_or(SchemaRegistryError::NotFound)?;

        if last_schema.issuer != issuer {
            return Err(SchemaRegistryError::Unauthorized);
        }

        if definition.len() > Self::MAX_DEFINITION_LENGTH {
            return Err(SchemaRegistryError::InvalidFormat);
        }

        let new_version = current_version + 1;
        let new_version_key = Self::get_version_key(&env, &schema_id, new_version);

        let now = env.ledger().timestamp();
        let schema = CredentialSchema {
            id: schema_id.clone(),
            issuer,
            version: new_version,
            definition,
            created: last_schema.created,
            updated: now,
            authorized_issuers: last_schema.authorized_issuers,
        };

        env.storage().persistent().set(&new_version_key, &schema);
        env.storage()
            .persistent()
            .set(&SchemaKey::Version(schema_id), &new_version);

        Ok(())
    }

    /// Resolve a specific version of a schema, or the latest if version is None.
    pub fn get_schema(
        env: Env,
        schema_id: Bytes,
        version: Option<u32>,
    ) -> Result<CredentialSchema, SchemaRegistryError> {
        let target_version = match version {
            Some(v) => v,
            None => env
                .storage()
                .persistent()
                .get(&SchemaKey::Version(schema_id.clone()))
                .ok_or(SchemaRegistryError::NotFound)?,
        };

        let version_key = Self::get_version_key(&env, &schema_id, target_version);
        env.storage()
            .persistent()
            .get(&version_key)
            .ok_or(SchemaRegistryError::NotFound)
    }

    /// Basic validation logic: check if a credential's schema exists and is active.
    /// In a real world scenario, this would parse the definition and validate claims.
    pub fn validate_schema_exists(env: Env, schema_id: Bytes) -> Result<bool, SchemaRegistryError> {
        Self::get_schema(env, schema_id, None).map(|_| true)
    }

    // -----------------------------------------------------------------------
    // Schema-level issuer authorization (#165)
    // -----------------------------------------------------------------------

    /// Authorize an issuer to use a schema owned by `owner`.
    ///
    /// Newly registered schemas are open (`authorized_issuers == None`), i.e.
    /// wildcard authorization applies to every issuer. Calling this function
    /// on an open schema transitions it to a restricted allowlist containing
    /// `issuer`; subsequent calls add more issuers. Only the schema owner (the
    /// address that registered the schema) may grant authorization.
    ///
    /// Emits an `IssuerAuthorized` event with topics
    /// `(IssuerAuthorized, schema_id)` and data `(owner, issuer)`.
    pub fn authorize_issuer(
        env: Env,
        owner: Address,
        schema_id: Bytes,
        issuer: Address,
    ) -> Result<(), SchemaRegistryError> {
        pause::require_not_paused(&env).map_err(|_| SchemaRegistryError::ContractPaused)?;
        owner.require_auth();

        let mut schema = Self::latest_schema(&env, &schema_id)?;
        if schema.issuer != owner {
            return Err(SchemaRegistryError::Unauthorized);
        }

        let mut issuers: soroban_sdk::Vec<Address> = match schema.authorized_issuers.clone() {
            Some(existing) => existing,
            None => soroban_sdk::Vec::new(&env),
        };
        if issuers.iter().any(|a| a == issuer) {
            return Err(SchemaRegistryError::AlreadyExists);
        }
        issuers.push_back(issuer.clone());
        schema.authorized_issuers = Some(issuers);
        Self::store_latest_schema(&env, &schema);

        env.events().publish(
            (Symbol::new(&env, "IssuerAuthorized"), schema_id),
            (owner, issuer),
        );
        Ok(())
    }

    /// Revoke an issuer's authorization for a schema. Only the schema owner
    /// may revoke. Revoking the last authorized issuer leaves a restricted
    /// schema with an empty allowlist, so nobody can issue against it until a
    /// new issuer is authorized (use `set_wildcard_authorization` to re-open).
    ///
    /// Emits an `IssuerDeauthorized` event with topics
    /// `(IssuerDeauthorized, schema_id)` and data `(owner, issuer)`.
    pub fn revoke_issuer(
        env: Env,
        owner: Address,
        schema_id: Bytes,
        issuer: Address,
    ) -> Result<(), SchemaRegistryError> {
        pause::require_not_paused(&env).map_err(|_| SchemaRegistryError::ContractPaused)?;
        owner.require_auth();

        let mut schema = Self::latest_schema(&env, &schema_id)?;
        if schema.issuer != owner {
            return Err(SchemaRegistryError::Unauthorized);
        }

        let existing = match schema.authorized_issuers.clone() {
            Some(existing) => existing,
            None => return Err(SchemaRegistryError::NotFound),
        };
        let mut remaining: soroban_sdk::Vec<Address> = soroban_sdk::Vec::new(&env);
        let mut found = false;
        for entry in existing.iter() {
            if entry == issuer {
                found = true;
            } else {
                remaining.push_back(entry);
            }
        }
        if !found {
            return Err(SchemaRegistryError::NotFound);
        }
        schema.authorized_issuers = Some(remaining);
        Self::store_latest_schema(&env, &schema);

        env.events().publish(
            (Symbol::new(&env, "IssuerDeauthorized"), schema_id),
            (owner, issuer),
        );
        Ok(())
    }

    /// Switch a schema between wildcard (open, `wildcard = true`) and
    /// restricted allowlist authorization (`wildcard = false`). Transitioning
    /// to restricted starts from the currently authorized list, or an empty
    /// list if the schema was open.
    pub fn set_wildcard_authorization(
        env: Env,
        owner: Address,
        schema_id: Bytes,
        wildcard: bool,
    ) -> Result<(), SchemaRegistryError> {
        pause::require_not_paused(&env).map_err(|_| SchemaRegistryError::ContractPaused)?;
        owner.require_auth();

        let mut schema = Self::latest_schema(&env, &schema_id)?;
        if schema.issuer != owner {
            return Err(SchemaRegistryError::Unauthorized);
        }

        schema.authorized_issuers = if wildcard {
            None
        } else {
            Some(match schema.authorized_issuers.clone() {
                Some(existing) => existing,
                None => soroban_sdk::Vec::new(&env),
            })
        };
        Self::store_latest_schema(&env, &schema);
        Ok(())
    }

    /// Returns `true` when `issuer` may issue credentials against `schema_id`.
    /// Open schemas (wildcard authorization) authorize every issuer.
    pub fn is_authorized_issuer(env: Env, schema_id: Bytes, issuer: Address) -> bool {
        match Self::latest_schema(&env, &schema_id) {
            Ok(schema) => match schema.authorized_issuers {
                None => true,
                Some(issuers) => issuers.iter().any(|a| a == issuer),
            },
            Err(_) => false,
        }
    }

    /// Read the schema's explicit allowlist: `Ok(None)` means wildcard (open)
    /// and `Ok(Some(list))` is the restricted allowlist.
    pub fn get_authorized_issuers(
        env: Env,
        schema_id: Bytes,
    ) -> Result<Option<soroban_sdk::Vec<Address>>, SchemaRegistryError> {
        Ok(Self::latest_schema(&env, &schema_id)?.authorized_issuers)
    }

    fn latest_schema(env: &Env, schema_id: &Bytes) -> Result<CredentialSchema, SchemaRegistryError> {
        let current_version: u32 = env
            .storage()
            .persistent()
            .get(&SchemaKey::Version(schema_id.clone()))
            .ok_or(SchemaRegistryError::NotFound)?;
        let version_key = Self::get_version_key(env, schema_id, current_version);
        env.storage()
            .persistent()
            .get(&version_key)
            .ok_or(SchemaRegistryError::NotFound)
    }

    fn store_latest_schema(env: &Env, schema: &CredentialSchema) {
        let version_key = Self::get_version_key(env, &schema.id, schema.version);
        env.storage().persistent().set(&version_key, schema);
    }

    fn get_version_key(_env: &Env, schema_id: &Bytes, version: u32) -> SchemaKey {
        SchemaKey::Schema(schema_id.clone(), version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Events};
    use soroban_sdk::{TryFromVal, Val};

    fn setup(env: &Env) -> (Address, Address) {
        let contract_id = env.register_contract(None, CredentialSchemaRegistry);
        let issuer = Address::generate(env);
        (contract_id, issuer)
    }

    fn has_topic(env: &Env, name: &str) -> bool {
        let symbol = Symbol::new(env, name);
        env.events().all().iter().any(|(_contract, topics, _data)| {
            topics.iter().any(|t: Val| {
                Symbol::try_from_val(env, &t)
                    .map(|s| s == symbol)
                    .unwrap_or(false)
            })
        })
    }

    #[test]
    fn test_register_schema_blocked_while_paused() {
        let env = Env::default();
        env.mock_all_auths();
        let (contract_id, issuer) = setup(&env);
        let client = CredentialSchemaRegistryClient::new(&env, &contract_id);

        pause::set_paused(&env, true);

        let result = client.try_register_schema(
            &issuer,
            &Bytes::from_slice(&env, b"schema-1"),
            &Bytes::from_slice(&env, b"{}"),
        );
        assert_eq!(result, Err(Ok(SchemaRegistryError::ContractPaused)));

        // Reads remain available while paused.
        assert_eq!(
            client.try_validate_schema_exists(&Bytes::from_slice(&env, b"schema-1")),
            Err(Ok(SchemaRegistryError::NotFound))
        );
    }

    #[test]
    fn test_update_schema_blocked_while_paused() {
        let env = Env::default();
        env.mock_all_auths();
        let (contract_id, issuer) = setup(&env);
        let client = CredentialSchemaRegistryClient::new(&env, &contract_id);

        let schema_id = Bytes::from_slice(&env, b"schema-1");
        client.register_schema(&issuer, &schema_id, &Bytes::from_slice(&env, b"{}"));

        pause::set_paused(&env, true);

        let result = client.try_update_schema(&issuer, &schema_id, &Bytes::from_slice(&env, b"{}"));
        assert_eq!(result, Err(Ok(SchemaRegistryError::ContractPaused)));

        // Reads remain available while paused.
        let schema = client.get_schema(&schema_id, &None);
        assert_eq!(schema.version, 1);
    }

    #[test]
    fn test_mutations_work_after_unpause() {
        let env = Env::default();
        env.mock_all_auths();
        let (contract_id, issuer) = setup(&env);
        let client = CredentialSchemaRegistryClient::new(&env, &contract_id);

        let schema_id = Bytes::from_slice(&env, b"schema-1");
        pause::set_paused(&env, true);
        assert_eq!(
            client.try_register_schema(&issuer, &schema_id, &Bytes::from_slice(&env, b"{}")),
            Err(Ok(SchemaRegistryError::ContractPaused))
        );

        pause::set_paused(&env, false);
        client.register_schema(&issuer, &schema_id, &Bytes::from_slice(&env, b"{}"));
        client.update_schema(&issuer, &schema_id, &Bytes::from_slice(&env, b"{\"v\":2}"));

        let schema = client.get_schema(&schema_id, &None);
        assert_eq!(schema.version, 2);
    }

    // -----------------------------------------------------------------------
    // Schema-level issuer authorization (#165)
    // -----------------------------------------------------------------------

    #[test]
    fn test_open_schema_uses_wildcard_authorization() {
        let env = Env::default();
        env.mock_all_auths();
        let (contract_id, owner) = setup(&env);
        let client = CredentialSchemaRegistryClient::new(&env, &contract_id);
        let any_issuer = Address::generate(&env);
        let schema_id = Bytes::from_slice(&env, b"open-schema");

        client.register_schema(&owner, &schema_id, &Bytes::from_slice(&env, b"{}"));

        assert_eq!(client.get_authorized_issuers(&schema_id), None);
        assert!(client.is_authorized_issuer(&schema_id, &any_issuer));
    }

    #[test]
    fn test_authorize_issuer_restricts_schema_and_emits_event() {
        let env = Env::default();
        env.mock_all_auths();
        let (contract_id, owner) = setup(&env);
        let client = CredentialSchemaRegistryClient::new(&env, &contract_id);
        let allowed = Address::generate(&env);
        let outsider = Address::generate(&env);
        let schema_id = Bytes::from_slice(&env, b"restricted-schema");

        client.register_schema(&owner, &schema_id, &Bytes::from_slice(&env, b"{}"));
        client.authorize_issuer(&owner, &schema_id, &allowed);

        assert_eq!(
            client.get_authorized_issuers(&schema_id),
            Some(soroban_sdk::vec![&env, allowed.clone()])
        );
        assert!(client.is_authorized_issuer(&schema_id, &allowed));
        assert!(!client.is_authorized_issuer(&schema_id, &outsider));
        assert!(has_topic(&env, "IssuerAuthorized"));
    }

    #[test]
    fn test_only_schema_owner_can_authorize_or_revoke() {
        let env = Env::default();
        env.mock_all_auths();
        let (contract_id, owner) = setup(&env);
        let client = CredentialSchemaRegistryClient::new(&env, &contract_id);
        let attacker = Address::generate(&env);
        let issuer = Address::generate(&env);
        let schema_id = Bytes::from_slice(&env, b"owned-schema");

        client.register_schema(&owner, &schema_id, &Bytes::from_slice(&env, b"{}"));

        assert_eq!(
            client.try_authorize_issuer(&attacker, &schema_id, &issuer),
            Err(Ok(SchemaRegistryError::Unauthorized))
        );
        client.authorize_issuer(&owner, &schema_id, &issuer);
        assert_eq!(
            client.try_revoke_issuer(&attacker, &schema_id, &issuer),
            Err(Ok(SchemaRegistryError::Unauthorized))
        );
    }

    #[test]
    fn test_revoke_issuer_removes_authorization_and_emits_event() {
        let env = Env::default();
        env.mock_all_auths();
        let (contract_id, owner) = setup(&env);
        let client = CredentialSchemaRegistryClient::new(&env, &contract_id);
        let issuer = Address::generate(&env);
        let schema_id = Bytes::from_slice(&env, b"revoke-schema");

        client.register_schema(&owner, &schema_id, &Bytes::from_slice(&env, b"{}"));
        client.authorize_issuer(&owner, &schema_id, &issuer);
        assert!(client.is_authorized_issuer(&schema_id, &issuer));

        client.revoke_issuer(&owner, &schema_id, &issuer);

        assert!(!client.is_authorized_issuer(&schema_id, &issuer));
        assert_eq!(
            client.get_authorized_issuers(&schema_id),
            Some(soroban_sdk::vec![&env])
        );
        assert!(has_topic(&env, "IssuerDeauthorized"));
        assert_eq!(
            client.try_revoke_issuer(&owner, &schema_id, &issuer),
            Err(Ok(SchemaRegistryError::NotFound))
        );
    }

    #[test]
    fn test_duplicate_authorization_is_rejected() {
        let env = Env::default();
        env.mock_all_auths();
        let (contract_id, owner) = setup(&env);
        let client = CredentialSchemaRegistryClient::new(&env, &contract_id);
        let issuer = Address::generate(&env);
        let schema_id = Bytes::from_slice(&env, b"duplicate-schema");

        client.register_schema(&owner, &schema_id, &Bytes::from_slice(&env, b"{}"));
        client.authorize_issuer(&owner, &schema_id, &issuer);
        assert_eq!(
            client.try_authorize_issuer(&owner, &schema_id, &issuer),
            Err(Ok(SchemaRegistryError::AlreadyExists))
        );
    }

    #[test]
    fn test_wildcard_authorization_can_be_toggled() {
        let env = Env::default();
        env.mock_all_auths();
        let (contract_id, owner) = setup(&env);
        let client = CredentialSchemaRegistryClient::new(&env, &contract_id);
        let issuer = Address::generate(&env);
        let schema_id = Bytes::from_slice(&env, b"toggle-schema");

        client.register_schema(&owner, &schema_id, &Bytes::from_slice(&env, b"{}"));
        client.set_wildcard_authorization(&owner, &schema_id, &false);
        assert!(!client.is_authorized_issuer(&schema_id, &issuer));

        client.authorize_issuer(&owner, &schema_id, &issuer);
        assert!(client.is_authorized_issuer(&schema_id, &issuer));

        client.set_wildcard_authorization(&owner, &schema_id, &true);
        assert_eq!(client.get_authorized_issuers(&schema_id), None);
        assert!(client.is_authorized_issuer(&schema_id, &issuer));
    }
}
