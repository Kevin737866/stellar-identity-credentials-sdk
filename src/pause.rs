//! Shared emergency-pause state for the contract suite.
//!
//! This module is the single source of truth for the emergency-stop switch.
//! `admin_multisig`'s pause/unpause execution path writes to it via
//! [`set_paused`], and every state-changing entry point in the calling
//! contracts consults it via [`require_not_paused`].
//!
//! Read-only operations (e.g. verifying an already-issued credential, reading
//! a DID document, querying pause state) intentionally do **not** call
//! `require_not_paused` and remain available while the contract is paused.

use soroban_sdk::{contracterror, contracttype, symbol_short, Address, Bytes, Env};

/// Storage key under which the pause state is persisted in instance storage.
const PAUSE_STATE_KEY: soroban_sdk::Symbol = symbol_short!("PAUSE_ST");

/// Typed error returned by [`require_not_paused`] when the contract is paused.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PauseError {
    /// The contract is currently paused; the requested state-changing
    /// operation is not permitted.
    ContractPaused = 1,
}

/// Persisted emergency-pause state.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PauseState {
    /// Whether the contract is currently paused.
    pub paused: bool,
    /// Human-readable reason supplied by the pauser (empty when unpaused).
    pub reason: Bytes,
    /// Account that last changed the pause state.
    pub pauser: Address,
    /// Ledger timestamp (seconds) at which the pause state was last changed.
    pub paused_at: u64,
}

/// Returns the current pause state, or `None` if the contract has never been
/// paused/unpaused.
pub fn get_pause_state(env: &Env) -> Option<PauseState> {
    env.storage().instance().get(&PAUSE_STATE_KEY)
}

/// Returns `true` if the contract is currently paused.
///
/// Defaults to `false` when no pause state has been recorded.
pub fn is_paused(env: &Env) -> bool {
    get_pause_state(env).map(|s| s.paused).unwrap_or(false)
}

/// Guard for state-changing entry points.
///
/// Returns `Err(PauseError::ContractPaused)` if the contract is paused,
/// otherwise `Ok(())`.
pub fn require_not_paused(env: &Env) -> Result<(), PauseError> {
    if is_paused(env) {
        Err(PauseError::ContractPaused)
    } else {
        Ok(())
    }
}

/// Sets the pause state, persists it in instance storage and emits a
/// `Paused` or `Unpaused` event carrying the pauser and reason.
///
/// This is the only writer of the pause state; it is intended to be called
/// from the multisig pause/unpause execution path.
pub fn set_paused(env: &Env, pauser: Address, reason: Bytes, paused: bool) {
    let paused_at = env.ledger().timestamp();
    let state = PauseState {
        paused,
        reason: reason.clone(),
        pauser: pauser.clone(),
        paused_at,
    };
    env.storage().instance().set(&PAUSE_STATE_KEY, &state);

    if paused {
        env.events()
            .publish((symbol_short!("Paused"), pauser), (reason, paused_at));
    } else {
        env.events()
            .publish((symbol_short!("Unpaused"), pauser), (reason, paused_at));
    }
}