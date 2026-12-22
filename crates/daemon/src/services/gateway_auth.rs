//! Config-backed gateway credential store injected into the gateway entry
//! decision (P5 CAB-008/014 access authentication).
//!
//! The store owns the configured tokens. The gateway calls
//! [`nexcab_gateway::CredentialValidator::validate`] once per request, so a
//! token that is absent from the active configuration is rejected on the next
//! request even on a reused keep-alive connection. Credential values are never
//! logged, and [`std::fmt::Debug`] exposes only counts.
//!
//! Withdrawal is configuration-based, per the frozen inbound-auth decision: a
//! trusted network performs optional token validation, and removing a token
//! from `[gateway_auth].tokens` plus restarting the daemon withdraws it. A
//! compromised token therefore remains usable until the configuration change
//! takes effect, and restarting may interrupt service; this is the documented
//! operational limit of the chosen model. No runtime revocation command is
//! part of this contract.

use std::collections::BTreeSet;
use std::fmt;

use nexcab_gateway::{CredentialOutcome, CredentialValidator};

use crate::runtime::config::GatewayAuthConfig;

/// Credential store for gateway inbound validation.
pub struct GatewayTokenStore {
    tokens: BTreeSet<String>,
}

impl GatewayTokenStore {
    /// Builds the store from validated `[gateway_auth]` configuration.
    ///
    /// A disabled configuration yields an empty store; the gateway is only
    /// attached when validation is enabled, so this never gates requests by
    /// itself.
    pub fn from_config(config: &GatewayAuthConfig) -> Self {
        Self {
            tokens: config.tokens.iter().cloned().collect(),
        }
    }

    /// Number of configured credentials (diagnostics; never logs values).
    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }
}

impl CredentialValidator for GatewayTokenStore {
    fn validate(&self, credential: &str) -> CredentialOutcome {
        if self.tokens.iter().any(|token| token == credential) {
            CredentialOutcome::Valid
        } else {
            CredentialOutcome::Invalid
        }
    }
}

/// Counts only: credential values must never appear in a debug output.
impl fmt::Debug for GatewayTokenStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GatewayTokenStore")
            .field("token_count", &self.tokens.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::config::GatewayAuthConfig;

    fn config(tokens: &[&str]) -> GatewayAuthConfig {
        GatewayAuthConfig {
            enabled: true,
            tokens: tokens.iter().map(|token| (*token).to_owned()).collect(),
        }
    }

    #[test]
    fn validates_configured_and_unknown_credentials() {
        let store = GatewayTokenStore::from_config(&config(&["good", "other"]));
        assert_eq!(store.validate("good"), CredentialOutcome::Valid);
        assert_eq!(store.validate("other"), CredentialOutcome::Valid);
        assert_eq!(store.validate("unknown"), CredentialOutcome::Invalid);
        assert_eq!(store.validate(""), CredentialOutcome::Invalid);
    }

    #[test]
    fn disabled_config_yields_empty_store() {
        let store = GatewayTokenStore::from_config(&GatewayAuthConfig::default());
        assert_eq!(store.token_count(), 0);
        assert_eq!(store.validate("anything"), CredentialOutcome::Invalid);
    }

    #[test]
    fn debug_exposes_counts_only() {
        let store = GatewayTokenStore::from_config(&config(&["secret-token-value"]));
        let rendered = format!("{store:?}");
        assert!(rendered.contains("token_count"), "{rendered}");
        assert!(
            !rendered.contains("secret-token-value"),
            "debug output leaked a credential: {rendered}"
        );
    }
}
