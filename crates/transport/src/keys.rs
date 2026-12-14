//! Node key pairs for the SSH transport prototype.

use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};

use crate::TransportError;

/// Ed25519 node key pair used as SSH host key and client authentication key.
#[derive(Clone)]
pub struct NodeKeypair {
    key: PrivateKey,
}

impl std::fmt::Debug for NodeKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Only expose the public fingerprint so private key material is never formatted.
        f.debug_struct("NodeKeypair")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl NodeKeypair {
    /// Generates a new random Ed25519 node key pair.
    pub fn generate() -> Result<Self, TransportError> {
        let mut rng = russh::keys::key::safe_rng();
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(TransportError::Key)?;
        Ok(Self { key })
    }

    /// Wraps an existing private key.
    pub fn from_private_key(key: PrivateKey) -> Self {
        Self { key }
    }

    /// Returns the public key derived from this key pair.
    pub fn public_key(&self) -> &PublicKey {
        self.key.public_key()
    }

    /// Returns the OpenSSH SHA-256 fingerprint, for example `SHA256:...`.
    pub fn fingerprint(&self) -> String {
        self.key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string()
    }

    /// Returns the private key for transport configuration.
    pub fn private_key(&self) -> &PrivateKey {
        &self.key
    }
}
