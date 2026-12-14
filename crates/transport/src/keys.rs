//! Node key pairs for the SSH transport prototype.

use std::io::Write;

use russh::keys::ssh_key::LineEnding;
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

    /// Parses an OpenSSH private key encoded as PEM.
    ///
    /// Only Ed25519 keys are accepted as node identities.
    pub fn from_openssh(pem: impl AsRef<[u8]>) -> Result<Self, TransportError> {
        let key = PrivateKey::from_openssh(pem).map_err(TransportError::Key)?;
        let keypair = Self { key };
        if !keypair.is_ed25519() {
            return Err(TransportError::UnsupportedKeyAlgorithm);
        }
        Ok(keypair)
    }

    /// Writes the private key in OpenSSH PEM format to `writer`.
    ///
    /// The encoded key never leaves this function as a plain owned string; it
    /// is written directly from a self-zeroizing buffer.
    pub fn write_openssh(&self, writer: &mut impl Write) -> Result<(), TransportError> {
        let pem = self
            .key
            .to_openssh(LineEnding::LF)
            .map_err(TransportError::Key)?;
        writer.write_all(pem.as_bytes()).map_err(TransportError::Io)
    }

    /// Returns whether the node key uses the Ed25519 algorithm.
    pub fn is_ed25519(&self) -> bool {
        self.key.public_key().algorithm() == Algorithm::Ed25519
    }

    /// Returns the stable node id: the lower-case hex encoding of the SHA-256
    /// fingerprint of the SSH public key (64 hex characters).
    pub fn node_id(&self) -> String {
        let fingerprint = self.key.public_key().fingerprint(HashAlg::Sha256);
        let digest = fingerprint
            .sha256()
            .expect("SHA-256 fingerprint always has a 32-byte digest");
        let mut node_id = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write as _;
            write!(&mut node_id, "{byte:02x}").expect("writing to a string cannot fail");
        }
        node_id
    }
}

#[cfg(test)]
mod tests {
    use super::NodeKeypair;
    use crate::TransportError;

    fn generate_non_ed25519_pem() -> String {
        let mut rng = russh::keys::key::safe_rng();
        let key = russh::keys::PrivateKey::random(
            &mut rng,
            russh::keys::Algorithm::Ecdsa {
                curve: russh::keys::EcdsaCurve::NistP256,
            },
        )
        .expect("generate ECDSA key");
        key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .expect("encode ECDSA key")
            .to_string()
    }

    #[test]
    fn node_id_is_stable_and_matches_openssh_roundtrip() {
        let keypair = NodeKeypair::generate().expect("generate keypair");
        let node_id = keypair.node_id();
        assert_eq!(node_id.len(), 64);
        assert!(
            node_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );

        let mut pem = Vec::new();
        keypair.write_openssh(&mut pem).expect("write pem");
        assert!(pem.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"));
        let restored = NodeKeypair::from_openssh(&pem).expect("parse pem");
        assert_eq!(restored.node_id(), node_id);
        assert_eq!(restored.public_key(), keypair.public_key());
    }

    #[test]
    fn from_openssh_rejects_non_ed25519_keys() {
        let pem = generate_non_ed25519_pem();
        assert!(matches!(
            NodeKeypair::from_openssh(pem.as_bytes()),
            Err(TransportError::UnsupportedKeyAlgorithm)
        ));
    }

    #[test]
    fn debug_never_exposes_private_key_material() {
        let keypair = NodeKeypair::generate().expect("generate keypair");
        let mut pem = Vec::new();
        keypair.write_openssh(&mut pem).expect("write pem");
        let pem = String::from_utf8(pem).expect("utf8 pem");
        let body_line = pem
            .lines()
            .find(|line| !line.starts_with("-----") && !line.is_empty())
            .expect("pem body line");
        let debug = format!("{keypair:?}");
        assert!(debug.contains(&keypair.fingerprint()));
        assert!(!debug.contains("PRIVATE KEY"));
        assert!(!debug.contains(body_line));
    }

    #[test]
    fn encrypted_or_corrupt_pem_is_rejected() {
        assert!(matches!(
            NodeKeypair::from_openssh(b"not a key"),
            Err(TransportError::Key(_))
        ));
    }
}
