//! Node key pairs for the SSH transport prototype.

use std::io::Write;

use nexcab_protocol::cidr::InviteSourceCidrs;
use russh::keys::ssh_key::rand_core::Rng;
use russh::keys::ssh_key::{LineEnding, SshSig};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use sha2::{Digest, Sha256};

use crate::TransportError;

/// Signature namespace for signed invite tokens.
pub const INVITE_TOKEN_NAMESPACE: &str = "nexcab-enroll-token";
/// Signature namespace for enrollment public-key possession proofs.
pub const ENROLLMENT_PROOF_NAMESPACE: &str = "nexcab-enroll-proof";
/// Maximum accepted signed token length in bytes (8 KiB as designed).
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;

/// Verified claims carried by a signed invite token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteTokenClaims {
    /// Issuer node id (64 lowercase hex characters).
    pub issuer: String,
    /// Invite nonce (32 lowercase hex characters).
    pub nonce: String,
    /// Invite mode (`outbound` or `mutual`).
    pub mode: String,
    /// Unix expiry timestamp in seconds.
    pub expires_at: u64,
    /// Source networks required for initial enrollment by a v2 invite.
    pub allowed_source_cidrs: Option<InviteSourceCidrs>,
}

/// Returns the lowercase SHA-256 hex digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Returns the SHA-256 hex digest of an invite nonce for storage as nonce hash.
pub fn invite_nonce_hash(nonce: &str) -> String {
    sha256_hex(nonce.as_bytes())
}

/// Generates `bytes` cryptographically random bytes encoded as lowercase hex.
pub fn random_hex(bytes: usize) -> String {
    let mut rng = russh::keys::key::safe_rng();
    let mut buf = vec![0u8; bytes];
    rng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(bytes * 2);
    for byte in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Returns the node id (SHA-256 fingerprint digest, 64 hex characters) of a key.
pub fn node_id_for_public_key(pubkey: &PublicKey) -> String {
    let fingerprint = pubkey.fingerprint(HashAlg::Sha256);
    let digest = fingerprint
        .sha256()
        .expect("SHA-256 fingerprint always has a 32-byte digest");
    let mut node_id = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut node_id, "{byte:02x}");
    }
    node_id
}

/// Parses one OpenSSH public key line.
pub fn parse_public_key(openssh: &str) -> Result<PublicKey, TransportError> {
    PublicKey::from_openssh(openssh.trim()).map_err(TransportError::Key)
}

/// Encodes a public key as one OpenSSH public key line.
pub fn public_key_openssh(pubkey: &PublicKey) -> Result<String, TransportError> {
    pubkey.to_openssh().map_err(TransportError::Key)
}

fn hex_decode(text: &str) -> Result<Vec<u8>, TransportError> {
    if !text.len().is_multiple_of(2) {
        return Err(TransportError::InvalidInput("odd hex length".to_owned()));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| TransportError::InvalidInput("invalid hex digit".to_owned()))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| TransportError::InvalidInput("invalid hex digit".to_owned()))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Creates a signed invite token bound to issuer node id, nonce, mode and expiry.
pub fn sign_invite_token(
    issuer: &NodeKeypair,
    nonce: &str,
    mode: &str,
    expires_at: u64,
) -> Result<String, TransportError> {
    sign_token(issuer, nonce, mode, expires_at, None)
}

/// Creates a signed v2 invitation with a nonempty list of allowed source networks.
pub fn sign_restricted_invite_token(
    issuer: &NodeKeypair,
    nonce: &str,
    mode: &str,
    expires_at: u64,
    allowed_source_cidrs: &InviteSourceCidrs,
) -> Result<String, TransportError> {
    sign_token(issuer, nonce, mode, expires_at, Some(allowed_source_cidrs))
}

fn sign_token(
    issuer: &NodeKeypair,
    nonce: &str,
    mode: &str,
    expires_at: u64,
    allowed_source_cidrs: Option<&InviteSourceCidrs>,
) -> Result<String, TransportError> {
    if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TransportError::InvalidInput(
            "nonce must be 32 hex".to_owned(),
        ));
    }
    if mode != "outbound" && mode != "mutual" {
        return Err(TransportError::InvalidInput(
            "invalid invite mode".to_owned(),
        ));
    }
    let issuer_id = issuer.node_id();
    let payload = match allowed_source_cidrs {
        None => format!("v1:{issuer_id}:{nonce}:{mode}:{expires_at}"),
        Some(cidrs) => {
            let cidr_list = cidrs.to_strings().join(",");
            format!("v2:{issuer_id}:{nonce}:{mode}:{expires_at}:{cidr_list}")
        }
    };
    let signature = issuer
        .private_key()
        .sign(INVITE_TOKEN_NAMESPACE, HashAlg::Sha256, payload.as_bytes())
        .map_err(TransportError::Key)?;
    let sig_pem = signature
        .to_pem(LineEnding::LF)
        .map_err(TransportError::Key)?;
    let token = format!("{payload}:{}", hex_encode(sig_pem.as_bytes()));
    if token.len() > MAX_TOKEN_BYTES {
        return Err(TransportError::InvalidInput(
            "token exceeds 8 KiB".to_owned(),
        ));
    }
    Ok(token)
}

/// Returns the OpenSSH SHA-256 fingerprint string of a public key.
pub fn public_key_fingerprint(pubkey: &PublicKey) -> String {
    pubkey.fingerprint(HashAlg::Sha256).to_string()
}

/// Unverified token claims parsed from the wire format (signature still must be
/// verified by the issuer; used by the applicant to select invite mode).
pub fn parse_invite_token_claims(token: &str) -> Result<InviteTokenClaims, TransportError> {
    parse_invite_token(token).map(|(claims, _)| claims)
}

fn parse_invite_token(token: &str) -> Result<(InviteTokenClaims, &str), TransportError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(TransportError::InvalidInput(
            "token exceeds 8 KiB".to_owned(),
        ));
    }
    let parts: Vec<&str> = token.splitn(6, ':').collect();
    let [version, issuer, nonce, mode, expires_at, tail] = parts.as_slice() else {
        return Err(TransportError::InvalidInput("bad token shape".to_owned()));
    };
    let (allowed_source_cidrs, signature) = match *version {
        "v1" => (None, *tail),
        "v2" => {
            // IPv6 CIDRs contain colons; the final separator precedes the hex signature.
            let (list, sig) = tail
                .rsplit_once(':')
                .ok_or_else(|| TransportError::InvalidInput("bad token shape".to_owned()))?;
            let cidrs = InviteSourceCidrs::parse(list.split(','))
                .map_err(|message| TransportError::InvalidInput(message.to_owned()))?;
            if cidrs.to_strings().join(",") != list {
                return Err(TransportError::InvalidInput(
                    "noncanonical token CIDRs".to_owned(),
                ));
            }
            if sig.is_empty()
                || !sig.len().is_multiple_of(2)
                || !sig.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(TransportError::InvalidInput(
                    "bad token signature encoding".to_owned(),
                ));
            }
            (Some(cidrs), sig)
        }
        _ => return Err(TransportError::InvalidInput("bad token shape".to_owned())),
    };
    if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TransportError::InvalidInput("bad nonce".to_owned()));
    }
    if !matches!(*mode, "outbound" | "mutual") {
        return Err(TransportError::InvalidInput("bad mode".to_owned()));
    }
    let expires_at = expires_at
        .parse()
        .map_err(|_| TransportError::InvalidInput("bad expiry".to_owned()))?;
    Ok((
        InviteTokenClaims {
            issuer: (*issuer).to_owned(),
            nonce: (*nonce).to_owned(),
            mode: (*mode).to_owned(),
            expires_at,
            allowed_source_cidrs,
        },
        signature,
    ))
}

/// Verifies a signed invite token at `now` (Unix seconds).
pub fn verify_invite_token(
    issuer: &NodeKeypair,
    token: &str,
    now: u64,
) -> Result<InviteTokenClaims, TransportError> {
    let (claims, signature) = parse_invite_token(token)?;
    if claims.issuer != issuer.node_id() {
        return Err(TransportError::InvalidInput("issuer mismatch".to_owned()));
    }
    if now >= claims.expires_at {
        return Err(TransportError::InvalidInput("token expired".to_owned()));
    }
    let sig_bytes = hex_decode(signature)?;
    let sig = SshSig::from_pem(&sig_bytes).map_err(TransportError::Key)?;
    let v1_payload;
    let payload = if claims.allowed_source_cidrs.is_some() {
        &token[..token.len() - signature.len() - 1]
    } else {
        // Retain v1's original signed representation of the expiry timestamp.
        v1_payload = format!(
            "v1:{}:{}:{}:{}",
            claims.issuer, claims.nonce, claims.mode, claims.expires_at
        );
        &v1_payload
    };
    issuer
        .public_key()
        .verify(INVITE_TOKEN_NAMESPACE, payload.as_bytes(), &sig)
        .map_err(TransportError::Key)?;
    Ok(claims)
}

/// Signs an enrollment proof binding challenge, token and operation id.
pub fn sign_enrollment_proof(
    applicant: &NodeKeypair,
    challenge: &str,
    token: &str,
    operation_id: &str,
) -> Result<String, TransportError> {
    let message = format!("nexcab-enroll-proof-v1|{challenge}|{token}|{operation_id}");
    let signature = applicant
        .private_key()
        .sign(
            ENROLLMENT_PROOF_NAMESPACE,
            HashAlg::Sha256,
            message.as_bytes(),
        )
        .map_err(TransportError::Key)?;
    let pem = signature
        .to_pem(LineEnding::LF)
        .map_err(TransportError::Key)?;
    Ok(hex_encode(pem.as_bytes()))
}

/// Verifies an applicant public-key possession proof.
pub fn verify_enrollment_proof(
    applicant_public_key: &PublicKey,
    challenge: &str,
    token: &str,
    operation_id: &str,
    proof_hex: &str,
) -> Result<(), TransportError> {
    if proof_hex.len() > MAX_TOKEN_BYTES * 2 {
        return Err(TransportError::InvalidInput("proof too large".to_owned()));
    }
    let bytes = hex_decode(proof_hex)?;
    let sig = SshSig::from_pem(&bytes).map_err(TransportError::Key)?;
    let message = format!("nexcab-enroll-proof-v1|{challenge}|{token}|{operation_id}");
    applicant_public_key
        .verify(ENROLLMENT_PROOF_NAMESPACE, message.as_bytes(), &sig)
        .map_err(TransportError::Key)
}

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
    use super::*;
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
    fn invite_token_versions_preserve_expiry_and_authenticate_canonical_source_networks() {
        let key = NodeKeypair::generate().unwrap();
        let nonce = "0123456789abcdef0123456789abcdef";
        let old = sign_invite_token(&key, nonce, "outbound", 100).unwrap();
        assert!(old.starts_with("v1:"));
        assert!(
            verify_invite_token(&key, &old, 99)
                .unwrap()
                .allowed_source_cidrs
                .is_none()
        );
        assert!(verify_invite_token(&key, &old, 100).is_err());

        let cidrs = InviteSourceCidrs::parse(["192.0.2.0/24", "2001:DB8::/32"]).unwrap();
        let token = sign_restricted_invite_token(&key, nonce, "mutual", 100, &cidrs).unwrap();
        let claims = verify_invite_token(&key, &token, 99).unwrap();
        assert_eq!(claims, parse_invite_token_claims(&token).unwrap());
        assert_eq!(claims.allowed_source_cidrs, Some(cidrs));
        assert!(verify_invite_token(&key, &token, 100).is_err());

        let (_, signature) = token.rsplit_once(':').unwrap();
        let expected_prefix = format!(
            "v2:{}:{nonce}:mutual:100:192.0.2.0/24,2001:db8::/32",
            key.node_id()
        );
        assert_eq!(token, format!("{expected_prefix}:{signature}"));
        for changed in [
            token.replace("192.0.2.0/24", "192.0.0.0/16"),
            format!("v1:{}:{nonce}:mutual:100:{signature}", key.node_id()),
        ] {
            assert!(parse_invite_token_claims(&changed).is_ok());
            assert!(verify_invite_token(&key, &changed, 99).is_err());
        }
        for malformed in [
            token.replace("192.0.2.0/24,2001:db8::/32", ""),
            token.replace("192.0.2.0/24", "192.0.2.1/24"),
            token.replace("192.0.2.0/24", "192.0.2.0/24,192.0.2.0/24"),
        ] {
            assert!(parse_invite_token_claims(&malformed).is_err());
        }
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
