//! Resolution of peer references to full node identities.
//!
//! Commands that address a peer accept the full 64-character lowercase hex
//! node id, a short id prefix, an existing display name reported by the
//! daemon, or a locally persisted alias. Resolution always yields a full node
//! id: the management requests sent to the daemon keep carrying the complete
//! identity, and trust decisions (pins and fingerprints) are unaffected.
//! Missing or ambiguous references are refused without side effects.

use std::collections::BTreeSet;
use std::fmt;

use nexcab_protocol::admin::NodeSummaryView;

use crate::alias::AliasStore;

/// Minimum length of a lowercase hex short id prefix accepted for lookup.
pub const MIN_SHORT_ID_LEN: usize = 4;
/// Maximum accepted length of a peer reference argument.
pub const MAX_PEER_REFERENCE_LEN: usize = 255;

/// Returns `true` when `text` is a complete lowercase hex node id.
pub fn is_full_node_id(text: &str) -> bool {
    text.len() == 64 && is_lower_hex(text)
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_short_id(reference: &str) -> bool {
    reference.len() >= MIN_SHORT_ID_LEN && reference.len() < 64 && is_lower_hex(reference)
}

/// Validates peer reference syntax before any lookup happens.
pub fn validate_peer_reference(reference: &str) -> Result<(), String> {
    if reference.is_empty() {
        return Err("peer reference must not be empty".to_owned());
    }
    if reference.chars().count() > MAX_PEER_REFERENCE_LEN {
        return Err(format!(
            "peer reference must be at most {MAX_PEER_REFERENCE_LEN} characters"
        ));
    }
    if reference.chars().any(char::is_control) {
        return Err("peer reference must not contain control characters".to_owned());
    }
    Ok(())
}

/// Failure to resolve one peer reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionError {
    /// The reference is syntactically unusable.
    Invalid {
        /// Offending reference.
        reference: String,
        /// Why the reference was rejected.
        reason: String,
    },
    /// No alias, display name or short id matched the reference.
    NotFound {
        /// Unmatched reference.
        reference: String,
    },
    /// More than one distinct node matched the reference.
    Ambiguous {
        /// Ambiguous reference.
        reference: String,
        /// Sorted full node ids that matched.
        matches: Vec<String>,
    },
}

impl fmt::Display for ResolutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { reference, reason } => {
                write!(formatter, "invalid peer reference {reference:?}: {reason}")
            }
            Self::NotFound { reference } => write!(formatter, "peer not found: {reference}"),
            Self::Ambiguous { reference, matches } => write!(
                formatter,
                "ambiguous peer reference {reference:?}: matches {}",
                matches.join(", ")
            ),
        }
    }
}

impl std::error::Error for ResolutionError {}

/// Resolves one peer reference to a full node id.
///
/// A complete 64-character lowercase hex node id is returned unchanged and
/// takes precedence over names and aliases. Otherwise every source is
/// consulted and the union of matches must contain exactly one distinct node:
/// the persisted aliases, the display names reported in `nodes` (the existing
/// configured names surfaced by `node list`) and, for lowercase hex strings of
/// at least [`MIN_SHORT_ID_LEN`] characters, the node id prefixes. Any
/// remaining ambiguity, including an alias that equals another node's short
/// id, is refused.
pub fn resolve_peer(
    reference: &str,
    nodes: &[NodeSummaryView],
    aliases: &AliasStore,
) -> Result<String, ResolutionError> {
    if let Err(reason) = validate_peer_reference(reference) {
        return Err(ResolutionError::Invalid {
            reference: reference.to_owned(),
            reason,
        });
    }
    if is_full_node_id(reference) {
        return Ok(reference.to_owned());
    }
    let mut candidates = BTreeSet::new();
    if let Some(node_id) = aliases.node_id_for_alias(reference) {
        candidates.insert(node_id.to_owned());
    }
    for node in nodes {
        if node.name.as_deref() == Some(reference) {
            candidates.insert(node.node_id.clone());
        }
    }
    if is_short_id(reference) {
        for node in nodes {
            if node.node_id.starts_with(reference) {
                candidates.insert(node.node_id.clone());
            }
        }
    }
    match candidates.len() {
        0 => Err(ResolutionError::NotFound {
            reference: reference.to_owned(),
        }),
        1 => Ok(candidates
            .into_iter()
            .next()
            .expect("exactly one candidate node id")),
        _ => Err(ResolutionError::Ambiguous {
            reference: reference.to_owned(),
            matches: candidates.into_iter().collect(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexcab_protocol::admin::NodeConnectionState;

    fn node(id: char, name: Option<&str>) -> NodeSummaryView {
        NodeSummaryView {
            node_id: id.to_string().repeat(64),
            name: name.map(str::to_owned),
            state: NodeConnectionState::Unavailable,
            offline_reason: None,
        }
    }

    #[test]
    fn full_node_id_is_returned_unchanged_without_any_lookup() {
        let id = "b".repeat(64);
        let nodes = vec![node('a', Some(&id))];
        let aliases = AliasStore::default();
        assert_eq!(resolve_peer(&id, &nodes, &aliases), Ok(id));
    }

    #[test]
    fn unique_short_id_prefix_resolves_to_full_id() {
        let nodes = vec![node('a', None), node('b', None)];
        let aliases = AliasStore::default();
        assert_eq!(resolve_peer("aaaa", &nodes, &aliases), Ok("a".repeat(64)));
        assert_eq!(
            resolve_peer("bbbbbbbb", &nodes, &aliases),
            Ok("b".repeat(64))
        );
    }

    #[test]
    fn ambiguous_short_id_prefix_is_refused_with_all_matches() {
        let nodes = vec![
            NodeSummaryView {
                node_id: "abcd".to_owned() + &"1".repeat(60),
                name: None,
                state: NodeConnectionState::Unavailable,
                offline_reason: None,
            },
            NodeSummaryView {
                node_id: "abcd".to_owned() + &"2".repeat(60),
                name: None,
                state: NodeConnectionState::Unavailable,
                offline_reason: None,
            },
        ];
        let aliases = AliasStore::default();
        assert_eq!(
            resolve_peer("abcd", &nodes, &aliases),
            Err(ResolutionError::Ambiguous {
                reference: "abcd".to_owned(),
                matches: vec![
                    "abcd".to_owned() + &"1".repeat(60),
                    "abcd".to_owned() + &"2".repeat(60),
                ],
            })
        );
    }

    #[test]
    fn short_references_under_minimum_length_are_not_prefixes() {
        let nodes = vec![node('a', None)];
        let aliases = AliasStore::default();
        assert_eq!(
            resolve_peer("aaa", &nodes, &aliases),
            Err(ResolutionError::NotFound {
                reference: "aaa".to_owned()
            })
        );
    }

    #[test]
    fn unique_display_name_resolves_and_duplicate_names_are_refused() {
        let unique = vec![node('a', Some("gpu-01")), node('b', Some("nas"))];
        let aliases = AliasStore::default();
        assert_eq!(
            resolve_peer("gpu-01", &unique, &aliases),
            Ok("a".repeat(64))
        );

        let duplicated = vec![node('a', Some("ai")), node('b', Some("ai"))];
        assert_eq!(
            resolve_peer("ai", &duplicated, &aliases),
            Err(ResolutionError::Ambiguous {
                reference: "ai".to_owned(),
                matches: vec!["a".repeat(64), "b".repeat(64)],
            })
        );
    }

    #[test]
    fn alias_resolves_to_its_full_node_id_even_when_not_listed() {
        let mut aliases = AliasStore::default();
        aliases
            .assign(&"c".repeat(64), "game")
            .expect("assign alias");
        let nodes = vec![node('a', Some("gpu-01"))];
        assert_eq!(resolve_peer("game", &nodes, &aliases), Ok("c".repeat(64)));
    }

    #[test]
    fn alias_equal_to_another_nodes_short_id_is_refused() {
        let mut aliases = AliasStore::default();
        aliases
            .assign(&"a".repeat(64), "bbbbbbbb")
            .expect("assign alias");
        let nodes = vec![node('a', Some("node-a")), node('b', Some("node-b"))];
        assert_eq!(
            resolve_peer("bbbbbbbb", &nodes, &aliases),
            Err(ResolutionError::Ambiguous {
                reference: "bbbbbbbb".to_owned(),
                matches: vec!["a".repeat(64), "b".repeat(64)],
            })
        );
    }

    #[test]
    fn alias_equal_to_its_own_nodes_short_id_is_not_ambiguous() {
        let mut aliases = AliasStore::default();
        aliases
            .assign(&"a".repeat(64), "aaaa")
            .expect("assign alias");
        let nodes = vec![node('a', None), node('b', None)];
        assert_eq!(resolve_peer("aaaa", &nodes, &aliases), Ok("a".repeat(64)));
    }

    #[test]
    fn alias_colliding_with_another_nodes_display_name_is_refused() {
        let mut aliases = AliasStore::default();
        aliases
            .assign(&"a".repeat(64), "NAS")
            .expect("assign alias");
        let nodes = vec![node('a', None), node('b', Some("nas"))];
        assert_eq!(
            resolve_peer("nas", &nodes, &aliases),
            Err(ResolutionError::Ambiguous {
                reference: "nas".to_owned(),
                matches: vec!["a".repeat(64), "b".repeat(64)],
            })
        );
    }

    #[test]
    fn uppercase_hex_is_not_a_short_id_prefix() {
        let nodes = vec![node('a', None)];
        let aliases = AliasStore::default();
        assert_eq!(
            resolve_peer("AAAA", &nodes, &aliases),
            Err(ResolutionError::NotFound {
                reference: "AAAA".to_owned()
            })
        );
    }

    #[test]
    fn invalid_references_are_rejected() {
        let nodes = Vec::new();
        let aliases = AliasStore::default();
        assert!(matches!(
            resolve_peer("", &nodes, &aliases),
            Err(ResolutionError::Invalid { .. })
        ));
        assert!(matches!(
            resolve_peer("bad\nname", &nodes, &aliases),
            Err(ResolutionError::Invalid { .. })
        ));
        assert!(matches!(
            resolve_peer(&"x".repeat(MAX_PEER_REFERENCE_LEN + 1), &nodes, &aliases),
            Err(ResolutionError::Invalid { .. })
        ));
    }
}
