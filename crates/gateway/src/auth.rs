//! Shared gateway entry decision and inbound credential handling.
//!
//! The entry decision is the single point where access control (source rules
//! contributed by the LAN access-control work item) and inbound credential
//! authentication meet. The frozen P5 contract assumes a trusted network and
//! defaults to no inbound validation; when the embedding daemon enables token
//! validation, the first connection presents `?token=<credential>`, the
//! gateway validates it against the injected [`CredentialValidator`] and
//! seeds the `nexcab_gateway_token` cookie, and later requests present that
//! cookie. Every request — including requests that reuse a keep-alive
//! connection — runs the entry decision, so revocations and store changes
//! take effect on the next request.
//!
//! Credential material never crosses the gateway boundary: the credential
//! query parameter is stripped from the routed target (so neither local
//! upstreams nor the cross-node channel see it), the gateway cookie is
//! stripped from the forwarded request headers (business cookies pass
//! through untouched), rejection responses carry no credential state, and
//! nothing in this module logs credential values.

use std::net::SocketAddr;

use hyper::header::{HeaderMap, HeaderValue};

/// Cookie name holding the gateway credential after first-connection login.
pub const GATEWAY_COOKIE_NAME: &str = "nexcab_gateway_token";
/// Query parameter carrying the first-connection credential.
pub const TOKEN_QUERY_PARAM: &str = "token";
/// Maximum presented credential length (bytes) accepted by the entry decision.
pub const MAX_CREDENTIAL_LEN: usize = 256;

/// Result of validating one presented credential against the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialOutcome {
    /// The credential matches a configured token.
    Valid,
    /// The credential does not match any configured token.
    Invalid,
}

/// Daemon-owned credential validation injected into the gateway.
///
/// The gateway calls [`CredentialValidator::validate`] once per request, so
/// store changes (revocation, rotation) take effect on the next request even
/// on a reused keep-alive connection. Implementations must be cheap,
/// non-blocking and must never log or otherwise expose credential values.
pub trait CredentialValidator: Send + Sync + std::fmt::Debug {
    /// Validates one presented credential (query token or cookie value).
    fn validate(&self, credential: &str) -> CredentialOutcome;
}

/// Source and request context of one gateway request, consumed by the shared
/// entry decision.
pub struct EntryContext<'a> {
    /// Peer address of the client connection when observable. Access control
    /// consumes this; authentication ignores it.
    pub peer: Option<SocketAddr>,
    /// Request method.
    pub method: &'a str,
    /// Raw origin-form request target (path plus optional query) that already
    /// passed [`crate::mapping::parse_request_target`].
    pub target: &'a str,
    /// Request headers used for gateway-credential extraction.
    pub headers: &'a HeaderMap,
}

/// Per-request entry decision shared by access control and authentication.
pub struct EntryDecision {
    /// Whether the request may be routed at all. Rejections are uniform: the
    /// caller answers with one fixed response shape and no credential state.
    pub allow: bool,
    /// Target to route with after removing credential query parameters
    /// (identical to the input target when no parameter was removed).
    pub target: String,
    /// Adjusted request headers for forwarding after removing the gateway
    /// cookie; `None` keeps the original headers unchanged.
    pub headers: Option<HeaderMap>,
    /// `Set-Cookie` value to add to the response when this request carried a
    /// valid first-connection query credential.
    pub set_cookie: Option<String>,
}

/// Where the presented credential came from.
enum CredentialSource {
    /// One or more `token` query parameters; values are consumed here.
    Query(Vec<String>),
    /// The gateway cookie value.
    Cookie(String),
    /// No credential was presented.
    Absent,
}

/// Runs the shared entry decision for one request.
///
/// The target must already be a validated origin-form target. When every
/// presented `token` parameter validates, the request is allowed and the
/// response seeds the gateway cookie; otherwise the decision rejects with a
/// uniform shape. Duplicate `token` parameters fail closed: all presented
/// values must validate and the cookie is seeded from the first value.
pub fn decide_entry(
    context: &EntryContext<'_>,
    validator: &dyn CredentialValidator,
) -> EntryDecision {
    let (path, query) = match context.target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (context.target, None),
    };
    // The path bytes are preserved verbatim; only the query is adjusted.
    let mut target = String::with_capacity(context.target.len());
    target.push_str(path);

    // First-connection credential: every `token` query segment is consumed
    // (dropped from the routed query) and collected for validation.
    let mut presented: Vec<String> = Vec::new();
    if let Some(query) = query {
        let mut kept: Vec<&str> = Vec::new();
        for segment in query.split('&') {
            let (name, value) = match segment.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (segment, None),
            };
            if name == TOKEN_QUERY_PARAM {
                // A bare `token` or `token=` presents an empty credential.
                presented.push(value.unwrap_or_default().to_owned());
                continue;
            }
            kept.push(segment);
        }
        if !kept.is_empty() {
            target.push('?');
            target.push_str(&kept.join("&"));
        }
        // A query consisting solely of token segments loses the `?` entirely.
    }

    // The query token takes precedence; otherwise the gateway cookie is the
    // presented credential.
    let source = if !presented.is_empty() {
        CredentialSource::Query(presented)
    } else {
        match find_gateway_cookie(context.headers) {
            Some(value) => CredentialSource::Cookie(value),
            None => CredentialSource::Absent,
        }
    };

    match source {
        CredentialSource::Query(values) => {
            let all_valid = values.iter().all(|value| {
                !value.is_empty()
                    && value.len() <= MAX_CREDENTIAL_LEN
                    && validator.validate(value) == CredentialOutcome::Valid
            });
            if all_valid {
                let first = values
                    .first()
                    .expect("query credential source carries at least one value");
                EntryDecision {
                    allow: true,
                    target,
                    headers: strip_gateway_cookie(context.headers),
                    set_cookie: Some(build_set_cookie(first)),
                }
            } else {
                reject()
            }
        }
        CredentialSource::Cookie(value) => {
            let valid = !value.is_empty()
                && value.len() <= MAX_CREDENTIAL_LEN
                && validator.validate(&value) == CredentialOutcome::Valid;
            if valid {
                EntryDecision {
                    allow: true,
                    target,
                    headers: strip_gateway_cookie(context.headers),
                    set_cookie: None,
                }
            } else {
                reject()
            }
        }
        CredentialSource::Absent => reject(),
    }
}

fn reject() -> EntryDecision {
    EntryDecision {
        allow: false,
        target: String::new(),
        headers: None,
        set_cookie: None,
    }
}

/// Returns the first gateway cookie value found in the request headers.
fn find_gateway_cookie(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(hyper::header::COOKIE) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let pair = pair.trim();
            if let Some((name, value)) = pair.split_once('=')
                && name.trim() == GATEWAY_COOKIE_NAME
            {
                return Some(value.trim().to_owned());
            }
        }
    }
    None
}

/// Removes the gateway cookie from the request headers for forwarding.
///
/// Returns `None` when the request carries no `Cookie` header at all (the
/// original headers stay unchanged). Otherwise a copy is returned whose
/// single `Cookie` header keeps the remaining business cookie pairs
/// (trimmed, joined with `"; "`); a `Cookie` header consisting solely of the
/// gateway cookie is dropped entirely. Unparseable (binary) cookie values
/// are dropped instead of forwarded: the gateway cannot guarantee they carry
/// no credential.
fn strip_gateway_cookie(headers: &HeaderMap) -> Option<HeaderMap> {
    let mut cookie_present = false;
    let mut kept_pairs: Vec<String> = Vec::new();
    for value in headers.get_all(hyper::header::COOKIE) {
        cookie_present = true;
        let Ok(text) = value.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let trimmed = pair.trim();
            if trimmed.is_empty() {
                continue;
            }
            let is_gateway = trimmed
                .split_once('=')
                .is_some_and(|(name, _)| name.trim() == GATEWAY_COOKIE_NAME);
            if !is_gateway {
                kept_pairs.push(trimmed.to_owned());
            }
        }
    }
    if !cookie_present {
        return None;
    }
    let mut stripped = headers.clone();
    stripped.remove(hyper::header::COOKIE);
    if !kept_pairs.is_empty()
        && let Ok(value) = HeaderValue::from_str(&kept_pairs.join("; "))
    {
        stripped.append(hyper::header::COOKIE, value);
    }
    Some(stripped)
}

/// Builds the `Set-Cookie` value seeding the gateway credential cookie.
fn build_set_cookie(value: &str) -> String {
    format!("{GATEWAY_COOKIE_NAME}={value}; Path=/; HttpOnly")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{COOKIE, HeaderMap};

    #[derive(Debug)]
    struct TestValidator {
        tokens: Vec<String>,
    }

    impl TestValidator {
        fn new(tokens: &[&str]) -> Self {
            Self {
                tokens: tokens.iter().map(|t| (*t).to_owned()).collect(),
            }
        }
    }

    impl CredentialValidator for TestValidator {
        fn validate(&self, credential: &str) -> CredentialOutcome {
            if !self.tokens.iter().any(|t| t == credential) {
                CredentialOutcome::Invalid
            } else {
                CredentialOutcome::Valid
            }
        }
    }

    fn headers_with_cookie(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, HeaderValue::from_str(value).expect("cookie"));
        headers
    }

    fn context<'a>(target: &'a str, headers: &'a HeaderMap) -> EntryContext<'a> {
        EntryContext {
            peer: None,
            method: "GET",
            target,
            headers,
        }
    }

    #[test]
    fn token_extraction_strips_only_exact_token_segments() {
        let validator = TestValidator::new(&["good"]);
        let headers = HeaderMap::new();

        // Exact token segment removed; other parameters preserved verbatim.
        let decision = decide_entry(&context("/api/x?a=1&token=good&b=2", &headers), &validator);
        assert!(decision.allow);
        assert_eq!(decision.target, "/api/x?a=1&b=2");
        assert_eq!(
            decision.set_cookie.as_deref(),
            Some("nexcab_gateway_token=good; Path=/; HttpOnly")
        );

        // Similar parameter names, case variants and token-inside-value stay.
        let decision = decide_entry(
            &context("/api/x?xtoken=1&Token=2&next=token=3&token=good", &headers),
            &validator,
        );
        assert!(decision.allow);
        assert_eq!(decision.target, "/api/x?xtoken=1&Token=2&next=token=3");

        // A query of only token segments loses the `?` entirely.
        let decision = decide_entry(&context("/api/x?token=good", &headers), &validator);
        assert!(decision.allow);
        assert_eq!(decision.target, "/api/x");

        // No query: target unchanged.
        let decision = decide_entry(
            &context("/api/x", &headers_with_cookie("nexcab_gateway_token=good")),
            &validator,
        );
        assert!(decision.allow);
        assert_eq!(decision.target, "/api/x");

        // Empty segments and repeated non-token parameters are preserved.
        let decision = decide_entry(
            &context("/api/x?&&a=1&a=2&token=good", &headers),
            &validator,
        );
        assert!(decision.allow);
        assert_eq!(decision.target, "/api/x?&&a=1&a=2");
    }

    #[test]
    fn missing_credential_is_rejected() {
        let validator = TestValidator::new(&["good"]);
        let decision = decide_entry(&context("/api/x", &HeaderMap::new()), &validator);
        assert!(!decision.allow);
        assert!(decision.set_cookie.is_none());

        // A query without the token parameter is not a credential.
        let decision = decide_entry(&context("/api/x?k=1", &HeaderMap::new()), &validator);
        assert!(!decision.allow);
    }

    #[test]
    fn invalid_credentials_are_rejected() {
        let validator = TestValidator::new(&["good"]);

        let decision = decide_entry(
            &context("/api/x?token=wrong", &HeaderMap::new()),
            &validator,
        );
        assert!(!decision.allow);

        let decision = decide_entry(&context("/api/x?token=", &HeaderMap::new()), &validator);
        assert!(!decision.allow);

        let decision = decide_entry(&context("/api/x?token", &HeaderMap::new()), &validator);
        assert!(!decision.allow);

        // A credential absent from the configuration is rejected on both the
        // query and the cookie path; withdrawal is configuration-based.
        let decision = decide_entry(
            &context("/api/x?token=unknown", &HeaderMap::new()),
            &validator,
        );
        assert!(!decision.allow);
        let decision = decide_entry(
            &context(
                "/api/x",
                &headers_with_cookie("nexcab_gateway_token=unknown"),
            ),
            &validator,
        );
        assert!(!decision.allow);
    }

    #[test]
    fn duplicate_token_parameters_fail_closed() {
        let validator = TestValidator::new(&["good"]);
        // One invalid duplicate rejects the whole request.
        let decision = decide_entry(
            &context("/api/x?token=good&token=bad", &HeaderMap::new()),
            &validator,
        );
        assert!(!decision.allow);
        // Identical duplicates are accepted and seed the first value.
        let decision = decide_entry(
            &context("/api/x?token=good&token=good", &HeaderMap::new()),
            &validator,
        );
        assert!(decision.allow);
        assert_eq!(
            decision.set_cookie.as_deref(),
            Some("nexcab_gateway_token=good; Path=/; HttpOnly")
        );
        assert_eq!(decision.target, "/api/x");
    }

    #[test]
    fn over_long_credentials_are_rejected_without_validation() {
        let validator = TestValidator::new(&["good"]);
        let long = "x".repeat(MAX_CREDENTIAL_LEN + 1);
        let decision = decide_entry(
            &context(&format!("/api/x?token={long}"), &HeaderMap::new()),
            &validator,
        );
        assert!(!decision.allow);
    }

    #[test]
    fn cookie_flow_seeds_no_cookie_and_strips_gateway_cookie() {
        let validator = TestValidator::new(&["good"]);
        let headers = headers_with_cookie("session=abc; nexcab_gateway_token=good");
        let decision = decide_entry(&context("/api/x", &headers), &validator);
        assert!(decision.allow);
        assert!(decision.set_cookie.is_none());
        let stripped = decision.headers.expect("adjusted headers");
        let cookie = stripped
            .get_all(COOKIE)
            .into_iter()
            .next_back()
            .expect("cookie header");
        assert_eq!(cookie.to_str().expect("utf8"), "session=abc");
    }

    #[test]
    fn query_token_wins_and_replaces_existing_cookie() {
        let validator = TestValidator::new(&["good", "fresh"]);
        let headers = headers_with_cookie("nexcab_gateway_token=good");
        let decision = decide_entry(&context("/api/x?token=fresh", &headers), &validator);
        assert!(decision.allow);
        assert_eq!(
            decision.set_cookie.as_deref(),
            Some("nexcab_gateway_token=fresh; Path=/; HttpOnly")
        );
        let stripped = decision.headers.expect("adjusted headers");
        assert_eq!(stripped.get_all(COOKIE).into_iter().count(), 0);
    }

    #[test]
    fn cookie_all_gateway_drops_header_and_multiple_headers_merge() {
        let validator = TestValidator::new(&["good"]);

        // Sole gateway cookie: the Cookie header is dropped entirely.
        let headers = headers_with_cookie("nexcab_gateway_token=good");
        let decision = decide_entry(&context("/api/x", &headers), &validator);
        assert!(decision.allow);
        let stripped = decision.headers.expect("adjusted headers");
        assert_eq!(stripped.get_all(COOKIE).into_iter().count(), 0);

        // Two Cookie headers merge into one preserved business cookie.
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, HeaderValue::from_str("a=1").expect("cookie"));
        headers.append(
            COOKIE,
            HeaderValue::from_str("b=2; nexcab_gateway_token=good").expect("cookie"),
        );
        let decision = decide_entry(&context("/api/x", &headers), &validator);
        assert!(decision.allow);
        let stripped = decision.headers.expect("adjusted headers");
        assert_eq!(stripped.get_all(COOKIE).into_iter().count(), 1);
        assert_eq!(
            stripped
                .get(COOKIE)
                .expect("cookie")
                .to_str()
                .expect("utf8"),
            "a=1; b=2"
        );
    }

    #[test]
    fn quoted_cookie_value_does_not_match() {
        let validator = TestValidator::new(&["good"]);
        let headers = headers_with_cookie("nexcab_gateway_token=\"good\"");
        let decision = decide_entry(&context("/api/x", &headers), &validator);
        assert!(!decision.allow);
    }

    #[test]
    fn no_cookie_header_leaves_headers_untouched() {
        let validator = TestValidator::new(&["good"]);
        let headers = HeaderMap::new();
        let decision = decide_entry(&context("/api/x?token=good", &headers), &validator);
        assert!(decision.allow);
        assert!(decision.headers.is_none());
    }

    #[test]
    fn set_cookie_value_is_header_safe() {
        // Config-validated tokens exclude control characters and whitespace,
        // so the built Set-Cookie value is always a valid header value.
        let value = build_set_cookie("abc123");
        assert!(HeaderValue::from_str(&value).is_ok());
        assert_eq!(value, "nexcab_gateway_token=abc123; Path=/; HttpOnly");
    }

    #[test]
    fn peer_is_carried_in_context() {
        let validator = TestValidator::new(&["good"]);
        let peer: SocketAddr = "127.0.0.1:50000".parse().expect("addr");
        let headers = headers_with_cookie("nexcab_gateway_token=good");
        let decision = decide_entry(
            &EntryContext {
                peer: Some(peer),
                method: "GET",
                target: "/api/x",
                headers: &headers,
            },
            &validator,
        );
        assert!(decision.allow);
        // Authentication ignores the peer; access control consumes it.
    }
}
