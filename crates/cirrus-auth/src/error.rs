//! Error types for `cirrus-auth`.
//!
//! Salesforce OAuth token endpoints return errors in the standard
//! `{error, error_description}` shape (RFC 6749 §5.2), which
//! [`AuthError::OAuth`] models directly. Everything else — missing
//! builder fields, transport failures, malformed responses — is
//! categorized into the remaining variants.
//!
//! The companion `cirrus` crate carries a `From<AuthError> for
//! CirrusError` impl so REST call sites that invoke an
//! [`crate::AuthSession`] can use `?` and surface the auth failure as
//! part of the unified client error.
//!
//! `AuthError` is intentionally `non_exhaustive` so we can grow it
//! without a SemVer break.

use thiserror::Error;

/// Specialized `Result` type for `cirrus-auth` operations.
pub type AuthResult<T> = Result<T, AuthError>;

/// Errors produced while acquiring or refreshing a Salesforce OAuth
/// session.
///
/// The `error_description` carried by [`AuthError::OAuth`] is shown by
/// `Display` and `Debug`: Salesforce lists a dozen causes under
/// `invalid_grant` alone, and the description is what tells them apart.
/// It is server-supplied free text, so before it is stored every
/// non-public value the failed request sent (a secret, a token, an
/// assertion, a code) is replaced with `[redacted]` and the text is cut
/// to a few hundred characters.
///
/// Variants that wrap another error ([`HttpClient`](Self::HttpClient),
/// [`Http`](Self::Http), [`Serialization`](Self::Serialization),
/// [`Url`](Self::Url)) expose it through
/// [`source()`](std::error::Error::source) and do not repeat its text in
/// their own `Display`, so a reporter that walks the chain prints each
/// message once. Print the chain (anyhow's `{:#}`, for example) to see
/// the underlying cause; `{}` alone names only the category.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuthError {
    /// A required builder field was not set.
    #[error("missing required builder field: {0}")]
    MissingField(&'static str),

    /// A builder field or method argument holds a value the flow cannot
    /// use: a login URL Salesforce documents as unsupported for the flow,
    /// key material that is not a private key, two settings that exclude
    /// each other, or a value over a documented limit. `name` is the
    /// setter or parameter and `reason` says what is wrong with it. No
    /// request was made.
    #[error("invalid {name}: {reason}")]
    InvalidArgument {
        /// The builder setter or method parameter that holds the value.
        name: &'static str,
        /// What is wrong with the value.
        reason: String,
    },

    /// OAuth token endpoint returned an error response (`error` /
    /// `error_description` shape from RFC 6749 §5.2).
    ///
    /// `Display` prints `OAuth error: {error} ({error_description})`, or
    /// only the code when the endpoint sent no description. The
    /// description is scrubbed and capped as the type-level note says.
    #[error("OAuth error: {error}{}", parenthesized(.error_description))]
    OAuth {
        /// The `error` code the endpoint returned, for example
        /// `invalid_grant`.
        error: String,
        /// The `error_description` the endpoint returned, scrubbed and
        /// capped as described on [`AuthError`]. `None` when the endpoint
        /// sent none.
        error_description: Option<String>,
    },

    /// The `state` echoed back on an OAuth callback did not match the
    /// value carried in the [`PendingExchange`](crate::PendingExchange)
    /// the caller supplied.
    ///
    /// This is a security event, not a configuration problem: it means
    /// the callback was forged, or crossed with another authorization
    /// attempt's pending. Match on it to answer 400 and raise an audit
    /// alert rather than retrying. It does not catch the same callback
    /// hit twice with the same pending; see `PendingExchange` for why a
    /// pending is single-use.
    #[error("OAuth callback state does not match the value this flow issued")]
    StateMismatch,

    /// The [`PendingExchange`](crate::PendingExchange) handed to
    /// [`WebServerFlow::complete`](crate::WebServerFlow::complete) was
    /// issued by a flow with a different consumer key, redirect URI,
    /// login URL or DPoP key.
    ///
    /// An authorization code is bound to the client and redirect URI
    /// that requested it (RFC 6749 §4.1.3) and to the host that issued
    /// it, so no other flow can redeem it; one requested with a
    /// `dpop_jkt` is bound to that key as well (RFC 9449 §10). This is a
    /// configuration problem, typically a sandbox authorization
    /// completed on a production flow, and is caught before any request
    /// is sent.
    #[error(
        "OAuth callback was started by a flow with a different consumer key, redirect URI, login URL or DPoP key"
    )]
    FlowMismatch,

    /// The token response reported a different `instance_url` than the
    /// one configured on the builder, which usually means the connected
    /// app points at another org.
    ///
    /// Both values are normalized (trailing slashes trimmed) before the
    /// comparison, which is ASCII-case-insensitive.
    #[error(
        "token response instance_url ({returned}) does not match configured instance_url ({configured})"
    )]
    InstanceUrlMismatch {
        /// The `instance_url` configured on the builder.
        configured: String,
        /// The `instance_url` the token response reported.
        returned: String,
    },

    /// A flow holding a [`DpopKey`](crate::DpopKey) was issued a token that
    /// is not DPoP-bound.
    ///
    /// The token request carried a proof, but the endpoint answered with a
    /// `token_type` other than `DPoP`, or with none. The token is not
    /// bound to the key, so proofs would not authenticate it, and the
    /// flow fails rather than fall back to sending it as a bearer token.
    #[error("token endpoint issued {} where a DPoP-bound token was required", issued_token(.returned))]
    TokenTypeMismatch {
        /// The `token_type` the flow requires: `DPoP`.
        expected: &'static str,
        /// The `token_type` the endpoint returned, cut to 64 characters,
        /// or `None` when the response carried none.
        returned: Option<String>,
    },

    /// The token endpoint answered non-2xx with a body that is not the
    /// RFC 6749 §5.2 error shape — typically a proxy or gateway page
    /// rather than Salesforce.
    ///
    /// The body is neither carried nor logged: non-standard error pages
    /// can echo request parameters, including credentials. Its status,
    /// content type and length are recorded at `TRACE` on the
    /// `cirrus_auth::token_endpoint` target.
    #[error("token endpoint returned status {status} with an unrecognized error body")]
    UnexpectedResponse {
        /// HTTP status the token endpoint answered with.
        status: u16,
    },

    /// The token endpoint's response body was longer than the SDK reads:
    /// a real token response is a few kilobytes of JSON, so an oversized
    /// body came from an intermediary.
    ///
    /// The cap applies to the decoded body, so a compressed response
    /// that inflates past it is refused too. Nothing past the limit was
    /// buffered, and the body is neither carried nor logged.
    #[error("token endpoint answered HTTP {status} with a body over {limit} bytes")]
    ResponseTooLarge {
        /// HTTP status of the oversized response.
        status: u16,
        /// The cap that was exceeded, in decoded bytes.
        limit: usize,
    },

    /// A configured login URL would carry credentials over cleartext
    /// HTTP. Salesforce serves every OAuth endpoint over HTTPS; loopback
    /// hosts are the only exception the SDK accepts.
    #[error("login URL {url} is not https; OAuth credentials must not cross the wire in cleartext")]
    InsecureLoginUrl {
        /// The configured login URL that is not `https`.
        url: String,
    },

    /// Signing the JWT bearer assertion failed (bad key material,
    /// unsupported key type).
    #[error("JWT signing failed: {0}")]
    Signing(String),

    /// The operating system's cryptographic RNG failed while generating
    /// a PKCE verifier or CSRF nonce.
    #[error("CSPRNG failure: {0}")]
    Randomness(String),

    /// Catch-all for auth failures not modelled by a dedicated variant
    /// (system clock outside the UNIX epoch, reading a private-key file, a
    /// token-mint task that did not run to completion). Carries the
    /// underlying message.
    #[error("authentication failed: {0}")]
    Other(String),

    /// The HTTP client a flow builder constructs could not be built. No
    /// request was made; the cause is the
    /// [`source()`](std::error::Error::source).
    #[error("failed to construct HTTP client")]
    HttpClient(#[source] reqwest::Error),

    /// Network or transport-level HTTP failure while contacting an
    /// OAuth endpoint.
    #[error("HTTP request failed")]
    Http(#[from] reqwest::Error),

    /// JSON serialization or deserialization failure.
    #[error("serialization error")]
    Serialization(#[from] serde_json::Error),

    /// URL parsing failure (instance URL, redirect URI, login URL,
    /// etc.).
    #[error("invalid URL")]
    Url(#[from] url::ParseError),
}

impl AuthError {
    /// The [`TokenTypeMismatch`](Self::TokenTypeMismatch) for a token
    /// response that carried `returned` as its `token_type`. The value is
    /// server text that `Display` prints, so it is cut to
    /// [`TOKEN_TYPE_CAP`] characters, an ellipsis included, before it is
    /// stored.
    pub(crate) fn token_type_mismatch(expected: &'static str, returned: Option<&str>) -> Self {
        Self::TokenTypeMismatch {
            expected,
            returned: returned.map(|token_type| {
                if token_type.chars().count() <= TOKEN_TYPE_CAP {
                    return token_type.to_owned();
                }
                let mut capped: String = token_type.chars().take(TOKEN_TYPE_CAP - 3).collect();
                capped.push_str("...");
                capped
            }),
        }
    }

    /// Whether a later attempt could clear this failure: a transport
    /// error other than a request that could not be built, or a 429 or
    /// 5xx from the token endpoint, whether its body was read or was
    /// over the cap. An OAuth error such as
    /// `invalid_grant`, a mismatched instance URL and every
    /// configuration error are permanent until something changes on the
    /// caller's side, so they are never transient.
    ///
    /// The caching flows use this to decide whether a still-valid cached
    /// token may stand in for a failed refresh.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Http(e) => !e.is_builder(),
            Self::UnexpectedResponse { status } | Self::ResponseTooLarge { status, .. } => {
                *status == 429 || (500..600).contains(status)
            }
            _ => false,
        }
    }

    /// A copy of this error for a caller that shares the outcome of a
    /// mint another caller performed.
    ///
    /// Every variant that owns only strings is copied exactly, so a
    /// waiter matching on [`AuthError::OAuth`] sees the same code. The
    /// transport and JSON sources cannot be cloned, so those two variants
    /// become [`AuthError::Other`] carrying the original `Display` text.
    pub(crate) fn clone_for_waiter(&self) -> Self {
        match self {
            Self::MissingField(field) => Self::MissingField(field),
            Self::InvalidArgument { name, reason } => Self::InvalidArgument {
                name,
                reason: reason.clone(),
            },
            Self::OAuth {
                error,
                error_description,
            } => Self::OAuth {
                error: error.clone(),
                error_description: error_description.clone(),
            },
            Self::StateMismatch => Self::StateMismatch,
            Self::FlowMismatch => Self::FlowMismatch,
            Self::InstanceUrlMismatch {
                configured,
                returned,
            } => Self::InstanceUrlMismatch {
                configured: configured.clone(),
                returned: returned.clone(),
            },
            Self::TokenTypeMismatch { expected, returned } => Self::TokenTypeMismatch {
                expected,
                returned: returned.clone(),
            },
            Self::UnexpectedResponse { status } => Self::UnexpectedResponse { status: *status },
            Self::ResponseTooLarge { status, limit } => Self::ResponseTooLarge {
                status: *status,
                limit: *limit,
            },
            Self::InsecureLoginUrl { url } => Self::InsecureLoginUrl { url: url.clone() },
            Self::Signing(msg) => Self::Signing(msg.clone()),
            Self::Randomness(msg) => Self::Randomness(msg.clone()),
            Self::Other(msg) => Self::Other(msg.clone()),
            Self::HttpClient(e) => Self::Other(format!("failed to construct HTTP client: {e}")),
            Self::Http(e) => Self::Other(format!("HTTP request failed: {e}")),
            Self::Serialization(e) => Self::Other(format!("serialization error: {e}")),
            Self::Url(e) => Self::Url(*e),
        }
    }
}

/// Longest `token_type` kept on an [`AuthError::TokenTypeMismatch`], in
/// characters. A real one is a word; a longer value is not a token type,
/// and the error is printed by loggers.
const TOKEN_TYPE_CAP: usize = 64;

/// `a "Bearer" token`, or `a token without a token_type` when the
/// endpoint sent none, for the mismatch variant's `Display`. The value is
/// server text, so it is printed with `Debug` quoting, which escapes
/// control characters.
fn issued_token(token_type: &Option<String>) -> String {
    match token_type {
        Some(token_type) => format!("a {token_type:?} token"),
        None => "a token without a token_type".to_owned(),
    }
}

/// ` (description)` for the OAuth variant's `Display`, or nothing when the
/// endpoint sent no description.
fn parenthesized(description: &Option<String>) -> String {
    description
        .as_deref()
        .map_or_else(String::new, |text| format!(" ({text})"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn oauth_error_shows_the_description_in_display_and_debug() {
        // SOURCE: https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_flow_errors.htm&type=5
        // (release 264): the JWT bearer example answers `invalid_grant`
        // with "Audience validation failed", and the page lists thirteen
        // causes under that one code which only the description tells
        // apart.
        let err = AuthError::OAuth {
            error: "invalid_grant".to_string(),
            error_description: Some("Audience validation failed".to_string()),
        };
        assert_eq!(
            err.to_string(),
            "OAuth error: invalid_grant (Audience validation failed)"
        );
        let debug = format!("{err:?}");
        assert!(debug.contains("Audience validation failed"), "{debug}");
        assert!(!debug.contains("[redacted]"), "{debug}");
    }

    #[test]
    fn oauth_error_without_a_description_prints_only_the_code() {
        let err = AuthError::OAuth {
            error: "invalid_client".to_string(),
            error_description: None,
        };
        assert_eq!(err.to_string(), "OAuth error: invalid_client");
        assert!(format!("{err:?}").contains("None"));
    }

    #[test]
    fn invalid_argument_names_the_argument_and_the_reason() {
        let err = AuthError::InvalidArgument {
            name: "login_url",
            reason: "must be the org's My Domain URL".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "invalid login_url: must be the org's My Domain URL"
        );
    }

    #[test]
    fn only_transport_failures_and_server_side_statuses_are_transient() {
        assert!(AuthError::UnexpectedResponse { status: 503 }.is_transient());
        assert!(AuthError::UnexpectedResponse { status: 429 }.is_transient());
        assert!(!AuthError::UnexpectedResponse { status: 404 }.is_transient());
        assert!(
            AuthError::ResponseTooLarge {
                status: 503,
                limit: 1
            }
            .is_transient()
        );
        assert!(
            AuthError::ResponseTooLarge {
                status: 429,
                limit: 1
            }
            .is_transient()
        );
        assert!(
            !AuthError::ResponseTooLarge {
                status: 200,
                limit: 1
            }
            .is_transient()
        );
        assert!(
            !AuthError::OAuth {
                error: "invalid_grant".into(),
                error_description: None,
            }
            .is_transient()
        );
        assert!(
            !AuthError::InstanceUrlMismatch {
                configured: "a".into(),
                returned: "b".into(),
            }
            .is_transient()
        );
        assert!(!AuthError::Other("token mint task panicked".into()).is_transient());
    }

    #[test]
    fn token_type_mismatch_names_what_the_endpoint_issued() {
        let bearer = AuthError::token_type_mismatch("DPoP", Some("Bearer"));
        assert_eq!(
            bearer.to_string(),
            "token endpoint issued a \"Bearer\" token where a DPoP-bound token was required"
        );
        let missing = AuthError::token_type_mismatch("DPoP", None);
        assert_eq!(
            missing.to_string(),
            "token endpoint issued a token without a token_type where a DPoP-bound token was required"
        );
        assert!(!bearer.is_transient());
        assert!(!missing.is_transient());
    }

    #[test]
    fn token_type_mismatch_escapes_control_characters_in_the_issued_type() {
        let err = AuthError::token_type_mismatch("DPoP", Some("Bear\ner\u{1b}[31m\"x"));
        assert_eq!(
            err.to_string(),
            "token endpoint issued a \"Bear\\ner\\u{1b}[31m\\\"x\" token where a DPoP-bound token was required"
        );
    }

    #[test]
    fn token_type_mismatch_caps_server_text_at_64_characters() {
        let at_the_cap = "é".repeat(64);
        assert!(matches!(
            AuthError::token_type_mismatch("DPoP", Some(&at_the_cap)),
            AuthError::TokenTypeMismatch { returned: Some(ref returned), .. } if *returned == at_the_cap
        ));
        let AuthError::TokenTypeMismatch {
            returned: Some(capped),
            ..
        } = AuthError::token_type_mismatch("DPoP", Some(&"é".repeat(65)))
        else {
            panic!("expected a mismatch carrying the type");
        };
        assert_eq!(capped.chars().count(), 64);
        assert_eq!(capped, format!("{}...", "é".repeat(61)));
    }

    #[test]
    fn token_type_mismatch_survives_the_waiter_clone() {
        assert!(matches!(
            AuthError::token_type_mismatch("DPoP", Some("Bearer")).clone_for_waiter(),
            AuthError::TokenTypeMismatch { expected: "DPoP", returned: Some(ref returned) }
                if returned == "Bearer"
        ));
        assert!(matches!(
            AuthError::token_type_mismatch("DPoP", None).clone_for_waiter(),
            AuthError::TokenTypeMismatch {
                expected: "DPoP",
                returned: None,
            }
        ));
    }

    #[test]
    fn waiter_clone_keeps_the_oauth_code_and_describes_unclonable_sources() {
        let oauth = AuthError::OAuth {
            error: "invalid_grant".into(),
            error_description: Some("expired access/refresh token".into()),
        };
        assert!(matches!(
            oauth.clone_for_waiter(),
            AuthError::OAuth { ref error, ref error_description }
                if error == "invalid_grant" && error_description.is_some()
        ));
        let json: AuthError = serde_json::from_str::<serde_json::Value>("not json")
            .unwrap_err()
            .into();
        let cloned = json.clone_for_waiter();
        assert!(
            matches!(cloned, AuthError::Other(ref msg) if msg.starts_with("serialization error: "))
        );
    }

    /// A `reqwest::Error` produced without any network: an invalid default
    /// header value is reported when the client is built.
    fn client_build_error() -> reqwest::Error {
        reqwest::Client::builder()
            .user_agent("line\nbreak")
            .build()
            .unwrap_err()
    }

    #[test]
    fn display_does_not_repeat_the_text_of_the_source() {
        use std::error::Error as _;
        let errors = [
            AuthError::HttpClient(client_build_error()),
            AuthError::Http(client_build_error()),
            AuthError::Serialization(serde_json::from_str::<serde_json::Value>("{").unwrap_err()),
            AuthError::Url(url::Url::parse("not a url").unwrap_err()),
        ];
        for err in errors {
            let source = err.source().expect("variant carries a source").to_string();
            let display = err.to_string();
            assert!(
                !display.contains(&source),
                "{display:?} repeats its source {source:?}"
            );
        }
    }
}
