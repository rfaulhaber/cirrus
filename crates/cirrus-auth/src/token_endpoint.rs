//! Shared OAuth token-exchange machinery used by every auth flow.
//!
//! Salesforce's `/services/oauth2/token` endpoint accepts several
//! `grant_type` values (JWT bearer, refresh token, authorization code,
//! device code, client credentials). The wire shape is the same for all of
//! them: an `application/x-www-form-urlencoded` POST body, and a JSON
//! response that's either a [`TokenResponse`] on 2xx or
//! `{error, error_description}` on 4xx/5xx. The flow-specific code in
//! [`crate::jwt`], [`crate::refresh`], etc. constructs the form body;
//! [`exchange`] handles the rest.

use crate::dpop::{DPOP_HEADER, DpopKey};
use crate::error::{AuthError, AuthResult};
use crate::transport::{CollectBodyError, collect_body};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::Deserialize;
use std::borrow::Cow;
use std::time::{Duration, Instant};

/// Margin subtracted from a cached token's lifetime when deciding whether
/// it is still usable. A token whose real expiry is within this window is
/// treated as already expired and re-minted proactively, so an in-flight
/// request never lands at Salesforce with a token that expired in transit.
/// This trades a slightly earlier refresh for eliminating a class of
/// avoidable 401 round-trips at every TTL boundary. The margin is not a
/// hard cut-off: when the proactive refresh fails transiently, the flows
/// keep using the cached token until its estimated expiry
/// (see [`crate::mint`]). A configured TTL shorter than twice this value
/// scales the margin down, see [`refresh_margin`].
pub(super) const EXPIRY_MARGIN: Duration = Duration::from_secs(60);

/// Ceiling on how long a token is cached locally, whatever `token_ttl`
/// says. `Instant` arithmetic has a platform-dependent range, and a TTL
/// such as `Duration::MAX` is a caller saying "never expire locally", so
/// it has to saturate here rather than fall through to "already expired"
/// and mint on every call.
const MAX_CACHE_TTL: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);

/// The refresh margin for a flow whose cache is bounded by `token_ttl`:
/// the full [`EXPIRY_MARGIN`], or half the TTL when that is shorter, so
/// a short TTL still caches for half its length instead of putting every
/// freshly minted token inside the margin. `Duration::ZERO` caches
/// nothing.
pub(super) fn refresh_margin(token_ttl: Duration) -> Duration {
    EXPIRY_MARGIN.min(token_ttl / 2)
}

/// Successful token-endpoint response.
///
/// Mirrors the documented Salesforce token response shape, which is the
/// standard OAuth 2.0 response (RFC 6749 §5.1: `access_token`, `token_type`,
/// `refresh_token`, `scope`) plus Salesforce-specific extensions
/// (`instance_url`, `id`, `issued_at`, `signature`).
///
/// Which fields come back depends on the flow. Per the Help page for each
/// (linked below), reading the documented response example and parameter
/// table together:
/// - `access_token`, `instance_url`, `id`, `token_type`, `scope` — in
///   every flow's documented response.
/// - `signature` / `issued_at` — in the web server, refresh token, client
///   credentials and token exchange responses, and absent from the JWT
///   bearer example and table even though that page says the response
///   "follows the same format as an authorization code flow". Code must
///   not require either field of a JWT bearer mint. `issued_at` is
///   milliseconds since epoch as a *string*, not a number.
/// - `refresh_token` — issued by the flows that support issuance (Web
///   Server, Token Exchange) when the connected app's scope set includes
///   `refresh_token`. A connected app with `isRefreshTokenRotationEnabled`
///   *also* returns one on every invocation of the refresh-token grant,
///   superseding the token that was just presented — which is why
///   [`crate::refresh`] reads this field back out. Never present on
///   Client Credentials or JWT Bearer, whose pages each say the flow
///   issues none.
///   (`isRefreshTokenRotationEnabled`: <https://developer.salesforce.com/docs/atlas.en-us.api_meta.meta/api_meta/meta_connectedapp.htm>)
/// - `id_token` — only when the requested `scope` includes `openid`
///   (OIDC); the web server and token exchange examples carry one.
/// - `expires_in` — token lifetime in seconds (RFC 6749 §5.1,
///   RECOMMENDED). No Salesforce page lists it; when present,
///   [`TokenResponse::cache_expiry`] caches for the shorter of it and the
///   configured TTL. Modeled as `Option<u64>` + `default` so its absence
///   never breaks parsing.
/// - `sfdc_site_url` / `sfdc_site_id` — only when the authenticated user
///   is a member of an Experience Cloud site; the Web Server, Refresh
///   Token and JWT Bearer pages list both.
/// - `token_format` — `"jwt"` on the refresh token page when the app
///   issues JWT-based access tokens. Not modeled: the access token is
///   opaque to this crate in either format.
///
/// (Web server: <https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_web_server_flow.htm&type=5>;
/// refresh token: <https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_refresh_token_flow.htm&type=5>;
/// client credentials: <https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_client_credentials_flow.htm&type=5>;
/// JWT bearer: <https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_jwt_flow.htm&type=5>;
/// token exchange: <https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_token_exchange_configure.htm&type=5>)
#[derive(Deserialize)]
pub(super) struct TokenResponse {
    pub(super) access_token: String,
    pub(super) instance_url: String,
    /// Token lifetime in seconds, when the endpoint advertises one
    /// (RFC 6749 §5.1). Combined with the configured cache TTL by
    /// [`TokenResponse::cache_expiry`], which takes the shorter of the
    /// two.
    #[serde(default)]
    pub(super) expires_in: Option<u64>,
    #[serde(default)]
    pub(super) refresh_token: Option<String>,
    #[serde(default)]
    pub(super) id_token: Option<String>,
    #[serde(default)]
    pub(super) scope: Option<String>,
    #[serde(default)]
    pub(super) issued_at: Option<String>,
    /// Salesforce *user-identity URL*, e.g.
    /// `https://login.salesforce.com/id/00DRO0000004sJ7/005RO0000005V0E`.
    /// Distinct from `id_token` (which is OIDC). Useful for callers that
    /// want to know which user they authenticated as.
    #[serde(default)]
    pub(super) id: Option<String>,
    /// Base64-encoded HMAC-SHA256 of the concatenated `id` and
    /// `issued_at` values, signed with the connected app's consumer
    /// secret. Salesforce scopes it to one purpose: verifying that the
    /// identity URL in `id` was not modified in transit. `access_token`
    /// and `instance_url` are not inputs to the HMAC, so a valid
    /// signature says nothing about them. Absent from the documented JWT
    /// bearer response; see the type-level note.
    #[serde(default)]
    pub(super) signature: Option<String>,
    /// Experience Cloud site URL, for a user who is a member of a site.
    #[serde(default)]
    pub(super) sfdc_site_url: Option<String>,
    /// Experience Cloud site ID, for the same case.
    #[serde(default)]
    pub(super) sfdc_site_id: Option<String>,
    /// `"Bearer"`, or `"DPoP"` for a token bound to the key that signed
    /// the request's proof. [`require_dpop_token_type`] checks it when the
    /// request carried a proof. Parsed defensively so an absent or
    /// unfamiliar value never breaks the deserializer.
    #[serde(default)]
    pub(super) token_type: Option<String>,
}

impl TokenResponse {
    /// Computes the cache-expiry [`Instant`] for this freshly-issued token.
    ///
    /// The effective lifetime is the *shorter* of the server-advertised
    /// `expires_in` (RFC 6749 §5.1) and the caller's configured
    /// `fallback_ttl`. The asymmetry is deliberate: caching for less time
    /// than the token is actually valid costs one extra mint, while
    /// caching for longer ships requests with a dead token. Shared by
    /// every caching flow so they stay consistent.
    pub(super) fn cache_expiry(&self, fallback_ttl: Duration) -> Instant {
        let ttl = match self.expires_in {
            Some(secs) => Duration::from_secs(secs).min(fallback_ttl),
            None => fallback_ttl,
        };
        expiry_after(ttl)
    }
}

/// The instant `ttl` from now, bounded by [`MAX_CACHE_TTL`].
///
/// `Instant + Duration` panics on overflow. The ceiling keeps every
/// mainstream platform's clock in range; should one fall short, the
/// expiry becomes "already expired", which re-mints rather than aborting
/// the caller's task.
pub(super) fn expiry_after(ttl: Duration) -> Instant {
    let ttl = ttl.min(MAX_CACHE_TTL);
    Instant::now().checked_add(ttl).unwrap_or_else(Instant::now)
}

/// Connect-phase timeout of the token-endpoint client a flow builder
/// creates when it is not given one. Override per flow with the builder's
/// `connect_timeout`.
pub const DEFAULT_TOKEN_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for each token request that same client sends, from dispatch
/// until the whole response has arrived. Override per flow with the
/// builder's `request_timeout`.
///
/// Token responses are a few hundred bytes, so a bound this generous only
/// ever fires on a stalled peer. Without one, a connection the peer
/// accepts and never answers parks the mint, and every caller queued
/// behind it, indefinitely.
pub const DEFAULT_TOKEN_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// A `reqwest::ClientBuilder` carrying the settings the flow builders
/// apply to the token-endpoint client they create: the two default
/// timeouts, a redirect policy that follows nothing, and no proxy.
///
/// Redirects are not followed because a token request carries a live
/// credential: a `refresh_token`, the JWT `assertion`, the RFC 8693
/// `subject_token` or the PKCE `code_verifier` in the form body, and the
/// consumer secret in a Basic `Authorization` header on the flows that
/// have one. reqwest replays the body on a 307/308, so a redirect from
/// the token endpoint would re-POST those credentials to whatever host
/// the `Location` header names.
///
/// No proxy is used, so `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and the
/// operating system's proxy settings are ignored, where a stock
/// `reqwest::Client` obeys them. The login-URL rule exempts loopback
/// hosts from https on the grounds that the hop stays on the machine,
/// and an ambient proxy would carry the form body, credentials included,
/// off it in the clear. Call `.proxy(..)` on the returned builder for a
/// deployment that needs one; an `https` login URL is then tunneled
/// through it, while a plaintext loopback login URL stays accepted and
/// reaches that proxy in the clear, since the login-URL rule knows
/// nothing of the client: keep such a proxy's `NoProxy` rules covering
/// loopback, or use `https`.
///
/// With the `bundled-roots` feature the builder already carries Mozilla's
/// root set alongside the platform's, through
/// [`crate::transport::merge_bundled_roots`].
///
/// Start from this builder when the token client needs a setting the
/// flow builders do not expose, such as a private root CA, a proxy or a
/// connection pool shared with other clients, so that adding it does not
/// silently drop the no-redirect rule, the no-proxy default or the
/// timeouts:
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use cirrus_auth::{JwtAuth, reqwest, token_client_builder};
///
/// let ca = reqwest::Certificate::from_pem(&fs_err::read("corp-root.pem")?)?;
/// let http = token_client_builder().tls_certs_merge([ca]).build()?;
/// let auth = JwtAuth::builder()
///     .consumer_key("3MVG9...")
///     .username("integration-user@example.com")
///     .instance_url("https://my-org.my.salesforce.com")
///     .private_key_pem_file("./private.pem")?
///     .http_client(http)
///     .build()?;
/// # let _ = auth;
/// # Ok(())
/// # }
/// ```
pub fn token_client_builder() -> reqwest::ClientBuilder {
    hardened_client_builder(
        Some(DEFAULT_TOKEN_CONNECT_TIMEOUT),
        Some(DEFAULT_TOKEN_REQUEST_TIMEOUT),
    )
}

/// The no-redirect policy, no proxy, plus whichever timeouts are given;
/// `None` leaves that bound off.
fn hardened_client_builder(
    connect_timeout: Option<Duration>,
    request_timeout: Option<Duration>,
) -> reqwest::ClientBuilder {
    let mut builder = crate::transport::merge_bundled_roots(reqwest::Client::builder())
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some(timeout) = connect_timeout {
        builder = builder.connect_timeout(timeout);
    }
    if let Some(timeout) = request_timeout {
        builder = builder.timeout(timeout);
    }
    builder
}

/// Finishes a client builder, reporting a failure as
/// [`AuthError::HttpClient`]: no request was made, so it must not read
/// as one that failed.
fn finish_client(builder: reqwest::ClientBuilder) -> AuthResult<reqwest::Client> {
    builder.build().map_err(AuthError::HttpClient)
}

/// The transport settings a flow builder collects for its token-endpoint
/// client: a caller-supplied client, or the timeouts to apply to the one
/// the builder constructs.
///
/// Each timeout is `None` until its setter is called; `Some(None)` is an
/// explicit request for no bound.
#[derive(Default)]
pub(super) struct HttpClientConfig {
    pub(super) client: Option<reqwest::Client>,
    pub(super) connect_timeout: Option<Option<Duration>>,
    pub(super) request_timeout: Option<Option<Duration>>,
}

impl HttpClientConfig {
    /// The client the flow will use. A supplied client wins outright,
    /// timeouts and redirect policy included.
    pub(super) fn into_client(self) -> AuthResult<reqwest::Client> {
        match self.client {
            Some(client) => Ok(client),
            None => finish_client(hardened_client_builder(
                self.connect_timeout
                    .unwrap_or(Some(DEFAULT_TOKEN_CONNECT_TIMEOUT)),
                self.request_timeout
                    .unwrap_or(Some(DEFAULT_TOKEN_REQUEST_TIMEOUT)),
            )),
        }
    }
}

/// Normalizes a configured or server-returned Salesforce URL: surrounding
/// whitespace and *all* trailing slashes are removed.
///
/// Every builder, [`crate::StaticTokenAuth`], and [`check_instance_url`]
/// run values through this one function, so a URL that differs only in
/// trailing separators compares equal and `{url}/services/...`
/// concatenation never doubles one.
pub(super) fn normalize_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

/// Rejects a login URL that would carry OAuth credentials in cleartext.
///
/// Salesforce serves every OAuth endpoint over HTTPS, and this crate puts
/// the credential in the request body, so a plain-HTTP host leaks it to
/// anyone on-path before any redirect to HTTPS could take effect. Loopback
/// hosts (`localhost`, `127.0.0.0/8`, `::1`) are exempt so local mock
/// servers and test harnesses can run without TLS; the client the flow
/// builders create uses no proxy, so that hop does stay on the machine.
/// A caller-supplied client that routes through a proxy carries the form
/// body to the proxy, and is its owner's responsibility.
///
/// Expects an already-[`normalize_url`]d value.
pub(super) fn require_secure_login_url(url: &str) -> AuthResult<()> {
    let parsed = url::Url::parse(url)?;
    if crate::transport::is_secure_transport(&parsed) {
        Ok(())
    } else {
        Err(AuthError::InsecureLoginUrl {
            url: url.to_string(),
        })
    }
}

// Redact every secret-bearing field. The `id`, `issued_at`, `scope`,
// `token_type`, and `instance_url` fields are non-sensitive — emit them
// verbatim so debug output stays useful.
impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[redacted]")
            .field("instance_url", &self.instance_url)
            .field("expires_in", &self.expires_in)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[redacted]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[redacted]"))
            .field("scope", &self.scope)
            .field("issued_at", &self.issued_at)
            .field("id", &self.id)
            .field("signature", &self.signature.as_ref().map(|_| "[redacted]"))
            .field("sfdc_site_url", &self.sfdc_site_url)
            .field("sfdc_site_id", &self.sfdc_site_id)
            .field("token_type", &self.token_type)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct OAuthErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

/// Longest `error_description` kept on an [`AuthError::OAuth`], in
/// characters. Salesforce's descriptions are one sentence; anything much
/// longer is an intermediary's page that happened to parse as the error
/// shape, and the error is printed by loggers.
const OAUTH_ERROR_DESCRIPTION_CAP: usize = 256;

/// Form parameters whose values are not credentials and may stay readable
/// when a description echoes them. Every other value the request carried
/// (`client_id` included, since the crate treats the consumer key as a
/// credential identifier everywhere else) is scrubbed.
const PUBLIC_FORM_PARAMETERS: [&str; 6] = [
    "grant_type",
    "scope",
    "redirect_uri",
    "subject_token_type",
    "token_handler",
    "client_assertion_type",
];

const REDACTED: &str = "[redacted]";

/// The [`AuthError::OAuth`] for a parsed error body: the description is
/// scrubbed of the request's own form values, of the credentials a Basic
/// header carried in place of form values, each half and the header's
/// Base64 value alike, and of the DPoP `proof` the request carried, then
/// capped before it is stored, so no later `Display` or `Debug` can leak
/// what the request sent.
fn oauth_error(
    response: OAuthErrorResponse,
    form: &[(&str, &str)],
    client_auth: ClientAuth<'_>,
    proof: Option<&str>,
) -> AuthError {
    let encoded_pair;
    let header_values = match client_auth {
        ClientAuth::Form => Vec::new(),
        ClientAuth::Basic {
            client_id,
            client_secret,
        } => {
            // The value reqwest's `basic_auth` puts on the wire: standard
            // Base64, padded.
            encoded_pair = BASE64_STANDARD.encode(format!("{client_id}:{client_secret}"));
            vec![
                ("client_id", client_id),
                ("client_secret", client_secret),
                ("authorization", encoded_pair.as_str()),
            ]
        }
    };
    AuthError::OAuth {
        error: response.error,
        error_description: response.error_description.map(|description| {
            scrub_description(
                description,
                form.iter()
                    .copied()
                    .chain(header_values)
                    .chain(proof.map(|proof| (DPOP_HEADER, proof))),
            )
        }),
    }
}

/// Replaces every non-public value the request sent with [`REDACTED`]
/// wherever `description` quotes it, then cuts the text to
/// [`OAUTH_ERROR_DESCRIPTION_CAP`] characters. A value is matched both
/// as written and in the `application/x-www-form-urlencoded` spelling
/// the form body carried it in, since a server may echo either. Longer
/// values are replaced first, so a value containing another is redacted
/// whole rather than split around the shorter one's redaction, and
/// scrubbing runs before the cut so a value straddling it cannot survive
/// in part.
fn scrub_description<'a>(
    description: String,
    sent: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> String {
    let mut spellings: Vec<Cow<'a, str>> = Vec::new();
    for (name, value) in sent {
        if value.is_empty() || PUBLIC_FORM_PARAMETERS.contains(&name) {
            continue;
        }
        let encoded: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
        if encoded != value {
            spellings.push(Cow::Owned(encoded));
        }
        spellings.push(Cow::Borrowed(value));
    }
    spellings.sort_by_key(|spelling| std::cmp::Reverse(spelling.len()));
    let mut text = description;
    for spelling in &spellings {
        if text.contains(spelling.as_ref()) {
            text = text.replace(spelling.as_ref(), REDACTED);
        }
    }
    if let Some((cut, _)) = text.char_indices().nth(OAUTH_ERROR_DESCRIPTION_CAP) {
        text.truncate(cut);
        text.push_str("...");
    }
    text
}

/// Whether a grant may be presented again after an attempt whose outcome
/// is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GrantReplay {
    /// Presenting the grant again has no side effect: a JWT bearer
    /// assertion stays valid for its whole window and Salesforce does not
    /// bind it to one use, and client credentials are not consumed. A 429,
    /// a 5xx and an ambiguous transport failure all retry.
    Safe,
    /// Presenting the grant again could consume or revoke something: an
    /// authorization code is single-use, a refresh token may have been
    /// rotated away by the attempt whose answer was lost, and a token
    /// exchange may issue tokens on every call. Only a failure where the
    /// request never left the client retries.
    Never,
}

/// How the client proves its identity to the token endpoint.
#[derive(Clone, Copy)]
pub(super) enum ClientAuth<'a> {
    /// The form body already carries whatever identifies the client: a
    /// `client_id` alone for a public client, a `client_assertion`, or
    /// nothing at all for a bearer assertion the connected app is named
    /// in.
    Form,
    /// HTTP Basic (RFC 6749 §2.3.1): `Authorization: Basic` carrying the
    /// Base64 of `client_id:client_secret`, with neither parameter in the
    /// form. Salesforce documents the scheme for the client credentials,
    /// refresh token and web server flows, and ignores the header when
    /// the body carries the pair as well, so a flow that uses it leaves
    /// both out of the form.
    ///
    /// The pair is encoded as Salesforce documents it, unescaped; RFC
    /// 6749 Appendix B form-encodes each half first, which only differs
    /// for characters a consumer key or secret never contains.
    Basic {
        client_id: &'a str,
        client_secret: &'a str,
    },
}

impl std::fmt::Debug for ClientAuth<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Both halves are credentials: the crate prints neither the
        // consumer key nor the secret anywhere.
        match self {
            Self::Form => f.write_str("Form"),
            Self::Basic { .. } => f
                .debug_struct("Basic")
                .field("client_id", &REDACTED)
                .field("client_secret", &REDACTED)
                .finish(),
        }
    }
}

/// Largest token-endpoint response body the SDK buffers. A token response
/// is a few kilobytes of JSON, so a body that does not fit came from an
/// intermediary rather than Salesforce.
pub(crate) const TOKEN_RESPONSE_BODY_CAP: usize = 64 * 1024;

/// The `token_type` of a DPoP-bound access token.
const DPOP_TOKEN_TYPE: &str = "DPoP";

/// Refuses a response whose token is not DPoP-bound when the request that
/// earned it carried a proof from `dpop`: its `token_type` must be `DPoP`,
/// ignoring ASCII case. Without a key any `token_type` is accepted.
///
/// [`exchange`] does not run this. A 2xx means the endpoint has already
/// acted on the grant, so a caller runs the check only after it has
/// adopted whatever that response made authoritative, such as a rotated
/// refresh token, which an early return would throw away along with the
/// only valid copy.
pub(crate) fn require_dpop_token_type(
    response: &TokenResponse,
    dpop: Option<&DpopKey>,
) -> AuthResult<()> {
    if dpop.is_none() {
        return Ok(());
    }
    match response.token_type.as_deref() {
        Some(token_type) if token_type.eq_ignore_ascii_case(DPOP_TOKEN_TYPE) => Ok(()),
        returned => Err(AuthError::token_type_mismatch(DPOP_TOKEN_TYPE, returned)),
    }
}

/// Whether a token-endpoint error is the DPoP nonce challenge (RFC 9449
/// §8): a 400 whose OAuth `error` is `use_dpop_nonce`.
pub(crate) fn is_use_dpop_nonce(status: u16, error: &str) -> bool {
    status == 400 && error == "use_dpop_nonce"
}

/// The nonce to re-send a challenged request with: the one the response
/// `issued`, when that response is the `use_dpop_nonce` challenge and
/// none has been answered yet (`answered`). `error` parses the response's
/// body as an OAuth error and runs only when there is a nonce to retry
/// with, since each caller reads its error body in its own shape.
///
/// A challenge that issued no nonce leaves nothing new to retry with, and
/// a second one means the server is not satisfied by the nonce it handed
/// over.
fn challenge_retry_nonce(
    issued: Option<String>,
    answered: bool,
    status: u16,
    error: impl FnOnce() -> Option<OAuthErrorResponse>,
) -> Option<String> {
    if answered {
        return None;
    }
    let nonce = issued?;
    error()
        .is_some_and(|err| is_use_dpop_nonce(status, &err.error))
        .then_some(nonce)
}

/// Attaches the DPoP proof for one attempt at a request to a token or
/// revoke endpoint and returns it with the request; `request` comes back
/// untouched when `dpop`, the key and the URL the proof is bound to, is
/// `None`. The proof is returned so the caller can scrub it from the
/// error text it builds from a failed attempt.
///
/// `challenge_nonce` is the nonce [`challenge_retry_nonce`] returned: the
/// proof then carries exactly it. Reading the key's slot instead would
/// let another clone of the key empty or replace the nonce between the
/// challenge and the re-send, so the re-send would be refused for a nonce
/// the server had just issued. Without one the proof carries whatever the
/// key holds.
///
/// The proof has no `ath` claim: neither endpoint is handed an access
/// token as a presented credential.
fn attach_proof(
    request: reqwest::RequestBuilder,
    dpop: Option<(&DpopKey, &reqwest::Url)>,
    challenge_nonce: Option<&str>,
) -> AuthResult<(reqwest::RequestBuilder, Option<String>)> {
    let Some((key, url)) = dpop else {
        return Ok((request, None));
    };
    let proof = match challenge_nonce {
        Some(nonce) => key.proof_with_nonce(&reqwest::Method::POST, url, None, Some(nonce))?,
        None => key.proof(&reqwest::Method::POST, url, None)?,
    };
    Ok((request.header(DPOP_HEADER, &proof), Some(proof)))
}

/// Retries after the first token request, and the pause before each.
///
/// A mint therefore takes at most three request timeouts plus 750 ms. The
/// budget is deliberately small: the consumers' own retry policies do not
/// cover the mint, which runs before their request loop starts, and a
/// token endpoint that is down for longer than this should fail the call
/// rather than hold every request on the session.
const TOKEN_REQUEST_BACKOFF: [Duration; 2] =
    [Duration::from_millis(250), Duration::from_millis(500)];

/// Whether a failed send or a body that died mid-stream may be retried.
///
/// A request that could not be built fails the same way every time. A
/// connect-phase failure means nothing reached the server, so it retries
/// for every grant. Anything else is ambiguous and retries only for a
/// grant that is safe to replay.
fn transport_failure_is_retryable(error: &reqwest::Error, replay: GrantReplay) -> bool {
    if error.is_builder() {
        return false;
    }
    if error.is_connect() {
        return true;
    }
    replay == GrantReplay::Safe
}

/// Whether a token-endpoint status is worth another request: the
/// endpoint was throttling or failing rather than rejecting the grant.
fn status_is_retryable(status: u16) -> bool {
    status == 429 || (500..600).contains(&status)
}

/// POSTs a token-exchange form body to `{login_url}/services/oauth2/token`
/// and parses the response.
///
/// The caller assembles the form body with the flow-specific fields
/// (`grant_type`, `assertion`, `refresh_token`, etc.), says how the client
/// authenticates (see [`ClientAuth`]) and whether the grant is safe to
/// replay. A connect failure is retried for every grant;
/// a 429, a 5xx and an ambiguous transport failure are retried only for a
/// [`GrantReplay::Safe`] grant, up to [`TOKEN_REQUEST_BACKOFF`]'s budget.
/// On a terminal non-2xx, the body is parsed as the OAuth error shape if
/// possible, with its description scrubbed of the form's own values (see
/// [`scrub_description`]); otherwise only the status is surfaced as
/// [`AuthError::UnexpectedResponse`]. Such a body is neither carried nor
/// logged, since non-standard error pages can echo credentials. A body
/// over [`TOKEN_RESPONSE_BODY_CAP`] decoded bytes is refused as
/// [`AuthError::ResponseTooLarge`]; on a 429 or 5xx a replay-safe grant
/// retries it first, exactly as it would the status alone.
///
/// With a `dpop` key every attempt carries a freshly signed proof for the
/// token endpoint, and the `DPoP-Nonce` of every response is recorded on
/// the key before its body is read. A `400 use_dpop_nonce` answer that
/// carries a nonce is re-sent once with it, for every grant and outside
/// both `replay` and [`TOKEN_REQUEST_BACKOFF`]: the challenge consumes
/// nothing, so the retry is neither a replay nor a transport retry, and
/// the transport budget is as large after it as before. The re-send is
/// signed with the nonce the challenge carried, whatever the key holds by
/// then. A second challenge, or one without a nonce, surfaces as
/// [`AuthError::OAuth`].
/// Every 2xx is returned as it came, `token_type` included: the caller
/// adopts what the response made authoritative and then runs
/// [`require_dpop_token_type`]. Without a key no proof is sent.
pub(super) async fn exchange(
    http: &reqwest::Client,
    login_url: &str,
    body: &[(&str, &str)],
    client_auth: ClientAuth<'_>,
    replay: GrantReplay,
    dpop: Option<&DpopKey>,
) -> AuthResult<TokenResponse> {
    let url = format!("{login_url}/services/oauth2/token");
    // The proofs' `htu`; a flow without a key never parses it.
    let proof_url = dpop.map(|_| reqwest::Url::parse(&url)).transpose()?;
    let mut attempt = 0usize;
    let mut nonce_retried = false;
    let mut challenge_nonce = None;
    let (status, content_type, bytes, sent_proof) = loop {
        // `None` once the budget is spent: the attempt below is the last.
        let backoff = TOKEN_REQUEST_BACKOFF.get(attempt).copied();
        let request = http.post(&url).form(body);
        let request = match client_auth {
            ClientAuth::Form => request,
            ClientAuth::Basic {
                client_id,
                client_secret,
            } => request.basic_auth(client_id, Some(client_secret)),
        };
        // A proof is single-use, so each attempt signs its own.
        let (request, sent_proof) = attach_proof(
            request,
            dpop.zip(proof_url.as_ref()),
            challenge_nonce.take().as_deref(),
        )?;
        let response = match (request.send().await, backoff) {
            (Ok(response), _) => response,
            (Err(e), Some(delay)) if transport_failure_is_retryable(&e, replay) => {
                tracing::warn!(
                    target: "cirrus_auth::token_endpoint",
                    attempt = attempt + 1,
                    error = %e,
                    "token request failed in transport; retrying",
                );
                tokio::time::sleep(delay).await;
                attempt += 1;
                continue;
            }
            (Err(e), _) => return Err(e.into()),
        };
        let issued = dpop.and_then(|key| key.observe_nonce_from(response.headers()));
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = match (
            collect_body(response, TOKEN_RESPONSE_BODY_CAP).await,
            backoff,
        ) {
            (Ok(bytes), _) => bytes,
            // An oversized body on a throttling or failing status is
            // retried like the status alone: the page came from an
            // intermediary that may answer differently next time, and
            // nothing past the cap was read. On any other status the
            // size is the verdict.
            (Err(CollectBodyError::TooLarge { .. }), Some(delay))
                if replay == GrantReplay::Safe && status_is_retryable(status) =>
            {
                tracing::warn!(
                    target: "cirrus_auth::token_endpoint",
                    attempt = attempt + 1,
                    status,
                    "token endpoint answered a retryable status with an oversized body; retrying",
                );
                tokio::time::sleep(delay).await;
                attempt += 1;
                continue;
            }
            (Err(CollectBodyError::TooLarge { limit }), _) => {
                return Err(AuthError::ResponseTooLarge { status, limit });
            }
            // A body that dies mid-stream is as ambiguous as a lost
            // response: the server may already have acted on the grant.
            (Err(CollectBodyError::Transport(e)), Some(delay)) if replay == GrantReplay::Safe => {
                tracing::warn!(
                    target: "cirrus_auth::token_endpoint",
                    attempt = attempt + 1,
                    error = %e,
                    "token response body failed mid-stream; retrying",
                );
                tokio::time::sleep(delay).await;
                attempt += 1;
                continue;
            }
            (Err(CollectBodyError::Transport(e)), _) => return Err(e.into()),
        };
        if let Some(delay) = backoff
            && replay == GrantReplay::Safe
            && status_is_retryable(status)
        {
            tracing::warn!(
                target: "cirrus_auth::token_endpoint",
                attempt = attempt + 1,
                status,
                "token endpoint answered a retryable status; retrying",
            );
            tokio::time::sleep(delay).await;
            attempt += 1;
            continue;
        }
        // Wire-shape provenance: the challenge does not consume the grant.
        // In the 2026-12-17 live probe
        // (`results-required-2026-12-17T22-32-15-051Z.json`) a challenged
        // authorization code and a challenged rotating refresh token both
        // redeemed on the retry, which is why it applies to the one-shot
        // grants too. Token exchange was not exercised; it is assumed to
        // behave the same. Without a nonce in the answer there is nothing
        // new to retry with.
        if let Some(nonce) = challenge_retry_nonce(issued, nonce_retried, status, || {
            serde_json::from_slice(&bytes).ok()
        }) {
            tracing::debug!(
                target: "cirrus_auth::token_endpoint",
                "token endpoint challenged for a DPoP nonce; retrying with it",
            );
            nonce_retried = true;
            challenge_nonce = Some(nonce);
            continue;
        }
        break (status, content_type, bytes, sent_proof);
    };

    if !(200..300).contains(&status) {
        if let Ok(oauth_err) = serde_json::from_slice::<OAuthErrorResponse>(&bytes) {
            return Err(oauth_error(
                oauth_err,
                body,
                client_auth,
                sent_proof.as_deref(),
            ));
        }
        // A body outside the OAuth error shape came from an intermediary
        // (an HTML error page, a proxy), and those tend to echo the form
        // that provoked them, credentials included. The body is therefore
        // neither carried on the error nor logged at any level, since a
        // global TRACE filter would receive it. Status, content type and
        // length are enough to tell such a page from a Salesforce answer.
        tracing::trace!(
            target: "cirrus_auth::token_endpoint",
            status,
            content_type = content_type.as_deref().unwrap_or("<none>"),
            body_len = bytes.len(),
            "token endpoint returned a non-2xx body that did not parse as an OAuth error",
        );
        return Err(AuthError::UnexpectedResponse { status });
    }

    serde_json::from_slice::<TokenResponse>(&bytes).map_err(AuthError::Serialization)
}

/// Validates that a token response's `instance_url` matches the value the
/// caller configured. A mismatch usually signals a misconfigured Connected
/// App (wrong org), which is more actionable when surfaced at auth time
/// than as a downstream API error.
///
/// Both sides go through [`normalize_url`] and the comparison ignores
/// ASCII case, so the mixed-case My Domain spelling Salesforce's own docs
/// use and a stray trailing slash both still match. `expected` is the
/// already-normalized builder value.
pub(super) fn check_instance_url(expected: &str, response: &TokenResponse) -> AuthResult<()> {
    let returned = normalize_url(&response.instance_url);
    if !returned.eq_ignore_ascii_case(expected) {
        return Err(AuthError::InstanceUrlMismatch {
            configured: expected.to_string(),
            returned,
        });
    }
    Ok(())
}

/// Revokes an access or refresh token at `{login_url}/services/oauth2/revoke`.
///
/// Salesforce invalidates an access token outright and, given a refresh
/// token, revokes it together with every access token issued through it,
/// which is what a sign-out needs. `login_url` is the host that issued
/// the token, normally the org's My Domain login URL; it must be `https`
/// (loopback excepted) like every login URL in this crate, and the token
/// travels in the form body.
///
/// A 200 is success. Salesforce answers every failure with a 400 and an
/// OAuth error body whose code is `unsupported_token_type` or
/// `invalid_token`, surfaced as [`AuthError::OAuth`] whether the body is
/// JSON or form-encoded; a body in neither shape is
/// [`AuthError::UnexpectedResponse`]. The request is sent once:
/// repeating a revocation whose answer was lost is harmless, but a repeat
/// of one that landed answers `invalid_token`, so the caller decides
/// whether to retry.
///
/// The flows that hold a client offer this as
/// [`RefreshTokenAuth::revoke`](crate::RefreshTokenAuth::revoke), which
/// knows the live refresh token, [`WebServerFlow::revoke`](crate::WebServerFlow::revoke)
/// and [`TokenExchangeFlow::revoke`](crate::TokenExchangeFlow::revoke).
/// Use this function with [`token_client_builder`] for a token held
/// outside them. A token bound to a DPoP key is revoked with
/// [`revoke_bound_token`].
///
/// (<https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_revoke_token.htm&type=5>)
pub async fn revoke_token(http: &reqwest::Client, login_url: &str, token: &str) -> AuthResult<()> {
    revoke_at(http, login_url, token, None).await
}

/// Revokes an access or refresh token that a "Require DPoP" app bound to
/// `key`, at `{base_url}/services/oauth2/revoke`.
///
/// The request carries a DPoP proof signed by `key`; presented without
/// one, a bound access token is refused as `invalid_token`. `base_url`
/// should be the org's My Domain or instance URL. In testing,
/// `login.salesforce.com` answered a revoke that carried no proof with a
/// redirect to the org's pod instead of revoking, which would surface
/// here as [`AuthError::UnexpectedResponse`] with status 302 because the
/// client follows no redirects; a proof sent to the login host was not
/// tried. It must be `https` (loopback excepted).
///
/// A 200 is success, and a failure surfaces as it does for
/// [`revoke_token`]; an error body is read whether Salesforce sends it as
/// JSON or form-encoded. When Salesforce answers with a `use_dpop_nonce`
/// challenge that carries a nonce, the request is sent once more with it,
/// and the nonce is recorded on `key` for the requests after it. Nothing
/// else is retried, so the request is otherwise sent once.
pub async fn revoke_bound_token(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    key: &DpopKey,
) -> AuthResult<()> {
    revoke_at(http, base_url, token, Some(key)).await
}

/// The shared revoke request: a bare form POST without a key, or one
/// carrying a proof for `dpop` with its nonce challenge answered.
///
/// A challenged revoke does not take effect, so the one re-send after
/// `use_dpop_nonce` is not a replay. It needs a nonce in the answer: a
/// challenge without one leaves nothing new to retry with.
//
// Wire-shape provenance: observed, not documented. In the 2026-12-17 live
// probe (`results-required-2026-12-17T22-32-15-051Z.json`,
// `revoke.my-domain.proof.0` and `revoke.my-domain.proof-nonce.0`) a
// revoke at the My Domain with a proof and no nonce was answered `400
// use_dpop_nonce` with a `DPoP-Nonce` header and left the token alive,
// and the same request with the nonce was a bodiless 200.
pub(crate) async fn revoke_at(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    dpop: Option<&DpopKey>,
) -> AuthResult<()> {
    let base_url = normalize_url(base_url);
    require_secure_login_url(&base_url)?;
    let url = format!("{base_url}/services/oauth2/revoke");
    // The proofs' `htu`; a revoke without a key never parses it.
    let proof_url = dpop.map(|_| reqwest::Url::parse(&url)).transpose()?;
    let form = [("token", token)];
    let mut nonce_retried = false;
    let mut challenge_nonce = None;
    let (status, bytes, sent_proof) = loop {
        let request = http.post(&url).form(&form);
        let (request, sent_proof) = attach_proof(
            request,
            dpop.zip(proof_url.as_ref()),
            challenge_nonce.take().as_deref(),
        )?;
        let response = request.send().await?;
        let issued = dpop.and_then(|key| key.observe_nonce_from(response.headers()));
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(());
        }
        let bytes = match collect_body(response, TOKEN_RESPONSE_BODY_CAP).await {
            Ok(bytes) => bytes,
            Err(CollectBodyError::TooLarge { limit }) => {
                return Err(AuthError::ResponseTooLarge { status, limit });
            }
            Err(CollectBodyError::Transport(e)) => return Err(e.into()),
        };
        if let Some(nonce) =
            challenge_retry_nonce(issued, nonce_retried, status, || revoke_error(&bytes))
        {
            tracing::debug!(
                target: "cirrus_auth::token_endpoint",
                "revoke endpoint challenged for a DPoP nonce; retrying with it",
            );
            nonce_retried = true;
            challenge_nonce = Some(nonce);
            continue;
        }
        break (status, bytes, sent_proof);
    };
    if let Some(oauth_err) = revoke_error(&bytes) {
        return Err(oauth_error(
            oauth_err,
            &form,
            ClientAuth::Form,
            sent_proof.as_deref(),
        ));
    }
    // Same rule as `exchange`: a body outside the OAuth error shape is an
    // intermediary's page and may echo the token it was sent.
    tracing::trace!(
        target: "cirrus_auth::token_endpoint",
        status,
        body_len = bytes.len(),
        "revoke endpoint returned a non-2xx body that did not parse as an OAuth error",
    );
    Err(AuthError::UnexpectedResponse { status })
}

/// The OAuth error a non-2xx revoke body carries: the JSON shape Salesforce
/// documents, or the form-encoded `error` and `error_description` pairs a
/// My Domain sends in practice (observed in the probe results cited on
/// [`revoke_at`]).
fn revoke_error(body: &[u8]) -> Option<OAuthErrorResponse> {
    if let Ok(parsed) = serde_json::from_slice(body) {
        return Some(parsed);
    }
    let mut error = None;
    let mut error_description = None;
    for (name, value) in url::form_urlencoded::parse(body) {
        match name.as_ref() {
            "error" if error.is_none() => error = Some(value.into_owned()),
            "error_description" if error_description.is_none() => {
                error_description = Some(value.into_owned());
            }
            _ => {}
        }
    }
    Some(OAuthErrorResponse {
        error: error?,
        error_description,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// Builds a token response carrying just the two always-present
    /// fields plus an optional `expires_in`.
    fn response(instance_url: &str, expires_in: Option<u64>) -> TokenResponse {
        TokenResponse {
            access_token: "tok".to_string(),
            instance_url: instance_url.to_string(),
            expires_in,
            refresh_token: None,
            id_token: None,
            scope: None,
            issued_at: None,
            id: None,
            signature: None,
            sfdc_site_url: None,
            sfdc_site_id: None,
            token_type: None,
        }
    }

    #[test]
    fn normalize_url_trims_whitespace_and_every_trailing_slash() {
        assert_eq!(
            normalize_url("  https://my-org.my.salesforce.com//  "),
            "https://my-org.my.salesforce.com"
        );
        assert_eq!(
            normalize_url("https://my-org.my.salesforce.com"),
            "https://my-org.my.salesforce.com"
        );
    }

    #[test]
    fn instance_url_check_tolerates_documented_trailing_slash() {
        // Salesforce's documented sample response carries a trailing
        // slash on instance_url.
        // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/intro_understanding_web_server_oauth_flow.htm
        // (doc_version 222.0) — `"instance_url":"https://yourInstance.salesforce.com/"`
        let response = response("https://yourInstance.salesforce.com/", None);
        check_instance_url("https://yourInstance.salesforce.com", &response).unwrap();
    }

    #[test]
    fn instance_url_check_ignores_ascii_case() {
        // Salesforce's docs spell My Domain hosts in mixed case
        // (`MyDomainName.my.salesforce.com`) and a configured value can
        // be typed in any case, so the host compare is case-insensitive.
        // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.sfdx_dev.meta/sfdx_dev/sfdx_dev_auth_jwt_flow.htm
        let response = response("https://mydomainname.my.salesforce.com", None);
        check_instance_url("https://MyDomainName.my.salesforce.com", &response).unwrap();
    }

    #[test]
    fn instance_url_check_reports_both_sides_on_mismatch() {
        let response = response("https://wrong-org.my.salesforce.com", None);
        let err = check_instance_url("https://my-org.my.salesforce.com", &response).unwrap_err();
        match err {
            AuthError::InstanceUrlMismatch {
                configured,
                returned,
            } => {
                assert_eq!(configured, "https://my-org.my.salesforce.com");
                assert_eq!(returned, "https://wrong-org.my.salesforce.com");
            }
            other => panic!("expected InstanceUrlMismatch, got {other:?}"),
        }
    }

    async fn mount_then_succeed(server: &wiremock::MockServer, first: u16, failures: u64) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(first))
            .up_to_n_times(failures)
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "00DXX!ACCESS",
                "instance_url": "https://my-org.my.salesforce.com",
            })))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_replay_safe_grant_retries_429_and_5xx_within_the_budget() {
        let server = wiremock::MockServer::start().await;
        mount_then_succeed(&server, 503, 2).await;
        let http = token_client_builder().build().unwrap();
        let token = exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap();
        assert_eq!(token.access_token, "00DXX!ACCESS");
        assert_eq!(server.received_requests().await.unwrap().len(), 3);

        let server = wiremock::MockServer::start().await;
        mount_then_succeed(&server, 429, 1).await;
        exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn the_retry_budget_is_exhausted_after_three_attempts() {
        let server = wiremock::MockServer::start().await;
        mount_then_succeed(&server, 503, 3).await;
        let http = token_client_builder().build().unwrap();
        let err = exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, AuthError::UnexpectedResponse { status: 503 }),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn a_grant_marked_never_is_not_replayed_after_a_5xx() {
        let server = wiremock::MockServer::start().await;
        mount_then_succeed(&server, 503, 1).await;
        let http = token_client_builder().build().unwrap();
        let err = exchange(
            &http,
            &server.uri(),
            &[("grant_type", "refresh_token")],
            ClientAuth::Form,
            GrantReplay::Never,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, AuthError::UnexpectedResponse { status: 503 }),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_oversized_success_body_is_refused() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        // A syntactically valid token response padded past the cap: the
        // size, not the shape, is what the endpoint refuses.
        let padded = serde_json::json!({
            "access_token": "00DXX!ACCESS",
            "instance_url": "https://my-org.my.salesforce.com",
            "scope": "x".repeat(1 << 20),
        });
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(padded))
            .mount(&server)
            .await;
        let http = token_client_builder().build().unwrap();
        let err = exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                AuthError::ResponseTooLarge {
                    status: 200,
                    limit: TOKEN_RESPONSE_BODY_CAP
                }
            ),
            "{err:?}"
        );
        assert!(!err.to_string().contains("00DXX"), "{err}");
    }

    #[tokio::test]
    async fn an_oversized_error_body_is_refused_with_its_status() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(503).set_body_bytes(vec![
                b'x';
                TOKEN_RESPONSE_BODY_CAP
                    + 1
            ]))
            .mount(&server)
            .await;
        let http = token_client_builder().build().unwrap();
        let err = exchange(
            &http,
            &server.uri(),
            &[("grant_type", "refresh_token")],
            ClientAuth::Form,
            GrantReplay::Never,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, AuthError::ResponseTooLarge { status: 503, .. }),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// An intermediary's 503 page past the cap, `failures` times, then
    /// the endpoint's own token response.
    async fn mount_oversized_then_succeed(server: &wiremock::MockServer, failures: u64) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(503).set_body_bytes(vec![
                b'x';
                TOKEN_RESPONSE_BODY_CAP
                    + 1
            ]))
            .up_to_n_times(failures)
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "00DXX!ACCESS",
                "instance_url": "https://my-org.my.salesforce.com",
            })))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn an_oversized_body_on_a_retryable_status_is_retried_for_a_replay_safe_grant() {
        let server = wiremock::MockServer::start().await;
        mount_oversized_then_succeed(&server, 1).await;
        let http = token_client_builder().build().unwrap();
        let token = exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap();
        assert_eq!(token.access_token, "00DXX!ACCESS");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn an_oversized_body_on_a_retryable_status_surfaces_once_the_budget_is_spent() {
        let server = wiremock::MockServer::start().await;
        mount_oversized_then_succeed(&server, 3).await;
        let http = token_client_builder().build().unwrap();
        let err = exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                AuthError::ResponseTooLarge {
                    status: 503,
                    limit: TOKEN_RESPONSE_BODY_CAP
                }
            ),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn an_oauth_error_is_never_retried() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_grant"
            })))
            .mount(&server)
            .await;
        let http = token_client_builder().build().unwrap();
        let err = exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AuthError::OAuth { ref error, .. } if error == "invalid_grant"));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn basic_client_auth_puts_the_credentials_in_the_header_and_not_the_body() {
        // SOURCE: https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_client_credentials_flow.htm&type=5
        // (release 264): "for added security, put your client credentials
        // in a Basic authorization header. ... the client_id is appended
        // to the client_secret in the format client_id:client_secret, and
        // the resulting value is Base64-encoded. ... If you use this
        // format, the grant_type is the only required parameter in the
        // request body." The header value is the page's own example; the
        // credentials are what it decodes to.
        use wiremock::matchers::{body_string, header, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .and(header(
                "authorization",
                "Basic TXlDbGllbnRJRDpNeUNsaWVudFNlY3JldA==",
            ))
            .and(body_string("grant_type=client_credentials"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "00DXX!ACCESS",
                "instance_url": "https://my-org.my.salesforce.com",
            })))
            .mount(&server)
            .await;
        let http = token_client_builder().build().unwrap();
        exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Basic {
                client_id: "MyClientID",
                client_secret: "MyClientSecret",
            },
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap();
    }

    #[test]
    fn client_auth_debug_redacts_both_credentials() {
        // The consumer key is a credential identifier everywhere else in
        // the crate, where no `Debug` prints it, and the secret is a
        // secret; a `?client_auth` in a tracing event must leak neither.
        let auth = ClientAuth::Basic {
            client_id: "MyClientID",
            client_secret: "MyClientSecret",
        };
        let debug = format!("{auth:?}");
        assert!(!debug.contains("MyClientID"), "{debug}");
        assert!(!debug.contains("MyClientSecret"), "{debug}");
        assert!(debug.starts_with("Basic"), "{debug}");
        assert_eq!(format!("{:?}", ClientAuth::Form), "Form");
    }

    #[tokio::test]
    async fn form_client_auth_sends_no_authorization_header() {
        // SOURCE: https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_web_server_flow.htm&type=5
        // (release 264): "If the client_id and client_secret are sent in
        // the POST's body, the authorization header is ignored." A grant
        // that carries its credentials in the form sends no header the
        // endpoint would discard.
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "00DXX!ACCESS",
                "instance_url": "https://my-org.my.salesforce.com",
            })))
            .mount(&server)
            .await;
        let http = token_client_builder().build().unwrap();
        exchange(
            &http,
            &server.uri(),
            &[
                ("grant_type", "refresh_token"),
                ("client_id", "MyClientID"),
                ("refresh_token", "5Aep861KIwKdekr"),
            ],
            ClientAuth::Form,
            GrantReplay::Never,
            None,
        )
        .await
        .unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].headers.get("authorization").is_none(),
            "{:?}",
            requests[0].headers
        );
    }

    #[tokio::test]
    async fn a_description_echoing_the_basic_credentials_is_scrubbed() {
        // The credentials leave the form when they move to the header,
        // and the form is what the scrub reads, so the header's pair is
        // scrubbed on its own.
        let description = oauth_error_description(
            serde_json::json!({
                "error": "invalid_client",
                "error_description": "MyClientID presented MyClientSecret",
            }),
            &[("grant_type", "client_credentials")],
            ClientAuth::Basic {
                client_id: "MyClientID",
                client_secret: "MyClientSecret",
            },
            wiremock::matchers::any(),
        )
        .await;
        assert_eq!(description, "[redacted] presented [redacted]");
    }

    #[tokio::test]
    async fn a_description_quoting_the_basic_header_is_scrubbed() {
        // The header carries the pair as one Base64 value, which hands
        // over the secret to anyone who decodes it. The value is the one
        // `basic_client_auth_puts_the_credentials_in_the_header_and_not_the_body`
        // pins from the client credentials page, and the stub answers only
        // a request whose header carries it.
        let description = oauth_error_description(
            serde_json::json!({
                "error": "invalid_client",
                "error_description":
                    "invalid client credentials: Basic TXlDbGllbnRJRDpNeUNsaWVudFNlY3JldA==",
            }),
            &[("grant_type", "client_credentials")],
            ClientAuth::Basic {
                client_id: "MyClientID",
                client_secret: "MyClientSecret",
            },
            wiremock::matchers::header(
                "authorization",
                "Basic TXlDbGllbnRJRDpNeUNsaWVudFNlY3JldA==",
            ),
        )
        .await;
        assert_eq!(description, "invalid client credentials: Basic [redacted]");
    }

    #[tokio::test]
    async fn a_description_quoting_a_form_encoded_value_is_scrubbed() {
        // SOURCE: https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_web_server_flow.htm&type=5
        // (release 264): the token request example's code ends in `==`,
        // which the form body carries as `%3D%3D`; the stub answers only a
        // body carrying that spelling. A public parameter stays readable
        // in its encoded spelling too.
        let description = oauth_error_description(
            serde_json::json!({
                "error": "invalid_grant",
                "error_description": "code aPrxhgZ2MIpkSy0aOdn07LjKFvsFOis6RGcWXz7p8JQCjcqfed5NQLe7sxWwMY_JQFuLwHRaRA%3D%3D \
                    was not issued for https%3A%2F%2Fwww.mycustomerorderstatus.com%2Foauth2%2Fcallback",
            }),
            &[
                ("grant_type", "authorization_code"),
                (
                    "code",
                    "aPrxhgZ2MIpkSy0aOdn07LjKFvsFOis6RGcWXz7p8JQCjcqfed5NQLe7sxWwMY_JQFuLwHRaRA==",
                ),
                (
                    "redirect_uri",
                    "https://www.mycustomerorderstatus.com/oauth2/callback",
                ),
            ],
            ClientAuth::Form,
            wiremock::matchers::body_string_contains(
                "code=aPrxhgZ2MIpkSy0aOdn07LjKFvsFOis6RGcWXz7p8JQCjcqfed5NQLe7sxWwMY_JQFuLwHRaRA%3D%3D&",
            ),
        )
        .await;
        assert_eq!(
            description,
            "code [redacted] was not issued for \
             https%3A%2F%2Fwww.mycustomerorderstatus.com%2Foauth2%2Fcallback"
        );
    }

    #[test]
    fn a_value_containing_another_is_scrubbed_whole() {
        // Replacing the shorter value first would split the longer one
        // and leave the rest of it readable, whatever order the request
        // listed them in.
        let description = scrub_description(
            "refresh token consumer-key-123.rotated is revoked".to_string(),
            [
                ("client_id", "consumer-key-123"),
                ("refresh_token", "consumer-key-123.rotated"),
            ],
        );
        assert_eq!(description, "refresh token [redacted] is revoked");
    }

    /// Runs one token request against a stub that answers `server_body`
    /// with a 400 and returns the stored description. The stub answers
    /// only a request `sent` matches, so a test can pin the spelling a
    /// value had on the wire.
    async fn oauth_error_description(
        server_body: serde_json::Value,
        form: &[(&str, &str)],
        client_auth: ClientAuth<'_>,
        sent: impl wiremock::Match + 'static,
    ) -> String {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .and(sent)
            .respond_with(ResponseTemplate::new(400).set_body_json(server_body))
            .mount(&server)
            .await;
        let http = token_client_builder().build().unwrap();
        let err = exchange(
            &http,
            &server.uri(),
            form,
            client_auth,
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap_err();
        match err {
            AuthError::OAuth {
                error_description: Some(description),
                ..
            } => description,
            other => panic!("expected an OAuth error with a description, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_oauth_error_description_is_scrubbed_of_the_values_the_request_sent() {
        // The description is free text, so a value echoed from the form
        // (the secret here, or a token) must not reach a log line through
        // the error's Display. Public parameters stay readable.
        let description = oauth_error_description(
            serde_json::json!({
                "error": "invalid_client",
                "error_description":
                    "secret hunter2 is not the secret of consumer-key-123 for grant client_credentials",
            }),
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "consumer-key-123"),
                ("client_secret", "hunter2"),
            ],
            ClientAuth::Form,
            wiremock::matchers::any(),
        )
        .await;
        assert_eq!(
            description,
            "secret [redacted] is not the secret of [redacted] for grant client_credentials"
        );
    }

    #[tokio::test]
    async fn an_oauth_error_description_is_capped_on_a_character_boundary() {
        let description = oauth_error_description(
            serde_json::json!({
                "error": "invalid_grant",
                "error_description": "é".repeat(2_000),
            }),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            wiremock::matchers::any(),
        )
        .await;
        assert!(description.chars().count() <= 300, "{}", description.len());
        assert!(description.starts_with("éééé"), "{description}");
        assert!(description.ends_with("..."), "{description}");
    }

    // The DPoP tests stub the answers a "Require DPoP" app gave the live
    // probe (`results-required-2026-12-17T22-11-26-496Z.json`): a proof
    // without the nonce is answered `400 use_dpop_nonce` with the nonce in
    // a `DPoP-Nonce` header, and an issued token is `token_type: "DPoP"`.

    use crate::dpop::DPOP_NONCE_HEADER;
    use crate::test_support::{
        decode_jwt_segment, dpop_key, nonce_challenge, nonce_challenge_body, proof_claims,
        token_answer,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn dpop_key_with_nonce(nonce: &'static str) -> DpopKey {
        let key = dpop_key();
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            DPOP_NONCE_HEADER,
            reqwest::header::HeaderValue::from_static(nonce),
        );
        key.observe_nonce_from(&headers);
        key
    }

    fn dpop_token() -> wiremock::ResponseTemplate {
        token_answer("DPoP")
    }

    /// Answers each request with the next canned response, repeating the
    /// last for any extra hit.
    struct SequencedResponder {
        hits: AtomicUsize,
        responses: Vec<wiremock::ResponseTemplate>,
    }

    impl wiremock::Respond for SequencedResponder {
        fn respond(&self, _: &wiremock::Request) -> wiremock::ResponseTemplate {
            let idx = self.hits.fetch_add(1, Ordering::SeqCst);
            let i = idx.min(self.responses.len().saturating_sub(1));
            self.responses[i].clone()
        }
    }

    async fn mount_sequence_at(
        server: &wiremock::MockServer,
        route: &str,
        responses: Vec<wiremock::ResponseTemplate>,
    ) {
        use wiremock::Mock;
        use wiremock::matchers::{method, path};
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(SequencedResponder {
                hits: AtomicUsize::new(0),
                responses,
            })
            .mount(server)
            .await;
    }

    async fn mount_responder(
        server: &wiremock::MockServer,
        route: &str,
        responder: impl wiremock::Respond + 'static,
    ) {
        use wiremock::Mock;
        use wiremock::matchers::{method, path};
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(responder)
            .mount(server)
            .await;
    }

    async fn mount_sequence(
        server: &wiremock::MockServer,
        responses: Vec<wiremock::ResponseTemplate>,
    ) {
        mount_sequence_at(server, "/services/oauth2/token", responses).await;
    }

    async fn dpop_exchange(
        server: &wiremock::MockServer,
        replay: GrantReplay,
        key: &DpopKey,
    ) -> AuthResult<TokenResponse> {
        let http = token_client_builder().build().unwrap();
        exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            replay,
            Some(key),
        )
        .await
    }

    #[test]
    fn use_dpop_nonce_is_a_challenge_only_as_a_400() {
        assert!(is_use_dpop_nonce(400, "use_dpop_nonce"));
        assert!(!is_use_dpop_nonce(401, "use_dpop_nonce"));
        assert!(!is_use_dpop_nonce(400, "invalid_grant"));
    }

    #[tokio::test]
    async fn dpop_exchange_answers_the_nonce_challenge_once() {
        let server = wiremock::MockServer::start().await;
        mount_sequence(&server, vec![nonce_challenge(), dpop_token()]).await;
        let key = dpop_key();
        let token = dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap();
        assert_eq!(token.access_token, "00DXX!ACCESS");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(proof_claims(&requests[0]).get("nonce"), None);
        assert_eq!(proof_claims(&requests[1])["nonce"], "n1");
    }

    #[tokio::test]
    async fn dpop_exchange_sends_the_cached_nonce_up_front() {
        let server = wiremock::MockServer::start().await;
        mount_sequence(&server, vec![dpop_token()]).await;
        let key = dpop_key_with_nonce("n1");
        dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(proof_claims(&requests[0])["nonce"], "n1");
    }

    #[tokio::test]
    async fn dpop_nonce_retry_applies_to_one_shot_grants() {
        // A challenged authorization code or rotating refresh token still
        // redeems on the retry, so the challenge is not a replay.
        let server = wiremock::MockServer::start().await;
        mount_sequence(&server, vec![nonce_challenge(), dpop_token()]).await;
        let key = dpop_key();
        dpop_exchange(&server, GrantReplay::Never, &key)
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(proof_claims(&requests[1])["nonce"], "n1");
    }

    #[tokio::test]
    async fn use_dpop_nonce_without_a_nonce_header_is_not_retried() {
        // Nothing new to send, so a retry would repeat the request that
        // was just refused.
        let server = wiremock::MockServer::start().await;
        mount_sequence(
            &server,
            vec![wiremock::ResponseTemplate::new(400).set_body_json(nonce_challenge_body())],
        )
        .await;
        let key = dpop_key();
        let err = dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "use_dpop_nonce"),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        assert_eq!(key.nonce(), None);
    }

    #[tokio::test]
    async fn a_challenge_with_an_empty_nonce_is_not_retried() {
        // An empty `DPoP-Nonce` stores nothing, so a retry would present
        // the proof that was just refused.
        let server = wiremock::MockServer::start().await;
        mount_sequence(
            &server,
            vec![
                wiremock::ResponseTemplate::new(400)
                    .insert_header(DPOP_NONCE_HEADER, "")
                    .set_body_json(nonce_challenge_body()),
            ],
        )
        .await;
        let key = dpop_key();
        let err = dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "use_dpop_nonce"),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        assert_eq!(key.nonce(), None);
    }

    #[tokio::test]
    async fn second_challenge_surfaces_as_oauth_error() {
        let server = wiremock::MockServer::start().await;
        mount_sequence(&server, vec![nonce_challenge(), nonce_challenge()]).await;
        let key = dpop_key();
        let err = dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "use_dpop_nonce"),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn nonce_retry_failure_surfaces_the_retry_error() {
        let server = wiremock::MockServer::start().await;
        mount_sequence(
            &server,
            vec![
                nonce_challenge(),
                wiremock::ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({ "error": "invalid_grant" })),
            ],
        )
        .await;
        let key = dpop_key();
        let err = dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "invalid_grant"),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    /// A loopback server for the nonce-retry race. It answers the first
    /// request with a `use_dpop_nonce` challenge carrying nonce `n1`,
    /// whose headers go out at once and whose body goes out only when
    /// `release` fires, so a test can act in the window where the client
    /// holds the challenge's nonce and has not read its body. The second
    /// request is answered with `reply`. `served` yields the `DPoP` header
    /// of each request.
    struct HeldChallenge {
        url: String,
        release: std::sync::mpsc::Sender<()>,
        served: std::thread::JoinHandle<Vec<String>>,
    }

    fn serve_held_challenge(
        challenge_body: &'static str,
        reply_body: &'static str,
    ) -> HeldChallenge {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (release, released) = std::sync::mpsc::channel();
        let served = std::thread::spawn(move || {
            let mut proofs = Vec::new();
            for answer in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                proofs.push(read_dpop_header(&mut stream));
                if answer == 0 {
                    write!(
                        stream,
                        "HTTP/1.1 400 Bad Request\r\nDPoP-Nonce: n1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        challenge_body.len()
                    )
                    .unwrap();
                    stream.flush().unwrap();
                    released.recv().unwrap();
                    stream.write_all(challenge_body.as_bytes()).unwrap();
                } else {
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
                        reply_body.len()
                    )
                    .unwrap();
                }
            }
            proofs
        });
        HeldChallenge {
            url,
            release,
            served,
        }
    }

    /// Reads one request off `stream` and returns its `DPoP` header.
    fn read_dpop_header(stream: &mut std::net::TcpStream) -> String {
        use std::io::Read;
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0, "the client closed before finishing its request");
            request.extend_from_slice(&chunk[..read]);
            let text = String::from_utf8_lossy(&request);
            let Some((head, body)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            let header = |name: &str| {
                head.lines().find_map(|line| {
                    let (field, value) = line.split_once(':')?;
                    field
                        .eq_ignore_ascii_case(name)
                        .then(|| value.trim().to_owned())
                })
            };
            let length: usize = header("content-length").map_or(0, |value| value.parse().unwrap());
            if body.len() >= length {
                return header("dpop").expect("request carries a DPoP header");
            }
        }
    }

    /// The claims of a proof, from the `DPoP` header's value.
    fn proof_payload(proof: &str) -> serde_json::Value {
        decode_jwt_segment(proof.split('.').nth(1).unwrap())
    }

    /// What a client that has just seen `INVALID_AUTH_HEADER` does to the
    /// key a mint is using: waits until the mint has recorded the held
    /// challenge's nonce, empties the slot, then lets the challenge's body
    /// go.
    async fn clear_nonce_then_release(key: DpopKey, release: std::sync::mpsc::Sender<()>) {
        while key.nonce().is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        key.clear_nonce();
        release.send(()).unwrap();
    }

    #[tokio::test]
    async fn nonce_retry_signs_with_the_challenge_nonce_even_if_the_slot_is_cleared() {
        // A client that clears the nonce on a resource server's refusal
        // can empty the shared slot between the challenge and its retry;
        // the retry must carry the nonce the challenge delivered anyway.
        let server = serve_held_challenge(
            r#"{"error":"use_dpop_nonce","error_description":"authorization server requires nonce in DPoP proof"}"#,
            r#"{"access_token":"00DXX!ACCESS","instance_url":"https://my-org.my.salesforce.com","token_type":"DPoP"}"#,
        );
        let key = dpop_key();
        let http = token_client_builder().build().unwrap();
        let (token, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                exchange(
                    &http,
                    &server.url,
                    &[("grant_type", "client_credentials")],
                    ClientAuth::Form,
                    GrantReplay::Safe,
                    Some(&key),
                ),
                clear_nonce_then_release(key.clone(), server.release.clone()),
            )
        })
        .await
        .unwrap();
        assert_eq!(token.unwrap().access_token, "00DXX!ACCESS");
        let proofs = server.served.join().unwrap();
        assert_eq!(proofs.len(), 2);
        assert_eq!(proof_payload(&proofs[0]).get("nonce"), None);
        assert_eq!(proof_payload(&proofs[1])["nonce"], "n1");
    }

    /// Answers with an OAuth error whose description quotes the `DPoP`
    /// header of the request it answers.
    struct EchoProof;

    impl wiremock::Respond for EchoProof {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let proof = request.headers.get(DPOP_HEADER).unwrap().to_str().unwrap();
            wiremock::ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_dpop_proof",
                "error_description": format!("proof {proof} was rejected"),
            }))
        }
    }

    #[tokio::test]
    async fn an_oauth_error_description_is_scrubbed_of_the_proof_the_request_sent() {
        let server = wiremock::MockServer::start().await;
        mount_responder(&server, "/services/oauth2/token", EchoProof).await;
        let key = dpop_key();
        let err = dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap_err();
        let proof = server.received_requests().await.unwrap()[0]
            .headers
            .get(DPOP_HEADER)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        match err {
            AuthError::OAuth {
                error_description: Some(description),
                ..
            } => {
                assert_eq!(description, "proof [redacted] was rejected");
                assert!(!description.contains(&proof), "{description}");
            }
            other => panic!("expected an OAuth error with a description, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn nonce_on_a_success_replaces_the_cache() {
        let server = wiremock::MockServer::start().await;
        mount_sequence(
            &server,
            vec![dpop_token().insert_header(DPOP_NONCE_HEADER, "n2")],
        )
        .await;
        let key = dpop_key_with_nonce("n1");
        dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap();
        assert_eq!(key.nonce().as_deref(), Some("n2"));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn nonce_retry_is_outside_the_backoff_budget() {
        // The budget allows two transport retries; the nonce retry is one
        // more request on top, even when the challenge arrives after the
        // budget is spent.
        let service_unavailable = || wiremock::ResponseTemplate::new(503);

        let server = wiremock::MockServer::start().await;
        mount_sequence(
            &server,
            vec![service_unavailable(), nonce_challenge(), dpop_token()],
        )
        .await;
        let key = dpop_key();
        dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 3);

        let server = wiremock::MockServer::start().await;
        mount_sequence(
            &server,
            vec![
                service_unavailable(),
                service_unavailable(),
                nonce_challenge(),
                dpop_token(),
            ],
        )
        .await;
        let key = dpop_key();
        dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn nonce_retry_leaves_the_whole_backoff_budget() {
        let server = wiremock::MockServer::start().await;
        mount_sequence(
            &server,
            vec![
                nonce_challenge(),
                wiremock::ResponseTemplate::new(503),
                wiremock::ResponseTemplate::new(503),
                dpop_token(),
            ],
        )
        .await;
        let key = dpop_key();
        dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn every_attempt_signs_a_fresh_proof() {
        let server = wiremock::MockServer::start().await;
        mount_sequence(
            &server,
            vec![wiremock::ResponseTemplate::new(503), dpop_token()],
        )
        .await;
        let key = dpop_key();
        dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_ne!(
            proof_claims(&requests[0])["jti"],
            proof_claims(&requests[1])["jti"]
        );
    }

    #[tokio::test]
    async fn exchange_returns_a_bearer_2xx_even_with_a_key() {
        // The grant is spent once the endpoint answers 2xx, so `exchange`
        // hands the response back whatever its type and leaves the check
        // to `require_dpop_token_type`, which the caller runs after
        // adopting what the response made authoritative.
        let server = wiremock::MockServer::start().await;
        mount_sequence(&server, vec![token_answer("Bearer")]).await;
        let key = dpop_key();
        let token = dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap();
        assert_eq!(token.access_token, "00DXX!ACCESS");
        assert_eq!(token.token_type.as_deref(), Some("Bearer"));
        let err = require_dpop_token_type(&token, Some(&key)).unwrap_err();
        assert!(
            matches!(
                err,
                AuthError::TokenTypeMismatch {
                    expected: "DPoP",
                    returned: Some(ref returned),
                } if returned == "Bearer"
            ),
            "{err:?}"
        );
    }

    fn response_with_token_type(token_type: Option<&str>) -> TokenResponse {
        let mut token = response("https://my-org.my.salesforce.com", None);
        token.token_type = token_type.map(str::to_owned);
        token
    }

    #[test]
    fn require_dpop_token_type_refuses_anything_but_dpop() {
        let key = dpop_key();
        let err = require_dpop_token_type(&response_with_token_type(Some("Bearer")), Some(&key))
            .unwrap_err();
        assert!(
            matches!(
                err,
                AuthError::TokenTypeMismatch {
                    expected: "DPoP",
                    returned: Some(ref returned),
                } if returned == "Bearer"
            ),
            "{err:?}"
        );
        let err = require_dpop_token_type(&response_with_token_type(None), Some(&key)).unwrap_err();
        assert!(
            matches!(
                err,
                AuthError::TokenTypeMismatch {
                    expected: "DPoP",
                    returned: None,
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn require_dpop_token_type_accepts_dpop_in_any_case() {
        let key = dpop_key();
        for token_type in ["DPoP", "dpop", "DPOP"] {
            require_dpop_token_type(&response_with_token_type(Some(token_type)), Some(&key))
                .unwrap();
        }
    }

    #[test]
    fn require_dpop_token_type_accepts_any_token_without_a_key() {
        for token_type in [Some("Bearer"), Some("DPoP"), None] {
            require_dpop_token_type(&response_with_token_type(token_type), None).unwrap();
        }
    }

    #[test]
    fn require_dpop_token_type_does_not_echo_an_oversized_value() {
        let key = dpop_key();
        let token_type = "x".repeat(5_000);
        let err = require_dpop_token_type(&response_with_token_type(Some(&token_type)), Some(&key))
            .unwrap_err();
        assert!(err.to_string().len() < 200, "{err}");
    }

    #[tokio::test]
    async fn proof_htu_is_the_token_endpoint() {
        let server = wiremock::MockServer::start().await;
        mount_sequence(&server, vec![dpop_token()]).await;
        let key = dpop_key();
        dpop_exchange(&server, GrantReplay::Safe, &key)
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        let claims = proof_claims(&requests[0]);
        assert_eq!(claims["htm"], "POST");
        assert_eq!(
            claims["htu"],
            format!("{}/services/oauth2/token", server.uri())
        );
    }

    #[tokio::test]
    async fn no_key_sends_no_dpop_header() {
        let server = wiremock::MockServer::start().await;
        mount_sequence(&server, vec![token_answer("Bearer")]).await;
        let http = token_client_builder().build().unwrap();
        exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].headers.get(DPOP_HEADER).is_none(),
            "{:?}",
            requests[0].headers
        );
    }

    #[tokio::test]
    async fn a_nonce_challenge_without_a_key_is_an_oauth_error() {
        let server = wiremock::MockServer::start().await;
        mount_sequence(&server, vec![nonce_challenge(), dpop_token()]).await;
        let http = token_client_builder().build().unwrap();
        let err = exchange(
            &http,
            &server.uri(),
            &[("grant_type", "client_credentials")],
            ClientAuth::Form,
            GrantReplay::Safe,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "use_dpop_nonce"),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    // SOURCE: https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_revoke_token.htm&type=5
    // (release 264): a form POST to `/services/oauth2/revoke` with a single
    // `token` field; "Salesforce indicates successful processing of the
    // request by returning an HTTP 200 status code. For all error
    // conditions, Salesforce returns a 400 status code along with one of
    // these error responses": `unsupported_token_type` or `invalid_token`.
    #[tokio::test]
    async fn revoke_token_posts_the_token_as_a_form_and_accepts_200() {
        use wiremock::matchers::{body_string, header, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/revoke"))
            .and(header("content-type", "application/x-www-form-urlencoded"))
            .and(body_string("token=5Aep861KIwKdekr...refresh"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let http = token_client_builder().build().unwrap();
        revoke_token(
            &http,
            &format!("{}/", server.uri()),
            "5Aep861KIwKdekr...refresh",
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn revoke_token_maps_the_documented_400_to_a_scrubbed_oauth_error() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/revoke"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_token",
                "error_description": "token 5Aep861KIwKdekr...refresh was invalid",
            })))
            .mount(&server)
            .await;
        let http = token_client_builder().build().unwrap();
        let err = revoke_token(&http, &server.uri(), "5Aep861KIwKdekr...refresh")
            .await
            .unwrap_err();
        match err {
            AuthError::OAuth {
                error,
                error_description,
            } => {
                assert_eq!(error, "invalid_token");
                assert_eq!(
                    error_description.as_deref(),
                    Some("token [redacted] was invalid")
                );
            }
            other => panic!("expected an OAuth error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn revoke_token_reports_an_unrecognized_body_by_status_without_retrying() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/revoke"))
            .respond_with(ResponseTemplate::new(503).set_body_string("<html>gateway</html>"))
            .mount(&server)
            .await;
        let http = token_client_builder().build().unwrap();
        let err = revoke_token(&http, &server.uri(), "t").await.unwrap_err();
        assert!(
            matches!(err, AuthError::UnexpectedResponse { status: 503 }),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn revoke_token_refuses_a_cleartext_login_url() {
        let http = token_client_builder().build().unwrap();
        let err = revoke_token(&http, "http://example.com", "t")
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InsecureLoginUrl { .. }), "{err:?}");
    }

    // The bound-revoke tests stub the answers the probe recorded at the My
    // Domain of a "Require DPoP" app
    // (`results-required-2026-12-17T22-32-15-051Z.json`, the
    // `revoke.my-domain.*` entries): the error bodies are form-encoded
    // with no content type, a proof without the nonce is answered `400
    // use_dpop_nonce` with a `DPoP-Nonce` header, and the retry with it is
    // a bodiless 200.

    const REVOKE_PATH: &str = "/services/oauth2/revoke";
    const REVOKED_TOKEN: &str = "5Aep861KIwKdekr...refresh";

    async fn mount_revoke_sequence(
        server: &wiremock::MockServer,
        responses: Vec<wiremock::ResponseTemplate>,
    ) {
        mount_sequence_at(server, REVOKE_PATH, responses).await;
    }

    /// A 400 with a form-encoded body and no content type.
    fn form_error(body: &str) -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(400).set_body_bytes(body.as_bytes())
    }

    const FORM_NONCE_CHALLENGE_BODY: &str = "error=use_dpop_nonce&error_description=authorization%20server%20requires%20nonce%20in%20DPoP%20proof";

    fn form_nonce_challenge() -> wiremock::ResponseTemplate {
        form_error(FORM_NONCE_CHALLENGE_BODY).insert_header(DPOP_NONCE_HEADER, "n1")
    }

    async fn dpop_revoke(server: &wiremock::MockServer, key: &DpopKey) -> AuthResult<()> {
        let http = token_client_builder().build().unwrap();
        revoke_bound_token(&http, &server.uri(), REVOKED_TOKEN, key).await
    }

    #[tokio::test]
    async fn bound_revoke_answers_the_nonce_challenge() {
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(
            &server,
            vec![form_nonce_challenge(), wiremock::ResponseTemplate::new(200)],
        )
        .await;
        let key = dpop_key();
        dpop_revoke(&server, &key).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        let htu = format!("{}{REVOKE_PATH}", server.uri());
        for request in &requests {
            let claims = proof_claims(request);
            assert_eq!(claims["htm"], "POST");
            assert_eq!(claims["htu"], htu);
            // The token travels in the form, not as a presented credential.
            assert_eq!(claims.get("ath"), None);
            assert_eq!(
                String::from_utf8_lossy(&request.body),
                format!("token={REVOKED_TOKEN}")
            );
        }
        assert_eq!(proof_claims(&requests[0]).get("nonce"), None);
        assert_eq!(proof_claims(&requests[1])["nonce"], "n1");
    }

    #[tokio::test]
    async fn bound_revoke_nonce_retry_signs_with_the_challenge_nonce_even_if_the_slot_is_cleared() {
        let server = serve_held_challenge(FORM_NONCE_CHALLENGE_BODY, "");
        let key = dpop_key();
        let http = token_client_builder().build().unwrap();
        let (revoked, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                revoke_bound_token(&http, &server.url, REVOKED_TOKEN, &key),
                clear_nonce_then_release(key.clone(), server.release.clone()),
            )
        })
        .await
        .unwrap();
        revoked.unwrap();
        let proofs = server.served.join().unwrap();
        assert_eq!(proofs.len(), 2);
        assert_eq!(proof_payload(&proofs[0]).get("nonce"), None);
        assert_eq!(proof_payload(&proofs[1])["nonce"], "n1");
    }

    #[tokio::test]
    async fn bound_revoke_scrubs_the_proof_from_an_error_description() {
        let server = wiremock::MockServer::start().await;
        mount_responder(&server, REVOKE_PATH, EchoProof).await;
        let key = dpop_key();
        let err = dpop_revoke(&server, &key).await.unwrap_err();
        match err {
            AuthError::OAuth {
                error_description, ..
            } => assert_eq!(
                error_description.as_deref(),
                Some("proof [redacted] was rejected")
            ),
            other => panic!("expected an OAuth error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn bound_revoke_answers_a_json_nonce_challenge() {
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(
            &server,
            vec![nonce_challenge(), wiremock::ResponseTemplate::new(200)],
        )
        .await;
        let key = dpop_key();
        dpop_revoke(&server, &key).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(proof_claims(&requests[1])["nonce"], "n1");
    }

    #[tokio::test]
    async fn bound_revoke_sends_the_cached_nonce_up_front() {
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(&server, vec![wiremock::ResponseTemplate::new(200)]).await;
        let key = dpop_key_with_nonce("n1");
        dpop_revoke(&server, &key).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(proof_claims(&requests[0])["nonce"], "n1");
    }

    #[tokio::test]
    async fn bound_revoke_retries_a_challenge_only_once() {
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(
            &server,
            vec![form_nonce_challenge(), form_nonce_challenge()],
        )
        .await;
        let key = dpop_key();
        let err = dpop_revoke(&server, &key).await.unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "use_dpop_nonce"),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn bound_revoke_surfaces_the_retry_error() {
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(
            &server,
            vec![
                form_nonce_challenge(),
                form_error("error=invalid_token&error_description=this%20token%20is%20invalid"),
            ],
        )
        .await;
        let key = dpop_key();
        let err = dpop_revoke(&server, &key).await.unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "invalid_token"),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn bound_revoke_without_a_nonce_header_is_not_retried() {
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(
            &server,
            vec![form_error(
                "error=use_dpop_nonce&error_description=authorization%20server%20requires%20nonce%20in%20DPoP%20proof",
            )],
        )
        .await;
        let key = dpop_key();
        let err = dpop_revoke(&server, &key).await.unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "use_dpop_nonce"),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_revoke_challenge_with_an_empty_nonce_is_not_retried() {
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(
            &server,
            vec![form_nonce_challenge().insert_header(DPOP_NONCE_HEADER, "")],
        )
        .await;
        let key = dpop_key();
        let err = dpop_revoke(&server, &key).await.unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "use_dpop_nonce"),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        assert_eq!(key.nonce(), None);
    }

    #[tokio::test]
    async fn bound_revoke_parses_a_form_encoded_error() {
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(
            &server,
            vec![form_error(
                "error=invalid_token&error_description=this%20token%20is%20invalid...",
            )],
        )
        .await;
        let key = dpop_key();
        let err = dpop_revoke(&server, &key).await.unwrap_err();
        match err {
            AuthError::OAuth {
                error,
                error_description,
            } => {
                assert_eq!(error, "invalid_token");
                assert_eq!(
                    error_description.as_deref(),
                    Some("this token is invalid...")
                );
            }
            other => panic!("expected an OAuth error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn bound_revoke_scrubs_the_token_from_a_form_encoded_description() {
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(
            &server,
            vec![form_error(
                "error=invalid_token&error_description=token%205Aep861KIwKdekr...refresh%20was%20invalid",
            )],
        )
        .await;
        let key = dpop_key();
        let err = dpop_revoke(&server, &key).await.unwrap_err();
        match err {
            AuthError::OAuth {
                error_description, ..
            } => assert_eq!(
                error_description.as_deref(),
                Some("token [redacted] was invalid")
            ),
            other => panic!("expected an OAuth error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn bound_revoke_reports_a_redirect_as_unexpected() {
        // In testing, the shared login host answered a revoke that carried
        // no proof with a 302 to the org's pod and did not revoke; the
        // client follows no redirects.
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(
            &server,
            vec![wiremock::ResponseTemplate::new(302).insert_header(
                "Location",
                "https://usa1142.sfdc-8tgtt5.salesforce.com/services/oauth2/revoke",
            )],
        )
        .await;
        let key = dpop_key();
        let err = dpop_revoke(&server, &key).await.unwrap_err();
        assert!(
            matches!(err, AuthError::UnexpectedResponse { status: 302 }),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn bound_revoke_refuses_a_cleartext_base_url() {
        let http = token_client_builder().build().unwrap();
        let err = revoke_bound_token(&http, "http://example.com", "t", &dpop_key())
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InsecureLoginUrl { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn revoke_token_still_parses_json_errors_and_sends_no_proof() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(REVOKE_PATH))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_token",
                "error_description": "this token is invalid",
            })))
            .mount(&server)
            .await;
        let http = token_client_builder().build().unwrap();
        let err = revoke_token(&http, &server.uri(), REVOKED_TOKEN)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                AuthError::OAuth { ref error, ref error_description }
                    if error == "invalid_token"
                        && error_description.as_deref() == Some("this token is invalid")
            ),
            "{err:?}"
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].headers.get(DPOP_HEADER).is_none(),
            "{:?}",
            requests[0].headers
        );
    }

    #[tokio::test]
    async fn revoke_token_does_not_answer_a_nonce_challenge() {
        let server = wiremock::MockServer::start().await;
        mount_revoke_sequence(
            &server,
            vec![nonce_challenge(), wiremock::ResponseTemplate::new(200)],
        )
        .await;
        let http = token_client_builder().build().unwrap();
        let err = revoke_token(&http, &server.uri(), REVOKED_TOKEN)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "use_dpop_nonce"),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[test]
    fn https_and_loopback_login_urls_are_accepted() {
        require_secure_login_url("https://my-org.my.salesforce.com").unwrap();
        require_secure_login_url("http://127.0.0.1:8080").unwrap();
        require_secure_login_url("http://127.255.0.1").unwrap();
        require_secure_login_url("http://localhost:8080").unwrap();
        require_secure_login_url("http://[::1]:8080").unwrap();
    }

    #[test]
    fn non_loopback_literals_and_localhost_lookalikes_are_rejected() {
        // The exemption is the exact name `localhost` and the loopback
        // ranges, not a name that starts or ends with it and not a
        // private or documentation address.
        for url in [
            "http://10.0.0.5",
            "http://203.0.113.7",
            "http://[2001:db8::1]",
            "http://localhost.evil.example",
            "http://notlocalhost",
        ] {
            let err = require_secure_login_url(url).unwrap_err();
            assert!(
                matches!(err, AuthError::InsecureLoginUrl { .. }),
                "{url}: {err:?}"
            );
        }
    }

    #[test]
    fn a_dotted_localhost_login_url_is_rejected() {
        // `sf.localhost` is not the loopback exemption: resolvers may
        // forward it to DNS, so the shared rule in `crate::transport`
        // treats it like any other host.
        let err = require_secure_login_url("http://sf.localhost:8080").unwrap_err();
        assert!(
            matches!(err, AuthError::InsecureLoginUrl { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn cleartext_login_url_is_rejected() {
        let err = require_secure_login_url("http://my-org.my.salesforce.com").unwrap_err();
        match err {
            AuthError::InsecureLoginUrl { url } => {
                assert_eq!(url, "http://my-org.my.salesforce.com");
            }
            other => panic!("expected InsecureLoginUrl, got {other:?}"),
        }
    }

    #[test]
    fn login_url_without_a_scheme_is_a_url_error() {
        let err = require_secure_login_url("my-org.my.salesforce.com").unwrap_err();
        assert!(matches!(err, AuthError::Url(_)), "got {err:?}");
    }

    #[test]
    fn cache_expiry_takes_the_shorter_of_expires_in_and_configured_ttl() {
        let ttl = Duration::from_secs(300);

        // Server advertises longer than the caller configured: the
        // caller's shorter window wins. The lower bound is what pins the
        // unit: `expires_in` read as milliseconds, or zeroed, would
        // land far below it; the short case's upper bound is what
        // catches it being ignored.
        let before = Instant::now();
        let long = response("https://x", Some(7200)).cache_expiry(ttl);
        assert!(long >= before + ttl);
        assert!(long <= Instant::now() + ttl);

        // Server advertises shorter: the server's window wins.
        let before = Instant::now();
        let short = response("https://x", Some(30)).cache_expiry(ttl);
        assert!(short >= before + Duration::from_secs(30));
        assert!(short <= Instant::now() + Duration::from_secs(30));
    }

    #[test]
    fn cache_expiry_survives_an_absurd_expires_in() {
        // A hostile or broken endpoint can return any u64; the resulting
        // instant must not overflow the caller's task.
        let expiry = response("https://x", Some(u64::MAX)).cache_expiry(Duration::from_secs(300));
        assert!(expiry <= Instant::now() + Duration::from_secs(300));
    }

    #[test]
    fn cache_expiry_saturates_an_unbounded_ttl() {
        // `Duration::MAX` is "never expire locally", which must not
        // collapse into "expired now" because the instant is out of range.
        // The caller's TTL is the input that can overflow: `expires_in`
        // is clamped to it first, so the pair together is the worst case.
        let a_year = Duration::from_secs(365 * 24 * 60 * 60);
        let expiry = response("https://x", None).cache_expiry(Duration::MAX);
        assert!(expiry >= Instant::now() + a_year);
        let expiry = response("https://x", Some(u64::MAX)).cache_expiry(Duration::MAX);
        assert!(expiry >= Instant::now() + a_year);
    }

    #[test]
    fn refresh_margin_is_the_fixed_margin_or_half_a_shorter_ttl() {
        assert_eq!(refresh_margin(Duration::from_secs(1800)), EXPIRY_MARGIN);
        assert_eq!(refresh_margin(Duration::from_secs(120)), EXPIRY_MARGIN);
        assert_eq!(refresh_margin(Duration::MAX), EXPIRY_MARGIN);
        assert_eq!(
            refresh_margin(Duration::from_secs(30)),
            Duration::from_secs(15)
        );
        assert_eq!(refresh_margin(Duration::ZERO), Duration::ZERO);
    }

    use crate::test_support::Capture;

    #[tokio::test]
    async fn a_non_oauth_error_body_is_logged_by_shape_only() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        // An intermediary's error page can echo the form it was sent,
        // credentials included, so the event records only what tells a
        // proxy page from a Salesforce answer: status, content type and
        // length.
        let server = wiremock::MockServer::start().await;
        let body = "<html>proxy error: upstream token=LEAKED_SECRET</html>";
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(502).set_body_raw(body, "text/html"))
            .mount(&server)
            .await;

        let recording = Capture::record();

        let http = token_client_builder().build().unwrap();
        let err = exchange(
            &http,
            &server.uri(),
            &[("grant_type", "refresh_token")],
            ClientAuth::Form,
            GrantReplay::Never,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AuthError::UnexpectedResponse { status: 502 }));

        let lines = recording.lines();
        let event = lines
            .iter()
            .find(|line| line.starts_with("cirrus_auth::token_endpoint TRACE"))
            .unwrap_or_else(|| {
                panic!("no TRACE event under cirrus_auth::token_endpoint in {lines:?}")
            });
        assert!(!event.contains("LEAKED_SECRET"), "{event}");
        for expected in [
            "status=502",
            "content_type=\"text/html\"",
            &format!("body_len={}", body.len()),
        ] {
            assert!(event.contains(expected), "missing {expected} in {event}");
        }
    }

    #[test]
    fn a_client_that_fails_to_build_is_an_http_client_error() {
        // An invalid default header value is reported when the client is
        // built, before any request exists.
        let err = finish_client(token_client_builder().user_agent("line\nbreak")).unwrap_err();
        assert!(
            matches!(err, AuthError::HttpClient(ref e) if e.is_builder()),
            "{err:?}"
        );
        assert_eq!(err.to_string(), "failed to construct HTTP client");
        assert!(!err.is_transient());
    }

    #[tokio::test]
    async fn token_client_builder_keeps_the_no_redirect_policy() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(307).insert_header("Location", "/elsewhere"))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/elsewhere"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let http = token_client_builder().build().unwrap();
        let response = http
            .post(format!("{}/services/oauth2/token", server.uri()))
            .form(&[("grant_type", "refresh_token")])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 307);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn token_client_builder_ignores_an_ambient_proxy() {
        // The variable is process-wide; nextest runs each test in its
        // own process, which is what makes setting it safe. Under a
        // threaded runner the test is a no-op.
        if std::env::var_os("NEXTEST").is_none() {
            return;
        }
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        // A port nothing listens on.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        // SAFETY: nextest runs this test in its own process (checked
        // above), and the variables are set before the mock server or
        // any other thread of that process exists, so nothing reads the
        // environment while it is modified.
        unsafe {
            std::env::set_var("HTTP_PROXY", format!("http://127.0.0.1:{closed}"));
            std::env::remove_var("NO_PROXY");
            std::env::remove_var("no_proxy");
        }
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let url = format!("{}/services/oauth2/token", server.uri());

        let err = reqwest::Client::new().post(&url).send().await.unwrap_err();
        assert!(err.is_connect(), "stock client ignored HTTP_PROXY: {err:?}");

        let http = token_client_builder().build().unwrap();
        let response = http.post(&url).send().await.unwrap();
        assert_eq!(response.status().as_u16(), 200);
    }

    // The two tests below point the system-store lookup at paths that
    // hold nothing. They run on Linux only: rustls-native-certs reads
    // `SSL_CERT_FILE` / `SSL_CERT_DIR` there, while the macOS and Windows
    // verifiers read a platform store no variable empties. Both set
    // process-wide variables, so they are no-ops under a threaded runner.

    /// The premise of the `bundled-roots` feature: with the default
    /// backend, a host with no system CA bundle cannot build a client at
    /// all, since the platform verifier is constructed eagerly and
    /// refuses an empty root store.
    #[test]
    #[cfg(all(
        unix,
        not(target_vendor = "apple"),
        feature = "rustls",
        not(any(
            feature = "native-tls",
            feature = "native-tls-vendored",
            feature = "bundled-roots"
        ))
    ))]
    fn an_empty_system_store_fails_the_default_client() {
        if std::env::var_os("NEXTEST").is_none() {
            return;
        }
        // SAFETY: nextest runs this test in its own process (checked
        // above), and the variables are set before any other thread of
        // that process exists, so nothing reads the environment while it
        // is modified.
        unsafe {
            std::env::set_var("SSL_CERT_FILE", "/nonexistent/cirrus-no-roots.pem");
            std::env::set_var("SSL_CERT_DIR", "/nonexistent/cirrus-no-roots");
        }
        let err = token_client_builder().build().unwrap_err();
        assert!(err.is_builder(), "{err:?}");
        let mut chain = Vec::new();
        let mut source: Option<&dyn std::error::Error> = Some(&err);
        while let Some(e) = source {
            chain.push(e.to_string());
            source = e.source();
        }
        assert!(
            chain
                .iter()
                .any(|m| m.contains("No CA certificates were loaded from the system")),
            "{chain:?}"
        );
    }

    #[test]
    #[cfg(all(unix, not(target_vendor = "apple"), feature = "bundled-roots"))]
    fn bundled_roots_survive_an_empty_system_store() {
        if std::env::var_os("NEXTEST").is_none() {
            return;
        }
        // SAFETY: nextest runs this test in its own process (checked
        // above), and the variables are set before any other thread of
        // that process exists, so nothing reads the environment while it
        // is modified.
        unsafe {
            std::env::set_var("SSL_CERT_FILE", "/nonexistent/cirrus-no-roots.pem");
            std::env::set_var("SSL_CERT_DIR", "/nonexistent/cirrus-no-roots");
        }
        token_client_builder().build().unwrap();
    }
}
