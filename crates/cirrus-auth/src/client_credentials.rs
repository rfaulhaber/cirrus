//! OAuth 2.0 Client Credentials grant for server-to-server integrations.
//!
//! The client app trades its `consumer_key`/`consumer_secret` for an access
//! token tied to a pre-configured integration user on the External Client
//! App / Connected App. Per RFC 6749 §4.4 this grant is for confidential
//! clients only — there is no public-client variant — so `consumer_secret`
//! is mandatory.
//!
//! ## Client authentication
//!
//! The consumer key and secret travel in an `Authorization: Basic`
//! header (RFC 6749 §2.3.1), and the form body carries only
//! `grant_type=client_credentials`. Salesforce documents both placements
//! and recommends the header "for added security": proxies and gateways
//! that log request bodies routinely mask `Authorization` and nothing
//! else. The header is the Base64 of `client_id:client_secret`, as the
//! Help page spells it out.
//!
//! (<https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_client_credentials_flow.htm&type=5>)
//!
//! ## Salesforce-specific configuration
//!
//! Beyond the standard OAuth wire shape, Salesforce requires the connected
//! app's admin to designate a "Run As" user. That happens entirely on the
//! org side; the SDK has nothing to configure for it. If the connected app
//! is not set up with a run-as user, the token endpoint returns
//! `invalid_client` or `invalid_grant`, which surface as
//! [`AuthError::OAuth`].
//!
//! ## My Domain URL is mandatory
//!
//! Per the Salesforce help docs ("OAuth 2.0 Client Credentials Flow for
//! Server-to-Server Integration"): *"For this flow, requests to
//! `https://login.salesforce.com` and `https://test.salesforce.com` aren't
//! supported. Use your My Domain URL instead."* The builder therefore has
//! no `PRODUCTION_LOGIN_URL`/`SANDBOX_LOGIN_URL` defaults — `login_url` is
//! required and must be the org's My Domain (e.g.
//! `https://my-org.my.salesforce.com`). Either shared host is refused at
//! [`build`](ClientCredentialsAuthBuilder::build) with
//! [`AuthError::InvalidArgument`], because the token endpoint would only
//! answer `invalid_grant`, a code Salesforce lists a dozen causes for.
//!
//! ## No refresh token
//!
//! Per RFC 6749 §4.4.3, the Client Credentials grant does not issue a
//! refresh token. Token rotation is handled by re-running the grant when
//! the local TTL elapses; semantics match [`crate::jwt::JwtAuth`],
//! including single-flight minting shared with queued callers, the
//! fallback to a still-valid cached token when a refresh inside the
//! margin fails transiently, and the bounded retry of the token request.

use crate::AuthSession;
use crate::dpop::DpopKey;
use crate::error::{AuthError, AuthResult};
use crate::mint::MintState;
use crate::token_endpoint::{
    ClientAuth, GrantReplay, HttpClientConfig, check_instance_url, exchange, normalize_url,
    require_dpop_token_type, require_secure_login_url,
};
use async_trait::async_trait;
use std::borrow::Cow;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

/// Default cache TTL for an access token after it's issued.
const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(30 * 60);

/// The shared login hosts Salesforce documents as unsupported for this
/// grant.
const UNSUPPORTED_LOGIN_HOSTS: [&str; 2] = ["login.salesforce.com", "test.salesforce.com"];

/// Refuses a login URL on either shared host. The token endpoint there
/// answers `invalid_grant` on the first mint, which names neither the
/// host nor the fix; refusing at build time does both.
fn require_my_domain_login_url(url: &str) -> AuthResult<()> {
    let host = url::Url::parse(url)?
        .host_str()
        .map(str::to_ascii_lowercase);
    if host
        .as_deref()
        .is_some_and(|host| UNSUPPORTED_LOGIN_HOSTS.contains(&host))
    {
        return Err(AuthError::InvalidArgument {
            name: "login_url",
            reason: format!(
                "{url} is not supported by the client credentials flow; use the org's My Domain \
                 URL, such as https://MyDomainName.my.salesforce.com"
            ),
        });
    }
    Ok(())
}

/// Client-credentials-grant auth session.
///
/// Construct via [`ClientCredentialsAuth::builder`].
pub struct ClientCredentialsAuth {
    consumer_key: String,
    consumer_secret: String,
    login_url: String,
    instance_url: String,
    token_ttl: Duration,
    dpop: Option<DpopKey>,
    http: reqwest::Client,
    state: RwLock<MintState>,
}

impl std::fmt::Debug for ClientCredentialsAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Omit consumer_key and consumer_secret — both are credentials.
        f.debug_struct("ClientCredentialsAuth")
            .field("login_url", &self.login_url)
            .field("instance_url", &self.instance_url)
            .field("token_ttl", &self.token_ttl)
            .field("dpop", &self.dpop)
            .finish_non_exhaustive()
    }
}

impl ClientCredentialsAuth {
    /// Begins constructing a [`ClientCredentialsAuth`].
    ///
    /// Client-credentials grant (RFC 6749 §4.4): server-to-server flow
    /// where the connected app's consumer key + secret are exchanged
    /// directly for an access token, no user context. The connected
    /// app's "Run As" user determines record-level visibility.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use cirrus_auth::ClientCredentialsAuth;
    /// use std::sync::Arc;
    ///
    /// # fn example() -> Result<(), cirrus_auth::AuthError> {
    /// let auth = ClientCredentialsAuth::builder()
    ///     .consumer_key("3MVG9...")
    ///     .consumer_secret("28A2...")
    ///     .login_url("https://my-org.my.salesforce.com")
    ///     .instance_url("https://my-org.my.salesforce.com")
    ///     .build()?;
    /// // Wrap as Arc<dyn AuthSession> and hand to a Cirrus client.
    /// let _shared = Arc::new(auth);
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> ClientCredentialsAuthBuilder {
        ClientCredentialsAuthBuilder::default()
    }

    async fn mint_token(&self) -> AuthResult<crate::mint::CachedToken> {
        tracing::info!(
            target: "cirrus_auth::mint",
            flow = "client-credentials",
            login_url = %self.login_url,
            "minting fresh access token",
        );
        // The credentials travel in the Basic header, so the form carries
        // only the grant type; Salesforce ignores the header when the
        // body repeats the pair.
        let body = [("grant_type", "client_credentials")];
        let client_auth = ClientAuth::Basic {
            client_id: &self.consumer_key,
            client_secret: &self.consumer_secret,
        };

        let token = exchange(
            &self.http,
            &self.login_url,
            &body,
            client_auth,
            GrantReplay::Safe,
            self.dpop.as_ref(),
        )
        .await?;
        require_dpop_token_type(&token, self.dpop.as_ref())?;
        check_instance_url(&self.instance_url, &token)?;

        Ok(crate::mint::CachedToken::from_response(
            token,
            self.token_ttl,
        ))
    }
}

#[async_trait]
impl AuthSession for ClientCredentialsAuth {
    async fn access_token(&self) -> AuthResult<Cow<'_, str>> {
        // Taken before any lock: the read lock below queues behind an
        // in-flight mint, so the start time is what tells a caller, under
        // the write lock, that a completed mint was concurrent with it and
        // that its outcome is this caller's too.
        let started = Instant::now();

        // Fast path — read lock, return the cached token while it is fresh.
        if let Some(token) = self.state.read().await.fresh_token() {
            return Ok(Cow::Owned(token));
        }

        // Slow path — write lock, then share rather than repeat.
        let mut guard = self.state.write().await;
        if let Some(outcome) = guard.shared_outcome(started) {
            return outcome.map(Cow::Owned);
        }
        let minted = self.mint_token().await;
        guard.record("client-credentials", minted).map(Cow::Owned)
    }

    fn instance_url(&self) -> &str {
        &self.instance_url
    }

    async fn invalidate(&self, stale_token: &str) {
        self.state
            .write()
            .await
            .invalidate_if_matches("client-credentials", stale_token);
    }

    fn dpop(&self) -> Option<&DpopKey> {
        self.dpop.as_ref()
    }
}

/// Builder for [`ClientCredentialsAuth`].
#[derive(Default)]
pub struct ClientCredentialsAuthBuilder {
    consumer_key: Option<String>,
    consumer_secret: Option<String>,
    login_url: Option<String>,
    instance_url: Option<String>,
    token_ttl: Option<Duration>,
    dpop: Option<DpopKey>,
    http: HttpClientConfig,
}

impl std::fmt::Debug for ClientCredentialsAuthBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCredentialsAuthBuilder")
            .field("consumer_key", &self.consumer_key.is_some())
            .field("consumer_secret", &self.consumer_secret.is_some())
            .field("login_url", &self.login_url)
            .field("instance_url", &self.instance_url)
            .field("token_ttl", &self.token_ttl)
            .field("dpop", &self.dpop)
            .finish_non_exhaustive()
    }
}

impl ClientCredentialsAuthBuilder {
    /// Connected App's Consumer Key (Client ID). Required.
    pub fn consumer_key(mut self, key: impl Into<String>) -> Self {
        self.consumer_key = Some(key.into());
        self
    }

    /// Connected App's Consumer Secret (Client Secret). Required —
    /// Client Credentials is a confidential-client-only grant.
    pub fn consumer_secret(mut self, secret: impl Into<String>) -> Self {
        self.consumer_secret = Some(secret.into());
        self
    }

    /// Login URL — the host serving `/services/oauth2/token`. Required;
    /// must be the org's My Domain URL (e.g.
    /// `https://my-org.my.salesforce.com`). Salesforce explicitly rejects
    /// this flow at `https://login.salesforce.com` and
    /// `https://test.salesforce.com`, so [`build`](Self::build) refuses
    /// both with [`AuthError::InvalidArgument`]. Must be `https` (loopback
    /// hosts excepted, for local test servers).
    pub fn login_url(mut self, url: impl Into<String>) -> Self {
        self.login_url = Some(url.into());
        self
    }

    /// REST instance URL — the org's My Domain. Required. Must match the
    /// `instance_url` returned by the token-exchange response (compared
    /// after trailing slashes are trimmed, ignoring ASCII case).
    pub fn instance_url(mut self, url: impl Into<String>) -> Self {
        self.instance_url = Some(url.into());
        self
    }

    /// Upper bound on how long an access token is cached before
    /// re-minting. Defaults to 30 minutes. Raising it does not extend a
    /// token past a shorter `expires_in` advertised by the token
    /// endpoint, which always wins.
    ///
    /// A token is re-minted ahead of that bound by a refresh margin of
    /// 60 seconds, or half the TTL when the TTL is under two minutes, so
    /// a 30-second TTL caches for 15 seconds rather than for nothing.
    /// `Duration::ZERO` disables caching and mints on every call;
    /// `Duration::MAX` keeps the token until
    /// [`invalidate`](crate::AuthSession::invalidate) clears it.
    pub fn token_ttl(mut self, ttl: Duration) -> Self {
        self.token_ttl = Some(ttl);
        self
    }

    /// Binds the access tokens this flow mints to `key` (DPoP, RFC 9449),
    /// as a "Require DPoP" app demands.
    ///
    /// Every token request then carries a proof signed by the key, and a
    /// token the endpoint issues without `token_type: DPoP` fails the mint
    /// with [`AuthError::TokenTypeMismatch`]. The session reports the key
    /// through [`AuthSession::dpop`] so clients can sign their requests
    /// with it.
    ///
    /// Use one key per app and user, loaded the same way in every process
    /// that mints for them: a process with another key may take the
    /// session from the others, as it does for the JWT Bearer flow.
    pub fn dpop(mut self, key: DpopKey) -> Self {
        self.dpop = Some(key);
        self
    }

    /// Supplies a pre-configured `reqwest::Client`. Useful for sharing a
    /// connection pool.
    ///
    /// The client built by default applies connect and request timeouts,
    /// uses no proxy and refuses to follow redirects, so a redirect cannot replay the
    /// consumer secret to another host. A client supplied here replaces
    /// those defaults wholesale, the timeout setters included; start from
    /// [`token_client_builder`](crate::token_client_builder) to keep them
    /// while adding settings.
    ///
    /// A token request that fails to connect, is lost in transit or is
    /// answered with a 429 or 5xx is retried up to twice, 250 ms then
    /// 500 ms later; the grant has no side effect to duplicate. A mint can
    /// therefore take up to three request timeouts.
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http.client = Some(client);
        self
    }

    /// Sets the connect-phase timeout of the token-endpoint client this
    /// builder creates. Defaults to
    /// [`DEFAULT_TOKEN_CONNECT_TIMEOUT`](crate::DEFAULT_TOKEN_CONNECT_TIMEOUT);
    /// `None` waits indefinitely for a connection.
    ///
    /// Ignored when [`http_client`](Self::http_client) supplies a client.
    pub fn connect_timeout(mut self, timeout: impl Into<Option<Duration>>) -> Self {
        self.http.connect_timeout = Some(timeout.into());
        self
    }

    /// Sets the deadline for each token request the client this builder
    /// creates sends, from dispatch until the whole response has arrived.
    /// Defaults to
    /// [`DEFAULT_TOKEN_REQUEST_TIMEOUT`](crate::DEFAULT_TOKEN_REQUEST_TIMEOUT);
    /// `None` removes the bound, and a token endpoint that accepts the
    /// connection and never answers then stalls the call indefinitely.
    /// Each retry of the request gets its own deadline.
    ///
    /// Ignored when [`http_client`](Self::http_client) supplies a client.
    pub fn request_timeout(mut self, timeout: impl Into<Option<Duration>>) -> Self {
        self.http.request_timeout = Some(timeout.into());
        self
    }

    /// Finalizes the builder.
    pub fn build(self) -> AuthResult<ClientCredentialsAuth> {
        let consumer_key = self
            .consumer_key
            .ok_or(AuthError::MissingField("consumer_key"))?;
        let consumer_secret = self
            .consumer_secret
            .ok_or(AuthError::MissingField("consumer_secret"))?;
        let instance_url = normalize_url(
            &self
                .instance_url
                .ok_or(AuthError::MissingField("instance_url"))?,
        );
        let login_url = normalize_url(&self.login_url.ok_or(AuthError::MissingField("login_url"))?);
        require_secure_login_url(&login_url)?;
        require_my_domain_login_url(&login_url)?;
        let token_ttl = self.token_ttl.unwrap_or(DEFAULT_TOKEN_TTL);
        let http = self.http.into_client()?;

        Ok(ClientCredentialsAuth {
            consumer_key,
            consumer_secret,
            login_url,
            instance_url,
            token_ttl,
            dpop: self.dpop,
            http,
            state: RwLock::new(MintState::default()),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::dpop::{DPOP_HEADER, DPOP_NONCE_HEADER};
    use crate::test_support::{assert_no_key_material, proof_claims};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{body_string, header, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    fn builder_with_required_fields() -> ClientCredentialsAuthBuilder {
        ClientCredentialsAuth::builder()
            .consumer_key("consumer-key-123")
            .consumer_secret("top-secret")
            .instance_url("https://my-org.my.salesforce.com")
            .login_url("https://my-org.my.salesforce.com")
    }

    #[test]
    fn builder_requires_consumer_key() {
        let err = ClientCredentialsAuth::builder()
            .consumer_secret("s")
            .instance_url("https://x")
            .build()
            .unwrap_err();
        assert!(matches!(err, AuthError::MissingField("consumer_key")));
    }

    #[test]
    fn builder_requires_consumer_secret() {
        let err = ClientCredentialsAuth::builder()
            .consumer_key("k")
            .instance_url("https://x")
            .build()
            .unwrap_err();
        assert!(matches!(err, AuthError::MissingField("consumer_secret")));
    }

    #[test]
    fn builder_requires_instance_url() {
        let err = ClientCredentialsAuth::builder()
            .consumer_key("k")
            .consumer_secret("s")
            .login_url("https://x")
            .build()
            .unwrap_err();
        assert!(matches!(err, AuthError::MissingField("instance_url")));
    }

    #[test]
    fn builder_requires_login_url() {
        // Salesforce rejects Client Credentials at login.salesforce.com /
        // test.salesforce.com — there's no safe default, so the builder
        // must demand a My Domain URL up front.
        let err = ClientCredentialsAuth::builder()
            .consumer_key("k")
            .consumer_secret("s")
            .instance_url("https://x")
            .build()
            .unwrap_err();
        assert!(matches!(err, AuthError::MissingField("login_url")));
    }

    #[test]
    fn builder_rejects_the_shared_login_hosts() {
        // SOURCE: https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_client_credentials_flow.htm&type=5
        // (release 264): "For this flow, requests to
        // https://login.salesforce.com and https://test.salesforce.com
        // aren't supported. Use your My Domain URL instead." The endpoint
        // would answer `invalid_grant`, one of thirteen causes behind that
        // code, so the builder refuses the hosts up front.
        for url in [
            "https://login.salesforce.com",
            "https://test.salesforce.com/",
            "https://Login.Salesforce.com",
        ] {
            let err = builder_with_required_fields()
                .login_url(url)
                .build()
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    AuthError::InvalidArgument {
                        name: "login_url",
                        ..
                    }
                ),
                "{url}: {err:?}"
            );
            assert!(err.to_string().contains("My Domain"), "{url}: {err}");
        }
    }

    #[test]
    fn builder_strips_trailing_slashes_on_login_and_instance_url() {
        let auth = builder_with_required_fields()
            .instance_url("https://my-org.my.salesforce.com//")
            .login_url("https://my-org.my.salesforce.com/")
            .build()
            .unwrap();
        assert_eq!(auth.instance_url(), "https://my-org.my.salesforce.com");
        assert_eq!(auth.login_url, "https://my-org.my.salesforce.com");
    }

    #[tokio::test]
    async fn mint_authenticates_with_a_basic_header_and_caches() {
        // SOURCE: https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_client_credentials_flow.htm&type=5
        // (release 264): "for added security, put your client credentials
        // in a Basic authorization header. ... the client_id is appended
        // to the client_secret in the format client_id:client_secret, and
        // the resulting value is Base64-encoded. ... If you use this
        // format, the grant_type is the only required parameter in the
        // request body." The exact-body matcher pins that neither
        // credential is also in the form, where it would make the
        // endpoint ignore the header.
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .and(header(
                "authorization",
                format!("Basic {}", STANDARD.encode("consumer-key-123:top-secret")),
            ))
            .and(body_string("grant_type=client_credentials"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "00DXX!ACCESS",
                    "instance_url": "https://my-org.my.salesforce.com",
                    "token_type": "Bearer",
                    "id": "https://login.salesforce.com/id/00DXX/005XX",
                })),
            })
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();

        let t1 = auth.access_token().await.unwrap();
        assert_eq!(&*t1, "00DXX!ACCESS");
        let t2 = auth.access_token().await.unwrap();
        assert_eq!(&*t2, "00DXX!ACCESS");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_failed_mint() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({
                        "error": "invalid_client",
                        "error_description": "invalid client credentials"
                    }))
                    .set_delay(Duration::from_millis(100)),
            )
            .mount(&server)
            .await;

        let auth = Arc::new(
            builder_with_required_fields()
                .login_url(server.uri())
                .build()
                .unwrap(),
        );
        let callers: Vec<_> = (0..6)
            .map(|_| {
                let auth = Arc::clone(&auth);
                tokio::spawn(async move { auth.access_token().await.map(Cow::into_owned) })
            })
            .collect();
        for caller in callers {
            let outcome = caller.await.unwrap();
            assert!(
                matches!(outcome, Err(AuthError::OAuth { ref error, .. }) if error == "invalid_client"),
                "every caller shares the failed mint's outcome, got {outcome:?}"
            );
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn transient_failure_inside_the_margin_falls_back_to_the_cached_token() {
        // An advertised lifetime shorter than the refresh margin puts the
        // cached token inside the margin the moment it is minted: still
        // valid at Salesforce, but due for a proactive refresh. When that
        // refresh hits a 503, the request must go out with the token
        // Salesforce would still accept rather than fail on a
        // token-endpoint blip.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "00DXX!FIRST",
                "instance_url": "https://my-org.my.salesforce.com",
                "expires_in": 30,
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();
        assert_eq!(&*auth.access_token().await.unwrap(), "00DXX!FIRST");
        let fallback = auth.access_token().await;
        assert!(
            matches!(fallback.as_deref(), Ok("00DXX!FIRST")),
            "expected the still-valid cached token, got {fallback:?}"
        );
    }

    #[tokio::test]
    async fn oauth_failure_inside_the_margin_is_not_masked_by_the_cached_token() {
        // A revoked credential has to surface even while a cached token
        // is still technically valid; only transient failures fall back.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "00DXX!FIRST",
                "instance_url": "https://my-org.my.salesforce.com",
                "expires_in": 30,
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "invalid client credentials"
            })))
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();
        assert_eq!(&*auth.access_token().await.unwrap(), "00DXX!FIRST");
        let err = auth.access_token().await.unwrap_err();
        assert!(
            matches!(err, AuthError::OAuth { ref error, .. } if error == "invalid_client"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn expired_cache_remints_token() {
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "tok",
                    "instance_url": "https://my-org.my.salesforce.com"
                })),
            })
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .token_ttl(Duration::ZERO)
            .build()
            .unwrap();

        let _ = auth.access_token().await.unwrap();
        let _ = auth.access_token().await.unwrap();
        let _ = auth.access_token().await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn token_within_refresh_margin_is_treated_as_expired() {
        // An advertised lifetime shorter than the 60s refresh margin
        // means every cached token is already inside its refresh window,
        // so each call re-mints. 30s < 60s, so this is deterministic
        // without sleeping.
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "tok",
                    "instance_url": "https://my-org.my.salesforce.com",
                    "expires_in": 30
                })),
            })
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();

        let _ = auth.access_token().await.unwrap();
        let _ = auth.access_token().await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn invalidate_clears_the_cache_only_for_the_token_it_is_given() {
        // `invalidate` is a compare-and-swap on this flow's own cache: a
        // stale token that is not the cached one leaves the cache alone
        // (a concurrent caller may just have minted the cached one), and
        // the cached one forces exactly one re-mint.
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "00DXX!ACCESS",
                    "instance_url": "https://my-org.my.salesforce.com",
                })),
            })
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();
        let cached = auth.access_token().await.unwrap().into_owned();
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        auth.invalidate("not-the-cached-token").await;
        assert_eq!(&*auth.access_token().await.unwrap(), cached);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a non-matching invalidate is a no-op"
        );

        auth.invalidate(&cached).await;
        assert_eq!(&*auth.access_token().await.unwrap(), cached);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "a matching invalidate forces one re-mint"
        );
        auth.access_token().await.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "the re-minted token is cached again"
        );
    }

    #[tokio::test]
    async fn an_advertised_lifetime_longer_than_the_margin_caches_the_token() {
        // SOURCE: RFC 6749 §5.1, `expires_in` is "the lifetime in seconds
        // of the access token". An hour-long token under the default TTL
        // is served from the cache; read as milliseconds, or zeroed, it
        // would sit inside the refresh margin and be re-minted every call.
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "00DXX!ACCESS",
                    "instance_url": "https://my-org.my.salesforce.com",
                    "expires_in": 3600,
                })),
            })
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();
        auth.access_token().await.unwrap();
        auth.access_token().await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_unbounded_token_ttl_caches_the_token() {
        // `Duration::MAX` means "never expire locally": the token stays
        // cached until it is invalidated. It must not collapse into "mint
        // on every call" because the expiry instant is unrepresentable.
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "tok",
                    "instance_url": "https://my-org.my.salesforce.com"
                })),
            })
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .token_ttl(Duration::MAX)
            .build()
            .unwrap();

        let _ = auth.access_token().await.unwrap();
        let _ = auth.access_token().await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_ttl_shorter_than_the_fixed_margin_still_caches_for_half_of_it() {
        // A 30-second TTL caches for 15 seconds and refreshes 15 seconds
        // early, rather than treating every freshly minted token as
        // already inside a 60-second margin and minting on every call.
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "tok",
                    "instance_url": "https://my-org.my.salesforce.com"
                })),
            })
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .token_ttl(Duration::from_secs(30))
            .build()
            .unwrap();

        let _ = auth.access_token().await.unwrap();
        let _ = auth.access_token().await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn shorter_server_expires_in_wins_over_configured_ttl() {
        // The response advertises a 1-second lifetime while the configured
        // TTL is the 30-minute default. The short server-advertised lifetime
        // must win, putting the token immediately inside the refresh margin
        // so it re-mints on every call.
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "tok",
                    "instance_url": "https://my-org.my.salesforce.com",
                    "expires_in": 1
                })),
            })
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            // Default 30-minute TTL — would otherwise cache for the whole run.
            .build()
            .unwrap();

        let _ = auth.access_token().await.unwrap();
        let _ = auth.access_token().await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn longer_server_expires_in_does_not_extend_configured_ttl() {
        // The mirror case: the endpoint advertises two hours while the
        // caller pinned the cache to 30 seconds because the org's session
        // policy is short. Honouring the server value would keep shipping
        // a dead token until the advertised lifetime elapsed, so the
        // configured bound has to win.
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "tok",
                    "instance_url": "https://my-org.my.salesforce.com",
                    "expires_in": 7200
                })),
            })
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            // Caches nothing, so the advertised two hours would be the
            // only thing keeping the token alive.
            .token_ttl(Duration::ZERO)
            .build()
            .unwrap();

        let _ = auth.access_token().await.unwrap();
        let _ = auth.access_token().await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn builder_rejects_cleartext_login_url() {
        let err = builder_with_required_fields()
            .login_url("http://my-org.my.salesforce.com")
            .build()
            .unwrap_err();
        assert!(matches!(err, AuthError::InsecureLoginUrl { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn invalid_client_surfaces_oauth_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "client identifier invalid"
            })))
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();

        let err = auth.access_token().await.unwrap_err();
        match err {
            AuthError::OAuth {
                error,
                error_description,
            } => {
                assert_eq!(error, "invalid_client");
                assert!(error_description.is_some());
            }
            other => panic!("expected OAuth error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn instance_url_mismatch_is_an_auth_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok",
                "instance_url": "https://wrong-org.my.salesforce.com"
            })))
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();

        let err = auth.access_token().await.unwrap_err();
        assert!(
            matches!(err, AuthError::InstanceUrlMismatch { .. }),
            "{err:?}"
        );
    }

    // The DPoP tests stub the answers a "Require DPoP" app gave the live
    // probe (`results-required-2026-12-17T22-11-26-496Z.json`): a proof
    // without the nonce is answered `400 use_dpop_nonce` with the nonce in
    // a `DPoP-Nonce` header, and an issued token is `token_type: "DPoP"`.

    /// Throwaway test-only key. No security value.
    const TEST_EC_PEM: &[u8] = include_bytes!("../tests/fixtures/test_ec_p256_key.pem");
    const TEST_EC_THUMBPRINT: &str = "6augCI1zTk82ehCFY7H6Tb_gfEA2w_gDfq4uIGrOWQE";

    fn dpop_key() -> DpopKey {
        DpopKey::from_pem_bytes(TEST_EC_PEM).unwrap()
    }

    fn basic_header() -> String {
        format!("Basic {}", STANDARD.encode("consumer-key-123:top-secret"))
    }

    fn token_answer(token_type: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "00DXX!ACCESS",
            "instance_url": "https://my-org.my.salesforce.com",
            "token_type": token_type,
        }))
    }

    /// Answers the first request with the nonce challenge and every later
    /// one with a DPoP-bound token.
    async fn mount_challenge_then_dpop_token(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(
                ResponseTemplate::new(400)
                    .insert_header(DPOP_NONCE_HEADER, "n1")
                    .set_body_json(serde_json::json!({
                        "error": "use_dpop_nonce",
                        "error_description": "authorization server requires nonce in DPoP proof",
                    })),
            )
            .up_to_n_times(1)
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(token_answer("DPoP"))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn client_credentials_with_dpop_mints_a_bound_token() {
        let server = MockServer::start().await;
        mount_challenge_then_dpop_token(&server).await;
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .dpop(dpop_key())
            .build()
            .unwrap();

        assert_eq!(&*auth.access_token().await.unwrap(), "00DXX!ACCESS");
        assert_eq!(
            auth.dpop().map(DpopKey::thumbprint),
            Some(TEST_EC_THUMBPRINT)
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(proof_claims(&requests[0]).get("nonce"), None);
        assert_eq!(proof_claims(&requests[1])["nonce"], "n1");
        for request in &requests {
            assert_eq!(
                request
                    .headers
                    .get("authorization")
                    .unwrap()
                    .to_str()
                    .unwrap(),
                basic_header()
            );
        }

        assert_eq!(&*auth.access_token().await.unwrap(), "00DXX!ACCESS");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn client_credentials_without_dpop_reports_none_and_sends_no_header() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(token_answer("Bearer"))
            .mount(&server)
            .await;
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();

        assert!(auth.dpop().is_none());
        assert_eq!(&*auth.access_token().await.unwrap(), "00DXX!ACCESS");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].headers.get(DPOP_HEADER).is_none());
    }

    #[tokio::test]
    async fn invalidate_then_mint_sends_the_cached_nonce() {
        let server = MockServer::start().await;
        mount_challenge_then_dpop_token(&server).await;
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .dpop(dpop_key())
            .build()
            .unwrap();

        let token = auth.access_token().await.unwrap().into_owned();
        auth.invalidate(&token).await;
        auth.access_token().await.unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 3, "the re-mint needs no challenge");
        assert_eq!(proof_claims(&requests[2])["nonce"], "n1");
    }

    #[tokio::test]
    async fn client_credentials_with_dpop_refuses_a_bearer_token_type() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(token_answer("Bearer"))
            .mount(&server)
            .await;
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .dpop(dpop_key())
            .build()
            .unwrap();

        // The refused token is not cached, so the second call asks again.
        for _ in 0..2 {
            let err = auth.access_token().await.unwrap_err();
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
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[test]
    fn debug_of_a_dpop_flow_prints_no_key_material() {
        let builder = builder_with_required_fields().dpop(dpop_key());
        let builder_debug = format!("{builder:?}");
        let auth_debug = format!("{:?}", builder.build().unwrap());
        for debug in [builder_debug, auth_debug] {
            assert!(debug.contains(TEST_EC_THUMBPRINT), "{debug}");
            assert_no_key_material(&debug, TEST_EC_PEM);
            assert!(!debug.contains("top-secret"), "{debug}");
        }
    }

    /// Counts invocations and returns a fixed response. Same shape as the
    /// JWT/Refresh tests' helpers; duplicated to keep test modules
    /// self-contained.
    struct CountingResponder {
        hits: Arc<AtomicUsize>,
        response: ResponseTemplate,
    }

    impl Respond for CountingResponder {
        fn respond(&self, _: &Request) -> ResponseTemplate {
            self.hits.fetch_add(1, Ordering::SeqCst);
            self.response.clone()
        }
    }
}
