//! OAuth 2.0 Refresh Token grant for long-lived Salesforce sessions.
//!
//! Several Salesforce OAuth flows hand back a `refresh_token` alongside
//! the initial access token. This module wraps that grant in an
//! [`AuthSession`] so the rest of the SDK doesn't care which flow
//! originally produced the refresh token.
//!
//! ## Refresh token lifetime
//!
//! How long a refresh token keeps working is an org policy, not a
//! property of the token. The connected app's `refreshTokenPolicy` is a
//! required setting with four options: `infinite` (the default — valid
//! until revoked), `zero`, a fixed `specific_lifetime:n:HOURS|DAYS|MONTHS`,
//! or a sliding `specific_inactivity:n:HOURS|DAYS|MONTHS` window. So a
//! refresh token can also die by exceeding its lifetime, by going unused
//! past the inactivity window, or — under Refresh Token Rotation — by
//! being superseded.
//!
//! All of those surface identically: the grant fails with
//! [`AuthError::OAuth`] carrying `invalid_grant`. Callers that were queued
//! behind the failing grant share that outcome instead of presenting the
//! dead token in turn, but the session records no terminal state, so a
//! later call retries the same doomed grant. Treat a persistent
//! `invalid_grant` here as "the user must re-authorize" rather than as a
//! transient fault, and alert on it.
//!
//! A transient failure — a transport error or a 429 / 5xx — while the
//! cached access token is inside its refresh margin but not yet expired
//! returns that token with a warning instead of failing the call. The
//! grant itself is re-sent only when the request never left the client;
//! see [`RefreshTokenAuthBuilder::http_client`].
//!
//! ## Usage
//!
//! Perform the initial OAuth exchange to obtain a `refresh_token` and
//! `instance_url`, build a [`RefreshTokenAuth`] with those values, and
//! hand it (wrapped in `Arc<dyn AuthSession>`) to a Cirrus client. New
//! access tokens are minted on demand by hitting
//! `/services/oauth2/token` with `grant_type=refresh_token`.
//!
//! ## The consumer secret
//!
//! Whether the refresh grant must carry `client_secret` is the connected
//! app's "Require Secret for Refresh Token Flow" setting
//! (`isSecretRequiredForRefreshToken` on the `ConnectedApp` metadata
//! type, or its external-client-app equivalent). It is on by default and
//! independent of the web-server flow's "Require Secret for Web Server
//! Flow", so an app that completed a PKCE code exchange without a secret
//! can still need one here. The builder sends `consumer_secret` only when
//! it is set; with the setting on and no secret, every mint fails with an
//! [`AuthError::OAuth`] from the token endpoint that names no setting.
//!
//! When the secret is set, it and the consumer key go out in an
//! `Authorization: Basic` header (RFC 6749 §2.3.1) rather than the form
//! body, which Salesforce documents for this grant and which keeps the
//! secret out of body-logging intermediaries; the body then carries only
//! `grant_type` and `refresh_token`. A public client sends `client_id`
//! in the body and no header.
//!
//! The alternative to the secret is a `client_assertion`. Give the
//! builder the private key behind the app's uploaded certificate through
//! [`RefreshTokenAuthBuilder::private_key_pem_bytes`] or its file form,
//! and every grant carries a freshly signed RS256 JWT in
//! `client_assertion` with its `client_assertion_type`, and no
//! `client_secret`. Salesforce checks the assertion only when no secret
//! is present, so the builder refuses both.
//!
//! (<https://developer.salesforce.com/docs/atlas.en-us.api_meta.meta/api_meta/meta_connectedapp.htm>,
//! <https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_refresh_token_flow.htm&type=5>)
//!
//! ## Token rotation
//!
//! Some orgs enable **Refresh Token Rotation**: each refresh-grant response
//! returns a new `refresh_token` and invalidates the one just used.
//! Rotation is server-controlled — when it is enabled the session adopts
//! each replacement transparently and keeps working. When it is disabled
//! (the default for classic Connected Apps) refresh responses carry no new
//! token and the original keeps being reused for as long as the org's
//! `refreshTokenPolicy` allows, so non-rotating orgs are unaffected.
//!
//! Adopting a rotated token in memory is enough for a process that holds
//! one session for its whole lifetime. Consumers that **persist** the
//! refresh token across restarts must register a [`RotationHandler`] via
//! [`RefreshTokenAuthBuilder::on_rotation`] to durably store each
//! replacement — otherwise a restart resurrects an already-invalidated
//! token, which the server rejects (and, under rotation, revokes the
//! entire token family, forcing re-authorization).
//!
//! Minting is cancellation-safe: the refresh exchange, rotation adoption,
//! and handler notification run in a task detached from the calling
//! future, so a caller dropped mid-refresh — a disconnected client, an
//! elapsed timeout, a losing `select!` branch — cannot strand a rotated
//! token. The replacement is still adopted and the handler still fires.
//! (Minting spawns onto the ambient Tokio runtime — already required by
//! this crate's HTTP stack — and panics outside one.)
//!
//! What the detached task does not survive is the runtime itself: Tokio
//! drops spawned tasks at their next yield when it shuts down, and a
//! process crash ends them outright, so a replacement that Salesforce has
//! already committed but the handler has not yet stored is lost either
//! way. A shutdown path should await [`RefreshTokenAuth::quiesce`] after
//! its last `access_token` call and before dropping the runtime.
//!
//! The flip side is that a detached mint holds the session's write lock
//! until it finishes, and abandoning the caller's future does not shorten
//! that. What bounds it is the token-endpoint client's own timeout, which
//! the default client sets, times the three attempts a connect failure
//! may take; callers queued behind the mint share its outcome rather than
//! minting again, so the queue adds no further grants. A client supplied
//! through [`RefreshTokenAuthBuilder::http_client`] with no timeouts of
//! its own reintroduces the unbounded case: against an endpoint that
//! accepts the connection and never answers, every concurrent
//! `access_token` and `invalidate` on this session blocks for as long as
//! the stall lasts.
//!
//! Because reusing a rotated-away token revokes the whole family, one
//! stored token must back exactly one session: share a single
//! `Arc<RefreshTokenAuth>` across clients rather than building several
//! sessions from the same token.
//!
//! ## Signing out
//!
//! [`RefreshTokenAuth::revoke`] posts the live refresh token to the
//! revocation endpoint, which also revokes the access tokens issued
//! through it, and clears the local cache. Under rotation the live token
//! is the one the session adopted last, so this is the only way to end a
//! rotated session without a handler having recorded every replacement.

use crate::AuthSession;
use crate::assertion::{
    CLIENT_ASSERTION_TYPE_JWT_BEARER, check_client_authentication, client_assertion,
    private_key_from_pem, private_key_from_pem_file,
};
use crate::dpop::DpopKey;
use crate::error::{AuthError, AuthResult};
use crate::mint::{CachedToken, MintState};
use crate::token_endpoint::{
    ClientAuth, GrantReplay, HttpClientConfig, check_instance_url, exchange, normalize_url,
    require_dpop_token_type, require_secure_login_url, revoke_at, revoke_token,
};
use async_trait::async_trait;
use camino::Utf8PathBuf;
use jsonwebtoken::EncodingKey;
use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::Instrument;

/// Salesforce production login URL — also the default token-exchange host.
pub const PRODUCTION_LOGIN_URL: &str = "https://login.salesforce.com";

/// Salesforce sandbox login URL.
pub const SANDBOX_LOGIN_URL: &str = "https://test.salesforce.com";

/// Default cache TTL for an access token after it's issued.
const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(30 * 60);

/// Interior state guarded by a single lock: the live refresh token (which
/// rotation may replace) and the cached access token with its mint
/// bookkeeping. Folding both into one lock makes rotation serialize
/// against minting — every mint reads and writes the pair through the
/// same write guard, so two refreshes can never race to rotate, and a
/// rotated-away token is never reused.
struct AuthState {
    refresh_token: String,
    mint: MintState,
}

/// Callback invoked when the session adopts a rotated refresh token.
///
/// Salesforce orgs with **Refresh Token Rotation** enabled return a new
/// `refresh_token` on every refresh and invalidate the previous one.
/// [`RefreshTokenAuth`] adopts the replacement in memory automatically;
/// register a handler when the token is **persisted** somewhere durable so
/// the stored copy tracks each rotation. Without one, a restart reuses a
/// dead token.
///
/// The handler is awaited while the session holds its internal write lock,
/// before the triggering [`access_token`](AuthSession::access_token) call
/// returns. That ordering is deliberate: persistence completes before any
/// further token use, so no request goes out on a session whose stored
/// credential is already stale. It is not a durability guarantee — a
/// crash, or a runtime shutdown, between Salesforce committing the
/// rotation and the handler's durable write still loses the replacement
/// (see [`RefreshTokenAuth::quiesce`] for the shutdown half). Two
/// consequences follow from the ordering:
///
/// - The handler **must not** call back into the same session (for example
///   [`access_token`](AuthSession::access_token)): it would deadlock on the
///   held lock.
/// - A slow handler stalls every concurrent `access_token` call for its
///   duration. Keep it quick and give durable I/O its own timeout.
///
/// The handler runs even when the `access_token` call that triggered the
/// rotation is cancelled mid-flight: the mint executes in a task detached
/// from the caller, so a dropped future cannot skip persistence. A
/// dropped runtime can; see [`RefreshTokenAuth::quiesce`].
///
/// The signature is infallible: by the time it runs the rotation has
/// already taken effect at Salesforce and cannot be undone, so there is
/// nothing for the SDK to recover from. A handler that fails to persist
/// owns that failure — log it, retry internally, or accept that a restart
/// will require re-authorization.
#[async_trait]
pub trait RotationHandler: Send + Sync {
    /// Called with the replacement refresh token each time one is adopted.
    /// The previous token is already invalid at Salesforce when this runs.
    async fn on_rotation(&self, new_refresh_token: &str);
}

/// Everything a mint needs besides the mutable [`AuthState`], bundled
/// behind one `Arc` so the slow path can move a clone into the detached
/// mint task (which must own `'static` data).
struct MintConfig {
    consumer_key: String,
    consumer_secret: Option<String>,
    client_assertion_key: Option<EncodingKey>,
    login_url: String,
    instance_url: String,
    token_ttl: Duration,
    dpop: Option<DpopKey>,
    http: reqwest::Client,
    rotation_handler: Option<Arc<dyn RotationHandler>>,
}

/// Refresh-token-grant auth session.
///
/// Construct via [`RefreshTokenAuth::builder`].
pub struct RefreshTokenAuth {
    config: Arc<MintConfig>,
    state: Arc<RwLock<AuthState>>,
}

impl std::fmt::Debug for RefreshTokenAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Omit consumer_key, consumer_secret, and the refresh/access tokens
        // held in `state` — all secrets.
        f.debug_struct("RefreshTokenAuth")
            .field("login_url", &self.config.login_url)
            .field("instance_url", &self.config.instance_url)
            .field("token_ttl", &self.config.token_ttl)
            .field("confidential", &self.config.consumer_secret.is_some())
            .field(
                "client_assertion",
                &self.config.client_assertion_key.is_some(),
            )
            .field("rotation_handler", &self.config.rotation_handler.is_some())
            .field("dpop", &self.config.dpop)
            .finish_non_exhaustive()
    }
}

impl RefreshTokenAuth {
    /// Begins constructing a [`RefreshTokenAuth`].
    ///
    /// Refresh-token grant (RFC 6749 §6): once an access token is
    /// obtained through any flow that issues a refresh token (typically
    /// Web Server with PKCE), use that refresh token to mint new access
    /// tokens for as long as the connected app's `refreshTokenPolicy`
    /// keeps it valid — see the [module docs](self) for what ends that.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use cirrus_auth::RefreshTokenAuth;
    /// use std::sync::Arc;
    ///
    /// # fn example() -> Result<(), cirrus_auth::AuthError> {
    /// let auth = RefreshTokenAuth::builder()
    ///     .consumer_key("3MVG9...")
    ///     .refresh_token("5Aep861...")
    ///     .login_url("https://login.salesforce.com")
    ///     .instance_url("https://my-org.my.salesforce.com")
    ///     .build()?;
    /// // Wrap as Arc<dyn AuthSession> and hand to a Cirrus client.
    /// let _shared = Arc::new(auth);
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> RefreshTokenAuthBuilder {
        RefreshTokenAuthBuilder::default()
    }
}

impl MintConfig {
    /// Mints a fresh access token through the refresh grant, mutating
    /// `state` in place: the current refresh token is read from it, and a
    /// rotated replacement (if any) is written back.
    ///
    /// Called only under the `state` write lock, so the read-then-write of
    /// the refresh token is serialized against every other mint.
    async fn mint_token(&self, state: &mut AuthState) -> AuthResult<CachedToken> {
        tracing::info!(
            target: "cirrus_auth::mint",
            flow = "refresh-token",
            login_url = %self.login_url,
            "minting fresh access token",
        );
        // Snapshot the current refresh token before the await: the body
        // borrows it, and it must not alias `state` when the rotated
        // replacement is written back below.
        let current_refresh = state.refresh_token.clone();

        // Compose the request. The client authenticates with its secret
        // or with a freshly signed assertion, never both: Salesforce reads
        // the assertion only when no secret is present, and `build`
        // refuses the pair. A secret goes in the Basic header together
        // with the consumer key, and the form then carries neither, since
        // Salesforce ignores the header when the body repeats the pair.
        let assertion;
        let mut body: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", current_refresh.as_str()),
        ];
        let client_auth = match self.consumer_secret.as_deref() {
            Some(client_secret) => ClientAuth::Basic {
                client_id: &self.consumer_key,
                client_secret,
            },
            None => {
                body.push(("client_id", self.consumer_key.as_str()));
                ClientAuth::Form
            }
        };
        if let Some(key) = &self.client_assertion_key {
            assertion = client_assertion(&self.consumer_key, &self.login_url, key)?;
            body.push(("client_assertion", assertion.as_str()));
            body.push(("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER));
        }

        let token = exchange(
            &self.http,
            &self.login_url,
            &body,
            client_auth,
            GrantReplay::Never,
            self.dpop.as_ref(),
        )
        .await?;

        // Adopt a rotated refresh token before any post-exchange failure
        // path (the token type and instance_url checks below). Once
        // `exchange` returns 2xx under Refresh Token Rotation,
        // `current_refresh` is already dead at Salesforce and the
        // replacement is the only usable credential — it must be persisted
        // even if this call later aborts.
        if let Some(rotated) = token.refresh_token.as_deref()
            && rotated != current_refresh
        {
            state.refresh_token = rotated.to_string();
            tracing::info!(
                target: "cirrus_auth::rotation",
                flow = "refresh-token",
                "adopted rotated refresh token",
            );
            if let Some(handler) = &self.rotation_handler {
                handler.on_rotation(rotated).await;
            }
        }

        require_dpop_token_type(&token, self.dpop.as_ref())?;
        check_instance_url(&self.instance_url, &token)?;

        Ok(CachedToken::from_response(token, self.token_ttl))
    }
}

impl RefreshTokenAuth {
    /// Waits for an in-flight refresh to finish, including its
    /// [`RotationHandler`] call.
    ///
    /// A mint runs detached from the `access_token` call that started
    /// it, so dropping that call never abandons a rotation. Dropping the
    /// Tokio runtime does: the task is cancelled at its next yield, and a
    /// rotated refresh token the handler had not yet persisted is lost
    /// while the stored one is already dead at Salesforce. Await this
    /// after the last `access_token` call and before the runtime shuts
    /// down. It takes no action of its own and returns at once when
    /// nothing is in flight.
    pub async fn quiesce(&self) {
        // The detached mint holds the write lock until it has recorded
        // its outcome, so acquiring it is exactly "wait for the mint".
        drop(self.state.write().await);
    }

    /// Revokes the session's refresh token at Salesforce, which revokes
    /// every access token issued through it as well, and clears the cached
    /// access token. This is the sign-out for a session: once it returns
    /// `Ok`, nothing the session holds is valid, and the next
    /// [`access_token`](AuthSession::access_token) call would present the
    /// dead refresh token and fail with `invalid_grant`. Drop the session,
    /// and the copy of the token a [`RotationHandler`] persisted.
    ///
    /// The token revoked is the live one, which under Refresh Token
    /// Rotation is the latest replacement the session adopted rather than
    /// the token the builder was given. The call waits for an in-flight
    /// mint first, like [`quiesce`](Self::quiesce), so a rotation cannot
    /// slip in between. On an error nothing is cleared locally and the
    /// call can be repeated; see [`revoke_token`] for
    /// the wire contract.
    ///
    /// A session given a [`dpop`](RefreshTokenAuthBuilder::dpop) key
    /// revokes at the instance URL instead of the login URL, with a proof
    /// signed by the key, as [`revoke_bound_token`](crate::revoke_bound_token)
    /// does.
    pub async fn revoke(&self) -> AuthResult<()> {
        let mut guard = self.state.write().await;
        match &self.config.dpop {
            Some(key) => {
                revoke_at(
                    &self.config.http,
                    &self.config.instance_url,
                    &guard.refresh_token,
                    Some(key),
                )
                .await?;
            }
            None => {
                revoke_token(
                    &self.config.http,
                    &self.config.login_url,
                    &guard.refresh_token,
                )
                .await?;
            }
        }
        guard.mint = MintState::default();
        Ok(())
    }
}

#[async_trait]
impl AuthSession for RefreshTokenAuth {
    async fn access_token(&self) -> AuthResult<Cow<'_, str>> {
        // Taken before any lock: the read lock below queues behind an
        // in-flight mint, so the start time is what tells a caller, under
        // the write lock, that a completed mint was concurrent with it and
        // that its outcome is this caller's too.
        let started = Instant::now();

        // Fast path — read lock, return the cached token while it is fresh.
        if let Some(token) = self.state.read().await.mint.fresh_token() {
            return Ok(Cow::Owned(token));
        }

        // Slow path — take an owned write guard, share a mint that
        // completed while waiting, otherwise mint. The write lock
        // serializes refresh-token rotation: `mint_token` reads and
        // replaces the token through this guard, so no two mints can race.
        //
        // The mint runs in a detached task because it is not cancellation-
        // safe: once the refresh grant reaches a Refresh Token Rotation org,
        // the token just presented is dead and the replacement exists only
        // in the response, so the adoption and handler notification must run
        // even if this caller is dropped mid-await (client disconnect,
        // timeout, `select!`). Awaiting the JoinHandle abandons only the
        // result, never the mint; the moved guard is released when the task
        // finishes, and the cache write stays inside the task so a cancelled
        // caller still leaves the outcome behind for the callers queued
        // after it.
        //
        // The task carries the caller's span: the mint and rotation events
        // and the `RotationHandler` call all happen inside it, and an
        // operator filtering logs by a request-scoped field has to find
        // them under the request that triggered them.
        let mut guard = Arc::clone(&self.state).write_owned().await;
        if let Some(outcome) = guard.mint.shared_outcome(started) {
            return outcome.map(Cow::Owned);
        }
        let config = Arc::clone(&self.config);
        let task = tokio::spawn(
            async move {
                let minted = config.mint_token(&mut guard).await;
                guard.mint.record("refresh-token", minted)
            }
            .in_current_span(),
        );
        match task.await {
            Ok(result) => result.map(Cow::Owned),
            // Report only *that* the task failed. `JoinError`'s `Display`
            // embeds the panic payload verbatim, and the one piece of
            // caller code running inside the task is
            // `RotationHandler::on_rotation`, whose argument is a live
            // refresh token — a handler that panics with that value in its
            // message would put it into an error that every other path in
            // this crate would have redacted.
            Err(join_error) if join_error.is_panic() => {
                Err(AuthError::Other("token mint task panicked".to_string()))
            }
            Err(_) => Err(AuthError::Other(
                "token mint task did not run to completion".to_string(),
            )),
        }
    }

    fn instance_url(&self) -> &str {
        &self.config.instance_url
    }

    async fn invalidate(&self, stale_token: &str) {
        // Only the short-lived access token is cleared; the refresh token
        // is unaffected and the next call mints through it again.
        self.state
            .write()
            .await
            .mint
            .invalidate_if_matches("refresh-token", stale_token);
    }

    fn dpop(&self) -> Option<DpopKey> {
        self.config.dpop.clone()
    }
}

/// Builder for [`RefreshTokenAuth`].
#[derive(Default)]
pub struct RefreshTokenAuthBuilder {
    consumer_key: Option<String>,
    consumer_secret: Option<String>,
    private_key: Option<EncodingKey>,
    refresh_token: Option<String>,
    initial_access_token: Option<String>,
    login_url: Option<String>,
    instance_url: Option<String>,
    token_ttl: Option<Duration>,
    dpop: Option<DpopKey>,
    http: HttpClientConfig,
    rotation_handler: Option<Arc<dyn RotationHandler>>,
}

impl std::fmt::Debug for RefreshTokenAuthBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshTokenAuthBuilder")
            .field("consumer_key", &self.consumer_key.is_some())
            .field("consumer_secret", &self.consumer_secret.is_some())
            .field("private_key", &self.private_key.is_some())
            .field("refresh_token", &self.refresh_token.is_some())
            .field("initial_access_token", &self.initial_access_token.is_some())
            .field("login_url", &self.login_url)
            .field("instance_url", &self.instance_url)
            .field("token_ttl", &self.token_ttl)
            .field("rotation_handler", &self.rotation_handler.is_some())
            .field("dpop", &self.dpop)
            .finish_non_exhaustive()
    }
}

impl RefreshTokenAuthBuilder {
    /// Connected App's Consumer Key (Client ID). Required.
    pub fn consumer_key(mut self, key: impl Into<String>) -> Self {
        self.consumer_key = Some(key.into());
        self
    }

    /// Connected App's Consumer Secret (Client Secret). Required unless
    /// the app's "Require Secret for Refresh Token Flow" setting is off,
    /// which is not the default and is separate from the web-server
    /// flow's setting, or the grant authenticates with a
    /// [`client_assertion`](Self::private_key_pem_bytes) instead; see the
    /// [module docs](self). Sent only when set.
    pub fn consumer_secret(mut self, secret: impl Into<String>) -> Self {
        self.consumer_secret = Some(secret.into());
        self
    }

    /// Authenticates the refresh grant with a `client_assertion` signed by
    /// this RSA private key instead of with `consumer_secret`, for a host
    /// that must not hold the secret. The key is the one behind the
    /// certificate uploaded to the connected app, the same key the JWT
    /// Bearer flow signs with. Every request carries a fresh RS256 JWT
    /// naming the consumer key as `iss` and `sub` and the token endpoint
    /// as `aud`, plus `client_assertion_type`, and no `client_secret`.
    ///
    /// Set this or `consumer_secret`, not both: Salesforce reads the
    /// assertion only when no secret is present, so
    /// [`build`](Self::build) refuses the pair with
    /// [`AuthError::InvalidArgument`]. Accepts the same PEM as
    /// [`JwtAuthBuilder::private_key_pem_bytes`](crate::JwtAuthBuilder::private_key_pem_bytes):
    /// an `RSA PRIVATE KEY` or `PRIVATE KEY` block first.
    pub fn private_key_pem_bytes(mut self, bytes: &[u8]) -> AuthResult<Self> {
        self.private_key = Some(private_key_from_pem(bytes)?);
        Ok(self)
    }

    /// The file form of
    /// [`private_key_pem_bytes`](Self::private_key_pem_bytes). The path
    /// is a [`camino::Utf8PathBuf`] or anything that converts into one.
    pub fn private_key_pem_file(mut self, path: impl Into<Utf8PathBuf>) -> AuthResult<Self> {
        self.private_key = Some(private_key_from_pem_file(&path.into())?);
        Ok(self)
    }

    /// Carries a key another flow already loaded, for
    /// [`WebServerFlow::refresh_auth`](crate::WebServerFlow::refresh_auth).
    pub(crate) fn client_assertion_key(mut self, key: EncodingKey) -> Self {
        self.private_key = Some(key);
        self
    }

    /// Refresh token issued by a prior OAuth flow (Web Server, Device,
    /// User-Agent). Required.
    ///
    /// This is the *initial* token. Against an org with Refresh Token
    /// Rotation enabled it is superseded at runtime as the session adopts
    /// each rotated replacement; register an
    /// [`on_rotation`](Self::on_rotation) handler to persist those
    /// replacements across restarts.
    pub fn refresh_token(mut self, token: impl Into<String>) -> Self {
        self.refresh_token = Some(token.into());
        self
    }

    /// Seeds the cache with the access token that was issued alongside
    /// the refresh token, so the first
    /// [`access_token`](crate::AuthSession::access_token) call hands it
    /// out instead of spending a refresh grant on a token the caller
    /// already holds. Under Refresh Token Rotation that first grant would
    /// also replace the refresh token the caller just stored. Optional;
    /// [`WebServerFlow::refresh_auth`](crate::WebServerFlow::refresh_auth)
    /// sets it from the completed session.
    ///
    /// The token is treated as freshly issued and cached for
    /// [`token_ttl`](Self::token_ttl), like a minted one. A seed that has
    /// in fact expired costs one rejected request: the client's 401
    /// handling calls [`invalidate`](crate::AuthSession::invalidate) and
    /// the next call mints through the refresh token.
    pub fn initial_access_token(mut self, token: impl Into<String>) -> Self {
        self.initial_access_token = Some(token.into());
        self
    }

    /// Registers a [`RotationHandler`] invoked whenever the session adopts a
    /// rotated refresh token (Refresh Token Rotation). Optional: without a
    /// handler, rotations are still adopted in memory but not persisted —
    /// enough for a process that holds the session for its whole lifetime,
    /// insufficient for a consumer that stores the token across restarts.
    pub fn on_rotation(mut self, handler: Arc<dyn RotationHandler>) -> Self {
        self.rotation_handler = Some(handler);
        self
    }

    /// Login URL — the host that issued the refresh token. Defaults to
    /// [`PRODUCTION_LOGIN_URL`]. Use [`SANDBOX_LOGIN_URL`] for sandboxes,
    /// or your org's My Domain login URL where required. Must be `https`
    /// (loopback hosts excepted, for local test servers).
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
    /// `Duration::ZERO` disables caching and mints (and, under rotation,
    /// rotates the refresh token) on every call; `Duration::MAX` keeps
    /// the token until [`invalidate`](crate::AuthSession::invalidate)
    /// clears it.
    pub fn token_ttl(mut self, ttl: Duration) -> Self {
        self.token_ttl = Some(ttl);
        self
    }

    /// Binds the access tokens this flow mints to `key` (DPoP, RFC 9449),
    /// as a "Require DPoP" app demands.
    ///
    /// Every refresh grant then carries a proof signed by the key, and a
    /// token the endpoint issues without `token_type: DPoP` fails the mint
    /// with [`AuthError::TokenTypeMismatch`], after the session has adopted
    /// any rotated refresh token that response carried. The session reports
    /// the key through [`AuthSession::dpop`] so clients can sign their
    /// requests with it, and [`revoke`](RefreshTokenAuth::revoke) signs its
    /// request with it too.
    ///
    /// Giving a key to a session whose refresh token is a bearer token is
    /// expected to upgrade it to DPoP on its next refresh grant: the
    /// Salesforce Mobile SDK documents that upgrade (`upgradeToDPoP`), and
    /// it was not exercised here. Once the refresh token is bound, every
    /// grant that presents it needs this key.
    pub fn dpop(mut self, key: DpopKey) -> Self {
        self.dpop = Some(key);
        self
    }

    /// Supplies a pre-configured `reqwest::Client`. Useful for sharing a
    /// connection pool.
    ///
    /// The client built by default applies connect and request timeouts,
    /// uses no proxy and refuses to follow redirects, so a stalled endpoint cannot park
    /// a mint indefinitely and a redirect cannot replay the refresh token
    /// to another host. A client supplied here replaces those defaults
    /// wholesale: without its own timeouts, a token endpoint that accepts
    /// the connection and never answers blocks every concurrent
    /// [`access_token`](crate::AuthSession::access_token) and
    /// [`invalidate`](crate::AuthSession::invalidate) call on this session
    /// for as long as it stalls. Start from
    /// [`token_client_builder`](crate::token_client_builder) to keep the
    /// defaults while adding settings.
    ///
    /// A refresh grant is re-sent only when the request never left the
    /// client (up to twice, 250 ms then 500 ms later). After an ambiguous
    /// failure — a lost response, a 5xx from an intermediary — it is not
    /// replayed: under Refresh Token Rotation the attempt whose answer was
    /// lost may already have rotated the token, and presenting the old one
    /// again would revoke the whole family.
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
    pub fn build(self) -> AuthResult<RefreshTokenAuth> {
        let consumer_key = self
            .consumer_key
            .ok_or(AuthError::MissingField("consumer_key"))?;
        let refresh_token = self
            .refresh_token
            .ok_or(AuthError::MissingField("refresh_token"))?;
        let instance_url = normalize_url(
            &self
                .instance_url
                .ok_or(AuthError::MissingField("instance_url"))?,
        );
        let login_url = normalize_url(
            &self
                .login_url
                .unwrap_or_else(|| PRODUCTION_LOGIN_URL.to_string()),
        );
        require_secure_login_url(&login_url)?;
        check_client_authentication(self.consumer_secret.as_deref(), self.private_key.as_ref())?;
        let token_ttl = self.token_ttl.unwrap_or(DEFAULT_TOKEN_TTL);
        let http = self.http.into_client()?;
        let mint = match self.initial_access_token {
            Some(token) => MintState::seeded(CachedToken::issued_now(token, token_ttl)),
            None => MintState::default(),
        };

        Ok(RefreshTokenAuth {
            config: Arc::new(MintConfig {
                consumer_key,
                consumer_secret: self.consumer_secret,
                client_assertion_key: self.private_key,
                login_url,
                instance_url,
                token_ttl,
                dpop: self.dpop,
                http,
                rotation_handler: self.rotation_handler,
            }),
            state: Arc::new(RwLock::new(AuthState {
                refresh_token,
                mint,
            })),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::dpop::DPOP_HEADER;
    use crate::test_support::{
        TEST_EC_PEM, TEST_EC_THUMBPRINT, assert_no_key_material, decode_jwt_segment, dpop_key,
        mount_challenge_then_dpop_token, nonce_challenge, proof_claims, token_answer,
    };
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    fn builder_with_required_fields() -> RefreshTokenAuthBuilder {
        RefreshTokenAuth::builder()
            .consumer_key("consumer-key-123")
            .refresh_token("5Aep861KIwKdekr...refresh")
            .instance_url("https://my-org.my.salesforce.com")
    }

    #[test]
    fn builder_requires_consumer_key() {
        let err = RefreshTokenAuth::builder()
            .refresh_token("r")
            .instance_url("https://x")
            .build()
            .unwrap_err();
        assert!(matches!(err, AuthError::MissingField("consumer_key")));
    }

    #[test]
    fn builder_requires_refresh_token() {
        let err = RefreshTokenAuth::builder()
            .consumer_key("k")
            .instance_url("https://x")
            .build()
            .unwrap_err();
        assert!(matches!(err, AuthError::MissingField("refresh_token")));
    }

    #[test]
    fn builder_requires_instance_url() {
        let err = RefreshTokenAuth::builder()
            .consumer_key("k")
            .refresh_token("r")
            .build()
            .unwrap_err();
        assert!(matches!(err, AuthError::MissingField("instance_url")));
    }

    #[test]
    fn builder_strips_trailing_slashes_and_defaults_login_url() {
        let auth = builder_with_required_fields()
            .instance_url("https://my-org.my.salesforce.com//")
            .build()
            .unwrap();
        assert_eq!(auth.instance_url(), "https://my-org.my.salesforce.com");
        assert_eq!(auth.config.login_url, PRODUCTION_LOGIN_URL);
    }

    #[test]
    fn builder_rejects_cleartext_login_url() {
        let err = builder_with_required_fields()
            .login_url("http://my-org.my.salesforce.com")
            .build()
            .unwrap_err();
        assert!(matches!(err, AuthError::InsecureLoginUrl { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn initial_access_token_is_served_without_a_mint() {
        // A flow that issued the refresh token issued an access token with
        // it. The first call must hand that one out rather than spend a
        // grant (and, under rotation, the refresh token) re-minting it.
        let server = MockServer::start().await; // no mock: a mint fails loudly
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .initial_access_token("ISSUED-WITH-THE-REFRESH-TOKEN")
            .build()
            .unwrap();

        let token = auth.access_token().await.unwrap();
        assert_eq!(token, "ISSUED-WITH-THE-REFRESH-TOKEN");
        assert!(
            server
                .received_requests()
                .await
                .is_some_and(|r| r.is_empty()),
            "the seeded token should not trigger a refresh grant"
        );
    }

    #[tokio::test]
    async fn invalidating_the_initial_access_token_mints_through_the_refresh_token() {
        // The seed is an ordinary cached token: a 401 on it must clear it
        // and the next call must mint, like any other stale token.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .respond_with(token_response("MINTED", None))
            .mount(&server)
            .await;
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .initial_access_token("STALE-SEED")
            .build()
            .unwrap();

        auth.invalidate("STALE-SEED").await;
        let token = auth.access_token().await.unwrap();
        assert_eq!(token, "MINTED");
    }

    #[tokio::test]
    async fn refresh_succeeds_and_caches() {
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));

        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("client_id=consumer-key-123"))
            .and(body_string_contains("refresh_token=5Aep861KIwKdekr"))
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

    /// Throwaway RSA key shared with the JWT tests; see
    /// `tests/fixtures/test_rsa_key.pem`.
    const TEST_PEM: &[u8] = include_bytes!("../tests/fixtures/test_rsa_key.pem");

    #[tokio::test]
    async fn a_private_key_signs_a_client_assertion_in_place_of_the_secret() {
        // SOURCE: https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_refresh_token_flow.htm&type=5
        // (release 264): "Instead of passing a client_secret, you can
        // provide a client_assertion and client_assertion_type", the type
        // being urn:ietf:params:oauth:client-assertion-type:jwt-bearer.
        // The Web Server flow page defines the assertion: iss and sub are
        // the client_id, aud the token servlet URL, exp within 5 minutes,
        // signed RS256 with the key of the app's uploaded certificate.
        let server = MockServer::start().await;
        let captured = Arc::new(tokio::sync::Mutex::new(String::new()));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(BodyCapturingResponder {
                captured: captured.clone(),
                response: token_response("at-1", None),
            })
            .mount(&server)
            .await;
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .private_key_pem_bytes(TEST_PEM)
            .unwrap()
            .build()
            .unwrap();
        auth.access_token().await.unwrap();

        let body = captured.lock().await;
        let params: Vec<(String, String)> = serde_urlencoded::from_str(&body).unwrap();
        let field = |name: &str| {
            params
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| panic!("{name} missing from body: {body}"))
        };
        assert!(params.iter().all(|(k, _)| k != "client_secret"), "{body}");
        assert_eq!(
            field("client_assertion_type"),
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        );
        let assertion = field("client_assertion");
        let mut parts = assertion.split('.');
        let header = decode_jwt_segment(parts.next().unwrap());
        let claims = decode_jwt_segment(parts.next().unwrap());
        assert!(parts.next().is_some(), "assertion must carry a signature");
        assert_eq!(header["alg"], "RS256");
        assert_eq!(claims["iss"], "consumer-key-123");
        assert_eq!(claims["sub"], "consumer-key-123");
        assert_eq!(
            claims["aud"],
            format!("{}/services/oauth2/token", server.uri())
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let exp = claims["exp"].as_i64().expect("exp must be a number");
        assert!(exp > now && exp <= now + 300, "exp={exp} now={now}");
    }

    #[test]
    fn builder_refuses_a_private_key_alongside_a_consumer_secret() {
        // Salesforce ignores the assertion when a client_secret is present,
        // so sending both would authenticate with the secret the caller
        // meant to keep off the host.
        let err = builder_with_required_fields()
            .consumer_secret("hunter2")
            .private_key_pem_bytes(TEST_PEM)
            .unwrap()
            .build()
            .unwrap_err();
        assert!(
            matches!(
                err,
                AuthError::InvalidArgument {
                    name: "private_key",
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn confidential_client_authenticates_with_a_basic_header() {
        // SOURCE: https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_refresh_token_flow.htm&type=5
        // (release 264): "Instead of sending client credentials as
        // parameters in the body of the refresh token POST request, you
        // can use the HTTP Basic authentication scheme. This scheme's
        // format requires the client_id and client_secret in the
        // authorization header of the post as follows:
        // Authorization: Basic64Encode(client_id:secret)". And: "If the
        // client_id and client_secret are sent in the POST's body, the
        // authorization header is ignored", so neither may stay in the
        // form.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .and(header(
                "authorization",
                format!("Basic {}", STANDARD.encode("consumer-key-123:top-secret")),
            ))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=5Aep861KIwKdekr"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok",
                "instance_url": "https://my-org.my.salesforce.com"
            })))
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .consumer_secret("top-secret")
            .login_url(server.uri())
            .build()
            .unwrap();
        auth.access_token().await.unwrap();

        let requests = server.received_requests().await.unwrap();
        let body = String::from_utf8(requests[0].body.clone()).unwrap();
        let params: Vec<(String, String)> = serde_urlencoded::from_str(&body).unwrap();
        assert!(
            params
                .iter()
                .all(|(k, _)| k != "client_id" && k != "client_secret"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn public_client_sends_only_the_client_id_in_the_body() {
        // With no secret there is nothing to put in a Basic header: the
        // client identifies itself with `client_id` in the form alone.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .and(body_string_contains("client_id=consumer-key-123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok",
                "instance_url": "https://my-org.my.salesforce.com"
            })))
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();
        auth.access_token().await.unwrap();

        let requests = server.received_requests().await.unwrap();
        assert!(
            requests[0].headers.get("authorization").is_none(),
            "{:?}",
            requests[0].headers
        );
        let body = String::from_utf8(requests[0].body.clone()).unwrap();
        assert!(
            !body.contains("client_secret"),
            "public client should not send client_secret, got: {body}"
        );
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_failed_refresh() {
        // SOURCE: https://help.salesforce.com/s/articleView?id=005316711&type=1
        // On "expired access/refresh token" the client "should catch
        // this specific error and initiate a fresh authentication flow
        // rather than repeatedly retrying with the same invalid token."
        // Callers queued behind the failing grant must share its outcome
        // instead of each presenting the dead token in turn. A later,
        // separate call does try the grant again: the session records
        // no terminal state.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "expired access/refresh token"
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
                matches!(outcome, Err(AuthError::OAuth { ref error, .. }) if error == "invalid_grant"),
                "every caller shares the failed grant's outcome, got {outcome:?}"
            );
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);

        let later = auth.access_token().await;
        assert!(matches!(later, Err(AuthError::OAuth { .. })), "{later:?}");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_callers_share_one_rotating_refresh_grant() {
        // Callers that queue behind an in-flight refresh must take its
        // outcome rather than each presenting the refresh token in turn:
        // under Refresh Token Rotation every extra grant would rotate the
        // token again and fire the handler again, and the module docs
        // promise one rotation per refresh.
        let server = MockServer::start().await;
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(
                token_response("at-1", Some("rotated-1")).set_delay(Duration::from_millis(200)),
            )
            .mount(&server)
            .await;
        let auth = Arc::new(
            builder_with_required_fields()
                .login_url(server.uri())
                .on_rotation(Arc::new(RecordingHandler { seen: seen.clone() }))
                .build()
                .unwrap(),
        );

        let callers: Vec<_> = (0..10)
            .map(|_| {
                let auth = Arc::clone(&auth);
                tokio::spawn(async move { auth.access_token().await.map(Cow::into_owned) })
            })
            .collect();
        for caller in callers {
            assert_eq!(caller.await.unwrap().unwrap(), "at-1");
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        assert_eq!(*seen.lock().await, vec!["rotated-1".to_string()]);
    }

    #[tokio::test]
    async fn invalidate_clears_the_cache_only_for_the_token_it_is_given() {
        // `invalidate` is a compare-and-swap on the access token alone: a
        // stale token that is not the cached one leaves the cache alone,
        // and the cached one forces exactly one refresh grant.
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: token_response("at-1", None),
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
            "a matching invalidate forces one grant"
        );
        auth.access_token().await.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "the re-minted token is cached again"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn invalidating_an_old_token_during_a_mint_leaves_the_new_token_cached() {
        // A request that failed with the old token can call `invalidate`
        // after a concurrent caller has already started a fresh mint. The
        // call queues behind that mint and then finds a token it was not
        // given, so it must not throw the new one away.
        let server = MockServer::start().await;
        let hits = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: token_response("at-1", None),
            })
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: hits.clone(),
                response: token_response("at-2", None).set_delay(Duration::from_millis(300)),
            })
            .mount(&server)
            .await;
        let auth = Arc::new(
            builder_with_required_fields()
                .login_url(server.uri())
                .build()
                .unwrap(),
        );
        let old = auth.access_token().await.unwrap().into_owned();
        assert_eq!(old, "at-1");
        auth.invalidate(&old).await;

        let minter = {
            let auth = Arc::clone(&auth);
            tokio::spawn(async move { auth.access_token().await.map(Cow::into_owned) })
        };
        // Wait until the second grant has reached the server, so the
        // invalidate below queues behind a mint that is in flight.
        tokio::time::timeout(Duration::from_secs(5), async {
            while hits.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the second grant must reach the server");
        auth.invalidate(&old).await;

        assert_eq!(minter.await.unwrap().unwrap(), "at-2");
        assert_eq!(&*auth.access_token().await.unwrap(), "at-2");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "the late invalidate must not discard the token the mint produced"
        );
    }

    #[tokio::test]
    async fn a_503_on_the_refresh_grant_is_not_replayed() {
        // Under Refresh Token Rotation the attempt whose answer was a 5xx
        // from an intermediary may already have rotated the token at the
        // org; presenting the old one again would revoke the family.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();
        let err = auth.access_token().await.unwrap_err();
        assert!(
            matches!(err, AuthError::UnexpectedResponse { status: 503 }),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn transient_failure_inside_the_margin_falls_back_to_the_cached_token() {
        // An advertised lifetime shorter than the refresh margin puts the
        // cached token inside the margin the moment it is minted.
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
    async fn revoked_refresh_token_surfaces_oauth_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_grant",
                "error_description": "expired authorization code"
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
                assert_eq!(error, "invalid_grant");
                assert!(error_description.is_some());
            }
            other => panic!("expected OAuth error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn non_oauth_error_body_is_not_echoed_in_error() {
        // A non-2xx body that isn't the OAuth error shape (proxy HTML, etc.)
        // must not be folded into the error message — it can reflect token
        // material, and the message flows into logs. Only the status survives.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(
                ResponseTemplate::new(502)
                    .set_body_string("<html>proxy error: upstream token=LEAKED_SECRET</html>"),
            )
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();

        let err = auth.access_token().await.unwrap_err();
        match &err {
            AuthError::UnexpectedResponse { status } => assert_eq!(*status, 502),
            other => panic!("expected UnexpectedResponse, got {other:?}"),
        }
        // Neither Display nor Debug should surface the body either.
        assert!(!format!("{err}").contains("LEAKED_SECRET"));
        assert!(!format!("{err:?}").contains("LEAKED_SECRET"));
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

    /// Counts invocations and returns a fixed response. Same as the JWT
    /// tests' helper — duplicated rather than shared to keep test modules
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

    /// Captures the request body for inspection. Used to assert that
    /// `client_secret` is absent in the public-client case.
    struct BodyCapturingResponder {
        captured: Arc<tokio::sync::Mutex<String>>,
        response: ResponseTemplate,
    }

    impl Respond for BodyCapturingResponder {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let body = String::from_utf8_lossy(&request.body).into_owned();
            // try_lock works because this responder is invoked in the
            // request-handling task; the test reads after access_token returns.
            if let Ok(mut guard) = self.captured.try_lock() {
                *guard = body;
            }
            self.response.clone()
        }
    }

    // ----- Refresh Token Rotation (RTR) -----
    //
    // Wire shape per Salesforce Help, "Force one-time-use Refresh Tokens":
    // an RTR-enabled refresh-grant response is the standard token response
    // plus a fresh `refresh_token` that supersedes the one just sent.
    // https://help.salesforce.com/s/articleView?id=005316711&type=1

    /// The refresh token [`builder_with_required_fields`] starts with. Kept
    /// as a constant so rotation tests can assert it is *not* reused once a
    /// replacement is adopted.
    const INITIAL_REFRESH_TOKEN: &str = "5Aep861KIwKdekr...refresh";

    /// A 200 token response for `my-org` of the given `token_type`,
    /// optionally carrying a rotated `refresh_token` (present iff the org
    /// has RTR enabled).
    fn typed_token_response(
        access_token: &str,
        token_type: &str,
        rotated_refresh: Option<&str>,
    ) -> ResponseTemplate {
        let mut body = serde_json::json!({
            "access_token": access_token,
            "instance_url": "https://my-org.my.salesforce.com",
            "token_type": token_type,
        });
        if let Some(rotated) = rotated_refresh {
            body["refresh_token"] = serde_json::Value::String(rotated.to_string());
        }
        ResponseTemplate::new(200).set_body_json(body)
    }

    fn token_response(access_token: &str, rotated_refresh: Option<&str>) -> ResponseTemplate {
        typed_token_response(access_token, "Bearer", rotated_refresh)
    }

    fn dpop_token_response(access_token: &str, rotated_refresh: Option<&str>) -> ResponseTemplate {
        typed_token_response(access_token, "DPoP", rotated_refresh)
    }

    /// Returns a canned sequence of responses (clamping to the last for any
    /// extra hits) and records every request body for later inspection.
    struct SequencedResponder {
        hits: Arc<AtomicUsize>,
        request_bodies: Arc<tokio::sync::Mutex<Vec<String>>>,
        responses: Vec<ResponseTemplate>,
    }

    impl Respond for SequencedResponder {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let idx = self.hits.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut bodies) = self.request_bodies.try_lock() {
                bodies.push(String::from_utf8_lossy(&request.body).into_owned());
            }
            let i = idx.min(self.responses.len().saturating_sub(1));
            self.responses[i].clone()
        }
    }

    /// Records each rotated token it is handed, in order.
    struct RecordingHandler {
        seen: Arc<tokio::sync::Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl RotationHandler for RecordingHandler {
        async fn on_rotation(&self, new_refresh_token: &str) {
            self.seen.lock().await.push(new_refresh_token.to_string());
        }
    }

    /// Records the span that is current when the rotation handler runs.
    struct SpanRecordingHandler {
        seen: Arc<std::sync::Mutex<Option<tracing::span::Id>>>,
    }

    #[async_trait]
    impl RotationHandler for SpanRecordingHandler {
        async fn on_rotation(&self, _: &str) {
            *self.seen.lock().unwrap() = tracing::Span::current().id();
        }
    }

    #[tokio::test]
    async fn the_detached_mint_runs_in_the_callers_span() {
        use tracing::Instrument;
        // The mint, its events and the rotation handler run in a task
        // detached from the caller. An operator filtering logs by a
        // request-scoped field must still find the rotation event for that
        // request, so the task has to carry the caller's span.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(token_response("at-1", Some("rt-2")))
            .mount(&server)
            .await;
        let _recording = crate::test_support::Capture::record();
        let seen = Arc::new(std::sync::Mutex::new(None));
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .on_rotation(Arc::new(SpanRecordingHandler { seen: seen.clone() }))
            .build()
            .unwrap();

        let span = tracing::info_span!("request", tenant = "acme");
        let expected = span
            .id()
            .expect("the test subscriber enables spans under cirrus_auth");
        auth.access_token().instrument(span).await.unwrap();

        assert_eq!(*seen.lock().unwrap(), Some(expected));
    }

    #[tokio::test]
    async fn revoke_sends_the_live_refresh_token_and_clears_the_cached_access_token() {
        // SOURCE: https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_revoke_token.htm&type=5
        // (release 264): "If a refresh token is included, Salesforce
        // revokes it and any associated access tokens." Under rotation the
        // live token is the rotated one, which only the session holds.
        let server = MockServer::start().await;
        let token_hits = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(CountingResponder {
                hits: token_hits.clone(),
                response: token_response("at-1", Some("rt-2")),
            })
            .mount(&server)
            .await;
        let revoked = Arc::new(tokio::sync::Mutex::new(String::new()));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/revoke"))
            .respond_with(BodyCapturingResponder {
                captured: revoked.clone(),
                response: ResponseTemplate::new(200),
            })
            .mount(&server)
            .await;
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .build()
            .unwrap();
        auth.access_token().await.unwrap();

        auth.revoke().await.unwrap();

        assert_eq!(*revoked.lock().await, "token=rt-2");
        auth.access_token().await.unwrap();
        assert_eq!(
            token_hits.load(Ordering::SeqCst),
            2,
            "the cached access token outlived the revoke"
        );
    }

    #[tokio::test]
    async fn rotation_adopts_new_refresh_token_on_next_mint() {
        let server = MockServer::start().await;
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(SequencedResponder {
                hits: Arc::new(AtomicUsize::new(0)),
                request_bodies: bodies.clone(),
                responses: vec![
                    token_response("ACCESS1", Some("R2")),
                    token_response("ACCESS2", Some("R3")),
                ],
            })
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .token_ttl(Duration::ZERO) // force a re-mint on every call
            .build()
            .unwrap();

        auth.access_token().await.unwrap();
        auth.access_token().await.unwrap();

        let bodies = bodies.lock().await;
        assert_eq!(bodies.len(), 2);
        assert!(
            bodies[0].contains(INITIAL_REFRESH_TOKEN),
            "first mint should use the original token: {}",
            bodies[0]
        );
        assert!(
            bodies[1].contains("refresh_token=R2"),
            "second mint should use the rotated token: {}",
            bodies[1]
        );
        assert!(
            !bodies[1].contains(INITIAL_REFRESH_TOKEN),
            "second mint must not reuse the invalidated token: {}",
            bodies[1]
        );
    }

    #[tokio::test]
    async fn handler_fires_once_per_rotation_in_order() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(SequencedResponder {
                hits: Arc::new(AtomicUsize::new(0)),
                request_bodies: Arc::new(tokio::sync::Mutex::new(Vec::new())),
                responses: vec![
                    token_response("A1", Some("R2")),
                    token_response("A2", Some("R3")),
                ],
            })
            .mount(&server)
            .await;

        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .token_ttl(Duration::ZERO)
            .on_rotation(Arc::new(RecordingHandler { seen: seen.clone() }))
            .build()
            .unwrap();

        auth.access_token().await.unwrap();
        auth.access_token().await.unwrap();

        assert_eq!(*seen.lock().await, vec!["R2".to_string(), "R3".to_string()]);
    }

    #[tokio::test]
    async fn handler_not_fired_when_response_omits_refresh_token() {
        // Non-RTR org: refresh responses carry no `refresh_token`.
        let server = MockServer::start().await;
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(SequencedResponder {
                hits: Arc::new(AtomicUsize::new(0)),
                request_bodies: bodies.clone(),
                responses: vec![token_response("A1", None), token_response("A2", None)],
            })
            .mount(&server)
            .await;

        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .token_ttl(Duration::ZERO)
            .on_rotation(Arc::new(RecordingHandler { seen: seen.clone() }))
            .build()
            .unwrap();

        auth.access_token().await.unwrap();
        auth.access_token().await.unwrap();

        assert!(
            seen.lock().await.is_empty(),
            "handler must not fire without rotation"
        );
        let bodies = bodies.lock().await;
        assert!(
            bodies[1].contains(INITIAL_REFRESH_TOKEN),
            "without rotation the original token keeps being reused: {}",
            bodies[1]
        );
    }

    #[tokio::test]
    async fn handler_not_fired_when_response_echoes_same_token() {
        // Defensive: a response that echoes the *same* refresh token is not
        // a rotation and must not fire the handler.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "A1",
                "instance_url": "https://my-org.my.salesforce.com",
                "refresh_token": INITIAL_REFRESH_TOKEN,
            })))
            .mount(&server)
            .await;

        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .on_rotation(Arc::new(RecordingHandler { seen: seen.clone() }))
            .build()
            .unwrap();

        auth.access_token().await.unwrap();

        assert!(
            seen.lock().await.is_empty(),
            "an echoed identical token is not a rotation"
        );
    }

    #[tokio::test]
    async fn handler_completes_before_access_token_returns() {
        // The handler is awaited under the write lock, so its effect must be
        // observable synchronously the instant `access_token` returns — a
        // fire-and-forget (spawned) handler would fail this.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(token_response("A1", Some("R2")))
            .mount(&server)
            .await;

        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .on_rotation(Arc::new(RecordingHandler { seen: seen.clone() }))
            .build()
            .unwrap();

        auth.access_token().await.unwrap();
        // No await between the call above and this read other than the lock
        // acquisition itself; the handler has already run.
        assert_eq!(*seen.lock().await, vec!["R2".to_string()]);
    }

    #[tokio::test]
    async fn rotation_adopted_even_when_instance_url_mismatches() {
        // The rotated token must be adopted (and persisted) before the
        // instance_url check aborts the call — otherwise the mismatch error
        // would discard the only live credential.
        let server = MockServer::start().await;
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(SequencedResponder {
                hits: Arc::new(AtomicUsize::new(0)),
                request_bodies: bodies.clone(),
                responses: vec![
                    // Rotates to R2 but reports the wrong instance_url → error.
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "access_token": "A1",
                        "instance_url": "https://wrong-org.my.salesforce.com",
                        "refresh_token": "R2",
                    })),
                    // Correct org, rotates again to R3.
                    token_response("A2", Some("R3")),
                ],
            })
            .mount(&server)
            .await;

        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .token_ttl(Duration::ZERO)
            .on_rotation(Arc::new(RecordingHandler { seen: seen.clone() }))
            .build()
            .unwrap();

        let err = auth.access_token().await.unwrap_err();
        assert!(
            matches!(err, AuthError::InstanceUrlMismatch { .. }),
            "expected mismatch error, got {err:?}"
        );
        assert_eq!(
            *seen.lock().await,
            vec!["R2".to_string()],
            "R2 must be adopted despite the mismatch"
        );

        // The next mint uses the adopted R2, not the dead original.
        auth.access_token().await.unwrap();
        let bodies = bodies.lock().await;
        assert!(
            bodies[1].contains("refresh_token=R2"),
            "recovery mint should use the adopted token: {}",
            bodies[1]
        );
        assert!(
            !bodies[1].contains(INITIAL_REFRESH_TOKEN),
            "recovery mint must not reuse the invalidated original: {}",
            bodies[1]
        );
    }

    #[tokio::test]
    async fn quiesce_waits_for_a_detached_mint_and_its_handler() {
        // A detached mint survives its dropped caller but not a runtime
        // shutdown. `quiesce` is what a shutdown path awaits so the
        // rotated token has reached the handler before the runtime goes.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(token_response("A1", Some("R2")).set_delay(Duration::from_millis(400)))
            .mount(&server)
            .await;

        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .on_rotation(Arc::new(RecordingHandler { seen: seen.clone() }))
            .build()
            .unwrap();

        let cancelled = tokio::time::timeout(Duration::from_millis(50), auth.access_token()).await;
        assert!(cancelled.is_err(), "caller must be dropped mid-mint");

        auth.quiesce().await;
        assert_eq!(*seen.lock().await, ["R2"]);

        // Nothing in flight: returns at once.
        tokio::time::timeout(Duration::from_millis(50), auth.quiesce())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cancelled_mint_still_adopts_rotation() {
        // Under Refresh Token Rotation an abandoned mint is catastrophic:
        // once the server processes the grant, the token that was presented
        // is dead and the replacement exists only in the response. A caller
        // dropped mid-exchange (client disconnect, timeout, `select!`) must
        // not abort the mint — it runs detached, adopts the rotation, and
        // fires the handler regardless.
        let server = MockServer::start().await;
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(SequencedResponder {
                hits: Arc::new(AtomicUsize::new(0)),
                request_bodies: bodies.clone(),
                responses: vec![
                    // Slow enough that the caller's timeout below always
                    // elapses while the exchange is still in flight.
                    token_response("A1", Some("R2")).set_delay(Duration::from_millis(400)),
                    token_response("A2", Some("R3")),
                ],
            })
            .mount(&server)
            .await;

        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .token_ttl(Duration::ZERO) // the follow-up call below must re-mint
            .on_rotation(Arc::new(RecordingHandler { seen: seen.clone() }))
            .build()
            .unwrap();

        let cancelled = tokio::time::timeout(Duration::from_millis(50), auth.access_token()).await;
        assert!(cancelled.is_err(), "caller must be dropped mid-mint");

        // The mint outlives the cancelled caller: wait (bounded) for the
        // handler to observe the rotated token.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if *seen.lock().await == ["R2"] {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "rotation was not adopted after the caller was cancelled"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // This call completing also proves the write lock held during the
        // detached mint was released when it finished.
        auth.access_token().await.unwrap();
        let bodies = bodies.lock().await;
        assert_eq!(bodies.len(), 2);
        assert!(
            bodies[1].contains("refresh_token=R2"),
            "post-cancellation mint should use the adopted token: {}",
            bodies[1]
        );
        assert!(
            !bodies[1].contains(INITIAL_REFRESH_TOKEN),
            "post-cancellation mint must not present the invalidated token: {}",
            bodies[1]
        );
    }

    /// Panics when notified, with the live refresh token in the payload —
    /// drives the mint task's panic-recovery path and proves the payload
    /// never reaches the returned error.
    struct PanickingHandler;

    #[async_trait]
    impl RotationHandler for PanickingHandler {
        async fn on_rotation(&self, new_refresh_token: &str) {
            panic!("failed to persist refresh token {new_refresh_token}");
        }
    }

    #[tokio::test]
    async fn mint_task_panic_surfaces_as_auth_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(token_response("A1", Some("R2")))
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .on_rotation(Arc::new(PanickingHandler))
            .build()
            .unwrap();

        let err = auth.access_token().await.unwrap_err();
        assert!(
            matches!(err, AuthError::Other(_)),
            "handler panic must surface as an AuthError, got {err:?}"
        );
        // tokio's `JoinError: Display` embeds the panic payload verbatim.
        // Formatting it into the error would put the rotated refresh token
        // into any log that prints the failure.
        assert!(
            !format!("{err}").contains("R2"),
            "panic payload leaked into Display: {err}"
        );
        assert!(
            !format!("{err:?}").contains("R2"),
            "panic payload leaked into Debug: {err:?}"
        );

        // R2 was adopted before the handler ran, and the unwinding task
        // released the lock. The next mint presents R2; the mock echoes the
        // same token back, which is not a rotation, so no handler fires and
        // the call succeeds.
        auth.access_token().await.unwrap();
    }

    #[test]
    fn debug_output_redacts_tokens_and_secrets() {
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let auth = builder_with_required_fields()
            .consumer_secret("super-secret-value")
            .on_rotation(Arc::new(RecordingHandler { seen }))
            .build()
            .unwrap();

        let dbg = format!("{auth:?}");
        assert!(
            !dbg.contains(INITIAL_REFRESH_TOKEN),
            "refresh token leaked: {dbg}"
        );
        assert!(
            !dbg.contains("super-secret-value"),
            "consumer secret leaked: {dbg}"
        );
        assert!(
            !dbg.contains("consumer-key-123"),
            "consumer key leaked: {dbg}"
        );
        // The presence flag is fine to surface; the material is not.
        assert!(dbg.contains("rotation_handler: true"));

        let builder = builder_with_required_fields().consumer_secret("super-secret-value");
        let builder_dbg = format!("{builder:?}");
        assert!(
            !builder_dbg.contains(INITIAL_REFRESH_TOKEN),
            "builder leaked token: {builder_dbg}"
        );
        assert!(
            !builder_dbg.contains("super-secret-value"),
            "builder leaked secret: {builder_dbg}"
        );
    }

    #[tokio::test]
    async fn request_timeout_bounds_the_token_request() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(5))
                    .set_body_json(serde_json::json!({
                        "access_token": "tok",
                        "instance_url": "https://my-org.my.salesforce.com",
                    })),
            )
            .mount(&server)
            .await;

        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .connect_timeout(Duration::from_secs(1))
            .request_timeout(Duration::from_millis(100))
            .build()
            .unwrap();

        let err = auth.access_token().await.unwrap_err();
        assert!(
            matches!(err, AuthError::Http(ref e) if e.is_timeout()),
            "{err:?}"
        );
    }

    // The DPoP tests stub the answers a "Require DPoP" app with refresh
    // token rotation gave the live probe
    // (`results-required-2026-12-17T22-32-15-051Z.json`): a refresh grant
    // whose proof carries no nonce is answered `400 use_dpop_nonce`, and the
    // retry with the same refresh token and the nonce succeeds with a
    // DPoP-bound access token and a rotated refresh token. A revoke at the
    // My Domain goes through the same challenge (`revoke.my-domain.*`).

    #[tokio::test]
    async fn refresh_with_dpop_mints_a_bound_token() {
        let server = MockServer::start().await;
        mount_challenge_then_dpop_token(&server).await;
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .dpop(dpop_key())
            .build()
            .unwrap();

        assert_eq!(&*auth.access_token().await.unwrap(), "00DXX!ACCESS");
        assert_eq!(
            auth.dpop().as_ref().map(DpopKey::thumbprint),
            Some(TEST_EC_THUMBPRINT)
        );
        // The reported key is a clone, so it holds the nonce the mint
        // recorded.
        assert_eq!(
            auth.dpop().and_then(|key| key.nonce()).as_deref(),
            Some("n1")
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(proof_claims(&requests[0]).get("nonce"), None);
        assert_eq!(proof_claims(&requests[1])["nonce"], "n1");

        assert_eq!(&*auth.access_token().await.unwrap(), "00DXX!ACCESS");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn refresh_without_dpop_reports_none_and_sends_no_header() {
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
    async fn refresh_with_dpop_answers_the_challenge_and_adopts_rotation() {
        let server = MockServer::start().await;
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(SequencedResponder {
                hits: Arc::new(AtomicUsize::new(0)),
                request_bodies: bodies.clone(),
                responses: vec![nonce_challenge(), dpop_token_response("A1", Some("R2"))],
            })
            .mount(&server)
            .await;
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .token_ttl(Duration::ZERO)
            .on_rotation(Arc::new(RecordingHandler { seen: seen.clone() }))
            .dpop(dpop_key())
            .build()
            .unwrap();

        assert_eq!(&*auth.access_token().await.unwrap(), "A1");
        assert_eq!(*seen.lock().await, ["R2"]);
        {
            let bodies = bodies.lock().await;
            assert_eq!(bodies.len(), 2);
            assert!(bodies[0].contains(INITIAL_REFRESH_TOKEN), "{}", bodies[0]);
            assert_eq!(
                bodies[0], bodies[1],
                "the challenge must not consume the refresh token"
            );
        }

        // The next mint presents the adopted token under the cached nonce.
        auth.access_token().await.unwrap();
        let bodies = bodies.lock().await;
        assert_eq!(bodies.len(), 3);
        assert!(bodies[2].contains("refresh_token=R2"), "{}", bodies[2]);
        assert!(!bodies[2].contains(INITIAL_REFRESH_TOKEN), "{}", bodies[2]);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(proof_claims(&requests[0]).get("nonce"), None);
        assert_eq!(proof_claims(&requests[1])["nonce"], "n1");
        assert_eq!(proof_claims(&requests[2])["nonce"], "n1");
    }

    #[tokio::test]
    async fn refresh_with_dpop_refuses_a_bearer_token_type_after_adopting_rotation() {
        // Under rotation the refresh token the grant presented is dead once
        // the 2xx arrives, and presenting it again revokes the family, so
        // refusing the response must not discard the replacement it carried.
        let server = MockServer::start().await;
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(SequencedResponder {
                hits: Arc::new(AtomicUsize::new(0)),
                request_bodies: bodies.clone(),
                responses: vec![
                    token_response("BEARER-ACCESS", Some("R2")),
                    dpop_token_response("A2", Some("R3")),
                ],
            })
            .mount(&server)
            .await;
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .on_rotation(Arc::new(RecordingHandler { seen: seen.clone() }))
            .dpop(dpop_key())
            .build()
            .unwrap();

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
        assert_eq!(*seen.lock().await, ["R2"], "the rotation was discarded");

        // Nothing was cached, and the next grant presents the replacement.
        assert_eq!(&*auth.access_token().await.unwrap(), "A2");
        let bodies = bodies.lock().await;
        assert_eq!(bodies.len(), 2);
        assert!(bodies[1].contains("refresh_token=R2"), "{}", bodies[1]);
        assert!(!bodies[1].contains(INITIAL_REFRESH_TOKEN), "{}", bodies[1]);
    }

    #[tokio::test]
    async fn seeded_token_with_dpop_reports_the_key() {
        let server = MockServer::start().await; // no mock: a mint fails loudly
        let auth = builder_with_required_fields()
            .login_url(server.uri())
            .initial_access_token("ISSUED-WITH-THE-REFRESH-TOKEN")
            .dpop(dpop_key())
            .build()
            .unwrap();

        assert_eq!(
            &*auth.access_token().await.unwrap(),
            "ISSUED-WITH-THE-REFRESH-TOKEN"
        );
        assert_eq!(
            auth.dpop().as_ref().map(DpopKey::thumbprint),
            Some(TEST_EC_THUMBPRINT)
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn revoke_with_dpop_targets_the_instance_url() {
        // In testing, the login host answered a revoke that carried no
        // proof with a redirect instead of revoking, so a bound session
        // revokes at the instance URL.
        let login = MockServer::start().await;
        let instance = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/revoke"))
            .respond_with(SequencedResponder {
                hits: Arc::new(AtomicUsize::new(0)),
                request_bodies: Arc::new(tokio::sync::Mutex::new(Vec::new())),
                responses: vec![nonce_challenge(), ResponseTemplate::new(200)],
            })
            .mount(&instance)
            .await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "MINTED",
                "instance_url": instance.uri(),
                "token_type": "DPoP",
            })))
            .mount(&login)
            .await;
        let auth = builder_with_required_fields()
            .login_url(login.uri())
            .instance_url(instance.uri())
            .initial_access_token("SEED")
            .dpop(dpop_key())
            .build()
            .unwrap();

        auth.revoke().await.unwrap();

        assert!(login.received_requests().await.unwrap().is_empty());
        let requests = instance.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        let htu = format!("{}/services/oauth2/revoke", instance.uri());
        for request in &requests {
            assert_eq!(proof_claims(request)["htu"], htu);
            assert_eq!(
                String::from_utf8_lossy(&request.body),
                format!("token={INITIAL_REFRESH_TOKEN}")
            );
        }
        assert_eq!(proof_claims(&requests[0]).get("nonce"), None);
        assert_eq!(proof_claims(&requests[1])["nonce"], "n1");

        // The seed went with the revoke: the next call mints.
        assert_eq!(&*auth.access_token().await.unwrap(), "MINTED");
        assert_eq!(login.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn revoke_without_dpop_is_unchanged() {
        let login = MockServer::start().await;
        let instance = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/oauth2/revoke"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&login)
            .await;
        let auth = builder_with_required_fields()
            .login_url(login.uri())
            .instance_url(instance.uri())
            .build()
            .unwrap();

        auth.revoke().await.unwrap();

        assert!(instance.received_requests().await.unwrap().is_empty());
        let requests = login.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].headers.get(DPOP_HEADER).is_none());
        assert_eq!(
            String::from_utf8_lossy(&requests[0].body),
            format!("token={INITIAL_REFRESH_TOKEN}")
        );
    }

    #[test]
    fn debug_of_a_dpop_session_prints_no_key_material() {
        let builder = builder_with_required_fields()
            .private_key_pem_bytes(TEST_PEM)
            .unwrap()
            .dpop(dpop_key());
        let builder_debug = format!("{builder:?}");
        let auth_debug = format!("{:?}", builder.build().unwrap());
        for debug in [builder_debug, auth_debug] {
            assert!(debug.contains(TEST_EC_THUMBPRINT), "{debug}");
            assert_no_key_material(&debug, TEST_EC_PEM);
            assert_no_key_material(&debug, TEST_PEM);
        }
    }
}
