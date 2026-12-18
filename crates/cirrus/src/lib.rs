//! # Cirrus SDK
//!
//! An ergonomic Rust HTTP client for the Salesforce REST API.
//!
//! Cirrus provides a type-safe, async interface for interacting with
//! Salesforce while leaving response shapes entirely up to the caller —
//! no hard-coded sObject types like `Account` or `Contact`.
//!
//! ## Design principles
//!
//! - **No user-facing types.** The SDK never models org-specific data. Every
//!   handler that returns records is generic over a caller-supplied type, and
//!   defaults to [`serde_json::Value`] when none is specified.
//! - **Hard-coded platform types only.** Schema-independent envelopes
//!   ([`response::QueryResult`], [`response::SObjectCreateResult`],
//!   [`response::ApiVersion`], the Salesforce error array) are concrete,
//!   because their shape is part of the platform contract.
//! - **Auth is pluggable.** Any [`auth::AuthSession`] implementation works;
//!   handlers don't know which OAuth flow produced the token.
//! - **No legacy surface.** Anything Salesforce labels deprecated or legacy
//!   is intentionally not supported.
//!
//! ## Cargo features
//!
//! The TLS backend is a feature under reqwest's name, forwarded to
//! `cirrus-auth`: `rustls` (the default), `rustls-no-provider`,
//! `native-tls` and `native-tls-vendored`, plus `bundled-roots`, which
//! merges Mozilla's root set into every client the crate builds for hosts
//! with no system CA bundle. The [`auth`] crate's documentation has the
//! table; pick a backend other than the default with
//! `default-features = false`.
//!
//! ## Quick start
//!
//! ```no_run
//! use cirrus::{Cirrus, auth::StaticTokenAuth};
//! use std::sync::Arc;
//!
//! # async fn example() -> Result<(), cirrus::CirrusError> {
//! let auth = Arc::new(StaticTokenAuth::new(
//!     "00D...!AQ...",
//!     "https://my-org.my.salesforce.com",
//! ));
//!
//! let sf = Cirrus::builder()
//!     .auth(auth)
//!     .build()?;
//!
//! let versions = sf.versions().await?;
//! # let _ = versions;
//! # Ok(())
//! # }
//! ```

mod byte_stream;
mod error;
pub mod handlers;
mod locator;
pub mod pagination;
mod response;
pub mod retry;
pub mod soql;
pub mod sosl;

/// Re-export of the [`cirrus_auth`] crate as `cirrus::auth`.
///
/// All OAuth flow implementations live in the standalone `cirrus-auth`
/// crate so that other Cirrus subcrates (e.g. `cirrus-metadata`) can
/// depend on them without pulling in the REST client. Users of `cirrus`
/// don't need an explicit `cirrus-auth` dependency — this re-export
/// keeps `cirrus::auth::{StaticTokenAuth, JwtAuth, ...}` working
/// transparently.
pub use cirrus_auth as auth;

/// Re-export of [`reqwest`].
///
/// Several public APIs accept or return `reqwest` types
/// ([`Cirrus::request_builder`], [`Cirrus::execute`],
/// [`Cirrus::http_client`], [`CirrusBuilder::http_client`]). Using this
/// re-export instead of a separate `reqwest` dependency keeps the
/// caller's `reqwest` version aligned with the SDK's.
pub use reqwest;

pub use auth::{AuthError, AuthSession, SharedAuth};
pub use byte_stream::ByteStream;
pub use bytes::Bytes;
pub use error::{CirrusError, CirrusResult, SalesforceError};
pub use handlers::bulk::{
    BulkIngestSpec, BulkJobListOptions, BulkQuerySpec, MAX_MULTIPART_JOB_DATA_CHARS,
};
pub use handlers::composite::{
    BatchRequest, BatchSubrequest, COLLECTION_MAX_RECORDS, CollectionRecord, CompositeGraph,
    CompositeGraphRequest, CompositeRequest, CompositeSubrequest, RecordAttributes,
    SObjectCollection,
};
pub use handlers::metadata::{
    DeployDetails, DeployMessage, DeployOptions, DeployRequest, DeployResult, DeployStatus,
    MetadataHandler, RunTestsResult, TestLevel,
};
#[allow(deprecated)]
pub use handlers::metadata::{DeployResultDetails, DeployResultInnerDetails, RunTestResults};
pub use handlers::query::QueryOptions;
pub use handlers::sobjects::{BlobUploadSpec, UpsertOptions};
pub use handlers::tooling::{
    ApexAccessor, ApexAnnotation, ApexAnnotationParameter, ApexCompileProblem, ApexCompileResult,
    ApexCompileResults, ApexCompileStatus, ApexField, ApexMethod, ApexMethodParameter,
    ApexProperty, ApexSymbolCategory, ApexSymbols, ApexSymbolsRequest, ApexTypeKind,
    ApexTypeReference, ApexTypeStub,
};
pub use pagination::Records;
pub use response::LimitInfo;
pub use response::{
    ApiVersion, BatchResponse, BatchSubresult, BulkColumnDelimiter, BulkIngestJob, BulkJobList,
    BulkJobState, BulkJobStateChange, BulkJobSummary, BulkJobType, BulkLineEnding, BulkOperation,
    BulkQueryJob, BulkQueryResults, BulkResultPage, BulkResultPages, CompositeError,
    CompositeGraphResponse, CompositeGraphResult, CompositeResponse, CompositeSubresponse,
    CompositeTreeResponse, CompositeTreeResult, DescribeGlobal, EventLogFileRecord,
    ExecuteAnonymousResult, Limit, OrgLimits, QueryResult, RawBody, RawResponse,
    SObjectCollectionResult, SObjectCreateResult, SObjectMetadata, SearchResult,
};
pub use retry::{Replay, RetryPolicy};

use cirrus_auth::transport::{CollectBodyError, collect_body};
use percent_encoding::{AsciiSet, CONTROLS};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::sync::{Arc, RwLock};
use std::time::Duration;

// The README's Rust code blocks are compiled as doctests, so the quick
// start cannot drift from the API. The item exists only under
// `cfg(doctest)` and never reaches the published docs.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;

/// Default Salesforce REST API version when the caller doesn't override it.
pub const DEFAULT_API_VERSION: &str = "v68.0";

/// Oldest API version a client can be built for.
///
/// Salesforce's [API End-of-Life Policy] lists 41.0 and later as
/// supported with no retirement scheduled, 31.0 through 40.0 as
/// deprecated from Summer '27 and retired from Summer '28, and anything
/// older as gone (a request to it answers `410 GONE`). The client tracks
/// the supported tier: [`CirrusBuilder::build`] refuses an older version
/// with [`CirrusError::InvalidInput`], and the response shapes this crate
/// models are the ones documented from this version on (search, for
/// one, answered a bare array instead of `searchRecords` before 37.0).
/// The `latest` alias is never below the floor.
///
/// [API End-of-Life Policy]: https://developer.salesforce.com/docs/platform/api-rest/guide/api-rest-eol.html
pub const MIN_API_VERSION: &str = "v41.0";

/// [`MIN_API_VERSION`] as the `(major, minor)` pair the floor check
/// compares against.
const MIN_API_VERSION_NUMBER: (u32, u32) = (41, 0);

/// Connect-phase timeout applied to the HTTP client the builder
/// creates. Override with [`CirrusBuilder::connect_timeout`].
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Read timeout applied to the HTTP client the builder creates.
///
/// It runs from the moment the request is dispatched until the response
/// head arrives — covering the upload of the request body and the org's
/// own processing time — and from then on bounds the gap between two
/// chunks of the response body. Only that second phase resets, so this
/// is a deadline on getting an answer at all, not merely a stall
/// detector. A request that hits it is surfaced, not re-sent, unless
/// [`RetryPolicy::retry_read_timeouts`] is on.
///
/// Widen it with [`CirrusBuilder::read_timeout`] for a large Bulk 2.0
/// or blob upload, or for a synchronous call the org takes a long time
/// to answer; no fixed default covers a 100 MB ingest upload over an
/// arbitrary link.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Largest response body, in decoded bytes, a successful call buffers
/// unless [`CirrusBuilder::max_response_size`] says otherwise: 1 GiB.
///
/// It sits above the 1 GB Bulk API limit on a retrieved query-result
/// file, so no response Salesforce documents trips it; a body past it
/// fails with [`CirrusError::ResponseTooLarge`].
pub const DEFAULT_MAX_RESPONSE_SIZE: usize = 1 << 30;

/// Largest non-2xx body a call buffers. The typed error array of a
/// 200-record sObject Tree rollback is tens of kilobytes, and at most
/// 2 KiB of an unparseable body is kept, so a body past this came from
/// an intermediary.
pub(crate) const NON_SUCCESS_BODY_CAP: usize = 256 * 1024;

/// How much of a response that is about to be retried is read before its
/// connection is given up. A prefix is enough: the body is discarded, so
/// reading it only keeps a healthy connection reusable. A body past the
/// prefix is dropped together with its connection, which is then not
/// returned to the pool.
pub(crate) const RETRY_DRAIN_CAP: usize = 64 * 1024;

/// Default User-Agent header value sent on every request.
pub(crate) const DEFAULT_USER_AGENT: &str = concat!(
    "cirrus/",
    env!("CARGO_PKG_VERSION"),
    " (Rust SDK for Salesforce)"
);

/// Characters a path segment carries percent-encoded: the WHATWG path
/// percent-encode set (the C0 controls, space, `"`, `#`, `<`, `>`, `?`,
/// `` ` ``, `{` and `}`) plus the three bytes a URL reads structurally
/// inside a segment — `/` splits it, `%` starts an escape, and `\` is a
/// path separator for the https scheme. Tab, line feed and carriage return
/// are in the C0 range, which matters: URL parsing removes them instead of
/// encoding them, so a segment that reached the parser raw would be
/// rewritten. `=`, `+`, `&`, `@` and the other sub-delimiters an
/// external-ID value commonly holds travel as written.
const PATH_SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'/')
    .add(b'%')
    .add(b'\\');

/// Percent-encodes `segment` so it occupies exactly one URL path segment.
///
/// Every verb on [`Cirrus`] sends the `path` it is given as written, so a
/// value interpolated into one has to be encoded first: a raw `#` starts
/// a fragment that never reaches Salesforce, `?` starts the query string,
/// and `/` or `%` change the path. [`Cirrus::versioned_url`] does this
/// for a versioned resource; this function is for the instance-rooted and
/// fully-qualified forms, such as an Apex REST path.
///
/// Tab, line feed and carriage return are encoded as `%09`, `%0A` and
/// `%0D`, where URL parsing would otherwise remove them and rewrite the
/// identifier. `.` and `..` come back unchanged: no encoding makes a
/// relative reference addressable, and the verbs that take segments
/// refuse them.
///
/// # Example
///
/// ```
/// let tag = "C#";
/// let path = format!("Tags/{}", cirrus::encode_path_segment(tag));
/// assert_eq!(path, "Tags/C%23");
/// ```
pub fn encode_path_segment(segment: &str) -> Cow<'_, str> {
    percent_encoding::utf8_percent_encode(segment, PATH_SEGMENT).into()
}

/// The main Salesforce client.
///
/// Holds the underlying HTTP client, an [`AuthSession`] for credentials, and
/// the API version to use. Cheap to clone.
///
/// # Path resolution
///
/// Every public verb method ([`Self::get`], [`Self::post`], etc.) and
/// [`Self::request_builder`] accepts a `path` argument resolved with
/// three-mode semantics:
///
/// - **Fully-qualified** (`http://…` or `https://…`): used as-is.
/// - **Instance-rooted** (leading `/`): resolved against the instance URL,
///   e.g. `/services/data` → `{instance}/services/data`.
/// - **Versioned** (anything else): prefixed with `/services/data/{version}/`,
///   e.g. `limits` → `{instance}/services/data/{version}/limits`.
///
/// In every mode the path is sent as written: nothing is percent-encoded,
/// so a value interpolated into it has to be encoded first. A raw `#`
/// starts a fragment that never reaches Salesforce, `?` starts the query
/// string, and `/` or `%` change the path — each of them silently
/// addresses a different resource. [`Self::versioned_url`] builds a
/// versioned URL from separate segments and encodes each one;
/// [`encode_path_segment`] encodes a single value for the other two
/// modes.
///
/// Whichever mode applies, the resolved target has to be `https` (or a
/// loopback host, when no proxy is configured) before the session token
/// is attached — see [`CirrusBuilder::allow_insecure_transport`] for the
/// opt-out and [`CirrusBuilder::proxy`] for the proxy rule.
#[derive(Clone)]
pub struct Cirrus {
    client: reqwest::Client,
    auth: SharedAuth,
    api_version: String,
    retry_policy: RetryPolicy,
    allow_insecure_transport: bool,
    /// Whether the client this crate built routes through a configured
    /// proxy, which withdraws the loopback exemption from the transport
    /// rule: the hop then does leave the machine.
    proxied: bool,
    max_response_size: Option<usize>,
    /// Most recent `Sforce-Limit-Info` header value, parsed. Wrapped
    /// in `Arc<RwLock<...>>` so updates are visible across cloned
    /// clients (clones share state).
    last_limit_info: Arc<RwLock<Option<LimitInfo>>>,
}

impl std::fmt::Debug for Cirrus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately omit `auth` — it may carry secrets — and the reqwest
        // client (no useful Debug). Show only the safe configuration knobs.
        f.debug_struct("Cirrus")
            .field("api_version", &self.api_version)
            .field("instance_url", &self.auth.instance_url())
            .field("retry_policy", &self.retry_policy)
            .field("allow_insecure_transport", &self.allow_insecure_transport)
            .field("proxied", &self.proxied)
            .field("max_response_size", &self.max_response_size)
            .finish_non_exhaustive()
    }
}

/// What a JSON request to an already-resolved URL carries besides its
/// method: the optional query, extra request headers and the optional
/// JSON body. Bundled so the send paths pass one value around.
struct JsonRequest<'a, Q: ?Sized, B: ?Sized> {
    query: Option<&'a Q>,
    headers: &'a [(&'a str, &'a str)],
    body: Option<&'a B>,
}

/// What one attempt's response became once `finish` handled its body.
enum Settled<T> {
    /// The response is the attempt's answer, good or bad.
    Final(CirrusResult<T>),
    /// The body died mid-stream, which shares a retry decision with a
    /// request that never got a response.
    Transport(CirrusError),
}

/// Collects a body under `cap` and settles the attempt with `parse`: the
/// finish step shared by every path that reads a body whole, and by the
/// streaming path for the error bodies it still reads.
async fn settle_collected<T>(
    status: u16,
    headers: reqwest::header::HeaderMap,
    response: reqwest::Response,
    cap: usize,
    parse: impl FnOnce(u16, reqwest::header::HeaderMap, bytes::Bytes) -> CirrusResult<T>,
) -> Settled<T> {
    // A terminal 429 or 5xx hands its hint to the caller, who may own
    // the retries this policy does not make. Read before the headers
    // move into the parser.
    let retry_after = retry::parse_retry_after(&headers);
    match collect_body(response, cap).await {
        Ok(bytes) => Settled::Final(
            parse(status, headers, bytes).map_err(|e| e.with_retry_after(retry_after)),
        ),
        Err(CollectBodyError::TooLarge { limit }) => {
            Settled::Final(Err(CirrusError::ResponseTooLarge { status, limit }))
        }
        Err(CollectBodyError::Transport(e)) => Settled::Transport(e.into()),
        // `CollectBodyError` is `non_exhaustive`.
        Err(other) => Settled::Transport(CirrusError::InvalidResponse(other.to_string())),
    }
}

/// Outcome of the shared 401 auth-refresh decision run at the tail of
/// every send path.
enum AuthRetry<'a> {
    /// The cached token was invalidated and a genuinely new one obtained;
    /// the caller should loop and retry the request with that token.
    Retry(Cow<'a, str>),
    /// Not a refreshable 401 — already retried once, the result wasn't an
    /// `INVALID_SESSION_ID` 401, or the auth session couldn't produce a
    /// different token (static auth, scope/permission issue). The caller
    /// should return the result as-is.
    Done,
}

impl Cirrus {
    /// Creates a new builder for constructing a [`Cirrus`] client.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use cirrus::{Cirrus, auth::StaticTokenAuth};
    /// use std::sync::Arc;
    ///
    /// # fn example() -> Result<(), cirrus::CirrusError> {
    /// let auth = Arc::new(StaticTokenAuth::new(
    ///     "00D...!AQ...",
    ///     "https://my-org.my.salesforce.com",
    /// ));
    /// let sf = Cirrus::builder().auth(auth).build()?;
    /// # let _ = sf;
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> CirrusBuilder {
        CirrusBuilder::default()
    }

    /// Returns the configured API version (e.g. `"v68.0"`).
    pub fn api_version(&self) -> &str {
        &self.api_version
    }

    /// Returns a reference to the underlying `reqwest` client. Useful for
    /// callers who want to compose additional requests against the same
    /// connection pool.
    pub fn http_client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Returns the auth session backing this client.
    pub fn auth(&self) -> &SharedAuth {
        &self.auth
    }

    /// Returns the configured retry policy.
    pub fn retry_policy(&self) -> &RetryPolicy {
        &self.retry_policy
    }

    /// Returns the most recent [`LimitInfo`] parsed from a
    /// `Sforce-Limit-Info` response header, if one has been seen.
    ///
    /// Salesforce includes this header on most REST API responses to
    /// surface near-real-time API call usage. The SDK captures it
    /// transparently on every request — successful, retried, or
    /// errored at the HTTP layer. Returns `None` until the first
    /// response with the header lands.
    ///
    /// Cloned clients share the same underlying state, so updates
    /// from one are visible from others.
    pub fn last_limit_info(&self) -> Option<LimitInfo> {
        self.last_limit_info.read().ok().and_then(|guard| *guard)
    }

    /// Internal: parse `Sforce-Limit-Info` from a response and stash
    /// the latest value. Called from every send path on every attempt.
    fn update_limit_info(&self, headers: &reqwest::header::HeaderMap) {
        let Some(value) = headers.get("Sforce-Limit-Info") else {
            return;
        };
        let Ok(s) = value.to_str() else { return };
        let Some(info) = LimitInfo::parse(s) else {
            return;
        };
        tracing::debug!(
            target: "cirrus::limit_info",
            used = info.used,
            allowed = info.allowed,
            "captured Sforce-Limit-Info",
        );
        // Silently ignore poison — this is a best-effort stat surface,
        // not load-bearing for any operation.
        if let Ok(mut guard) = self.last_limit_info.write() {
            *guard = Some(info);
        }
    }

    /// Resolves a path to a fully-qualified URL using three-mode semantics:
    ///
    /// - Fully-qualified (`http://…` or `https://…`): used as-is.
    /// - Instance-rooted (leading `/`): resolved against the instance URL,
    ///   e.g. `/services/data` → `{instance}/services/data`.
    /// - Versioned (anything else): prefixed with `/services/data/{version}/`,
    ///   e.g. `limits` → `{instance}/services/data/{version}/limits`.
    ///
    /// This is the path-resolution contract used by every public verb method
    /// on [`Cirrus`].
    pub(crate) fn resolve_url(&self, path: &str) -> String {
        if path.starts_with("http://") || path.starts_with("https://") {
            path.to_string()
        } else if path.starts_with('/') {
            // trim_start_matches collapses runs of leading slashes —
            // `/foo` and `//foo` both mean "instance-rooted absolute
            // path." Property-tested in property_tests::
            // resolve_url_never_emits_double_slash.
            let rest = path.trim_start_matches('/');
            format!("{}/{}", self.auth.instance_url(), rest)
        } else {
            format!(
                "{}/services/data/{}/{}",
                self.auth.instance_url(),
                self.api_version,
                path
            )
        }
    }

    /// Refuses to put the session token on a target that isn't
    /// TLS-protected. See [`check_transport_security`].
    fn check_transport_security(&self, url: &str) -> CirrusResult<()> {
        check_transport_security(
            "request URL",
            url,
            self.allow_insecure_transport,
            self.proxied,
        )
    }

    /// Builds the fully-qualified URL of a versioned resource from its path
    /// segments, percent-encoding each one.
    ///
    /// Each element of `segments` becomes exactly one segment under
    /// `/services/data/{version}/`, whatever characters it contains — see
    /// [`encode_path_segment`] for the encoding. Pass the result to any
    /// verb; a fully-qualified URL goes through as-is. Reach for this when a
    /// segment comes from data rather than from the API's fixed resource
    /// names: an external-ID value, a record id read from a file, a name a
    /// user typed.
    ///
    /// An empty segment and the relative references `.` and `..` are refused
    /// with [`CirrusError::InvalidInput`]. URL resolution drops them rather
    /// than encoding them, so the request would quietly land on a different
    /// Salesforce resource instead of failing: an empty record id would turn
    /// `sobjects/Account/{id}` into the sObject Basic Information resource,
    /// and `..` would address the parent.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// # let sf = Cirrus::builder().auth(auth).build()?;
    /// // A resource with no typed handler, addressed by a value that
    /// // holds a `#`. The verb receives `.../Pricebook2/Code__c/PB%231`.
    /// let url = sf.versioned_url(&["sobjects", "Pricebook2", "Code__c", "PB#1"])?;
    /// let record: serde_json::Value = sf.get(&url).await?;
    /// # let _ = record;
    /// # Ok(())
    /// # }
    /// ```
    pub fn versioned_url(&self, segments: &[&str]) -> CirrusResult<String> {
        for segment in segments {
            let message = match *segment {
                "" => "an empty segment would end the path with a slash and address the \
                       parent resource"
                    .to_owned(),
                "." | ".." => format!(
                    "`{segment}` is a relative path reference, so it cannot address a resource",
                ),
                _ => continue,
            };
            return Err(CirrusError::InvalidInput {
                field: "path segment",
                message,
            });
        }
        let base = format!(
            "{}/services/data/{}/",
            self.auth.instance_url(),
            self.api_version
        );
        let mut url = url::Url::parse(&base)?;
        if url.cannot_be_a_base() {
            return Err(CirrusError::InvalidResponse(
                "instance URL is not hierarchical".into(),
            ));
        }
        // The segments are encoded here, not by the URL parser. `set_path`
        // leaves an existing escape alone, and `PATH_SEGMENT` covers
        // everything the parser would read structurally or strip, so the
        // path assembled below is the path that goes on the wire.
        let mut path = url.path().trim_end_matches('/').to_owned();
        for segment in segments {
            path.push('/');
            path.push_str(&encode_path_segment(segment));
        }
        url.set_path(&path);
        Ok(url.into())
    }

    /// GET an arbitrary Salesforce path, deserializing the response into `R`.
    ///
    /// Path resolution follows [`Cirrus`]'s three-mode
    /// semantics. Use this as the open-ended client escape hatch when no
    /// typed builder exists for the resource you need.
    ///
    /// Under the default [`RetryPolicy`] a GET is replayed after a 5xx
    /// or a lost response. For a resource whose GET has side effects,
    /// send it through [`Self::send_with_replay`] with [`Replay::Never`].
    pub async fn get<R: DeserializeOwned>(&self, path: &str) -> CirrusResult<R> {
        let url = self.resolve_url(path);
        self.send::<R, (), ()>(reqwest::Method::GET, &url, None, None)
            .await
    }

    /// GET with query parameters. `query` is anything `Serialize` —
    /// typically `&[("k", "v")]` or a struct. Replayed on the same terms
    /// as [`Self::get`].
    pub async fn get_with_query<R, Q>(&self, path: &str, query: &Q) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        Q: Serialize + ?Sized,
    {
        let url = self.resolve_url(path);
        self.send::<R, Q, ()>(reqwest::Method::GET, &url, Some(query), None)
            .await
    }

    /// Sends a bodiless request carrying extra request headers,
    /// deserializing the response into `R`.
    ///
    /// Salesforce defines a family of request headers that change how a
    /// call behaves — `Sforce-Auto-Assign`,
    /// `Sforce-Duplicate-Rule-Header`, `Sforce-Call-Options`,
    /// `Sforce-Query-Options`, `Sforce-Mru` — and this attaches them
    /// while keeping the retry policy, the 401 auto-refresh and the
    /// `Sforce-Limit-Info` capture that the typed verb methods provide.
    /// [`Self::send_json_with_headers`] is the same call with a JSON
    /// body.
    ///
    /// `query` is optional; path resolution follows [`Cirrus`]'s
    /// three-mode semantics. A header name or value that is not valid
    /// HTTP is refused with [`CirrusError::InvalidHeader`] before any
    /// request.
    ///
    /// Replay follows the method: under the default [`RetryPolicy`] a
    /// GET, PUT or DELETE is re-sent after a 5xx or a lost response and
    /// a POST or PATCH is not. [`Self::send_with_replay`] takes an
    /// explicit [`Replay`] instead.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// use serde_json::Value;
    ///
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// # let sf = Cirrus::builder().auth(auth).build()?;
    /// // Ask for smaller pages, and let the org resolve the `acme`
    /// // package's field names without their namespace prefix.
    /// let page: Value = sf
    ///     .send_with_headers(
    ///         cirrus::reqwest::Method::GET,
    ///         "query",
    ///         Some(&[("q", "SELECT Id, Rating__c FROM Account")]),
    ///         &[
    ///             ("Sforce-Query-Options", "batchSize=500"),
    ///             ("Sforce-Call-Options", "defaultNamespace=acme"),
    ///         ],
    ///     )
    ///     .await?;
    /// # let _ = page;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn send_with_headers<R>(
        &self,
        method: reqwest::Method,
        path: &str,
        query: Option<&[(&str, &str)]>,
        headers: &[(&str, &str)],
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
    {
        let url = self.resolve_url(path);
        self.send_resolved::<R, _, ()>(method, &url, query, headers, None, Replay::ByMethod)
            .await
    }

    /// Sends a JSON body with extra request headers, deserializing the
    /// response into `R`.
    ///
    /// [`Self::send_with_headers`] without the body; everything said
    /// there about the headers, the request loop and replay holds here.
    /// `body` is any [`Serialize`] value and is sent as
    /// `application/json` unless `headers` names a `Content-Type` of
    /// its own; a body that fails to serialize is
    /// [`CirrusError::Serialization`] with no request made.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// use serde_json::{Value, json};
    ///
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// # let sf = Cirrus::builder().auth(auth).build()?;
    /// // Create a Lead without running the org's assignment rules.
    /// let created: Value = sf
    ///     .send_json_with_headers(
    ///         cirrus::reqwest::Method::POST,
    ///         "sobjects/Lead",
    ///         None,
    ///         &[("Sforce-Auto-Assign", "FALSE")],
    ///         &json!({"LastName": "Chen", "Company": "Initech"}),
    ///     )
    ///     .await?;
    /// # let _ = created;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn send_json_with_headers<R, B>(
        &self,
        method: reqwest::Method,
        path: &str,
        query: Option<&[(&str, &str)]>,
        headers: &[(&str, &str)],
        body: &B,
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        B: Serialize + ?Sized,
    {
        let url = self.resolve_url(path);
        self.send_resolved(method, &url, query, headers, Some(body), Replay::ByMethod)
            .await
    }

    /// Sends a bodiless request with an explicit [`Replay`] choice,
    /// deserializing the response into `R`.
    ///
    /// Same request loop as [`Self::send_with_headers`] — retry policy,
    /// 401 auto-refresh and `Sforce-Limit-Info` capture included — but
    /// `replay` replaces the method-derived rule for re-sending a
    /// request whose outcome is unknown. Reach for it when the HTTP
    /// method says something different from what the endpoint does: a
    /// `GET` that writes takes [`Replay::Never`]; a read that has to be
    /// a `POST` takes [`Replay::Always`]. [`Self::send_json_with_replay`]
    /// is the same call with a JSON body.
    ///
    /// `query` is optional; path resolution follows [`Cirrus`]'s
    /// three-mode semantics.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, Replay, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// use serde_json::Value;
    ///
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// # let sf = Cirrus::builder().auth(auth).build()?;
    /// // A custom Apex REST GET the org documents as read-only, so a
    /// // lost response may be re-sent. `sf.apex()` itself never replays.
    /// let health: Value = sf
    ///     .send_with_replay(
    ///         cirrus::reqwest::Method::GET,
    ///         "/services/apexrest/Health",
    ///         None,
    ///         &[],
    ///         Replay::ByMethod,
    ///     )
    ///     .await?;
    /// # let _ = health;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn send_with_replay<R>(
        &self,
        method: reqwest::Method,
        path: &str,
        query: Option<&[(&str, &str)]>,
        headers: &[(&str, &str)],
        replay: Replay,
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
    {
        let url = self.resolve_url(path);
        self.send_resolved::<R, _, ()>(method, &url, query, headers, None, replay)
            .await
    }

    /// Sends a JSON body with an explicit [`Replay`] choice,
    /// deserializing the response into `R`.
    ///
    /// [`Self::send_with_replay`] with a body; the body is sent as
    /// [`Self::send_json_with_headers`] sends it.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, Replay, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// use serde_json::{Value, json};
    ///
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// # let sf = Cirrus::builder().auth(auth).build()?;
    /// // A custom Apex REST POST that only reads, which its author
    /// // documents, so a lost response may be re-sent.
    /// let report: Value = sf
    ///     .send_json_with_replay(
    ///         cirrus::reqwest::Method::POST,
    ///         "/services/apexrest/Report",
    ///         None,
    ///         &[],
    ///         &json!({"ids": ["001xx000003DGb2"]}),
    ///         Replay::Always,
    ///     )
    ///     .await?;
    /// # let _ = report;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn send_json_with_replay<R, B>(
        &self,
        method: reqwest::Method,
        path: &str,
        query: Option<&[(&str, &str)]>,
        headers: &[(&str, &str)],
        body: &B,
        replay: Replay,
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        B: Serialize + ?Sized,
    {
        let url = self.resolve_url(path);
        self.send_resolved(method, &url, query, headers, Some(body), replay)
            .await
    }

    /// Sends a request with an optional raw body and returns the
    /// response as it arrived: status, headers and body bytes.
    ///
    /// The same request loop as the typed verbs — the [`RetryPolicy`],
    /// the 401 auto-refresh and the `Sforce-Limit-Info` capture — for
    /// a body that is not JSON (a CSV upload, say) or a response that
    /// is not (a file, text, a body an Apex REST class wrote). Nothing
    /// is parsed: every status the loop lets through, a 4xx or 5xx
    /// included, comes back as `Ok` with that status on
    /// [`RawResponse::status`]. A 2xx body is as sent. A non-2xx body
    /// has bearer-token material replaced with `[redacted]`, as
    /// [`CirrusError::Api`]'s `raw` has, and is otherwise as sent rather
    /// than cut to the 2 KiB that `raw` keeps. The one status the loop
    /// keeps for itself is a 401 carrying `INVALID_SESSION_ID`, which is
    /// refreshed and retried like any other call and, when the retry
    /// gets the same answer, is `Err(CirrusError::Api)`. The response
    /// size limits apply: a 2xx body up to
    /// [`CirrusBuilder::max_response_size`], any other up to 256 KiB,
    /// past which the call is [`CirrusError::ResponseTooLarge`].
    ///
    /// `body` is sent with its own `Content-Type`, which replaces any
    /// in `headers`. `query`, `headers` and path resolution are as on
    /// [`Self::send_with_headers`]; `replay` is as on
    /// [`Self::send_with_replay`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, Replay, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// # let sf = Cirrus::builder().auth(auth).build()?;
    /// // A Connect REST file download, which has no typed handler and
    /// // answers with the file's bytes.
    /// let response = sf
    ///     .send_raw(
    ///         cirrus::reqwest::Method::GET,
    ///         "connect/files/069xx000000Abcd/content",
    ///         None,
    ///         &[],
    ///         None,
    ///         Replay::ByMethod,
    ///     )
    ///     .await?;
    /// if response.is_success() {
    ///     let file: &[u8] = &response.body;
    ///     # let _ = file;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn send_raw(
        &self,
        method: reqwest::Method,
        path: &str,
        query: Option<&[(&str, &str)]>,
        headers: &[(&str, &str)],
        body: Option<RawBody>,
        replay: Replay,
    ) -> CirrusResult<RawResponse> {
        let url = self.resolve_url(path);
        let url = match query {
            Some(query) => url_with_query(&url, query)?,
            None => url,
        };
        // The body's content type is part of the body; a Content-Type
        // among the caller's headers would otherwise go out twice.
        let mut headers: Vec<(&str, &str)> = headers
            .iter()
            .copied()
            .filter(|(name, _)| body.is_none() || !name.eq_ignore_ascii_case(CONTENT_TYPE.as_str()))
            .collect();
        if let Some(body) = &body {
            headers.push((CONTENT_TYPE.as_str(), body.content_type()));
        }
        self.dispatch(
            &method,
            &url,
            replay,
            &headers,
            |token: &str| {
                let mut request = self
                    .client
                    .request(method.clone(), url.as_str())
                    .bearer_auth(token);
                if let Some(body) = &body {
                    // bytes::Bytes is Arc-backed — clone is cheap.
                    request = request.body(body.bytes().clone());
                }
                Ok(request)
            },
            |status, headers, bytes, token| {
                // Only Salesforce's own expired-session answer is an
                // error here: the loop needs it as one to refresh.
                // Every other status is the endpoint's answer.
                if status == 401 {
                    let err = response::parse_error_response(status, &bytes);
                    if err.is_invalid_session() {
                        return Err(err);
                    }
                }
                // A non-2xx body is an intermediary's page as often as
                // the endpoint's, and those echo the request; the error
                // path scrubs the token from such a body, so this does.
                let body = if (200..300).contains(&status) {
                    bytes
                } else {
                    crate::error::redact_raw_body(bytes, token)
                };
                Ok(RawResponse {
                    status,
                    headers,
                    body,
                })
            },
        )
        .await
    }

    /// GET with query parameters for a resource whose GET has side
    /// effects, so a lost response must never be replayed. Same wire
    /// behavior as [`Self::get_with_query`]; only the retry
    /// classification differs.
    pub(crate) async fn get_with_query_no_replay<R, Q>(
        &self,
        path: &str,
        query: &Q,
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        Q: Serialize + ?Sized,
    {
        let url = self.resolve_url(path);
        self.send_resolved::<R, Q, ()>(
            reqwest::Method::GET,
            &url,
            Some(query),
            &[],
            None,
            Replay::Never,
        )
        .await
    }

    /// POST a JSON body.
    ///
    /// Never replayed once the request has reached the server: only 429
    /// and connect-phase failures retry. [`Self::send_json_with_replay`]
    /// with [`Replay::Always`] opts a documented read-only POST back in.
    pub async fn post<R, B>(&self, path: &str, body: &B) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        B: Serialize + ?Sized,
    {
        let url = self.resolve_url(path);
        self.send::<R, (), B>(reqwest::Method::POST, &url, None, Some(body))
            .await
    }

    /// PUT a JSON body.
    ///
    /// Salesforce REST proper rarely uses PUT; provided for surfaces that
    /// do (Tooling API, Apex REST, etc.). Replayed after a 5xx or a lost
    /// response like GET; when the endpoint behind the PUT is not
    /// idempotent, use [`Self::send_json_with_replay`] with
    /// [`Replay::Never`].
    pub async fn put<R, B>(&self, path: &str, body: &B) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        B: Serialize + ?Sized,
    {
        let url = self.resolve_url(path);
        self.send::<R, (), B>(reqwest::Method::PUT, &url, None, Some(body))
            .await
    }

    /// PATCH a JSON body. Never replayed once the request has reached
    /// the server, like [`Self::post`].
    pub async fn patch<R, B>(&self, path: &str, body: &B) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        B: Serialize + ?Sized,
    {
        let url = self.resolve_url(path);
        self.send::<R, (), B>(reqwest::Method::PATCH, &url, None, Some(body))
            .await
    }

    /// DELETE a resource. Salesforce typically returns 204 No Content on
    /// success — call with `R = ()`.
    ///
    /// Replayed after a 5xx or a lost response; a replay of a delete
    /// that had already committed can come back 404.
    /// [`Self::send_with_replay`] with [`Replay::Never`] opts out.
    pub async fn delete<R: DeserializeOwned>(&self, path: &str) -> CirrusResult<R> {
        let url = self.resolve_url(path);
        self.send::<R, (), ()>(reqwest::Method::DELETE, &url, None, None)
            .await
    }

    /// Internal: send a request to a fully-built absolute URL. Used by
    /// handlers that need percent-encoded path segments (sObject upsert by
    /// external ID, for example) — they construct the URL via
    /// [`Self::versioned_url`] and dispatch through this method.
    pub(crate) async fn send_at<R, Q, B>(
        &self,
        method: reqwest::Method,
        url: &str,
        query: Option<&Q>,
        body: Option<&B>,
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        Q: Serialize + ?Sized,
        B: Serialize + ?Sized,
    {
        self.send_at_with_replay(method, url, query, body, Replay::ByMethod)
            .await
    }

    /// [`Self::send_at`] with an explicit [`Replay`], for a handler whose
    /// HTTP method misstates the endpoint's effect.
    pub(crate) async fn send_at_with_replay<R, Q, B>(
        &self,
        method: reqwest::Method,
        url: &str,
        query: Option<&Q>,
        body: Option<&B>,
        replay: Replay,
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        Q: Serialize + ?Sized,
        B: Serialize + ?Sized,
    {
        self.send_resolved(method, url, query, &[], body, replay)
            .await
    }

    /// [`Self::send_at_with_replay`] with a caller-supplied response
    /// parser, for a handler whose endpoint documents a typed non-2xx body.
    pub(crate) async fn send_at_parsed<R, Q, B, P>(
        &self,
        method: reqwest::Method,
        url: &str,
        query: Option<&Q>,
        body: Option<&B>,
        replay: Replay,
        parse: P,
    ) -> CirrusResult<R>
    where
        Q: Serialize + ?Sized,
        B: Serialize + ?Sized,
        P: Fn(u16, &[u8]) -> CirrusResult<R> + Send + Sync,
    {
        let parts = JsonRequest {
            query,
            headers: &[],
            body,
        };
        self.send_resolved_with(method, url, parts, replay, parse)
            .await
    }

    /// Returns a pre-authenticated [`reqwest::RequestBuilder`] targeting
    /// the resolved URL. Path resolution follows
    /// [`Cirrus`]'s three-mode semantics; the bearer
    /// token is injected via [`AuthSession::access_token`]. The caller is
    /// then free to add headers, configure timeouts, set a custom body
    /// (multipart, form, raw bytes), and `.send()` the request.
    ///
    /// The request this returns leaves the SDK's request loop behind,
    /// so none of the following applies to it:
    ///
    /// - Salesforce-error-aware response parsing — the caller gets a
    ///   raw [`reqwest::Response`] to interpret.
    /// - The [`RetryPolicy`]: no backoff on a transient 5xx, no
    ///   `Retry-After` handling on a 429.
    /// - The 401 auto-refresh. The bearer token is fetched once, here;
    ///   once it expires the caller sees the 401 and has to invalidate
    ///   the session and rebuild the request.
    /// - `Sforce-Limit-Info` capture, so [`Self::last_limit_info`]
    ///   stops advancing.
    ///
    /// To add Salesforce request headers and keep all of that, use
    /// [`Self::send_with_headers`] or [`Self::send_json_with_headers`];
    /// for a body or a response that is not JSON, [`Self::send_raw`];
    /// for a plain typed call, one of the verb methods ([`Self::get`],
    /// [`Self::post`], …).
    pub async fn request_builder(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> CirrusResult<reqwest::RequestBuilder> {
        let url = self.resolve_url(path);
        self.check_transport_security(&url)?;
        let token = self.auth.access_token().await?;
        Ok(self.client.request(method, url).bearer_auth(&*token))
    }

    /// Executes a fully-prepared [`reqwest::Request`] using the SDK's
    /// HTTP client.
    ///
    /// Hands-off passthrough — no auth injection, no URL resolution, no
    /// response parsing. Useful for unusual cases where the caller has
    /// constructed the entire request themselves and just wants to share
    /// the SDK's connection pool.
    ///
    /// The request never enters the SDK's request loop, so — as with
    /// [`Self::request_builder`] — the [`RetryPolicy`], the 401
    /// auto-refresh and `Sforce-Limit-Info` capture do not apply:
    /// a transient 5xx or a 429 comes back as-is, an expired token
    /// surfaces as a 401 the caller must handle, and
    /// [`Self::last_limit_info`] stops advancing.
    ///
    /// To get an auth token for a custom request, use
    /// `client.auth().access_token().await?`.
    pub async fn execute(&self, request: reqwest::Request) -> CirrusResult<reqwest::Response> {
        self.client.execute(request).await.map_err(Into::into)
    }

    /// Shared 401 auth-refresh tail used by every send path.
    ///
    /// On a 401 carrying `INVALID_SESSION_ID` that hasn't already been
    /// retried this call, invalidate the cached token (compare-and-swap
    /// against `token`) and fetch a fresh one. Returns
    /// [`AuthRetry::Retry`] carrying that token when it is genuinely
    /// different — the caller should set its own `auth_retried` latch and
    /// loop, sending the carried token rather than asking the session
    /// again — or [`AuthRetry::Done`] otherwise. `auth_retried`
    /// short-circuits the whole check so the refresh happens at most once.
    ///
    /// Handing the token back matters for a session that mints on every
    /// call (caching disabled, or a bespoke implementation): a second
    /// `access_token()` would spend another grant, fire another rotation
    /// callback, and send a token other than the one that was checked.
    ///
    /// Every send path reaches this through the shared [`Self::dispatch`]
    /// loop, so the refresh behavior lives in one place. This is the place
    /// to change it.
    ///
    /// `is_retryable_401` is computed by the caller from the response
    /// *before* this future is awaited — deliberately not a borrow of the
    /// `CirrusResult<T>`, so this future stays `Send` without forcing a
    /// `T: Sync` bound on the streaming send paths.
    async fn auth_retry_decision(
        &self,
        is_retryable_401: bool,
        token: &str,
        auth_retried: bool,
    ) -> CirrusResult<AuthRetry<'_>> {
        if auth_retried || !is_retryable_401 {
            return Ok(AuthRetry::Done);
        }
        tracing::warn!(
            target: "cirrus::auth",
            "received 401; invalidating cached token and retrying once",
        );
        self.auth.invalidate(token).await;
        let fresh = self.auth.access_token().await?;
        if *fresh == *token {
            tracing::warn!(
                target: "cirrus::auth",
                "auth session returned same token after invalidate; surfacing 401 (likely static auth or scope/permission issue)",
            );
            return Ok(AuthRetry::Done);
        }
        Ok(AuthRetry::Retry(fresh))
    }

    /// [`Self::dispatch_with`] for a body read whole: collects it under
    /// the 2xx cap, or the fixed non-2xx cap, and hands the bytes to
    /// `parse` with the bearer token the attempt carried, so a path that
    /// keeps body text on success can scrub it as the error path does.
    async fn dispatch<T, MakeReq, Parse>(
        &self,
        method: &reqwest::Method,
        url: &str,
        replay: retry::Replay,
        headers: &[(&str, &str)],
        make_request: MakeReq,
        parse: Parse,
    ) -> CirrusResult<T>
    where
        MakeReq: Fn(&str) -> CirrusResult<reqwest::RequestBuilder>,
        Parse: Fn(u16, reqwest::header::HeaderMap, bytes::Bytes, &str) -> CirrusResult<T>,
    {
        let parse = &parse;
        self.dispatch_with(
            method,
            url,
            replay,
            headers,
            make_request,
            |status, headers, response, token| async move {
                let cap = if (200..300).contains(&status) {
                    self.max_response_size.unwrap_or(usize::MAX)
                } else {
                    NON_SUCCESS_BODY_CAP
                };
                settle_collected(status, headers, response, cap, |status, headers, bytes| {
                    parse(status, headers, bytes, &token)
                })
                .await
            },
        )
        .await
    }

    /// Shared request loop behind every send path.
    ///
    /// Two nested retry layers, each with its own budget:
    ///
    /// - **Inner loop** — the [`RetryPolicy`]-driven transient retry
    ///   (429/5xx and network errors), counted by `attempt`.
    /// - **Outer loop** — the 401 auth-refresh retry, latched to at most
    ///   two passes via [`Self::auth_retry_decision`].
    ///
    /// `attempt` resets to zero when the outer loop re-enters with the
    /// token the refresh obtained: transient flakiness and credential
    /// staleness are independent failure classes, so retries burned on
    /// throttling before a 401 must not starve the post-refresh request.
    /// The reset
    /// also restarts the backoff schedule from `base_delay`. Total work
    /// stays bounded at `2 * (max_retries + 1)` requests because the
    /// outer loop is latched.
    ///
    /// `make_request` builds a fresh request from the current bearer
    /// token, once per attempt ([`reqwest::RequestBuilder`] is consumed
    /// by `send`); an `Err` from it aborts the whole call without
    /// retrying. `headers` are the caller's request headers, checked
    /// here before any request and attached to every attempt, so a
    /// malformed pair is [`CirrusError::InvalidHeader`] rather than the
    /// builder failure reqwest would defer to `send`. `finish` decides
    /// what a response that is not being retried becomes: it is where
    /// the body is read ([`Self::dispatch`]), or deliberately left
    /// unread ([`Self::fetch_stream`]). It receives the attempt's token
    /// owned, so the future it returns borrows nothing from its
    /// arguments: an `AsyncFn` taking `&str` would leave that future's
    /// `Send` unprovable for every lifetime, and every public send path
    /// has to stay `Send`. `Sforce-Limit-Info` capture happens here, on
    /// every response, so no send path can forget it.
    ///
    /// `replay` replaces the method-derived idempotency assumption where
    /// the HTTP method misstates an endpoint's effect: Apex REST,
    /// anonymous Apex and the Bulk job-data upload opt out, the sObject
    /// Collections `POST` retrieve opts in.
    async fn dispatch_with<T, MakeReq, Finish, Fut>(
        &self,
        method: &reqwest::Method,
        url: &str,
        replay: retry::Replay,
        headers: &[(&str, &str)],
        make_request: MakeReq,
        finish: Finish,
    ) -> CirrusResult<T>
    where
        MakeReq: Fn(&str) -> CirrusResult<reqwest::RequestBuilder>,
        Finish: Fn(u16, reqwest::header::HeaderMap, reqwest::Response, String) -> Fut,
        Fut: Future<Output = Settled<T>>,
    {
        self.check_transport_security(url)?;
        let headers = validate_headers(headers)?;
        let mut auth_retried = false;
        let mut attempt: u32 = 0;
        // The token the 401 refresh obtained, carried into the next pass
        // so the session is not asked a second time.
        let mut refreshed: Option<Cow<'_, str>> = None;
        loop {
            let token = match refreshed.take() {
                Some(token) => token,
                None => self.auth.access_token().await?,
            };

            let result: CirrusResult<T> = loop {
                let mut request = make_request(&token)?;
                for (name, value) in &headers {
                    request = request.header(name.clone(), value.clone());
                }

                // Both a request that never got a response and a
                // response whose body dies mid-stream are transport
                // failures with the same ambiguity, so they share one
                // retry decision below.
                let transport_error: CirrusError = match request.send().await {
                    Ok(response) => {
                        let status = response.status().as_u16();
                        let headers = response.headers().clone();
                        self.update_limit_info(&headers);

                        if retry::should_retry_status(
                            &self.retry_policy,
                            method,
                            replay,
                            status,
                            attempt,
                        ) && let Some(delay) = retry::compute_delay(
                            &self.retry_policy,
                            attempt,
                            retry::parse_retry_after(&headers),
                        ) {
                            // Drain a prefix of the body so the
                            // connection returns to the pool clean. A
                            // body past the prefix is dropped with its
                            // connection, which is then not pooled:
                            // giving up a connection is cheaper than
                            // inflating a hostile body to reuse it.
                            let _ = collect_body(response, RETRY_DRAIN_CAP).await;
                            tokio::time::sleep(delay).await;
                            attempt += 1;
                            continue;
                        }

                        match finish(status, headers, response, token.to_string()).await {
                            Settled::Final(result) => break result,
                            Settled::Transport(e) => e,
                        }
                    }
                    // reqwest keeps a request it could not build and
                    // reports it here, from `send`. Nothing left the
                    // machine, so it is the caller's input at fault,
                    // not the transport: `Http` would invite a caller's
                    // own retry wrapper to re-run a deterministic
                    // failure. The send paths check their inputs
                    // before the loop; this catches what they miss.
                    Err(mut e) if e.is_builder() => {
                        // The query string is caller data (SOQL, an
                        // Apex script), dropped as `From<reqwest::Error>`
                        // drops it. reqwest's own text stops short of the
                        // cause, which is the part that says what to fix.
                        if let Some(url) = e.url_mut() {
                            url.set_query(None);
                        }
                        let message = match std::error::Error::source(&e) {
                            Some(cause) => format!("{e}: {cause}"),
                            None => e.to_string(),
                        };
                        break Err(CirrusError::InvalidInput {
                            field: "request",
                            message,
                        });
                    }
                    Err(e) => e.into(),
                };

                if retry::should_retry_network(
                    &self.retry_policy,
                    method,
                    replay,
                    &transport_error,
                    attempt,
                ) && let Some(delay) = retry::compute_delay(&self.retry_policy, attempt, None)
                {
                    tokio::time::sleep(delay).await;
                    attempt += 1;
                    continue;
                }
                break Err(transport_error);
            };

            // An unparsed error body is whatever an intermediary chose
            // to return, and those pages echo the request that provoked
            // them. Scrub the credential here, where the token for the
            // attempt is still in hand, before the error can reach a
            // log sink.
            let result = result.map_err(|e| e.redact_secrets(&token));

            // Refresh only when Salesforce itself says the token is the
            // problem: a 401 carrying INVALID_SESSION_ID. Any other 401
            // is the endpoint's own verdict — an Apex REST class can set
            // the status, a scope check can refuse the call — so a fresh
            // token would not change it, and the replay would re-run
            // whatever the request did. If the auth session can't
            // refresh (returns the same token), surface the 401 verbatim.
            let is_retryable_401 = matches!(&result, Err(err) if err.is_invalid_session());
            match self
                .auth_retry_decision(is_retryable_401, &token, auth_retried)
                .await?
            {
                AuthRetry::Retry(fresh) => {
                    refreshed = Some(fresh);
                    auth_retried = true;
                    attempt = 0;
                    continue;
                }
                AuthRetry::Done => return result,
            }
        }
    }

    async fn send<R, Q, B>(
        &self,
        method: reqwest::Method,
        url: &str,
        query: Option<&Q>,
        body: Option<&B>,
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        Q: Serialize + ?Sized,
        B: Serialize + ?Sized,
    {
        self.send_resolved(method, url, query, &[], body, Replay::ByMethod)
            .await
    }

    async fn send_resolved<R, Q, B>(
        &self,
        method: reqwest::Method,
        url: &str,
        query: Option<&Q>,
        headers: &[(&str, &str)],
        body: Option<&B>,
        replay: retry::Replay,
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
        Q: Serialize + ?Sized,
        B: Serialize + ?Sized,
    {
        let parts = JsonRequest {
            query,
            headers,
            body,
        };
        self.send_resolved_with(method, url, parts, replay, |status, bytes| {
            response::parse_response_bytes(status, bytes)
        })
        .await
    }

    /// [`Self::send_resolved`] with a caller-supplied parser for the
    /// terminal response, for an endpoint whose non-2xx body is a
    /// documented typed shape rather than the standard error array (the
    /// sObject Tree rollback, which arrives as HTTP 400). The parser sees
    /// every response the retry loop lets through; retry, the 401 refresh
    /// and limit-info capture are unchanged.
    async fn send_resolved_with<R, Q, B, P>(
        &self,
        method: reqwest::Method,
        url: &str,
        parts: JsonRequest<'_, Q, B>,
        replay: retry::Replay,
        parse: P,
    ) -> CirrusResult<R>
    where
        Q: Serialize + ?Sized,
        B: Serialize + ?Sized,
        P: Fn(u16, &[u8]) -> CirrusResult<R> + Send + Sync,
    {
        // The query and the body are encoded once, before the loop:
        // a value that cannot be encoded is the caller's mistake and is
        // reported as such, and the attempts then share one buffer.
        let url = match parts.query {
            Some(query) => Cow::Owned(url_with_query(url, query)?),
            None => Cow::Borrowed(url),
        };
        let body = parts
            .body
            .map(serde_json::to_vec)
            .transpose()?
            .map(bytes::Bytes::from);
        // A caller-supplied Content-Type wins over the JSON default,
        // as it does on `reqwest::RequestBuilder::json`.
        let content_type_set = parts
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(CONTENT_TYPE.as_str()));
        self.dispatch(
            &method,
            &url,
            replay,
            parts.headers,
            |token: &str| {
                let mut request = self
                    .client
                    .request(method.clone(), url.as_ref())
                    .bearer_auth(token);
                if let Some(body) = &body {
                    if !content_type_set {
                        request = request
                            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                    }
                    // bytes::Bytes is Arc-backed — clone is cheap.
                    request = request.body(body.clone());
                }
                Ok(request)
            },
            |status, _headers, bytes, _token| parse(status, &bytes),
        )
        .await
    }

    /// Sends a request with a raw body (e.g. CSV) and a custom Content-Type,
    /// parsing the response as JSON via [`response::parse_response_bytes`].
    ///
    /// Used by Bulk 2.0 ingest uploads — the request body is `text/csv`, the
    /// response is the standard JSON job envelope. Path resolution still
    /// follows [`Cirrus`]'s three-mode semantics.
    ///
    /// `replay` says whether a lost response may be re-sent; a body
    /// that submits data (rather than replacing a resource) passes
    /// [`retry::Replay::Never`] even on an idempotent method.
    pub(crate) async fn send_with_body<R>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: bytes::Bytes,
        content_type: &str,
        replay: retry::Replay,
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
    {
        let url = self.resolve_url(path);
        self.dispatch(
            &method,
            &url,
            replay,
            &[],
            |token: &str| {
                // bytes::Bytes is Arc-backed — clone is cheap.
                Ok(self
                    .client
                    .request(method.clone(), &url)
                    .bearer_auth(token)
                    .header(reqwest::header::CONTENT_TYPE, content_type)
                    .body(body.clone()))
            },
            |status, _headers, bytes, _token| response::parse_response_bytes(status, &bytes),
        )
        .await
    }

    /// Sends a multipart/form-data request with one JSON metadata part
    /// and one binary blob part.
    ///
    /// Used by sObject blob inserts/updates (ContentVersion / Document /
    /// Attachment / any object with a blob field). Each retry iteration
    /// rebuilds the [`reqwest::multipart::Form`] from the raw parts —
    /// the form itself isn't Clone, but the underlying `Vec<u8>` JSON
    /// and `bytes::Bytes` blob are cheap to clone.
    ///
    /// Path resolution follows [`Cirrus`]'s three-mode
    /// semantics. Goes through the same retry + auth-refresh +
    /// `Sforce-Limit-Info` capture as the other send methods.
    // Internal transport helper: the public surface
    // ([`crate::handlers::sobjects::SObjectHandler::create_with_blob`])
    // groups these into a [`crate::BlobUploadSpec`] struct. Keeping
    // this fn positional avoids a second public-or-pub(crate) struct
    // just for transport.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_multipart<R>(
        &self,
        method: reqwest::Method,
        path: &str,
        json_part_name: &str,
        json_bytes: Vec<u8>,
        blob_part_name: &str,
        blob_filename: &str,
        blob_content_type: &str,
        blob: bytes::Bytes,
    ) -> CirrusResult<R>
    where
        R: DeserializeOwned,
    {
        let url = self.resolve_url(path);
        self.dispatch(
            &method,
            &url,
            retry::Replay::ByMethod,
            &[],
            |token: &str| {
                // Build a fresh Form per attempt — Form isn't Clone.
                // The Vec<u8> JSON clone is one alloc (typically <1KB
                // metadata). The blob goes through Part::stream so that
                // its underlying Arc-backed bytes::Bytes is forwarded
                // zero-copy — Part::bytes would force a to_vec() and
                // copy up to 2GB for ContentVersion uploads on each
                // retry attempt.
                let json_part = reqwest::multipart::Part::bytes(json_bytes.clone())
                    .mime_str("application/json")
                    .map_err(|e| {
                        CirrusError::InvalidHeader(format!("invalid JSON part content-type: {e}"))
                    })?;
                let blob_part = reqwest::multipart::Part::stream(reqwest::Body::from(blob.clone()))
                    .file_name(blob_filename.to_string())
                    .mime_str(blob_content_type)
                    .map_err(|e| {
                        CirrusError::InvalidHeader(format!("invalid blob part content-type: {e}"))
                    })?;
                let form = reqwest::multipart::Form::new()
                    .part(json_part_name.to_string(), json_part)
                    .part(blob_part_name.to_string(), blob_part);

                Ok(self
                    .client
                    .request(method.clone(), &url)
                    .bearer_auth(token)
                    .multipart(form))
            },
            |status, _headers, bytes, _token| response::parse_response_bytes(status, &bytes),
        )
        .await
    }

    /// Fetches a response as raw bytes (e.g. CSV) plus its headers, with
    /// the standard Salesforce error-array parsing on non-2xx.
    ///
    /// Used by Bulk 2.0 result downloads — the response body is `text/csv`
    /// and the caller may need response headers for cursor pagination
    /// (`Sforce-Locator`, `Sforce-NumberOfRecords`) — and by the other
    /// raw-body downloads: Event Monitoring log files, sObject blob fields
    /// and the Apex log body. Path resolution still follows [`Cirrus`]'s
    /// three-mode semantics.
    pub(crate) async fn fetch_raw(
        &self,
        method: reqwest::Method,
        path: &str,
        accept: &str,
        query: Option<&[(&str, &str)]>,
    ) -> CirrusResult<(reqwest::header::HeaderMap, bytes::Bytes)> {
        let url = self.resolve_url(path);
        self.dispatch(
            &method,
            &url,
            retry::Replay::ByMethod,
            &[],
            |token: &str| Ok(self.raw_request(&method, &url, accept, query, token)),
            |status, headers, bytes, _token| {
                if (200..300).contains(&status) {
                    Ok((headers, bytes))
                } else {
                    Err(response::parse_error_response(status, &bytes))
                }
            },
        )
        .await
    }

    /// Internal: the streaming sibling of [`Self::fetch_raw`]. The
    /// request goes through the same loop, but a 2xx body is handed back
    /// as a [`ByteStream`] instead of being collected, so it is not
    /// subject to `max_response_size` and nothing is replayed once it
    /// has started. A non-2xx body is still collected under the error
    /// cap and parsed, so an `INVALID_SESSION_ID` 401 still refreshes.
    pub(crate) async fn fetch_stream(
        &self,
        method: reqwest::Method,
        path: &str,
        accept: &str,
        query: Option<&[(&str, &str)]>,
    ) -> CirrusResult<ByteStream> {
        let url = self.resolve_url(path);
        self.dispatch_with(
            &method,
            &url,
            retry::Replay::ByMethod,
            &[],
            |token: &str| Ok(self.raw_request(&method, &url, accept, query, token)),
            |status, headers, response, _token| async move {
                if (200..300).contains(&status) {
                    return Settled::Final(Ok(ByteStream::new(status, headers, response)));
                }
                settle_collected(
                    status,
                    headers,
                    response,
                    NON_SUCCESS_BODY_CAP,
                    |status, _headers, bytes| Err(response::parse_error_response(status, &bytes)),
                )
                .await
            },
        )
        .await
    }

    /// A bearer-authenticated request for a raw-body resource: the
    /// `Accept` the resource documents and optional query pairs.
    fn raw_request(
        &self,
        method: &reqwest::Method,
        url: &str,
        accept: &str,
        query: Option<&[(&str, &str)]>,
        token: &str,
    ) -> reqwest::RequestBuilder {
        let mut request = self
            .client
            .request(method.clone(), url)
            .bearer_auth(token)
            .header(reqwest::header::ACCEPT, accept);
        if let Some(q) = query {
            request = request.query(q);
        }
        request
    }

    /// Sends a conditional GET carrying `If-Modified-Since`, returning
    /// `None` when the org answers `304 Not Modified`.
    ///
    /// `since` is an already-formatted IMF-fixdate. Goes through the
    /// same retry policy, auth-refresh, `Sforce-Limit-Info` capture and
    /// body handling as the other send paths — a 2xx that doesn't fit
    /// `R` surfaces as [`CirrusError::InvalidResponse`] with a scrubbed
    /// excerpt, exactly as it does on the unconditional path.
    pub(crate) async fn get_if_modified_since<R: DeserializeOwned>(
        &self,
        path: &str,
        since: &str,
    ) -> CirrusResult<Option<R>> {
        let method = reqwest::Method::GET;
        let url = self.resolve_url(path);
        self.dispatch(
            &method,
            &url,
            retry::Replay::ByMethod,
            &[],
            |token: &str| {
                Ok(self
                    .client
                    .request(method.clone(), &url)
                    .bearer_auth(token)
                    .header(reqwest::header::IF_MODIFIED_SINCE, since))
            },
            |status, _headers, bytes, _token| {
                // 304 is "your cache is still good", not a failure —
                // and it carries no body to deserialize.
                if status == 304 {
                    return Ok(None);
                }
                response::parse_response_bytes(status, &bytes).map(Some)
            },
        )
        .await
    }
}

/// Builder for [`Cirrus`].
///
/// Required: an [`AuthSession`] via [`auth`](Self::auth). Everything else has
/// a sensible default.
#[derive(Default)]
pub struct CirrusBuilder {
    auth: Option<SharedAuth>,
    api_version: Option<String>,
    user_agent: Option<String>,
    http_client: Option<reqwest::Client>,
    proxies: Vec<reqwest::Proxy>,
    retry_policy: Option<RetryPolicy>,
    // Outer `Option` is "did the caller set this"; inner `None` is the
    // caller asking for no deadline at all.
    connect_timeout: Option<Option<Duration>>,
    read_timeout: Option<Option<Duration>>,
    max_response_size: Option<Option<usize>>,
    allow_insecure_transport: bool,
}

impl CirrusBuilder {
    /// Sets the auth session (any [`AuthSession`] implementation wrapped in
    /// `Arc`). Required.
    pub fn auth(mut self, auth: SharedAuth) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Sets the Salesforce REST API version, e.g. `"v68.0"`. Defaults to
    /// [`DEFAULT_API_VERSION`].
    ///
    /// Salesforce writes this URI segment as `vXX.X`, or as the alias
    /// `latest` to track the org's newest release. Anything else — the
    /// bare `"68.0"` that [`ApiVersion::version`] carries, for instance
    /// — is rejected by [`build`](Self::build) rather than turning every
    /// later call into a `NOT_FOUND`, and so is a version older than
    /// [`MIN_API_VERSION`].
    pub fn api_version(mut self, version: impl Into<String>) -> Self {
        self.api_version = Some(version.into());
        self
    }

    /// Overrides the default User-Agent header.
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = Some(ua.into());
        self
    }

    /// Supplies a pre-configured `reqwest::Client`. Useful for sharing a
    /// connection pool across multiple SDK clients or for installing custom
    /// middleware. When provided, the builder's `user_agent`,
    /// `connect_timeout`, `read_timeout` and [`proxy`](Self::proxy)
    /// settings are ignored — the supplied client owns its own headers,
    /// timeouts, redirect policy, content-encoding support and proxy
    /// configuration.
    ///
    /// The loopback exemption to the https rule stays in force for a
    /// supplied client, so one that routes through a proxy (reqwest's
    /// default reads `HTTP_PROXY` and the system proxy) carries the
    /// session token to that proxy in the clear for a plaintext loopback
    /// target. Build such a client with `no_proxy()`, or exempt the
    /// loopback hosts in its proxy's `NoProxy` rules.
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(client);
        self
    }

    /// Routes every request the client this builder creates through
    /// `proxy`. May be called more than once; the first proxy that
    /// matches a request's URL is used, as on `reqwest::ClientBuilder`.
    ///
    /// Without this, the client uses no proxy at all: it ignores
    /// `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and the operating
    /// system's proxy settings, which a stock `reqwest::Client` obeys.
    /// A plaintext request to a loopback host is exempt from the https
    /// rule because the hop never leaves the machine, and an ambient
    /// proxy would silently break that: the request, session token
    /// included, would be forwarded to the proxy in the clear.
    ///
    /// With a proxy configured here, the exemption is withdrawn: a
    /// plaintext loopback target is refused like any other `http://`
    /// target unless [`allow_insecure_transport`](Self::allow_insecure_transport)
    /// is set, since the proxy may well intercept it. `https` targets
    /// are tunneled through the proxy with `CONNECT`, so the token
    /// stays inside TLS.
    ///
    /// Ignored when [`http_client`](Self::http_client) supplies a client.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// let sf = Cirrus::builder()
    ///     .auth(auth)
    ///     .proxy(cirrus::reqwest::Proxy::all("http://proxy.corp.example:3128")?)
    ///     .build()?;
    /// # let _ = sf;
    /// # Ok(())
    /// # }
    /// ```
    pub fn proxy(mut self, proxy: reqwest::Proxy) -> Self {
        self.proxies.push(proxy);
        self
    }

    /// Sets the connect-phase timeout for the HTTP client this builder
    /// creates. Defaults to [`DEFAULT_CONNECT_TIMEOUT`]; pass `None` to
    /// wait indefinitely for a connection.
    ///
    /// Ignored when [`http_client`](Self::http_client) supplies a client.
    pub fn connect_timeout(mut self, timeout: impl Into<Option<Duration>>) -> Self {
        self.connect_timeout = Some(timeout.into());
        self
    }

    /// Sets the read timeout for the HTTP client this builder creates.
    /// Defaults to [`DEFAULT_READ_TIMEOUT`]; pass `None` to wait
    /// indefinitely.
    ///
    /// The deadline covers the whole in-flight request until the
    /// response head arrives — request-body upload and org processing
    /// included — and after that the gap between two response chunks.
    /// Widen it for a large Bulk 2.0 or blob **upload**, for draining a
    /// very large result page over a slow link, and for a call the org
    /// takes a long time to answer.
    ///
    /// A request that hits the deadline is surfaced as a timeout rather
    /// than re-sent. With [`RetryPolicy::retry_read_timeouts`] on, the
    /// worst case becomes `(max_retries + 1) × read_timeout` plus
    /// backoff, doubled across a 401 refresh.
    ///
    /// Ignored when [`http_client`](Self::http_client) supplies a client.
    pub fn read_timeout(mut self, timeout: impl Into<Option<Duration>>) -> Self {
        self.read_timeout = Some(timeout.into());
        self
    }

    /// Caps the decoded size of a successful (2xx) response body, in
    /// bytes. Defaults to [`DEFAULT_MAX_RESPONSE_SIZE`]; pass `None` for
    /// no cap.
    ///
    /// The cap applies to every call that reads a response through the
    /// client: typed JSON calls, Bulk 2.0 result pages, Event Monitoring
    /// downloads, blob-upload responses and conditional GETs. The
    /// default sits above the 1 GB Bulk result file, so no documented
    /// response trips it. Raise it, or pass `None`, only for a client
    /// that trusts every host it talks to: a compressed body inflates
    /// far beyond its size on the wire, and the cap is what keeps one
    /// from filling memory. A larger body fails with
    /// [`CirrusError::ResponseTooLarge`] without being buffered.
    ///
    /// Bodies of non-2xx responses are capped at a fixed 256 KiB
    /// regardless of this setting. Two paths sit outside any cap:
    /// [`Cirrus::execute`] hands back the raw response, and the
    /// streaming Event Monitoring downloads hand the body over as a
    /// [`ByteStream`] of chunks that the client never holds whole.
    pub fn max_response_size(mut self, limit: impl Into<Option<usize>>) -> Self {
        self.max_response_size = Some(limit.into());
        self
    }

    /// Sets the [`RetryPolicy`] for transient-failure handling.
    /// Defaults to [`RetryPolicy::default`] (3 retries, exponential
    /// backoff with full jitter, 100 ms base, 30 s cap, retry on
    /// idempotent 5xx). Pass [`RetryPolicy::none`] to disable retries
    /// entirely.
    pub fn retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = Some(policy);
        self
    }

    /// Allows requests to carry the Salesforce session token over
    /// plaintext `http://` to a non-loopback host, or to a loopback
    /// host through a [`proxy`](Self::proxy).
    ///
    /// Off by default: the token is the org session id, and RFC 6750
    /// §5.3 requires TLS for any request that bears one. Turn this on
    /// only for a deliberate plaintext hop you control, such as a
    /// recording proxy on a trusted network.
    pub fn allow_insecure_transport(mut self, allow: bool) -> Self {
        self.allow_insecure_transport = allow;
        self
    }

    /// Finalizes the builder.
    ///
    /// Fails when no [`auth`](Self::auth) session was supplied, when
    /// [`api_version`](Self::api_version) isn't a version segment
    /// Salesforce recognizes or is older than [`MIN_API_VERSION`], when
    /// the auth session's instance URL would send the session token in
    /// the clear, or when the session's tokens are DPoP-bound
    /// ([`AuthSession::dpop`] returns a key): the client sends every
    /// token as a bearer token and signs no DPoP proof, so Salesforce
    /// would refuse each request.
    pub fn build(self) -> CirrusResult<Cirrus> {
        let auth = self.auth.ok_or(CirrusError::MissingField("auth"))?;
        if auth.dpop().is_some() {
            return Err(CirrusError::InvalidInput {
                field: "auth",
                message: "the session's tokens are DPoP-bound, and this client sends no DPoP \
                          proofs; use a session without a DPoP key"
                    .to_string(),
            });
        }
        let api_version = self
            .api_version
            .unwrap_or_else(|| DEFAULT_API_VERSION.to_string());
        validate_api_version(&api_version)?;
        // A supplied client's proxy configuration is its owner's
        // business; only a proxy this builder installs is known to be
        // on the path.
        let proxied = self.http_client.is_none() && !self.proxies.is_empty();
        check_transport_security(
            "instance URL",
            auth.instance_url(),
            self.allow_insecure_transport,
            proxied,
        )?;

        let client = if let Some(c) = self.http_client {
            c
        } else {
            let ua = self.user_agent.as_deref().unwrap_or(DEFAULT_USER_AGENT);
            let mut headers = HeaderMap::new();
            headers.insert(
                USER_AGENT,
                HeaderValue::from_str(ua).map_err(|e| CirrusError::InvalidHeader(e.to_string()))?,
            );
            let mut builder =
                cirrus_auth::transport::merge_bundled_roots(reqwest::Client::builder())
                    .default_headers(headers)
                    // Salesforce compresses a response only when the request
                    // carries Accept-Encoding, which this turns on.
                    .gzip(true)
                    // Following a 3xx would re-send the request — bearer
                    // token included — to whatever host the Location header
                    // names, so a redirect is surfaced as an error for the
                    // caller to inspect.
                    .redirect(reqwest::redirect::Policy::none())
                    // reqwest obeys HTTP_PROXY and the system proxy by
                    // default, and a proxy on the path is what the loopback
                    // exemption to the https rule assumes there is not. Only
                    // a proxy named on the builder is used.
                    .no_proxy();
            for proxy in self.proxies {
                builder = builder.proxy(proxy);
            }
            if let Some(t) = self
                .connect_timeout
                .unwrap_or(Some(DEFAULT_CONNECT_TIMEOUT))
            {
                builder = builder.connect_timeout(t);
            }
            if let Some(t) = self.read_timeout.unwrap_or(Some(DEFAULT_READ_TIMEOUT)) {
                builder = builder.read_timeout(t);
            }
            builder.build().map_err(CirrusError::HttpClient)?
        };

        Ok(Cirrus {
            client,
            auth,
            api_version,
            retry_policy: self.retry_policy.unwrap_or_default(),
            allow_insecure_transport: self.allow_insecure_transport,
            proxied,
            max_response_size: self
                .max_response_size
                .unwrap_or(Some(DEFAULT_MAX_RESPONSE_SIZE)),
            last_limit_info: Arc::new(RwLock::new(None)),
        })
    }

    /// Builds a client and immediately discovers the highest API
    /// version the org supports via `GET /services/data`, replacing
    /// the configured `api_version` with the discovered value.
    ///
    /// Useful when you don't want to lock into [`DEFAULT_API_VERSION`]
    /// — newer Salesforce releases add fields and endpoints that
    /// won't be visible against an older version. Costs one extra
    /// `GET /services/data` round-trip on client construction.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use cirrus::{Cirrus, auth::StaticTokenAuth};
    /// use std::sync::Arc;
    ///
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// let auth = Arc::new(StaticTokenAuth::new("tok", "https://my-org.my.salesforce.com"));
    /// let sf = Cirrus::builder()
    ///     .auth(auth)
    ///     .build_with_latest_version()
    ///     .await?;
    /// // sf.api_version() now returns "v68.0" (or whatever the org's
    /// // highest is) rather than the SDK's compile-time default.
    /// # Ok(())
    /// # }
    /// ```
    pub async fn build_with_latest_version(self) -> CirrusResult<Cirrus> {
        let bootstrap = self.build()?;
        let latest = bootstrap.latest_api_version().await?;
        // The discovered value is server-supplied, so it gets the same
        // check a configured one does before it becomes a path segment.
        validate_api_version(&latest)?;
        Ok(Cirrus {
            api_version: latest,
            ..bootstrap
        })
    }
}

/// Rejects a target that would carry the Salesforce session token in
/// the clear.
///
/// RFC 6750 §5.3 makes TLS mandatory for requests bearing an OAuth
/// bearer token, and the value here is the org session id: anything
/// on the path can replay it for the session's lifetime. Loopback
/// hosts are exempt when the client uses no proxy, because a local
/// mock server or sidecar is then the only thing on the path; with a
/// proxy configured (`proxied`), that path runs through the proxy and
/// the exemption is withdrawn. `allow_insecure` reflects the caller's
/// deliberate opt-out of both.
fn check_transport_security(
    field: &'static str,
    url: &str,
    allow_insecure: bool,
    proxied: bool,
) -> CirrusResult<()> {
    if allow_insecure {
        return Ok(());
    }
    let mut parsed = url::Url::parse(url)?;
    if cirrus_auth::transport::is_secure_transport_for(&parsed, proxied) {
        return Ok(());
    }
    let why = if cirrus_auth::transport::is_loopback_host(&parsed) {
        "a loopback target is reached through the configured proxy, so the Salesforce session \
         token would travel to the proxy in the clear"
    } else {
        "the Salesforce session token must not travel in the clear"
    };
    // The query string is caller data (a SOQL statement, an Apex
    // script); the message names the target without it, as the
    // transport errors do.
    parsed.set_query(None);
    Err(CirrusError::InvalidInput {
        field,
        message: format!(
            "`{parsed}` is not an https target, and {why}; \
             opt out with CirrusBuilder::allow_insecure_transport if the plaintext hop is deliberate",
        ),
    })
}

/// Checks caller-supplied request headers before any request is built.
///
/// reqwest accepts an invalid name or value on the builder and fails
/// the request at `send`, as a builder error; checking here reports the
/// pair as [`CirrusError::InvalidHeader`] without a request, and lets
/// every attempt reuse the parsed pairs. The message names the header,
/// never its value, which can be a credential or record data.
fn validate_headers(headers: &[(&str, &str)]) -> CirrusResult<Vec<(HeaderName, HeaderValue)>> {
    headers
        .iter()
        .map(|(name, value)| {
            let parsed_name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| CirrusError::InvalidHeader(format!("header name {name:?}: {e}")))?;
            let parsed_value = HeaderValue::from_str(value).map_err(|e| {
                CirrusError::InvalidHeader(format!("value of header {name:?}: {e}"))
            })?;
            Ok((parsed_name, parsed_value))
        })
        .collect()
}

/// Appends `query` to `url` as form-encoded pairs, the way
/// `reqwest::RequestBuilder::query` does, so that a value the encoder
/// rejects (a nested structure, say) is reported before any request as
/// [`CirrusError::InvalidInput`] rather than deferred to `send`.
fn url_with_query<Q: Serialize + ?Sized>(url: &str, query: &Q) -> CirrusResult<String> {
    let mut url = url::Url::parse(url)?;
    {
        let mut pairs = url.query_pairs_mut();
        let serializer = serde_urlencoded::Serializer::new(&mut pairs);
        query
            .serialize(serializer)
            .map_err(|e| CirrusError::InvalidInput {
                field: "query",
                message: format!("cannot be form-encoded: {e}"),
            })?;
    }
    if url.query() == Some("") {
        url.set_query(None);
    }
    Ok(url.into())
}

/// Accepts the two forms Salesforce documents for the version segment
/// of a REST URI, `vXX.X` and the alias `latest`, and only a numbered
/// version at or above [`MIN_API_VERSION`].
///
/// The bare numeric form (`"68.0"`) is what `GET /services/data`
/// reports in `ApiVersion::version`, and it is the mistake worth
/// catching here: the SDK would happily build
/// `/services/data/68.0/query` and every call would come back as a
/// generic `NOT_FOUND` that never mentions the version. A number too
/// long for `u32` is still a version segment and cannot be below the
/// floor, so it passes.
fn validate_api_version(version: &str) -> CirrusResult<()> {
    if !(version == "latest" || locator::is_api_version_segment(version)) {
        return Err(CirrusError::InvalidInput {
            field: "api_version",
            message: format!(
                "expected `vXX.X` (for example `{DEFAULT_API_VERSION}`) or `latest`, got `{version}`",
            ),
        });
    }
    if locator::api_version_number(version).is_some_and(|number| number < MIN_API_VERSION_NUMBER) {
        return Err(CirrusError::InvalidInput {
            field: "api_version",
            message: format!(
                "`{version}` is older than `{MIN_API_VERSION}`, the oldest version the client supports: \
                 Salesforce has scheduled 31.0 through 40.0 for retirement, and the response shapes \
                 modeled here are the ones documented from `{MIN_API_VERSION}` on",
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::auth::StaticTokenAuth;
    use std::sync::Arc;

    fn fixture(instance: &str) -> Cirrus {
        let auth = Arc::new(StaticTokenAuth::new("tok", instance));
        Cirrus::builder().auth(auth).build().unwrap()
    }

    #[test]
    fn build_requires_auth() {
        let err = Cirrus::builder().build().unwrap_err();
        assert!(matches!(err, CirrusError::MissingField("auth")));
    }

    // A P-256 PKCS#8 key generated for these tests only.
    const TEST_DPOP_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUhwemnZA7qq1H70a
Xr3L1oU40DfRmEegMRYispR+1wuhRANCAARupBl2es8J7y86k3cej8b5dI/h4geU
MSKoGkgtKIfPDl/jdfHdTqi4Xzlpt6vsFndN10ao3477BZFU8nZgSBzZ
-----END PRIVATE KEY-----
";

    struct DpopBoundAuth(crate::auth::DpopKey);

    #[crate::auth::async_trait]
    impl AuthSession for DpopBoundAuth {
        async fn access_token(&self) -> crate::auth::AuthResult<std::borrow::Cow<'_, str>> {
            Ok("tok".into())
        }

        fn instance_url(&self) -> &str {
            "https://my-org.my.salesforce.com"
        }

        fn dpop(&self) -> Option<crate::auth::DpopKey> {
            Some(self.0.clone())
        }
    }

    #[test]
    fn build_refuses_a_dpop_bound_session() {
        let key = crate::auth::DpopKey::from_pem_bytes(TEST_DPOP_KEY.as_bytes()).unwrap();
        let err = Cirrus::builder()
            .auth(Arc::new(DpopBoundAuth(key)))
            .build()
            .unwrap_err();
        match err {
            CirrusError::InvalidInput { field, message } => {
                assert_eq!(field, "auth");
                assert!(message.contains("DPoP"), "{message}");
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[test]
    fn resolve_url_versioned_for_relative_path() {
        let sf = fixture("https://my.salesforce.com");
        let url = sf.resolve_url("limits");
        assert_eq!(url, "https://my.salesforce.com/services/data/v68.0/limits");
    }

    #[test]
    fn resolve_url_versioned_for_nested_relative_path() {
        let sf = fixture("https://my.salesforce.com");
        let url = sf.resolve_url("sobjects/Account/001");
        assert_eq!(
            url,
            "https://my.salesforce.com/services/data/v68.0/sobjects/Account/001"
        );
    }

    #[test]
    fn resolve_url_instance_rooted_for_leading_slash() {
        let sf = fixture("https://my.salesforce.com");
        let url = sf.resolve_url("/services/data");
        assert_eq!(url, "https://my.salesforce.com/services/data");
    }

    #[test]
    fn resolve_url_passthrough_for_https_url() {
        let sf = fixture("https://my.salesforce.com");
        let absolute = "https://other.example.com/some/path";
        assert_eq!(sf.resolve_url(absolute), absolute);
    }

    #[test]
    fn resolve_url_passthrough_for_http_url() {
        let sf = fixture("https://my.salesforce.com");
        let absolute = "http://localhost:1234/path";
        assert_eq!(sf.resolve_url(absolute), absolute);
    }

    #[test]
    fn build_rejects_a_plaintext_instance_url() {
        // RFC 6750 §5.3: "Clients MUST always use TLS [RFC5246] (https)
        // or equivalent transport security when making requests with
        // bearer tokens." An org URL that lost its `s` would otherwise
        // put the session id on the wire in the clear.
        let auth = Arc::new(StaticTokenAuth::new(
            "tok",
            "http://my-org.my.salesforce.com",
        ));
        let err = Cirrus::builder().auth(auth).build().unwrap_err();
        match err {
            CirrusError::InvalidInput { field, .. } => assert_eq!(field, "instance URL"),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[test]
    fn build_rejects_a_dotted_localhost_subdomain() {
        // SOURCE: https://www.rfc-editor.org/rfc/rfc6761#section-6.3
        // Resolvers only "SHOULD" treat `*.localhost` as loopback; glibc
        // without nss-myhostname and macOS forward such names to DNS, so
        // `sf.localhost` can resolve off-machine and is no exemption from
        // the https rule. Exact `localhost` and the loopback literals are.
        let auth = Arc::new(StaticTokenAuth::new("tok", "http://sf.localhost:8080"));
        let err = Cirrus::builder().auth(auth).build().unwrap_err();
        assert!(
            matches!(
                err,
                CirrusError::InvalidInput {
                    field: "instance URL",
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn build_accepts_a_plaintext_instance_url_when_opted_in() {
        let auth = Arc::new(StaticTokenAuth::new(
            "tok",
            "http://my-org.my.salesforce.com",
        ));
        let sf = Cirrus::builder()
            .auth(auth)
            .allow_insecure_transport(true)
            .build()
            .unwrap();
        assert_eq!(
            sf.resolve_url("limits"),
            "http://my-org.my.salesforce.com/services/data/v68.0/limits"
        );
    }

    #[tokio::test]
    async fn a_refused_plaintext_target_does_not_echo_the_query_string() {
        // The query carries caller data (a SOQL statement, an Apex
        // script), which the transport errors strip from the URL they
        // print; the refusal must not print it either.
        let sf = fixture("https://my-org.my.salesforce.com");
        let err = sf
            .get_with_query::<serde_json::Value, _>(
                "http://elsewhere.example.com/query",
                &[("q", "SELECT Secret__c FROM Account")],
            )
            .await
            .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("elsewhere.example.com"), "{text}");
        assert!(!text.contains("Secret__c"), "{text}");

        let err = sf
            .send_raw(
                reqwest::Method::GET,
                "http://elsewhere.example.com/query",
                Some(&[("q", "SELECT Secret__c FROM Account")]),
                &[],
                None,
                Replay::ByMethod,
            )
            .await
            .unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("Secret__c"), "{text}");
    }

    #[tokio::test]
    async fn the_default_client_ignores_an_ambient_proxy() {
        // The loopback exemption assumes the hop stays on the machine.
        // A stock reqwest client obeys HTTP_PROXY and would carry the
        // request, token included, to the proxy; the client the builder
        // creates must not.
        //
        // The variable is process-wide. nextest gives every test its
        // own process, which is what makes setting it safe; under a
        // threaded runner it would leak into every other test in the
        // binary, so the test is a no-op there.
        if std::env::var_os("NEXTEST").is_none() {
            return;
        }
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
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
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/limits"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        // The variable is in effect: a stock client goes to the proxy.
        let stock = reqwest::Client::new();
        let err = stock
            .get(format!("{}/services/data/v68.0/limits", server.uri()))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_connect(), "{err:?}");

        let sf = fixture(&server.uri());
        let limits: serde_json::Value = sf.get("limits").await.unwrap();
        assert!(limits.is_object());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// The default client merges Mozilla's roots under `bundled-roots`,
    /// so an empty system store (Linux only: the variables below are
    /// what rustls-native-certs reads there) does not fail `build()`.
    /// Process-wide variables, so a no-op under a threaded runner.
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
        let auth = Arc::new(StaticTokenAuth::new("tok", "https://my.salesforce.com"));
        Cirrus::builder().auth(auth).build().unwrap();
    }

    #[tokio::test]
    async fn a_configured_proxy_receives_the_request() {
        // An HTTP proxy receives the request in absolute form; the mock
        // server plays the proxy. The instance host does not resolve,
        // which the proxy makes irrelevant.
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let proxy = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/limits"))
            .and(wiremock::matchers::header("host", "sf.invalid"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&proxy)
            .await;

        let auth = Arc::new(StaticTokenAuth::new("tok", "http://sf.invalid"));
        let sf = Cirrus::builder()
            .auth(auth)
            .proxy(reqwest::Proxy::http(proxy.uri()).unwrap())
            .allow_insecure_transport(true)
            .build()
            .unwrap();
        let limits: serde_json::Value = sf.get("limits").await.unwrap();
        assert!(limits.is_object());
    }

    #[tokio::test]
    async fn a_configured_proxy_withdraws_the_loopback_exemption() {
        let proxy = reqwest::Proxy::all("http://proxy.corp.example:3128").unwrap();
        let loopback = Arc::new(StaticTokenAuth::new("tok", "http://localhost:8080"));

        // The instance URL, at build.
        let err = Cirrus::builder()
            .auth(loopback.clone())
            .proxy(proxy.clone())
            .build()
            .unwrap_err();
        match err {
            CirrusError::InvalidInput { field, message } => {
                assert_eq!(field, "instance URL");
                assert!(message.contains("proxy"), "{message}");
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }

        // A request URL, on a client whose instance is https.
        let org = Arc::new(StaticTokenAuth::new(
            "tok",
            "https://my-org.my.salesforce.com",
        ));
        let sf = Cirrus::builder()
            .auth(org)
            .proxy(proxy.clone())
            .build()
            .unwrap();
        let err = sf
            .get::<serde_json::Value>("http://127.0.0.1:8080/collect")
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                CirrusError::InvalidInput {
                    field: "request URL",
                    ..
                }
            ),
            "{err:?}"
        );

        // The opt-out covers it, as it covers any plaintext hop.
        Cirrus::builder()
            .auth(loopback.clone())
            .proxy(proxy)
            .allow_insecure_transport(true)
            .build()
            .unwrap();

        // A supplied client's proxy settings are its owner's business:
        // the exemption stays.
        Cirrus::builder()
            .auth(loopback)
            .http_client(reqwest::Client::builder().no_proxy().build().unwrap())
            .build()
            .unwrap();
    }

    #[tokio::test]
    async fn refuses_to_send_the_token_to_a_plaintext_absolute_url() {
        // The passthrough mode takes a fully-qualified URL, which can
        // come from data the caller doesn't control (a locator, a
        // config value). The token must not follow it onto a plaintext
        // hop — and nothing should be sent at all.
        let sf = fixture("https://my-org.my.salesforce.com");
        let err = sf
            .get::<serde_json::Value>("http://elsewhere.example.com/collect")
            .await
            .unwrap_err();
        match err {
            CirrusError::InvalidInput { field, .. } => assert_eq!(field, "request URL"),
            other => panic!("expected InvalidInput, got {other:?}"),
        }

        let err = sf
            .request_builder(reqwest::Method::GET, "http://elsewhere.example.com/collect")
            .await
            .unwrap_err();
        assert!(matches!(err, CirrusError::InvalidInput { .. }));
    }

    #[test]
    fn build_rejects_a_version_segment_salesforce_would_not_recognize() {
        // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_query.htm
        // "URI: /services/data/vXX.X/query?q=query" — the segment
        // carries the `v`. `ApiVersion::version` reports "68.0"
        // without it, which is the value callers copy by mistake.
        for bad in ["68.0", "v68", "V68.0", "vXX.X", ""] {
            let auth = Arc::new(StaticTokenAuth::new("tok", "https://my.salesforce.com"));
            let err = Cirrus::builder()
                .auth(auth)
                .api_version(bad)
                .build()
                .unwrap_err();
            match err {
                CirrusError::InvalidInput { field, message } => {
                    assert_eq!(field, "api_version");
                    assert!(message.contains("latest"), "message should name both forms");
                }
                other => panic!("expected InvalidInput for {bad:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn build_accepts_the_latest_version_alias() {
        // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_versions.htm
        // "Version alias: Instead of a numeric version (for example,
        // vXX.X), you can use latest in the URI to resolve to the most
        // recently released API version."
        let auth = Arc::new(StaticTokenAuth::new("tok", "https://my.salesforce.com"));
        let sf = Cirrus::builder()
            .auth(auth)
            .api_version("latest")
            .build()
            .unwrap();
        assert_eq!(
            sf.resolve_url("limits"),
            "https://my.salesforce.com/services/data/latest/limits"
        );
    }

    #[test]
    fn api_version_can_be_overridden() {
        let auth = Arc::new(StaticTokenAuth::new("tok", "https://my.salesforce.com"));
        let sf = Cirrus::builder()
            .auth(auth)
            .api_version("v61.0")
            .build()
            .unwrap();
        assert_eq!(sf.api_version(), "v61.0");
        assert!(sf.resolve_url("x").contains("/v61.0/"));
    }

    #[test]
    fn build_refuses_an_api_version_below_the_floor() {
        // SOURCE: https://developer.salesforce.com/docs/platform/api-rest/guide/api-rest-eol.html
        // "Versions 41.0 through 67.0: Supported." "Versions 31.0 through
        // 40.0: Deprecated and unsupported from Summer '27. Retired from
        // Summer '28." The floor is the start of the supported tier.
        for old in ["v40.0", "v36.0", "v9.0", "v0.0", "v040.9"] {
            let auth = Arc::new(StaticTokenAuth::new("tok", "https://my.salesforce.com"));
            let err = Cirrus::builder()
                .auth(auth)
                .api_version(old)
                .build()
                .unwrap_err();
            match err {
                CirrusError::InvalidInput { field, message } => {
                    assert_eq!(field, "api_version");
                    assert!(message.contains(MIN_API_VERSION), "{old}: {message}");
                }
                other => panic!("expected InvalidInput for {old:?}, got {other:?}"),
            }
        }
        // The floor itself, a minor above it, a zero-padded major, and a
        // major too long for u32 (a version segment that cannot be old).
        for fine in [MIN_API_VERSION, "v41.1", "v067.0", "v99999999999.0"] {
            let auth = Arc::new(StaticTokenAuth::new("tok", "https://my.salesforce.com"));
            let sf = Cirrus::builder()
                .auth(auth)
                .api_version(fine)
                .build()
                .unwrap_or_else(|e| panic!("{fine}: {e}"));
            assert_eq!(sf.api_version(), fine);
        }
        assert_eq!(
            locator::api_version_number(MIN_API_VERSION),
            Some(MIN_API_VERSION_NUMBER),
            "the documented floor and the compared number must agree"
        );
    }

    mod escape_hatch {
        use super::*;
        use serde_json::{Value, json};
        use wiremock::matchers::{body_json, header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn server_fixture(uri: String) -> Cirrus {
            let auth = Arc::new(StaticTokenAuth::new("tok", uri));
            Cirrus::builder().auth(auth).build().unwrap()
        }

        #[tokio::test]
        async fn get_resolves_relative_path_as_versioned() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("authorization", "Bearer tok"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .mount(&server)
                .await;

            let sf = server_fixture(server.uri());
            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);
        }

        #[tokio::test]
        async fn get_resolves_leading_slash_as_instance_rooted() {
            let server = MockServer::start().await;
            // Note: /services/apexrest/foo lives outside the versioned tree,
            // so passing a leading-slash path is the only correct way.
            Mock::given(method("GET"))
                .and(path("/services/apexrest/foo"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"called": "apex"})))
                .mount(&server)
                .await;

            let sf = server_fixture(server.uri());
            let v: Value = sf.get("/services/apexrest/foo").await.unwrap();
            assert_eq!(v["called"], "apex");
        }

        #[tokio::test]
        async fn get_passes_through_absolute_url() {
            // The "passthrough" mode targets a different host entirely from
            // the configured instance URL, proving resolve_url didn't try to
            // prefix it.
            let other = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/some/other/path"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"hit": "other"})))
                .mount(&other)
                .await;

            let sf = server_fixture("https://unused.invalid".to_string());
            let target = format!("{}/some/other/path", other.uri());
            let v: Value = sf.get(&target).await.unwrap();
            assert_eq!(v["hit"], "other");
        }

        #[tokio::test]
        async fn post_sends_json_body() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/services/data/v68.0/composite/batch"))
                .and(body_json(json!({"batchRequests": []})))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": []})))
                .mount(&server)
                .await;

            let sf = server_fixture(server.uri());
            let v: Value = sf
                .post("composite/batch", &json!({"batchRequests": []}))
                .await
                .unwrap();
            assert!(v["results"].is_array());
        }

        #[tokio::test]
        async fn put_sends_json_body() {
            let server = MockServer::start().await;
            Mock::given(method("PUT"))
                .and(path("/services/data/v68.0/custom/resource"))
                .and(body_json(json!({"k": "v"})))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"updated": true})))
                .mount(&server)
                .await;

            let sf = server_fixture(server.uri());
            let v: Value = sf.put("custom/resource", &json!({"k": "v"})).await.unwrap();
            assert_eq!(v["updated"], true);
        }

        #[tokio::test]
        async fn patch_sends_json_body() {
            let server = MockServer::start().await;
            Mock::given(method("PATCH"))
                .and(path("/services/data/v68.0/sobjects/Account/001"))
                .and(body_json(json!({"Name": "X"})))
                .respond_with(ResponseTemplate::new(204))
                .mount(&server)
                .await;

            let sf = server_fixture(server.uri());
            sf.patch::<(), _>("sobjects/Account/001", &json!({"Name": "X"}))
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn delete_handles_204() {
            let server = MockServer::start().await;
            Mock::given(method("DELETE"))
                .and(path("/services/data/v68.0/sobjects/Account/001"))
                .respond_with(ResponseTemplate::new(204))
                .mount(&server)
                .await;

            let sf = server_fixture(server.uri());
            sf.delete::<()>("sobjects/Account/001").await.unwrap();
        }

        #[tokio::test]
        async fn send_with_headers_attaches_salesforce_request_headers() {
            // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/headers_autoassign.htm
            // "Field name: Sforce-Auto-Assign ... If the header is not
            // provided in the request, the default value is TRUE."
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/services/data/v68.0/sobjects/Lead"))
                .and(header("sforce-auto-assign", "FALSE"))
                .and(header("authorization", "Bearer tok"))
                .and(body_json(json!({"LastName": "Chen", "Company": "Initech"})))
                .respond_with(
                    ResponseTemplate::new(201).set_body_json(
                        json!({"id": "00Q000000000001", "success": true, "errors": []}),
                    ),
                )
                .mount(&server)
                .await;

            let sf = server_fixture(server.uri());
            let created: Value = sf
                .send_json_with_headers(
                    reqwest::Method::POST,
                    "sobjects/Lead",
                    None,
                    &[("Sforce-Auto-Assign", "FALSE")],
                    &json!({"LastName": "Chen", "Company": "Initech"}),
                )
                .await
                .unwrap();
            assert_eq!(created["id"], "00Q000000000001");
        }

        #[tokio::test]
        async fn send_with_headers_keeps_the_retry_policy() {
            // The point of the method over request_builder: a
            // header-carrying call still gets retry, 401 refresh and
            // Sforce-Limit-Info capture.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/query"))
                .respond_with(ResponseTemplate::new(503))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/query"))
                .and(header("sforce-query-options", "batchSize=200"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"totalSize": 0, "done": true, "records": []}))
                        .insert_header("Sforce-Limit-Info", "api-usage=7/15000"),
                )
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new("tok", server.uri()));
            let sf = Cirrus::builder()
                .auth(auth)
                .retry_policy(RetryPolicy {
                    base_delay: std::time::Duration::ZERO,
                    max_delay: std::time::Duration::ZERO,
                    jitter: false,
                    ..RetryPolicy::default()
                })
                .build()
                .unwrap();
            // No turbofish: a bodiless call has nothing to infer.
            let result: Value = sf
                .send_with_headers(
                    reqwest::Method::GET,
                    "query",
                    Some(&[("q", "SELECT Id FROM Account")]),
                    &[("Sforce-Query-Options", "batchSize=200")],
                )
                .await
                .unwrap();
            assert_eq!(result["done"], true);
            assert_eq!(sf.last_limit_info().unwrap().used, 7);
        }

        #[tokio::test]
        async fn send_with_headers_refuses_a_malformed_header_without_a_request() {
            // reqwest defers a header it cannot build until `send`, where
            // it would surface as a transport failure; the client checks
            // the pair first so a caller can tell a local mistake from
            // a network one. The name and the value are each refused.
            let server = MockServer::start().await;
            let sf = server_fixture(server.uri());
            for (name, value) in [
                ("Sforce-Call-Options", "client=a\nb"),
                ("Sforce Call Options", "client=a"),
            ] {
                let err = sf
                    .send_with_headers::<Value>(
                        reqwest::Method::GET,
                        "limits",
                        None,
                        &[(name, value)],
                    )
                    .await
                    .unwrap_err();
                assert!(
                    matches!(err, CirrusError::InvalidHeader(_)),
                    "{name:?}: {value:?}: {err:?}"
                );
            }
            assert!(server.received_requests().await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn post_reports_an_unserializable_body_as_serialization() {
            // serde_json refuses a map whose keys are not strings.
            let server = MockServer::start().await;
            let sf = server_fixture(server.uri());
            let body: std::collections::HashMap<(u8, u8), u8> = [((1, 2), 3)].into_iter().collect();
            let err = sf
                .post::<Value, _>("sobjects/Account", &body)
                .await
                .unwrap_err();
            assert!(matches!(err, CirrusError::Serialization(_)), "{err:?}");
            assert!(server.received_requests().await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn get_with_query_reports_an_unencodable_query_as_invalid_input() {
            // A nested value has no form encoding.
            let server = MockServer::start().await;
            let sf = server_fixture(server.uri());
            let err = sf
                .get_with_query::<Value, _>("query", &json!({"q": {"nested": 1}}))
                .await
                .unwrap_err();
            assert!(
                matches!(err, CirrusError::InvalidInput { field: "query", .. }),
                "{err:?}"
            );
            assert!(server.received_requests().await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn send_raw_carries_the_query_and_replays_by_method() {
            // The raw send is the same loop as the typed verbs: the
            // query is encoded, the 503 is retried under Replay::ByMethod,
            // and the terminal response comes back whole. The path and
            // the query are arbitrary; the test is about the loop, not
            // a documented resource.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(
                    "/services/data/v68.0/sobjects/EventLogFile/0AT/LogFile",
                ))
                .respond_with(ResponseTemplate::new(503))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(
                    "/services/data/v68.0/sobjects/EventLogFile/0AT/LogFile",
                ))
                .and(wiremock::matchers::query_param("x", "1"))
                .and(header("accept", "text/csv"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("Sforce-Limit-Info", "api-usage=9/15000")
                        .set_body_string("a,b\n"),
                )
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new("tok", server.uri()));
            let sf = Cirrus::builder()
                .auth(auth)
                .retry_policy(RetryPolicy {
                    base_delay: std::time::Duration::ZERO,
                    max_delay: std::time::Duration::ZERO,
                    jitter: false,
                    ..RetryPolicy::default()
                })
                .build()
                .unwrap();
            let response = sf
                .send_raw(
                    reqwest::Method::GET,
                    "sobjects/EventLogFile/0AT/LogFile",
                    Some(&[("x", "1")]),
                    &[("Accept", "text/csv")],
                    None,
                    Replay::ByMethod,
                )
                .await
                .unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.body.as_ref(), b"a,b\n");
            assert_eq!(sf.last_limit_info().unwrap().used, 9);
            assert_eq!(server.received_requests().await.unwrap().len(), 2);
        }

        #[tokio::test]
        async fn a_request_the_client_cannot_build_is_not_a_transport_failure() {
            // The internal paths set headers of their own inside the
            // loop; one reqwest refuses must not come back as `Http`,
            // which a caller's own retry wrapper may treat as transient.
            let server = MockServer::start().await;
            let sf = server_fixture(server.uri());
            let err = sf
                .send_with_body::<Value>(
                    reqwest::Method::POST,
                    "jobs/ingest/750R/batches",
                    Bytes::new(),
                    "text/csv\r\n",
                    Replay::Never,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    CirrusError::InvalidInput {
                        field: "request",
                        ..
                    }
                ),
                "{err:?}"
            );
            assert!(server.received_requests().await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn request_builder_pre_injects_bearer_auth() {
            // Verifies the returned RequestBuilder already has the auth
            // header set — a caller adding their own headers shouldn't
            // need to re-attach the bearer token.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("authorization", "Bearer tok"))
                .and(header("x-custom", "added-by-caller"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let sf = server_fixture(server.uri());
            let resp = sf
                .request_builder(reqwest::Method::GET, "limits")
                .await
                .unwrap()
                .header("X-Custom", "added-by-caller")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
        }

        #[tokio::test]
        async fn execute_runs_caller_built_request() {
            // execute() is fully hands-off — no auth injection. Caller is
            // responsible for everything. Used here without a bearer token
            // intentionally to prove no auth is injected.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/raw/path"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"raw": true})))
                .mount(&server)
                .await;

            let sf = server_fixture(server.uri());
            let url = format!("{}/raw/path", server.uri());
            let req = sf.http_client().get(&url).build().unwrap();
            let resp = sf.execute(req).await.unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["raw"], true);
        }
    }

    /// Transport defaults the builder installs on the HTTP client it
    /// creates: response compression, redirect handling, timeouts.
    mod client_defaults {
        use super::*;
        use serde_json::{Value, json};
        use std::time::Duration;
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        #[tokio::test]
        async fn requests_advertise_gzip_encoding() {
            // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/intro_rest_compression.htm
            // "Salesforce compresses a response only if the request
            // contains an Accept-Encoding: gzip, Accept-Encoding:
            // deflate, Accept-Encoding: br, or Accept-Encoding: zstd
            // header."
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("accept-encoding", "gzip"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .expect(1)
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new("tok", server.uri()));
            let sf = Cirrus::builder().auth(auth).build().unwrap();
            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);
        }

        #[tokio::test]
        async fn redirects_surface_as_errors_instead_of_being_followed() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(302).insert_header("Location", "/elsewhere"))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/elsewhere"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .expect(0)
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new("tok", server.uri()));
            let sf = Cirrus::builder().auth(auth).build().unwrap();
            let err = sf.get::<Value>("limits").await.unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 302, .. }));
        }

        #[tokio::test]
        async fn an_echoed_request_in_a_2xx_body_is_scrubbed() {
            // A gateway can answer 200 with its own page. That body
            // doesn't fit the requested type, so an excerpt lands in
            // CirrusError::InvalidResponse and in the error's Display —
            // the same exposure the error-array path has.
            let token = "00D5f000000ABCD!AQcAQK_session_id";
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                    "<html>GET /services/data/v68.0/limits\nAuthorization: Bearer {token}</html>"
                )))
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new(token, server.uri()));
            let sf = Cirrus::builder().auth(auth).build().unwrap();
            let err = sf.get::<Value>("limits").await.unwrap_err();

            assert!(!err.to_string().contains(token), "{err}");
            match err {
                CirrusError::InvalidResponse(message) => {
                    assert!(!message.contains(token), "{message}");
                    assert!(message.contains("[redacted]"), "{message}");
                }
                other => panic!("expected an InvalidResponse error, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn an_echoed_request_in_an_error_body_is_scrubbed() {
            // A gateway that answers with its own page — not the
            // Salesforce error array — lands in CirrusError::Api::raw
            // and in the error's Display. If it echoed the request, the
            // session token must not come with it.
            let token = "00D5f000000ABCD!AQcAQK_session_id";
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(502).set_body_string(format!(
                    "Bad Gateway\nGET /services/data/v68.0/limits\nAuthorization: Bearer {token}\n"
                )))
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new(token, server.uri()));
            let sf = Cirrus::builder()
                .auth(auth)
                .retry_policy(RetryPolicy::none())
                .build()
                .unwrap();
            let err = sf.get::<Value>("limits").await.unwrap_err();

            assert!(!err.to_string().contains(token), "{err}");
            match err {
                CirrusError::Api {
                    status,
                    raw: Some(raw),
                    ..
                } => {
                    assert_eq!(status, 502);
                    assert!(!raw.contains(token), "{raw}");
                    assert!(raw.contains("Bad Gateway"));
                }
                other => panic!("expected an Api error with a raw body, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn a_token_echoed_without_a_bearer_space_is_scrubbed_from_an_html_error_page() {
            // An HTML gateway page renders the header with an entity in
            // place of the space and repeats the id bare, so only the
            // exact-token match can reach either copy.
            let token = "00Dxx0000001gER!AQEAQxxxx";
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(502).set_body_raw(
                    format!("<td>Bearer&nbsp;{token}</td> session={token}"),
                    "text/html",
                ))
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new(token, server.uri()));
            let sf = Cirrus::builder()
                .auth(auth)
                .retry_policy(RetryPolicy::none())
                .build()
                .unwrap();
            let err = sf.get::<Value>("limits").await.unwrap_err();

            assert!(!err.to_string().contains(token), "{err}");
            match err {
                CirrusError::Api {
                    status,
                    raw: Some(raw),
                    ..
                } => {
                    assert_eq!(status, 502);
                    assert!(!raw.contains(token), "{raw}");
                    assert!(raw.contains("[redacted]"), "{raw}");
                }
                other => panic!("expected an Api error with a raw body, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn read_timeout_aborts_a_request_the_org_never_answers() {
            // The deadline is armed at dispatch, so it fires while the
            // response head is still outstanding — not just between two
            // chunks of a body that has already started arriving.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"ok": true}))
                        .set_delay(Duration::from_secs(30)),
                )
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new("tok", server.uri()));
            let sf = Cirrus::builder()
                .auth(auth)
                .read_timeout(Duration::from_millis(50))
                .retry_policy(RetryPolicy::none())
                .build()
                .unwrap();
            let err = sf.get::<Value>("limits").await.unwrap_err();
            match err {
                CirrusError::Http(e) => assert!(e.is_timeout(), "expected a timeout, got {e}"),
                other => panic!("expected a transport error, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn transport_errors_do_not_print_the_query_string() {
            // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/intro_rest_resources.htm
            // executeAnonymous carries the script as the `anonymousBody`
            // query parameter, and SOQL travels as `q`. reqwest prints the
            // request URL in a transport error's Display and Debug, so a
            // logged timeout would otherwise carry the script — a password
            // here — into the log sink. The path stays for diagnostics.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/tooling/executeAnonymous"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"compiled": true, "success": true}))
                        .set_delay(Duration::from_secs(30)),
                )
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new("tok", server.uri()));
            let sf = Cirrus::builder()
                .auth(auth)
                .read_timeout(Duration::from_millis(50))
                .retry_policy(RetryPolicy::none())
                .build()
                .unwrap();
            let err = sf
                .tooling()
                .execute_anonymous("System.setPassword('005xx', 'N3wP@ss');")
                .await
                .unwrap_err();
            assert!(
                matches!(err, CirrusError::Http(ref e) if e.is_timeout()),
                "{err:?}"
            );
            for rendered in [format!("{err}"), format!("{err:?}")] {
                assert!(!rendered.contains("setPassword"), "leaked: {rendered}");
                assert!(!rendered.contains("N3wP"), "leaked: {rendered}");
                assert!(!rendered.contains("anonymousBody"), "leaked: {rendered}");
            }
            assert!(
                format!("{err:?}").contains("/tooling/executeAnonymous"),
                "path should survive for diagnostics: {err:?}"
            );
        }
    }

    /// Bounds on how much of a response body the client buffers.
    mod body_caps {
        use super::*;
        use crate::RetryPolicy;
        use serde_json::{Value, json};
        use std::io::Write;
        use std::sync::Arc;
        use std::time::Duration;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn fixture(uri: String, max_response_size: impl Into<Option<usize>>) -> Cirrus {
            let auth = Arc::new(StaticTokenAuth::new("tok", uri));
            Cirrus::builder()
                .auth(auth)
                .max_response_size(max_response_size)
                .retry_policy(RetryPolicy {
                    base_delay: Duration::ZERO,
                    max_delay: Duration::ZERO,
                    jitter: false,
                    ..RetryPolicy::default()
                })
                .build()
                .unwrap()
        }

        /// A gzip body that is a few kilobytes on the wire and `len` bytes
        /// decoded: the shape a decompression bomb takes.
        fn gzip_of_zeros(len: usize) -> Vec<u8> {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            encoder.write_all(&vec![0u8; len]).unwrap();
            encoder.finish().unwrap()
        }

        fn padded_json(len: usize) -> Value {
            json!({ "pad": "x".repeat(len) })
        }

        #[test]
        fn the_builder_default_is_the_documented_cap() {
            let sf = fixture("https://my-org.my.salesforce.com".to_string(), None);
            assert_eq!(sf.max_response_size, None);
            let auth = Arc::new(StaticTokenAuth::new(
                "tok",
                "https://my-org.my.salesforce.com",
            ));
            let sf = Cirrus::builder().auth(auth).build().unwrap();
            assert_eq!(sf.max_response_size, Some(DEFAULT_MAX_RESPONSE_SIZE));
            assert_eq!(DEFAULT_MAX_RESPONSE_SIZE, 1 << 30);
        }

        #[tokio::test]
        async fn a_success_body_over_the_cap_is_refused() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(200).set_body_json(padded_json(4096)))
                .mount(&server)
                .await;

            let sf = fixture(server.uri(), 1024);
            let err = sf.get::<Value>("limits").await.unwrap_err();
            assert!(
                matches!(
                    err,
                    CirrusError::ResponseTooLarge {
                        status: 200,
                        limit: 1024
                    }
                ),
                "{err:?}"
            );
        }

        #[tokio::test]
        async fn a_gzip_error_body_is_capped_after_decoding() {
            let server = MockServer::start().await;
            let wire = gzip_of_zeros(8 << 20);
            assert!(
                wire.len() < NON_SUCCESS_BODY_CAP,
                "wire size {}",
                wire.len()
            );
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(503)
                        .insert_header("content-encoding", "gzip")
                        .set_body_bytes(wire),
                )
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new("tok", server.uri()));
            let sf = Cirrus::builder()
                .auth(auth)
                .retry_policy(RetryPolicy::none())
                .build()
                .unwrap();
            let err = sf.get::<Value>("limits").await.unwrap_err();
            assert!(
                matches!(
                    err,
                    CirrusError::ResponseTooLarge {
                        status: 503,
                        limit: NON_SUCCESS_BODY_CAP
                    }
                ),
                "{err:?}"
            );
        }

        #[tokio::test]
        async fn a_retried_response_with_an_inflating_body_does_not_block_the_retry() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(503)
                        .insert_header("content-encoding", "gzip")
                        .set_body_bytes(gzip_of_zeros(8 << 20)),
                )
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .expect(1)
                .mount(&server)
                .await;

            let sf = fixture(server.uri(), None);
            let value = sf.get::<Value>("limits").await.unwrap();
            assert_eq!(value["ok"], true);
            assert_eq!(server.received_requests().await.unwrap().len(), 2);
        }

        #[tokio::test]
        async fn raw_fetches_honor_the_cap() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/jobs/query/750/results"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; 4096]))
                .mount(&server)
                .await;

            let sf = fixture(server.uri(), 1024);
            let err = sf
                .fetch_raw(
                    reqwest::Method::GET,
                    "jobs/query/750/results",
                    "text/csv",
                    None,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    CirrusError::ResponseTooLarge {
                        status: 200,
                        limit: 1024
                    }
                ),
                "{err:?}"
            );
        }

        #[tokio::test]
        async fn no_cap_lets_a_body_through_that_a_cap_refuses() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(200).set_body_json(padded_json(2 << 20)))
                .mount(&server)
                .await;

            let capped = fixture(server.uri(), 1 << 20);
            let err = capped.get::<Value>("limits").await.unwrap_err();
            assert!(
                matches!(err, CirrusError::ResponseTooLarge { status: 200, .. }),
                "{err:?}"
            );

            let uncapped = fixture(server.uri(), None);
            let value = uncapped.get::<Value>("limits").await.unwrap();
            assert_eq!(value["pad"].as_str().unwrap().len(), 2 << 20);
        }
    }

    /// Retry policy + Sforce-Limit-Info header surfacing. Tests use a
    /// retry policy with zero base/max delays so they don't sleep —
    /// the retry behavior is what we're verifying, not the timing.
    mod retry_and_limits {
        use super::*;
        use crate::RetryPolicy;
        use serde_json::{Value, json};
        use std::sync::Arc;
        use std::time::Duration;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn fast_retry_policy() -> RetryPolicy {
            RetryPolicy {
                base_delay: Duration::ZERO,
                max_delay: Duration::ZERO,
                jitter: false,
                ..RetryPolicy::default()
            }
        }

        // Every backoff step is 10 s, so a retry that finishes in a
        // fraction of that did not wait on the schedule.
        fn slow_backoff_policy() -> RetryPolicy {
            RetryPolicy {
                base_delay: Duration::from_secs(10),
                max_delay: Duration::from_secs(10),
                jitter: false,
                ..RetryPolicy::default()
            }
        }

        fn fixture_with_policy(uri: String, policy: RetryPolicy) -> Cirrus {
            let auth = Arc::new(StaticTokenAuth::new("tok", uri));
            Cirrus::builder()
                .auth(auth)
                .retry_policy(policy)
                .build()
                .unwrap()
        }

        #[tokio::test]
        async fn a_read_timeout_is_not_replayed() {
            // The read timeout is the caller's deadline on getting an
            // answer at all; re-sending a GET up to `max_retries` more
            // times would quietly multiply that deadline by four and
            // take another long-running-request slot each time.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({"ok": true}))
                        .set_delay(Duration::from_secs(5)),
                )
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new("tok", server.uri()));
            let sf = Cirrus::builder()
                .auth(auth)
                .read_timeout(Duration::from_millis(50))
                .retry_policy(fast_retry_policy())
                .build()
                .unwrap();

            let err = sf.get::<serde_json::Value>("limits").await.unwrap_err();
            match err {
                CirrusError::Http(e) => assert!(e.is_timeout(), "expected a timeout, got {e}"),
                other => panic!("expected a transport error, got {other:?}"),
            }
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        #[tokio::test]
        async fn retry_read_timeouts_restores_replay_of_idempotent_reads() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({"ok": true}))
                        .set_delay(Duration::from_secs(5)),
                )
                .mount(&server)
                .await;

            let auth = Arc::new(StaticTokenAuth::new("tok", server.uri()));
            let sf = Cirrus::builder()
                .auth(auth)
                .read_timeout(Duration::from_millis(50))
                .retry_policy(RetryPolicy {
                    max_retries: 2,
                    retry_read_timeouts: true,
                    ..fast_retry_policy()
                })
                .build()
                .unwrap();

            let err = sf.get::<serde_json::Value>("limits").await.unwrap_err();
            assert!(
                matches!(err, CirrusError::Http(ref e) if e.is_timeout()),
                "{err:?}"
            );
            assert_eq!(server.received_requests().await.unwrap().len(), 3);
        }

        #[tokio::test]
        async fn a_retry_after_beyond_max_delay_surfaces_the_response() {
            // SOURCE: https://datatracker.ietf.org/doc/html/rfc7231#section-7.1.3
            // A Retry-After the policy cannot honor within `max_delay` ends
            // the retry loop: retrying sooner than the server asked only
            // spends requests inside its window.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "120"))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let err = sf.get::<serde_json::Value>("limits").await.unwrap_err();
            assert!(
                matches!(
                    err,
                    CirrusError::Api {
                        status: 503,
                        retry_after: Some(hint),
                        ..
                    } if hint == Duration::from_secs(120)
                ),
                "expected the 503 to surface with its hint, got {err:?}"
            );
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        #[tokio::test]
        async fn a_terminal_429_carries_the_retry_after_hint() {
            // SOURCE: https://datatracker.ietf.org/doc/html/rfc7231#section-7.1.3
            // Under RetryPolicy::none the SDK makes no retries of its
            // own, so the caller who does needs the server's window.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "60"))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), RetryPolicy::none());
            let err = sf.get::<serde_json::Value>("limits").await.unwrap_err();
            match err {
                CirrusError::Api {
                    status,
                    retry_after,
                    ..
                } => {
                    assert_eq!(status, 429);
                    assert_eq!(retry_after, Some(Duration::from_secs(60)));
                }
                other => panic!("expected Api error, got {other:?}"),
            }
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        #[tokio::test]
        async fn a_503_the_policy_never_replays_carries_the_retry_after_hint() {
            // A POST is not replayed on a 5xx, so its hint reaches the
            // caller even with retries enabled.
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/services/data/v68.0/sobjects/Account"))
                .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "30"))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let err = sf
                .post::<serde_json::Value, _>("sobjects/Account", &serde_json::json!({"Name": "x"}))
                .await
                .unwrap_err();
            match err {
                CirrusError::Api {
                    status,
                    retry_after,
                    ..
                } => {
                    assert_eq!(status, 503);
                    assert_eq!(retry_after, Some(Duration::from_secs(30)));
                }
                other => panic!("expected Api error, got {other:?}"),
            }
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        #[tokio::test]
        async fn an_error_without_retry_after_carries_no_hint() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!([
                    {"errorCode": "NOT_FOUND", "message": "The requested resource does not exist"}
                ])))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), RetryPolicy::none());
            let err = sf.get::<serde_json::Value>("limits").await.unwrap_err();
            assert!(
                matches!(
                    err,
                    CirrusError::Api {
                        status: 404,
                        retry_after: None,
                        ..
                    }
                ),
                "{err:?}"
            );
        }

        #[tokio::test]
        async fn send_with_replay_never_surfaces_a_503_after_one_request() {
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(503))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let err = sf
                .send_with_replay::<serde_json::Value>(
                    reqwest::Method::GET,
                    "limits",
                    None,
                    &[],
                    Replay::Never,
                )
                .await
                .unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 503, .. }));
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        #[tokio::test]
        async fn send_with_replay_always_retries_a_post_after_a_503() {
            let server = MockServer::start().await;

            Mock::given(method("POST"))
                .and(path("/services/data/v68.0/composite/sobjects/Account"))
                .respond_with(ResponseTemplate::new(503))
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/services/data/v68.0/composite/sobjects/Account"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})),
                )
                .expect(1)
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let v: serde_json::Value = sf
                .send_json_with_replay(
                    reqwest::Method::POST,
                    "composite/sobjects/Account",
                    None,
                    &[],
                    &serde_json::json!({"ids": ["001xx"], "fields": ["Id"]}),
                    Replay::Always,
                )
                .await
                .unwrap();
            assert_eq!(v["ok"], true);
        }

        #[tokio::test]
        async fn retries_429_until_success() {
            let server = MockServer::start().await;

            // First two attempts return 429; third returns 200.
            // wiremock matches mocks in registration order with priority,
            // so we use `up_to_n_times` to scope the 429 mock to the
            // first two requests.
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(429))
                .up_to_n_times(2)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);
        }

        #[tokio::test]
        async fn retries_503_until_success() {
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(503))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);
        }

        #[tokio::test]
        async fn surfaces_error_after_max_retries_exhausted() {
            let server = MockServer::start().await;

            // Default policy retries 3 times → 4 total attempts.
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(503).set_body_json(json!([{
                    "errorCode": "SERVER_UNAVAILABLE",
                    "message": "Service Unavailable"
                }])))
                .expect(4)
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let err = sf.get::<Value>("limits").await.unwrap_err();
            match err {
                CirrusError::Api { status, .. } => assert_eq!(status, 503),
                other => panic!("expected Api error, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn does_not_retry_4xx_caller_errors() {
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(404).set_body_json(json!([{
                    "errorCode": "NOT_FOUND",
                    "message": "not found"
                }])))
                // expect(1) — 4xx caller errors must not retry.
                .expect(1)
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let err = sf.get::<Value>("limits").await.unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 404, .. }));
        }

        #[tokio::test]
        async fn does_not_retry_500_on_post() {
            // POST is non-idempotent — on any 5xx (429 is the only
            // any-method retry) we must not replay, to avoid
            // duplicate-record creation.
            let server = MockServer::start().await;

            Mock::given(method("POST"))
                .and(path("/services/data/v68.0/sobjects/Account"))
                .respond_with(ResponseTemplate::new(500).set_body_json(json!([{
                    "errorCode": "INTERNAL_ERROR",
                    "message": "boom"
                }])))
                .expect(1)
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let err = sf
                .post::<Value, _>("sobjects/Account", &json!({"Name": "Acme"}))
                .await
                .unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 500, .. }));
        }

        #[tokio::test]
        async fn does_not_retry_503_on_post() {
            // 503 gets no special exemption from the non-idempotent
            // rule: an intermediary can emit it after the origin
            // processed the request, so replaying a POST risks a
            // duplicate insert.
            let server = MockServer::start().await;

            Mock::given(method("POST"))
                .and(path("/services/data/v68.0/sobjects/Account"))
                .respond_with(ResponseTemplate::new(503))
                .expect(1)
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let err = sf
                .post::<Value, _>("sobjects/Account", &json!({"Name": "Acme"}))
                .await
                .unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 503, .. }));
        }

        #[tokio::test]
        async fn retries_500_on_get_when_idempotent_5xx_enabled() {
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(500))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);
        }

        #[tokio::test]
        async fn none_policy_disables_retries_entirely() {
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(429))
                .expect(1)
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), RetryPolicy::none());
            let err = sf.get::<Value>("limits").await.unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 429, .. }));
        }

        #[tokio::test]
        async fn retries_a_response_body_that_stops_mid_stream() {
            // wiremock always sends a complete body, so this serves the
            // truncated response from a raw socket: headers promising 40
            // bytes, 5 bytes of body, then a hang-up. Replaying the GET
            // is safe, and the retry budget is untouched at that point.
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let mut buf = [0u8; 2048];

                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = sock.read(&mut buf).await;
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"ok\"",
                )
                .await
                .unwrap();
                sock.flush().await.unwrap();
                drop(sock);

                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = sock.read(&mut buf).await;
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}",
                )
                .await
                .unwrap();
                sock.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            });

            let sf = fixture_with_policy(format!("http://{addr}"), fast_retry_policy());
            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);
            server.await.unwrap();
        }

        #[tokio::test]
        async fn captures_sforce_limit_info_on_response() {
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"ok": true}))
                        .insert_header("Sforce-Limit-Info", "api-usage=42/15000"),
                )
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), RetryPolicy::none());
            // Before any request, no info captured.
            assert!(sf.last_limit_info().is_none());

            let _: Value = sf.get("limits").await.unwrap();

            let info = sf.last_limit_info().expect("limit info should be set");
            assert_eq!(info.used, 42);
            assert_eq!(info.allowed, 15000);
            assert_eq!(info.remaining(), 14958);
        }

        #[tokio::test]
        async fn limit_info_updates_on_subsequent_requests() {
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"ok": true}))
                        .insert_header("Sforce-Limit-Info", "api-usage=10/100"),
                )
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"ok": true}))
                        .insert_header("Sforce-Limit-Info", "api-usage=11/100"),
                )
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), RetryPolicy::none());
            let _: Value = sf.get("limits").await.unwrap();
            assert_eq!(sf.last_limit_info().unwrap().used, 10);
            let _: Value = sf.get("limits").await.unwrap();
            assert_eq!(sf.last_limit_info().unwrap().used, 11);
        }

        #[tokio::test]
        async fn limit_info_is_captured_from_an_error_response() {
            // SOURCE: https://developer.salesforce.com/docs/platform/api-rest/guide/errorcodes.html
            // 403: "If the error code is REQUEST_LIMIT_EXCEEDED, you’ve
            // exceeded API request limits in your org." The refusal is
            // the response a caller most wants the counts from, and it
            // is never retried; the message text is illustrative.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(403)
                        .set_body_json(json!([{
                            "message": "TotalRequests Limit exceeded.",
                            "errorCode": "REQUEST_LIMIT_EXCEEDED"
                        }]))
                        .insert_header("Sforce-Limit-Info", "api-usage=15000/15000"),
                )
                .expect(1)
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let err = sf.get::<Value>("limits").await.unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 403, .. }), "{err}");

            let info = sf.last_limit_info().expect("limit info should be set");
            assert_eq!(info.used, 15000);
            assert_eq!(info.allowed, 15000);
        }

        #[tokio::test]
        async fn limit_info_from_a_retried_response_outlives_a_headerless_success() {
            // The header is read from every attempt, not only the one
            // that settles the call, and a response without it leaves
            // the last value in place.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(503)
                        .insert_header("Sforce-Limit-Info", "api-usage=20/100"),
                )
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), fast_retry_policy());
            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);

            let info = sf.last_limit_info().expect("limit info should be set");
            assert_eq!(info.used, 20);
            assert_eq!(info.allowed, 100);
        }

        #[tokio::test]
        async fn cloned_clients_share_the_last_limit_info() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"ok": true}))
                        .insert_header("Sforce-Limit-Info", "api-usage=30/100"),
                )
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"ok": true}))
                        .insert_header("Sforce-Limit-Info", "api-usage=31/100"),
                )
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), RetryPolicy::none());
            let sf2 = sf.clone();
            assert!(sf2.last_limit_info().is_none());

            let _: Value = sf.get("limits").await.unwrap();
            assert_eq!(sf2.last_limit_info().unwrap().used, 30);

            let _: Value = sf2.get("limits").await.unwrap();
            assert_eq!(sf.last_limit_info().unwrap().used, 31);
        }

        #[tokio::test]
        async fn malformed_limit_info_header_is_ignored() {
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"ok": true}))
                        // Wrong key, missing slash, etc. — just garbage.
                        .insert_header("Sforce-Limit-Info", "junk-data=oops"),
                )
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), RetryPolicy::none());
            let _: Value = sf.get("limits").await.unwrap();
            // Header didn't parse → no info stored.
            assert!(sf.last_limit_info().is_none());
        }

        #[tokio::test]
        async fn retry_after_header_overrides_backoff() {
            // The Retry-After hint, if present, takes precedence over
            // the policy's exponential schedule, which would sleep the
            // full 10 s here.
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), slow_backoff_policy());
            let started = std::time::Instant::now();
            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the retry waited on the backoff schedule: {:?}",
                started.elapsed()
            );
        }

        #[tokio::test]
        async fn retry_after_http_date_overrides_backoff() {
            // SOURCE: https://datatracker.ietf.org/doc/html/rfc7231#section-7.1.3
            // Retry-After may be an HTTP-date in place of a seconds count;
            // `parse_retry_after` clamps a date already past to zero.
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(
                    ResponseTemplate::new(429)
                        .insert_header("Retry-After", "Thu, 01 Jan 2015 00:00:00 GMT"),
                )
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .mount(&server)
                .await;

            let sf = fixture_with_policy(server.uri(), slow_backoff_policy());
            let started = std::time::Instant::now();
            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the retry waited on the backoff schedule: {:?}",
                started.elapsed()
            );
        }
    }

    /// Auto-refresh on 401. Uses a custom AuthSession impl that keeps
    /// returning its current token until that token is invalidated, as
    /// every caching flow does, so the tests observe both the token
    /// switch and the order of invalidate-then-refetch it depends on.
    mod auth_refresh {
        use super::*;
        use crate::auth::{AuthResult, AuthSession, SharedAuth};
        use async_trait::async_trait;
        use serde_json::{Value, json};
        use std::borrow::Cow;
        use std::sync::Arc;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        /// Test-only AuthSession that yields tokens from a sequence the
        /// way a caching flow does: `access_token()` returns the current
        /// token until exactly that token is invalidated, and only then
        /// advances. The last token repeats forever, so a single-element
        /// sequence models a static session. Every `invalidate()` call
        /// is recorded.
        struct RotatingAuth {
            instance_url: String,
            tokens: Vec<String>,
            current: AtomicUsize,
            invalidations: Mutex<Vec<String>>,
        }

        impl RotatingAuth {
            fn new(instance_url: impl Into<String>, tokens: Vec<&str>) -> Self {
                Self {
                    instance_url: instance_url.into(),
                    tokens: tokens.into_iter().map(String::from).collect(),
                    current: AtomicUsize::new(0),
                    invalidations: Mutex::new(Vec::new()),
                }
            }
        }

        #[async_trait]
        impl AuthSession for RotatingAuth {
            async fn access_token(&self) -> AuthResult<Cow<'_, str>> {
                Ok(Cow::Borrowed(
                    &self.tokens[self.current.load(Ordering::SeqCst)],
                ))
            }

            fn instance_url(&self) -> &str {
                &self.instance_url
            }

            async fn invalidate(&self, stale_token: &str) {
                if let Ok(mut g) = self.invalidations.lock() {
                    g.push(stale_token.to_string());
                }
                let idx = self.current.load(Ordering::SeqCst);
                if self.tokens[idx] == stale_token && idx + 1 < self.tokens.len() {
                    self.current.store(idx + 1, Ordering::SeqCst);
                }
            }
        }

        /// Test-only AuthSession with no cache: every `access_token()`
        /// call mints a new token, as a session whose cache is disabled
        /// or a bespoke implementation does. Counts the mints and records
        /// every `invalidate()` call.
        struct MintingAuth {
            instance_url: String,
            mints: AtomicUsize,
            invalidations: Mutex<Vec<String>>,
        }

        impl MintingAuth {
            fn new(instance_url: impl Into<String>) -> Self {
                Self {
                    instance_url: instance_url.into(),
                    mints: AtomicUsize::new(0),
                    invalidations: Mutex::new(Vec::new()),
                }
            }
        }

        #[async_trait]
        impl AuthSession for MintingAuth {
            async fn access_token(&self) -> AuthResult<Cow<'_, str>> {
                let n = self.mints.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(Cow::Owned(format!("t{n}")))
            }

            fn instance_url(&self) -> &str {
                &self.instance_url
            }

            async fn invalidate(&self, stale_token: &str) {
                if let Ok(mut g) = self.invalidations.lock() {
                    g.push(stale_token.to_string());
                }
            }
        }

        fn fixture(_uri: String, auth: SharedAuth) -> Cirrus {
            // _uri unused here — the AuthSession's instance_url drives
            // URL resolution. Keep the param for symmetry with other
            // test fixtures; the caller already has the server URI in
            // hand from MockServer::start.
            Cirrus::builder()
                .auth(auth)
                .retry_policy(crate::RetryPolicy::none()) // isolate auth-retry from transient-retry
                .build()
                .unwrap()
        }

        #[tokio::test]
        async fn refreshes_token_on_401_and_retries_once() {
            let server = MockServer::start().await;

            // First request (Bearer old): 401. Second (Bearer new): 200.
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("authorization", "Bearer old"))
                .respond_with(ResponseTemplate::new(401).set_body_json(json!([{
                    "errorCode": "INVALID_SESSION_ID",
                    "message": "Session expired or invalid"
                }])))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("authorization", "Bearer new"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .expect(1)
                .mount(&server)
                .await;

            let auth = Arc::new(RotatingAuth::new(server.uri(), vec!["old", "new"]));
            let sf = fixture(server.uri(), auth.clone());

            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);

            // Verify the auth session saw the stale token.
            let inv = auth.invalidations.lock().unwrap();
            assert_eq!(inv.len(), 1);
            assert_eq!(inv[0], "old");
        }

        #[tokio::test]
        async fn retries_with_the_token_the_refresh_obtained() {
            // The refresh after a 401 fetches a token to compare against
            // the stale one; that token is the one the retry must carry.
            // A session that mints on every call makes a second fetch
            // visible as a request bearing a third token, which no mock
            // answers, and as a third mint.
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("authorization", "Bearer t1"))
                .respond_with(ResponseTemplate::new(401).set_body_json(json!([{
                    "errorCode": "INVALID_SESSION_ID",
                    "message": "Session expired or invalid"
                }])))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("authorization", "Bearer t2"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .expect(1)
                .mount(&server)
                .await;

            let auth = Arc::new(MintingAuth::new(server.uri()));
            let sf = fixture(server.uri(), auth.clone());

            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);
            assert_eq!(
                auth.mints.load(Ordering::SeqCst),
                2,
                "one mint for the first attempt and one for the refresh"
            );
            assert_eq!(*auth.invalidations.lock().unwrap(), vec!["t1".to_string()]);
        }

        #[tokio::test]
        async fn transient_retry_budget_resets_after_auth_refresh() {
            // Each auth pass gets its own full transient-retry budget.
            // With max_retries = 1, pass one spends its whole budget on
            // the first 503 — the post-refresh 503 is only survivable
            // if the attempt counter reset alongside the token.
            let server = MockServer::start().await;

            // Pass 1 (Bearer old): 503 → transient retry → 401 → refresh.
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("authorization", "Bearer old"))
                .respond_with(ResponseTemplate::new(503))
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("authorization", "Bearer old"))
                .respond_with(ResponseTemplate::new(401).set_body_json(json!([{
                    "errorCode": "INVALID_SESSION_ID",
                    "message": "Session expired or invalid"
                }])))
                .expect(1)
                .mount(&server)
                .await;
            // Pass 2 (Bearer new): 503 → transient retry → 200.
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("authorization", "Bearer new"))
                .respond_with(ResponseTemplate::new(503))
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .and(header("authorization", "Bearer new"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
                .expect(1)
                .mount(&server)
                .await;

            let auth = Arc::new(RotatingAuth::new(server.uri(), vec!["old", "new"]));
            let sf = Cirrus::builder()
                .auth(auth.clone())
                .retry_policy(crate::RetryPolicy {
                    max_retries: 1,
                    base_delay: std::time::Duration::ZERO,
                    max_delay: std::time::Duration::ZERO,
                    jitter: false,
                    ..crate::RetryPolicy::default()
                })
                .build()
                .unwrap();

            let v: Value = sf.get("limits").await.unwrap();
            assert_eq!(v["ok"], true);

            let inv = auth.invalidations.lock().unwrap();
            assert_eq!(*inv, vec!["old"]);
        }

        #[tokio::test]
        async fn surfaces_401_when_refresh_returns_same_token() {
            // Static-auth-equivalent: even after invalidation, the
            // session can only produce the same token. Don't loop —
            // surface the original 401.
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(401).set_body_json(json!([{
                    "errorCode": "INVALID_SESSION_ID",
                    "message": "..."
                }])))
                // Exactly 1 — no auth-retry should fire because the
                // post-invalidate token is identical to the stale one.
                .expect(1)
                .mount(&server)
                .await;

            let auth = Arc::new(RotatingAuth::new(server.uri(), vec!["only"]));
            let sf = fixture(server.uri(), auth);

            let err = sf.get::<Value>("limits").await.unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 401, .. }));
        }

        #[tokio::test]
        async fn second_401_after_refresh_surfaces_without_third_attempt() {
            // After auth-retry, a *second* INVALID_SESSION_ID means the
            // fresh token is rejected too. Don't loop forever.
            let server = MockServer::start().await;

            // Both Bearer values get 401.
            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(401).set_body_json(json!([{
                    "errorCode": "INVALID_SESSION_ID",
                    "message": "Session expired or invalid"
                }])))
                .expect(2)
                .mount(&server)
                .await;

            let auth = Arc::new(RotatingAuth::new(server.uri(), vec!["t1", "t2"]));
            let sf = fixture(server.uri(), auth);

            let err = sf.get::<Value>("limits").await.unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 401, .. }));
        }

        #[tokio::test]
        async fn non_session_401_surfaces_without_refresh() {
            // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/errorcodes.htm
            // 401: "The session ID or OAuth token used has expired or is
            // invalid. The response body contains the message and
            // errorCode." Only INVALID_SESSION_ID names the token as the
            // problem; any other 401 is the endpoint's own verdict, and a
            // fresh token would not change it.
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(401).set_body_json(json!([{
                    "errorCode": "INSUFFICIENT_ACCESS",
                    "message": "..."
                }])))
                .mount(&server)
                .await;

            let auth = Arc::new(RotatingAuth::new(server.uri(), vec!["t1", "t2"]));
            let sf = fixture(server.uri(), auth.clone());

            let err = sf.get::<Value>("limits").await.unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 401, .. }));
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
            assert!(auth.invalidations.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn apex_post_answered_401_by_developer_code_is_not_replayed() {
            // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.apexref.meta/apexref/apex_methods_system_restresponse.htm
            // RestResponse.statusCode lists "401 | UNAUTHORIZED" among the
            // values Apex may set. The POST already ran once; a new
            // token followed by a second POST would run it again.
            let server = MockServer::start().await;

            Mock::given(method("POST"))
                .and(path("/services/apexrest/Orders"))
                .respond_with(ResponseTemplate::new(401).set_body_json(json!([{
                    "errorCode": "UNAUTHORIZED",
                    "message": "caller is not an approved buyer"
                }])))
                .mount(&server)
                .await;

            let auth = Arc::new(RotatingAuth::new(server.uri(), vec!["t1", "t2"]));
            let sf = fixture(server.uri(), auth.clone());

            let err = sf
                .apex()
                .post::<Value, _>("Orders", &json!({"sku": "A-1"}))
                .await
                .unwrap_err();
            assert!(matches!(err, CirrusError::Api { status: 401, .. }));
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
            assert!(auth.invalidations.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn does_not_invalidate_on_non_401_errors() {
            // 403, 404, 500, etc. should NOT invalidate the auth
            // session — that's reserved for INVALID_SESSION_ID.
            let server = MockServer::start().await;

            Mock::given(method("GET"))
                .and(path("/services/data/v68.0/limits"))
                .respond_with(ResponseTemplate::new(403).set_body_json(json!([{
                    "errorCode": "INSUFFICIENT_ACCESS",
                    "message": "..."
                }])))
                .expect(1)
                .mount(&server)
                .await;

            let auth = Arc::new(RotatingAuth::new(server.uri(), vec!["t1", "t2"]));
            let sf = fixture(server.uri(), auth.clone());

            let _ = sf.get::<Value>("limits").await;

            // No invalidation should have happened on a 403.
            let inv = auth.invalidations.lock().unwrap();
            assert!(inv.is_empty());
        }
    }
}

/// Property tests for load-bearing URL/path helpers. These guard the
/// trailing-slash, double-slash, and percent-encoding invariants that
/// would otherwise be infinitely re-rediscoverable through targeted
/// unit tests. The trailing-slash bug we hit during sObject CRUD
/// (`.../v68.0//sobjects/...`) would have been caught by the no-double-
/// slash property below.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod property_tests {
    use super::*;
    use crate::auth::StaticTokenAuth;
    use proptest::prelude::*;
    use std::sync::Arc;

    // Building a client builds a TLS verifier that reloads the system
    // root certificates, which costs far more than the string work under
    // test. One client per process, not one per proptest case.
    static CLIENT: std::sync::LazyLock<reqwest::Client> =
        std::sync::LazyLock::new(|| reqwest::Client::builder().build().unwrap());

    fn fixture(instance: &str) -> Cirrus {
        let auth = Arc::new(StaticTokenAuth::new("tok", instance));
        Cirrus::builder()
            .auth(auth)
            .http_client(CLIENT.clone())
            .build()
            .unwrap()
    }

    /// Path-shaped strings: ASCII alphanumerics plus characters that
    /// have historically tripped percent-encoding, *but with no run
    /// of `//`* — that's a caller-malformed input, not within the
    /// well-formed contract `resolve_url` operates on.
    fn path_segment() -> impl Strategy<Value = String> {
        "[A-Za-z0-9_./%=&+-]{1,32}".prop_filter("no double-slash runs in well-formed paths", |s| {
            !s.contains("//")
        })
    }

    /// Unreserved-only segment for `versioned_url` round-trip
    /// properties — keeps the raw segment comparison free of percent-
    /// encoding noise. A separate non-property test pins the encoding
    /// behavior for reserved chars.
    fn nonempty_segment() -> impl Strategy<Value = String> {
        "[A-Za-z0-9_-]{1,32}"
    }

    /// Any short string, weighted toward the characters URL parsing
    /// treats specially: the delimiters, the whitespace it strips, dot
    /// segments and the empty string.
    fn any_segment() -> impl Strategy<Value = String> {
        prop_oneof![
            4 => "[A-Za-z0-9_-]{0,8}",
            4 => "[A-Za-z0-9 ./%?#\\\\\\t\\n\\r=&+-]{0,8}",
            1 => "\\.{1,3}",
            1 => "[ \\t\\n\\r]{0,2}\\.{1,2}[ \\t\\n\\r]{0,2}",
            1 => "\\PC{1,4}",
        ]
    }

    /// Segment strategy that reaches the dot-segment forms URL path
    /// resolution treats specially, for the "no segment ever vanishes"
    /// property below.
    fn maybe_dotted_segment() -> impl Strategy<Value = String> {
        prop_oneof![
            "[A-Za-z0-9_-]{1,8}",
            "\\.{1,3}",
            "[A-Za-z0-9_-]{0,4}\\.[A-Za-z0-9_-]{0,4}",
        ]
        .prop_filter("segments are non-empty", |s: &String| !s.is_empty())
    }

    proptest! {
        /// For any non-fully-qualified path, `resolve_url` produces a
        /// URL that parses cleanly and never contains a `//` outside
        /// the scheme separator. This is the trailing-slash regression
        /// invariant.
        #[test]
        fn resolve_url_never_emits_double_slash(path in path_segment()) {
            let sf = fixture("https://my.salesforce.com");
            let url = sf.resolve_url(&path);
            // Strip the scheme separator first, then check for '//'.
            let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(&url);
            prop_assert!(
                !after_scheme.contains("//"),
                "resolve_url({path:?}) produced double slash: {url}",
            );
            prop_assert!(url::Url::parse(&url).is_ok(), "url should parse: {url}");
        }

        /// Fully-qualified URLs pass through `resolve_url` unchanged.
        /// This is the contract behind `versioned_url` and a caller's
        /// own absolute URL on the verbs; locators (`nextRecordsUrl`,
        /// the EventLogFile `LogFile` path) are confined by
        /// `crate::locator` to an instance-rooted path before they reach
        /// it, and Bulk 2.0 result locators are query parameters.
        #[test]
        fn resolve_url_passes_through_absolute_urls(host in "[a-z0-9-]{1,20}", path in path_segment()) {
            let sf = fixture("https://my.salesforce.com");
            let absolute = format!("https://{host}.example.com/{path}");
            prop_assert_eq!(sf.resolve_url(&absolute), absolute);
        }

        /// Leading-slash paths resolve against the instance URL, not
        /// the versioned data path. Verifies the three-mode dispatch
        /// doesn't accidentally version-prefix an instance-rooted path.
        /// `rest` is the part *after* the leading slash, so it must not
        /// itself start with `/` (we strip runs of leading slashes —
        /// see `resolve_url_never_emits_double_slash`).
        #[test]
        fn resolve_url_instance_rooted_skips_version(
            rest in path_segment().prop_filter("rest follows the leading slash", |s| !s.starts_with('/')),
        ) {
            let sf = fixture("https://my.salesforce.com");
            let url = sf.resolve_url(&format!("/{rest}"));
            prop_assert_eq!(url, format!("https://my.salesforce.com/{rest}"));
        }

        /// `versioned_url` produces a URL where each segment is
        /// recoverable via the parsed `Url::path_segments`. This is the
        /// percent-encoding round-trip property used by upsert-by-
        /// external-ID with reserved characters in the value.
        #[test]
        fn versioned_url_round_trip(
            seg1 in nonempty_segment(),
            seg2 in nonempty_segment(),
        ) {
            let sf = fixture("https://my.salesforce.com");
            let url_str = sf.versioned_url(&[&seg1, &seg2]).unwrap();
            let parsed = url::Url::parse(&url_str).unwrap();
            let segments: Vec<&str> = parsed
                .path_segments()
                .map(|s| s.collect())
                .unwrap_or_default();
            // Expected layout: ["services", "data", "{version}", seg1, seg2]
            prop_assert_eq!(segments.len(), 5, "got segments {:?} from {}", segments, url_str);
            prop_assert_eq!(segments[0], "services");
            prop_assert_eq!(segments[1], "data");
            // segments[2] is the api version; we don't assert on it
            // because that's not what this property is about.
            // Unreserved-only strategy means segments compare raw.
            prop_assert_eq!(segments[3], seg1);
            prop_assert_eq!(segments[4], seg2);
        }

        /// `versioned_url` either keeps every segment it was given
        /// or refuses the call — it never returns a URL that is a
        /// segment short. Dot segments are the way that happens:
        /// URL path resolution drops them instead of encoding them.
        #[test]
        fn versioned_url_never_silently_drops_a_segment(
            segs in proptest::collection::vec(maybe_dotted_segment(), 1..5),
        ) {
            let sf = fixture("https://my.salesforce.com");
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            match sf.versioned_url(&refs) {
                Ok(url_str) => {
                    let parsed = url::Url::parse(&url_str).unwrap();
                    let segments: Vec<&str> = parsed
                        .path_segments()
                        .map(|s| s.collect())
                        .unwrap_or_default();
                    // ["services", "data", "{version}", ..segs]
                    prop_assert_eq!(
                        segments.len(),
                        3 + segs.len(),
                        "segments {:?} lost a component: {}",
                        segs,
                        url_str,
                    );
                }
                Err(e) => prop_assert!(
                    matches!(e, CirrusError::InvalidInput { .. }),
                    "unexpected error {e:?}",
                ),
            }
        }

        /// Every segment reaches the URL intact, whatever it contains:
        /// decoding each emitted path segment gives back exactly the
        /// string that was passed, and nothing is dropped or split. The
        /// only inputs refused are the ones no URL can address — an
        /// empty segment and the relative references `.` and `..`.
        #[test]
        fn versioned_url_round_trips_any_segment(
            segs in proptest::collection::vec(any_segment(), 1..5),
        ) {
            let sf = fixture("https://my.salesforce.com");
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            let unaddressable = segs.iter().any(|s| s.is_empty() || s == "." || s == "..");
            match sf.versioned_url(&refs) {
                Ok(url_str) => {
                    prop_assert!(!unaddressable, "{segs:?} should have been refused");
                    let parsed = url::Url::parse(&url_str).unwrap();
                    let decoded: Vec<String> = parsed
                        .path_segments()
                        .unwrap()
                        .skip(3)
                        .map(|s| {
                            percent_encoding::percent_decode_str(s)
                                .decode_utf8()
                                .unwrap()
                                .into_owned()
                        })
                        .collect();
                    prop_assert_eq!(&decoded, &segs, "url was {}", url_str);
                }
                Err(e) => {
                    prop_assert!(unaddressable, "{:?} refused: {e:?}", segs);
                    prop_assert!(
                        matches!(e, CirrusError::InvalidInput { .. }),
                        "unexpected error {e:?}",
                    );
                }
            }
        }

        /// `versioned_url` never emits double slashes between
        /// segments. The pop_if_empty trick guards against that; this
        /// property pins it.
        #[test]
        fn versioned_url_never_emits_double_slash(
            segs in proptest::collection::vec(nonempty_segment(), 1..6),
        ) {
            let sf = fixture("https://my.salesforce.com");
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            let url = sf.versioned_url(&refs).unwrap();
            let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(&url);
            prop_assert!(
                !after_scheme.contains("//"),
                "got double slash in {url}",
            );
        }
    }

    /// Targeted regression: a `.` or `..` external-ID value must not
    /// silently shorten the URL. `PATCH .../sobjects/Account/Ext__c/.`
    /// would otherwise resolve to the sObject Rows resource with
    /// `Ext__c` read as the record ID.
    #[test]
    fn versioned_url_rejects_relative_path_references() {
        let sf = fixture("https://my.salesforce.com");
        for value in [".", ".."] {
            let err = sf
                .versioned_url(&["sobjects", "Account", "Ext_Id__c", value])
                .unwrap_err();
            match err {
                CirrusError::InvalidInput { field, message } => {
                    assert_eq!(field, "path segment");
                    assert!(message.contains(value), "message should name the segment");
                }
                other => panic!("expected InvalidInput, got {other:?}"),
            }
        }
    }

    /// Targeted regression: reserved characters in path segments must
    /// be percent-encoded so the segment boundary survives. The upsert-
    /// by-external-ID case with a `/` in the value depends on this.
    #[test]
    fn versioned_url_percent_encodes_reserved_slash() {
        let sf = fixture("https://my.salesforce.com");
        // Pretend an external-ID value contains a slash.
        let url = sf
            .versioned_url(&["sobjects", "Account", "Ext_Id__c", "abc/def"])
            .unwrap();
        // Must NOT split into an extra path segment.
        let parsed = url::Url::parse(&url).unwrap();
        let segs: Vec<&str> = parsed.path_segments().unwrap().collect();
        assert_eq!(
            segs.len(),
            7,
            "expected 7 segments (services, data, version, sobjects, Account, Ext_Id__c, abc%2Fdef), got {segs:?}",
        );
        assert!(
            segs[6].contains("%2F") || segs[6].contains("%2f"),
            "slash in external-ID value must be percent-encoded; got {:?}",
            segs[6],
        );
    }

    /// An empty segment is not addressable: it would serialize as a
    /// trailing slash, and `GET .../sobjects/Account/` is the sObject
    /// Basic Information resource, not a record.
    #[test]
    fn versioned_url_rejects_an_empty_segment() {
        let sf = fixture("https://my.salesforce.com");
        let err = sf.versioned_url(&["sobjects", "Account", ""]).unwrap_err();
        match err {
            CirrusError::InvalidInput { field, message } => {
                assert_eq!(field, "path segment");
                assert!(message.contains("empty"), "got {message:?}");
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    /// URL parsing removes tab, line feed and carriage return instead of
    /// encoding them, which rewrites an identifier that contains one.
    /// Each has to reach the wire percent-encoded so the value the
    /// caller passed is the value Salesforce sees.
    #[test]
    fn versioned_url_percent_encodes_tab_cr_and_lf() {
        let sf = fixture("https://my.salesforce.com");
        for (raw, encoded) in [("A\tB", "A%09B"), ("A\nB", "A%0AB"), ("A\rB", "A%0DB")] {
            let url = sf
                .versioned_url(&["sobjects", "Product2", "SKU__c", raw])
                .unwrap();
            assert!(
                url.ends_with(&format!("/sobjects/Product2/SKU__c/{encoded}")),
                "{raw:?} should reach the wire as {encoded}; got {url}",
            );
        }
    }

    /// `#`, `?`, `%` and `\` each change how a URL is read when they
    /// appear raw: fragment, query string, an escape, and (for https) a
    /// path separator. A segment that contains one has to carry it
    /// encoded.
    #[test]
    fn versioned_url_percent_encodes_url_delimiters() {
        let sf = fixture("https://my.salesforce.com");
        for (raw, encoded) in [
            ("SKU#1", "SKU%231"),
            ("SKU?1", "SKU%3F1"),
            ("SKU%1", "SKU%251"),
            ("SKU\\1", "SKU%5C1"),
        ] {
            let url = sf
                .versioned_url(&["sobjects", "Product2", "SKU__c", raw])
                .unwrap();
            assert!(
                url.ends_with(&format!("/sobjects/Product2/SKU__c/{encoded}")),
                "{raw:?} should reach the wire as {encoded}; got {url}",
            );
        }
    }

    /// A dot segment split by a character URL parsing strips would pass a
    /// check on the literal text and then resolve away a segment. Encoded,
    /// it is an ordinary (if odd) identifier and stays put.
    #[test]
    fn versioned_url_keeps_a_whitespace_split_dot_segment_in_place() {
        let sf = fixture("https://my.salesforce.com");
        for raw in [".\t.", ".\n.", ".\r.", ". ."] {
            let url = sf.versioned_url(&["sobjects", raw]).unwrap();
            let parsed = url::Url::parse(&url).unwrap();
            let segs: Vec<&str> = parsed.path_segments().unwrap().collect();
            assert_eq!(
                segs.len(),
                5,
                "{raw:?} must stay a segment of its own; got {segs:?}",
            );
            assert_eq!(segs[3], "sobjects");
        }
    }
}
