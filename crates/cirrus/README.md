# cirrus

An ergonomic Rust HTTP client for the Salesforce REST API.

API reference: [docs.rs/cirrus](https://docs.rs/cirrus)

This project is in no way affiliated with Salesforce.

`cirrus` is a strongly-typed, async-first client built on `reqwest` and
`tokio`. It covers the everyday surface of the Salesforce REST API — CRUD,
SOQL/SOSL, Bulk 2.0, composite, Tooling, Apex REST, Event Monitoring, Metadata
REST deploys — plus a small set of cross-cutting niceties (retry/backoff,
auto-refresh on 401, a streaming pagination iterator, conditional-request
helpers, structured `tracing` events) that you'd otherwise have to assemble by
hand.

It also exposes an [open-ended escape hatch](#the-escape-hatch) so any
endpoint not yet typed is a one-liner away.

## Quick start

`cirrus` runs on the [tokio](https://tokio.rs) runtime — internal retry/backoff
sleeps and the auth-cache synchronization both rely on it. Add tokio alongside
`cirrus` so you get a runtime entrypoint (`#[tokio::main]`) and a scheduler:

```toml
[dependencies]
cirrus = "0.9.0"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust,no_run
use cirrus::auth::StaticTokenAuth;
use cirrus::Cirrus;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let auth = Arc::new(StaticTokenAuth::new(
        std::env::var("SF_ACCESS_TOKEN")?,
        std::env::var("SF_INSTANCE_URL")?,
    ));
    let sf = Cirrus::builder().auth(auth).build()?;

    // SOQL
    let result = sf.query("SELECT Id, Name FROM Account LIMIT 5").await?;
    for record in result.records {
        println!("{}", record);
    }

    Ok(())
}
```

## Features

### REST surface

- **sObject CRUD** — `sf.sobject("Account").{create, retrieve, update, delete, upsert}`,
  plus `retrieve_by_external_id`, `delete_by_external_id` and `upsert_with`
  (`UpsertOptions { update_only: true }` sends the documented `updateOnly`)
  with typed and untyped variants. Multipart blob upload for `ContentVersion` /
  `Document` / `Attachment`.
- **SOQL** — `sf.query(...)`, `sf.query_all(...)`, `sf.query_more(...)`. Typed
  variants (`query_as::<T>(...)`) and a `futures::Stream` pagination iterator
  (`query_stream(...)`) that walks `nextRecordsUrl` locators transparently,
  keeps the locator of a page that failed on `Records::pending_locator`, and
  resumes from a saved one with `Records::from_locator`.
  The query resource has no bind parameters, so a value interpolated into a
  statement goes through `cirrus::soql::quote` (a string literal) or
  `cirrus::soql::escape_like` (part of a `LIKE` pattern).
- **SOSL** — `sf.search(...)` and `sf.parameterized_search(...)`;
  `cirrus::sosl::escape_term` escapes a `FIND` term.
- **Composite** — every documented shape: `composite/batch`, `composite/tree`,
  `composite/sobjects` (collections), `composite/graph` (up to 500 record
  nodes in per-graph all-or-nothing units), and the generic chained-reference
  `/composite` endpoint.
- **Bulk API 2.0** — ingest (`bulk().ingest()`) and query (`bulk().query()`)
  with the full lifecycle: `create` (or the one-request multipart
  `create_with_data`), `upload`, `close`, `abort`, `get`, `results` (with
  `Sforce-Locator` cursor pagination, or `result_pages` for parallel
  downloads), raw CSV downloads, and `list` for the org's existing jobs.
- **Tooling API** — `tooling().{describe_global, sobject(name).*, query, search,
  execute_anonymous, apex_log_body, apex_compile_results, symbols}`.
  `apex_compile_results` and `symbols` (beta) need API 68.0.
- **Apex REST** — thin passthrough for custom `/services/apexrest/...`
  endpoints. `send_raw`
  keeps a non-JSON body or response, and an error body the class wrote, whole.
- **Event Monitoring** — `event_monitoring().{download, download_url}` for
  binary `EventLogFile` CSV downloads held whole, and
  `{download_stream, download_url_stream}` for a `ByteStream` of chunks that
  is not bounded by the response-size cap.
- **Metadata REST deploy** — `metadata().{deploy, check_deploy_status,
  cancel_deploy, deploy_recent_validation}`, the four `deployRequest`
  endpoints: a zip deploy as a multipart POST, polled to a `DeployResult`,
  without the zip-size limit of the SOAP call (the 400 MB uncompressed limit
  still applies). Retrieve, `listMetadata`, `describeMetadata` and the
  CRUD-based calls are SOAP-only and live in the sibling
  [`cirrus-metadata`](../cirrus-metadata/) crate.
- **Versions, limits, describe** — `sf.versions()`, `sf.limits()`,
  `sf.sobjects().describe_global()`, `sf.sobject(name).describe()`.

### Authentication

Five OAuth 2.0 flows + static-token mode, all behind a common `AuthSession`
trait so handlers don't care which flow you used.

- **JWT Bearer** (RFC 7523) — `auth::JwtAuth::builder()`
- **Refresh Token** (RFC 6749 §6) — `auth::RefreshTokenAuth::builder()`
- **Client Credentials** (RFC 6749 §4.4) —
  `auth::ClientCredentialsAuth::builder()`
- **Web Server with PKCE** (RFC 6749 §4.1 + RFC 7636) —
  `auth::WebServerFlow::builder()`
- **Token Exchange** (RFC 8693) — `auth::TokenExchangeFlow::builder()`
- **Static token** — `auth::StaticTokenAuth::new(token, instance_url)` for
  paste-from-`sf-org-display` workflows

Auto-refresh on 401: when Salesforce answers `INVALID_SESSION_ID`, `JwtAuth`,
`RefreshTokenAuth`, and `ClientCredentialsAuth` invalidate their cache and
retry once with a fresh token, transparently. Any other 401 — one an Apex REST
class sets, say — is surfaced as-is. Compare-and-swap semantics avoid
clobbering a token a concurrent task just refreshed.

The client sends every token as a bearer token and signs no DPoP proofs, so `build()` refuses a session built with a DPoP key (`.dpop(key)` on a flow builder) with `CirrusError::InvalidInput { field: "auth", .. }`.

The flows live in the [`cirrus-auth`](../cirrus-auth/) sub-crate and are
re-exported as `cirrus::auth::*` — `cirrus = "0.9.0"` alone is enough; you
don't need to add `cirrus-auth` to your `Cargo.toml`. Auth errors come
back as `CirrusError::Auth(cirrus_auth::AuthError)`, so `?` works at the
boundary between auth and REST without extra plumbing.

### Cross-cutting

- **`CirrusError` is `#[non_exhaustive]`** — match the variants you handle and
  keep a `_` arm; a new variant in a later release stays an additive change.
  `CirrusError::Api` is `#[non_exhaustive]` too: it carries the status, the
  parsed error entries (the documented array, or the bare object some
  per-operation pages print; keys beyond `message`/`errorCode`/`fields` stay
  on `SalesforceError::extra`), the raw body when neither parsed, and the
  response's `Retry-After` hint, so destructure it with `..`.
- **Retry + backoff** — `RetryPolicy` retries 429 for any method, with full
  jitter. On idempotent methods (GET, PUT, DELETE) it also retries 503 always
  and 500/502/504 when `retry_idempotent_5xx` is on (the default), and
  replays a lost response. POST and PATCH are never replayed on a 5xx or a
  lost response, and neither are `execute_anonymous`, the Bulk 2.0 job-data
  upload and every Apex REST call, whose GET and PUT understate what they do;
  `send_with_replay` takes an explicit `Replay` when the method misstates
  what an endpoint does, and the sObject Collections retrieve replays its
  read-only POST. `Retry-After` is honored up to `max_delay` and a longer
  hint surfaces the response, with the hint on
  `CirrusError::Api::retry_after` for a caller that owns its own retries. A
  read timeout is surfaced rather than replayed unless `retry_read_timeouts`
  is set.
- **Sforce-Limit-Info capture** — every response sent through the typed verb
  methods and handlers has its API quota header parsed and surfaced via
  `sf.last_limit_info()`. `request_builder` and `execute` step outside the
  request loop, so they don't advance it.
- **Pagination as `futures::Stream`** — composes with `StreamExt` from any
  async ecosystem, so the consumer API surface isn't tied to a specific
  combinator crate. Drop the stream → no further fetches. (Execution still
  runs on tokio, like the rest of the crate.)
- **Conditional requests** — `describe_*_if_modified_since(SystemTime)` and
  `retrieve_if_modified_since[_as]` return `Option<T>`; `None` on 304 Not
  Modified. `update_if_unmodified_since` sends `If-Unmodified-Since` on a
  PATCH, and a 412 Precondition Failed stays `CirrusError::Api`.
- **Structured `tracing` events** — `cirrus::retry`, `cirrus::auth` (the
  401 refresh) and `cirrus::limit_info` targets; the auth flows themselves
  log under `cirrus_auth::*` (see the `cirrus-auth` README). No event
  carries a token or a body.
- **Transport defaults** — the HTTP client the builder creates advertises
  gzip and decompresses responses, applies a 10 s connect timeout and a 120 s
  read timeout, uses no proxy (`HTTP_PROXY` and the system proxy are ignored;
  `CirrusBuilder::proxy` names one), and doesn't follow redirects — a 3xx surfaces as
  `CirrusError::Api` (a 300 whose body is a JSON array of records, as an
  upsert by a non-unique external ID answers, is `CirrusError::MultipleMatches`)
  rather than re-sending the token to the `Location` host.
  The read timeout runs until the response head arrives, so it bounds the
  request-body upload and the org's processing time too, and only then becomes
  a per-chunk deadline; widen it with `CirrusBuilder::read_timeout` for large
  Bulk 2.0 / blob **uploads** and for calls the org takes a long time to
  answer. TLS is verified against the operating system's trust store, which
  the client loads when it is built: a `FROM scratch` or distroless image
  without `ca-certificates` fails at `build()` with `CirrusError::HttpClient`.
  Install a CA bundle, enable the `bundled-roots` feature (see
  [Cargo features](#cargo-features)) or hand over a `reqwest::Client` that
  carries its own roots (`tls_certs_merge`). Supplying your own client via
  `CirrusBuilder::http_client` replaces all of it.
- **Response size cap** — a response body is buffered only up to a limit on
  its decoded size, since a few megabytes of gzip can inflate a thousandfold:
  2xx bodies up to `CirrusBuilder::max_response_size` (1 GiB by default,
  above the 1 GB Bulk result file; `None` lifts it), anything else up to
  256 KiB. A larger body fails with `CirrusError::ResponseTooLarge`.
  `Cirrus::execute` returns the raw response and the streaming Event
  Monitoring downloads hand the body over chunk by chunk; both are outside
  the cap.

### The escape hatch

The Salesforce REST surface is too large to wrap every endpoint. The client
exposes verb methods that handle path resolution, auth, retry, and the
`Sforce-Limit-Info` capture for *any* endpoint:

```rust,no_run
use cirrus::{Cirrus, CirrusError};
use serde_json::Value;

async fn three_modes(sf: &Cirrus, body: &Value) -> Result<(), CirrusError> {
    // The response type comes first on every verb; a body type is inferred.
    let limits: Value = sf.get("limits").await?;                                  // versioned
    let created = sf.post::<Value, _>("/services/apexrest/foo", body).await?;    // instance-rooted
    let versions: Value = sf.get("https://x.my.salesforce.com/services/data").await?; // fully-qualified
    println!("{limits}\n{created}\n{versions}");
    Ok(())
}
```

Three-mode path resolution: relative → `/services/data/{version}/...`,
leading-`/` → instance-rooted, `http(s)://` → passthrough.
Whichever mode applies, the resolved target must be `https` because the
request carries the org session token — a plaintext target is rejected with
`CirrusError::InvalidInput` and no request is sent, and
`Cirrus::builder().build()` fails outright on an `http://` instance URL. A
loopback host is excepted while the client uses no proxy, since that hop
stays on the machine; with `CirrusBuilder::proxy` set it is refused like any
other plaintext target. `CirrusBuilder::allow_insecure_transport(true)` is
the opt-out for a deliberate plaintext hop, such as a recording proxy on a
trusted network.

The path is sent as written — nothing is percent-encoded — so a value
interpolated into it has to be encoded first: a raw `#` starts a fragment
that never reaches Salesforce, `?` starts the query string, and `/` or `%`
change the path. `sf.versioned_url(&["sobjects", "Product2", "SKU__c", sku])?`
builds a versioned URL from separate segments, encoding each one and refusing
an empty segment or a `.`/`..`; `cirrus::encode_path_segment(value)` encodes
one segment for an instance-rooted or Apex REST path.

The typed paths carry the common Salesforce request headers themselves:
`QueryOptions::new().batch_size(n)` sends `Sforce-Query-Options` on
`query_with_options`, `query_all_with_options`, `query_more_with_options` and
the matching `_stream_with_options` streams (on every page), and
`sobject(..).create_with_headers` / `update_with_headers` take the Assignment
Rule, Duplicate Rule, MRU and Call Options headers as `("name", "value")`
pairs. Any other header goes through `send_with_headers` for a bodiless
request and `send_json_with_headers` for one with a JSON body; both keep
retry, the 401 auto-refresh and the `Sforce-Limit-Info` capture, and refuse
a header that is not valid HTTP with `CirrusError::InvalidHeader` before any
request:

```rust,ignore
let created: Value = sf
    .send_json_with_headers(
        Method::POST,
        "sobjects/Lead",
        None,
        &[("Sforce-Auto-Assign", "FALSE")],
        &lead,
    )
    .await?;
```

Binary downloads stay inside the request loop: `retrieve_blob` on a
`sf.sobject(..)` handler fetches a blob field, and `sf.event_monitoring().download`
an Event Monitoring log file, with `download_stream` handing the same file
over chunk by chunk once the response head has passed the loop; `send_raw`,
on `Cirrus` and on `sf.apex()`, sends an optional raw body and returns the
status, headers and bytes of any response. For the remaining unusual cases (SSE),
`request_builder` and `execute` give you a pre-authenticated
`reqwest::RequestBuilder` and a full bypass respectively. Both step outside the
request loop, so retry, the 401 auto-refresh and the limit-info capture don't
apply to them.

## Cargo features

The TLS backend is a feature, under reqwest's names, and `rustls` is the
default, so a manifest that names no features builds as it always has.
`cirrus` forwards each feature to `cirrus-auth`, whose README has the full
table:

- `rustls` (default): rustls with the aws-lc-rs provider, verifying against
  the operating system's trust store.
- `rustls-no-provider`: rustls with the crypto provider left to the
  application, which installs one before building a client.
- `native-tls` / `native-tls-vendored`: the operating system's TLS stack, with
  OpenSSL built from source in the vendored case.
- `bundled-roots`: merges Mozilla's root set into every client the crate
  builds, alongside the platform's, for hosts without a system CA bundle.

```toml
[dependencies]
cirrus = { version = "0.9.0", default-features = false, features = ["native-tls"] }
```

The features forward to reqwest and unify across the build like reqwest's own,
so another dependency that enables `reqwest/rustls` brings it back. The
re-exported `cirrus::reqwest` carries the features this crate uses: `gzip`,
`system-proxy`, `json`, `query`, `multipart`, `form` (through `cirrus-auth`)
and the chosen backend.

## Examples

See the [`examples/`](examples/) directory:

- `simple_query.rs` — connect, run a SOQL query, print results
- `crud_cycle.rs` — full create → retrieve → update → delete on an `Account`
- `bulk_ingest.rs` — Bulk API 2.0 CSV ingest
- `streaming_pagination.rs` — iterate all records via `query_stream`
- `apex_passthrough.rs` — call a custom Apex REST endpoint

Run an example after setting the required env vars (any sandbox / Developer
Edition / scratch org):

```bash
export SF_INSTANCE_URL=https://my-org.develop.my.salesforce.com
export SF_ACCESS_TOKEN=00D...!AQ...   # from `sf org display`
cargo run --example simple_query
```

## Testing

```bash
cargo nextest run             # default unit + property + wiremock tests (no network; HTTP_PROXY is ignored)
cargo clippy --all-targets    # strict lints; deny set listed in Cargo.toml
cargo fmt                     # rustfmt
```

Integration tests against a real org are gated behind `#[ignore]` and an
opt-in env-var:

```bash
cp .env.example .env          # fill in your org URL + token
cargo nextest run --test integration --run-ignored only -j 1
```

The integration harness refuses to run unless the configured instance URL
matches a known sandbox / Developer Edition / scratch My Domain pattern. See
`tests/integration/common.rs` for details.

## License

Licensed under the MIT license.
