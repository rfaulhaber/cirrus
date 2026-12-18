//! Tooling API — `/services/data/{version}/tooling/...`.
//!
//! The Tooling API exposes Salesforce *metadata* (Apex classes, triggers,
//! custom fields, layouts, workflow rules, etc.) and developer-tooling
//! primitives (anonymous Apex execution, symbol tables, container-based
//! deployment) over the same REST shape as the regular data API. Almost
//! every resource you'd reach for in the regular REST API has a parallel
//! under `tooling/` that operates on the metadata equivalent.
//!
//! # Shape mirrors regular REST
//!
//! - [`describe_global`](ToolingHandler::describe_global) → `tooling/sobjects/`
//!   (returns the same [`DescribeGlobal`] envelope, populated with
//!   *Tooling-API* sObjects: `ApexClass`, `ApexTrigger`, `CustomField`,
//!   `MetadataContainer`, `ContainerAsyncRequest`, etc.)
//! - [`sobject(name)`](ToolingHandler::sobject) → per-Tooling-object handler
//!   with `describe`, `retrieve`, `retrieve_with_fields`, `create`,
//!   `update`, `delete`. Same envelopes ([`SObjectCreateResult`]) and same
//!   error array as regular REST.
//! - [`query`](ToolingHandler::query) → `tooling/query`. Returns the
//!   same [`QueryResult<R>`] envelope. Distinct endpoint from the
//!   regular `/query` because Tooling SOQL *only* sees Tooling-API
//!   objects — regular SOQL on the data tier doesn't surface metadata
//!   records, and vice versa. There is **no** `tooling/queryAll`; the
//!   Tooling REST resource list documents only `/query/`.
//! - [`search`](ToolingHandler::search) → `tooling/search`. Same
//!   [`SearchResult<R>`] envelope as the regular REST search.
//!   See [`reference_objects_sosl_limits`] for the per-object SOSL
//!   restrictions that apply on the Tooling tier.
//!
//! [`reference_objects_sosl_limits`]: https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/reference_objects_sosl_limits.htm
//!
//! # Tooling-only: anonymous Apex execution
//!
//! [`execute_anonymous`](ToolingHandler::execute_anonymous) is the one
//! endpoint with no parallel in the regular REST API. It compiles and
//! executes an arbitrary Apex source string and returns
//! [`ExecuteAnonymousResult`] indicating whether the code compiled, ran,
//! and (on failure) where the error occurred.
//!
//! The Apex source is passed as a URL query parameter (`anonymousBody=...`)
//! on a GET request, not a JSON body on POST, so the script has to fit
//! Salesforce's own request-line limits. The [Status Codes] page answers
//! a URI over 16,384 bytes with HTTP 414 and a URI plus headers over
//! 16,384 bytes with 431; both surface as [`crate::CirrusError::Api`]
//! with no error entries. Percent-encoding expands the source on the
//! way (a quote, brace, parenthesis or semicolon costs three bytes once
//! encoded), so the practical ceiling is roughly 11–12 KB of typical
//! Apex, less for punctuation-heavy code. A longer script cannot be
//! stored as an [`ApexClass`] through the Tooling sObject resources
//! either: that page says "a runtime exception occurs if you try to
//! create, update, or delete them using the API" and that Apex classes
//! "can't be created, edited, or deleted in a production org". Deploy
//! the code as a class through the Metadata API instead
//! ([`Cirrus::metadata`] for a REST `deployRequest`, or the
//! `cirrus-metadata` crate), then run it from a one-line anonymous
//! block that calls the class.
//!
//! [`apex_log_body`](ToolingHandler::apex_log_body) fetches the debug log
//! of an `ApexLog` record, such as one an anonymous run produces, as raw
//! text, which a JSON verb cannot read.
//!
//! [`apex_compile_results`](ToolingHandler::apex_compile_results)
//! (API 68.0+) recompiles every Apex class and trigger marked invalid and
//! returns [`ApexCompileResults`], listing the ones that still fail.
//!
//! [`symbols`](ToolingHandler::symbols) (API 68.0+, beta) describes Apex
//! types — built-in, custom and packaged classes, interfaces, enums,
//! triggers and sObjects — as an [`ApexSymbols`] tree of members, generic
//! type references and documentation, the data a code-completion tool
//! needs.
//!
//! [`ApexClass`]: https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/tooling_api_objects_apexclass.htm
//! [Status Codes]: https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/errorcodes.htm
//!
//! # Errors
//!
//! Failures use the *standard* Salesforce error array
//! `[{message, errorCode}]` — same shape as regular REST, surfaced as
//! [`crate::CirrusError::Api`]. The Tooling API does **not** use the
//! diverged composite-error shape ([`crate::CompositeError`]).
//!
//! # What this handler doesn't expose
//!
//! - Upsert by external ID on Tooling-API metadata.
//! - `runTests` / `runTestsAsync`. Test runs go through
//!   `/services/data/{version}/tooling/runTestsAsynchronous/` and friends,
//!   reachable via the open-ended client escape hatch.

mod compile;
mod symbols;

pub use compile::{ApexCompileProblem, ApexCompileResult, ApexCompileResults, ApexCompileStatus};
pub use symbols::{
    ApexAccessor, ApexAnnotation, ApexAnnotationParameter, ApexField, ApexMethod,
    ApexMethodParameter, ApexProperty, ApexSymbolCategory, ApexSymbols, ApexSymbolsRequest,
    ApexTypeKind, ApexTypeReference, ApexTypeStub,
};

use crate::Cirrus;
use crate::error::{CirrusError, CirrusResult};
use crate::response::{
    CompositeResponse, DescribeGlobal, ExecuteAnonymousResult, QueryResult, SObjectCreateResult,
    SearchResult,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// Reads a JSON `null` as the type's default. `#[serde(default)]` covers
/// an absent key only, and the Tooling pages document `null` for empty
/// lists on several of these resources.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

impl Cirrus {
    /// Returns a handler for Tooling API resources rooted at
    /// `/services/data/{api_version}/tooling/`.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// # let sf = Cirrus::builder().auth(auth).build()?;
    /// let result = sf.tooling().execute_anonymous("System.debug('hello');").await?;
    /// assert!(result.compiled && result.success);
    /// # Ok(())
    /// # }
    /// ```
    pub fn tooling(&self) -> ToolingHandler<'_> {
        ToolingHandler { client: self }
    }
}

/// Handler for Tooling API resources. Returned by [`Cirrus::tooling`].
#[derive(Debug, Clone, Copy)]
pub struct ToolingHandler<'a> {
    client: &'a Cirrus,
}

impl<'a> ToolingHandler<'a> {
    /// Describes every Tooling-API sObject visible to the authenticated
    /// user.
    ///
    /// Calls `GET /services/data/{api_version}/tooling/sobjects/`. The
    /// returned [`DescribeGlobal`] uses the same envelope as the regular
    /// REST describe-global call, but enumerates Tooling sObjects
    /// (`ApexClass`, `CustomField`, `MetadataContainer`, …) instead of
    /// data sObjects (`Account`, `Contact`, …).
    pub async fn describe_global(&self) -> CirrusResult<DescribeGlobal> {
        self.client.get("tooling/sobjects").await
    }

    /// Executes up to 25 chained Tooling subrequests in one call via
    /// `POST /services/data/{api_version}/tooling/composite`.
    ///
    /// Subrequest URLs must start with `/services/data/vXX.X/tooling`, and
    /// at most five of them may be query operations. The body is a
    /// [`CompositeRequest`](crate::CompositeRequest) or any `Serialize`
    /// value of the same shape; the response is the same
    /// [`CompositeResponse`] envelope the data-tier `/composite` returns.
    ///
    /// The data-tier endpoint documents only the sObject, Query, QueryAll
    /// and sObject Collections resources as subrequest targets, so a
    /// Tooling chain — `MetadataContainer`, `ApexClassMember`,
    /// `ContainerAsyncRequest` — belongs here, not in
    /// [`Cirrus::composite`].
    pub async fn composite<B>(&self, body: &B) -> CirrusResult<CompositeResponse>
    where
        B: Serialize + ?Sized,
    {
        self.client.post("tooling/composite", body).await
    }

    /// Returns a handler scoped to a single Tooling-API sObject by API
    /// name (e.g. `"ApexClass"`, `"CustomField"`,
    /// `"MetadataContainer"`).
    pub fn sobject(&self, name: &'a str) -> ToolingSObjectHandler<'a> {
        ToolingSObjectHandler {
            client: self.client,
            name,
        }
    }

    /// Runs a Tooling SOQL query.
    ///
    /// Calls `GET /services/data/{api_version}/tooling/query?q={soql}`.
    /// Tooling SOQL targets the metadata tier — regular sObjects
    /// (`Account`, `Contact`) are *not* visible here; reach for them via
    /// [`Cirrus::query`] instead. The escaping and request-size notes on
    /// that method apply here too: a value interpolated into the
    /// statement goes through [`soql::quote`](crate::soql::quote) first,
    /// and the encoded statement has to fit the 16,384-byte URI cap.
    pub async fn query(&self, soql: &str) -> CirrusResult<QueryResult<Value>> {
        self.query_as(soql).await
    }

    /// Typed variant of [`query`](Self::query) — records deserialize as
    /// `R`.
    pub async fn query_as<R: DeserializeOwned>(&self, soql: &str) -> CirrusResult<QueryResult<R>> {
        let query = [("q", soql)];
        self.client.get_with_query("tooling/query", &query).await
    }

    /// Streams Tooling-API query records lazily, walking
    /// `nextRecordsUrl` locators across pages.
    ///
    /// See [`pagination`](crate::pagination) for the full contract.
    /// Tooling-issued `nextRecordsUrl` locators carry the `tooling/`
    /// path prefix in their URL; the same `query_more` machinery
    /// follows them transparently.
    pub fn query_stream(&self, soql: &str) -> crate::pagination::Records<Value> {
        self.query_stream_as(soql)
    }

    /// Typed variant of [`query_stream`](Self::query_stream).
    pub fn query_stream_as<R: DeserializeOwned + Send + Unpin + 'static>(
        &self,
        soql: &str,
    ) -> crate::pagination::Records<R> {
        let client = self.client.clone();
        let soql = soql.to_string();
        let initial = Box::pin(async move {
            let query = [("q", soql.as_str())];
            client
                .get_with_query::<QueryResult<R>, _>("tooling/query", &query)
                .await
        });
        crate::pagination::Records::new(
            self.client.clone(),
            initial,
            crate::handlers::query::QueryOptions::default(),
        )
    }

    /// Runs a Tooling SOSL search.
    ///
    /// Calls `GET /services/data/{api_version}/tooling/search?q={sosl}`.
    /// Returns the same [`SearchResult<R>`] envelope as the regular
    /// REST search; per-object SOSL restrictions on the Tooling tier
    /// are listed in the [SOSL Operation Limitations] doc page. As with
    /// [`Cirrus::search`], a term from outside the program goes through
    /// [`sosl::escape_term`](crate::sosl::escape_term) first.
    ///
    /// [SOSL Operation Limitations]: https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/reference_objects_sosl_limits.htm
    pub async fn search(&self, sosl: &str) -> CirrusResult<SearchResult<Value>> {
        self.search_as(sosl).await
    }

    /// Typed variant of [`search`](Self::search) — hits deserialize as
    /// `R`.
    pub async fn search_as<R: DeserializeOwned>(
        &self,
        sosl: &str,
    ) -> CirrusResult<SearchResult<R>> {
        let query = [("q", sosl)];
        self.client.get_with_query("tooling/search", &query).await
    }

    /// Compiles and executes anonymous Apex source, returning
    /// [`ExecuteAnonymousResult`].
    ///
    /// Calls
    /// `GET /services/data/{api_version}/tooling/executeAnonymous?anonymousBody={apex}`.
    /// The Apex source is percent-encoded into the query string by
    /// reqwest, and the request line has to fit Salesforce's 16,384-byte
    /// URI cap — see the module-level docs for what that leaves a long
    /// script.
    ///
    /// The returned envelope encodes three outcomes (success, compile
    /// error, runtime error); see [`ExecuteAnonymousResult`] for the
    /// field-by-field guide. A non-2xx response (auth, permissions,
    /// malformed request) still surfaces as
    /// [`crate::CirrusError::Api`] — `ExecuteAnonymousResult` only
    /// describes outcomes for requests that Salesforce was *able* to
    /// dispatch to the Apex runtime.
    ///
    /// The resource is a GET, but it executes the script, so a lost
    /// response is never replayed by the retry policy: the Apex may
    /// already have committed its DML, fired callouts or sent email.
    /// A transient failure surfaces to the caller, who is the only one
    /// that can tell whether re-running the script is safe.
    pub async fn execute_anonymous(&self, apex: &str) -> CirrusResult<ExecuteAnonymousResult> {
        let query = [("anonymousBody", apex)];
        self.client
            .get_with_query_no_replay("tooling/executeAnonymous", &query)
            .await
    }

    /// Fetches the raw debug log of an `ApexLog` record as text.
    ///
    /// Calls
    /// `GET /services/data/{api_version}/tooling/sobjects/ApexLog/{id}/Body`
    /// with `Accept: */*`. The [Tooling REST Resources] page lists this
    /// resource as "Retrieves a raw debug log by ID. Available in API
    /// version 28.0 and later."
    ///
    /// A typical use runs [`execute_anonymous`](Self::execute_anonymous),
    /// queries `ApexLog` for the newest record's `Id`, then fetches its
    /// body. [`sobject("ApexLog").retrieve(id)`](ToolingSObjectHandler::retrieve)
    /// returns the log's metadata record (operation, start time, length);
    /// this returns the log text itself, which a JSON verb such as
    /// [`Cirrus::get`] cannot read because the body is plain text.
    ///
    /// The request runs inside the request loop, so the retry policy, the
    /// 401 session refresh and `Sforce-Limit-Info` capture apply, and the
    /// body is bounded by
    /// [`CirrusBuilder::max_response_size`](crate::CirrusBuilder::max_response_size).
    /// A body that is not valid UTF-8 is a
    /// [`CirrusError::InvalidResponse`] that names the byte offset of the
    /// first invalid byte and quotes none of the log, since a debug log
    /// can carry record data.
    ///
    /// [Tooling REST Resources]: https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/intro_rest_resources.htm
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// # let sf = Cirrus::builder().auth(auth).build()?;
    /// sf.tooling().execute_anonymous("System.debug('hello');").await?;
    /// let newest = sf
    ///     .tooling()
    ///     .query("SELECT Id FROM ApexLog ORDER BY StartTime DESC LIMIT 1")
    ///     .await?;
    /// if let Some(id) = newest.records.first().and_then(|log| log["Id"].as_str()) {
    ///     let log = sf.tooling().apex_log_body(id).await?;
    ///     println!("{log}");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn apex_log_body(&self, id: &str) -> CirrusResult<String> {
        // The Tooling REST Resources page prints a trailing slash on every
        // resource (`/sobjects/`, `/sobjects/{name}/describe/`,
        // `/sobjects/{name}/{id}/`) and this crate sends none for any of
        // them, so the log body follows suit.
        let url = self
            .client
            .versioned_url(&["tooling", "sobjects", "ApexLog", id, "Body"])?;
        let (_headers, bytes) = self
            .client
            .fetch_raw(reqwest::Method::GET, &url, "*/*", None)
            .await?;
        String::from_utf8(Vec::from(bytes)).map_err(|err| {
            CirrusError::InvalidResponse(format!(
                "ApexLog Body is not valid UTF-8 (valid up to byte {})",
                err.utf8_error().valid_up_to()
            ))
        })
    }

    /// Recompiles every Apex class and trigger marked invalid and returns
    /// the ones that still fail to compile.
    ///
    /// Calls `POST /services/data/{api_version}/tooling/apexCompileResults`
    /// with the empty JSON object the resource requires. Available in API
    /// 68.0 and later and needs the Author Apex permission; an earlier API
    /// version or a missing permission surfaces as
    /// [`CirrusError::Api`].
    ///
    /// The call is synchronous. [`ApexCompileResults::results`] lists only
    /// failures, with warnings reported alongside a failure's errors and
    /// never on their own. A class or trigger that now compiles has its
    /// `IsValid` field set back to `true`, which Salesforce saves on a
    /// best-effort basis: the result can report success while `IsValid`
    /// stays `false`.
    ///
    /// Because the call changes the org, the retry policy never sends it
    /// again after a 5xx or a lost response; the failure surfaces to the
    /// caller.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, ApexCompileStatus, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// # let sf = Cirrus::builder().auth(auth).build()?;
    /// let outcome = sf.tooling().apex_compile_results().await?;
    /// if outcome.status != ApexCompileStatus::Ok {
    ///     for class in &outcome.results {
    ///         for problem in &class.problems {
    ///             println!("{}:{}: {}", class.name, problem.line, problem.message);
    ///         }
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn apex_compile_results(&self) -> CirrusResult<ApexCompileResults> {
        // The page requires exactly `{}` and answers any field with an
        // error.
        self.client
            .post("tooling/apexCompileResults", &serde_json::json!({}))
            .await
    }

    /// Describes Apex types: their members, signatures, annotations and
    /// documentation.
    ///
    /// Calls
    /// `GET /services/data/{api_version}/tooling/symbols?category=..[&namespace=..][&name=..]`.
    /// Available in API 68.0 and later and needs the Author Apex and View
    /// Setup permissions; an earlier API version or a missing permission
    /// surfaces as [`CirrusError::Api`].
    ///
    /// The resource is a **beta** service, so its response shape can
    /// change between releases. [`ApexSymbols`] reads a `null` list as
    /// empty and ignores fields it does not model; if a change breaks it,
    /// [`symbols_as`](Self::symbols_as) reads the response into a type of
    /// the caller's choosing.
    ///
    /// Salesforce runs one request per org at a time: a second request
    /// made while one is in progress fails. Do not fan these calls out
    /// in parallel. For a type in an installed package, only its `global`
    /// members are returned.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use cirrus::{Cirrus, ApexSymbolCategory, ApexSymbolsRequest, auth::StaticTokenAuth};
    /// # use std::sync::Arc;
    /// # async fn example() -> Result<(), cirrus::CirrusError> {
    /// # let auth = Arc::new(StaticTokenAuth::new("tok", "https://x.my.salesforce.com"));
    /// # let sf = Cirrus::builder().auth(auth).build()?;
    /// let request = ApexSymbolsRequest::new(ApexSymbolCategory::Builtin)
    ///     .namespace("System")
    ///     .name("ApexPages");
    /// let symbols = sf.tooling().symbols(&request).await?;
    /// for stub in &symbols.type_stubs {
    ///     for method in &stub.methods {
    ///         println!("{}.{}", stub.name, method.name);
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn symbols(&self, request: &ApexSymbolsRequest) -> CirrusResult<ApexSymbols> {
        self.symbols_as(request).await
    }

    /// Variant of [`symbols`](Self::symbols) that deserializes the response
    /// as `R`, such as [`serde_json::Value`].
    pub async fn symbols_as<R: DeserializeOwned>(
        &self,
        request: &ApexSymbolsRequest,
    ) -> CirrusResult<R> {
        let mut query = vec![("category", request.category.as_str())];
        // An empty namespace is sent as `namespace=`, which the resource
        // reads as "the org's own namespace only".
        if let Some(namespace) = &request.namespace {
            query.push(("namespace", namespace.as_str()));
        }
        if let Some(name) = &request.name {
            query.push(("name", name.as_str()));
        }
        self.client.get_with_query("tooling/symbols", &query).await
    }
}

/// Handler scoped to a single Tooling-API sObject. Returned by
/// [`ToolingHandler::sobject`].
///
/// Mirrors the per-object methods of [`crate::handlers::sobjects::SObjectHandler`]
/// but rooted under `tooling/sobjects/` instead of `sobjects/`.
#[derive(Debug, Clone, Copy)]
pub struct ToolingSObjectHandler<'a> {
    client: &'a Cirrus,
    name: &'a str,
}

impl<'a> ToolingSObjectHandler<'a> {
    /// API name of the targeted Tooling-API sObject.
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// Describes the Tooling object's metadata (fields, relationships,
    /// etc.). Returns the raw JSON.
    ///
    /// Calls
    /// `GET /services/data/{api_version}/tooling/sobjects/{name}/describe`.
    pub async fn describe(&self) -> CirrusResult<Value> {
        self.describe_as().await
    }

    /// Typed variant of [`describe`](Self::describe).
    pub async fn describe_as<R: DeserializeOwned>(&self) -> CirrusResult<R> {
        // Percent-encode each segment so a reserved character in the object
        // name can't alter the path — mirrors the regular SObjectHandler.
        let url = self
            .client
            .versioned_url(&["tooling", "sobjects", self.name, "describe"])?;
        self.client
            .send_at(reqwest::Method::GET, &url, None::<&()>, None::<&()>)
            .await
    }

    /// Retrieves a Tooling-API record by ID, returning every field.
    ///
    /// Calls
    /// `GET /services/data/{api_version}/tooling/sobjects/{name}/{id}`.
    pub async fn retrieve(&self, id: &str) -> CirrusResult<Value> {
        self.retrieve_as(id).await
    }

    /// Typed variant of [`retrieve`](Self::retrieve).
    pub async fn retrieve_as<R: DeserializeOwned>(&self, id: &str) -> CirrusResult<R> {
        let url = self
            .client
            .versioned_url(&["tooling", "sobjects", self.name, id])?;
        self.client
            .send_at(reqwest::Method::GET, &url, None::<&()>, None::<&()>)
            .await
    }

    /// Retrieves selected fields of a Tooling-API record by ID.
    ///
    /// Calls
    /// `GET /tooling/sobjects/{name}/{id}?fields=Field1,Field2,...`.
    /// `fields` accepts `&[&str]`, `&[String]` or a `&Vec<String>`.
    pub async fn retrieve_with_fields(
        &self,
        id: &str,
        fields: &[impl AsRef<str>],
    ) -> CirrusResult<Value> {
        self.retrieve_with_fields_as(id, fields).await
    }

    /// Typed variant of
    /// [`retrieve_with_fields`](Self::retrieve_with_fields); `fields`
    /// accepts the same list types.
    pub async fn retrieve_with_fields_as<R: DeserializeOwned>(
        &self,
        id: &str,
        fields: &[impl AsRef<str>],
    ) -> CirrusResult<R> {
        let url = self
            .client
            .versioned_url(&["tooling", "sobjects", self.name, id])?;
        let joined = fields
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<&str>>()
            .join(",");
        let query = [("fields", joined.as_str())];
        self.client
            .send_at(reqwest::Method::GET, &url, Some(&query), None::<&()>)
            .await
    }

    /// Creates a new Tooling-API record.
    ///
    /// Calls
    /// `POST /services/data/{api_version}/tooling/sobjects/{name}/`.
    /// Returns the standard [`SObjectCreateResult`].
    pub async fn create<B>(&self, body: &B) -> CirrusResult<SObjectCreateResult>
    where
        B: Serialize + ?Sized,
    {
        let url = self
            .client
            .versioned_url(&["tooling", "sobjects", self.name])?;
        self.client
            .send_at(reqwest::Method::POST, &url, None::<&()>, Some(body))
            .await
    }

    /// Updates a Tooling-API record by ID.
    ///
    /// Calls
    /// `PATCH /services/data/{api_version}/tooling/sobjects/{name}/{id}`.
    /// Salesforce returns 204 No Content on success.
    pub async fn update<B>(&self, id: &str, body: &B) -> CirrusResult<()>
    where
        B: Serialize + ?Sized,
    {
        let url = self
            .client
            .versioned_url(&["tooling", "sobjects", self.name, id])?;
        self.client
            .send_at(reqwest::Method::PATCH, &url, None::<&()>, Some(body))
            .await
    }

    /// Deletes a Tooling-API record by ID.
    ///
    /// Calls
    /// `DELETE /services/data/{api_version}/tooling/sobjects/{name}/{id}`.
    /// Salesforce returns 204 No Content on success.
    ///
    /// A DELETE is replayed after a transient failure (a 5xx from an
    /// intermediary, a lost response), so when the first attempt had
    /// already committed the replay finds the record gone and this
    /// returns a 404 [`crate::CirrusError::Api`] for a delete that
    /// succeeded. Treat that 404 as "already deleted" in cleanup code,
    /// or disable replays with [`crate::RetryPolicy`].
    pub async fn delete(&self, id: &str) -> CirrusResult<()> {
        let url = self
            .client
            .versioned_url(&["tooling", "sobjects", self.name, id])?;
        self.client
            .send_at(reqwest::Method::DELETE, &url, None::<&()>, None::<&()>)
            .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::auth::StaticTokenAuth;
    use serde_json::json;
    use std::sync::Arc;
    use wiremock::matchers::{
        body_json, header, method, path, path_regex, query_param, query_param_is_missing,
    };
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn fixture(uri: String) -> Cirrus {
        let auth = Arc::new(StaticTokenAuth::new("tok", uri));
        Cirrus::builder().auth(auth).build().unwrap()
    }

    #[tokio::test]
    async fn composite_posts_to_the_tooling_composite_resource() {
        // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/tooling_responses_composite_composite.htm
        // "Composite Subrequest Result" JSON example, verbatim, as the
        // only entry of the documented `compositeResponse` envelope.
        let server = MockServer::start().await;
        let request = json!({
            "allOrNone": true,
            "compositeRequest": [{
                "method": "POST",
                "url": "/services/data/v68.0/tooling/sobjects/apexclassmember/",
                "referenceId": "apexclassmember_reference_id",
                "body": {
                    "MetadataContainerId": "1dcxx",
                    "ContentEntityId": "01pxx",
                    "Body": "public class Foo {}"
                }
            }]
        });

        Mock::given(method("POST"))
            .and(path("/services/data/v68.0/tooling/composite"))
            .and(body_json(request.clone()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "compositeResponse": [{
                    "body": {"id": "001R00000033I6AIAU", "success": true, "errors": []},
                    "httpHeaders": {
                        "Location": "/services/data/v40.0/tooling/sobjects/apexclassmember/001R00000033I6AIAU"
                    },
                    "httpStatusCode": 201,
                    "referenceId": "apexclassmember_reference_id"
                }]
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let resp = sf.tooling().composite(&request).await.unwrap();
        assert_eq!(resp.composite_response.len(), 1);
        let created = &resp.composite_response[0];
        assert_eq!(created.http_status_code, 201);
        assert!(created.is_success());
        assert_eq!(created.reference_id, "apexclassmember_reference_id");
        assert_eq!(created.body["id"], "001R00000033I6AIAU");
    }

    #[tokio::test]
    async fn describe_global_targets_tooling_sobjects_root() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/sobjects"))
            .and(header("authorization", "Bearer tok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "encoding": "UTF-8",
                "maxBatchSize": 200,
                "sobjects": [{
                    "activateable": false, "custom": false, "customSetting": false,
                    "createable": true, "deletable": true, "deprecatedAndHidden": false,
                    "feedEnabled": false, "keyPrefix": "01p",
                    "label": "Apex Class", "labelPlural": "Apex Classes",
                    "layoutable": false, "mergeable": false, "mruEnabled": false,
                    "name": "ApexClass", "queryable": true, "replicateable": false,
                    "retrieveable": true, "searchable": false, "triggerable": false,
                    "undeletable": false, "updateable": true,
                    "urls": {
                        "sobject": "/services/data/v68.0/tooling/sobjects/ApexClass",
                        "describe": "/services/data/v68.0/tooling/sobjects/ApexClass/describe",
                        "rowTemplate": "/services/data/v68.0/tooling/sobjects/ApexClass/{ID}"
                    }
                }]
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let dg = sf.tooling().describe_global().await.unwrap();
        assert_eq!(dg.sobjects.len(), 1);
        assert_eq!(dg.sobjects[0].name, "ApexClass");
    }

    #[tokio::test]
    async fn sobject_describe_targets_tooling_path() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(
                "/services/data/v68.0/tooling/sobjects/ApexClass/describe",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "ApexClass",
                "label": "Apex Class",
                "fields": []
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let v = sf.tooling().sobject("ApexClass").describe().await.unwrap();
        assert_eq!(v["name"], "ApexClass");
    }

    #[tokio::test]
    async fn sobject_retrieve_returns_record() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(
                "/services/data/v68.0/tooling/sobjects/ApexClass/01p000000000001",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Id": "01p000000000001",
                "Name": "MyClass",
                "Body": "public class MyClass {}"
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let v = sf
            .tooling()
            .sobject("ApexClass")
            .retrieve("01p000000000001")
            .await
            .unwrap();
        assert_eq!(v["Name"], "MyClass");
    }

    #[tokio::test]
    async fn sobject_retrieve_with_fields_passes_csv_query_param() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(
                "/services/data/v68.0/tooling/sobjects/ApexClass/01p000000000001",
            ))
            .and(query_param("fields", "Id,Name,Body"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Id": "01p000000000001",
                "Name": "MyClass",
                "Body": "public class MyClass {}"
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let v = sf
            .tooling()
            .sobject("ApexClass")
            .retrieve_with_fields("01p000000000001", &["Id", "Name", "Body"])
            .await
            .unwrap();
        assert_eq!(v["Name"], "MyClass");
    }

    #[tokio::test]
    async fn sobject_retrieve_with_fields_accepts_owned_field_lists() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(
                "/services/data/v68.0/tooling/sobjects/ApexClass/01p000000000001",
            ))
            .and(query_param("fields", "Id,Name,Body"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Id": "01p000000000001",
                "Name": "MyClass",
                "Body": "public class MyClass {}"
            })))
            .expect(2)
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let class = sf.tooling().sobject("ApexClass");
        let fields: Vec<String> = vec!["Id".into(), "Name".into(), "Body".into()];
        class
            .retrieve_with_fields("01p000000000001", &["Id", "Name", "Body"])
            .await
            .unwrap();
        let v = class
            .retrieve_with_fields_as::<serde_json::Value>("01p000000000001", &fields)
            .await
            .unwrap();
        assert_eq!(v["Name"], "MyClass");

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests[1].url, requests[0].url);
    }

    #[tokio::test]
    async fn sobject_create_posts_and_returns_create_result() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/services/data/v68.0/tooling/sobjects/ApexClass"))
            .and(body_json(json!({
                "Name": "Hello",
                "Body": "public class Hello {}"
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "01p000000000002",
                "success": true,
                "errors": []
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let res = sf
            .tooling()
            .sobject("ApexClass")
            .create(&json!({
                "Name": "Hello",
                "Body": "public class Hello {}"
            }))
            .await
            .unwrap();
        assert!(res.success);
        assert_eq!(res.id, "01p000000000002");
    }

    #[tokio::test]
    async fn sobject_update_patches_and_returns_unit() {
        let server = MockServer::start().await;

        Mock::given(method("PATCH"))
            .and(path(
                "/services/data/v68.0/tooling/sobjects/ApexClass/01p000000000001",
            ))
            .and(body_json(
                json!({"Body": "public class MyClass { /* v2 */ }"}),
            ))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        sf.tooling()
            .sobject("ApexClass")
            .update(
                "01p000000000001",
                &json!({"Body": "public class MyClass { /* v2 */ }"}),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sobject_delete_returns_unit_on_204() {
        let server = MockServer::start().await;

        Mock::given(method("DELETE"))
            .and(path(
                "/services/data/v68.0/tooling/sobjects/ApexClass/01p000000000001",
            ))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        sf.tooling()
            .sobject("ApexClass")
            .delete("01p000000000001")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sobject_retrieve_percent_encodes_record_id() {
        // A record ID carrying characters reserved in a URL path segment
        // ('/', '=', space) must be percent-encoded so it can't alter the
        // path structure — same contract as the regular SObjectHandler.
        let server = MockServer::start().await;

        // wiremock matches on `Url::path()`, which is percent-encoded, so
        // the exact path pins the encoding and the `[^/]+` anchor fails if
        // the id is ever split into two segments.
        Mock::given(method("GET"))
            .and(path(
                "/services/data/v68.0/tooling/sobjects/ApexClass/a%2Fb=c%20d",
            ))
            .and(path_regex(
                r"^/services/data/v68\.0/tooling/sobjects/ApexClass/[^/]+$",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Id": "ok"})))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let v = sf
            .tooling()
            .sobject("ApexClass")
            .retrieve("a/b=c d")
            .await
            .unwrap();
        assert_eq!(v["Id"], "ok");
    }

    #[tokio::test]
    async fn query_targets_tooling_query_endpoint() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/query"))
            .and(query_param("q", "SELECT Id, Name FROM ApexClass"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "totalSize": 1,
                "done": true,
                "records": [
                    {"attributes": {"type": "ApexClass"}, "Id": "01p000000000001", "Name": "MyClass"}
                ]
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let qr = sf
            .tooling()
            .query("SELECT Id, Name FROM ApexClass")
            .await
            .unwrap();
        assert_eq!(qr.total_size, 1);
        assert_eq!(qr.records[0]["Name"], "MyClass");
    }

    #[tokio::test]
    async fn query_typed_records_into_caller_struct() {
        #[derive(serde::Deserialize)]
        struct Cls {
            #[serde(rename = "Name")]
            name: String,
        }

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "totalSize": 1,
                "done": true,
                "records": [
                    {"attributes": {"type": "ApexClass"}, "Name": "MyClass"}
                ]
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let qr = sf
            .tooling()
            .query_as::<Cls>("SELECT Name FROM ApexClass LIMIT 1")
            .await
            .unwrap();
        assert_eq!(qr.records[0].name, "MyClass");
    }

    #[tokio::test]
    async fn search_targets_tooling_search_endpoint() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/search"))
            .and(query_param(
                "q",
                "FIND {MyClass} IN ALL FIELDS RETURNING ApexClass(Id, Name)",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "searchRecords": [
                    {"attributes": {"type": "ApexClass"}, "Id": "01p000000000001", "Name": "MyClass"}
                ]
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let sr = sf
            .tooling()
            .search("FIND {MyClass} IN ALL FIELDS RETURNING ApexClass(Id, Name)")
            .await
            .unwrap();
        assert_eq!(sr.search_records.len(), 1);
        assert_eq!(sr.search_records[0]["Name"], "MyClass");
    }

    #[tokio::test]
    async fn search_typed_records_into_caller_struct() {
        #[derive(serde::Deserialize)]
        struct ClsHit {
            #[serde(rename = "Id")]
            id: String,
        }

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "searchRecords": [
                    {"attributes": {"type": "ApexClass"}, "Id": "01p000000000001"}
                ]
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let sr = sf
            .tooling()
            .search_as::<ClsHit>("FIND {anything} RETURNING ApexClass(Id)")
            .await
            .unwrap();
        assert_eq!(sr.search_records[0].id, "01p000000000001");
    }

    #[tokio::test]
    async fn execute_anonymous_success_path() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/executeAnonymous"))
            .and(query_param("anonymousBody", "System.debug('hello world');"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "compiled": true,
                "compileProblem": null,
                "success": true,
                "line": -1,
                "column": -1,
                "exceptionMessage": null,
                "exceptionStackTrace": null
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let res = sf
            .tooling()
            .execute_anonymous("System.debug('hello world');")
            .await
            .unwrap();
        assert!(res.compiled);
        assert!(res.success);
        assert_eq!(res.line, -1);
        assert_eq!(res.column, -1);
        assert!(res.compile_problem.is_none());
        assert!(res.exception_message.is_none());
    }

    #[tokio::test]
    async fn execute_anonymous_is_not_replayed_after_a_transient_5xx() {
        // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/intro_rest_resources.htm
        // "/executeAnonymous/?anonymousBody= <url encoded body> —
        // Supported methods: GET — Executes Apex code anonymously."
        // The script may already have committed its DML when the 503
        // arrives, so the default policy's GET retry must not apply.
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/executeAnonymous"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let err = sf
            .tooling()
            .execute_anonymous("insert new Account(Name='Acme');")
            .await
            .unwrap_err();
        assert!(matches!(err, crate::CirrusError::Api { status: 503, .. }));
    }

    #[tokio::test]
    async fn execute_anonymous_compile_error_populates_compile_problem() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/executeAnonymous"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "compiled": false,
                "compileProblem": "Variable does not exist: foo",
                "success": false,
                "line": 1,
                "column": 5,
                "exceptionMessage": null,
                "exceptionStackTrace": null
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let res = sf.tooling().execute_anonymous("foo.bar();").await.unwrap();
        assert!(!res.compiled);
        assert!(!res.success);
        assert_eq!(
            res.compile_problem.as_deref(),
            Some("Variable does not exist: foo"),
        );
        assert_eq!(res.line, 1);
        assert_eq!(res.column, 5);
    }

    #[tokio::test]
    async fn execute_anonymous_runtime_error_populates_exception_fields() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/executeAnonymous"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "compiled": true,
                "compileProblem": null,
                "success": false,
                "line": 2,
                "column": 1,
                "exceptionMessage": "System.NullPointerException: Attempt to de-reference a null object",
                "exceptionStackTrace": "AnonymousBlock: line 2, column 1"
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let res = sf
            .tooling()
            .execute_anonymous("Account a; a.Name = 'x';")
            .await
            .unwrap();
        assert!(res.compiled);
        assert!(!res.success);
        assert!(
            res.exception_message
                .as_deref()
                .unwrap_or_default()
                .contains("NullPointerException")
        );
        assert!(res.exception_stack_trace.is_some());
    }

    #[tokio::test]
    async fn errors_use_standard_salesforce_error_array() {
        // Confirm the Tooling API uses the *standard* errorCode/message
        // shape — not the diverged `statusCode` shape used by the
        // composite family.
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/query"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!([{
                "message": "unexpected token: SELECTT",
                "errorCode": "MALFORMED_QUERY"
            }])))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let err = sf
            .tooling()
            .query("SELECTT Id FROM ApexClass")
            .await
            .unwrap_err();
        match err {
            crate::CirrusError::Api { status, errors, .. } => {
                assert_eq!(status, 400);
                assert_eq!(errors[0].error_code, "MALFORMED_QUERY");
            }
            other => panic!("expected Api error, got {other:?}"),
        }
    }

    /// The Tooling query sends `q` through the same encoder as the data
    /// query: a `+`, `&`, `%` or `#` in the statement is percent-encoded
    /// rather than read as query-string syntax.
    #[tokio::test]
    async fn tooling_query_percent_encodes_reserved_characters_in_q() {
        const SOQL: &str = "SELECT Id FROM ApexClass WHERE Name = 'A&B' AND Body LIKE '%+1#%'";
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/query"))
            .and(query_param("q", SOQL))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "totalSize": 0,
                "done": true,
                "records": []
            })))
            .expect(1)
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        sf.tooling().query(SOQL).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        let raw = requests[0].url.query().unwrap();
        assert!(raw.contains("A%26B"), "`&` must be encoded: {raw}");
        assert!(
            raw.contains("%25%2B1%23%25"),
            "`%`, `+` and `#` must be encoded: {raw}"
        );
    }

    #[tokio::test]
    async fn apex_log_body_returns_the_log_text() {
        // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/intro_rest_resources.htm
        // "/sobjects/ApexLog/id/Body/ — Supported methods: GET. Retrieves
        // a raw debug log by ID."
        //
        // Wire-shape provenance: no page publishes an example body or
        // response headers for this resource, so the `text/plain` content
        // type and the two log lines are illustrative. The page prints a
        // trailing slash on every resource, this one included; the
        // exact-path matcher pins the crate's slash-less form.
        const LOG: &str = "68.0 APEX_CODE,DEBUG\n10:15:02.1 (1234)|USER_DEBUG|[1]|DEBUG|hello\n";
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/services/data/v68.0/tooling/sobjects/ApexLog/07L5f00000ABCDEFGH/Body",
            ))
            .and(header("accept", "*/*"))
            .and(header("authorization", "Bearer tok"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain")
                    .set_body_string(LOG),
            )
            .expect(1)
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let log = sf
            .tooling()
            .apex_log_body("07L5f00000ABCDEFGH")
            .await
            .unwrap();
        assert_eq!(log, LOG);
    }

    #[tokio::test]
    async fn apex_log_body_reports_invalid_utf8_without_echoing_the_log() {
        // Wire-shape provenance: the page publishes no body for this
        // resource; the bytes are a deliberately malformed log. A debug
        // log can carry record data, so the error names the resource and
        // the offset of the first bad byte and quotes none of the body,
        // not even the valid prefix.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/services/data/v68.0/tooling/sobjects/ApexLog/07L5f00000ABCDEFGH/Body",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain")
                    .set_body_bytes(&b"SECRET\xff\xfe"[..]),
            )
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let err = sf
            .tooling()
            .apex_log_body("07L5f00000ABCDEFGH")
            .await
            .unwrap_err();
        match err {
            crate::CirrusError::InvalidResponse(message) => {
                assert!(message.contains("ApexLog"), "{message}");
                assert!(message.contains("byte 6"), "{message}");
                assert!(!message.contains("SECRET"), "{message}");
                assert!(!message.contains("255"), "{message}");
            }
            other => panic!("expected InvalidResponse, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn apex_log_body_surfaces_the_error_array_on_404() {
        // SOURCE: https://developer.salesforce.com/docs/platform/api-rest/guide/errorcodes.html
        // The "Resource doesn't exist" body, `[{"message": "The requested
        // resource does not exist", "errorCode": "NOT_FOUND"}]`, under a
        // 404, which the status table describes as "The requested resource
        // couldn't be found." The endpoint's own page prints no error body.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/services/data/v68.0/tooling/sobjects/ApexLog/07L5f00000ABCDEFGH/Body",
            ))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!([{
                "message": "The requested resource does not exist",
                "errorCode": "NOT_FOUND"
            }])))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let err = sf
            .tooling()
            .apex_log_body("07L5f00000ABCDEFGH")
            .await
            .unwrap_err();
        match err {
            crate::CirrusError::Api { status, errors, .. } => {
                assert_eq!(status, 404);
                assert_eq!(errors[0].error_code, "NOT_FOUND");
            }
            other => panic!("expected Api error, got {other:?}"),
        }
    }

    // SOURCE: https://developer.salesforce.com/docs/platform/api-tooling/guide/intro-rest-resources-recompile-invalid-apex.html
    // "Example Response Body on Partial Failure", verbatim.
    fn compile_partial_failure_example() -> Value {
        json!({
          "status": "PARTIAL_FAILURE",
          "results": [
            {
              "name": "MyInvalidClass",
              "namespace": "MyNamespace",
              "success": false,
              "problems": [
                {
                  "line": 14,
                  "column": 9,
                  "message": "Variable does not exist: var1"
                }
              ],
              "warnings": [
                {
                  "line": 0,
                  "column": 0,
                  "message": "Apex API version 18.0 is scheduled for retirement. Update to the latest API version to avoid compile failures."
                }
              ]
            }
          ]
        })
    }

    #[tokio::test]
    async fn apex_compile_results_posts_empty_object() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/data/v68.0/tooling/apexCompileResults"))
            .and(body_json(json!({})))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(compile_partial_failure_example()),
            )
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let outcome = sf.tooling().apex_compile_results().await.unwrap();
        assert_eq!(outcome.status, ApexCompileStatus::PartialFailure);
        assert_eq!(outcome.results.len(), 1);
        let class = &outcome.results[0];
        assert_eq!(class.name, "MyInvalidClass");
        assert_eq!(class.namespace, "MyNamespace");
        assert!(!class.success);
        assert_eq!(class.problems.len(), 1);
        assert_eq!(class.problems[0].line, 14);
        assert_eq!(class.problems[0].column, 9);
        assert_eq!(class.problems[0].message, "Variable does not exist: var1");
        assert_eq!(class.warnings.len(), 1);
        assert_eq!(class.warnings[0].line, 0);
        assert_eq!(class.warnings[0].column, 0);
    }

    #[tokio::test]
    async fn apex_compile_results_ok_has_no_results() {
        // SOURCE: same page, "Example Response Body on Successful Compilation".
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/data/v68.0/tooling/apexCompileResults"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
              "status": "OK",
              "results": []
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let outcome = sf.tooling().apex_compile_results().await.unwrap();
        assert_eq!(outcome.status, ApexCompileStatus::Ok);
        assert!(outcome.results.is_empty());
    }

    #[tokio::test]
    async fn apex_compile_results_unknown_status_falls_back() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/data/v68.0/tooling/apexCompileResults"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
              "status": "SOMETHING_NEW",
              "results": []
            })))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let outcome = sf.tooling().apex_compile_results().await.unwrap();
        assert_eq!(outcome.status, ApexCompileStatus::Unknown);
    }

    #[tokio::test]
    async fn apex_compile_results_is_not_replayed_on_5xx() {
        // The call recompiles and resets IsValid, so a 503 surfaces
        // instead of being sent again.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/data/v68.0/tooling/apexCompileResults"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let err = sf.tooling().apex_compile_results().await.unwrap_err();
        assert!(
            matches!(err, crate::CirrusError::Api { status: 503, .. }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn apex_compile_results_surfaces_error_array() {
        // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/errorcodes.htm
        // The standard `[{message, errorCode}]` error body on a 4xx.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/data/v68.0/tooling/apexCompileResults"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!([{
                "message": "insufficient access rights on cross-reference id",
                "errorCode": "INSUFFICIENT_ACCESS"
            }])))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let err = sf.tooling().apex_compile_results().await.unwrap_err();
        match err {
            crate::CirrusError::Api { status, errors, .. } => {
                assert_eq!(status, 403);
                assert_eq!(errors[0].error_code, "INSUFFICIENT_ACCESS");
            }
            other => panic!("expected Api error, got {other:?}"),
        }
    }

    // SOURCE: https://developer.salesforce.com/docs/platform/api-tooling/guide/intro-rest-resources-apex-symbols.html
    // "Example Response Body (excerpt)", verbatim, for the page's example
    // request `?category=builtin&namespace=System&name=ApexPages`.
    fn symbols_example() -> Value {
        json!({
          "typeStubs": [
            {
              "name": "ApexPages",
              "namespacePrefix": "System",
              "kind": "CLASS",
              "modifiers": ["global"],
              "annotations": [],
              "superClass": null,
              "interfaces": [],
              "typeParameters": null,
              "fields": [],
              "properties": [],
              "methods": [
                {
                  "name": "addMessage",
                  "isConstructor": null,
                  "returnType": {
                    "namespacePrefix": null,
                    "name": "void",
                    "typeParameters": null
                  },
                  "modifiers": ["global", "static"],
                  "annotations": [],
                  "parameters": [
                    {
                      "name": "message",
                      "type": {
                        "namespacePrefix": "ApexPages",
                        "name": "Message",
                        "typeParameters": null
                      },
                      "annotations": [],
                      "documentation": ""
                    }
                  ],
                  "documentation": "Add a message to the current page context.",
                  "definingType": null,
                  "minVersion": null,
                  "maxVersion": null,
                  "minApiVersion": null,
                  "maxApiVersion": null
                }
              ],
              "innerTypes": [],
              "triggerOperations": null,
              "documentation": "Use ApexPages to add and check for messages associated...",
              "triggerObjectType": null,
              "compileError": null,
              "minVersion": null,
              "maxVersion": null,
              "minApiVersion": null,
              "maxApiVersion": null
            }
          ]
        })
    }

    async fn mount_symbols(server: &MockServer, mock: wiremock::MockBuilder, body: Value) {
        mock.and(path("/services/data/v68.0/tooling/symbols"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn symbols_matches_documented_example() {
        let server = MockServer::start().await;
        mount_symbols(
            &server,
            Mock::given(method("GET"))
                .and(query_param("category", "builtin"))
                .and(query_param("namespace", "System"))
                .and(query_param("name", "ApexPages")),
            symbols_example(),
        )
        .await;

        let sf = fixture(server.uri());
        let request = ApexSymbolsRequest::new(ApexSymbolCategory::Builtin)
            .namespace("System")
            .name("ApexPages");
        let symbols = sf.tooling().symbols(&request).await.unwrap();
        assert_eq!(symbols.type_stubs.len(), 1);
        let stub = &symbols.type_stubs[0];
        assert_eq!(stub.name, "ApexPages");
        assert_eq!(stub.namespace_prefix.as_deref(), Some("System"));
        assert_eq!(stub.kind, Some(ApexTypeKind::Class));
        assert_eq!(stub.modifiers, ["global"]);
        assert!(stub.super_class.is_none());
        assert!(stub.type_parameters.is_empty());
        assert!(stub.trigger_operations.is_empty());
        assert!(stub.compile_error.is_none());
        assert_eq!(stub.methods.len(), 1);
        let method = &stub.methods[0];
        assert_eq!(method.name, "addMessage");
        assert!(!method.is_constructor);
        assert_eq!(method.return_type.as_ref().unwrap().name, "void");
        assert_eq!(method.modifiers, ["global", "static"]);
        assert_eq!(method.parameters.len(), 1);
        let parameter = &method.parameters[0];
        assert_eq!(parameter.name, "message");
        let parameter_type = parameter.type_ref.as_ref().unwrap();
        assert_eq!(
            parameter_type.namespace_prefix.as_deref(),
            Some("ApexPages")
        );
        assert_eq!(parameter_type.name, "Message");
        assert!(parameter_type.type_parameters.is_empty());
    }

    #[tokio::test]
    async fn symbols_omits_unset_filters() {
        let server = MockServer::start().await;
        mount_symbols(
            &server,
            Mock::given(method("GET"))
                .and(query_param("category", "sobject"))
                .and(query_param_is_missing("namespace"))
                .and(query_param_is_missing("name")),
            json!({"typeStubs": []}),
        )
        .await;

        let sf = fixture(server.uri());
        let request = ApexSymbolsRequest::new(ApexSymbolCategory::SObject);
        let symbols = sf.tooling().symbols(&request).await.unwrap();
        assert!(symbols.type_stubs.is_empty());
    }

    #[tokio::test]
    async fn symbols_sends_empty_namespace_for_local_only() {
        // An empty `namespace=` restricts the result to the org's own
        // namespace; leaving the parameter out returns every namespace.
        let server = MockServer::start().await;
        mount_symbols(
            &server,
            Mock::given(method("GET"))
                .and(query_param("category", "database"))
                .and(query_param("namespace", ""))
                .and(query_param_is_missing("name")),
            json!({"typeStubs": []}),
        )
        .await;

        let sf = fixture(server.uri());
        let request = ApexSymbolsRequest::new(ApexSymbolCategory::Database).namespace("");
        sf.tooling().symbols(&request).await.unwrap();
    }

    #[tokio::test]
    async fn symbols_encodes_filter_values() {
        let server = MockServer::start().await;
        mount_symbols(
            &server,
            Mock::given(method("GET"))
                .and(query_param("category", "sobject"))
                .and(query_param("name", "A&b=c +d__c")),
            json!({"typeStubs": []}),
        )
        .await;

        let sf = fixture(server.uri());
        let request = ApexSymbolsRequest::new(ApexSymbolCategory::SObject).name("A&b=c +d__c");
        sf.tooling().symbols(&request).await.unwrap();
    }

    #[tokio::test]
    async fn symbols_tolerates_compile_error_stub_with_nulls() {
        // Built from the page's note that when `compileError` has a value
        // "other properties of the type stub can be `null` or empty"; the
        // page publishes no example of such a stub.
        let server = MockServer::start().await;
        mount_symbols(
            &server,
            Mock::given(method("GET")),
            json!({"typeStubs": [{
                "name": "Broken",
                "namespacePrefix": "",
                "kind": "CLASS",
                "modifiers": null,
                "annotations": null,
                "interfaces": null,
                "fields": null,
                "properties": null,
                "methods": null,
                "innerTypes": null,
                "compileError": "Unexpected token"
            }]}),
        )
        .await;

        let sf = fixture(server.uri());
        let request = ApexSymbolsRequest::new(ApexSymbolCategory::Database);
        let symbols = sf.tooling().symbols(&request).await.unwrap();
        let stub = &symbols.type_stubs[0];
        assert_eq!(stub.compile_error.as_deref(), Some("Unexpected token"));
        assert_eq!(stub.namespace_prefix.as_deref(), Some(""));
        assert!(stub.modifiers.is_empty());
        assert!(stub.annotations.is_empty());
        assert!(stub.interfaces.is_empty());
        assert!(stub.fields.is_empty());
        assert!(stub.properties.is_empty());
        assert!(stub.methods.is_empty());
        assert!(stub.inner_types.is_empty());
        assert!(stub.documentation.is_none());
    }

    #[tokio::test]
    async fn symbols_unknown_kind_falls_back() {
        let server = MockServer::start().await;
        mount_symbols(
            &server,
            Mock::given(method("GET")),
            json!({"typeStubs": [{"name": "Thing", "kind": "RECORD"}]}),
        )
        .await;

        let sf = fixture(server.uri());
        let request = ApexSymbolsRequest::new(ApexSymbolCategory::Database);
        let symbols = sf.tooling().symbols(&request).await.unwrap();
        assert_eq!(symbols.type_stubs[0].kind, Some(ApexTypeKind::Unknown));
    }

    #[tokio::test]
    async fn symbols_reads_trigger_and_inner_types() {
        // Field names and value shapes from the page's Type Stubs,
        // Properties and Type Reference tables; the page's only example
        // is a class, so this fixture is assembled from those tables.
        let server = MockServer::start().await;
        mount_symbols(
            &server,
            Mock::given(method("GET")),
            json!({"typeStubs": [
                {
                    "name": "AccountTrigger",
                    "namespacePrefix": null,
                    "kind": "TRIGGER",
                    "triggerOperations": ["BEFORE INSERT", "AFTER UPDATE"],
                    "triggerObjectType": {
                        "namespacePrefix": null,
                        "name": "Account",
                        "typeParameters": null
                    }
                },
                {
                    "name": "Outer",
                    "namespacePrefix": "",
                    "kind": "CLASS",
                    "properties": [{
                        "name": "count",
                        "type": {"namespacePrefix": "System", "name": "Integer", "typeParameters": null},
                        "modifiers": ["public"],
                        "annotations": [{
                            "name": "AuraEnabled",
                            "parameters": [{
                                "name": "cacheable",
                                "type": {"namespacePrefix": "System", "name": "Boolean", "typeParameters": null},
                                "value": "true"
                            }],
                            "documentation": null
                        }],
                        "getter": {"modifiers": ["public"], "documentation": ""},
                        "minApiVersion": 45.0
                    }],
                    "fields": [{
                        "name": "names",
                        "type": {
                            "namespacePrefix": "System",
                            "name": "List",
                            "typeParameters": [{"namespacePrefix": "System", "name": "String", "typeParameters": null}]
                        },
                        "modifiers": ["private"]
                    }],
                    "innerTypes": [{"name": "Inner", "kind": "ENUM"}]
                }
            ]}),
        )
        .await;

        let sf = fixture(server.uri());
        let request = ApexSymbolsRequest::new(ApexSymbolCategory::Database);
        let symbols = sf.tooling().symbols(&request).await.unwrap();

        let trigger = &symbols.type_stubs[0];
        assert_eq!(trigger.kind, Some(ApexTypeKind::Trigger));
        assert_eq!(
            trigger.trigger_operations,
            ["BEFORE INSERT", "AFTER UPDATE"]
        );
        assert_eq!(
            trigger.trigger_object_type.as_ref().unwrap().name,
            "Account"
        );

        let outer = &symbols.type_stubs[1];
        let property = &outer.properties[0];
        assert_eq!(property.type_ref.as_ref().unwrap().name, "Integer");
        assert_eq!(property.getter.as_ref().unwrap().modifiers, ["public"]);
        assert!(property.setter.is_none());
        assert_eq!(property.min_api_version, Some(45.0));
        let annotation = &property.annotations[0];
        assert_eq!(annotation.name, "AuraEnabled");
        assert_eq!(annotation.parameters[0].value.as_deref(), Some("true"));
        let list = outer.fields[0].type_ref.as_ref().unwrap();
        assert_eq!(list.type_parameters[0].name, "String");
        assert_eq!(outer.inner_types[0].name, "Inner");
        assert_eq!(outer.inner_types[0].kind, Some(ApexTypeKind::Enum));
    }

    #[tokio::test]
    async fn symbols_as_returns_caller_type() {
        let server = MockServer::start().await;
        mount_symbols(&server, Mock::given(method("GET")), symbols_example()).await;

        let sf = fixture(server.uri());
        let request = ApexSymbolsRequest::new(ApexSymbolCategory::Builtin);
        let v: Value = sf.tooling().symbols_as(&request).await.unwrap();
        assert_eq!(v["typeStubs"][0]["name"], "ApexPages");
    }

    #[tokio::test]
    async fn symbols_surfaces_error_array() {
        // SOURCE: https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/errorcodes.htm
        // The page says a missing or unsupported `category` fails the
        // request; the standard error array is assumed for that failure.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/data/v68.0/tooling/symbols"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!([{
                "message": "Invalid category",
                "errorCode": "INVALID_INPUT"
            }])))
            .mount(&server)
            .await;

        let sf = fixture(server.uri());
        let request = ApexSymbolsRequest::new(ApexSymbolCategory::Dynamic);
        let err = sf.tooling().symbols(&request).await.unwrap_err();
        assert!(
            matches!(err, crate::CirrusError::Api { status: 400, .. }),
            "{err:?}"
        );
    }

    #[test]
    fn symbols_round_trips_through_serialize() {
        let parsed: ApexSymbols = serde_json::from_value(symbols_example()).unwrap();
        let again: ApexSymbols =
            serde_json::from_value(serde_json::to_value(&parsed).unwrap()).unwrap();
        assert_eq!(again.type_stubs[0].name, "ApexPages");
        assert_eq!(again.type_stubs[0].methods.len(), 1);
        assert_eq!(
            again.type_stubs[0].methods[0].parameters[0]
                .type_ref
                .as_ref()
                .unwrap()
                .name,
            "Message"
        );
    }

    #[test]
    fn apex_symbol_category_as_str_matches_wire() {
        assert_eq!(ApexSymbolCategory::Builtin.as_str(), "builtin");
        assert_eq!(ApexSymbolCategory::Database.as_str(), "database");
        assert_eq!(ApexSymbolCategory::Dynamic.as_str(), "dynamic");
        assert_eq!(ApexSymbolCategory::SObject.as_str(), "sobject");
        assert_eq!(ApexSymbolCategory::SObject.to_string(), "sobject");
    }
}
