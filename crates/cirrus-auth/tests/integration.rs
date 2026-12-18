// Integration tests run with #[ignore] so they don't pollute default
// `cargo test`. We allow panicking/printing constructs that the main
// crate forbids — these are tests, the lints aren't useful here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr
)]

//! Integration tests for `cirrus-auth` against a real Salesforce
//! sandbox / dev / scratch org. All tests are `#[ignore]` so they
//! don't run with default `cargo test`. Run with:
//!
//! ```bash
//! cargo nextest run -p cirrus-auth --run-ignored only \
//!     -E 'binary(integration)' -j 1
//! # or, with cargo's built-in runner:
//! cargo test -p cirrus-auth --test integration -- --ignored --test-threads=1
//! ```
//!
//! Sequential (`-j 1`) is required for the `dpop` module: its tests revoke
//! the user's session for the DPoP app, and every grant re-binds that
//! session, so tests that overlap invalidate each other's tokens. The
//! other modules are read-only and don't mutate org state, but run them
//! sequentially too, per the workspace convention.
//!
//! These tests share the **same environment variables** as the
//! `cirrus` crate's integration tests; see `tests/integration/common.rs`
//! for the contract.
//!
//! # What's covered
//!
//! - `smoke` — verifies that whichever auth mode is configured
//!   (`StaticTokenAuth` or `JwtAuth`) actually produces a bearer token
//!   that Salesforce accepts on `/services/oauth2/userinfo`, that the
//!   same probe refuses a token the org never issued, and that the
//!   `AuthSession` trait surface (`access_token`, `instance_url`,
//!   `invalidate`) behaves correctly against a live org.
//! - `jwt` — full JWT bearer flow exercise: mint a token, verify it
//!   maps to the configured user via `/services/oauth2/userinfo`, and
//!   verify the cache returns the same token across consecutive calls.
//! - `dpop` — the JWT bearer flow against a separate app with "Require
//!   DPoP" turned on: mint a token bound to a P-256 key, then revoke it
//!   with a proof. Skips when none of the three `CIRRUS_INTEGRATION_DPOP_*`
//!   variables is set and fails the run when only some are; run it alone
//!   with `-E 'test(dpop)'`.
//!
//! Refresh, Client Credentials, and Token Exchange flows are **not**
//! covered here — each requires bespoke connected-app setup that the
//! shared `.env.example` doesn't carry. Add a separate module per flow
//! if/when those connected apps become available.

#[path = "integration/common.rs"]
mod common;

#[path = "integration/smoke.rs"]
mod smoke;

#[path = "integration/jwt.rs"]
mod jwt;

#[path = "integration/dpop.rs"]
mod dpop;
