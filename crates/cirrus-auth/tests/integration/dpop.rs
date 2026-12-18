//! DPoP end-to-end tests against an app with "Require DPoP" turned on.
//!
//! These run the JWT bearer flow with a P-256 [`DpopKey`] against
//! Salesforce's `/services/oauth2/token` endpoint, which answers the
//! first proof with a `use_dpop_nonce` challenge, then signs the sign-out
//! request with the same key. They use the dedicated DPoP app, not the
//! bearer app the other modules mint from, and skip when none of its
//! three variables is set. See `common.rs` for the contract.
//!
//! No assertion prints a token: the checks are on success and on length.
//!
//! [`DpopKey`]: cirrus_auth::DpopKey

use crate::common::dpop_config;
use cirrus_auth::{AuthSession, revoke_bound_token, token_client_builder};

#[tokio::test]
#[ignore]
async fn dpop_jwt_mints_a_bound_token() {
    let Some(config) = dpop_config() else {
        return;
    };
    let auth = config.jwt_auth();

    // The mint itself refuses a token the endpoint does not issue as
    // `token_type: DPoP`, so a token here is a bound one.
    let token = auth
        .access_token()
        .await
        .expect("the JWT bearer grant with a DPoP proof should succeed against a real org");
    assert!(
        token.len() > 20,
        "Salesforce access tokens are usually >20 chars; got {} chars",
        token.len(),
    );
    assert!(
        auth.dpop().is_some(),
        "a session built with a key should report it through AuthSession::dpop",
    );
}

#[tokio::test]
#[ignore]
async fn dpop_bound_token_is_revoked_with_a_proof() {
    let Some(config) = dpop_config() else {
        return;
    };
    let auth = config.jwt_auth();
    let key = auth.dpop().expect("the session was built with a key");

    let token = auth
        .access_token()
        .await
        .expect("the JWT bearer grant with a DPoP proof should succeed against a real org");
    let http = token_client_builder()
        .build()
        .expect("the token client should build");

    // Revoking at the My Domain: in testing, the shared login host
    // answered a revoke that carried no proof with a redirect instead of
    // performing it.
    revoke_bound_token(&http, auth.instance_url(), &token, &key)
        .await
        .expect("a bound token should be revoked by a request that carries a proof");
}
