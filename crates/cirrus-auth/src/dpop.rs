//! The key behind DPoP (RFC 9449) proofs.
//!
//! An app with "Require DPoP" binds every access and refresh token to a
//! client-held key: each token request and each resource request carries
//! a proof signed by it. [`DpopKey`] is that key, loaded from PEM, with
//! its public JWK and RFC 7638 thumbprint computed once.
//!
//! The key binds every token a flow mints. In testing, Salesforce
//! re-bound a user's JWT Bearer session to whichever key minted last, so
//! every process that uses one app and user should load the same key, or
//! each mint in one process may invalidate the token the others hold.
//!
//! Only P-256 (ES256) and RSA (RS256) keys are accepted, as PKCS#8
//! (`PRIVATE KEY`) or PKCS#1 (`RSA PRIVATE KEY`) PEM. The public key
//! never needs registering with Salesforce: every proof carries it in
//! its header.
//
// Wire-shape provenance: the re-binding is observed, not documented. In
// the 2026-12-17 live probe (`results-required-2026-12-17T22-11-26-496Z.json`,
// the `rebind.*` entries) every JWT Bearer grant for one user returned
// the same access token, and proofs for it verified only under the key of
// the latest grant.

use crate::assertion::first_pem_label;
use crate::error::{AuthError, AuthResult};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use camino::Utf8Path;
use jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER;
use jsonwebtoken::{Algorithm, EncodingKey};
use reqwest::header::HeaderMap;
use reqwest::{Method, Url};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// The request header that carries a proof.
pub const DPOP_HEADER: &str = "DPoP";

/// The response header in which a Salesforce token endpoint issues the
/// nonce its proofs must carry.
pub const DPOP_NONCE_HEADER: &str = "DPoP-Nonce";

/// Random bytes in a proof's `jti`: 144 bits, above the 96 RFC 9449 asks a
/// `jti` to carry.
const JTI_BYTES: usize = 18;

/// A private key that signs DPoP proofs, with its public JWK and RFC 7638
/// thumbprint.
///
/// Load one with [`from_pem_bytes`](Self::from_pem_bytes) or
/// [`from_pem_file`](Self::from_pem_file). Clones share the one key.
/// `Debug` prints the algorithm and thumbprint and never key material.
#[derive(Clone)]
pub struct DpopKey(Arc<Inner>);

struct Inner {
    encoding_key: EncodingKey,
    algorithm: Algorithm,
    algorithm_name: &'static str,
    jwk: serde_json::Value,
    thumbprint: String,
    nonce: Mutex<Option<String>>,
}

impl DpopKey {
    /// Parses a private key from PEM.
    ///
    /// A P-256 key in PKCS#8 form signs with ES256; an RSA key in PKCS#8
    /// or PKCS#1 form signs with RS256. Only the first block is read, so
    /// a bundle must put the key before its certificate.
    ///
    /// Anything else is refused with [`AuthError::InvalidArgument`]
    /// naming `dpop_key`: a public key or certificate, a key on another
    /// curve, or a SEC1 `EC PRIVATE KEY` (or the `EC PARAMETERS` block
    /// that `openssl ecparam -genkey` writes ahead of one), whose reason
    /// carries the `openssl` command that generates or converts it.
    pub fn from_pem_bytes(pem: &[u8]) -> AuthResult<Self> {
        let inner = match first_pem_label(pem) {
            None => Err(invalid_dpop_key(
                "no PEM block found; expected a PRIVATE KEY or RSA PRIVATE KEY block",
            )),
            Some("EC PARAMETERS") => Err(invalid_dpop_key(
                "the PEM begins with an EC PARAMETERS block, which `openssl ecparam -genkey` \
                 writes ahead of the key and which cannot be read; generate the key with \
                 `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`, or convert \
                 it with `openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem`",
            )),
            Some("EC PRIVATE KEY") => Err(invalid_dpop_key(
                "the PEM holds a SEC1 EC PRIVATE KEY block, which cannot be read; convert it \
                 to PKCS#8 with `openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem`",
            )),
            Some("RSA PRIVATE KEY") => EncodingKey::from_rsa_pem(pem)
                .map_err(|e| invalid_dpop_key(format!("invalid RSA PEM key: {e}")))
                .and_then(rsa_inner),
            Some("PRIVATE KEY") => {
                if let Ok(key) = EncodingKey::from_ec_pem(pem) {
                    ec_inner(key)
                } else if let Ok(key) = EncodingKey::from_rsa_pem(pem) {
                    rsa_inner(key)
                } else {
                    Err(invalid_dpop_key(
                        "the PRIVATE KEY block does not hold a valid P-256 or RSA key",
                    ))
                }
            }
            Some(label) => Err(invalid_dpop_key(format!(
                "the PEM begins with a {label} block; expected a PRIVATE KEY or RSA PRIVATE KEY \
                 block (in a bundle, the key must come first)"
            ))),
        }?;
        Ok(Self(Arc::new(inner)))
    }

    /// Reads `path` and parses it with [`from_pem_bytes`](Self::from_pem_bytes).
    /// A file that cannot be read is [`AuthError::Other`] carrying the I/O
    /// error and the path.
    pub fn from_pem_file(path: impl AsRef<Utf8Path>) -> AuthResult<Self> {
        let bytes = fs_err::read(path.as_ref().as_std_path())
            .map_err(|e| AuthError::Other(format!("failed to read DPoP key: {e}")))?;
        Self::from_pem_bytes(&bytes)
    }

    /// The JWS algorithm this key signs with: `"ES256"` or `"RS256"`.
    pub fn algorithm(&self) -> &'static str {
        self.0.algorithm_name
    }

    /// The RFC 7638 SHA-256 thumbprint of the public key, base64url
    /// encoded. It is the `dpop_jkt` an authorization request binds its
    /// code to.
    pub fn thumbprint(&self) -> &str {
        &self.0.thumbprint
    }

    /// The public JWK, with only the members RFC 7638 requires, as the
    /// `jwk` header of a proof.
    pub(crate) fn jwk(&self) -> &serde_json::Value {
        &self.0.jwk
    }

    /// Signs a proof for one request of `method` to `url`.
    ///
    /// A proof is single-use and bound to the method and URL it names, so
    /// sign one per request and send it within seconds. `access_token` is
    /// the token the request presents: its hash goes into the proof, which
    /// resource requests need and token requests do not. The proof carries
    /// the nonce the key last [observed](Self::observe_nonce_from), if any.
    ///
    /// The proof's `htu` is `url` without its query, fragment and any
    /// userinfo.
    pub fn proof(
        &self,
        method: &Method,
        url: &Url,
        access_token: Option<&str>,
    ) -> AuthResult<String> {
        self.proof_and_nonce(method, url, access_token)
            .map(|(proof, _)| proof)
    }

    /// Signs a proof as [`proof`](Self::proof) does and also returns the
    /// nonce it carries, `None` when the key held none.
    ///
    /// The nonce is read once, so it is the one in the proof even while
    /// another clone of the key changes the slot. Pass it to
    /// [`clear_nonce_if`](Self::clear_nonce_if) when the server refuses
    /// the proof.
    pub fn proof_and_nonce(
        &self,
        method: &Method,
        url: &Url,
        access_token: Option<&str>,
    ) -> AuthResult<(String, Option<String>)> {
        let nonce = self.nonce();
        let proof = self.proof_with_nonce(method, url, access_token, nonce.as_deref())?;
        Ok((proof, nonce))
    }

    /// Signs a proof that carries exactly `nonce`, whatever the key holds.
    pub(crate) fn proof_with_nonce(
        &self,
        method: &Method,
        url: &Url,
        access_token: Option<&str>,
        nonce: Option<&str>,
    ) -> AuthResult<String> {
        let mut htu = url.clone();
        htu.set_query(None);
        htu.set_fragment(None);
        // Both setters fail only for a URL without a host, which has no
        // userinfo to drop.
        let _ = htu.set_username("");
        let _ = htu.set_password(None);

        let mut claims = serde_json::json!({
            "jti": random_jti()?,
            "htm": method.as_str(),
            "htu": htu.as_str(),
            "iat": unix_now()?,
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        if let Some(token) = access_token {
            claims["ath"] = URL_SAFE_NO_PAD.encode(Sha256::digest(token)).into();
        }
        let header = serde_json::json!({
            "typ": "dpop+jwt",
            "alg": self.algorithm(),
            "jwk": self.jwk(),
        });

        // Signs with the aws-lc-rs backend directly for the reason
        // `assertion::sign` does.
        let signer = (DEFAULT_PROVIDER.signer_factory)(&self.0.algorithm, &self.0.encoding_key)
            .map_err(|e| AuthError::Signing(e.to_string()))?;
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let message = format!("{header}.{claims}");
        let signature = signer
            .try_sign(message.as_bytes())
            .map_err(|e| AuthError::Signing(e.to_string()))?;
        Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }

    /// Records the `DPoP-Nonce` header of a response, replacing the nonce
    /// held, and returns the nonce it stored: a header whose value is
    /// non-empty text. A response without the header, or with an empty or
    /// non-text value, leaves the nonce unchanged and returns `None`.
    ///
    /// Call this on every response from a Salesforce token endpoint, the
    /// only place a nonce was issued in testing: no resource server sent
    /// one.
    /// The key holds one nonce, shared by its clones, and Salesforce
    /// accepts it at the token endpoint and at the resource servers for
    /// about 24 hours.
    //
    // Wire-shape provenance: the nonce's scope is observed, not documented.
    // In the 2026-12-17 live probe
    // (`results-allowed-2026-12-17T22-10-06-284Z.json`) the token endpoint
    // challenged each key for its own nonce, `login.salesforce.com` and the
    // My Domain issued the same one for a key, REST and SOAP accepted it
    // (`rest.dpop.token-endpoint-nonce`, `soap.envelope-proof.with-nonce`),
    // and no resource response carried a `DPoP-Nonce`.
    pub fn observe_nonce_from(&self, headers: &HeaderMap) -> Option<String> {
        let nonce = headers
            .get(DPOP_NONCE_HEADER)
            .and_then(|value| value.to_str().ok())
            .filter(|nonce| !nonce.is_empty())?;
        *self.slot() = Some(nonce.to_owned());
        Some(nonce.to_owned())
    }

    /// Forgets the nonce, so the next proof carries none, whatever the
    /// nonce is.
    ///
    /// Clones share the slot, so a caller that has seen a proof refused
    /// should use [`clear_nonce_if`](Self::clear_nonce_if): a mint that
    /// finished since may already have stored a fresh nonce, which an
    /// unconditional clear throws away.
    pub fn clear_nonce(&self) {
        *self.slot() = None;
    }

    /// Forgets the nonce only when it is `stale`, and returns whether it
    /// did. A slot that holds another nonce, or none, is left alone.
    ///
    /// `stale` is the nonce the refused proof carried, from
    /// [`proof_and_nonce`](Self::proof_and_nonce).
    pub fn clear_nonce_if(&self, stale: &str) -> bool {
        let mut slot = self.slot();
        if slot.as_deref() == Some(stale) {
            *slot = None;
            true
        } else {
            false
        }
    }

    /// The nonce the next proof will carry, if the key has observed one.
    pub fn nonce(&self) -> Option<String> {
        self.slot().clone()
    }

    /// The nonce slot. Never hold the guard across an await.
    fn slot(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.0.nonce.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl std::fmt::Debug for DpopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopKey")
            .field("algorithm", &self.algorithm())
            .field("thumbprint", &self.thumbprint())
            .finish()
    }
}

impl Inner {
    /// `members` are the JWK's required members in lexicographic order of
    /// name, the order RFC 7638 hashes them in.
    fn new(
        encoding_key: EncodingKey,
        algorithm: Algorithm,
        algorithm_name: &'static str,
        members: &[(&str, &str)],
    ) -> Self {
        let jwk = members
            .iter()
            .map(|&(name, value)| (name.to_owned(), serde_json::Value::from(value)))
            .collect();
        Self {
            encoding_key,
            algorithm,
            algorithm_name,
            jwk: serde_json::Value::Object(jwk),
            thumbprint: thumbprint(members),
            nonce: Mutex::new(None),
        }
    }
}

// Both key types read their public components through the aws-lc-rs
// provider directly, as `assertion::sign` does, so loading a key never
// depends on the process-global provider.

fn ec_inner(key: EncodingKey) -> AuthResult<Inner> {
    // ES256 fixes the curve: aws-lc refuses a key on any other, which
    // surfaces here.
    let (_, x, y) = (DEFAULT_PROVIDER
        .key_utils
        .ec_pub_components_from_private_key)(key.as_bytes(), Algorithm::ES256)
    .map_err(|_| {
        invalid_dpop_key(
            "the EC key is not a valid P-256 key; ES256 is the only EC algorithm accepted",
        )
    })?;
    let (x, y) = (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y));
    Ok(Inner::new(
        key,
        Algorithm::ES256,
        "ES256",
        &[("crv", "P-256"), ("kty", "EC"), ("x", &x), ("y", &y)],
    ))
}

fn rsa_inner(key: EncodingKey) -> AuthResult<Inner> {
    let (n, e) = (DEFAULT_PROVIDER
        .key_utils
        .rsa_pub_components_from_private_key)(key.as_bytes())
    .map_err(|err| invalid_dpop_key(format!("invalid RSA PEM key: {err}")))?;
    let (n, e) = (URL_SAFE_NO_PAD.encode(n), URL_SAFE_NO_PAD.encode(e));
    Ok(Inner::new(
        key,
        Algorithm::RS256,
        "RS256",
        &[("e", &e), ("kty", "RSA"), ("n", &n)],
    ))
}

/// The RFC 7638 §3 thumbprint: SHA-256 over the JWK's required members in
/// lexicographic order of name, written without whitespace, base64url
/// encoded. Every value is base64url or a fixed ASCII name, so none needs
/// JSON escaping. Built by hand because `Jwk::thumbprint` resolves the
/// process-global crypto provider.
fn thumbprint(members: &[(&str, &str)]) -> String {
    let members: Vec<String> = members
        .iter()
        .map(|(name, value)| format!("\"{name}\":\"{value}\""))
        .collect();
    URL_SAFE_NO_PAD.encode(Sha256::digest(format!("{{{}}}", members.join(","))))
}

/// A proof's `jti`: random bytes, base64url encoded.
fn random_jti() -> AuthResult<String> {
    let mut bytes = [0u8; JTI_BYTES];
    getrandom::fill(&mut bytes).map_err(|e| AuthError::Randomness(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// The current time as a proof's `iat`.
fn unix_now() -> AuthResult<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|e| AuthError::Other(format!("system clock before UNIX epoch: {e}")))
}

fn invalid_dpop_key(reason: impl Into<String>) -> AuthError {
    AuthError::InvalidArgument {
        name: "dpop_key",
        reason: reason.into(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::test_support::decode_jwt_segment;
    use base64::engine::general_purpose::STANDARD;
    use jsonwebtoken::DecodingKey;
    use reqwest::header::HeaderValue;
    use std::collections::HashSet;

    /// Throwaway test-only keys. No security value.
    /// See `tests/fixtures/test_ec_*.pem` and `tests/fixtures/test_rsa_*.pem`.
    const EC_PEM: &[u8] = include_bytes!("../tests/fixtures/test_ec_p256_key.pem");
    const P384_PEM: &[u8] = include_bytes!("../tests/fixtures/test_ec_p384_key.pem");
    const SEC1_PEM: &[u8] = include_bytes!("../tests/fixtures/test_ec_sec1_key.pem");
    const RSA_PEM: &[u8] = include_bytes!("../tests/fixtures/test_rsa_key.pem");
    const RSA_PUBLIC_PEM: &[u8] = include_bytes!("../tests/fixtures/test_rsa_public_key.pem");
    const RSA_CERTIFICATE_PEM: &[u8] = include_bytes!("../tests/fixtures/test_rsa_certificate.pem");

    // Computed independently of this module with Node's `crypto`: the
    // fixture's public JWK from `createPublicKey(pem).export({ format:
    // "jwk" })`, its RFC 7638 required members in lexicographic order,
    // SHA-256, base64url.
    const EC_THUMBPRINT: &str = "6augCI1zTk82ehCFY7H6Tb_gfEA2w_gDfq4uIGrOWQE";
    const RSA_THUMBPRINT: &str = "WVIi_RGmJkmusiGbtS0DwSJYMK1lmnNLYkPK3hj0KzI";

    /// The `n` of the RSA public key in RFC 7638 §3.1.
    const RFC_7638_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

    fn refusal(err: AuthError) -> String {
        match err {
            AuthError::InvalidArgument {
                name: "dpop_key",
                reason,
            } => reason,
            other => panic!("expected InvalidArgument for dpop_key, got {other:?}"),
        }
    }

    const TOKEN_URL: &str = "https://login.salesforce.com/services/oauth2/token";

    fn member_names(key: &DpopKey) -> Vec<&str> {
        keys_of(key.jwk())
    }

    fn keys_of(object: &serde_json::Value) -> Vec<&str> {
        let mut names: Vec<&str> = object
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        names
    }

    fn token_proof(key: &DpopKey) -> String {
        key.proof(&Method::POST, &Url::parse(TOKEN_URL).unwrap(), None)
            .unwrap()
    }

    /// The header and payload of a compact JWS.
    fn decode(proof: &str) -> (serde_json::Value, serde_json::Value) {
        let mut parts = proof.split('.');
        (
            decode_jwt_segment(parts.next().unwrap()),
            decode_jwt_segment(parts.next().unwrap()),
        )
    }

    /// Whether the signature over `header.payload` verifies under the
    /// public key in the proof's own header.
    fn signature_verifies(proof: &str, algorithm: Algorithm) -> bool {
        let (message, signature) = proof.rsplit_once('.').unwrap();
        let (header, _) = decode(proof);
        let member = |name: &str| header["jwk"][name].as_str().unwrap().to_owned();
        let decoding_key = match algorithm {
            Algorithm::ES256 => DecodingKey::from_ec_components(&member("x"), &member("y")),
            _ => DecodingKey::from_rsa_components(&member("n"), &member("e")),
        }
        .unwrap();
        let verifier = (DEFAULT_PROVIDER.verifier_factory)(&algorithm, &decoding_key).unwrap();
        verifier
            .verify(
                message.as_bytes(),
                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
            )
            .is_ok()
    }

    #[test]
    fn es256_key_loads_with_rfc7638_thumbprint() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        assert_eq!(key.algorithm(), "ES256");
        assert_eq!(key.thumbprint(), EC_THUMBPRINT);
    }

    #[test]
    fn rs256_key_loads_with_rfc7638_thumbprint() {
        let key = DpopKey::from_pem_bytes(RSA_PEM).unwrap();
        assert_eq!(key.algorithm(), "RS256");
        assert_eq!(key.thumbprint(), RSA_THUMBPRINT);
    }

    #[test]
    fn rsa_pkcs1_key_loads_with_the_thumbprint_of_its_pkcs8_form() {
        let der = EncodingKey::from_rsa_pem(RSA_PEM).unwrap();
        let pkcs1 = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
            STANDARD.encode(der.as_bytes())
        );
        let key = DpopKey::from_pem_bytes(pkcs1.as_bytes()).unwrap();
        assert_eq!(key.algorithm(), "RS256");
        assert_eq!(key.thumbprint(), RSA_THUMBPRINT);
    }

    #[test]
    fn rfc7638_example_thumbprint() {
        assert_eq!(
            thumbprint(&[("e", "AQAB"), ("kty", "RSA"), ("n", RFC_7638_N)]),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[test]
    fn jwk_carries_only_required_members() {
        let ec = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        assert_eq!(member_names(&ec), ["crv", "kty", "x", "y"]);
        assert_eq!(ec.jwk()["crv"], "P-256");
        assert_eq!(ec.jwk()["kty"], "EC");

        let rsa = DpopKey::from_pem_bytes(RSA_PEM).unwrap();
        assert_eq!(member_names(&rsa), ["e", "kty", "n"]);
        assert_eq!(rsa.jwk()["kty"], "RSA");
        assert_eq!(rsa.jwk()["e"], "AQAB");
    }

    #[test]
    fn sec1_ec_key_is_refused_with_a_pkcs8_hint() {
        let reason = refusal(DpopKey::from_pem_bytes(SEC1_PEM).unwrap_err());
        assert!(reason.contains("EC PRIVATE KEY"), "{reason}");
        assert!(reason.contains("openssl pkcs8 -topk8 -nocrypt"), "{reason}");
    }

    #[test]
    fn ec_parameters_block_is_refused_with_a_generation_hint() {
        // What `openssl ecparam -name prime256v1 -genkey` writes: the curve
        // parameters first, then the SEC1 key.
        let pem = format!(
            "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n{}",
            std::str::from_utf8(SEC1_PEM).unwrap()
        );
        let reason = refusal(DpopKey::from_pem_bytes(pem.as_bytes()).unwrap_err());
        assert!(reason.contains("EC PARAMETERS"), "{reason}");
        assert!(
            reason.contains("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256"),
            "{reason}"
        );
        assert!(reason.contains("openssl pkcs8 -topk8 -nocrypt"), "{reason}");
    }

    #[test]
    fn p384_key_is_refused() {
        let reason = refusal(DpopKey::from_pem_bytes(P384_PEM).unwrap_err());
        assert!(reason.contains("is not a valid P-256 key"), "{reason}");
    }

    #[test]
    fn public_key_and_certificate_are_refused() {
        for pem in [RSA_PUBLIC_PEM, RSA_CERTIFICATE_PEM] {
            refusal(DpopKey::from_pem_bytes(pem).unwrap_err());
        }
    }

    #[test]
    fn text_without_a_pem_block_is_refused() {
        refusal(DpopKey::from_pem_bytes(b"not a key").unwrap_err());
    }

    #[test]
    fn from_pem_file_loads_the_key_at_the_path() {
        let path =
            Utf8Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test_ec_p256_key.pem");
        let key = DpopKey::from_pem_file(&path).unwrap();
        assert_eq!(key.thumbprint(), EC_THUMBPRINT);
    }

    #[test]
    fn from_pem_file_reports_the_path_on_a_missing_file() {
        let path = "/nonexistent/dpop/key.pem";
        let err = DpopKey::from_pem_file(path).unwrap_err();
        assert!(matches!(err, AuthError::Other(_)), "{err:?}");
        assert!(err.to_string().contains(path), "{err}");
    }

    #[test]
    fn debug_never_prints_key_material() {
        for (pem, algorithm, thumbprint) in [
            (EC_PEM, "ES256", EC_THUMBPRINT),
            (RSA_PEM, "RS256", RSA_THUMBPRINT),
        ] {
            let key = DpopKey::from_pem_bytes(pem).unwrap();
            let debug = format!("{key:?}");
            assert_eq!(
                debug,
                format!("DpopKey {{ algorithm: {algorithm:?}, thumbprint: {thumbprint:?} }}")
            );
            assert!(!debug.contains("BEGIN"), "{debug}");
            assert!(!debug.contains("PRIVATE"), "{debug}");
            let body: Vec<&str> = std::str::from_utf8(pem)
                .unwrap()
                .lines()
                .filter(|line| !line.starts_with('#') && !line.starts_with("-----"))
                .collect();
            assert!(!body.is_empty());
            for line in body {
                assert!(!debug.contains(line), "{debug}");
            }
        }
    }

    #[test]
    fn proof_header_is_dpop_jwt_with_public_jwk() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        let (header, _) = decode(&token_proof(&key));
        assert_eq!(header["typ"], "dpop+jwt");
        assert_eq!(header["alg"], "ES256");
        assert_eq!(&header["jwk"], key.jwk());
        assert_eq!(keys_of(&header), ["alg", "jwk", "typ"]);
    }

    #[test]
    fn proof_payload_has_jti_htm_htu_iat() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        let (_, payload) = decode(&token_proof(&key));
        assert_eq!(payload["htm"], "POST");
        assert_eq!(payload["htu"], TOKEN_URL);
        let iat = payload["iat"].as_i64().unwrap();
        assert!((iat - unix_now().unwrap()).abs() <= 5, "{iat}");
        let jti = payload["jti"].as_str().unwrap();
        assert!(jti.len() >= 16, "{jti}");
        assert!(
            jti.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "{jti}"
        );
        assert_eq!(keys_of(&payload), ["htm", "htu", "iat", "jti"]);
    }

    #[test]
    fn htu_drops_query_and_fragment() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        let url =
            Url::parse("https://x.my.salesforce.com/services/data/v68.0/query?q=SELECT%20Id#frag")
                .unwrap();
        let proof = key.proof(&Method::GET, &url, Some("00Dtoken")).unwrap();
        let (_, payload) = decode(&proof);
        assert_eq!(payload["htm"], "GET");
        assert_eq!(
            payload["htu"],
            "https://x.my.salesforce.com/services/data/v68.0/query"
        );
    }

    #[test]
    fn htu_drops_userinfo() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        let url =
            Url::parse("https://user:secret@x.my.salesforce.com/services/oauth2/token").unwrap();
        let (_, payload) = decode(&key.proof(&Method::POST, &url, None).unwrap());
        assert_eq!(
            payload["htu"],
            "https://x.my.salesforce.com/services/oauth2/token"
        );

        let url = Url::parse("https://user@x.my.salesforce.com/services/oauth2/token").unwrap();
        let (_, payload) = decode(&key.proof(&Method::POST, &url, None).unwrap());
        assert_eq!(
            payload["htu"],
            "https://x.my.salesforce.com/services/oauth2/token"
        );
    }

    #[test]
    fn ath_is_base64url_sha256_of_the_token() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        let url = Url::parse("https://x.my.salesforce.com/services/data/v68.0/limits").unwrap();
        let proof = key.proof(&Method::GET, &url, Some("00Dtoken!abc")).unwrap();
        let (_, payload) = decode(&proof);
        // SHA-256 of the token, computed with Python's `hashlib` and
        // base64url encoded.
        assert_eq!(
            payload["ath"],
            "89QHkJ911sNvsz8Cc5ffzLGLAsHvCeqLlRL8iM_2uIU"
        );
    }

    #[test]
    fn jti_is_unique_per_proof() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        let jtis: HashSet<String> = (0..100)
            .map(|_| {
                decode(&token_proof(&key)).1["jti"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(jtis.len(), 100);
    }

    #[test]
    fn observed_nonce_is_used_and_shared_by_clones() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        let clone = key.clone();
        assert_eq!(key.nonce(), None);

        let mut headers = HeaderMap::new();
        headers.insert(DPOP_NONCE_HEADER, HeaderValue::from_static("n1"));
        key.observe_nonce_from(&headers);
        assert_eq!(clone.nonce().as_deref(), Some("n1"));
        assert_eq!(decode(&token_proof(&clone)).1["nonce"], "n1");

        headers.insert(DPOP_NONCE_HEADER, HeaderValue::from_static("n2"));
        clone.observe_nonce_from(&headers);
        assert_eq!(decode(&token_proof(&key)).1["nonce"], "n2");

        key.observe_nonce_from(&HeaderMap::new());
        assert_eq!(clone.nonce().as_deref(), Some("n2"));

        clone.clear_nonce();
        assert_eq!(key.nonce(), None);
        assert_eq!(decode(&token_proof(&key)).1.get("nonce"), None);
    }

    fn nonce_headers(nonce: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(DPOP_NONCE_HEADER, HeaderValue::from_str(nonce).unwrap());
        headers
    }

    #[test]
    fn observing_a_nonce_returns_the_nonce_it_stored() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        assert_eq!(key.observe_nonce_from(&HeaderMap::new()), None);
        assert_eq!(key.nonce(), None);

        assert_eq!(
            key.observe_nonce_from(&nonce_headers("n1")).as_deref(),
            Some("n1")
        );
        assert_eq!(key.nonce().as_deref(), Some("n1"));
    }

    #[test]
    fn an_empty_or_non_text_nonce_is_ignored() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        assert!(key.observe_nonce_from(&nonce_headers("n1")).is_some());

        assert_eq!(key.observe_nonce_from(&nonce_headers("")), None);
        assert_eq!(key.nonce().as_deref(), Some("n1"));

        let mut headers = HeaderMap::new();
        headers.insert(DPOP_NONCE_HEADER, HeaderValue::from_bytes(&[0xff]).unwrap());
        assert_eq!(key.observe_nonce_from(&headers), None);
        assert_eq!(key.nonce().as_deref(), Some("n1"));
    }

    #[test]
    fn clear_nonce_if_clears_a_matching_nonce() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        key.observe_nonce_from(&nonce_headers("n1"));
        assert!(key.clear_nonce_if("n1"));
        assert_eq!(key.nonce(), None);
    }

    #[test]
    fn clear_nonce_if_leaves_a_different_nonce_alone() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        key.observe_nonce_from(&nonce_headers("n2"));
        assert!(!key.clear_nonce_if("n1"));
        assert_eq!(key.nonce().as_deref(), Some("n2"));
    }

    #[test]
    fn clear_nonce_if_leaves_an_empty_slot_alone() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        assert!(!key.clear_nonce_if("n1"));
        assert_eq!(key.nonce(), None);
    }

    #[test]
    fn clear_nonce_if_acts_on_the_slot_the_clones_share() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        let clone = key.clone();
        key.observe_nonce_from(&nonce_headers("n1"));
        assert!(clone.clear_nonce_if("n1"));
        assert_eq!(key.nonce(), None);
    }

    #[test]
    fn proof_and_nonce_returns_the_nonce_the_proof_carries() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        let url = Url::parse(TOKEN_URL).unwrap();

        let (proof, nonce) = key.proof_and_nonce(&Method::POST, &url, None).unwrap();
        assert_eq!(nonce, None);
        assert_eq!(decode(&proof).1.get("nonce"), None);

        key.observe_nonce_from(&nonce_headers("n1"));
        let (proof, nonce) = key.proof_and_nonce(&Method::POST, &url, None).unwrap();
        assert_eq!(nonce.as_deref(), Some("n1"));
        assert_eq!(decode(&proof).1["nonce"], "n1");
    }

    #[test]
    fn proof_with_nonce_signs_the_given_nonce_whatever_the_slot_holds() {
        let key = DpopKey::from_pem_bytes(EC_PEM).unwrap();
        let url = Url::parse(TOKEN_URL).unwrap();
        key.observe_nonce_from(&nonce_headers("held"));

        let proof = key
            .proof_with_nonce(&Method::POST, &url, None, Some("given"))
            .unwrap();
        assert_eq!(decode(&proof).1["nonce"], "given");

        let proof = key
            .proof_with_nonce(&Method::POST, &url, None, None)
            .unwrap();
        assert_eq!(decode(&proof).1.get("nonce"), None);
        assert_eq!(key.nonce().as_deref(), Some("held"));
    }

    #[test]
    fn es256_and_rs256_proofs_verify() {
        for (pem, algorithm) in [(EC_PEM, Algorithm::ES256), (RSA_PEM, Algorithm::RS256)] {
            let key = DpopKey::from_pem_bytes(pem).unwrap();
            let proof = token_proof(&key);
            assert_eq!(decode(&proof).0["alg"], key.algorithm());
            assert!(signature_verifies(&proof, algorithm), "{algorithm:?}");

            // A signature does not carry over to another proof's message.
            let (_, signature) = proof.rsplit_once('.').unwrap();
            let other = token_proof(&key);
            let (other_message, _) = other.rsplit_once('.').unwrap();
            let forged = format!("{other_message}.{signature}");
            assert!(!signature_verifies(&forged, algorithm), "{algorithm:?}");
        }
    }
}
