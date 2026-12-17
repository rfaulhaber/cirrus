//! The key behind DPoP (RFC 9449) proofs.
//!
//! An app with "Require DPoP" binds every access and refresh token to a
//! client-held key: each token request and each resource request carries
//! a proof signed by it. [`DpopKey`] is that key, loaded from PEM, with
//! its public JWK and RFC 7638 thumbprint computed once.
//!
//! The key binds every token a flow mints, and Salesforce re-binds a
//! user's JWT Bearer session to whichever key minted last. Every process
//! that uses one app and user must therefore load the same key, or each
//! mint in one process invalidates the token the others hold.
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
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

/// A private key that signs DPoP proofs, with its public JWK and RFC 7638
/// thumbprint.
///
/// Load one with [`from_pem_bytes`](Self::from_pem_bytes) or
/// [`from_pem_file`](Self::from_pem_file). Clones share the one key.
/// `Debug` prints the algorithm and thumbprint and never key material.
#[derive(Clone)]
pub struct DpopKey(Arc<Inner>);

#[expect(dead_code)]
struct Inner {
    encoding_key: EncodingKey,
    algorithm: Algorithm,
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
    /// curve, or a SEC1 `EC PRIVATE KEY`, whose reason carries the
    /// `openssl pkcs8` command that converts it.
    pub fn from_pem_bytes(pem: &[u8]) -> AuthResult<Self> {
        let inner = match first_pem_label(pem) {
            None => Err(invalid_dpop_key(
                "no PEM block found; expected a PRIVATE KEY or RSA PRIVATE KEY block",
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
        // Loading admits only these two, so anything but RS256 is ES256.
        match self.0.algorithm {
            Algorithm::RS256 => "RS256",
            _ => "ES256",
        }
    }

    /// The RFC 7638 SHA-256 thumbprint of the public key, base64url
    /// encoded. It is the `dpop_jkt` an authorization request binds its
    /// code to.
    pub fn thumbprint(&self) -> &str {
        &self.0.thumbprint
    }

    /// The public JWK, with only the members RFC 7638 requires, as the
    /// `jwk` header of a proof.
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn jwk(&self) -> &serde_json::Value {
        &self.0.jwk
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
    fn new(encoding_key: EncodingKey, algorithm: Algorithm, members: &[(&str, &str)]) -> Self {
        let jwk = members
            .iter()
            .map(|&(name, value)| (name.to_owned(), serde_json::Value::from(value)))
            .collect();
        Self {
            encoding_key,
            algorithm,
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
        invalid_dpop_key("the EC key is not a P-256 key; ES256 is the only EC algorithm accepted")
    })?;
    let (x, y) = (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y));
    Ok(Inner::new(
        key,
        Algorithm::ES256,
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
    use base64::engine::general_purpose::STANDARD;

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

    fn member_names(key: &DpopKey) -> Vec<&str> {
        let mut names: Vec<&str> = key
            .jwk()
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        names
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
    fn p384_key_is_refused() {
        let reason = refusal(DpopKey::from_pem_bytes(P384_PEM).unwrap_err());
        assert!(reason.contains("P-256"), "{reason}");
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
            assert!(debug.contains(algorithm), "{debug}");
            assert!(debug.contains(thumbprint), "{debug}");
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
}
