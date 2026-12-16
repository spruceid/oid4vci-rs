//! Pre-authorized code flow against a mock credential issuer: `client_id`
//! with anonymous access, and DPoP nonce challenges at the token endpoint.
use std::{collections::HashMap, sync::Mutex};

use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine};
use open_auth2::{client::OAuth2ClientError, http, transport::HttpClient, ClientIdBuf};
use serde_json::{json, Value};
use ssi::{claims::JwsBuf, JWK};

use crate::{
    client::{ClientError, CredentialTokenState, Oid4vciClient, SimpleOid4vciClient},
    CredentialOffer,
};

const ISSUER: &str = "https://issuer.example.com";

type Params = HashMap<String, String>;

/// ES256 key of RFC 7515 Appendix A.3.
fn jwk() -> JWK {
    serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        "d": "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"
    }))
    .unwrap()
}

fn jti() -> String {
    "jti".to_owned()
}

/// A token endpoint response.
struct Reply {
    status: u16,
    headers: Vec<(&'static str, &'static str)>,
    body: Value,
}

impl Reply {
    fn token() -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: json!({ "access_token": "t", "token_type": "DPoP" }),
        }
    }
}

/// A token request, as the mock received it.
struct TokenRequest {
    params: Params,
    /// `nonce` claim of the DPoP proof, if there is a proof.
    dpop_nonce: Option<Option<String>>,
}

/// A credential issuer that is its own authorization server.
#[derive(Default)]
struct MockHttp {
    anonymous_access: bool,
    /// Replies of the token endpoint, in order. When there are none left,
    /// the endpoint returns a token.
    token_replies: Mutex<Vec<Reply>>,
    token_requests: Mutex<Vec<TokenRequest>>,
}

impl MockHttp {
    fn with_token_replies(token_replies: Vec<Reply>) -> Self {
        Self {
            token_replies: Mutex::new(token_replies),
            ..Self::default()
        }
    }

    fn token_requests(&self) -> std::sync::MutexGuard<'_, Vec<TokenRequest>> {
        self.token_requests.lock().unwrap()
    }

    fn authorization_server_metadata(&self) -> Value {
        json!({
            "issuer": ISSUER,
            "token_endpoint": format!("{ISSUER}/token"),
            "pre-authorized_grant_anonymous_access_supported": self.anonymous_access,
            "dpop_signing_alg_values_supported": ["ES256"],
        })
    }
}

fn dpop_nonce(request: &http::Request<Vec<u8>>) -> Option<Option<String>> {
    let proof = request.headers().get("DPoP")?.to_str().unwrap();
    let payload = proof.split('.').nth(1).unwrap();
    let claims: Value =
        serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    Some(claims["nonce"].as_str().map(ToOwned::to_owned))
}

impl HttpClient for MockHttp {
    async fn send(
        &self,
        request: http::Request<Vec<u8>>,
    ) -> Result<http::Response<Vec<u8>>, OAuth2ClientError> {
        let reply = match request.uri().path() {
            "/.well-known/openid-credential-issuer" => Reply {
                status: 200,
                headers: Vec::new(),
                body: json!({
                    "credential_issuer": ISSUER,
                    "credential_endpoint": format!("{ISSUER}/credential"),
                    "credential_configurations_supported": {
                        "PID": { "format": "dc+sd-jwt", "vct": "urn:pid" }
                    },
                }),
            },
            "/.well-known/oauth-authorization-server" => Reply {
                status: 200,
                headers: Vec::new(),
                body: self.authorization_server_metadata(),
            },
            "/token" => {
                self.token_requests().push(TokenRequest {
                    params: serde_urlencoded::from_bytes(request.body()).unwrap(),
                    dpop_nonce: dpop_nonce(&request),
                });
                let mut replies = self.token_replies.lock().unwrap();
                if replies.is_empty() {
                    Reply::token()
                } else {
                    replies.remove(0)
                }
            }
            path => panic!("unexpected request to {path}"),
        };

        let mut response = http::Response::builder()
            .status(reply.status)
            .header("Content-Type", "application/json");
        for (name, value) in reply.headers {
            response = response.header(name, value);
        }
        Ok(response
            .body(serde_json::to_vec(&reply.body).unwrap())
            .unwrap())
    }
}

fn client() -> SimpleOid4vciClient {
    SimpleOid4vciClient::new(ClientIdBuf::new("wallet".to_owned()).unwrap())
}

/// Runs the pre-authorized code flow up to the token response, with a
/// transaction code if `tx_code` is set.
async fn exchange<C: Oid4vciClient>(
    client: C,
    http: &MockHttp,
    tx_code: bool,
) -> Result<(), ClientError> {
    let mut grant = json!({ "pre-authorized_code": "pc1" });
    if tx_code {
        grant["tx_code"] = json!({});
    }
    let offer: CredentialOffer = serde_json::from_value(json!({
        "credential_offer": {
            "credential_issuer": ISSUER,
            "credential_configuration_ids": ["PID"],
            "grants": { "urn:ietf:params:oauth:grant-type:pre-authorized_code": grant },
        }
    }))
    .unwrap();
    let offer = client.resolve_offer(http, offer).await.unwrap();
    match client.accept_offer_with(http, offer, jti).await? {
        CredentialTokenState::Ready(_) => Ok(()),
        CredentialTokenState::RequiresTxCode(flow) => flow
            .proceed_with(http, "1234".to_owned(), jti)
            .await
            .map(|_| ()),
        _ => panic!("expected the pre-authorized code grant"),
    }
}

/// The error of the token request's own response handling, for a response
/// with this status.
fn assert_status_error(error: ClientError, status: http::StatusCode) {
    match error {
        ClientError::Authorization(message) => {
            assert_eq!(message, OAuth2ClientError::server(status).to_string())
        }
        error => panic!("unexpected error: {error}"),
    }
}

#[tokio::test]
async fn client_id_sent_without_anonymous_access() {
    for tx_code in [false, true] {
        let http = MockHttp::default();
        exchange(client(), &http, tx_code).await.unwrap();
        let requests = http.token_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].params["pre-authorized_code"], "pc1");
        assert_eq!(requests[0].params["client_id"], "wallet");
    }
}

#[tokio::test]
async fn client_id_left_out_with_anonymous_access() {
    for tx_code in [false, true] {
        let http = MockHttp {
            anonymous_access: true,
            ..MockHttp::default()
        };
        exchange(client(), &http, tx_code).await.unwrap();
        let requests = http.token_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].params["pre-authorized_code"], "pc1");
        assert_eq!(
            requests[0].params.get("tx_code").map(String::as_str),
            tx_code.then_some("1234")
        );
        assert!(!requests[0].params.contains_key("client_id"));
    }
}

/// A client that authenticates with a Client Attestation still sends
/// `client_id`, the attestation's subject.
#[tokio::test]
async fn client_id_sent_with_client_attestation_and_anonymous_access() {
    // Only its presence matters here: the mock doesn't check it.
    let attestation = JwsBuf::new(b"eyJhbGciOiJFUzI1NiJ9.e30.c2ln".to_vec()).unwrap();
    let client = client()
        .with_signer(jwk())
        .with_client_attestation(attestation);
    let http = MockHttp {
        anonymous_access: true,
        ..MockHttp::default()
    };
    exchange(client, &http, false).await.unwrap();
    assert_eq!(http.token_requests()[0].params["client_id"], "wallet");
}

/// RFC 9449 §8: the authorization server asks for a nonce with a 400
/// `use_dpop_nonce` error and a `DPoP-Nonce` header.
#[tokio::test]
async fn dpop_nonce_challenge_at_token_endpoint_is_answered() {
    let http = MockHttp::with_token_replies(vec![Reply {
        status: 400,
        headers: vec![("DPoP-Nonce", "n1")],
        body: json!({ "error": "use_dpop_nonce" }),
    }]);
    let client = client()
        .with_signer(jwk())
        .with_public_jwk(jwk().to_public());
    exchange(client, &http, false).await.unwrap();
    let requests = http.token_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].dpop_nonce, Some(None));
    assert_eq!(requests[1].dpop_nonce, Some(Some("n1".to_owned())));
}

/// Other 400 errors are token errors, not DPoP nonce challenges.
#[tokio::test]
async fn other_400_error_is_not_a_dpop_nonce_challenge() {
    for public_jwk in [None, Some(jwk().to_public())] {
        let http = MockHttp::with_token_replies(vec![Reply {
            status: 400,
            headers: vec![("DPoP-Nonce", "n1")],
            body: json!({ "error": "invalid_grant" }),
        }]);
        let client = client().with_signer(jwk()).with_public_jwk_opt(public_jwk);
        let error = exchange(client, &http, false).await.unwrap_err();
        assert_status_error(error, http::StatusCode::BAD_REQUEST);
        assert_eq!(http.token_requests().len(), 1);
    }
}

/// RFC 9449 §9: a 401 is a DPoP nonce challenge only with
/// `WWW-Authenticate: DPoP error="use_dpop_nonce"`.
#[tokio::test]
async fn dpop_nonce_challenge_in_www_authenticate_is_answered() {
    let http = MockHttp::with_token_replies(vec![Reply {
        status: 401,
        headers: vec![
            (
                "WWW-Authenticate",
                r#"Bearer realm="x", DPoP algs="ES256", error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof""#,
            ),
            ("DPoP-Nonce", "n1"),
        ],
        body: json!({}),
    }]);
    let client = client()
        .with_signer(jwk())
        .with_public_jwk(jwk().to_public());
    exchange(client, &http, false).await.unwrap();
    let requests = http.token_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].dpop_nonce, Some(Some("n1".to_owned())));
}

#[tokio::test]
async fn other_401_is_not_a_dpop_nonce_challenge() {
    for www_authenticate in [
        None,
        Some(r#"DPoP algs="ES256", error="invalid_token""#),
        Some(r#"Bearer error="use_dpop_nonce""#),
    ] {
        let http = MockHttp::with_token_replies(vec![Reply {
            status: 401,
            headers: www_authenticate
                .map(|value| ("WWW-Authenticate", value))
                .into_iter()
                .collect(),
            body: json!({ "error": "invalid_client" }),
        }]);
        let client = client()
            .with_signer(jwk())
            .with_public_jwk(jwk().to_public());
        let error = exchange(client, &http, false).await.unwrap_err();
        assert_status_error(error, http::StatusCode::UNAUTHORIZED);
        assert_eq!(http.token_requests().len(), 1);
    }
}
