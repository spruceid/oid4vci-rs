use iref::{Uri, UriBuf};
use open_auth2::{
    endpoints::{
        authorization::AuthorizationEndpoint, pushed_authorization::PushedAuthorizationEndpoint,
        token::TokenEndpoint,
    },
    ext::{
        pkce::{
            AddPkceChallenge, AddPkceVerifier, PkceCodeChallengeAndMethod, PkceCodeVerifierBuf,
        },
        rar::AddAuthorizationDetails,
    },
    grant::authorization_code::ExchangeCode,
    transport::HttpClient,
    AddState, CodeBuf, ScopeBuf, State, StateBuf,
};

use crate::{
    authorization::{
        callback::{check_authorization_response, iss_required},
        issuer_state::AddIssuerState,
        oauth2::{client_attestation::AddClientAttestation, dpop::AddDpop},
        resource::AddResource,
        server::Oid4vciAuthorizationServerMetadata,
    },
    client::{
        set_locations, ClientError, CredentialToken, Oid4vciClient, ResolvedCredentialOffer,
        SimpleOid4vciClient,
    },
};

/// Credential Token is protected behind an Authorization Code.
///
/// This type holds the necessary information to perform Authorization and then
/// resume the Credential Token query.
///
/// You can get a redirect URL by calling the [`Self::proceed`] method, then
/// redirect the user agent. Once the application gets the authorization
/// response, pass the full callback URL to
/// [`WaitingForAuthorizationCode::proceed`], which checks it and proceeds with
/// the query.
pub struct AuthorizationCodeRequired<C: Oid4vciClient = SimpleOid4vciClient> {
    client: C,
    credential_offer: ResolvedCredentialOffer<C::Profile>,
    issuer_state: Option<String>,
    authorization_server_metadata: Oid4vciAuthorizationServerMetadata,
}

impl<C: Oid4vciClient> AuthorizationCodeRequired<C> {
    /// `resource` (RFC 8707): the credential issuer, unless it is its own
    /// authorization server. OID4VCI §5.1.2 and §6.1 recommend it, but don't
    /// require it, for `scope` requests (`authorization_details` use
    /// `locations`).
    fn resource(&self) -> Option<String> {
        let credential_issuer = &self.credential_offer.params.credential_issuer;
        (self.authorization_server_metadata.issuer.as_str() != credential_issuer.as_str())
            .then(|| credential_issuer.to_string())
    }

    pub(crate) fn new(
        client: C,
        credential_offer: ResolvedCredentialOffer<C::Profile>,
        issuer_state: Option<String>,
        authorization_server_metadata: Oid4vciAuthorizationServerMetadata,
    ) -> Self {
        Self {
            client,
            credential_offer,
            issuer_state,
            authorization_server_metadata,
        }
    }

    /// Generates the Client Attestation PoP's and DPoP proof's `jti` by
    /// calling `jti` — at most once each, and only when needed. See
    /// [`Self::proceed`] for a version that generates them randomly.
    pub async fn proceed_with(
        self,
        http_client: &impl HttpClient,
        client_redirect_url: UriBuf,
        jti: impl Fn() -> String + Send + Clone + 'static,
    ) -> Result<WaitingForAuthorizationCode<C>, ClientError> {
        let (pkce_code_challenge, pkce_code_verifier) =
            PkceCodeChallengeAndMethod::new_random_sha256();

        let mut configuration = self.client.configure_authorization_request(
            &self.credential_offer,
            &self.authorization_server_metadata,
        )?;

        set_locations(
            &self.credential_offer.issuer_metadata,
            &mut configuration.authorization_details,
        );

        let authorization_endpoint = AuthorizationEndpoint::new(
            &self.client,
            self.authorization_server_metadata
                .authorization_endpoint
                .as_deref()
                .ok_or(ClientError::MissingAuthorizationEndpoint)?,
        );

        let state = StateBuf::new_random();
        let resource = self.resource();

        let server_redirect_url = match &self
            .authorization_server_metadata
            .extra
            .pushed_authorization_request_endpoint
        {
            Some(par_endpoint_url) => {
                let par_endpoint = PushedAuthorizationEndpoint::new(&self.client, par_endpoint_url);

                par_endpoint
                    .authorize_url(
                        Some(client_redirect_url.clone()),
                        configuration.scope.clone(),
                    )
                    .with_state(Some(state.clone()))
                    .with_issuer_state(self.issuer_state.as_deref())
                    .with_resource(resource.as_deref())
                    .with_authorization_details(&configuration.authorization_details)
                    .with_pkce_challenge(pkce_code_challenge)
                    .with_client_attestation_with(&self.authorization_server_metadata, jti.clone())
                    .with_dpop_with(None, None, jti.clone())
                    .send(http_client)
                    .await?
                    .for_endpoint(&authorization_endpoint)
            }
            None => authorization_endpoint
                .authorize_url(
                    Some(client_redirect_url.to_owned()),
                    configuration.scope.clone(),
                )
                .with_state(Some(state.clone()))
                .with_issuer_state(self.issuer_state.as_deref())
                .with_resource(resource.as_deref())
                .with_authorization_details(&configuration.authorization_details)
                .with_pkce_challenge(pkce_code_challenge)
                .with_client_attestation_with(&self.authorization_server_metadata, jti.clone())
                .with_dpop_with(None, None, jti.clone())
                .into_redirect_uri(),
        };

        Ok(WaitingForAuthorizationCode {
            client: self.client,
            credential_offer: self.credential_offer,
            authorization_server_metadata: self.authorization_server_metadata,
            requested_scope: configuration.scope,
            pkce_code_verifier,
            client_redirect_url: Some(client_redirect_url),
            server_redirect_url,
            state,
            resource,
        })
    }

    /// Generates the Client Attestation PoP's and DPoP proof's `jti`
    /// randomly (requires the `rand` feature). See [`Self::proceed_with`]
    /// for a version that doesn't need one.
    #[cfg(feature = "rand")]
    pub async fn proceed(
        self,
        http_client: &impl HttpClient,
        client_redirect_url: UriBuf,
    ) -> Result<WaitingForAuthorizationCode<C>, ClientError> {
        self.proceed_with(http_client, client_redirect_url, crate::util::generate_jti)
            .await
    }
}

/// Waiting for an Authorization Code.
///
/// Holds the necessary information to proceed with the Credential Request when
/// the authorization response (the callback URL) is received.
pub struct WaitingForAuthorizationCode<C: Oid4vciClient = SimpleOid4vciClient> {
    client: C,
    credential_offer: ResolvedCredentialOffer<C::Profile>,
    authorization_server_metadata: Oid4vciAuthorizationServerMetadata,
    requested_scope: Option<ScopeBuf>,
    pkce_code_verifier: PkceCodeVerifierBuf,
    client_redirect_url: Option<UriBuf>,
    server_redirect_url: UriBuf,
    state: StateBuf,
    resource: Option<String>,
}

impl<C: Oid4vciClient> WaitingForAuthorizationCode<C> {
    pub fn redirect_url(&self) -> &Uri {
        &self.server_redirect_url
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Checks the authorization response and returns its authorization code.
    ///
    /// `callback_url` is the full URL the authorization server redirected the
    /// user agent to. See [`Self::proceed_with`] for the checks.
    pub fn authorization_code(&self, callback_url: &Uri) -> Result<CodeBuf, ClientError> {
        let code = check_authorization_response(
            callback_url,
            self.state.as_str(),
            self.authorization_server_metadata.issuer.as_str(),
            iss_required(
                self.client
                    .require_authorization_response_iss(&self.authorization_server_metadata),
                self.authorization_server_metadata
                    .authorization_response_iss_parameter_supported,
            ),
        )?;
        CodeBuf::new(code).map_err(|e| ClientError::InvalidAuthorizationResponse(e.to_string()))
    }

    /// Completes the authorization code flow from the authorization response.
    ///
    /// `callback_url` is the full URL the authorization server redirected the
    /// user agent to, query included. Before any request is sent, the
    /// response is refused when:
    /// - `state` is missing or differs from [`Self::state`];
    /// - `iss` (RFC 9207) differs from the authorization server's `issuer`,
    ///   or is missing and
    ///   [required](Oid4vciClient::require_authorization_response_iss);
    /// - it is an error response, or has no `code`.
    ///
    /// Then exchanges the code at the token endpoint. Generates the Client
    /// Attestation PoP's and DPoP proof's `jti` by calling `jti` — at most
    /// once each, and only when needed. See [`Self::proceed`] for a version
    /// that generates them randomly.
    pub async fn proceed_with(
        self,
        http_client: &impl HttpClient,
        callback_url: &Uri,
        jti: impl Fn() -> String + Send + Clone + 'static,
    ) -> Result<CredentialToken<C::Profile>, ClientError> {
        let authorization_code = self.authorization_code(callback_url)?;

        let mut authorization_details = self
            .client
            .configure_token_request(&self.credential_offer)?;

        set_locations(
            &self.credential_offer.issuer_metadata,
            &mut authorization_details,
        );

        let token_endpoint = TokenEndpoint::new(
            &self.client,
            self.authorization_server_metadata
                .token_endpoint
                .as_deref()
                .ok_or(ClientError::MissingTokenEndpoint)?,
        );

        let response = token_endpoint
            .exchange_code(authorization_code, self.client_redirect_url)
            .with_authorization_details(&authorization_details)
            .with_pkce_verifier(&self.pkce_code_verifier)
            .with_resource(self.resource.as_deref())
            .with_client_attestation_with(&self.authorization_server_metadata, jti.clone())
            .with_dpop_with(None, None, jti)
            .send(&http_client)
            .await?;

        Ok(CredentialToken {
            credential_offer: self.credential_offer,
            authorization_server_metadata: self.authorization_server_metadata,
            requested_scope: self.requested_scope,
            response,
        })
    }

    /// Generates the Client Attestation PoP's and DPoP proof's `jti`
    /// randomly (requires the `rand` feature). See [`Self::proceed_with`]
    /// for a version that doesn't need one.
    #[cfg(feature = "rand")]
    pub async fn proceed(
        self,
        http_client: &impl HttpClient,
        callback_url: &Uri,
    ) -> Result<CredentialToken<C::Profile>, ClientError> {
        self.proceed_with(http_client, callback_url, crate::util::generate_jti)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Mutex};

    use open_auth2::{client::OAuth2ClientError, http, ClientIdBuf};
    use serde_json::{json, Value};

    use super::*;
    use crate::{client::CredentialTokenState, CredentialOffer};

    const ISSUER: &str = "https://issuer.example.com";
    const AS: &str = "https://as.example.com";

    type Params = HashMap<String, String>;

    fn uri(s: &str) -> UriBuf {
        UriBuf::new(s.as_bytes().to_vec()).unwrap()
    }

    fn jti() -> String {
        "jti".to_owned()
    }

    /// A credential issuer ([`ISSUER`]) and its authorization server, whose
    /// token and pushed authorization request endpoints are on another host
    /// (RFC 8414 allows it).
    struct MockHttp {
        authorization_server: &'static str,
        par: bool,
        iss_supported: bool,
        /// Form parameters of each POST request, by path.
        posts: Mutex<Vec<(String, Params)>>,
    }

    impl MockHttp {
        fn new(authorization_server: &'static str) -> Self {
            Self {
                authorization_server,
                par: false,
                iss_supported: false,
                posts: Mutex::default(),
            }
        }

        /// The parameters of the only POST request sent to `path`.
        fn post(&self, path: &str) -> Params {
            let posts = self.posts.lock().unwrap();
            let mut params = posts.iter().filter(|(p, _)| p == path).map(|(_, p)| p);
            let result = params.next().expect("no request").clone();
            assert!(params.next().is_none(), "several requests to {path}");
            result
        }

        fn issuer_metadata(&self) -> Value {
            let mut metadata = json!({
                "credential_issuer": ISSUER,
                "credential_endpoint": format!("{ISSUER}/credential"),
                "credential_configurations_supported": {
                    "PID": { "format": "dc+sd-jwt", "scope": "pid", "vct": "urn:pid" }
                },
            });
            if self.authorization_server != ISSUER {
                metadata["authorization_servers"] = json!([self.authorization_server]);
            }
            metadata
        }

        fn authorization_server_metadata(&self) -> Value {
            let mut metadata = json!({
                "issuer": self.authorization_server,
                "authorization_endpoint": format!("{}/authorize", self.authorization_server),
                "token_endpoint": "https://api.example.com/token",
                "authorization_response_iss_parameter_supported": self.iss_supported,
                "dpop_signing_alg_values_supported": ["ES256"],
            });
            if self.par {
                metadata["pushed_authorization_request_endpoint"] =
                    json!("https://api.example.com/par");
            }
            metadata
        }
    }

    impl HttpClient for MockHttp {
        async fn send(
            &self,
            request: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Vec<u8>>, OAuth2ClientError> {
            let path = request.uri().path().to_owned();
            if request.method() == http::Method::POST {
                let params = serde_urlencoded::from_bytes(request.body()).unwrap();
                self.posts.lock().unwrap().push((path.clone(), params));
            }

            let (status, body) = match path.as_str() {
                "/.well-known/openid-credential-issuer" => (200, self.issuer_metadata()),
                "/.well-known/oauth-authorization-server" => {
                    (200, self.authorization_server_metadata())
                }
                "/par" => (201, json!({ "request_uri": "urn:par:1", "expires_in": 60 })),
                "/token" => (200, json!({ "access_token": "t", "token_type": "Bearer" })),
                _ => panic!("unexpected request to {path}"),
            };

            Ok(http::Response::builder()
                .status(status)
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(&body).unwrap())
                .unwrap())
        }
    }

    fn client() -> SimpleOid4vciClient {
        SimpleOid4vciClient::new(ClientIdBuf::new("wallet".to_owned()).unwrap())
    }

    fn client_allowing_missing_iss(authorization_server: &str) -> SimpleOid4vciClient {
        client().with_authorization_servers_without_iss(vec![uri(authorization_server)])
    }

    /// Runs the flow up to the authorization request.
    async fn start(client: SimpleOid4vciClient, http: &MockHttp) -> WaitingForAuthorizationCode {
        let offer: CredentialOffer = serde_json::from_value(json!({
            "credential_offer": {
                "credential_issuer": ISSUER,
                "credential_configuration_ids": ["PID"],
                "grants": { "authorization_code": {} },
            }
        }))
        .unwrap();
        let offer = client.resolve_offer(http, offer).await.unwrap();
        match client.accept_offer_with(http, offer, jti).await.unwrap() {
            CredentialTokenState::RequiresAuthorizationCode(flow) => flow
                .proceed_with(http, uri("wallet://cb"), jti)
                .await
                .unwrap(),
            _ => panic!("expected the authorization code grant"),
        }
    }

    /// Completes the flow with a matching `state` and the given `iss`.
    async fn finish(
        flow: WaitingForAuthorizationCode,
        http: &MockHttp,
        iss: Option<&str>,
    ) -> Result<(), ClientError> {
        let state = flow.state().as_str().to_owned();
        let mut params = vec![("code", "c1"), ("state", &state)];
        params.extend(iss.map(|iss| ("iss", iss)));
        let query = serde_urlencoded::to_string(params).unwrap();
        flow.proceed_with(http, &uri(&format!("wallet://cb?{query}")), jti)
            .await
            .map(|_| ())
    }

    fn query(uri: &Uri) -> Params {
        serde_urlencoded::from_str(uri.query().unwrap().as_str()).unwrap()
    }

    #[tokio::test]
    async fn resource_omitted_when_issuer_is_its_own_authorization_server() {
        for par in [false, true] {
            let http = MockHttp {
                par,
                ..MockHttp::new(ISSUER)
            };
            let flow = start(client(), &http).await;
            assert_eq!(flow.resource, None);
            let authorization_request = if par {
                http.post("/par")
            } else {
                query(flow.redirect_url())
            };
            finish(flow, &http, Some(ISSUER)).await.unwrap();

            // `scope` shows that these are the request's own parameters.
            assert_eq!(authorization_request["scope"], "pid");
            assert!(!authorization_request.contains_key("resource"));
            assert_eq!(http.post("/token")["code"], "c1");
            assert!(!http.post("/token").contains_key("resource"));
        }
    }

    #[tokio::test]
    async fn resource_names_the_issuer_in_authorization_url_and_token_request() {
        let http = MockHttp::new(AS);
        let flow = start(client(), &http).await;
        let authorization_request = query(flow.redirect_url());
        finish(flow, &http, Some(AS)).await.unwrap();

        assert_eq!(authorization_request["scope"], "pid");
        assert_eq!(authorization_request["resource"], ISSUER);
        assert_eq!(http.post("/token")["code"], "c1");
        assert_eq!(http.post("/token")["resource"], ISSUER);
    }

    #[tokio::test]
    async fn resource_names_the_issuer_in_pushed_authorization_request() {
        let http = MockHttp {
            par: true,
            ..MockHttp::new(AS)
        };
        let flow = start(client(), &http).await;
        assert_eq!(query(flow.redirect_url())["request_uri"], "urn:par:1");
        finish(flow, &http, Some(AS)).await.unwrap();

        assert_eq!(http.post("/par")["scope"], "pid");
        assert_eq!(http.post("/par")["resource"], ISSUER);
        assert_eq!(http.post("/token")["resource"], ISSUER);
    }

    #[tokio::test]
    async fn missing_iss_accepted_from_listed_authorization_server() {
        let http = MockHttp::new(AS);
        let flow = start(client_allowing_missing_iss(AS), &http).await;
        finish(flow, &http, None).await.unwrap();
        assert_eq!(http.post("/token")["code"], "c1");
    }

    /// The list names authorization servers, as exact strings: not the
    /// credential issuer, and not a similar identifier.
    #[tokio::test]
    async fn missing_iss_refused_from_unlisted_authorization_server() {
        for client in [
            client(),
            client_allowing_missing_iss("https://other.example.com"),
            client_allowing_missing_iss(ISSUER),
            client_allowing_missing_iss(&format!("{AS}/")),
            client_allowing_missing_iss("HTTPS://as.example.com"),
        ] {
            let http = MockHttp::new(AS);
            let flow = start(client, &http).await;
            let result = finish(flow, &http, None).await;
            assert!(
                matches!(&result, Err(ClientError::MissingIssuer { expected }) if expected == AS),
                "{result:?}"
            );
            assert!(http.posts.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn listed_authorization_server_must_send_iss_it_advertises() {
        let http = MockHttp {
            iss_supported: true,
            ..MockHttp::new(AS)
        };
        let flow = start(client_allowing_missing_iss(AS), &http).await;
        assert!(matches!(
            finish(flow, &http, None).await,
            Err(ClientError::MissingIssuer { .. })
        ));
        assert!(http.posts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn wrong_iss_refused_from_listed_authorization_server() {
        let http = MockHttp::new(AS);
        let flow = start(client_allowing_missing_iss(AS), &http).await;
        assert!(matches!(
            finish(flow, &http, Some("https://other.example.com")).await,
            Err(ClientError::IssuerMismatch { found, .. }) if found == "https://other.example.com"
        ));
        assert!(http.posts.lock().unwrap().is_empty());
    }
}
