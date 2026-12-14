use std::{borrow::Cow, marker::PhantomData};

use iref::{Uri, UriBuf};
use oauth2::{
    basic::{BasicErrorResponse, BasicRevocationErrorResponse, BasicTokenIntrospectionResponse},
    http::{Method, StatusCode},
    url::Url,
    AccessToken, AsyncHttpClient, AuthorizationCode, ClientId, CsrfToken, EndpointNotSet,
    EndpointSet, HttpRequest, HttpResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    Scope, StandardRevocableToken, SyncHttpClient, TokenResponse,
};

use crate::{
    authorization::{
        authorization_details::{
            CredentialAuthorizationDetailsRequest, CredentialAuthorizationParams,
            TokenRequestAuthorizationDetails,
        },
        callback::check_authorization_response,
        pre_authorized_code::PreAuthorizedCodeClient,
        pushed_authorization::OAuth2PushAuthorizationClient,
        request::Oid4vciAuthorizationRequest,
        server::AuthorizationServerMetadata,
        token::{self, CredentialTokenResponse},
    },
    issuer::{
        metadata::{CredentialConfiguration, CredentialFormatMetadata},
        CredentialIssuerMetadata,
    },
    nonce::NonceResponse,
    offer::{
        AuthorizationCodeGrant, CredentialOfferError, CredentialOfferParameters,
        PreAuthorizedCodeGrant, TxCodeDefinition,
    },
    profile::{
        ProfileCredentialAuthorizationDetailsRequest,
        ProfileCredentialAuthorizationDetailsResponse, ProfileCredentialIssuerMetadata,
        ProfileCredentialResponse,
    },
    proof::Proofs,
    request::{CredentialOrConfigurationId, CredentialOrConfigurationIdRef, CredentialRequest},
    util::{
        discoverable::Discoverable,
        http::{check_content_type, HttpError, MIME_TYPE_JSON},
    },
    CredentialOffer, Profile, StandardProfile,
};

/// OID4VCI client.
///
/// Unless you need custom ways of configuring authorization and token requests,
/// you probably want to use the [`SimpleOid4vciClient`] implementation
/// directly.
pub trait Oid4vciClient: Clone {
    /// OID4VCI profile.
    type Profile: Profile;

    /// Returns the OAuth2 client identifier.
    fn client_id(&self) -> &ClientId;

    /// Whether an authorization response from this authorization server is
    /// refused when it has no `iss` (RFC 9207).
    ///
    /// Defaults to `true`. Metadata that sets
    /// `authorization_response_iss_parameter_supported` makes `iss` required
    /// whatever this returns, and an `iss` that is present is always checked.
    ///
    /// The credential issuer chooses the authorization server, and `iss` is
    /// what ties the response to that server rather than to another one (RFC
    /// 9700 §4.4). Returning `false` gives up this mix-up protection for flows
    /// with the given server, and nothing else in this library replaces it. Do
    /// it only for servers you trust that don't send `iss`, by comparing
    /// `issuer`, which discovery has checked (RFC 8414 §3.3); the other
    /// metadata is the server's own claim.
    ///
    /// For those servers, use the other defense of RFC 9700 §4.4.2: give each
    /// authorization server its own redirect URI, and before calling
    /// [`WaitingForAuthorizationCode::proceed_async`], check that the response
    /// arrived on the one given to this server. This library does not compare
    /// the two.
    fn require_authorization_response_iss(
        &self,
        _authorization_server_metadata: &AuthorizationServerMetadata,
    ) -> bool {
        true
    }

    /// Configures the credentials requested for issuance in an Authorization
    /// Request.
    ///
    /// Implementors do not need to set the `locations` value of the
    /// authorization details manually.
    fn configure_authorization_request(
        &self,
        offer: &ResolvedCredentialOffer<Self::Profile>,
        _authorization_server_metadata: &AuthorizationServerMetadata,
    ) -> Result<CredentialRequestConfiguration<Self::Profile>, ClientError> {
        let mut result = CredentialRequestConfiguration::default();

        for id in &offer.params.credential_configuration_ids {
            if let Some(conf) = offer
                .issuer_metadata
                .credential_configurations_supported
                .get(id)
            {
                if let Some(scope) = &conf.scope {
                    result.scopes.push(scope.clone());
                }
            }
        }

        Ok(result)
    }

    /// Configures the credential requested for issuance in a Token Request.
    ///
    /// Implementors do not need to set the `locations` value of the
    /// authorization details manually.
    fn configure_token_request(
        &self,
        _offer: &ResolvedCredentialOffer<Self::Profile>,
    ) -> Result<Vec<ProfileCredentialAuthorizationDetailsRequest<Self::Profile>>, ClientError> {
        Ok(Vec::new())
    }

    /// Selects the preferred grant.
    ///
    /// The default implementation favors the `pre_authorized_code` grant.
    fn select_grant<'a>(
        &self,
        credential_offer: &'a CredentialOfferParameters,
    ) -> Result<GrantSelection<'a>, ClientError> {
        credential_offer
            .grants
            .pre_authorized_code
            .as_ref()
            .map(Cow::Borrowed)
            .map(GrantSelection::PreAuthorizedCode)
            .or_else(|| {
                credential_offer
                    .grants
                    .authorization_code
                    .as_ref()
                    .map(Cow::Borrowed)
                    .map(GrantSelection::AuthorizationCode)
            })
            .ok_or(ClientError::MissingGrant)
    }

    /// Resolves a credential offer, fetching its parameter and issuer metadata.
    #[allow(async_fn_in_trait)]
    async fn resolve_offer_async<C>(
        &self,
        http_client: &C,
        credential_offer: CredentialOffer,
    ) -> Result<ResolvedCredentialOffer<Self::Profile>, ClientError>
    where
        C: ?Sized + for<'c> AsyncHttpClient<'c>,
    {
        let params = credential_offer.resolve_async(http_client).await?;

        let issuer_metadata =
            CredentialIssuerMetadata::<<Self::Profile as Profile>::FormatMetadata>::discover_async(
                http_client,
                &params.credential_issuer,
            )
            .await?;

        Ok(ResolvedCredentialOffer {
            params,
            issuer_metadata,
        })
    }

    /// Resolves a credential offer, fetching its parameter and issuer metadata.
    fn resolve_offer(
        &self,
        http_client: &(impl ?Sized + SyncHttpClient),
        credential_offer: CredentialOffer,
    ) -> Result<ResolvedCredentialOffer<Self::Profile>, ClientError> {
        let params = credential_offer.resolve(http_client)?;

        let issuer_metadata =
            CredentialIssuerMetadata::<<Self::Profile as Profile>::FormatMetadata>::discover(
                http_client,
                &params.credential_issuer,
            )?;

        Ok(ResolvedCredentialOffer {
            params,
            issuer_metadata,
        })
    }

    /// Process a credential offer.
    #[allow(async_fn_in_trait)]
    async fn accept_offer_async<C>(
        &self,
        http_client: &C,
        credential_offer: ResolvedCredentialOffer<Self::Profile>,
    ) -> Result<CredentialTokenState<Self>, ClientError>
    where
        C: ?Sized + for<'c> AsyncHttpClient<'c>,
    {
        match self.select_grant(&credential_offer.params)? {
            GrantSelection::AuthorizationCode(grant) => {
                let authorization_server_url = select_authorization_server(
                    grant.authorization_server.as_deref(),
                    &credential_offer.params.credential_issuer,
                    &credential_offer.issuer_metadata.authorization_servers,
                )?;

                let authorization_server_metadata = AuthorizationServerMetadata::discover_async(
                    http_client,
                    authorization_server_url,
                )
                .await?;

                let issuer_state = grant.issuer_state.clone();

                Ok(CredentialTokenState::RequiresAuthorizationCode(
                    AuthorizationCodeRequired {
                        client: self.clone(),
                        credential_offer,
                        issuer_state,
                        authorization_server_metadata,
                    },
                ))
            }
            GrantSelection::PreAuthorizedCode(grant) => {
                let authorization_server_url = select_authorization_server(
                    grant.authorization_server.as_deref(),
                    &credential_offer.params.credential_issuer,
                    &credential_offer.issuer_metadata.authorization_servers,
                )?;

                let authorization_server_metadata = AuthorizationServerMetadata::discover_async(
                    http_client,
                    authorization_server_url,
                )
                .await?;

                let oauth2_client: OAuth2PreAuthClient<Self::Profile> =
                    oauth2::Client::new(self.client_id().clone())
                        .set_token_uri(authorization_server_metadata.token_endpoint);

                match grant.tx_code.clone() {
                    Some(tx_code_definition) => {
                        let pre_authorized_code = grant.pre_authorized_code.clone();

                        Ok(CredentialTokenState::RequiresTxCode(TxCodeRequired {
                            credential_offer,
                            oauth2_client,
                            pre_authorized_code,
                            tx_code_definition,
                        }))
                    }
                    None => {
                        let mut authorization_details =
                            self.configure_token_request(&credential_offer)?;

                        set_locations(
                            &credential_offer.issuer_metadata,
                            &mut authorization_details,
                        );

                        let response = oauth2_client
                            .exchange_pre_authorized_code(&grant.pre_authorized_code)
                            .set_anonymous_client_if(
                                authorization_server_metadata
                                    .pre_authorized_grant_anonymous_access_supported,
                            )
                            .set_authorization_details(&authorization_details)
                            .request_async(http_client)
                            .await
                            .map_err(|_| ClientError::Authorization)?;

                        Ok(CredentialTokenState::Ready(CredentialToken {
                            credential_offer,
                            requested_scopes: Vec::new(),
                            response,
                        }))
                    }
                }
            }
        }
    }

    /// Process a credential offer.
    fn accept_offer(
        &self,
        http_client: &impl SyncHttpClient,
        credential_offer: ResolvedCredentialOffer<Self::Profile>,
    ) -> Result<CredentialTokenState<Self>, ClientError> {
        match self.select_grant(&credential_offer.params)? {
            GrantSelection::AuthorizationCode(grant) => {
                let authorization_server_url = select_authorization_server(
                    grant.authorization_server.as_deref(),
                    &credential_offer.params.credential_issuer,
                    &credential_offer.issuer_metadata.authorization_servers,
                )?;

                let authorization_server_metadata =
                    AuthorizationServerMetadata::discover(http_client, authorization_server_url)?;

                let issuer_state = grant.issuer_state.clone();

                Ok(CredentialTokenState::RequiresAuthorizationCode(
                    AuthorizationCodeRequired {
                        client: self.clone(),
                        credential_offer,
                        issuer_state,
                        authorization_server_metadata,
                    },
                ))
            }
            GrantSelection::PreAuthorizedCode(grant) => {
                let authorization_server_url = select_authorization_server(
                    grant.authorization_server.as_deref(),
                    &credential_offer.params.credential_issuer,
                    &credential_offer.issuer_metadata.authorization_servers,
                )?;

                let authorization_server_metadata =
                    AuthorizationServerMetadata::discover(http_client, authorization_server_url)?;

                let oauth2_client: OAuth2PreAuthClient<Self::Profile> =
                    oauth2::Client::new(self.client_id().clone())
                        .set_token_uri(authorization_server_metadata.token_endpoint);

                match grant.tx_code.clone() {
                    Some(tx_code_definition) => {
                        let pre_authorized_code = grant.pre_authorized_code.clone();

                        Ok(CredentialTokenState::RequiresTxCode(TxCodeRequired {
                            credential_offer,
                            oauth2_client,
                            pre_authorized_code,
                            tx_code_definition,
                        }))
                    }
                    None => {
                        let mut authorization_details =
                            self.configure_token_request(&credential_offer)?;

                        set_locations(
                            &credential_offer.issuer_metadata,
                            &mut authorization_details,
                        );

                        let response = oauth2_client
                            .exchange_pre_authorized_code(&grant.pre_authorized_code)
                            .set_anonymous_client_if(
                                authorization_server_metadata
                                    .pre_authorized_grant_anonymous_access_supported,
                            )
                            .set_authorization_details(&authorization_details)
                            .request(http_client)
                            .map_err(|_| ClientError::Authorization)?;

                        Ok(CredentialTokenState::Ready(CredentialToken {
                            credential_offer,
                            requested_scopes: Vec::new(),
                            response,
                        }))
                    }
                }
            }
        }
    }

    #[allow(async_fn_in_trait)]
    async fn exchange_credential_async<H>(
        &self,
        http_client: &H,
        token: &CredentialToken<Self::Profile>,
        credential: CredentialOrConfigurationId,
        proofs: Option<Proofs>,
    ) -> Result<ProfileCredentialResponse<Self::Profile>, ClientError>
    where
        H: ?Sized + for<'c> AsyncHttpClient<'c>,
        <Self::Profile as Profile>::RequestParams: Default,
    {
        self.exchange_credential_with_async(
            http_client,
            token,
            credential,
            proofs,
            Default::default(),
        )
        .await
    }

    #[allow(async_fn_in_trait)]
    async fn exchange_credential_with_async<H>(
        &self,
        http_client: &H,
        token: &CredentialToken<Self::Profile>,
        credential: CredentialOrConfigurationId,
        proofs: Option<Proofs>,
        params: <Self::Profile as Profile>::RequestParams,
    ) -> Result<ProfileCredentialResponse<Self::Profile>, ClientError>
    where
        H: ?Sized + for<'c> AsyncHttpClient<'c>,
    {
        let request = CredentialRequest {
            credential,
            proofs,
            credential_response_encryption: None, // TODO support encryption
            params,
        };

        request
            .send_async(
                http_client,
                &token.credential_offer.issuer_metadata.credential_endpoint,
                token.get(),
            )
            .await
            .map_err(Into::into)
    }

    /// Exchange a Credential Token against one or more Credential(s).
    fn exchange_credential(
        &self,
        http_client: &impl SyncHttpClient,
        token: &CredentialToken<Self::Profile>,
        credential: CredentialOrConfigurationId,
        proofs: Option<Proofs>,
    ) -> Result<ProfileCredentialResponse<Self::Profile>, ClientError>
    where
        <Self::Profile as Profile>::RequestParams: Default,
    {
        self.exchange_credential_with(http_client, token, credential, proofs, Default::default())
    }

    /// Exchange a Credential Token against one or more Credential(s), with
    /// custom request parameters.
    fn exchange_credential_with(
        &self,
        http_client: &impl SyncHttpClient,
        token: &CredentialToken<Self::Profile>,
        credential: CredentialOrConfigurationId,
        proofs: Option<Proofs>,
        params: <Self::Profile as Profile>::RequestParams,
    ) -> Result<ProfileCredentialResponse<Self::Profile>, ClientError> {
        let request = CredentialRequest {
            credential,
            proofs,
            credential_response_encryption: None, // TODO support encryption
            params,
        };

        request
            .send(
                http_client,
                &token.credential_offer.issuer_metadata.credential_endpoint,
                token.get(),
            )
            .map_err(Into::into)
    }
}

fn set_locations<F, C>(
    issuer_metadata: &CredentialIssuerMetadata<F>,
    authorization_details: &mut [CredentialAuthorizationDetailsRequest<C>],
) where
    F: CredentialFormatMetadata,
    C: CredentialAuthorizationParams,
{
    if !issuer_metadata.authorization_servers.is_empty() {
        for d in authorization_details {
            if !d.locations.contains(&issuer_metadata.credential_issuer) {
                d.locations.push(issuer_metadata.credential_issuer.clone());
            }
        }
    }
}

/// Selected grant.
pub enum GrantSelection<'a> {
    /// Authorization Code Flow.
    ///
    /// See: <https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-authorization-code-flow>
    AuthorizationCode(Cow<'a, AuthorizationCodeGrant>),

    /// Pre-Authorized Code Flow.
    ///
    /// See: <https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-pre-authorized-code-flow>
    PreAuthorizedCode(Cow<'a, PreAuthorizedCodeGrant>),
}

/// Credential selection configuration in an Authorization Request.
pub struct CredentialRequestConfiguration<P: Profile> {
    /// Request credential by configuration and parameters.
    pub authorization_details: Vec<ProfileCredentialAuthorizationDetailsRequest<P>>,

    /// Request credential by scope.
    ///
    /// Credential Issuers *must* ignore unknown scope values in a request.
    pub scopes: Vec<Scope>,
}

impl<P: Profile> Default for CredentialRequestConfiguration<P> {
    fn default() -> Self {
        Self {
            authorization_details: Vec::new(),
            scopes: Vec::new(),
        }
    }
}

/// Resolved Credential Offer.
///
/// Contains the credential offer parameters and issuer metadata, fetched from
/// the initial offer.
///
/// Can be used with [`Oid4vciClient::accept_offer`] to get a
/// [`CredentialToken`].
#[derive(Debug)]
pub struct ResolvedCredentialOffer<P: Profile = StandardProfile> {
    pub params: CredentialOfferParameters,
    pub issuer_metadata: ProfileCredentialIssuerMetadata<P>,
}

impl<P: Profile> Clone for ResolvedCredentialOffer<P> {
    fn clone(&self) -> Self {
        Self {
            params: self.params.clone(),
            issuer_metadata: self.issuer_metadata.clone(),
        }
    }
}

/// Credential Token.
///
/// Stores the necessary information to query a credential through the
/// [`Oid4vciClient::query_credential`] method.
///
/// You can use the [`Self::get_nonce`] method to query a nonce value from the
/// server, to use with proof of possessions.
pub struct CredentialToken<P: Profile = StandardProfile> {
    credential_offer: ResolvedCredentialOffer<P>,
    requested_scopes: Vec<Scope>,
    response: CredentialTokenResponse<<P as Profile>::AuthorizationParams>,
}

impl<P: Profile> CredentialToken<P> {
    pub fn get(&self) -> &AccessToken {
        self.response.access_token()
    }

    pub fn credential_issuer(&self) -> &Uri {
        &self.credential_offer.params.credential_issuer
    }

    pub fn credential_offer(&self) -> &ResolvedCredentialOffer<P> {
        &self.credential_offer
    }

    pub fn scopes(&self) -> &[Scope] {
        self.response
            .scopes()
            .map(Vec::as_slice)
            .unwrap_or(&self.requested_scopes)
    }

    pub fn authorization_details(&self) -> &[ProfileCredentialAuthorizationDetailsResponse<P>] {
        &self.response.extra_fields().authorization_details
    }

    /// Returns the configuration behind the given credential or configuration
    /// id.
    pub fn credential_configuration_id<'a>(
        &'a self,
        credential: impl Into<CredentialOrConfigurationIdRef<'a>>,
    ) -> Option<&'a str> {
        match credential.into() {
            CredentialOrConfigurationIdRef::Credential(id) => self
                .response
                .extra_fields()
                .authorization_details
                .iter()
                .find_map(|details| {
                    details
                        .credential_identifiers
                        .iter()
                        .any(|cid| cid == id)
                        .then_some(details.credential_configuration_id.as_str())
                }),
            CredentialOrConfigurationIdRef::Configuration(id) => Some(id),
        }
    }

    /// Returns the configuration behind the given credential or configuration
    /// id.
    pub fn credential_configuration<'a>(
        &'a self,
        credential: impl Into<CredentialOrConfigurationIdRef<'a>>,
    ) -> Option<(&'a str, &'a CredentialConfiguration<P::FormatMetadata>)> {
        self.credential_configuration_id(credential).and_then(|id| {
            self.credential_offer
                .issuer_metadata
                .credential_configurations_supported
                .get(id)
                .map(|conf| (id, conf))
        })
    }

    /// Returns the credential format of the given credential or configuration.
    pub fn credential_format<'a>(
        &'a self,
        credential: impl Into<CredentialOrConfigurationIdRef<'a>>,
    ) -> Option<P::Format> {
        self.credential_configuration(credential)
            .map(|(_, conf)| conf.format.id())
    }

    pub fn default_credential_id(&self) -> Result<CredentialOrConfigurationId, ClientError> {
        match self.authorization_details() {
            [] => match self
                .credential_offer
                .params
                .credential_configuration_ids
                .as_slice()
            {
                [id] => Ok(CredentialOrConfigurationId::Configuration(id.clone())),
                _ => Err(ClientError::AmbiguousCredentialOffer),
            },
            [details] => match details.credential_identifiers.as_slice() {
                [id] => Ok(CredentialOrConfigurationId::Credential(id.clone())),
                _ => Err(ClientError::AmbiguousCredentialOffer),
            },
            _ => Err(ClientError::AmbiguousCredentialOffer),
        }
    }

    pub async fn get_nonce_async<C>(&self, http_client: &C) -> Result<Option<String>, ClientError>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        match self.nonce_request() {
            Some((uri, request)) => {
                let response = http_client
                    .call(request)
                    .await
                    .map_err(HttpError::query(uri))?;
                self.process_nonce_response(uri, response)
                    .map(|r| Some(r.c_nonce))
                    .map_err(Into::into)
            }
            None => Ok(None),
        }
    }

    pub fn get_nonce<C>(&self, http_client: &C) -> Result<Option<String>, ClientError>
    where
        C: SyncHttpClient,
    {
        match self.nonce_request() {
            Some((uri, request)) => {
                let response = http_client.call(request).map_err(HttpError::query(uri))?;
                self.process_nonce_response(uri, response)
                    .map(|r| Some(r.c_nonce))
                    .map_err(Into::into)
            }
            None => Ok(None),
        }
    }

    fn nonce_request(&self) -> Option<(&Uri, HttpRequest)> {
        let url = self
            .credential_offer
            .issuer_metadata
            .nonce_endpoint
            .as_deref()?;
        let mut request = HttpRequest::new(Vec::new());
        *request.method_mut() = Method::POST;
        *request.uri_mut() = url.as_str().parse().unwrap();
        Some((url, request))
    }

    fn process_nonce_response(
        &self,
        uri: &Uri,
        response: HttpResponse,
    ) -> Result<NonceResponse, HttpError> {
        let status = response.status();
        if status != StatusCode::OK {
            return Err(HttpError::ServerError(uri.to_owned(), status));
        }

        check_content_type(uri, response.headers(), MIME_TYPE_JSON)?;
        serde_json::from_slice(response.body()).map_err(HttpError::json(uri))
    }
}

/// Credential Token State.
///
/// When querying a Credential Authorization Token to the Authorization Server,
/// it may ask for further authentication. This can be either querying an
/// Authorization Code, or a Transaction Code for Pre-Authorized Code grants.
/// If the Pre-Authorized Code grant doesn't require a Transaction Code, the
/// token will directly be `Ready`.
pub enum CredentialTokenState<C: Oid4vciClient = SimpleOid4vciClient> {
    /// Credential Token requires an Authorization Code.
    RequiresAuthorizationCode(AuthorizationCodeRequired<C>),

    /// Credential Token requires a Transaction Code.
    RequiresTxCode(TxCodeRequired<C::Profile>),

    /// Credential Token is ready.
    Ready(CredentialToken<C::Profile>),
}

pub struct TxCodeRequired<P: Profile = StandardProfile> {
    credential_offer: ResolvedCredentialOffer<P>,
    oauth2_client: OAuth2PreAuthClient<P>,
    pre_authorized_code: String,
    tx_code_definition: TxCodeDefinition,
}

impl<P: Profile> TxCodeRequired<P> {
    pub fn tx_code_definition(&self) -> &TxCodeDefinition {
        &self.tx_code_definition
    }

    pub async fn proceed_async<'c>(
        self,
        http_client: &'c impl AsyncHttpClient<'c>,
        tx_code: &str,
    ) -> Result<CredentialToken<P>, ClientError> {
        let response = self
            .oauth2_client
            .exchange_pre_authorized_code(&self.pre_authorized_code)
            .set_tx_code(tx_code)
            .request_async(http_client)
            .await
            .map_err(|_| ClientError::Authorization)?;

        Ok(CredentialToken {
            credential_offer: self.credential_offer,
            requested_scopes: Vec::new(),
            response,
        })
    }

    pub fn proceed(
        self,
        http_client: &impl SyncHttpClient,
        tx_code: &str,
    ) -> Result<CredentialToken<P>, ClientError> {
        let response = self
            .oauth2_client
            .exchange_pre_authorized_code(&self.pre_authorized_code)
            .set_tx_code(tx_code)
            .request(http_client)
            .map_err(|_| ClientError::Authorization)?;

        Ok(CredentialToken {
            credential_offer: self.credential_offer,
            requested_scopes: Vec::new(),
            response,
        })
    }
}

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
    authorization_server_metadata: AuthorizationServerMetadata,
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

    pub async fn proceed_async<'c>(
        self,
        http_client: &'c impl AsyncHttpClient<'c>,
        redirect_url: RedirectUrl,
    ) -> Result<WaitingForAuthorizationCode<C>, ClientError> {
        let (pkce_code_challenge, pkce_code_verifier) = PkceCodeChallenge::new_random_sha256();
        let resource = self.resource();
        let iss_required = iss_required(
            self.client
                .require_authorization_response_iss(&self.authorization_server_metadata),
            &self.authorization_server_metadata,
        );

        let mut configuration = self.client.configure_authorization_request(
            &self.credential_offer,
            &self.authorization_server_metadata,
        )?;

        let oauth2_client: OAuth2AuthCodeClient<C::Profile> =
            oauth2::Client::new(self.client.client_id().clone())
                .set_redirect_uri(redirect_url)
                .set_auth_uri(
                    self.authorization_server_metadata
                        .authorization_endpoint
                        .ok_or(ClientError::MissingAuthorizationEndpoint)?,
                )
                .set_token_uri(self.authorization_server_metadata.token_endpoint);

        set_locations(
            &self.credential_offer.issuer_metadata,
            &mut configuration.authorization_details,
        );

        let (redirect_url, state) = match &self
            .authorization_server_metadata
            .pushed_authorization_request_endpoint
        {
            Some(par_endpoint_url) => {
                oauth2_client
                    .push_authorize_url(par_endpoint_url, CsrfToken::new_random)
                    .add_scopes(configuration.scopes.iter().cloned())
                    .set_authorization_details(configuration.authorization_details)
                    .set_issuer_state_option(self.issuer_state.as_deref())
                    .set_resource_option(resource.as_deref())
                    .set_pkce_challenge(pkce_code_challenge)
                    .request_async(http_client)
                    .await?
            }
            None => oauth2_client
                .authorize_url(CsrfToken::new_random)
                .add_scopes(configuration.scopes.iter().cloned())
                .set_authorization_details(configuration.authorization_details)
                .set_issuer_state_option(self.issuer_state.as_deref())
                .set_resource_option(resource.as_deref())
                .set_pkce_challenge(pkce_code_challenge)
                .url(),
        };

        Ok(WaitingForAuthorizationCode {
            client: self.client,
            oauth2_client,
            credential_offer: self.credential_offer,
            requested_scopes: configuration.scopes,
            pkce_code_verifier,
            redirect_url,
            state,
            iss_required,
            authorization_server_issuer: self.authorization_server_metadata.issuer,
            resource,
        })
    }

    pub fn proceed(
        self,
        http_client: &impl SyncHttpClient,
        redirect_url: RedirectUrl,
    ) -> Result<WaitingForAuthorizationCode<C>, ClientError> {
        let (pkce_code_challenge, pkce_code_verifier) = PkceCodeChallenge::new_random_sha256();
        let resource = self.resource();
        let iss_required = iss_required(
            self.client
                .require_authorization_response_iss(&self.authorization_server_metadata),
            &self.authorization_server_metadata,
        );

        let mut configuration = self.client.configure_authorization_request(
            &self.credential_offer,
            &self.authorization_server_metadata,
        )?;

        let oauth2_client: OAuth2AuthCodeClient<C::Profile> =
            oauth2::Client::new(self.client.client_id().clone())
                .set_redirect_uri(redirect_url)
                .set_auth_uri(
                    self.authorization_server_metadata
                        .authorization_endpoint
                        .ok_or(ClientError::MissingAuthorizationEndpoint)?,
                )
                .set_token_uri(self.authorization_server_metadata.token_endpoint);

        set_locations(
            &self.credential_offer.issuer_metadata,
            &mut configuration.authorization_details,
        );

        let (redirect_url, state) = match &self
            .authorization_server_metadata
            .pushed_authorization_request_endpoint
        {
            Some(par_endpoint_url) => oauth2_client
                .push_authorize_url(par_endpoint_url, CsrfToken::new_random)
                .add_scopes(configuration.scopes.iter().cloned())
                .set_authorization_details(configuration.authorization_details)
                .set_issuer_state_option(self.issuer_state.as_deref())
                .set_resource_option(resource.as_deref())
                .set_pkce_challenge(pkce_code_challenge)
                .request(http_client)?,
            None => oauth2_client
                .authorize_url(CsrfToken::new_random)
                .add_scopes(configuration.scopes.iter().cloned())
                .set_authorization_details(configuration.authorization_details)
                .set_issuer_state_option(self.issuer_state.as_deref())
                .set_resource_option(resource.as_deref())
                .set_pkce_challenge(pkce_code_challenge)
                .url(),
        };

        Ok(WaitingForAuthorizationCode {
            client: self.client,
            oauth2_client,
            credential_offer: self.credential_offer,
            requested_scopes: configuration.scopes,
            pkce_code_verifier,
            redirect_url,
            state,
            iss_required,
            authorization_server_issuer: self.authorization_server_metadata.issuer,
            resource,
        })
    }
}

/// Waiting for an Authorization Code.
///
/// Holds the necessary information to proceed with the Credential Request when
/// the authorization response (the callback URL) is received.
pub struct WaitingForAuthorizationCode<C: Oid4vciClient = SimpleOid4vciClient> {
    client: C,
    credential_offer: ResolvedCredentialOffer<C::Profile>,
    oauth2_client: OAuth2AuthCodeClient<C::Profile>,
    requested_scopes: Vec<Scope>,
    pkce_code_verifier: PkceCodeVerifier,
    redirect_url: Url,
    state: CsrfToken,
    authorization_server_issuer: UriBuf,
    iss_required: bool,
    resource: Option<String>,
}

impl<C: Oid4vciClient> WaitingForAuthorizationCode<C> {
    pub fn redirect_url(&self) -> &Url {
        &self.redirect_url
    }

    pub fn state(&self) -> &CsrfToken {
        &self.state
    }

    /// Checks the authorization response and returns its authorization code.
    ///
    /// `callback_url` is the full URL the authorization server redirected the
    /// user agent to. See [`Self::proceed_async`] for the checks.
    pub fn authorization_code(&self, callback_url: &Url) -> Result<AuthorizationCode, ClientError> {
        check_authorization_response(
            callback_url,
            self.state.secret(),
            self.authorization_server_issuer.as_str(),
            self.iss_required,
        )
        .map(AuthorizationCode::new)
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
    /// Then exchanges the code at the token endpoint.
    pub async fn proceed_async<H>(
        self,
        http_client: &H,
        callback_url: &Url,
    ) -> Result<CredentialToken<C::Profile>, ClientError>
    where
        H: for<'c> AsyncHttpClient<'c>,
    {
        let authorization_code = self.authorization_code(callback_url)?;

        let mut authorization_details = self
            .client
            .configure_token_request(&self.credential_offer)?;

        set_locations(
            &self.credential_offer.issuer_metadata,
            &mut authorization_details,
        );

        let mut request = self
            .oauth2_client
            .exchange_code(authorization_code)
            .set_authorization_details(&authorization_details)
            .set_pkce_verifier(self.pkce_code_verifier);
        if let Some(resource) = &self.resource {
            request = request.add_extra_param("resource", resource);
        }

        let response = request
            .request_async(http_client)
            .await
            .map_err(|_| ClientError::Authorization)?;

        Ok(CredentialToken {
            credential_offer: self.credential_offer,
            requested_scopes: self.requested_scopes,
            response,
        })
    }

    /// Completes the authorization code flow from the authorization response.
    ///
    /// See [`Self::proceed_async`].
    pub fn proceed<H>(
        self,
        http_client: &H,
        callback_url: &Url,
    ) -> Result<CredentialToken<C::Profile>, ClientError>
    where
        H: SyncHttpClient,
    {
        let authorization_code = self.authorization_code(callback_url)?;

        let mut authorization_details = self
            .client
            .configure_token_request(&self.credential_offer)?;

        set_locations(
            &self.credential_offer.issuer_metadata,
            &mut authorization_details,
        );

        let mut request = self
            .oauth2_client
            .exchange_code(authorization_code)
            .set_authorization_details(&authorization_details)
            .set_pkce_verifier(self.pkce_code_verifier);
        if let Some(resource) = &self.resource {
            request = request.add_extra_param("resource", resource);
        }

        let response = request
            .request(http_client)
            .map_err(|_| ClientError::Authorization)?;

        Ok(CredentialToken {
            credential_offer: self.credential_offer,
            requested_scopes: self.requested_scopes,
            response,
        })
    }
}

/// Whether an authorization response must carry `iss` (RFC 9207): when the
/// client requires it (see [`Oid4vciClient::require_authorization_response_iss`])
/// or when the authorization server metadata advertises it.
fn iss_required(client_requires_iss: bool, metadata: &AuthorizationServerMetadata) -> bool {
    client_requires_iss || iss_parameter_supported(metadata)
}

/// Whether the authorization server metadata sets
/// `authorization_response_iss_parameter_supported` (RFC 9207 §3).
fn iss_parameter_supported(metadata: &AuthorizationServerMetadata) -> bool {
    metadata
        .additional_fields()
        .get("authorization_response_iss_parameter_supported")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Client error.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Error with the credential offer.
    #[error(transparent)]
    CredentialOffer(#[from] CredentialOfferError),

    /// The credential offer doesn't have any grant, and the client doesn't
    /// have any built-in grant.
    #[error("missing grant")]
    MissingGrant,

    #[error(transparent)]
    Http(#[from] HttpError),

    #[error("missing authorization server")]
    MissingAuthorizationServer,

    #[error("ambiguous authorization server")]
    AmbiguousAuthorizationServer,

    #[error("invalid authorization server")]
    InvalidAuthorizationServer,

    #[error("missing authorization endpoint")]
    MissingAuthorizationEndpoint,

    #[error("authorization failed")]
    Authorization,

    /// The authorization response `state` is missing or does not match the
    /// authorization request.
    #[error("authorization response state mismatch")]
    StateMismatch,

    /// The authorization response has no `iss` (RFC 9207), and this
    /// authorization server must send it (see
    /// [`Oid4vciClient::require_authorization_response_iss`]). `expected` is
    /// the authorization server's `issuer`.
    #[error("authorization response has no `iss` (expected `{expected}`)")]
    MissingIssuer { expected: String },

    /// The authorization response `iss` is not the authorization server's
    /// `issuer`.
    #[error("authorization response issuer mismatch (expected `{expected}`, found `{found}`)")]
    IssuerMismatch { expected: String, found: String },

    /// The authorization server returned an error response.
    #[error("authorization denied: {error}")]
    AuthorizationDenied {
        error: String,
        description: Option<String>,
    },

    #[error("missing authorization code")]
    MissingAuthorizationCode,

    #[error("invalid authorization response: {0}")]
    InvalidAuthorizationResponse(String),

    /// The wallet is lost and doesn't know what credential to pick.
    #[error("ambiguous credential offer")]
    AmbiguousCredentialOffer,

    #[error("{0}")]
    Other(String),
}

/// Inner OAuth2 client.
type OAuth2AuthCodeClient<P> = oauth2::Client<
    BasicErrorResponse,
    token::CredentialTokenResponse<<P as Profile>::AuthorizationParams>,
    BasicTokenIntrospectionResponse,
    StandardRevocableToken,
    BasicRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
>;

/// Inner OAuth2 client.
type OAuth2PreAuthClient<P> = oauth2::Client<
    BasicErrorResponse,
    token::CredentialTokenResponse<<P as Profile>::AuthorizationParams>,
    BasicTokenIntrospectionResponse,
    StandardRevocableToken,
    BasicRevocationErrorResponse,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
>;

fn select_authorization_server<'a>(
    grant_authorization_server: Option<&'a Uri>,
    issuer: &'a Uri,
    issuer_authorization_servers: &'a [UriBuf],
) -> Result<&'a Uri, ClientError> {
    match grant_authorization_server {
        Some(url) => {
            if issuer_authorization_servers.iter().any(|u| u == url) {
                Ok(url)
            } else {
                Err(ClientError::InvalidAuthorizationServer)
            }
        }
        None => match issuer_authorization_servers.split_first() {
            Some((url, [])) => Ok(url),
            Some(_) => Err(ClientError::AmbiguousAuthorizationServer),
            None => Ok(issuer),
        },
    }
}

/// Simple OID4VCI client.
///
/// Uses the default methods implementations of [`Oid4vciClient`], and requires
/// `iss` in authorization responses except in flows with the servers given to
/// [`Self::with_authorization_servers_without_iss`].
pub struct SimpleOid4vciClient<P = StandardProfile> {
    client_id: ClientId,
    authorization_servers_without_iss: Vec<UriBuf>,
    profile: PhantomData<P>,
}

impl<P> Clone for SimpleOid4vciClient<P> {
    fn clone(&self) -> Self {
        Self {
            client_id: self.client_id.clone(),
            authorization_servers_without_iss: self.authorization_servers_without_iss.clone(),
            profile: PhantomData,
        }
    }
}

impl SimpleOid4vciClient {
    pub fn new(client_id: ClientId) -> Self {
        Self::new_with_profile(client_id, StandardProfile)
    }
}

impl<P: Profile> SimpleOid4vciClient<P> {
    pub fn new_with_profile(client_id: ClientId, profile: P) -> Self {
        std::mem::drop(profile); // It's just a marker.
        Self {
            client_id,
            authorization_servers_without_iss: Vec::new(),
            profile: PhantomData,
        }
    }

    /// Accepts an authorization response without `iss` (RFC 9207) in flows with
    /// the given authorization servers. Flows with any other server require it.
    ///
    /// `issuers` are the `issuer` identifiers of authorization servers (not of
    /// credential issuers), compared as exact strings. See
    /// [`Oid4vciClient::require_authorization_response_iss`] for what this
    /// gives up and what to do instead.
    pub fn with_authorization_servers_without_iss(self, issuers: Vec<UriBuf>) -> Self {
        Self {
            authorization_servers_without_iss: issuers,
            ..self
        }
    }

    /// See [`Self::with_authorization_servers_without_iss`].
    pub fn set_authorization_servers_without_iss(&mut self, issuers: Vec<UriBuf>) {
        self.authorization_servers_without_iss = issuers;
    }
}

impl<P: Profile> Oid4vciClient for SimpleOid4vciClient<P> {
    type Profile = P;

    fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    fn require_authorization_response_iss(
        &self,
        authorization_server_metadata: &AuthorizationServerMetadata,
    ) -> bool {
        !self
            .authorization_servers_without_iss
            .iter()
            .any(|issuer| issuer.as_str() == authorization_server_metadata.issuer.as_str())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn metadata(iss_supported: Option<bool>) -> AuthorizationServerMetadata {
        let mut metadata = json!({
            "issuer": "https://as.example.com",
            "authorization_endpoint": "https://login.example.com/authorize",
            "token_endpoint": "https://api.example.com/token",
        });
        if let Some(supported) = iss_supported {
            metadata["authorization_response_iss_parameter_supported"] = json!(supported);
        }
        serde_json::from_value(metadata).unwrap()
    }

    #[test]
    fn iss_required_by_client_or_metadata() {
        assert!(iss_required(true, &metadata(None)));
        assert!(iss_required(true, &metadata(Some(false))));
        assert!(iss_required(false, &metadata(Some(true))));
        assert!(!iss_required(false, &metadata(None)));
        assert!(!iss_required(false, &metadata(Some(false))));
    }
}

#[cfg(test)]
mod authorization_code_tests {
    use std::{collections::HashMap, convert::Infallible, future::ready, sync::Mutex};

    use oauth2::http;
    use serde_json::{json, Value};

    use super::*;

    const ISSUER: &str = "https://issuer.example.com";
    const AS: &str = "https://as.example.com";

    type Params = HashMap<String, String>;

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
            });
            if self.par {
                metadata["pushed_authorization_request_endpoint"] =
                    json!("https://api.example.com/par");
            }
            metadata
        }

        fn respond(&self, request: HttpRequest) -> Result<HttpResponse, Infallible> {
            let path = request.uri().path().to_owned();
            if request.method() == Method::POST {
                let params = serde_urlencoded::from_bytes(request.body()).unwrap();
                self.posts.lock().unwrap().push((path.clone(), params));
            }

            let (status, body) = match path.as_str() {
                "/.well-known/openid-credential-issuer" => (200, self.issuer_metadata()),
                "/.well-known/oauth-authorization-server" => {
                    (200, self.authorization_server_metadata())
                }
                // The client only reads a 200 from this endpoint.
                "/par" => (200, json!({ "request_uri": "urn:par:1", "expires_in": 60 })),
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
        SimpleOid4vciClient::new(ClientId::new("wallet".to_owned()))
    }

    fn client_allowing_missing_iss(authorization_server: &str) -> SimpleOid4vciClient {
        client().with_authorization_servers_without_iss(vec![UriBuf::new(
            authorization_server.as_bytes().to_vec(),
        )
        .unwrap()])
    }

    /// Whether a test goes through the blocking methods or the `_async` ones.
    #[derive(Clone, Copy, Debug)]
    enum Mode {
        Sync,
        Async,
    }

    const MODES: [Mode; 2] = [Mode::Sync, Mode::Async];

    /// Runs the flow up to the authorization request.
    async fn start(
        mode: Mode,
        client: SimpleOid4vciClient,
        http: &MockHttp,
    ) -> WaitingForAuthorizationCode {
        let offer: CredentialOffer = serde_json::from_value(json!({
            "credential_offer": {
                "credential_issuer": ISSUER,
                "credential_configuration_ids": ["PID"],
                "grants": { "authorization_code": {} },
            }
        }))
        .unwrap();
        let redirect_url = RedirectUrl::new("wallet://cb".to_owned()).unwrap();
        let sync_http = |request| http.respond(request);
        let async_http = |request| ready(http.respond(request));

        let state = match mode {
            Mode::Sync => {
                let offer = client.resolve_offer(&sync_http, offer).unwrap();
                client.accept_offer(&sync_http, offer).unwrap()
            }
            Mode::Async => {
                let offer = client
                    .resolve_offer_async(&async_http, offer)
                    .await
                    .unwrap();
                client.accept_offer_async(&async_http, offer).await.unwrap()
            }
        };
        let CredentialTokenState::RequiresAuthorizationCode(flow) = state else {
            panic!("expected the authorization code grant")
        };
        match mode {
            Mode::Sync => flow.proceed(&sync_http, redirect_url).unwrap(),
            Mode::Async => flow.proceed_async(&async_http, redirect_url).await.unwrap(),
        }
    }

    /// Completes the flow with a matching `state` and the given `iss`.
    async fn finish(
        mode: Mode,
        flow: WaitingForAuthorizationCode,
        http: &MockHttp,
        iss: Option<&str>,
    ) -> Result<(), ClientError> {
        let mut callback_url = Url::parse("wallet://cb").unwrap();
        callback_url
            .query_pairs_mut()
            .append_pair("code", "c1")
            .append_pair("state", flow.state().secret())
            .extend_pairs(iss.map(|iss| ("iss", iss)));
        match mode {
            Mode::Sync => flow.proceed(&|request| http.respond(request), &callback_url),
            Mode::Async => {
                flow.proceed_async(&|request| ready(http.respond(request)), &callback_url)
                    .await
            }
        }
        .map(|_| ())
    }

    fn query(url: &Url) -> Params {
        url.query_pairs().into_owned().collect()
    }

    #[tokio::test]
    async fn resource_omitted_when_issuer_is_its_own_authorization_server() {
        for (mode, par) in MODES.into_iter().flat_map(|m| [(m, false), (m, true)]) {
            let http = MockHttp {
                par,
                ..MockHttp::new(ISSUER)
            };
            let flow = start(mode, client(), &http).await;
            assert_eq!(flow.resource, None);
            let authorization_request = if par {
                http.post("/par")
            } else {
                query(flow.redirect_url())
            };
            finish(mode, flow, &http, Some(ISSUER)).await.unwrap();

            // `scope` shows that these are the request's own parameters.
            assert_eq!(authorization_request["scope"], "pid");
            assert!(!authorization_request.contains_key("resource"));
            assert_eq!(http.post("/token")["code"], "c1");
            assert!(!http.post("/token").contains_key("resource"));
        }
    }

    #[tokio::test]
    async fn resource_names_the_issuer_in_authorization_url_and_token_request() {
        for mode in MODES {
            let http = MockHttp::new(AS);
            let flow = start(mode, client(), &http).await;
            let authorization_request = query(flow.redirect_url());
            finish(mode, flow, &http, Some(AS)).await.unwrap();

            assert_eq!(authorization_request["scope"], "pid");
            assert_eq!(authorization_request["resource"], ISSUER);
            assert_eq!(http.post("/token")["code"], "c1");
            assert_eq!(http.post("/token")["resource"], ISSUER);
        }
    }

    #[tokio::test]
    async fn resource_names_the_issuer_in_pushed_authorization_request() {
        for mode in MODES {
            let http = MockHttp {
                par: true,
                ..MockHttp::new(AS)
            };
            let flow = start(mode, client(), &http).await;
            assert_eq!(query(flow.redirect_url())["request_uri"], "urn:par:1");
            finish(mode, flow, &http, Some(AS)).await.unwrap();

            assert_eq!(http.post("/par")["scope"], "pid");
            assert_eq!(http.post("/par")["resource"], ISSUER);
            assert_eq!(http.post("/token")["resource"], ISSUER);
        }
    }

    #[tokio::test]
    async fn missing_iss_accepted_from_listed_authorization_server() {
        for mode in MODES {
            let http = MockHttp::new(AS);
            let flow = start(mode, client_allowing_missing_iss(AS), &http).await;
            finish(mode, flow, &http, None).await.unwrap();
            assert_eq!(http.post("/token")["code"], "c1");
        }
    }

    /// The list names authorization servers, as exact strings: not the
    /// credential issuer, and not a similar identifier.
    #[tokio::test]
    async fn missing_iss_refused_from_unlisted_authorization_server() {
        for mode in MODES {
            for client in [
                client(),
                client_allowing_missing_iss("https://other.example.com"),
                client_allowing_missing_iss(ISSUER),
                client_allowing_missing_iss(&format!("{AS}/")),
                client_allowing_missing_iss("HTTPS://as.example.com"),
            ] {
                let http = MockHttp::new(AS);
                let flow = start(mode, client, &http).await;
                let result = finish(mode, flow, &http, None).await;
                assert!(
                    matches!(&result, Err(ClientError::MissingIssuer { expected }) if expected == AS),
                    "{mode:?}: {result:?}"
                );
                assert!(http.posts.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn listed_authorization_server_must_send_iss_it_advertises() {
        for mode in MODES {
            let http = MockHttp {
                iss_supported: true,
                ..MockHttp::new(AS)
            };
            let flow = start(mode, client_allowing_missing_iss(AS), &http).await;
            assert!(matches!(
                finish(mode, flow, &http, None).await,
                Err(ClientError::MissingIssuer { .. })
            ));
            assert!(http.posts.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn wrong_iss_refused_from_listed_authorization_server() {
        for mode in MODES {
            let http = MockHttp::new(AS);
            let flow = start(mode, client_allowing_missing_iss(AS), &http).await;
            assert!(matches!(
                finish(mode, flow, &http, Some("https://other.example.com")).await,
                Err(ClientError::IssuerMismatch { found, .. }) if found == "https://other.example.com"
            ));
            assert!(http.posts.lock().unwrap().is_empty());
        }
    }
}
