use std::{borrow::Cow, marker::PhantomData};

use iref::{Uri, UriBuf};
use open_auth2::{
    client::OAuth2Client,
    endpoints::token::{TokenEndpoint, TokenResponse},
    ext::rar::AddAuthorizationDetails,
    grant::pre_authorized_code::PreAuthorizedCodeTokenRequest,
    transport::HttpClient,
    util::Discoverable,
    AddAccessToken, ClientId, ClientIdBuf, ScopeBuf,
};
use ssi::{
    claims::{jws::JwsSigner, Jws, JwsBuf},
    JWK,
};

use crate::{
    authorization::{
        authorization_details::{
            CredentialAuthorizationDetailsRequest, CredentialAuthorizationParams,
        },
        oauth2::{
            client_attestation::{AddClientAttestation, AttestedOAuth2Client},
            dpop::{AddDpop, OAuth2DpopClient},
        },
        server::Oid4vciAuthorizationServerMetadata,
    },
    credential::CredentialOrConfigurationId,
    endpoints::{CredentialEndpoint, DeferredCredentialEndpoint, NonceEndpoint},
    issuer::{metadata::CredentialFormatMetadata, CredentialIssuerMetadata},
    offer::{AuthorizationCodeGrant, CredentialOfferParameters, PreAuthorizedCodeGrant},
    profile::{ProfileCredentialAuthorizationDetailsRequest, ProfileCredentialResponse},
    proof::Proofs,
    util::no_signer::NoSigner,
    CredentialOffer, Profile, StandardProfile,
};

mod error;
mod flow;
mod offer;
mod token;

#[cfg(test)]
mod tests;

pub use error::*;
pub use flow::*;
pub use offer::*;
pub use token::*;

/// OID4VCI client.
///
/// Unless you need custom ways of configuring authorization and token requests,
/// you probably want to use the [`SimpleOid4vciClient`] implementation
/// directly.
pub trait Oid4vciClient:
    Clone
    + OAuth2Client<TokenResponse = TokenResponse<String, Oid4vciTokenParams<Self::Profile>>>
    + AttestedOAuth2Client
    + OAuth2DpopClient
{
    /// OID4VCI profile.
    type Profile: Profile;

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
    /// [`WaitingForAuthorizationCode::proceed_with`], check that the response
    /// arrived on the one given to this server. This library does not compare
    /// the two.
    fn require_authorization_response_iss(
        &self,
        _authorization_server_metadata: &Oid4vciAuthorizationServerMetadata,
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
        _authorization_server_metadata: &Oid4vciAuthorizationServerMetadata,
    ) -> Result<CredentialRequestConfiguration<Self::Profile>, ClientError> {
        let mut result = CredentialRequestConfiguration::default();

        for id in &offer.params.credential_configuration_ids {
            if let Some(conf) = offer
                .issuer_metadata
                .credential_configurations_supported
                .get(id)
            {
                if let Some(scope) = &conf.scope {
                    match &mut result.scope {
                        Some(s) => s.extend(scope),
                        None => result.scope = Some(scope.clone()),
                    }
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
    async fn resolve_offer(
        &self,
        http_client: &impl HttpClient,
        credential_offer: CredentialOffer,
    ) -> Result<ResolvedCredentialOffer<Self::Profile>, ClientError> {
        let params = credential_offer.resolve(http_client).await?;

        let issuer_metadata =
            CredentialIssuerMetadata::<<Self::Profile as Profile>::FormatMetadata>::discover(
                http_client,
                &params.credential_issuer,
            )
            .await?;

        Ok(ResolvedCredentialOffer {
            params,
            issuer_metadata,
        })
    }

    /// Process a credential offer, generating the Client Attestation PoP's
    /// and DPoP proof's `jti` by calling `jti` — at most once each, and
    /// only when needed.
    #[allow(async_fn_in_trait)]
    async fn accept_offer_with(
        &self,
        http_client: &impl HttpClient,
        credential_offer: ResolvedCredentialOffer<Self::Profile>,
        jti: impl Fn() -> String + Send + Clone + 'static,
    ) -> Result<CredentialTokenState<Self>, ClientError> {
        log::debug!("selecting grant");
        match self.select_grant(&credential_offer.params)? {
            GrantSelection::AuthorizationCode(grant) => {
                log::debug!("authorization code grant");
                let authorization_server_url = select_authorization_server(
                    grant.authorization_server.as_deref(),
                    &credential_offer.params.credential_issuer,
                    &credential_offer.issuer_metadata.authorization_servers,
                )?;

                let authorization_server_metadata = Oid4vciAuthorizationServerMetadata::discover(
                    http_client,
                    authorization_server_url,
                )
                .await?;

                let issuer_state = grant.issuer_state.clone();

                Ok(CredentialTokenState::RequiresAuthorizationCode(
                    AuthorizationCodeRequired::new(
                        self.clone(),
                        credential_offer,
                        issuer_state,
                        authorization_server_metadata,
                    ),
                ))
            }
            GrantSelection::PreAuthorizedCode(grant) => {
                log::debug!("pre-authorized code grant");
                let authorization_server_url = select_authorization_server(
                    grant.authorization_server.as_deref(),
                    &credential_offer.params.credential_issuer,
                    &credential_offer.issuer_metadata.authorization_servers,
                )?;

                let authorization_server_metadata = Oid4vciAuthorizationServerMetadata::discover(
                    http_client,
                    authorization_server_url,
                )
                .await?;

                match grant.tx_code.clone() {
                    Some(tx_code_definition) => {
                        log::debug!("transaction code required");
                        let pre_authorized_code = grant.pre_authorized_code.clone();

                        Ok(CredentialTokenState::RequiresTxCode(TxCodeRequired::new(
                            self.clone(),
                            credential_offer,
                            authorization_server_metadata,
                            pre_authorized_code,
                            tx_code_definition,
                        )))
                    }
                    None => {
                        log::debug!("no transaction code required");
                        let mut authorization_details =
                            self.configure_token_request(&credential_offer)?;

                        set_locations(
                            &credential_offer.issuer_metadata,
                            &mut authorization_details,
                        );

                        let token_endpoint = TokenEndpoint::new(
                            self,
                            authorization_server_metadata
                                .token_endpoint
                                .as_deref()
                                .ok_or(ClientError::MissingTokenEndpoint)?,
                        );

                        let response = token_endpoint
                            .exchange_pre_authorized_code(grant.pre_authorized_code.clone(), None)
                            .map(|request| {
                                anonymous_if_allowed(self, &authorization_server_metadata, request)
                            })
                            .with_authorization_details(&authorization_details)
                            .with_client_attestation_with(
                                &authorization_server_metadata,
                                jti.clone(),
                            )
                            .with_dpop_with(None, None, jti)
                            .send(http_client)
                            .await
                            .map_err(ClientError::authorization)?;

                        Ok(CredentialTokenState::Ready(CredentialToken {
                            credential_offer,
                            authorization_server_metadata,
                            requested_scope: None,
                            response,
                        }))
                    }
                }
            }
        }
    }

    /// Process a credential offer, generating the Client Attestation PoP's
    /// and DPoP proof's `jti` randomly (requires the `rand` feature). See
    /// [`Self::accept_offer_with`] for a version that doesn't need one.
    #[cfg(feature = "rand")]
    #[allow(async_fn_in_trait)]
    async fn accept_offer(
        &self,
        http_client: &impl HttpClient,
        credential_offer: ResolvedCredentialOffer<Self::Profile>,
    ) -> Result<CredentialTokenState<Self>, ClientError> {
        self.accept_offer_with(http_client, credential_offer, crate::util::generate_jti)
            .await
    }

    #[allow(async_fn_in_trait)]
    async fn get_nonce(
        &self,
        token: &CredentialToken<Self::Profile>,
        http_client: &impl HttpClient,
    ) -> Result<Option<String>, ClientError> {
        match &token.credential_offer.issuer_metadata.nonce_endpoint {
            Some(nonce_endpoint_uri) => {
                let nonce_endpoint = NonceEndpoint::new(self, nonce_endpoint_uri);
                let response = nonce_endpoint.get().send(http_client).await?;
                Ok(Some(response.c_nonce))
            }
            None => Ok(None),
        }
    }

    #[cfg(feature = "rand")]
    #[allow(async_fn_in_trait)]
    async fn exchange_credential(
        &self,
        http_client: &impl HttpClient,
        token: &CredentialToken<Self::Profile>,
        credential: CredentialOrConfigurationId,
        proofs: Option<Proofs>,
    ) -> Result<ProfileCredentialResponse<Self::Profile>, ClientError>
    where
        <Self::Profile as Profile>::RequestParams: Default,
    {
        self.exchange_credential_with(
            http_client,
            token,
            credential,
            proofs,
            Default::default(),
            crate::util::generate_jti,
        )
        .await
    }

    /// Generates the DPoP proof's `jti` by calling `jti`, instead of
    /// randomly. See [`Self::exchange_credential`] for a version that
    /// doesn't need one.
    #[allow(async_fn_in_trait)]
    async fn exchange_credential_with(
        &self,
        http_client: &impl HttpClient,
        token: &CredentialToken<Self::Profile>,
        credential: CredentialOrConfigurationId,
        proofs: Option<Proofs>,
        params: <Self::Profile as Profile>::RequestParams,
        jti: impl Fn() -> String + Send + 'static,
    ) -> Result<ProfileCredentialResponse<Self::Profile>, ClientError> {
        let credential_endpoint = CredentialEndpoint::new(
            self,
            &token.credential_offer.issuer_metadata.credential_endpoint,
        );

        let credential = credential_endpoint
            .exchange_credential(
                credential, proofs, None, // TODO support encryption
                params,
            )
            .with_access_token(&token.response.token_type, &token.response.access_token)
            .with_dpop_with(Some(&token.response.access_token), None, jti)
            .send(http_client)
            .await?;

        // TODO: I'm disabling notification for now, util we know how/where/when
        //       we want to send them.
        // if let CredentialResponse::Immediate(ImmediateCredentialResponse {
        //     notification_id: Some(notification_id),
        //     ..
        // }) = &credential
        // {
        //     if let Some(notification_endpoint_url) =
        //         &token.credential_offer.issuer_metadata.notification_endpoint
        //     {
        //         let notification_endpoint =
        //             NotificationEndpoint::new(self, notification_endpoint_url);

        //         log::info!("notifying issuer");

        //         let result = notification_endpoint
        //             .notify(
        //                 notification_id.clone(),
        //                 NotificationEventType::CredentialAccepted,
        //                 None,
        //             )
        //             .with_access_token(&token.response.token_type, &token.response.access_token)
        //             .with_dpop(Some(&token.response.access_token), None)
        //             .send(http_client)
        //             .await;

        //         if let Err(e) = result {
        //             log::warn!("unable to notify issuer: {e}")
        //         }
        //     } else {
        //         log::warn!("there is a notification id but no notification endpoint")
        //     }
        // } else {
        //     log::warn!("no notification id")
        // }

        Ok(credential)
    }

    /// Polls the Deferred Credential Endpoint with a `transaction_id`.
    ///
    /// Used when a previous Credential Request (or Deferred Credential Request)
    /// returned a [`CredentialResponse::Deferred`]. The caller is responsible
    /// for waiting the `interval` returned in the deferred response before
    /// calling this method.
    ///
    /// Generates the DPoP proof's `jti` by calling `jti`, instead of
    /// randomly. See [`Self::exchange_deferred_credential`] for a version
    /// that doesn't need one.
    ///
    /// [`CredentialResponse::Deferred`]: crate::endpoints::credential::CredentialResponse::Deferred
    #[allow(async_fn_in_trait)]
    async fn exchange_deferred_credential_with(
        &self,
        http_client: &impl HttpClient,
        token: &CredentialToken<Self::Profile>,
        transaction_id: String,
        jti: impl Fn() -> String + Send + 'static,
    ) -> Result<ProfileCredentialResponse<Self::Profile>, ClientError> {
        let deferred_endpoint = DeferredCredentialEndpoint::new(
            self,
            token
                .credential_offer
                .issuer_metadata
                .deferred_credential_endpoint
                .as_deref()
                .ok_or(ClientError::MissingDeferredCredentialEndpoint)?,
        );

        let credential = deferred_endpoint
            .exchange_deferred_credential(transaction_id)
            .with_access_token(&token.response.token_type, &token.response.access_token)
            .with_dpop_with(Some(&token.response.access_token), None, jti)
            .send(http_client)
            .await?;

        Ok(credential)
    }

    /// Polls the Deferred Credential Endpoint with a `transaction_id`,
    /// generating the DPoP proof's `jti` randomly (requires the `rand`
    /// feature). See [`Self::exchange_deferred_credential_with`] for a
    /// version that doesn't need one.
    #[cfg(feature = "rand")]
    #[allow(async_fn_in_trait)]
    async fn exchange_deferred_credential(
        &self,
        http_client: &impl HttpClient,
        token: &CredentialToken<Self::Profile>,
        transaction_id: String,
    ) -> Result<ProfileCredentialResponse<Self::Profile>, ClientError> {
        self.exchange_deferred_credential_with(
            http_client,
            token,
            transaction_id,
            crate::util::generate_jti,
        )
        .await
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
    pub scope: Option<ScopeBuf>,
}

impl<P: Profile> Default for CredentialRequestConfiguration<P> {
    fn default() -> Self {
        Self {
            authorization_details: Vec::new(),
            scope: None,
        }
    }
}

/// Leaves `client_id` out of a Pre-Authorized Code token request when the
/// authorization server accepts it without one
/// (`pre-authorized_grant_anonymous_access_supported`), unless the client
/// authenticates with a Client Attestation, whose subject is the `client_id`.
pub(crate) fn anonymous_if_allowed(
    client: &impl AttestedOAuth2Client,
    authorization_server_metadata: &Oid4vciAuthorizationServerMetadata,
    request: PreAuthorizedCodeTokenRequest,
) -> PreAuthorizedCodeTokenRequest {
    if authorization_server_metadata
        .extra
        .pre_authorized_grant_anonymous_access_supported
        && client.attestation().is_none()
    {
        request.anonymous()
    } else {
        request
    }
}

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
pub struct SimpleOid4vciClient<S = NoSigner, P = StandardProfile> {
    client_id: ClientIdBuf,
    public_jwk: Option<JWK>,
    signer: S,
    client_attestation: Option<JwsBuf>,
    authorization_servers_without_iss: Vec<UriBuf>,
    profile: PhantomData<P>,
}

impl SimpleOid4vciClient {
    pub fn new(client_id: ClientIdBuf) -> Self {
        Self::new_with_profile(client_id, StandardProfile)
    }
}

impl<P: Profile> SimpleOid4vciClient<NoSigner, P> {
    pub fn new_with_profile(client_id: ClientIdBuf, profile: P) -> Self {
        std::mem::drop(profile); // It's just a marker.
        Self {
            client_id,
            public_jwk: None,
            signer: NoSigner,
            client_attestation: None,
            authorization_servers_without_iss: Vec::new(),
            profile: PhantomData,
        }
    }
}

impl<S, P> SimpleOid4vciClient<S, P> {
    pub fn with_signer<T: JwsSigner>(self, signer: T) -> SimpleOid4vciClient<T, P> {
        SimpleOid4vciClient {
            client_id: self.client_id,
            public_jwk: self.public_jwk,
            signer,
            client_attestation: self.client_attestation,
            authorization_servers_without_iss: self.authorization_servers_without_iss,
            profile: self.profile,
        }
    }

    pub fn set_signer(&mut self, signer: S) {
        self.signer = signer;
    }

    pub fn with_public_jwk_opt(self, jwk: Option<JWK>) -> Self {
        Self {
            public_jwk: jwk,
            ..self
        }
    }

    pub fn with_public_jwk(self, jwk: JWK) -> Self {
        self.with_public_jwk_opt(Some(jwk))
    }

    pub fn set_public_jwk(&mut self, jwk: Option<JWK>) {
        self.public_jwk = jwk;
    }

    pub fn set_client_attestation(&mut self, client_attestation: Option<JwsBuf>) {
        self.client_attestation = client_attestation;
    }

    pub fn with_client_attestation_opt(self, client_attestation: Option<JwsBuf>) -> Self {
        Self {
            client_attestation,
            ..self
        }
    }

    pub fn with_client_attestation(self, client_attestation: JwsBuf) -> Self {
        self.with_client_attestation_opt(Some(client_attestation))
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

impl<S: Clone, P> Clone for SimpleOid4vciClient<S, P> {
    fn clone(&self) -> Self {
        Self {
            client_id: self.client_id.clone(),
            public_jwk: self.public_jwk.clone(),
            signer: self.signer.clone(),
            client_attestation: self.client_attestation.clone(),
            authorization_servers_without_iss: self.authorization_servers_without_iss.clone(),
            profile: PhantomData,
        }
    }
}

impl<S, P> OAuth2Client for SimpleOid4vciClient<S, P>
where
    P: Profile,
{
    type TokenResponse = TokenResponse<String, Oid4vciTokenParams<P>>;

    fn client_id(&self) -> &ClientId {
        &self.client_id
    }
}

impl<S, P> Oid4vciClient for SimpleOid4vciClient<S, P>
where
    S: Clone + JwsSigner,
    P: Clone + Profile,
{
    type Profile = P;

    fn require_authorization_response_iss(
        &self,
        authorization_server_metadata: &Oid4vciAuthorizationServerMetadata,
    ) -> bool {
        !self
            .authorization_servers_without_iss
            .iter()
            .any(|issuer| issuer.as_str() == authorization_server_metadata.issuer.as_str())
    }
}

impl<S, P> OAuth2DpopClient for SimpleOid4vciClient<S, P>
where
    S: Clone + JwsSigner,
    P: Profile,
{
    type Signer = S;

    fn dpop_signer(&self) -> &Self::Signer {
        &self.signer
    }

    fn dpop_public_jwk(&self) -> Option<&JWK> {
        self.public_jwk.as_ref()
    }
}

impl<S, P> AttestedOAuth2Client for SimpleOid4vciClient<S, P>
where
    S: Clone + JwsSigner,
    P: Profile,
{
    type Signer = S;

    fn attestation(&self) -> Option<&Jws> {
        self.client_attestation.as_deref()
    }

    fn attestation_pop_signer(&self) -> &Self::Signer {
        &self.signer
    }
}
