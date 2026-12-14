use std::{borrow::Cow, marker::PhantomData};

use iref::{Uri, UriBuf};
use open_auth2::{
    client::OAuth2Client,
    endpoints::token::{TokenEndpoint, TokenResponse},
    ext::rar::AddAuthorizationDetails,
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
        callback::{check_endpoint_origins, iss_required},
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

    /// Whether an authorization response without `iss` (RFC 9207) is refused
    /// even when the authorization server metadata does not set
    /// `authorization_response_iss_parameter_supported`.
    ///
    /// Defaults to `true`. Without `iss`, a client can't tell which
    /// authorization server issued a code: metadata from a malicious credential
    /// issuer can forward the user to an honest authorization server that
    /// doesn't send `iss`, and receive that server's code and PKCE verifier at
    /// its own token endpoint (RFC 9700 §4.4). Return `false` only for
    /// authorization servers you trust that don't implement RFC 9207.
    ///
    /// When this returns `false` and the metadata doesn't advertise RFC 9207,
    /// the authorization code flow also requires the authorization, token and
    /// pushed authorization request endpoints to be on the origin of the
    /// authorization server's `issuer`
    /// ([`ClientError::EndpointOriginMismatch`] otherwise).
    fn require_authorization_response_iss(&self) -> bool {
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

                check_authorization_code_endpoints(
                    &authorization_server_metadata,
                    self.require_authorization_response_iss(),
                )?;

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

/// Checks the authorization server endpoints used by the authorization code
/// flow when its authorization response may come without `iss`: the
/// authorization, token and pushed authorization request endpoints must then be
/// on the origin of the authorization server's `issuer`. With `iss` required,
/// an authorization response from another server is refused at the callback
/// (its `iss` differs), and endpoints may live on any host (RFC 8414).
fn check_authorization_code_endpoints(
    metadata: &Oid4vciAuthorizationServerMetadata,
    client_requires_iss: bool,
) -> Result<(), ClientError> {
    if iss_required(
        client_requires_iss,
        metadata.authorization_response_iss_parameter_supported,
    ) {
        return Ok(());
    }

    check_endpoint_origins(
        &metadata.issuer,
        metadata
            .authorization_endpoint
            .iter()
            .chain(&metadata.token_endpoint)
            .chain(&metadata.extra.pushed_authorization_request_endpoint)
            .map(|u| u.as_uri()),
    )
}

/// Simple OID4VCI client.
///
/// Uses the default methods implementations of [`Oid4vciClient`].
pub struct SimpleOid4vciClient<S = NoSigner, P = StandardProfile> {
    client_id: ClientIdBuf,
    public_jwk: Option<JWK>,
    signer: S,
    client_attestation: Option<JwsBuf>,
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
}

impl<S: Clone, P> Clone for SimpleOid4vciClient<S, P> {
    fn clone(&self) -> Self {
        Self {
            client_id: self.client_id.clone(),
            public_jwk: self.public_jwk.clone(),
            signer: self.signer.clone(),
            client_attestation: self.client_attestation.clone(),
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Authorization server metadata with its token endpoint on another host.
    fn split_metadata(iss_supported: Option<bool>) -> Oid4vciAuthorizationServerMetadata {
        let mut metadata = json!({
            "issuer": "https://as.example.com",
            "authorization_endpoint": "https://login.example.com/authorize",
            "token_endpoint": "https://api.example.com/token",
            "dpop_signing_alg_values_supported": ["ES256"],
        });
        if let Some(supported) = iss_supported {
            metadata["authorization_response_iss_parameter_supported"] = json!(supported);
        }
        serde_json::from_value(metadata).unwrap()
    }

    #[test]
    fn endpoints_on_other_hosts_allowed_when_iss_required() {
        for iss_supported in [None, Some(false), Some(true)] {
            assert!(
                check_authorization_code_endpoints(&split_metadata(iss_supported), true).is_ok()
            );
        }
        assert!(check_authorization_code_endpoints(&split_metadata(Some(true)), false).is_ok());
    }

    #[test]
    fn endpoints_on_other_hosts_refused_without_iss() {
        for iss_supported in [None, Some(false)] {
            assert!(matches!(
                check_authorization_code_endpoints(&split_metadata(iss_supported), false),
                Err(ClientError::EndpointOriginMismatch { .. })
            ));
        }
    }
}
