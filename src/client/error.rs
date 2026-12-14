use open_auth2::client::OAuth2ClientError;
use ssi::claims::SignatureError;

use crate::offer::CredentialOfferError;

/// Client error.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error(transparent)]
    OAuth2(#[from] OAuth2ClientError),

    /// Error with the credential offer.
    #[error(transparent)]
    CredentialOffer(#[from] CredentialOfferError),

    /// The credential offer doesn't have any grant, and the client doesn't
    /// have any built-in grant.
    #[error("missing grant")]
    MissingGrant,

    #[error("no configured client attestation")]
    NoClientAttestation,

    #[error("client attestation PoP signature failed: {0}")]
    ClientAttestationPopSignatureFailed(SignatureError),

    #[error("missing authorization server")]
    MissingAuthorizationServer,

    #[error("ambiguous authorization server")]
    AmbiguousAuthorizationServer,

    #[error("invalid authorization server")]
    InvalidAuthorizationServer,

    #[error("missing authorization endpoint")]
    MissingAuthorizationEndpoint,

    #[error("missing token endpoint")]
    MissingTokenEndpoint,

    #[error("authorization failed")]
    Authorization(String),

    /// The authorization response `state` is missing or does not match the
    /// authorization request.
    #[error("authorization response state mismatch")]
    StateMismatch,

    /// The authorization response `iss` does not match the authorization
    /// server, or is missing (see
    /// [`crate::client::Oid4vciClient::require_authorization_response_iss`]).
    #[error("authorization response issuer mismatch (expected `{expected}`, found {found:?})")]
    IssuerMismatch {
        expected: String,
        found: Option<String>,
    },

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

    /// An authorization server endpoint is not on the origin of its `issuer`.
    /// Only checked when the authorization response may come without `iss`
    /// (see [`crate::client::Oid4vciClient::require_authorization_response_iss`]).
    #[error("authorization server endpoint `{endpoint}` is not on the origin of `{issuer}`")]
    EndpointOriginMismatch { issuer: String, endpoint: String },

    #[error("missing deferred credential endpoint")]
    MissingDeferredCredentialEndpoint,

    /// The wallet is lost and doesn't know what credential to pick.
    #[error("ambiguous credential offer")]
    AmbiguousCredentialOffer,

    #[error("{0}")]
    Other(String),
}

impl ClientError {
    pub fn authorization(e: impl ToString) -> Self {
        Self::Authorization(e.to_string())
    }
}
