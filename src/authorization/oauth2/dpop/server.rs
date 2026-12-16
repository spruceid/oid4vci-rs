use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use ssi::jwk::Algorithm;

/// DPoP-related Authorization Server Metadata.
///
/// See: <https://www.rfc-editor.org/rfc/rfc9449#name-authorization-server-metada>
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
pub struct DpopServerParams {
    /// List of the JWS alg values supported by the authorization server for
    /// DPoP proof JWTs.
    ///
    /// Optional in the metadata: empty when the server doesn't list any, and
    /// then left out when serialized.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dpop_signing_alg_values_supported: Vec<Algorithm>,
}

/// `error` value of a DPoP nonce challenge.
///
/// See: <https://www.rfc-editor.org/rfc/rfc9449#name-authorization-server-provid>
pub const USE_DPOP_NONCE: &str = "use_dpop_nonce";

/// `use_dpop_nonce` error response: the server requires a nonce in the DPoP
/// proof.
///
/// Deserializing a body whose `error` is anything else fails.
#[skip_serializing_none]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(
    tag = "error",
    rename = "use_dpop_nonce",
    try_from = "AnyErrorResponse"
)]
pub struct DpopErrorResponse {
    pub error_description: Option<String>,
}

#[derive(Deserialize)]
struct AnyErrorResponse {
    error: String,
    error_description: Option<String>,
}

impl TryFrom<AnyErrorResponse> for DpopErrorResponse {
    type Error = String;

    fn try_from(value: AnyErrorResponse) -> Result<Self, Self::Error> {
        if value.error == USE_DPOP_NONCE {
            Ok(Self {
                error_description: value.error_description,
            })
        } else {
            Err(format!(
                "expected error `{USE_DPOP_NONCE}`, found `{}`",
                value.error
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DpopResponse<T> {
    RequireDpop(DpopErrorResponse),
    Ok(T),
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    #[test]
    fn dpop_signing_alg_values_supported_is_optional() {
        let params: DpopServerParams = serde_json::from_value(json!({})).unwrap();
        assert!(params.dpop_signing_alg_values_supported.is_empty());
        assert_eq!(serde_json::to_value(&params).unwrap(), json!({}));

        let params: DpopServerParams =
            serde_json::from_value(json!({ "dpop_signing_alg_values_supported": ["ES256"] }))
                .unwrap();
        assert_eq!(params.dpop_signing_alg_values_supported, [Algorithm::ES256]);
        assert_eq!(
            serde_json::to_value(&params).unwrap(),
            json!({ "dpop_signing_alg_values_supported": ["ES256"] })
        );
    }

    #[test]
    fn error_response_is_only_use_dpop_nonce() {
        let error: DpopErrorResponse =
            serde_json::from_value(json!({ "error": "use_dpop_nonce" })).unwrap();
        assert_eq!(error.error_description, None);

        for body in [
            json!({ "error": "invalid_grant" }),
            json!({ "error": "invalid_dpop_proof", "error_description": "bad" }),
            json!({}),
        ] {
            assert!(
                serde_json::from_value::<DpopErrorResponse>(body.clone()).is_err(),
                "{body}"
            );
            assert!(matches!(
                serde_json::from_value::<DpopResponse<Value>>(body).unwrap(),
                DpopResponse::Ok(_)
            ));
        }
    }

    #[test]
    fn error_response_serialization() {
        let error = DpopErrorResponse {
            error_description: Some("nonce required".to_owned()),
        };
        let value = json!({ "error": "use_dpop_nonce", "error_description": "nonce required" });
        assert_eq!(serde_json::to_value(&error).unwrap(), value);
        assert_eq!(
            serde_json::from_value::<DpopErrorResponse>(value).unwrap(),
            error
        );
        assert_eq!(
            serde_json::to_value(DpopErrorResponse {
                error_description: None
            })
            .unwrap(),
            json!({ "error": "use_dpop_nonce" })
        );
    }
}
