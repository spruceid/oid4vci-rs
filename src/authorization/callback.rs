//! Checks on the authorization server and on the authorization response that
//! protect the authorization code flow against authorization server mix-up
//! (RFC 9700 §4.4) and CSRF (RFC 6749 §10.12).
use iref::Uri;

use crate::client::ClientError;

/// Authorization response parameters, read from the client redirect URI.
#[derive(Debug, Default)]
struct ResponseParams {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Checks an authorization response and returns its authorization code.
///
/// `callback_url` is the full URL the authorization server redirected the
/// user agent to. The checks run in this order, and none of them sends a
/// request:
///
/// 1. `state` must be present and equal `expected_state`.
/// 2. `iss` (RFC 9207), when present, must equal `expected_issuer` by simple
///    string comparison. When absent, the response is refused if
///    `iss_required` is set: by default always, see
///    [`crate::client::Oid4vciClient::require_authorization_response_iss`].
/// 3. An `error` response is returned as [`ClientError::AuthorizationDenied`].
/// 4. `code` must be present.
///
/// A `code`, `state`, `iss`, `error` or `error_description` parameter that
/// appears more than once makes the response invalid (RFC 6749 §3.1).
pub(crate) fn check_authorization_response(
    callback_url: &Uri,
    expected_state: &str,
    expected_issuer: &str,
    iss_required: bool,
) -> Result<String, ClientError> {
    let query = callback_url.query().map(|q| q.as_str()).unwrap_or_default();
    let pairs: Vec<(String, String)> = serde_urlencoded::from_str(query)
        .map_err(|e| ClientError::InvalidAuthorizationResponse(e.to_string()))?;

    let mut params = ResponseParams::default();
    for (name, value) in pairs {
        let slot = match name.as_str() {
            "code" => &mut params.code,
            "state" => &mut params.state,
            "iss" => &mut params.iss,
            "error" => &mut params.error,
            "error_description" => &mut params.error_description,
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(ClientError::InvalidAuthorizationResponse(format!(
                "duplicate `{name}` parameter"
            )));
        }
    }

    if params.state.as_deref() != Some(expected_state) {
        return Err(ClientError::StateMismatch);
    }

    match params.iss.as_deref() {
        Some(iss) if iss == expected_issuer => {}
        None if !iss_required => {}
        found => {
            return Err(ClientError::IssuerMismatch {
                expected: expected_issuer.to_owned(),
                found: found.map(ToOwned::to_owned),
            })
        }
    }

    if let Some(error) = params.error {
        return Err(ClientError::AuthorizationDenied {
            error,
            description: params.error_description,
        });
    }

    params
        .code
        .filter(|code| !code.is_empty())
        .ok_or(ClientError::MissingAuthorizationCode)
}

/// Whether an authorization response must carry `iss` (RFC 9207): when the
/// client requires it (see
/// [`crate::client::Oid4vciClient::require_authorization_response_iss`]) or
/// when the authorization server metadata sets
/// `authorization_response_iss_parameter_supported`.
pub(crate) fn iss_required(client_requires_iss: bool, iss_supported: Option<bool>) -> bool {
    client_requires_iss || iss_supported == Some(true)
}

/// Checks that each endpoint is on the origin of the authorization server's
/// `issuer`.
///
/// The authorization server metadata comes from a document the credential
/// issuer chose: it can send the user to a real authorization server for
/// sign-in and the resulting code, with its PKCE verifier, to another party's
/// token endpoint. When `iss` is required, that authorization response is
/// refused at the callback because the real server's `iss` differs from the
/// metadata `issuer`; RFC 8414 does not restrict where endpoints live, so this
/// check is only for authorization responses that may come without `iss`.
pub(crate) fn check_endpoint_origins<'a>(
    issuer: &Uri,
    endpoints: impl IntoIterator<Item = &'a Uri>,
) -> Result<(), ClientError> {
    let mismatch = |endpoint: &Uri| ClientError::EndpointOriginMismatch {
        issuer: issuer.to_string(),
        endpoint: endpoint.to_string(),
    };

    let issuer_origin = origin(issuer).ok_or_else(|| mismatch(issuer))?;

    for endpoint in endpoints {
        if origin(endpoint).as_ref() != Some(&issuer_origin) {
            return Err(mismatch(endpoint));
        }
    }

    Ok(())
}

/// Returns the (scheme, host, port) origin of an `http` or `https` URI, with
/// the default port filled in. Other schemes have no comparable origin.
fn origin(uri: &Uri) -> Option<(String, String, u16)> {
    let scheme = uri.scheme().as_str().to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };

    let authority = uri.authority()?;
    let host = authority.host().as_str().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    let port = match authority.port() {
        Some(port) if !port.as_str().is_empty() => port.as_str().parse().ok()?,
        _ => default_port,
    };

    Some((scheme, host, port))
}

#[cfg(test)]
mod tests {
    use iref::UriBuf;

    use super::*;

    const AS: &str = "https://as.example.com";

    fn uri(s: &str) -> UriBuf {
        UriBuf::new(s.as_bytes().to_vec()).unwrap()
    }

    fn check(callback: &str, iss_required: bool) -> Result<String, ClientError> {
        check_authorization_response(&uri(callback), "s1", AS, iss_required)
    }

    #[test]
    fn accepts_matching_state_and_iss() {
        let code = check(
            "app://cb?code=c1&state=s1&iss=https%3A%2F%2Fas.example.com",
            true,
        )
        .unwrap();
        assert_eq!(code, "c1");
    }

    #[test]
    fn refuses_wrong_or_missing_state() {
        assert!(matches!(
            check("app://cb?code=c1&state=s2", false),
            Err(ClientError::StateMismatch)
        ));
        assert!(matches!(
            check("app://cb?code=c1", false),
            Err(ClientError::StateMismatch)
        ));
    }

    #[test]
    fn refuses_wrong_iss() {
        assert!(matches!(
            check(
                "app://cb?code=c1&state=s1&iss=https%3A%2F%2Fevil.example",
                false
            ),
            Err(ClientError::IssuerMismatch { .. })
        ));
        // Simple string comparison: no normalization.
        assert!(matches!(
            check(
                "app://cb?code=c1&state=s1&iss=https%3A%2F%2Fas.example.com%2F",
                false
            ),
            Err(ClientError::IssuerMismatch { .. })
        ));
    }

    #[test]
    fn missing_iss_depends_on_policy() {
        assert_eq!(check("app://cb?code=c1&state=s1", false).unwrap(), "c1");
        assert!(matches!(
            check("app://cb?code=c1&state=s1", true),
            Err(ClientError::IssuerMismatch { found: None, .. })
        ));
    }

    #[test]
    fn refuses_duplicate_state_or_iss() {
        assert!(matches!(
            check("app://cb?code=c1&state=s1&state=s1", false),
            Err(ClientError::InvalidAuthorizationResponse(_))
        ));
        assert!(matches!(
            check(
                "app://cb?code=c1&state=s1&iss=https%3A%2F%2Fas.example.com&iss=https%3A%2F%2Fas.example.com",
                false
            ),
            Err(ClientError::InvalidAuthorizationResponse(_))
        ));
    }

    #[test]
    fn decodes_percent_encoded_values() {
        assert_eq!(
            check("app://cb?code=a%2Bb%25c%26d&state=s1", false).unwrap(),
            "a+b%c&d"
        );
        // `+` in a query is a space (form encoding), as authorization servers
        // produce it.
        assert_eq!(check("app://cb?code=a+b&state=s1", false).unwrap(), "a b");
    }

    #[test]
    fn checks_state_before_reporting_errors() {
        assert!(matches!(
            check("app://cb?error=access_denied&state=s1", false),
            Err(ClientError::AuthorizationDenied { .. })
        ));
        assert!(matches!(
            check("app://cb?error=access_denied&state=s2", false),
            Err(ClientError::StateMismatch)
        ));
    }

    #[test]
    fn refuses_duplicates_and_missing_code() {
        assert!(matches!(
            check("app://cb?code=c1&code=c2&state=s1", false),
            Err(ClientError::InvalidAuthorizationResponse(_))
        ));
        assert!(matches!(
            check("app://cb?state=s1", false),
            Err(ClientError::MissingAuthorizationCode)
        ));
    }

    #[test]
    fn iss_required_by_client_or_metadata() {
        assert!(iss_required(true, None));
        assert!(iss_required(true, Some(false)));
        assert!(iss_required(false, Some(true)));
        assert!(!iss_required(false, None));
        assert!(!iss_required(false, Some(false)));
    }

    #[test]
    fn endpoint_origins() {
        let issuer = uri("https://as.example.com/tenant");
        let good = [
            uri("https://as.example.com/authorize"),
            uri("https://AS.example.com:443/token"),
        ];
        assert!(check_endpoint_origins(&issuer, good.iter().map(|u| u.as_uri())).is_ok());

        for bad in [
            "https://evil.example/token",
            "http://as.example.com/token",
            "https://as.example.com:8443/token",
            "https://sub.as.example.com/token",
            "app://token",
        ] {
            let bad = uri(bad);
            assert!(
                check_endpoint_origins(&issuer, [good[0].as_uri(), bad.as_uri()]).is_err(),
                "{bad}"
            );
        }
    }
}
