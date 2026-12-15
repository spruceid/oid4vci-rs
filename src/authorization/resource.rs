use open_auth2::{
    client::OAuth2ClientError,
    endpoints::{HttpRequest, RedirectRequest, RequestBuilder},
    http,
    transport::HttpClient,
};
use serde::Serialize;
use serde_with::skip_serializing_none;

/// Adds the `resource` parameter (RFC 8707) to an authorization, pushed
/// authorization or token request.
///
/// See: <https://www.rfc-editor.org/rfc/rfc8707.html#section-2>
#[skip_serializing_none]
#[derive(Serialize)]
pub struct WithResource<'a, T> {
    pub resource: Option<&'a str>,

    #[serde(flatten)]
    pub value: T,
}

impl<'a, T> WithResource<'a, T> {
    pub fn new(value: T, resource: Option<&'a str>) -> Self {
        Self { value, resource }
    }
}

impl<'a, T> std::ops::Deref for WithResource<'a, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<'a, T> std::borrow::Borrow<T> for WithResource<'a, T> {
    fn borrow(&self) -> &T {
        &self.value
    }
}

impl<'a, T> RedirectRequest for WithResource<'a, T>
where
    T: RedirectRequest,
{
    type RequestBody<'b>
        = WithResource<'a, T::RequestBody<'b>>
    where
        Self: 'b;

    fn build_query(&self) -> Self::RequestBody<'_> {
        WithResource::new(self.value.build_query(), self.resource)
    }
}

impl<'a, E, T> HttpRequest<E> for WithResource<'a, T>
where
    T: HttpRequest<E>,
{
    type ContentType = T::ContentType;
    type RequestBody<'b>
        = WithResource<'a, T::RequestBody<'b>>
    where
        Self: 'b;
    type Response = T::Response;
    type ResponsePayload = T::ResponsePayload;

    async fn build_request(
        &self,
        endpoint: &E,
        http_client: &impl HttpClient,
    ) -> Result<http::Request<Self::RequestBody<'_>>, OAuth2ClientError> {
        self.value
            .build_request(endpoint, http_client)
            .await
            .map(|request| request.map(|value| WithResource::new(value, self.resource)))
    }

    fn decode_response(
        &self,
        endpoint: &E,
        response: http::Response<Vec<u8>>,
    ) -> Result<http::Response<Self::ResponsePayload>, OAuth2ClientError> {
        self.value.decode_response(endpoint, response)
    }

    async fn process_response(
        &self,
        endpoint: &E,
        http_client: &impl HttpClient,
        response: http::Response<Self::ResponsePayload>,
    ) -> Result<Self::Response, OAuth2ClientError> {
        self.value
            .process_response(endpoint, http_client, response)
            .await
    }
}

/// Adds the `resource` parameter (RFC 8707) to a request. `None` leaves the
/// request unchanged.
pub trait AddResource<'a> {
    type Output;

    fn with_resource(self, resource: Option<&'a str>) -> Self::Output;
}

impl<'a, E, T> AddResource<'a> for RequestBuilder<E, T> {
    type Output = RequestBuilder<E, WithResource<'a, T>>;

    fn with_resource(self, resource: Option<&'a str>) -> Self::Output {
        self.map(|value| WithResource::new(value, resource))
    }
}
