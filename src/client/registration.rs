use http::{
    header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    Method,
};

use crate::{
    ClientRegistration, ClientRegistrationResponse, ConfigurationErrorKind, Error, HttpRequest,
    ProtocolErrorKind, Result, SecretString,
};

use super::{parse_json_response, Client};

/// Fluent dynamic-client registration.
#[must_use = "a registration request does nothing until send is called"]
pub struct RegistrationBuilder {
    pub(super) client: Client,
    pub(super) registration: ClientRegistration,
    pub(super) initial_access_token: Option<SecretString>,
}

impl RegistrationBuilder {
    pub fn initial_access_token(mut self, token: impl Into<String>) -> Self {
        self.initial_access_token = Some(token.into().into());
        self
    }

    pub async fn send(self) -> Result<ClientRegistrationResponse> {
        let endpoint = self.client.registration_endpoint().await?;
        let mut request = HttpRequest::new(Method::POST, endpoint);
        request
            .headers
            .insert(ACCEPT, HeaderValue::from_static("application/json"));
        request
            .headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let token =
            self.initial_access_token
                .as_ref()
                .or(self.client.inner.initial_access_token.as_ref());
        if let Some(token) = token {
            let value = HeaderValue::from_str(&format!("Bearer {}", token.expose_secret()))
                .map_err(|error| {
                    Error::configuration(
                        ConfigurationErrorKind::InvalidValue,
                        format!("invalid initial access token: {error}"),
                    )
                })?;
            request.headers.insert(AUTHORIZATION, value);
        }
        request.body = serde_json::to_vec(&self.registration).map_err(|error| {
            Error::protocol(
                ProtocolErrorKind::InvalidResponse,
                format!("failed to serialize registration request: {error}"),
            )
        })?;
        let response = self.client.inner.transport.execute(request).await?;
        parse_json_response(response, |registration: ClientRegistrationResponse| {
            if registration.client_id.is_empty() {
                Err(Error::protocol(
                    ProtocolErrorKind::MissingRequiredField,
                    "registration response contains an empty client_id",
                ))
            } else {
                Ok(registration)
            }
        })
    }
}

impl Client {
    pub fn register(&self, registration: ClientRegistration) -> RegistrationBuilder {
        RegistrationBuilder {
            client: self.clone(),
            registration,
            initial_access_token: None,
        }
    }
}
