//! Error types related to Firebase Identity Provider (`IdP`) claim extraction.

use actix_web::{http::StatusCode, HttpResponse, ResponseError};
use thiserror::Error;

/// A linked identity required by the application is unavailable.
///
/// Returning this error from an Actix handler produces `403 Forbidden`.
#[derive(Debug, Error)]
pub enum FirebaseIdpError {
    /// The provider entry is missing or has no usable account ID.
    #[error(
        "Firebase ID token is missing `{provider}` identity provider claims"
    )]
    MissingIdpClaims {
        /// Name of the requested identity provider.
        provider: &'static str,
    },
}

impl ResponseError for FirebaseIdpError {
    fn error_response(&self) -> HttpResponse {
        HttpResponse::Forbidden().finish()
    }

    fn status_code(&self) -> StatusCode {
        StatusCode::FORBIDDEN
    }
}
