use std::future::{ready, Ready};

use actix_web::http::{header, StatusCode};
use actix_web::{
    dev, web, FromRequest, HttpRequest, HttpResponse, ResponseError,
};

use crate::{Error, FirebaseAuth, FirebaseUser};

impl ResponseError for Error {
    fn error_response(&self) -> HttpResponse {
        let mut response = HttpResponse::build(self.status_code());
        let challenge = match self {
            Self::MissingCredential => Some(r#"Bearer realm="firebase""#),
            Self::VerificationError(_) => {
                Some(r#"Bearer realm="firebase", error="invalid_token""#)
            }
            _ => None,
        };
        if let Some(value) = challenge {
            response.insert_header((header::WWW_AUTHENTICATE, value));
        }
        response.finish()
    }

    fn status_code(&self) -> StatusCode {
        match self {
            Self::PublicKeysError(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::VerificationError(_) | Self::MissingCredential => {
                StatusCode::UNAUTHORIZED
            }
            Self::InvalidProjectId
            | Self::MissingTls
            | Self::MissingRuntime
            | Self::InvalidClock
            | Self::MissingAppData => StatusCode::INTERNAL_SERVER_ERROR,
            #[cfg(feature = "idp")]
            Self::IdpError(err) => err.status_code(),
        }
    }
}

fn extract(req: &HttpRequest) -> crate::Result<FirebaseUser> {
    let auth = req
        .app_data::<web::Data<FirebaseAuth>>()
        .ok_or(Error::MissingAppData)?;
    let mut values = req.headers().get_all(header::AUTHORIZATION);
    let (scheme, token) = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split_once(' '))
        .ok_or(Error::MissingCredential)?;
    let token = token.trim_start_matches(' ');
    if values.next().is_some()
        || !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
    {
        return Err(Error::MissingCredential);
    }
    auth.verify(token)
}

impl FromRequest for FirebaseUser {
    type Error = actix_web::Error;
    type Future = Ready<Result<Self, Self::Error>>;

    fn from_request(req: &HttpRequest, _: &mut dev::Payload) -> Self::Future {
        ready(extract(req).map_err(Into::into))
    }
}
