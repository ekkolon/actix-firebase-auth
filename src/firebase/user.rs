use email_address::EmailAddress;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;
use url::Url;

/// Firebase identity and profile claims extracted from an ID token.
///
/// Use this type as an Actix handler parameter or as the result of
/// [`FirebaseAuth::verify`](crate::FirebaseAuth::verify). Deserializing
/// JSON directly does not authenticate a user.
///
/// Extraction requires `firebase.sign_in_provider`. When present, `picture`
/// must parse as a URL and `email` as an email address. For a different
/// payload shape, call `verify` with your own Serde type.
///
/// `Debug` omits claim values. Serialization includes profile data and linked
/// identities, so return only the fields your client needs.
///
/// # Examples
///
/// Check the tenant before looking up a user in a tenant-specific store.
///
/// ```
/// use actix_firebase_auth::FirebaseUser;
/// use actix_web::HttpResponse;
///
/// async fn profile(user: FirebaseUser) -> HttpResponse {
///     if user.firebase.tenant.as_deref() != Some("tenant-a") {
///         return HttpResponse::Forbidden().finish();
///     }
///     HttpResponse::Ok().body(user.sub)
/// }
/// ```
#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "UserClaims")]
pub struct FirebaseUser {
    /// Issuer URL for the Firebase project.
    pub iss: String,

    /// Firebase project ID from the audience claim.
    pub aud: String,

    /// Subject and canonical Firebase UID.
    pub sub: String,

    /// Time this token was issued, in Unix seconds.
    pub iat: u64,

    /// Expiration time in Unix seconds.
    pub exp: u64,

    /// Time of the original authentication, in Unix seconds.
    pub auth_time: u64,

    /// Compatibility alias for `sub`. Prefer [`Self::uid`].
    pub user_id: String,

    /// Optional top-level claim. For the sign-in method, see [`FirebaseProvider::sign_in_provider`].
    pub provider_id: Option<String>,

    /// Display name supplied by the user or identity provider.
    pub name: Option<String>,

    /// Profile picture URL. Treat this as untrusted input before fetching it.
    pub picture: Option<Url>,

    /// Email address, which may be unverified.
    pub email: Option<EmailAddress>,

    /// Whether Firebase reports the email address as verified.
    pub email_verified: Option<bool>,

    /// Sign-in method, tenant and linked accounts.
    pub firebase: FirebaseProvider,
}

/// Sign-in method, optional tenant and linked identities from the `firebase` claim.
#[derive(Clone, Serialize, Deserialize)]
pub struct FirebaseProvider {
    /// Method used for this sign-in, such as `google.com` or `password`.
    pub sign_in_provider: String,

    /// Firebase tenant ID, if present. Compare it with the tenant expected by your application.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,

    /// Linked identities keyed by provider, empty if the claim was omitted.
    #[serde(default)]
    pub identities: Map<String, Value>,
}

// Authentication claims can contain account identifiers and profile data.
// Keep diagnostics useful without copying these into application logs.
impl fmt::Debug for FirebaseUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirebaseUser").finish_non_exhaustive()
    }
}

impl fmt::Debug for FirebaseProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirebaseProvider").finish_non_exhaustive()
    }
}

impl FirebaseUser {
    /// Borrow the Firebase UID from the subject claim without allocating.
    pub fn uid(&self) -> &str {
        &self.sub
    }
}

// Some issuers omit the redundant user_id. Keep the public String field
// for existing callers without requiring two sources of identity.
#[derive(Deserialize)]
struct UserClaims {
    iss: String,
    aud: String,
    sub: String,
    iat: u64,
    exp: u64,
    auth_time: u64,
    user_id: Option<String>,
    provider_id: Option<String>,
    name: Option<String>,
    picture: Option<Url>,
    email: Option<EmailAddress>,
    email_verified: Option<bool>,
    firebase: FirebaseProvider,
}

impl TryFrom<UserClaims> for FirebaseUser {
    type Error = &'static str;

    fn try_from(user: UserClaims) -> Result<Self, Self::Error> {
        if user.sub.is_empty()
            || user.user_id.as_ref().is_some_and(|id| id != &user.sub)
        {
            return Err("invalid Firebase UID");
        }
        Ok(Self {
            user_id: user.user_id.unwrap_or_else(|| user.sub.clone()),
            sub: user.sub,
            iss: user.iss,
            aud: user.aud,
            iat: user.iat,
            exp: user.exp,
            auth_time: user.auth_time,
            provider_id: user.provider_id,
            name: user.name,
            picture: user.picture,
            email: user.email,
            email_verified: user.email_verified,
            firebase: user.firebase,
        })
    }
}
