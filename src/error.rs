/// A crate-wide result type alias using the custom [`Error`] enum.
pub type Result<T> = std::result::Result<T, Error>;

/// Unified error type for Firebase authentication-related failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The project ID is empty or contains an invalid character.
    #[error("invalid Firebase project ID")]
    InvalidProjectId,

    /// Production verification requires a Tokio runtime with time and I/O.
    #[error("no Tokio runtime available")]
    MissingRuntime,

    /// Production verification requires the `openssl` or `rustls` feature.
    #[error("enable the openssl or rustls feature for HTTPS")]
    MissingTls,

    /// The system clock cannot provide a Unix timestamp.
    #[error("invalid system time")]
    InvalidClock,

    /// The extractor could not find the configured verifier.
    #[error("missing FirebaseAuth application data")]
    MissingAppData,

    /// A single Bearer credential is required.
    #[error("missing or malformed bearer credential")]
    MissingCredential,

    /// Errors that occur while fetching or parsing Firebase public keys.
    #[error(transparent)]
    PublicKeysError(#[from] crate::jwk::PublicKeysError),

    /// Errors that occur during JWT verification or claim validation.
    #[error(transparent)]
    VerificationError(#[from] crate::jwk::VerificationError),

    /// Errors that occur during Firebase identity provider claim validation.
    #[cfg(feature = "idp")]
    #[error(transparent)]
    IdpError(#[from] crate::firebase::FirebaseIdpError),
}
