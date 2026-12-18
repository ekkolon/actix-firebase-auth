use thiserror::Error;

/// Reasons for rejecting a credential. Never includes the input token.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VerificationError {
    /// The signature is missing or invalid.
    #[error("invalid signature")]
    InvalidSignature,
    /// The algorithm does not match the verifier mode.
    #[error("invalid signing algorithm")]
    InvalidKeyAlgorithm,
    /// Invalid JWT structure, claim values or application payload.
    #[error("invalid Firebase ID token")]
    InvalidToken,
    /// A signed token must specify a key ID.
    #[error("missing key ID")]
    NoKidHeader,
    /// The key ID is absent from the current Google key set.
    #[error("unknown key ID")]
    NoMatchingKid,
}

/// Errors acquiring or using Google's public signing keys.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PublicKeysError {
    /// The HTTP client could not be built or the request failed.
    #[error("public key request failed")]
    FetchPublicKeys(#[from] reqwest::Error),
    /// Google did not return a complete, successful response.
    #[error("unexpected public key response status {0}")]
    UnexpectedStatus(reqwest::StatusCode),
    /// The response exceeded the size limit.
    #[error("public key response too large")]
    ResponseTooLarge,
    /// The response did not contain a usable set of distinct RSA keys.
    #[error("invalid public key set")]
    InvalidKeySet,
    /// The response lacked an unambiguous, positive cache lifetime.
    #[error("invalid public key cache lifetime")]
    InvalidLifetime,
    /// No fresh snapshot is available.
    #[error("public keys unavailable")]
    Unavailable,
}
