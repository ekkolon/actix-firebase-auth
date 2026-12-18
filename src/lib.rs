//! Firebase ID token verification for Actix Web.
//!
//! Register one [`FirebaseAuth`] per Firebase project as
//! [`actix_web::web::Data`]. A handler that takes [`FirebaseUser`] runs only
//! after the extractor verifies its Bearer token.
//!
//! ```no_run
//! use actix_firebase_auth::{FirebaseAuth, FirebaseUser};
//! use actix_web::{web, App};
//!
//! async fn protected(user: FirebaseUser) -> String {
//!     user.sub
//! }
//!
//! # async fn setup() -> actix_firebase_auth::Result<()> {
//! let auth = FirebaseAuth::new("your-project-id").await?;
//! let app = App::new()
//!     .app_data(web::Data::new(auth))
//!     .route("/protected", web::get().to(protected));
//! # Ok(())
//! # }
//! ```
//!
//! For custom claims or code outside a handler, use [`FirebaseAuth::verify`].
//! Your application is responsible for tenant isolation, permissions, token
//! revocation and account status.
//!
//! # Extractor errors
//!
//! | Condition | HTTP response |
//! | --- | --- |
//! | Missing, duplicate or invalid credentials | `401` with a Bearer challenge |
//! | Missing application data or invalid system clock | `500` |
//! | No fresh signing keys | `503` |
//!
//! Actix converts **all** extractor errors to `None` for `Option<FirebaseUser>`.
//! Use [`FirebaseUser`] directly when authentication is required.
//!
//! # Cargo features
//!
//! - `openssl` (default) selects native TLS, including when both TLS
//!   features are enabled.
//! - `rustls` enables Rustls. Disable default features to select it alone.
//! - `emulator` adds an offline constructor for unsigned tokens in local tests.
//! - `idp-google` adds `GoogleUserId` for linked Google accounts and enables
//!   `idp`, which provides the shared provider error type.
//!
//! The crate leaves Actix Web's default features disabled. If you use
//! `#[actix_web::main]`, enable Actix Web's `macros` feature.

mod client;
mod error;
mod firebase;
mod impls;
mod jwk;

#[doc(inline)]
pub use client::FirebaseAuth;
#[doc(inline)]
pub use error::{Error, Result};
#[cfg(feature = "idp")]
#[doc(inline)]
pub use firebase::FirebaseIdpError;
#[doc(inline)]
pub use firebase::{FirebaseProvider, FirebaseUser};
#[cfg(feature = "idp-google")]
#[doc(inline)]
pub use firebase::{GoogleUserId, GOOGLE_IDP_ID};
#[doc(inline)]
pub use jwk::{PublicKeysError, VerificationError};

// Compile the getting-started example without duplicating it on docs.rs.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}
