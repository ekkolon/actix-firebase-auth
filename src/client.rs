use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use serde::de::DeserializeOwned;
use tokio::{runtime::Handle, task::JoinHandle, time::sleep_until};

use crate::jwk::{Project, PublicKeysError, Snapshot, Verifier};
use crate::{Error, Result};

const JWK_URL: &str = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Verifies Firebase ID tokens for one project.
///
/// Production clients share a signing key cache across clones. The last
/// clone cancels the refresh task when dropped. Keep its Tokio runtime alive
/// while serving requests.
///
/// # Signing keys
///
/// [`Self::new`] fetches [Google's JWK set](https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com).
/// Each request has a 10-second timeout and a 64 KiB response limit.
/// Refresh starts at 90% of the cache lifetime, calculated from `max-age`
/// minus `Age` and capped at 24 hours. Failed refreshes retry after one
/// second, doubling the delay up to one minute.
///
/// A failed update leaves the last valid set in place until expiry.
/// [`Self::verify`] rejects unknown key IDs without fetching new keys.
#[derive(Clone)]
pub struct FirebaseAuth(Arc<Inner>);

struct Inner {
    project: Project,
    source: Source,
}

type Cache = Arc<RwLock<Arc<Snapshot>>>;

enum Source {
    Google {
        cache: Cache,
        task: JoinHandle<()>,
    },
    #[cfg(feature = "emulator")]
    Emulator,
}

impl Drop for Source {
    fn drop(&mut self) {
        match self {
            Self::Google { task, .. } => task.abort(),
            #[cfg(feature = "emulator")]
            Self::Emulator => {}
        }
    }
}

impl FirebaseAuth {
    /// Fetch the initial signing keys and start automatic refresh.
    ///
    /// Use the Firebase project ID, such as `my-app-123`. Enable either
    /// `openssl` or `rustls`. This constructor always requires signatures,
    /// even when `FIREBASE_AUTH_EMULATOR_HOST` is set.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid project ID, missing runtime or TLS
    /// support, or an unsuccessful initial key fetch.
    ///
    /// # Panics
    ///
    /// A custom Tokio runtime without the time or I/O driver can panic
    /// during HTTP requests. Actix Web enables both drivers.
    pub async fn new(project_id: impl AsRef<str>) -> Result<Self> {
        let project = Project::new(project_id.as_ref())?;
        if !cfg!(any(feature = "openssl", feature = "rustls")) {
            return Err(Error::MissingTls);
        }
        let runtime =
            Handle::try_current().map_err(|_| Error::MissingRuntime)?;
        // Select the backend explicitly even if another dependency enables
        // additional reqwest features. Keep native TLS as the default.
        let builder = reqwest::Client::builder();
        #[cfg(feature = "openssl")]
        let builder = builder.tls_backend_native();
        #[cfg(all(feature = "rustls", not(feature = "openssl")))]
        let builder = builder.tls_backend_rustls();
        let client = builder
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(PublicKeysError::from)?;
        let initial = Snapshot::fetch(&client, JWK_URL).await?;
        Ok(Self::start(project, &runtime, initial, move || {
            let client = client.clone();
            async move { Snapshot::fetch(&client, JWK_URL).await }
        }))
    }

    fn start<F, Fut>(
        project: Project,
        runtime: &Handle,
        initial: Snapshot,
        mut fetch: F,
    ) -> Self
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<
                Output = std::result::Result<Snapshot, PublicKeysError>,
            > + Send,
    {
        let mut next = initial.refresh;
        let cache = Arc::new(RwLock::new(Arc::new(initial)));
        // The task owns only the cache, never its own cancellation handle.
        let writer = Arc::clone(&cache);
        let task = runtime.spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                sleep_until(next).await;
                match fetch().await {
                    Ok(snapshot) => {
                        next = snapshot.refresh;
                        backoff = Duration::from_secs(1);
                        let Ok(mut guard) = writer.write() else {
                            tracing::error!("Firebase key cache poisoned");
                            return;
                        };
                        *guard = Arc::new(snapshot);
                    }
                    Err(error) => {
                        tracing::warn!(%error, ?backoff, "Firebase key refresh failed");
                        next = tokio::time::Instant::now() + backoff;
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                    }
                }
            }
        });
        Self(Arc::new(Inner {
            project,
            source: Source::Google { cache, task },
        }))
    }

    /// Accept unsigned Firebase Authentication Emulator tokens for local tests.
    ///
    /// **Anyone can mint these tokens.** Never use this client in production.
    /// Requires the `emulator` feature. No runtime or network is needed.
    /// The algorithm must be `none` and the signature segment must be empty.
    /// The same project and time checks apply as in [`Self::new`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidProjectId`] for an invalid project ID.
    ///
    /// # Examples
    ///
    /// ```
    /// use actix_firebase_auth::FirebaseAuth;
    ///
    /// let auth = FirebaseAuth::new_emulator("demo-example")?;
    /// # Ok::<(), actix_firebase_auth::Error>(())
    /// ```
    #[cfg(feature = "emulator")]
    pub fn new_emulator(project_id: impl AsRef<str>) -> Result<Self> {
        Ok(Self(Arc::new(Inner {
            project: Project::new(project_id.as_ref())?,
            source: Source::Emulator,
        })))
    }

    /// Verify a raw ID token and deserialize its payload into `T`.
    ///
    /// Pass the compact token without the `Bearer` scheme. Production
    /// verification checks the RS256 signature against a cached key selected
    /// by `kid`. Supported header fields are `alg`, `kid` and optional `typ`
    /// (`JWT`). The token may contain at most 16 KiB.
    ///
    /// The [Firebase claims](https://firebase.google.com/docs/auth/admin/verify-id-tokens)
    /// are checked even if `T` omits them. The audience must be the project
    /// ID and the issuer must be `https://securetoken.google.com/<project-id>`.
    /// The subject must be nonempty and agree with any `user_id`.
    /// Times are integer Unix seconds. `exp` must be strictly in the future.
    /// `iat`, `auth_time` and optional `nbf` cannot be in the future.
    ///
    /// # Errors
    ///
    /// Returns [`Error::VerificationError`] for invalid credentials or a
    /// payload incompatible with `T`, [`Error::PublicKeysError`] for unavailable
    /// keys, or [`Error::InvalidClock`] for a clock before the Unix epoch.
    ///
    /// # Examples
    ///
    /// ```
    /// use actix_firebase_auth::{FirebaseAuth, Result};
    /// use serde::Deserialize;
    ///
    /// #[derive(Deserialize)]
    /// struct Claims {
    ///     sub: String,
    ///     #[serde(default)]
    ///     admin: bool,
    /// }
    ///
    /// fn admin_uid(auth: &FirebaseAuth, token: &str) -> Result<Option<String>> {
    ///     let claims: Claims = auth.verify(token)?;
    ///     Ok(claims.admin.then_some(claims.sub))
    /// }
    /// ```
    pub fn verify<T: DeserializeOwned>(&self, token: &str) -> Result<T> {
        match &self.0.source {
            Source::Google { cache, .. } => {
                let snapshot = cache
                    .read()
                    .map_err(|_| PublicKeysError::Unavailable)?
                    .clone();
                Verifier::Google(&snapshot).verify(&self.0.project, token)
            }
            #[cfg(feature = "emulator")]
            Source::Emulator => {
                Verifier::Emulator.verify(&self.0.project, token)
            }
        }
    }
}

#[cfg(test)]
mod tests;
