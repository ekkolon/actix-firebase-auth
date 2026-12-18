# actix-firebase-auth

Verify Firebase ID tokens in [Actix Web](https://actix.rs/) handlers.
Add `FirebaseUser` to a handler to require a Bearer token and read the user's UID.

[API reference](https://docs.rs/actix-firebase-auth) · [Example server](https://github.com/ekkolon/actix-firebase-auth/blob/main/examples/server.rs) · [Migration notes](https://github.com/ekkolon/actix-firebase-auth/blob/main/CHANGELOG.md)

## Installation

Requires Rust 1.89 or later and Actix Web 4.

```sh
cargo add actix-web@4 actix-firebase-auth
```

The default `openssl` feature uses the platform's native TLS backend for
signing key downloads. It takes precedence if both TLS features are enabled.
To use Rustls, disable the default features.

```sh
cargo add actix-web@4
cargo add actix-firebase-auth --no-default-features --features rustls
```

## Protect a route

Replace `your-project-id` with your Firebase project ID. Create the verifier
once before starting the server so all workers share Google's signing keys.

```rust,no_run
use actix_firebase_auth::{FirebaseAuth, FirebaseUser};
use actix_web::{web, App, HttpServer};
use std::io;

async fn protected(user: FirebaseUser) -> String {
    user.sub
}

#[actix_web::main]
async fn main() -> io::Result<()> {
    let auth = FirebaseAuth::new("your-project-id")
        .await
        .map_err(io::Error::other)?;
    let auth = web::Data::new(auth);

    HttpServer::new(move || {
        App::new()
            .app_data(auth.clone())
            .route("/protected", web::get().to(protected))
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await
}
```

Set `FIREBASE_ID_TOKEN` to a current ID token from the Firebase client SDK,
then call the route. Use HTTPS outside local development.

```sh
curl -i -H "Authorization: Bearer $FIREBASE_ID_TOKEN" http://127.0.0.1:8080/protected
```

The handler returns the UID. The extractor responds with `401` for missing
or invalid credentials and `503` if cached keys expire during an outage.
Use `FirebaseUser` directly on protected routes. Actix converts extraction
errors to `None` for `Option<FirebaseUser>`.

## What the verifier checks

`FirebaseAuth::new` fetches Google's public keys and starts a background
refresh task. Initialization fails if the first fetch fails.

For each request, the extractor verifies the RS256 signature with a cached
key and checks the audience, issuer, subject and timestamps.

Your application decides what the user may access. In multi-tenant apps,
check `user.firebase.tenant` against the expected tenant before using the UID.
The verifier does not check revocation or whether an account is disabled.

For local tests, enable `emulator` and call `FirebaseAuth::new_emulator`.
**This accepts unsigned tokens.** Setting `FIREBASE_AUTH_EMULATOR_HOST`
alone never enables emulator mode.

## License and contributions

Originally forked from [firebase-auth](https://github.com/trchopan/firebase-auth).
Licensed under [MIT](https://github.com/ekkolon/actix-firebase-auth/blob/main/LICENSE-MIT)
or [Apache-2.0](https://github.com/ekkolon/actix-firebase-auth/blob/main/LICENSE-APACHE)
at your discretion. See the [security policy](https://github.com/ekkolon/actix-firebase-auth/security/policy)
to report a security issue privately.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
