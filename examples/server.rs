//! Run with `FIREBASE_PROJECT_ID` set to the project that issued the ID token.

use actix_firebase_auth::{FirebaseAuth, FirebaseUser};
use actix_web::{web, App, HttpServer};
use std::{env, io};

async fn protected(user: FirebaseUser) -> String {
    user.sub
}

#[actix_web::main]
async fn main() -> io::Result<()> {
    let project = env::var("FIREBASE_PROJECT_ID").map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("set FIREBASE_PROJECT_ID: {e}"),
        )
    })?;
    let auth = FirebaseAuth::new(project).await.map_err(io::Error::other)?;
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
