//! Optional check against Google's current keys and a real client ID token.
//! Pipe the token on stdin. Never put it in a command argument or test fixture.
#![cfg(any(feature = "openssl", feature = "rustls"))]

use actix_firebase_auth::{
    Error, FirebaseAuth, FirebaseUser, VerificationError,
};

#[actix_web::test]
#[ignore = "requires FIREBASE_PROJECT_ID and a fresh ID token on stdin"]
async fn accepts_only_the_issuing_project() {
    let project = std::env::var("FIREBASE_PROJECT_ID").unwrap();
    let expected = FirebaseAuth::new(&project).await.unwrap();
    let other = FirebaseAuth::new(format!("{project}-other")).await.unwrap();

    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    let token = line.trim_end();
    expected.verify::<FirebaseUser>(token).unwrap();
    assert!(matches!(
        other.verify::<FirebaseUser>(token),
        Err(Error::VerificationError(VerificationError::InvalidToken))
    ));
    // Expiration during the negative check must not count as success.
    expected.verify::<FirebaseUser>(token).unwrap();
}
