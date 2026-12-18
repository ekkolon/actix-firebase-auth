use std::sync::{
    atomic::{AtomicUsize, Ordering},
    LazyLock,
};
use std::time::{SystemTime, UNIX_EPOCH};

use actix_web::{
    http::{header, StatusCode},
    test as aw, web, App, HttpResponse,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::{advance, Instant};

use super::*;
use crate::{FirebaseUser, VerificationError};

// An independent signer with an ephemeral private key. No files or shell.
static SIGNER: LazyLock<PKey<Private>> =
    LazyLock::new(|| PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap());

fn jwk(kid: &str) -> Value {
    public_key(&SIGNER, kid)
}

fn public_key(signer: &PKey<Private>, kid: &str) -> Value {
    let key = signer.rsa().unwrap();
    json!({"kid": kid, "use": "sig", "kty": "RSA", "alg": "RS256",
        "n": B64.encode(key.n().to_vec()), "e": B64.encode(key.e().to_vec())})
}

fn snapshot(kid: &str) -> Snapshot {
    snapshot_with(&SIGNER, kid)
}

fn snapshot_with(signer: &PKey<Private>, kid: &str) -> Snapshot {
    let bytes = json!({"keys": [public_key(signer, kid)]}).to_string();
    Snapshot::parse(bytes.as_bytes(), Instant::now(), Duration::from_secs(10))
        .unwrap()
}

fn auth() -> FirebaseAuth {
    FirebaseAuth::start(
        Project::new("example").unwrap(),
        &Handle::current(),
        snapshot("first"),
        std::future::pending,
    )
}

fn claims() -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({"aud": "example", "iss": "https://securetoken.google.com/example",
        "sub": "alice", "iat": now, "exp": now+3600, "auth_time": now-20,
        "firebase": {"sign_in_provider":"anonymous"}, "role":"reader"})
}

const HEADER: &str = r#"{"alg":"RS256","kid":"first","typ":"JWT"}"#;

fn signed(header: &str, body: &str) -> String {
    signed_by(&SIGNER, header, body)
}

fn signed_by(key: &PKey<Private>, header: &str, body: &str) -> String {
    let input = format!("{}.{}", B64.encode(header), B64.encode(body));
    let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
    signer.update(input.as_bytes()).unwrap();
    format!("{input}.{}", B64.encode(signer.sign_to_vec().unwrap()))
}

fn unsigned(body: &Value) -> String {
    format!(
        "{}.{}.",
        B64.encode(r#"{"alg":"none","typ":"JWT"}"#),
        B64.encode(body.to_string())
    )
}

#[tokio::test]
async fn verifies_firebase_user_and_custom_payload() {
    #[derive(Deserialize)]
    struct AppClaims {
        role: String,
    }
    let auth = auth();
    let mut body = claims();
    for _ in 0..2 {
        let token = signed(HEADER, &body.to_string());
        let user = auth.verify::<FirebaseUser>(&token).unwrap();
        assert_eq!(user.uid(), "alice");
        assert_eq!(user.user_id, user.sub);
        assert!(user.firebase.identities.is_empty());
        assert_eq!(auth.verify::<AppClaims>(&token).unwrap().role, "reader");
        body["user_id"] = json!("alice");
    }
}

#[tokio::test]
async fn verifies_and_round_trips_typed_profile_claims() {
    let auth = auth();
    let mut body = claims();
    body["email"] = json!("alice+test@example.com");
    body["picture"] = json!("https://example.com/alice.png");
    let token = signed(HEADER, &body.to_string());
    let user = auth.verify::<FirebaseUser>(&token).unwrap();
    let profile = serde_json::to_value(user).unwrap();
    assert_eq!(profile["email"], body["email"]);
    assert_eq!(profile["picture"], body["picture"]);

    for (name, invalid) in
        [("email", "missing-domain@"), ("picture", "relative/path")]
    {
        let mut malformed = body.clone();
        malformed[name] = json!(invalid);
        let token = signed(HEADER, &malformed.to_string());
        assert!(matches!(
            auth.verify::<FirebaseUser>(&token),
            Err(Error::VerificationError(VerificationError::InvalidToken))
        ));
    }
}

#[tokio::test]
async fn required_claims_are_independent_of_output_type() {
    let auth = auth();
    for name in ["aud", "iss", "exp", "iat", "auth_time", "sub"] {
        let mut body = claims();
        body.as_object_mut().unwrap().remove(name);
        let token = signed(HEADER, &body.to_string());
        assert!(auth.verify::<Value>(&token).is_err(), "missing {name}");
    }
    for (name, value) in [
        ("aud", json!(["example"])),
        ("aud", json!("other")),
        ("iss", json!("example")),
        ("iss", json!("https://securetoken.google.com/other")),
        ("sub", json!("")),
        ("sub", json!(123)),
        ("exp", json!(0)),
        ("exp", json!("12345678900")),
        ("iat", json!(u64::MAX)),
        ("auth_time", json!(u64::MAX)),
        ("nbf", json!(u64::MAX)),
        ("nbf", Value::Null),
        ("nbf", json!("12345678900")),
        ("nbf", json!(false)),
        ("iat", json!("1")),
        ("auth_time", json!("1")),
        ("iss", json!(["https://securetoken.google.com/example"])),
        ("user_id", json!("bob")),
        ("user_id", Value::Null),
        ("exp", json!(2.5)),
        ("iat", json!(-1)),
    ] {
        let mut body = claims();
        body[name] = value;
        let token = signed(HEADER, &body.to_string());
        assert!(auth.verify::<Value>(&token).is_err(), "{name}");
    }
}

#[tokio::test]
async fn rejects_ambiguous_or_malformed_input_and_unsigned_tokens() {
    let auth = auth();
    let body = claims().to_string();
    for header in [
        r#"{"alg":"none","kid":"first"}"#,
        r#"{"alg":"HS256","kid":"first"}"#,
        r#"{"alg":"RS256"}"#,
        r#"{"alg":"RS256","kid":""}"#,
        r#"{"alg":"RS256","kid":"first","typ":"at+jwt"}"#,
        r#"{"alg":"RS256","kid":"second"}"#,
        r#"{"alg":"RS256","alg":"RS256","kid":"first"}"#,
        r#"{"alg":"RS256","kid":"first","crit":["b64"],"b64":false}"#,
        r#"["RS256","first","JWT"]"#,
        "not-json",
    ] {
        assert!(
            auth.verify::<Value>(&signed(header, &body)).is_err(),
            "{header}"
        );
    }
    let token = signed(HEADER, &body);
    let (input, sig) = token.rsplit_once('.').unwrap();
    let other = signed(HEADER, "{}");
    let other_sig = other.rsplit_once('.').unwrap().1;
    assert!(matches!(
        auth.verify::<Value>(&format!("{input}.{other_sig}")),
        Err(Error::VerificationError(
            VerificationError::InvalidSignature
        ))
    ));
    let duplicate = body.replacen('{', r#"{"sub":"bob","#, 1);
    for invalid in [
        String::new(),
        "a.b.c".into(),
        "x".repeat(16_385),
        format!("{input}."),
        format!("{input}.{sig}."),
        unsigned(&claims()),
        signed(HEADER, &duplicate),
        signed(HEADER, "[]"),
        signed(HEADER, "bad"),
    ] {
        assert!(auth.verify::<Value>(&invalid).is_err());
    }
}

#[cfg(feature = "emulator")]
#[test]
fn emulator_is_offline_unsigned_only_and_project_scoped() {
    let auth = FirebaseAuth::new_emulator("example").unwrap();
    let mut body = claims();
    body["custom"] = json!("🦀");
    let token = unsigned(&body);
    assert_eq!(auth.verify::<Value>(&token).unwrap(), body);
    assert!(auth.verify::<Value>(&format!("{token}x")).is_err());
    assert!(auth
        .verify::<Value>(&signed(HEADER, &body.to_string()))
        .is_err());
    body["exp"] = json!(0);
    assert!(auth.verify::<Value>(&unsigned(&body)).is_err());
    assert!(FirebaseAuth::new_emulator("other")
        .unwrap()
        .verify::<Value>(&token)
        .is_err());
}

#[tokio::test]
async fn rejects_invalid_project_before_fetch() {
    for id in ["", " ", " project", "a/b", "foo\n"] {
        assert!(matches!(
            FirebaseAuth::new(id).await,
            Err(Error::InvalidProjectId)
        ));
    }
}

#[test]
fn rejects_partial_invalid_or_ambiguous_key_sets() {
    let parse = |value: &Value| {
        Snapshot::parse(
            value.to_string().as_bytes(),
            Instant::now(),
            Duration::from_secs(60),
        )
    };
    let good = jwk("first");
    let positional =
        json!(["first", "RS256", "RSA", "sig", good["n"], good["e"]]);
    assert!(parse(&json!({"keys":[positional]})).is_err());
    assert!(parse(&json!({"keys":[]})).is_err());
    assert!(parse(&json!({"keys":[good,good]})).is_err());
    for (field, value) in [
        ("kid", ""),
        ("kty", "EC"),
        ("alg", "PS256"),
        ("use", "enc"),
        ("n", "bad/"),
        ("n", "AQAB"),
        ("e", ""),
        ("e", "Ag"),
        ("e", "AQ"),
    ] {
        let mut bad = jwk("second");
        bad[field] = json!(value);
        assert!(parse(&json!({"keys":[good,bad]})).is_err(), "{field}");
    }
}

async fn tick(seconds: u64) {
    advance(Duration::from_secs(seconds)).await;
    tokio::task::yield_now().await;
}

#[tokio::test(start_paused = true)]
async fn refresh_survives_clone_drop_and_recovers_after_expiry() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let replacement = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let new_header = HEADER.replace("first", "second");
    let second = signed_by(&replacement, &new_header, &claims().to_string());
    let wrong_key = signed(&new_header, &claims().to_string());
    let client = FirebaseAuth::start(
        Project::new("example").unwrap(),
        &Handle::current(),
        snapshot("first"),
        move || {
            std::future::ready(match counter.fetch_add(1, Ordering::SeqCst) {
                0 | 1 => Err(PublicKeysError::InvalidKeySet),
                _ => Ok(snapshot_with(&replacement, "second")),
            })
        },
    );
    let worker = client.clone();
    drop(client);
    let first = signed(HEADER, &claims().to_string());

    for _ in 0..10 {
        assert!(worker.verify::<Value>(&second).is_err());
    }
    tokio::task::yield_now().await;
    tick(8).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    tick(1).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(worker.verify::<Value>(&first).is_ok());
    tick(1).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(matches!(
        worker.verify::<Value>(&first),
        Err(Error::PublicKeysError(PublicKeysError::Unavailable))
    ));
    tick(1).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    tick(1).await;
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(worker.verify::<Value>(&first).is_err());
    assert!(worker.verify::<Value>(&second).is_ok());
    assert!(matches!(
        worker.verify::<Value>(&wrong_key),
        Err(Error::VerificationError(
            VerificationError::InvalidSignature
        ))
    ));
    drop(worker);
    tick(100).await;
    assert_eq!(Arc::strong_count(&calls), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

async fn protected(user: FirebaseUser) -> HttpResponse {
    HttpResponse::Ok().body(user.sub)
}

#[tokio::test(start_paused = true)]
async fn extractor_challenges_only_authentication_failures() {
    let app = aw::init_service(
        App::new()
            .app_data(web::Data::new(auth()))
            .route("/", web::get().to(protected)),
    )
    .await;
    let token = signed(HEADER, &claims().to_string());
    let credential = format!("bEaReR  {token}");
    let request = || {
        aw::TestRequest::get()
            .insert_header((header::AUTHORIZATION, credential.as_str()))
    };
    assert_eq!(
        aw::call_and_read_body(&app, request().to_request()).await,
        "alice"
    );
    for req in [
        aw::TestRequest::get(),
        aw::TestRequest::get()
            .insert_header((header::AUTHORIZATION, "Basic X")),
        request().append_header((header::AUTHORIZATION, "Bearer other")),
    ] {
        let response = aw::call_service(&app, req.to_request()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            r#"Bearer realm="firebase""#
        );
    }
    let req = aw::TestRequest::get()
        .insert_header((header::AUTHORIZATION, "Bearer invalid"))
        .to_request();
    let response = aw::call_service(&app, req).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        r#"Bearer realm="firebase", error="invalid_token""#
    );
    assert!(aw::read_body(response).await.is_empty());

    tick(10).await;
    let response = aw::call_service(&app, request().to_request()).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
}

#[tokio::test]
async fn missing_application_data_is_a_server_error() {
    let app =
        aw::init_service(App::new().route("/", web::get().to(protected))).await;
    let response =
        aw::call_service(&app, aw::TestRequest::get().to_request()).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
}

// Exercise the response stream without a Google dependency or global proxies.
async fn fetch(
    status: &str,
    body: &str,
) -> std::result::Result<Snapshot, PublicKeysError> {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let reply = format!("HTTP/1.1 {status}\r\nCache-Control: public, max-age=120\r\nAge: 20\r\nConnection: close\r\n\r\n{body}");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
            assert!(request.len() < 4096);
        }
        socket.write_all(reply.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let result = Snapshot::fetch(&client, &url).await;
    server.await.unwrap();
    result
}

#[tokio::test]
async fn fetch_checks_status_size_lifetime_and_body() {
    let body = json!({"keys":[jwk("example")]}).to_string();
    let before = Instant::now();
    let result = fetch("200 OK", &body).await.unwrap();
    assert!(result.keys.contains_key("example"));
    assert!(result.expires >= before + Duration::from_secs(100));
    assert!(result.expires <= Instant::now() + Duration::from_secs(100));
    assert!(matches!(
        fetch("503 Unavailable", &body).await,
        Err(PublicKeysError::UnexpectedStatus(_))
    ));
    assert!(matches!(
        fetch("200 OK", "bogus").await,
        Err(PublicKeysError::InvalidKeySet)
    ));
    assert!(matches!(
        fetch("200 OK", &" ".repeat(65_537)).await,
        Err(PublicKeysError::ResponseTooLarge)
    ));
}

#[tokio::test]
async fn verification_is_safe_to_share_across_workers() {
    let client = auth();
    let token = signed(HEADER, &claims().to_string());
    let mut workers = Vec::new();
    for _ in 0..4 {
        let worker = client.clone();
        let credential = token.clone();
        workers.push(std::thread::spawn(move || {
            for _ in 0..32 {
                let user: FirebaseUser = worker.verify(&credential).unwrap();
                assert_eq!(user.uid(), "alice");
            }
        }));
    }
    for worker in workers {
        worker.join().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn never_installs_keys_that_expired_during_transfer() {
    let start = Instant::now();
    tick(2).await;
    let bytes = json!({"keys":[jwk("first")]}).to_string();
    assert!(matches!(
        Snapshot::parse(bytes.as_bytes(), start, Duration::from_secs(2)),
        Err(PublicKeysError::InvalidLifetime)
    ));
}

#[tokio::test]
async fn token_size_limit_applies_to_valid_signatures() {
    let auth = auth();
    let mut body = claims();
    body["custom"] = json!("x".repeat(13_000));
    let token = signed(HEADER, &body.to_string());
    assert!(token.len() > 16 * 1024);
    assert!(auth.verify::<Value>(&token).is_err());
}

#[tokio::test]
async fn preserves_tenant_and_keeps_identity_out_of_debug_logs() {
    let mut body = claims();
    body["firebase"]["tenant"] = json!("tenant-a");
    body["firebase"]["identities"] = json!({"email":["alice@example.com"]});
    body["email"] = json!("alice@example.com");
    let user = auth()
        .verify::<FirebaseUser>(&signed(HEADER, &body.to_string()))
        .unwrap();
    assert_eq!(user.firebase.tenant.as_deref(), Some("tenant-a"));
    let log = format!("{user:?} {:?}", user.firebase);
    assert!(!log.contains("alice"));
    assert!(!log.contains("tenant-a"));
}

#[tokio::test]
async fn escaped_json_strings_retain_their_meaning() {
    let body = claims().to_string().replace("alice", r"al\u0069ce");
    let header = HEADER.replace("first", r"f\u0069rst");
    assert_eq!(
        auth()
            .verify::<FirebaseUser>(&signed(&header, &body))
            .unwrap()
            .uid(),
        "alice"
    );
}

#[tokio::test(start_paused = true)]
async fn dropping_last_client_cancels_in_flight_fetch() {
    let marker = Arc::new(());
    let task_marker = marker.clone();
    let client = FirebaseAuth::start(
        Project::new("example").unwrap(),
        &Handle::current(),
        snapshot("first"),
        move || {
            let in_flight = task_marker.clone();
            async move {
                let result = std::future::pending().await;
                drop(in_flight);
                result
            }
        },
    );
    tokio::task::yield_now().await;
    tick(9).await;
    assert_eq!(Arc::strong_count(&marker), 3);
    drop(client);
    tokio::task::yield_now().await;
    assert_eq!(Arc::strong_count(&marker), 1);
}

#[cfg(not(any(feature = "openssl", feature = "rustls")))]
#[tokio::test]
async fn production_requires_explicit_tls_support() {
    assert!(matches!(
        FirebaseAuth::new("example").await,
        Err(Error::MissingTls)
    ));
}
