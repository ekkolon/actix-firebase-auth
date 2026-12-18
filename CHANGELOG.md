# Changelog

## Unreleased

- `FirebaseUser::email` now uses `email_address` 0.3. Update your dependency
  if you construct or pass this field as an `EmailAddress`.
- `PublicKeysError::FetchPublicKeys` now wraps `reqwest::Error` from reqwest
  0.13. The default `openssl` feature still selects native TLS. Rustls uses
  the platform certificate verifier.
- Update `jsonwebtoken` to 12 and `base64` to 0.23. RS256 verification
  continues to use AWS-LC.

## 0.7.0

### Upgrading from 0.6

- Use Rust 1.89 or newer. Enable any Actix Web features your application
  needs directly. Thanks to [@robjtede](https://github.com/robjtede) for
  disabling implicit Actix Web defaults in [#23](https://github.com/ekkolon/actix-firebase-auth/pull/23).
- For local emulator use, enable `emulator` and call
  `FirebaseAuth::new_emulator(project_id)`. Setting
  `FIREBASE_AUTH_EMULATOR_HOST` no longer switches verification modes.
- Update test tokens to include `aud`, `iss`, `sub`, `exp`, `iat` and `auth_time`.
  The verifier checks these claims for every output type, with no expiry
  grace period. `user_id` must match `sub` when present. Use `FirebaseUser::uid()`
  for the Firebase UID.
- Use a wildcard arm when matching `Error`, `VerificationError` or
  `PublicKeysError`. The enums are non-exhaustive. The extractor now
  sends static Bearer challenges and empty error bodies. A missing linked
  provider identity maps to `403` when its error is returned to Actix.
- `FirebaseProvider` now exposes `tenant: Option<String>`. Set `tenant` to
  `None` in existing struct literals for users without a tenant. Debug output
  omits identity and profile values. Serialization still includes them.
- Production clients require the `openssl` or `rustls` feature. A build
  without either feature returns `Error::MissingTls` at startup.

### Verification and availability

- Require `jsonwebtoken` 10.3.0 or later in the 10.x series to address
  [CVE-2026-25537](https://github.com/advisories/GHSA-h395-gr6q-cpjc).
  RS256 verification uses AWS-LC independently of the HTTP TLS backend.
- Production verification requires a known RSA signing key and an RS256
  signature. Compact tokens over 16 KiB and unsupported header fields fail.
- All client clones share one refresh task. A failed refresh preserves
  valid keys until expiry. After expiry the extractor reports `503` until
  fresh keys arrive. Missing application data returns `500`.
- Public key downloads have a 10-second timeout and a 64 KiB body limit.
  Invalid or duplicate keys cause rejection of the entire update.
