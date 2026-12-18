# Changelog

## 0.7.0

### Upgrading from 0.6

- Use Rust 1.89 or newer and enable the Actix Web features you need.
- Without `openssl` (default) or `rustls`, startup returns `Error::MissingTls`.
- For tests, use `emulator` with `FirebaseAuth::new_emulator(project_id)`.
- `FIREBASE_AUTH_EMULATOR_HOST` alone no longer enables emulator mode.

### User data

- Use `FirebaseUser::uid()` for the Firebase UID.
- Set `tenant: None` in `FirebaseProvider` literals for users without a tenant.
- Debug output omits identity and profile values. Serialization includes them.

### Token verification

- Include `aud`, `iss`, `sub`, `exp`, `iat` and `auth_time` in test tokens.
- All output types use the same claim checks. Expiry has no grace period.
- If present, `user_id` must match `sub`.
- Production tokens require an RS256 signature from a known key.
- The verifier rejects tokens over 16 KiB and unsupported header fields.

### Signing keys

- All client clones share one refresh task.
- Key downloads have a 10-second timeout and a 64 KiB limit.
- An invalid or duplicate key causes the entire update to fail.
- After a failed refresh, cached keys remain usable until they expire.

### Error handling

- Match `Error`, `VerificationError` and `PublicKeysError` with a wildcard arm.
- The extractor returns empty error bodies and static Bearer challenges.

| Status | Cause |
| --- | --- |
| `401` | Missing or invalid credentials |
| `403` | A handler reports a missing linked identity |
| `500` | The application did not register the verifier |
| `503` | Cached keys expired before a refresh succeeded |

### Dependencies

- `FirebaseUser::email` now uses `email_address` 0.3.
- `PublicKeysError::FetchPublicKeys` wraps `reqwest::Error` from reqwest 0.13.
- Native TLS remains the default. Rustls uses the platform certificate verifier.
- `jsonwebtoken` 12 includes the fix for [CVE-2026-25537][advisory].
- RS256 verification uses AWS-LC with either TLS backend.
- Updated `base64` to 0.23.

Thanks to [@robjtede][rob] for disabling Actix Web defaults in [#23][pr].

[rob]: https://github.com/robjtede
[pr]: https://github.com/ekkolon/actix-firebase-auth/pull/23
[advisory]: https://github.com/advisories/GHSA-h395-gr6q-cpjc
