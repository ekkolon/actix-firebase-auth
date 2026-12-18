use std::borrow::Cow;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{crypto::aws_lc::DEFAULT_PROVIDER, Algorithm};
use serde::{de::DeserializeOwned, Deserialize, Deserializer};
use tokio::time::Instant;

use super::{
    Project, PublicKeysError, Snapshot,
    VerificationError::{
        InvalidKeyAlgorithm, InvalidSignature, InvalidToken, NoKidHeader,
        NoMatchingKid,
    },
};
use crate::{Error, Result};

const MAX_TOKEN_BYTES: usize = 16 * 1024;

// This verifier supports Firebase's compact JWT profile only. In particular,
// do not silently ignore critical extensions or alternate signing inputs.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header<'a> {
    #[serde(borrow)]
    alg: Cow<'a, str>,
    #[serde(default, borrow)]
    kid: Cow<'a, str>,
    #[serde(default, deserialize_with = "present")]
    typ: Option<String>,
}

// Optional claims may be absent, but null is not a valid value.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct Claims<'a> {
    #[serde(borrow)]
    aud: Cow<'a, str>,
    #[serde(borrow)]
    iss: Cow<'a, str>,
    #[serde(borrow)]
    sub: Cow<'a, str>,
    iat: u64,
    exp: u64,
    auth_time: u64,
    #[serde(default, deserialize_with = "present")]
    nbf: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    user_id: Option<String>,
}

impl Claims<'_> {
    fn validate(&self, project: &Project, now: u64) -> Result<()> {
        if self.aud != project.audience
            || self.iss != project.issuer
            || self.sub.is_empty()
            || self.user_id.as_ref().is_some_and(|id| id != &self.sub)
            || self.exp <= now
            || self.iat > now
            || self.auth_time > now
            || self.nbf.is_some_and(|start| start > now)
        {
            return Err(InvalidToken.into());
        }
        Ok(())
    }
}

pub(crate) enum Verifier<'a> {
    Google(&'a Snapshot),
    #[cfg(feature = "emulator")]
    Emulator,
}

fn object(segment: &str) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(segment).map_err(|_| InvalidToken)?;
    // Serde also accepts positional arrays for structs. JWTs require objects.
    if !bytes.trim_ascii_start().starts_with(b"{")
        || std::str::from_utf8(&bytes).is_err()
    {
        return Err(InvalidToken.into());
    }
    Ok(bytes)
}

impl Verifier<'_> {
    pub fn verify<T: DeserializeOwned>(
        &self,
        project: &Project,
        token: &str,
    ) -> Result<T> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(InvalidToken.into());
        }
        let (input, signature) = token.rsplit_once('.').ok_or(InvalidToken)?;
        let (header, payload) = input.split_once('.').ok_or(InvalidToken)?;
        if payload.is_empty() {
            return Err(InvalidToken.into());
        }
        let header_bytes = object(header)?;
        let header: Header =
            serde_json::from_slice(&header_bytes).map_err(|_| InvalidToken)?;

        if header
            .typ
            .is_some_and(|typ| !typ.eq_ignore_ascii_case("JWT"))
        {
            return Err(InvalidToken.into());
        }

        match self {
            Self::Google(snapshot) => {
                if header.alg != "RS256" {
                    return Err(InvalidKeyAlgorithm.into());
                }
                if header.kid.is_empty() {
                    return Err(NoKidHeader.into());
                }
                if Instant::now() >= snapshot.expires {
                    return Err(PublicKeysError::Unavailable.into());
                }
                let key = snapshot
                    .keys
                    .get(header.kid.as_ref())
                    .ok_or(NoMatchingKid)?;
                // Select RS256 locally. Cargo feature unification can enable
                // multiple backends, leaving the global provider ambiguous.
                let signature = URL_SAFE_NO_PAD
                    .decode(signature)
                    .map_err(|_| InvalidSignature)?;
                let verifier =
                    (DEFAULT_PROVIDER.verifier_factory)(&Algorithm::RS256, key)
                        .map_err(|_| InvalidSignature)?;
                verifier
                    .verify(input.as_bytes(), &signature)
                    .map_err(|_| InvalidSignature)?;
            }
            #[cfg(feature = "emulator")]
            Self::Emulator => {
                if header.alg != "none" || !signature.is_empty() {
                    return Err(InvalidToken.into());
                }
            }
        }

        let bytes = object(payload)?;
        let claims: Claims =
            serde_json::from_slice(&bytes).map_err(|_| InvalidToken)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::InvalidClock)?
            .as_secs();
        claims.validate(project, now)?;
        // A caller's type may ignore every security-sensitive field.
        Ok(serde_json::from_slice(&bytes).map_err(|_| InvalidToken)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_second_boundaries() {
        let project = Project::new("example").unwrap();
        let mut claims = Claims {
            iss: Cow::Borrowed(&project.issuer),
            aud: Cow::Borrowed(&project.audience),
            sub: "alice".into(),
            iat: 100,
            auth_time: 100,
            exp: 101,
            nbf: Some(100),
            user_id: None,
        };
        assert!(claims.validate(&project, 100).is_ok());
        assert!(claims.validate(&project, 101).is_err());
        claims.nbf = Some(101);
        assert!(claims.validate(&project, 100).is_err());
        claims.nbf = None;
        claims.iat = 101;
        assert!(claims.validate(&project, 100).is_err());
        claims.iat = 100;
        claims.auth_time = 101;
        assert!(claims.validate(&project, 100).is_err());
    }
}
