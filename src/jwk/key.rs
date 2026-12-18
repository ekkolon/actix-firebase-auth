use std::collections::HashMap;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::DecodingKey;
use reqwest::header::{HeaderMap, AGE, CACHE_CONTROL};
use serde::Deserialize;
use tokio::time::Instant;

use super::PublicKeysError::{self, InvalidKeySet, InvalidLifetime};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Deserialize)]
struct KeyResponse<'a> {
    #[serde(borrow)]
    keys: Vec<&'a serde_json::value::RawValue>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: String,
    alg: String,
    kty: String,
    r#use: String,
    n: String,
    e: String,
}

impl Jwk {
    fn decode(&self) -> Result<DecodingKey, PublicKeysError> {
        if self.kid.trim().is_empty()
            || self.alg != "RS256"
            || self.kty != "RSA"
            || self.r#use != "sig"
        {
            return Err(InvalidKeySet);
        }
        let n = URL_SAFE_NO_PAD.decode(&self.n).map_err(|_| InvalidKeySet)?;
        let e = URL_SAFE_NO_PAD.decode(&self.e).map_err(|_| InvalidKeySet)?;
        // A base64urlUInt has no leading zero octet. Match the RSA
        // verifier's 2048–8192 bit modulus and 33-bit public exponent.
        let [first, .., last] = n.as_slice() else {
            return Err(InvalidKeySet);
        };
        let bits = n.len() * 8 - first.leading_zeros() as usize;
        if *first == 0 || last & 1 == 0 || !(2048..=8192).contains(&bits) {
            return Err(InvalidKeySet);
        }
        if e.len() > 5 || e.first() == Some(&0) {
            return Err(InvalidKeySet);
        }
        let exponent =
            e.iter().fold(0_u64, |v, &byte| v << 8 | u64::from(byte));
        if exponent & 1 == 0 || !(3..(1 << 33)).contains(&exponent) {
            return Err(InvalidKeySet);
        }
        Ok(DecodingKey::from_rsa_raw_components(&n, &e))
    }
}

pub(crate) struct Snapshot {
    pub keys: HashMap<String, DecodingKey>,
    pub expires: Instant,
    pub refresh: Instant,
}

impl Snapshot {
    pub(crate) fn parse(
        bytes: &[u8],
        start: Instant,
        ttl: Duration,
    ) -> Result<Self, PublicKeysError> {
        if !bytes.trim_ascii_start().starts_with(b"{") {
            return Err(InvalidKeySet);
        }
        let response: KeyResponse =
            serde_json::from_slice(bytes).map_err(|_| InvalidKeySet)?;
        let mut keys = HashMap::new();
        for raw in response.keys {
            // Deriving Deserialize for a struct also accepts a positional
            // array. Require the named members of a JSON Web Key object.
            if !raw.get().starts_with('{') {
                return Err(InvalidKeySet);
            }
            let jwk: Jwk =
                serde_json::from_str(raw.get()).map_err(|_| InvalidKeySet)?;
            let key = jwk.decode()?;
            if keys.insert(jwk.kid, key).is_some() {
                return Err(InvalidKeySet);
            }
        }
        if keys.is_empty() {
            return Err(InvalidKeySet);
        }
        let ttl = ttl.min(MAX_TTL);
        let expires = start + ttl;
        if expires <= Instant::now() {
            return Err(InvalidLifetime);
        }
        Ok(Self {
            keys,
            expires,
            refresh: expires - ttl / 10,
        })
    }

    pub async fn fetch(
        client: &reqwest::Client,
        url: &str,
    ) -> Result<Self, PublicKeysError> {
        // Count request and transfer time against the cache lifetime.
        let start = Instant::now();
        let mut response = client.get(url).send().await?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(PublicKeysError::UnexpectedStatus(response.status()));
        }
        let ttl = lifetime(response.headers())?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > MAX_RESPONSE_BYTES - bytes.len() {
                return Err(PublicKeysError::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        Self::parse(&bytes, start, ttl)
    }
}

fn seconds(value: &str) -> Result<u64, PublicKeysError> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidLifetime);
    }
    value.parse().map_err(|_| InvalidLifetime)
}

fn lifetime(headers: &HeaderMap) -> Result<Duration, PublicKeysError> {
    let mut max_age = None;
    for header in headers.get_all(CACHE_CONTROL) {
        let value = header.to_str().map_err(|_| InvalidLifetime)?;
        // Google sends simple directives. Reject quoted extensions rather
        // than interpreting a comma inside quotes as another directive.
        if value.contains('"') {
            return Err(InvalidLifetime);
        }
        for item in value.split(',') {
            let mut parts = item.splitn(2, '=');
            let name = parts.next().unwrap_or_default().trim();
            if name.eq_ignore_ascii_case("no-cache")
                || name.eq_ignore_ascii_case("no-store")
            {
                return Err(InvalidLifetime);
            }
            if name.eq_ignore_ascii_case("max-age") {
                if max_age.is_some() {
                    return Err(InvalidLifetime);
                }
                max_age =
                    Some(seconds(parts.next().ok_or(InvalidLifetime)?.trim())?);
            }
        }
    }
    let mut ages = headers.get_all(AGE).iter();
    let age = match ages.next() {
        Some(value) => seconds(value.to_str().map_err(|_| InvalidLifetime)?)?,
        None => 0,
    };
    if ages.next().is_some() {
        return Err(InvalidLifetime);
    }
    let ttl = max_age
        .ok_or(InvalidLifetime)?
        .checked_sub(age)
        .filter(|&s| s > 0)
        .ok_or(InvalidLifetime)?;
    Ok(Duration::from_secs(ttl).min(MAX_TTL))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honors_age_and_rejects_ambiguous_or_expired_lifetimes() {
        let mut headers = HeaderMap::new();
        assert!(lifetime(&headers).is_err());
        for value in [
            "public",
            "max-age",
            "max-age=",
            "max-age=-1",
            "max-age=+1",
            "max-age=0",
            "max-age=18446744073709551616",
            "max-age=2, max-age=10",
            "no-store,max-age=60",
            "no-cache, max-age=60",
            r#"other="a,max-age=60,b""#,
        ] {
            headers.insert(CACHE_CONTROL, value.parse().unwrap());
            assert!(lifetime(&headers).is_err(), "{value}");
        }
        headers.insert(
            CACHE_CONTROL,
            "max-age=18446744073709551615".parse().unwrap(),
        );
        assert_eq!(lifetime(&headers).unwrap(), MAX_TTL);
        headers.insert(
            CACHE_CONTROL,
            "public, MAX-AGE = 20, must-revalidate".parse().unwrap(),
        );
        headers.insert(AGE, "5".parse().unwrap());
        assert_eq!(lifetime(&headers).unwrap(), Duration::from_secs(15));
        headers.append(CACHE_CONTROL, "max-age=10".parse().unwrap());
        assert!(lifetime(&headers).is_err());
        headers.insert(CACHE_CONTROL, "max-age=20".parse().unwrap());
        for age in ["20", "21", "bad"] {
            headers.insert(AGE, age.parse().unwrap());
            assert!(lifetime(&headers).is_err());
        }
    }
}
