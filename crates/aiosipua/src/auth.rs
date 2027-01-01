//! SIP Digest. Applications supply a standard digest implementation and
//! a fresh client nonce. Secrets and responses deliberately have no Debug.
use crate::headers::Auth;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Md5,
    Sha256,
}

pub struct Digest<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub method: &'a str,
    pub uri: &'a str,
    pub nonce_count: u64,
}

impl Digest<'_> {
    /// The hash callback returns a lowercase hexadecimal digest. The nonce
    /// callback is called only when the peer offers qop=auth.
    pub fn credentials<E>(
        &self,
        challenge: &Auth,
        mut hash: impl FnMut(Algorithm, &[u8]) -> Result<String, E>,
        client_nonce: impl FnOnce() -> Result<String, E>,
    ) -> Result<Option<Auth>, E> {
        let get = |key: &str| {
            challenge
                .params
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };
        let nonce = get("nonce").unwrap_or_default();
        if !challenge.scheme.eq_ignore_ascii_case("Digest") || nonce.is_empty() {
            return Ok(None);
        }
        let algorithm = get("algorithm").unwrap_or("MD5");
        let kind = match algorithm.to_ascii_uppercase().as_str() {
            "MD5" => Algorithm::Md5,
            "SHA-256" => Algorithm::Sha256,
            _ => return Ok(None),
        };
        let mut options = get("qop")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .peekable();
        let qop = options.peek().is_some();
        if qop && !options.any(|s| s.eq_ignore_ascii_case("auth")) {
            return Ok(None);
        }
        let realm = get("realm").unwrap_or_default();
        let mut hex = |v: String| hash(kind, v.as_bytes());
        let a1 = hex(format!("{}:{realm}:{}", self.username, self.password))?;
        let a2 = hex(format!("{}:{}", self.method, self.uri))?;
        let mut params = vec![
            ("username".into(), self.username.into()),
            ("realm".into(), realm.into()),
            ("nonce".into(), nonce.into()),
            ("uri".into(), self.uri.into()),
            ("algorithm".into(), algorithm.into()),
        ];
        if qop {
            let nc = format!("{:08x}", self.nonce_count);
            let cnonce = client_nonce()?;
            let response = hex(format!("{a1}:{nonce}:{nc}:{cnonce}:auth:{a2}"))?;
            params.extend([
                ("response".into(), response),
                ("qop".into(), "auth".into()),
                ("nc".into(), nc),
                ("cnonce".into(), cnonce),
            ]);
        } else {
            params.push(("response".into(), hex(format!("{a1}:{nonce}:{a2}"))?));
        }
        if let Some(v) = get("opaque") {
            params.push(("opaque".into(), v.into()))
        }
        Ok(Some(Auth {
            scheme: "Digest".into(),
            params,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unsupported_challenge_never_requests_secrets() {
        let request = Digest {
            username: "u",
            password: "p",
            method: "REGISTER",
            uri: "sip:b",
            nonce_count: 1,
        };
        for header in [
            "Basic realm=a",
            "Digest nonce=b, qop=auth-int",
            "Digest nonce=b, algorithm=unknown",
        ] {
            let result =
                request.credentials::<()>(&Auth::parse(header), |_, _| panic!(), || panic!());
            assert!(result.unwrap().is_none());
        }
    }
}
