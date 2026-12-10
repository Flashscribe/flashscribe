//! Join tokens: how a new node proves it may join.
//!
//! `fsj1.<cluster>.<expires>.<nonce>.<mac>`, where `mac` is
//! HMAC-SHA256(cluster secret, "fsj1.<cluster>.<expires>.<nonce>"), hex.
//! Any member can check a token (every node holds the directory, which
//! holds the secret); none needs to remember issued tokens. Tokens expire;
//! rotating the secret revokes all outstanding ones.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn mac(secret: &[u8], body: &str) -> String {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("any key length");
    m.update(body.as_bytes());
    hex(&m.finalize().into_bytes())
}

/// Issues a token valid until `expires_ms` (Unix milliseconds).
pub fn issue(cluster: &str, secret: &[u8], expires_ms: u64, nonce: u64) -> String {
    let body = format!("fsj1.{cluster}.{expires_ms}.{nonce:016x}");
    let m = mac(secret, &body);
    format!("{body}.{m}")
}

/// Why a token was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// Not a join token.
    Malformed,
    /// For another cluster.
    WrongCluster,
    /// Past its expiry.
    Expired,
    /// Signature does not match (forged, or the secret was rotated).
    BadSignature,
}

/// Checks a token at time `now_ms`.
pub fn verify(token: &str, cluster: &str, secret: &[u8], now_ms: u64) -> Result<(), TokenError> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    let ["fsj1", c, exp, nonce, m] = parts.as_slice() else {
        return Err(TokenError::Malformed);
    };
    let expires: u64 = exp.parse().map_err(|_| TokenError::Malformed)?;
    if *c != cluster {
        return Err(TokenError::WrongCluster);
    }
    let want = mac(secret, &format!("fsj1.{c}.{exp}.{nonce}"));
    // Constant-time comparison.
    let same = want.len() == m.len()
        && want
            .bytes()
            .zip(m.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    if !same {
        return Err(TokenError::BadSignature);
    }
    if now_ms >= expires {
        return Err(TokenError::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_verify_and_reject() {
        let t = issue("c1", b"secret", 1_000, 7);
        assert_eq!(verify(&t, "c1", b"secret", 999), Ok(()));
        assert_eq!(verify(&t, "c1", b"secret", 1_000), Err(TokenError::Expired));
        assert_eq!(
            verify(&t, "c2", b"secret", 0),
            Err(TokenError::WrongCluster)
        );
        assert_eq!(
            verify(&t, "c1", b"rotated", 0),
            Err(TokenError::BadSignature)
        );
        let forged = t.replace(".1000.", ".9999.");
        assert_eq!(
            verify(&forged, "c1", b"secret", 0),
            Err(TokenError::BadSignature)
        );
        assert_eq!(
            verify("hello", "c1", b"secret", 0),
            Err(TokenError::Malformed)
        );
    }
}
