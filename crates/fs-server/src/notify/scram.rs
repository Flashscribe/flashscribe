//! SCRAM client (RFC 5802 / RFC 7677) with SHA-256 or SHA-512, no channel
//! binding: PostgreSQL's SCRAM-SHA-256 and Kafka's SCRAM-SHA-256/512.

use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};

/// The hash function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    /// SCRAM-SHA-256.
    Sha256,
    /// SCRAM-SHA-512.
    Sha512,
}

impl Hash {
    fn mac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha512 => {
                let mut m = <Hmac<Sha512> as KeyInit>::new_from_slice(key).expect("any key length");
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    /// PBKDF2 with one output block (SCRAM's `Hi`).
    fn hi(self, password: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
        let mut s = salt.to_vec();
        s.extend_from_slice(&1u32.to_be_bytes());
        let mut u = self.mac(password, &s);
        let mut out = u.clone();
        for _ in 1..iterations {
            u = self.mac(password, &u);
            for (o, x) in out.iter_mut().zip(u.iter()) {
                *o ^= x;
            }
        }
        out
    }
}

/// A client exchange in progress.
#[derive(Debug, Clone)]
pub struct Client {
    hash: Hash,
    password: String,
    nonce: String,
    bare: String,
    server_signature: Vec<u8>,
}

/// `saslname` escaping of a user name.
fn escape(user: &str) -> String {
    user.replace('=', "=3D").replace(',', "=2C")
}

impl Client {
    /// Starts an exchange with a random nonce; returns the client and the
    /// client-first message (`n,,n=<user>,r=<nonce>`).
    pub fn start(hash: Hash, user: &str, password: &str) -> (Self, String) {
        let mut raw = [0u8; 18];
        fs_core_io::EntropyExt::fill_bytes(&fs_core_io::real::OsEntropy::new(), &mut raw);
        Self::with_nonce(hash, user, password, &B64.encode(raw))
    }

    /// Like [`Client::start`] with a given nonce (tests).
    pub fn with_nonce(hash: Hash, user: &str, password: &str, nonce: &str) -> (Self, String) {
        let bare = format!("n={},r={nonce}", escape(user));
        let first = format!("n,,{bare}");
        (
            Self {
                hash,
                password: password.to_string(),
                nonce: nonce.to_string(),
                bare,
                server_signature: Vec::new(),
            },
            first,
        )
    }

    /// The client-final message for the server-first message.
    pub fn finish(&mut self, server_first: &str) -> io::Result<String> {
        let bad = || io::Error::other("bad SCRAM server message");
        let (mut nonce, mut salt, mut iter) = (None, None, None);
        for part in server_first.split(',') {
            match part.split_once('=') {
                Some(("r", v)) => nonce = Some(v),
                Some(("s", v)) => salt = B64.decode(v).ok(),
                Some(("i", v)) => iter = v.parse::<u32>().ok(),
                Some(("e", v)) => return Err(io::Error::other(format!("SCRAM error: {v}"))),
                _ => {}
            }
        }
        let (nonce, salt, iter) = (
            nonce.ok_or_else(bad)?,
            salt.ok_or_else(bad)?,
            iter.ok_or_else(bad)?,
        );
        // A huge count would stall delivery; servers use thousands.
        if !nonce.starts_with(&self.nonce) || iter == 0 || iter > 1_000_000 {
            return Err(bad());
        }
        let h = self.hash;
        let salted = h.hi(self.password.as_bytes(), &salt, iter);
        let client_key = h.mac(&salted, b"Client Key");
        let stored_key = h.digest(&client_key);
        let without_proof = format!("c=biws,r={nonce}");
        let auth = format!("{},{server_first},{without_proof}", self.bare);
        let sig = h.mac(&stored_key, auth.as_bytes());
        let proof: Vec<u8> = client_key.iter().zip(&sig).map(|(a, b)| a ^ b).collect();
        self.server_signature = h.mac(&h.mac(&salted, b"Server Key"), auth.as_bytes());
        Ok(format!("{without_proof},p={}", B64.encode(proof)))
    }

    /// Checks the server-final message (`v=<signature>`).
    pub fn verify(&self, server_final: &str) -> io::Result<()> {
        if let Some(e) = server_final.strip_prefix("e=") {
            return Err(io::Error::other(format!("SCRAM error: {e}")));
        }
        let got = server_final
            .trim()
            .strip_prefix("v=")
            .and_then(|v| B64.decode(v.split(',').next().unwrap_or("")).ok());
        if self.server_signature.is_empty() || got.as_deref() != Some(&self.server_signature[..]) {
            return Err(io::Error::other("server SCRAM signature mismatch"));
        }
        Ok(())
    }
}

/// The server side of an exchange, for protocol tests.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Server {
    hash: Hash,
    salted: Vec<u8>,
    auth_prefix: String,
    nonce: String,
}

#[cfg(test)]
impl Server {
    /// Answers a client-first message; returns the server and its
    /// server-first message.
    pub fn start(hash: Hash, password: &str, client_first: &str) -> (Self, String) {
        let bare = client_first.strip_prefix("n,,").expect("gs2 header");
        let cnonce = bare
            .split(',')
            .find_map(|p| p.strip_prefix("r="))
            .expect("client nonce");
        let nonce = format!("{cnonce}SRV");
        let salt = b"test-salt";
        let first = format!("r={nonce},s={},i=4096", B64.encode(salt));
        let salted = hash.hi(password.as_bytes(), salt, 4096);
        (
            Self {
                hash,
                salted,
                auth_prefix: format!("{bare},{first}"),
                nonce,
            },
            first,
        )
    }

    /// Checks the client's proof; returns the server-final message.
    pub fn finish(&self, client_final: &str) -> Result<String, String> {
        let h = self.hash;
        let (without, proof) = client_final.rsplit_once(",p=").ok_or("no proof")?;
        if without != format!("c=biws,r={}", self.nonce) {
            return Err(format!("bad client-final {without}"));
        }
        let auth = format!("{},{without}", self.auth_prefix);
        let client_key = h.mac(&self.salted, b"Client Key");
        let stored = h.digest(&client_key);
        let sig = h.mac(&stored, auth.as_bytes());
        let recovered: Vec<u8> = B64
            .decode(proof)
            .map_err(|e| e.to_string())?
            .iter()
            .zip(&sig)
            .map(|(a, b)| a ^ b)
            .collect();
        if h.digest(&recovered) != stored {
            return Err("wrong password".into());
        }
        let server_sig = h.mac(&h.mac(&self.salted, b"Server Key"), auth.as_bytes());
        Ok(format!("v={}", B64.encode(server_sig)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_accepts_the_client_and_rejects_a_wrong_password() {
        for hash in [Hash::Sha256, Hash::Sha512] {
            let (mut c, first) = Client::start(hash, "u", "right");
            let (srv, server_first) = Server::start(hash, "right", &first);
            let fin = c.finish(&server_first).expect("finish");
            c.verify(&srv.finish(&fin).expect("proof")).expect("verify");
            let (mut bad, first) = Client::start(hash, "u", "wrong");
            let (srv, server_first) = Server::start(hash, "right", &first);
            let fin = bad.finish(&server_first).expect("finish");
            assert!(srv.finish(&fin).is_err());
        }
    }

    #[test]
    fn matches_rfc7677() {
        // The example exchange of RFC 7677, section 3.
        let (mut c, first) =
            Client::with_nonce(Hash::Sha256, "user", "pencil", "rOprNGfwEbeRWgbNEkqO");
        assert_eq!(first, "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
        let fin = c
            .finish("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
            .expect("finish");
        assert_eq!(
            fin,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        c.verify("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .expect("server signature");
        assert!(c.verify("v=AAAA").is_err());
    }

    /// A server-side computation for SHA-512, from the RFC's definitions.
    #[test]
    fn sha512_round_trip_against_a_server_computation() {
        let (mut c, first) = Client::with_nonce(Hash::Sha512, "a=b,c", "pw", "cnonce");
        assert_eq!(first, "n,,n=a=3Db=2Cc,r=cnonce");
        let salt = b"salty";
        let server_first = format!("r=cnonceSRV,s={},i=4096", B64.encode(salt));
        let fin = c.finish(&server_first).expect("finish");
        // Server: recompute the proof and check it.
        let h = Hash::Sha512;
        let salted = h.hi(b"pw", salt, 4096);
        let client_key = h.mac(&salted, b"Client Key");
        let stored = h.digest(&client_key);
        let (without, proof) = fin.rsplit_once(",p=").expect("proof");
        let auth = format!("n=a=3Db=2Cc,r=cnonce,{server_first},{without}");
        let sig = h.mac(&stored, auth.as_bytes());
        let recovered: Vec<u8> = B64
            .decode(proof)
            .expect("b64")
            .iter()
            .zip(&sig)
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(h.digest(&recovered), stored, "proof verifies");
        let server_sig = h.mac(&h.mac(&salted, b"Server Key"), auth.as_bytes());
        c.verify(&format!("v={}", B64.encode(server_sig)))
            .expect("server signature");
    }
}
