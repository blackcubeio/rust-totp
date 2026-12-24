use std::fmt;
use std::str::FromStr;

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};

use crate::error::TotpError;

/// The hash algorithms a code can be computed with: SHA-1, the one of an authenticator app and of `blackcube/totp`, and
/// the SHA-2 family. Each gives a digest of 20 bytes at least: the truncation of RFC 4226 reads four bytes from an
/// offset of 0 to 15, and a shorter digest (md5) does not always hold them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Algorithm {
    #[default]
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Algorithm {
    pub const ALL: [Algorithm; 5] = [
        Algorithm::Sha1,
        Algorithm::Sha224,
        Algorithm::Sha256,
        Algorithm::Sha384,
        Algorithm::Sha512,
    ];

    /// The name of the algorithm, as the PHP names it: `sha256`.
    pub fn as_str(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "sha1",
            Algorithm::Sha224 => "sha224",
            Algorithm::Sha256 => "sha256",
            Algorithm::Sha384 => "sha384",
            Algorithm::Sha512 => "sha512",
        }
    }

    /// The HMAC of a message, keyed by bytes of any length.
    pub(crate) fn hmac(self, key: &[u8], message: &[u8]) -> Vec<u8> {
        match self {
            Algorithm::Sha1 => hmac_bytes::<Hmac<Sha1>>(key, message),
            Algorithm::Sha224 => hmac_bytes::<Hmac<Sha224>>(key, message),
            Algorithm::Sha256 => hmac_bytes::<Hmac<Sha256>>(key, message),
            Algorithm::Sha384 => hmac_bytes::<Hmac<Sha384>>(key, message),
            Algorithm::Sha512 => hmac_bytes::<Hmac<Sha512>>(key, message),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Algorithm {
    type Err = TotpError;

    /// The algorithm of a name, written as the PHP writes it (`sha256`); `Unknown hash algorithm "<name>".` for any
    /// other name.
    fn from_str(algorithm_name: &str) -> Result<Algorithm, TotpError> {
        Algorithm::ALL
            .into_iter()
            .find(|algorithm| algorithm.as_str() == algorithm_name)
            .ok_or_else(|| TotpError::UnknownAlgorithm(algorithm_name.to_owned()))
    }
}

fn hmac_bytes<M: Mac + hmac::digest::KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
    // HMAC takes a key of any length
    let mut mac = <M as hmac::digest::KeyInit>::new_from_slice(key).expect("a key of any length");

    mac.update(message);

    mac.finalize().into_bytes().to_vec()
}
