//! Time-based one-time passwords of RFC 6238, with named keys and key derivation. The port of `blackcube/totp`: the
//! same key, the same settings and the same timestamp give the same code in PHP and here. No framework.

mod algorithm;
mod base32;
mod error;
mod totp;

pub use algorithm::Algorithm;
pub use error::TotpError;
pub use totp::{DEFAULT_LENGTH, DEFAULT_STEP, DEFAULT_WINDOW, Totp, TotpOptions};

/// The examples of the README and of the documentation, compiled by the tests.
#[cfg(doctest)]
mod documentation {
    #[doc = include_str!("../README.md")]
    struct Readme;
    #[doc = include_str!("../docs/index.md")]
    struct Index;
    #[doc = include_str!("../docs/installation.md")]
    struct Installation;
    #[doc = include_str!("../docs/codes.md")]
    struct Codes;
    #[doc = include_str!("../docs/keys.md")]
    struct Keys;
}
