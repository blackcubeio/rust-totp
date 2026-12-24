# Installation

## Cargo

```toml
[dependencies]
blackcube-totp = "1.0"
```

Rust 1.94 or later, edition 2024. No framework and no runtime: nothing in the crate is asynchronous. The HMAC is the
one of the RustCrypto crates (`hmac`, `sha1`, `sha2`), Base32 the one of `data-encoding`, the random bytes of a new
key come from `rand`. It runs on the server — a TOTP key stays there.

## Import

```rust
use blackcube_totp::{Algorithm, Totp, TotpError, TotpOptions};
```

- One entry point, the root of the crate.
- One struct, `Totp`, its options `TotpOptions`, its algorithms `Algorithm`, its errors `TotpError`. No configuration
  file, no I/O: a `Totp` holds its keys and settings in memory.

## In an application

The `Totp` is built once, when the application starts, with the keys read from its configuration; it is then shared,
behind an `Arc` or in the state of the routes.

```rust
use std::sync::Arc;

use blackcube_totp::{Totp, TotpError, TotpOptions};

fn totp(reset_key: &str) -> Result<Arc<Totp>, TotpError> {
    let mut totp = Totp::new(TotpOptions {
        step: 300,
        ..TotpOptions::default()
    })?;

    totp.set_key(reset_key, Some("reset"))?;

    Ok(Arc::new(totp))
}
```

An error stops the start: the application does not run with a key it cannot read.

## Tests

```bash
cargo test
```

The tests need no database, no network and no environment variable. They take two references, neither built by the
crate under test:

| Reference | Cases |
|---|---|
| RFC 6238, Appendix B | 18 codes of eight digits: SHA-1, SHA-256 and SHA-512 at six timestamps, up to the year 2603 |
| the PHP class `Blackcube\Totp\Totp` | 19 codes for what the RFC does not cover: derived keys, six, eight and ten digits, `sha224` and `sha384`, keys as they are typed and keys of every length, the timestamp zero and steps before 1970 |

The other tests check the rules: the window, the next step, the named keys, the settings of a key identifier, what
is refused. A reference code is a measurement: it is never edited to make a test pass. A red test means the Rust
differs from the PHP.

The examples of this documentation are compiled by `cargo test`.
