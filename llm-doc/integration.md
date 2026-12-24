# blackcube-totp — Integration

## Split

- Crate: one struct, `Totp`, that holds its keys and settings in memory. No configuration file, no I/O, no global state, nothing asynchronous.
- Caller: builds the `Totp`, gives it its keys (from its configuration or its database), keeps the keys secret, and decides where a code is sent and when it is checked.

## Installation and import

```toml
[dependencies]
blackcube-totp = "1.0"
```

```rust
use blackcube_totp::{Algorithm, Totp, TotpError, TotpOptions};
```

- One entry point: the root of the crate. The modules (`algorithm`, `base32`, `error`, `totp`) are private.
- The crate ships `src/`, `tests/`, `docs/`, `llm-doc/`, `README.md` and `CHANGELOG.md` (`Cargo.toml` `include`).

## In an application

Built once, when the application starts; an error stops the start. Then shared: `Arc<Totp>`, or a field of the state of the routes.

```rust
use std::sync::Arc;

use blackcube_totp::{Algorithm, Totp, TotpError, TotpOptions};

fn totp(reset_key: &str, captcha_key: &str, captcha_algorithm: &str) -> Result<Arc<Totp>, TotpError> {
    let mut totp = Totp::new(TotpOptions {
        step: 300,
        ..TotpOptions::default()
    })?;
    let captcha_algorithm: Algorithm = captcha_algorithm.parse()?;

    totp.set_key(reset_key, Some("reset"))?
        .set_key(captcha_key, Some("captcha"))?
        .set_step(30, Some("captcha"))?
        .set_window(10, Some("captcha"))
        .set_algorithm(captcha_algorithm, Some("captcha"));

    Ok(Arc::new(totp))
}
```

A setting that has to change while the application runs is another `Totp` built and swapped by the application: the shared one has no interior mutability.

## Tests

- `tests/totp.rs`: 25 tests on 2026-12-24; 9 examples of `README.md` and `docs/` compiled and run (`mod documentation` of `src/lib.rs`). No database, no network, no environment variable, no mock.
- Two references, neither built by the crate under test:

| Reference | Cases |
|---|---|
| `RFC_VECTORS` — RFC 6238, Appendix B | 18 codes of 8 digits: `sha1`, `sha256`, `sha512` at 59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000 |
| `PHP_VECTORS` — `Blackcube\Totp\Totp` | 19 codes. The 9 of `@blackcube/totp`: defaults with and without derivation, a captcha derivation, `sha256` 8 digits derived, `sha512` 10 digits, a key typed with spaces, lower case and padding, a key whose last bits do not fill a byte, timestamp 0, timestamp -1. 10 taken from the PHP class 3.0.0 on 2026-12-24: `sha224`, `sha384` with 6 and 10 digits, keys of 9, 3, 6 and 1 characters, a key typed with tabs and line ends, a step before 1970 without derivation, an empty derivation parameter |

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

A reference code is a measurement, not an expectation written by hand: never edit one to make a test pass. A red test means the Rust differs from the PHP.
