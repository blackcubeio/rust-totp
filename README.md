# blackcube-totp

Time-based one-time passwords of RFC 6238, with named keys and key derivation: the Rust port of `blackcube/totp`.
The same key, the same settings and the same timestamp give the same code in PHP and here. No framework: the HMAC is
the one of the RustCrypto crates, on the server — a TOTP key never goes to a browser.

Documentation: [docs/](https://github.com/blackcubeio/rust-totp/blob/main/docs/index.md) for developers, [llm-doc/](https://github.com/blackcubeio/rust-totp/blob/main/llm-doc/index.md) for LLMs — both shipped in
the crate.

## Installation

```toml
[dependencies]
blackcube-totp = "1.0"
```

## Usage

```rust
use blackcube_totp::{Totp, TotpError};

fn main() -> Result<(), TotpError> {
    let mut totp = Totp::default();

    totp.set_key("JBSWY3DPEHPK3PXP", None)?            // common key
        .set_key("GEZDGNBVGY3TQOJQ", Some("login"))?;  // key of 'login'

    let code = totp.generate(None, None, None)?;       // six digits, valid for this step
    assert!(totp.validate(&code, None, None, None)?);
    totp.generate(None, None, Some("login"))?;         // the code of the key of 'login'
    totp.generate(Some("user-42"), None, None)?;       // a code derived for 'user-42', valid for no other parameter

    Ok(())
}
```

| Topic | | |
|---|---|---|
| Codes | `generate`, `validate`; the settings `window`, `step`, `length`, `algorithm` | [docs/codes.md](https://github.com/blackcubeio/rust-totp/blob/main/docs/codes.md) |
| Keys | `set_key`, the common key, named keys, derived keys, `generate_key` | [docs/keys.md](https://github.com/blackcubeio/rust-totp/blob/main/docs/keys.md) |

## Related packages

| Package | |
|---|---|
| [`blackcube/totp`](https://packagist.org/packages/blackcube/totp) ([GitHub](https://github.com/blackcubeio/totp)) | the PHP original |
| [`@blackcube/totp`](https://www.npmjs.com/package/@blackcube/totp) ([GitHub](https://github.com/blackcubeio/nodejs-totp)) | the port for Node |

## Tests

`cargo test`: the vectors of RFC 6238 and codes produced by the PHP class, no mock. See
[docs/installation.md](https://github.com/blackcubeio/rust-totp/blob/main/docs/installation.md).

## License

BSD-3-Clause, see [LICENSE.md](LICENSE.md).
