# Keys

## The common key and named keys

```rust
use blackcube_totp::{Totp, TotpError};

fn main() -> Result<(), TotpError> {
    let mut totp = Totp::default();

    totp.set_key("JBSWY3DPEHPK3PXP", None)?           // common key
        .set_key("GEZDGNBVGY3TQOJQ", Some("login"))?  // key of 'login'
        .set_window(10, Some("login"));               // window of 'login' only

    totp.generate(None, None, None)?;                 // code of the common key
    let code = totp.generate(None, None, Some("login"))?; // code of the key of 'login'
    assert!(totp.validate(&code, None, None, Some("login"))?);
    assert!(totp.generate(None, None, Some("unknown")).is_err()); // 'unknown' has no key

    Ok(())
}
```

One `Totp` holds several keys, each under a key identifier: the login, the password reset, the captcha of an
application, each with its own secret and, if needed, its own settings. The common key is the key used when no
identifier is given. It is not a fallback: an identifier no key was set under is an error, it never borrows the common
key. With no identifier and no common key set, `generate` and `validate` are an error too.

| Method | |
|---|---|
| `set_key(key, key_identifier)` | the key of an identifier, or the common key with `None`; returns the `Totp` |

| Error | Message |
|---|---|
| `TotpError::KeyNotFound(None)` | `Common key not found` |
| `TotpError::KeyNotFound(Some(id))` | `Key not found for identifier '<id>'` |
| `TotpError::EmptyKey(…)` | `Common key cannot be empty`, `Key for identifier '<id>' cannot be empty` |
| `TotpError::InvalidKey(…)` | `Common key is not a valid Base32 string`, `Key for identifier '<id>' is not a valid Base32 string` |

## Base32

A key is Base32 (RFC 4648), as an authenticator app displays it and as a user types it: spaces, lower case and the
`=` padding are accepted and dropped. The key is checked when it is set: an empty key, or one that holds a character
outside the alphabet, is refused there — never later, when a code is computed.

```rust
use blackcube_totp::{Totp, TotpError};

fn main() -> Result<(), TotpError> {
    let mut totp = Totp::default();

    totp.set_key("jbsw y3dp ehpk 3pxp", None)?;           // the same key as 'JBSWY3DPEHPK3PXP'
    assert!(totp.set_key("JBSWY3DP1", None).is_err());    // '1' is not Base32

    Ok(())
}
```

The last bits of a key that do not fill a byte are dropped, as the PHP drops them: a key of any length gives the code
the PHP gives.

## A new key

```rust
use blackcube_totp::Totp;

let key = Totp::default().generate_key();   // 32 characters of Base32: 160 random bits
assert_eq!(key.len(), 32);
```

`generate_key` draws 160 bits and writes them in Base32, without padding. The key is returned, not set: it is stored
by the caller (the user's record, the configuration), then given to `set_key`.

## Derived keys

With a derivation parameter, the code is computed with HMAC(key, parameter) instead of the key: a code generated for
one parameter validates with no other. One key then serves many uses — one code per user, per form, per challenge —
without a secret per use to store.

```rust
use blackcube_totp::{Totp, TotpError};

fn main() -> Result<(), TotpError> {
    let mut totp = Totp::default();

    totp.set_key("JBSWY3DPEHPK3PXP", None)?;

    let code = totp.generate(Some("user-42"), None, None)?;

    assert_eq!(totp.validate(&code, Some("user-42"), None, None)?, true);
    assert_eq!(totp.validate(&code, Some("user-43"), None, None)?, false);

    Ok(())
}
```

The HMAC uses the algorithm of the key identifier. A derivation parameter goes with a named key the same way:
`generate(Some("user-42"), None, Some("reset"))`. An empty string is a parameter, `None` is none.
