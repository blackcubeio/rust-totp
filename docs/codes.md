# Codes

## Generating and validating

```rust
use blackcube_totp::{Totp, TotpError};

fn main() -> Result<(), TotpError> {
    let mut totp = Totp::default();

    totp.set_key("JBSWY3DPEHPK3PXP", None)?;

    let code = totp.generate(None, None, None)?;                    // the code of the current step
    assert!(totp.validate(&code, None, None, None)?);

    let code = totp.generate(None, Some(1_800_000_000), None)?;     // the code at a timestamp, in SECONDS
    assert_eq!(code, "309848");
    assert!(totp.validate(&code, None, Some(1_800_000_000), None)?);

    Ok(())
}
```

| Method | Returns |
|---|---|
| `generate(derivation_param, timestamp, key_identifier)` | `Result<String, TotpError>`: the code of the key, now or at a timestamp in seconds, as a string of digits padded with zeros |
| `validate(token, derivation_param, timestamp, key_identifier)` | `Result<bool, TotpError>`: `true` when the token is the code of an accepted step |

The three last arguments are `Option`s: `None` is no derivation, now, the common key. The only error of both methods
is a key that was never set.

`validate` walks every accepted step even once a match is found, and compares each candidate in constant time: neither
the answer nor the time it takes tells which step the token sat in. A token of another length is refused.

The derivation parameter and the key identifier are described in [keys.md](keys.md).

## Settings

| Option | Default | |
|---|---|---|
| `window` | `1` | the past steps accepted with the current one when a code is validated; zero or more |
| `step` | `30` | the time a code lasts, in seconds; one or more |
| `length` | `6` | the number of digits of a code, 6 to 10 |
| `algorithm` | `Algorithm::Sha1` | the hash algorithm: `Sha1`, `Sha224`, `Sha256`, `Sha384`, `Sha512` |

The options of `Totp::new` are the common settings: every key identifier uses them, unless a setter gave it its own.
`Totp::default()` is the `Totp` of the default options.

```rust
use blackcube_totp::{Totp, TotpError, TotpOptions};

fn main() -> Result<(), TotpError> {
    let mut totp = Totp::new(TotpOptions {
        window: 1,                       // common window
        ..TotpOptions::default()
    })?;

    totp.set_window(30, Some("captcha"))  // window of 'captcha' only
        .set_window(2, None);             // common window

    assert_eq!(totp.window(Some("captcha")), 30);
    assert_eq!(totp.window(Some("login")), 2);   // the common one
    assert_eq!(totp.window(None), 2);            // the common one

    Ok(())
}
```

| Method | |
|---|---|
| `set_window`, `set_algorithm` `(value, key_identifier)` | the setting of one key identifier, or the common one; returns the `Totp` |
| `set_step`, `set_length` `(value, key_identifier)` | the same; a value out of range is a `TotpError`, and the `Totp` keeps the setting it had |
| `window`, `step`, `length`, `algorithm` `(key_identifier)` | the setting of a key identifier, the common one when it has none of its own or when none is given |

| Error | Message |
|---|---|
| `TotpError::StepTooShort(step)` | `Step must be at least one second, got <step>.` |
| `TotpError::LengthOutOfRange(length)` | `Length must be between 6 and 10 digits, got <length>.` |
| `TotpError::UnknownAlgorithm(name)` | `Unknown hash algorithm "<name>".` |

An algorithm is an `Algorithm`. Its name is read with `parse()`, written as the PHP writes it, in lower case:
`"sha256".parse::<Algorithm>()`. A name the crate does not know — `md5`, whose digest is too short for the truncation
of RFC 4226 — is refused there.

## How long a code lasts

A code is accepted if it is the code of the current step, of one of the `window` steps before it, or of the step
after it. The step after is for a clock running ahead: one, never more, whatever the window.

A code stays valid from `window × step` to `(window + 1) × step` seconds, depending on where in its step it was
generated, and `window + 2` codes are valid at any time. A code that has to stay valid longer is a longer step or a
wider window. For fifteen minutes:

| Settings | A code is accepted for | Codes valid at any time |
|---|---|---|
| `step: 900, window: 1` | 15 to 30 minutes | 3 |
| `step: 300, window: 3` | 15 to 20 minutes | 5 |
| `step: 30, window: 30` | 15 minutes to 15 minutes 30 | 32 |

With `window: 0`, the current step and the next one are accepted: a code lasts from zero to one step.

## Differences with the PHP

- The settings are a struct (`Totp::new(TotpOptions { step: 300, ..TotpOptions::default() })`), where the PHP names
  its arguments (`new Totp(step: 300)`).
- The key identifier is the last argument, an `Option` given by position (`generate(None, None, Some("login"))`),
  where the PHP can name it (`generate(keyIdentifier: 'login')`).
- A refused value is a `TotpError` in a `Result`, where the PHP throws an `InvalidArgumentException`. The messages are
  the same.
- The window, the step and the length are unsigned: a negative window cannot be written, where the PHP refuses it.
- The algorithm is one of `Algorithm` — SHA-1 and the SHA-2 family —, where the PHP takes any name `hash_hmac` knows
  whose digest is 20 bytes at least.
- The setters take the `Totp` as `&mut`: it is set while the application starts, then shared.

The codes are the same: the counter is written on eight signed bytes, as the `pack('J')` of the PHP writes it, so a
step before 1970 gives the code the PHP gives.
