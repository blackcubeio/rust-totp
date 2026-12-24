# blackcube-totp — Keys

## API

`impl Totp` (`src/totp.rs`).

| Method | Signature | Does |
|---|---|---|
| `set_key` | `(&mut self, key: &str, key_identifier: Option<&str>) -> Result<&mut Totp, TotpError>` | reads the key, normalized, and stores its bytes under the identifier, or as the common key |
| `generate_key` | `(&self) -> String` | 20 random bytes (`rand::fill`) in Base32, no padding: 32 characters. Returned, NOT set. |

## Common key and named keys

- Storage: the bytes of the common key in `key`, of the named keys in a `HashMap` (`struct Totp`).
- Lookup (`Totp::composite_key`): `None` → the common key; `Some(id)` → the key of that identifier. Missing → `TotpError::KeyNotFound`: `Common key not found` or `Key not found for identifier '<id>'`. The common key is never used for a named identifier.
- The settings follow the same identifier: `generate(None, None, Some("login"))` uses the key, the window, the step, the length and the algorithm of `login`, each falling back to the common setting (not the common key).

## Base32

`src/base32.rs`, internal.

- Normalization (`normalize`): ASCII whitespace removed (the `\s` of the PHP, vertical tab included), ASCII upper case, trailing `=` removed. `"jbsw y3dp ehpk 3pxp"` and `"JBSWY3DPEHPK3PXP"` are the same key.
- Check in `set_key`: empty after normalization → `TotpError::EmptyKey` (`<label> cannot be empty`); a character outside `[A-Z2-7]` → `TotpError::InvalidKey` (`<label> is not a valid Base32 string`). `<label>` is `Common key` or `Key for identifier '<id>'`; the variant holds the identifier (`Option<String>`).
- Decoding (`decode`): `data-encoding` with the RFC 4648 alphabet, no padding, trailing bits unchecked; the last bits that do not fill a byte are dropped, as in the PHP. A last block of 1, 3 or 6 characters ends with a character that brings no byte: it is dropped before decoding (`LENGTHS_WITH_AN_IDLE_CHARACTER`). A key of one character is a key of no byte, as in the PHP.
- Encoding (`encode`): `data_encoding::BASE32_NOPAD`.

## Derived keys

- With `Some(derivation_param)`, the key bytes become `HMAC(algorithm of the identifier, key, derivation_param)` (`Totp::composite_key`, `Algorithm::hmac`); the code is then computed with those bytes.
- A code generated for a parameter validates with that parameter only: one secret serves one code per user, per form, per challenge, with nothing more to store.
- The parameter is any string; the caller chooses and keeps it (user id, form name, challenge salt). `Some("")` is a parameter, `None` is none.
