# blackcube-totp — LLM index

**Role:** time-based one-time passwords of RFC 6238 for Rust, with named keys and key derivation. Port of the PHP class `Blackcube\Totp\Totp` (`blackcube/totp`): the same key, the same settings and the same timestamp give the same code on both sides. Server only: a TOTP key never goes to a browser. No framework, nothing asynchronous.

## Crate card

| | |
|---|---|
| Crate | `blackcube-totp`, edition 2024, `rust-version` 1.94 (`Cargo.toml`) |
| Entry | the root of the crate only (`src/lib.rs`): `Totp`, `TotpOptions`, `Algorithm`, `TotpError`, constants `DEFAULT_WINDOW`, `DEFAULT_STEP`, `DEFAULT_LENGTH` |
| Struct | `Totp` (`src/totp.rs`): `new`, `set_key`, `generate`, `validate`, `generate_key`, `set_window` / `window`, `set_step` / `step`, `set_length` / `length`, `set_algorithm` / `algorithm` |
| Options | `TotpOptions` (`src/totp.rs`): public fields `window`, `step`, `length`, `algorithm`; `Default` |
| Defaults | window 1, step 30, length 6 (`DEFAULT_WINDOW`, `DEFAULT_STEP`, `DEFAULT_LENGTH`), `Algorithm::Sha1` |
| Algorithms | `enum Algorithm` (`src/algorithm.rs`): `Sha1`, `Sha224`, `Sha256`, `Sha384`, `Sha512` |
| Errors | `enum TotpError` (`src/error.rs`), `std::error::Error`, messages of the PHP |
| Requires | `hmac`, `sha1`, `sha2`, `subtle`, `data-encoding`, `rand`; no framework, no runtime |
| PHP counterpart | `blackcube/totp` (Packagist, GitHub `blackcubeio/totp`), class `Blackcube\Totp\Totp` |
| Node counterpart | `@blackcube/totp` (npm, GitHub `blackcubeio/nodejs-totp`) |
| License | BSD-3-Clause |

## Rules

- The value first, the key identifier last: every method takes `key_identifier: Option<&str>` as its last argument; `None` means the common key or the common setting.
- The common key is NOT a fallback: an identifier no key was set under is `TotpError::KeyNotFound(Some(id))` (`Key not found for identifier '<id>'`); no identifier and no common key is `TotpError::KeyNotFound(None)` (`Common key not found`) — `Totp::composite_key` in `src/totp.rs`.
- Settings are common unless a key identifier has its own: a getter with an identifier answers its own setting, or the common one.
- A mistake is refused where it is made: a step or a length out of range in `Totp::new` or the setter, a key empty or not Base32 in `set_key`, an unknown algorithm name in `parse::<Algorithm>()`. A refused value leaves the previous setting in place.
- Setters take `&mut self`, `generate` / `validate` / the getters take `&self`: a `Totp` is set while the application starts, then shared (`Arc<Totp>`); it is `Send + Sync`.
- Timestamps are `i64` SECONDS since the Unix epoch; a negative one is a moment before 1970, not an error.
- A code is a `String` of `length` digits, padded with zeros: compare it as a string, never as a number.
- Codes must stay identical to the PHP: a change of the computation is checked against the vectors of RFC 6238 and of the PHP class (`tests/totp.rs`).

## Parts

| File | Content | Read when |
|---|---|---|
| `codes.md` | `generate`, `validate`, the four settings, the window and the next step, how long a code lasts, the computation, the differences with the PHP. | before generating or validating a code, or choosing a step and a window |
| `keys.md` | `set_key`, the common key, named keys, Base32, `generate_key`, derived keys. | before setting a key or deriving one |
| `integration.md` | Installation, the `Totp` of an application, tests and their references. | before plugging the crate in or running its tests |
| `extension.md` | What is internal, what does not extend, how a change is made. | before changing the crate |
