# blackcube-totp — Codes

## API

`impl Totp` (`src/totp.rs`).

| Method | Signature | Returns |
|---|---|---|
| `generate` | `(&self, derivation_param: Option<&str>, timestamp: Option<i64>, key_identifier: Option<&str>) -> Result<String, TotpError>` | the code of the step of `timestamp` (now with `None`), `length` digits padded with zeros; `Err(TotpError::KeyNotFound)` when the key is missing |
| `validate` | `(&self, token: &str, derivation_param: Option<&str>, timestamp: Option<i64>, key_identifier: Option<&str>) -> Result<bool, TotpError>` | `Ok(true)` when `token` is the code of an accepted step; `Err(TotpError::KeyNotFound)` when the key is missing |

`validate` walks the steps `current - window … current + 1` (`FUTURE_STEPS = 1`), never stops at the first match, and compares each candidate in constant time after a length check (`is_same_code`, with `subtle`): a token of another length is `Ok(false)`, never an error.

## Settings

| Setting | Type | Default | Valid values | Setter / getter |
|---|---|---|---|---|
| `window` | `u32` | 1 | any | `set_window(window, key_identifier) -> &mut Totp` / `window(key_identifier)` |
| `step` | `u32` | 30 | ≥ 1, seconds | `set_step(step, key_identifier) -> Result<&mut Totp, TotpError>` / `step(key_identifier)` |
| `length` | `u32` | 6 | 6 … 10 | `set_length(length, key_identifier) -> Result<&mut Totp, TotpError>` / `length(key_identifier)` |
| `algorithm` | `Algorithm` | `Algorithm::Sha1` | `Sha1`, `Sha224`, `Sha256`, `Sha384`, `Sha512` | `set_algorithm(algorithm, key_identifier) -> &mut Totp` / `algorithm(key_identifier)` |

- `Totp::new(options: TotpOptions) -> Result<Totp, TotpError>` calls the four setters with the options: the same checks, the same errors. `Totp::default()` is `Totp::new(TotpOptions::default())`.
- `TotpOptions` has public fields and a `Default`: `TotpOptions { step: 300, ..TotpOptions::default() }`.
- `set_x(value, Some(id))` sets the setting of that identifier only; `set_x(value, None)` the common one. Every setter returns the `Totp` (`&mut`), inside a `Result` when it can refuse: the calls chain with `?`.
- `x(Some(id))` returns the identifier's own setting, else the common one; `x(None)` the common one.
- Errors: `TotpError::StepTooShort(step)` → `Step must be at least one second, got <v>.`; `TotpError::LengthOutOfRange(length)` → `Length must be between 6 and 10 digits, got <v>.`.

## Algorithm

`enum Algorithm` (`src/algorithm.rs`), `Copy`, `Default` = `Sha1`. `Algorithm::ALL`, `as_str()` (`sha1`, `sha224`, `sha256`, `sha384`, `sha512`), `Display`, `FromStr`. `parse()` reads the name as the PHP writes it, lower case, exactly: `SHA1`, `md5` or any other name is `TotpError::UnknownAlgorithm(name)` → `Unknown hash algorithm "<name>".`.

## Validity

- Accepted steps: `window` before, the current one, one after. `window + 2` codes are valid at any time.
- A code lasts from `window × step` to `(window + 1) × step` seconds after its step started.
- Fifteen minutes: `step: 900, window: 1` (15–30 min, 3 codes), `step: 300, window: 3` (15–20 min, 5 codes), `step: 30, window: 30` (15 min–15 min 30, 32 codes).
- `window: 0`: the current step and the next one.

## Computation

`generate_code` (`src/totp.rs`, RFC 4226 section 5.3): HMAC of the counter written on 8 bytes, big endian, SIGNED (`i64::to_be_bytes`, as `pack('J')` in the PHP: a step before 1970 gives the PHP code); offset = last nibble of the digest; 4 bytes at the offset, first bit masked; modulo `10^length`; padded with zeros. Counter = `timestamp.div_euclid(step)`, the floor of the PHP (`counter` in `src/totp.rs`); without a timestamp, the system clock (`now`).

## Differences with the PHP and the Node

| PHP | Node.js | Rust |
|---|---|---|
| `new Totp(window: 1, step: 300)` | `new Totp({ window: 1, step: 300 })` | `Totp::new(TotpOptions { window: 1, step: 300, ..TotpOptions::default() })?` |
| `generate(keyIdentifier: 'login')` | `generate(null, null, 'login')` | `generate(None, None, Some("login"))?` |
| `?int $timestamp` | `number \| null`, seconds | `Option<i64>`, seconds |
| `InvalidArgumentException` | `Error` | `TotpError` in a `Result`, same messages as the PHP |
| a negative window throws | a negative window throws | `u32`: cannot be written |
| any `hash_hmac` name with a digest ≥ 20 bytes | any `createHmac` name with a digest ≥ 20 bytes | `Algorithm`: SHA-1 and the SHA-2 family; `md5` is an unknown name |
| `getWindow()`, `getStep()`… | `getWindow()`, `getStep()`… | `window()`, `step()`, `length()`, `algorithm()` |
| setters on any instance | setters on any instance | setters need `&mut`: before the `Totp` is shared |

Same defaults, same checks (`src/Totp.php` of `blackcube/totp`), same codes.
