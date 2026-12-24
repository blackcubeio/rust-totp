use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use subtle::ConstantTimeEq;

use crate::algorithm::Algorithm;
use crate::base32;
use crate::error::TotpError;

/// The settings of a `Totp` built without options — the defaults of `blackcube/totp`. The window is the number of
/// past steps accepted with the current one.
pub const DEFAULT_WINDOW: u32 = 1;
pub const DEFAULT_STEP: u32 = 30;
pub const DEFAULT_LENGTH: u32 = 6;

/// What a code can be computed with. RFC 4226 section 5.3 defines the truncation for six to eight digits; ten is where
/// the truncated value, 31 bits, stops giving digits.
const MIN_LENGTH: u32 = 6;
const MAX_LENGTH: u32 = 10;

/// The steps accepted AFTER the current one, whatever the window: the code of the next step is what a clock running
/// ahead produces. The window only reaches into the past.
const FUTURE_STEPS: i64 = 1;

/// The bytes of a new key: 160 bits.
const KEY_BYTES: usize = 20;

/// The COMMON settings of a `Totp`: every key identifier uses them, unless a setter gave it its own. Everything has a
/// default: `TotpOptions::default()` is the TOTP of an authenticator app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpOptions {
    /// The past steps accepted with the current one when a code is validated: 1 by default. One step ahead is accepted
    /// too, never more. A code stays valid from `window × step` to `(window + 1) × step` seconds.
    pub window: u32,
    /// The time a code lasts, in seconds: 30 by default.
    pub step: u32,
    /// The number of digits of a code, 6 to 10: 6 by default.
    pub length: u32,
    /// The hash algorithm: `Algorithm::Sha1` by default.
    pub algorithm: Algorithm,
}

impl Default for TotpOptions {
    fn default() -> TotpOptions {
        TotpOptions {
            window: DEFAULT_WINDOW,
            step: DEFAULT_STEP,
            length: DEFAULT_LENGTH,
            algorithm: Algorithm::default(),
        }
    }
}

/// TIME-BASED ONE-TIME PASSWORDS of RFC 6238 — the port of `Totp` (`blackcube/totp`, `src/Totp.php`): the same keys,
/// the same settings and the same timestamp give the same code in PHP and here.
///
/// ONE RULE FOR EVERY METHOD: the value first, the key identifier last. With `None`, the method works on the common
/// value. A setter returns the `Totp`: the calls chain.
///
/// The keys are NAMED: `set_key(key, Some("login"))` once, then `generate(None, None, Some("login"))` and
/// `validate(token, None, None, Some("login"))`. `set_key(key, None)` sets the COMMON key, the one
/// `generate(None, None, None)` and `validate(token, None, None, None)` use. It is not a fallback: an identifier no
/// key was set under is an error, it never borrows the common key. A key can be DERIVED for one use: with a
/// derivation parameter, the code is computed with HMAC(key, parameter) instead of the key — a code generated for one
/// parameter validates with no other.
///
/// The four settings (window, step, length, algorithm) are COMMON to every key identifier, unless a setter gave one
/// its own: `set_window(10, Some("login"))` changes the window of `login` and of nothing else, `set_window(10, None)`
/// the common one. A getter called with a key identifier answers its own setting, or the common one; called with
/// none, the common one.
///
/// The window is the number of PAST steps accepted with the current one. A code stays valid from window × step to
/// (window + 1) × step seconds, depending on where in its step it was generated. One step ahead is accepted too, never
/// more, for a clock running ahead: window + 2 codes are valid at any time.
///
/// A code that has to stay valid longer is a longer step or a wider window. Fifteen minutes is step 900 and window 1
/// (15 to 30 minutes, three codes) or step 30 and window 30 (15 minutes to 15 minutes 30, thirty-two codes).
///
/// Timestamps are in SECONDS, as in the PHP. The keys and the settings are set while the `Totp` is built (`&mut`);
/// once shared by the application, it only generates and validates.
#[derive(Debug, Clone)]
pub struct Totp {
    window: u32,
    step: u32,
    length: u32,
    algorithm: Algorithm,
    key: Option<Vec<u8>>,
    keys: HashMap<String, Vec<u8>>,
    windows: HashMap<String, u32>,
    steps: HashMap<String, u32>,
    lengths: HashMap<String, u32>,
    algorithms: HashMap<String, Algorithm>,
}

impl Totp {
    /// The options are the COMMON settings. A setting out of range is refused, here as in its setter.
    pub fn new(options: TotpOptions) -> Result<Totp, TotpError> {
        let mut totp = Totp {
            window: DEFAULT_WINDOW,
            step: DEFAULT_STEP,
            length: DEFAULT_LENGTH,
            algorithm: Algorithm::default(),
            key: None,
            keys: HashMap::new(),
            windows: HashMap::new(),
            steps: HashMap::new(),
            lengths: HashMap::new(),
            algorithms: HashMap::new(),
        };

        totp.set_window(options.window, None)
            .set_step(options.step, None)?
            .set_length(options.length, None)?
            .set_algorithm(options.algorithm, None);

        Ok(totp)
    }

    /// The past steps accepted with the current one: of a key identifier, or the common ones without one.
    pub fn set_window(&mut self, window: u32, key_identifier: Option<&str>) -> &mut Totp {
        match key_identifier {
            Some(key_identifier) => {
                self.windows.insert(key_identifier.to_owned(), window);
            }
            None => self.window = window,
        }

        self
    }

    /// The window of a key identifier, the common one when it has none of its own or when no identifier is given.
    pub fn window(&self, key_identifier: Option<&str>) -> u32 {
        key_identifier
            .and_then(|key_identifier| self.windows.get(key_identifier).copied())
            .unwrap_or(self.window)
    }

    /// The time a step lasts, in seconds: of a key identifier, or the common one without one.
    pub fn set_step(&mut self, step: u32, key_identifier: Option<&str>) -> Result<&mut Totp, TotpError> {
        match (step < 1, key_identifier) {
            (true, _) => Err(TotpError::StepTooShort(step)),
            (false, Some(key_identifier)) => {
                self.steps.insert(key_identifier.to_owned(), step);

                Ok(self)
            }
            (false, None) => {
                self.step = step;

                Ok(self)
            }
        }
    }

    /// The step of a key identifier, the common one when it has none of its own or when no identifier is given.
    pub fn step(&self, key_identifier: Option<&str>) -> u32 {
        key_identifier
            .and_then(|key_identifier| self.steps.get(key_identifier).copied())
            .unwrap_or(self.step)
    }

    /// The number of digits of a code: of a key identifier, or the common one without one.
    pub fn set_length(&mut self, length: u32, key_identifier: Option<&str>) -> Result<&mut Totp, TotpError> {
        match ((MIN_LENGTH..=MAX_LENGTH).contains(&length), key_identifier) {
            (false, _) => Err(TotpError::LengthOutOfRange(length)),
            (true, Some(key_identifier)) => {
                self.lengths.insert(key_identifier.to_owned(), length);

                Ok(self)
            }
            (true, None) => {
                self.length = length;

                Ok(self)
            }
        }
    }

    /// The length of a key identifier, the common one when it has none of its own or when no identifier is given.
    pub fn length(&self, key_identifier: Option<&str>) -> u32 {
        key_identifier
            .and_then(|key_identifier| self.lengths.get(key_identifier).copied())
            .unwrap_or(self.length)
    }

    /// The hash algorithm: of a key identifier, or the common one without one. A name is read with
    /// `"sha256".parse::<Algorithm>()`, which refuses the one it does not know.
    pub fn set_algorithm(&mut self, algorithm: Algorithm, key_identifier: Option<&str>) -> &mut Totp {
        match key_identifier {
            Some(key_identifier) => {
                self.algorithms.insert(key_identifier.to_owned(), algorithm);
            }
            None => self.algorithm = algorithm,
        }

        self
    }

    /// The algorithm of a key identifier, the common one when it has none of its own or when no identifier is given.
    pub fn algorithm(&self, key_identifier: Option<&str>) -> Algorithm {
        key_identifier
            .and_then(|key_identifier| self.algorithms.get(key_identifier).copied())
            .unwrap_or(self.algorithm)
    }

    /// The key of an identifier, or the common key without one. The key is Base32, as typed or as an authenticator app
    /// displays it: spaces, lower case and the `=` padding are accepted. It is checked HERE rather than when it is
    /// used: an empty key, or one that holds a character outside the alphabet, is refused.
    pub fn set_key(&mut self, key: &str, key_identifier: Option<&str>) -> Result<&mut Totp, TotpError> {
        let normalized_key = base32::normalize(key);
        let named = || key_identifier.map(str::to_owned);

        match (
            normalized_key.is_empty(),
            base32::decode(&normalized_key),
            key_identifier,
        ) {
            (true, _, _) => Err(TotpError::EmptyKey(named())),
            (false, None, _) => Err(TotpError::InvalidKey(named())),
            (false, Some(key_bytes), Some(key_identifier)) => {
                self.keys.insert(key_identifier.to_owned(), key_bytes);

                Ok(self)
            }
            (false, Some(key_bytes), None) => {
                self.key = Some(key_bytes);

                Ok(self)
            }
        }
    }

    /// The code of the key of an identifier, of the common key without one — derived when a parameter is given — now,
    /// or at a timestamp in seconds. An identifier no key was set under is an error, and so is no identifier when no
    /// common key is set.
    pub fn generate(
        &self,
        derivation_param: Option<&str>,
        timestamp: Option<i64>,
        key_identifier: Option<&str>,
    ) -> Result<String, TotpError> {
        let algorithm = self.algorithm(key_identifier);
        let key = self.composite_key(key_identifier, derivation_param)?;
        let counter = counter(timestamp, self.step(key_identifier));

        Ok(generate_code(&key, counter, self.length(key_identifier), algorithm))
    }

    /// `true` when the token is the code of the current step, of one of the `window` steps before it, or of the step
    /// after it. Every accepted step is walked even once a match is found, and each candidate is compared in constant
    /// time: neither the answer nor the time taken to reach it tells which step the token sat in. An identifier no key
    /// was set under is an error, and so is no identifier when no common key is set.
    pub fn validate(
        &self,
        token: &str,
        derivation_param: Option<&str>,
        timestamp: Option<i64>,
        key_identifier: Option<&str>,
    ) -> Result<bool, TotpError> {
        let algorithm = self.algorithm(key_identifier);
        let length = self.length(key_identifier);
        let window = i64::from(self.window(key_identifier));
        let key = self.composite_key(key_identifier, derivation_param)?;
        let current_counter = counter(timestamp, self.step(key_identifier));
        let mut valid = false;

        for step_offset in -window..=FUTURE_STEPS {
            let candidate = generate_code(&key, current_counter.wrapping_add(step_offset), length, algorithm);

            valid |= is_same_code(&candidate, token);
        }

        Ok(valid)
    }

    /// A random key of 160 bits, in Base32. It is returned, not set.
    pub fn generate_key(&self) -> String {
        let mut key_bytes = [0u8; KEY_BYTES];

        rand::fill(&mut key_bytes[..]);

        base32::encode(&key_bytes)
    }

    /// The bytes a code is computed with: the key, or HMAC(key, parameter) when a derivation parameter is given.
    fn composite_key(
        &self,
        key_identifier: Option<&str>,
        derivation_param: Option<&str>,
    ) -> Result<Vec<u8>, TotpError> {
        let key = match key_identifier {
            Some(key_identifier) => self.keys.get(key_identifier),
            None => self.key.as_ref(),
        };

        match (key, derivation_param) {
            (None, _) => Err(TotpError::KeyNotFound(key_identifier.map(str::to_owned))),
            (Some(key), None) => Ok(key.clone()),
            (Some(key), Some(derivation_param)) => {
                Ok(self.algorithm(key_identifier).hmac(key, derivation_param.as_bytes()))
            }
        }
    }
}

impl Default for Totp {
    /// The TOTP of an authenticator app, without a key.
    fn default() -> Totp {
        // the default options are in range
        Totp::new(TotpOptions::default()).expect("the default options")
    }
}

/// The number of the step a timestamp, in seconds, falls in, for steps of that many seconds; now without a timestamp.
fn counter(timestamp: Option<i64>, step: u32) -> i64 {
    timestamp.unwrap_or_else(now).div_euclid(i64::from(step))
}

/// The seconds since the Unix epoch, negative on a clock set before it.
fn now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(since_epoch) => i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX),
        Err(before_epoch) => -i64::try_from(before_epoch.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

/// The code of a step (RFC 4226 section 5.3): the HMAC of the counter, on eight bytes, big endian; four bytes read at
/// the offset its last nibble gives, the first bit masked; the last digits of that number. The counter is written
/// SIGNED, as the `pack('J')` of the PHP writes it: a step before 1970 is not an error.
fn generate_code(key: &[u8], counter: i64, length: u32, algorithm: Algorithm) -> String {
    let digest = algorithm.hmac(key, &counter.to_be_bytes());
    let offset = usize::from(digest[digest.len() - 1] & 0xf);
    let truncated = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    let code = u64::from(truncated) % 10u64.pow(length);

    format!("{code:0width$}", width = length as usize)
}

/// A token of another length is not the code; of the same length, the comparison takes the same time wherever the two
/// differ.
fn is_same_code(candidate: &str, token: &str) -> bool {
    candidate.len() == token.len() && bool::from(candidate.as_bytes().ct_eq(token.as_bytes()))
}
