use std::fmt;

/// What a `Totp` refuses, where the mistake is made: a setting out of range or a key that is not one when it is set, a
/// key that was never set when a code is asked for. The messages are the ones of `blackcube/totp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TotpError {
    /// A step shorter than one second.
    StepTooShort(u32),
    /// A length that is not 6 to 10 digits.
    LengthOutOfRange(u32),
    /// A name that is not one of `Algorithm`.
    UnknownAlgorithm(String),
    /// A key with nothing in it once the spaces and the padding are dropped: of an identifier, of none for the common
    /// key.
    EmptyKey(Option<String>),
    /// A key that holds a character outside the Base32 alphabet.
    InvalidKey(Option<String>),
    /// No key was set under this identifier, or no common key without one.
    KeyNotFound(Option<String>),
}

impl fmt::Display for TotpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TotpError::StepTooShort(step) => write!(formatter, "Step must be at least one second, got {step}."),
            TotpError::LengthOutOfRange(length) => {
                write!(formatter, "Length must be between 6 and 10 digits, got {length}.")
            }
            TotpError::UnknownAlgorithm(algorithm_name) => {
                write!(formatter, "Unknown hash algorithm \"{algorithm_name}\".")
            }
            TotpError::EmptyKey(key_identifier) => write!(formatter, "{} cannot be empty", key_label(key_identifier)),
            TotpError::InvalidKey(key_identifier) => {
                write!(formatter, "{} is not a valid Base32 string", key_label(key_identifier))
            }
            TotpError::KeyNotFound(None) => formatter.write_str("Common key not found"),
            TotpError::KeyNotFound(Some(key_identifier)) => {
                write!(formatter, "Key not found for identifier '{key_identifier}'")
            }
        }
    }
}

impl std::error::Error for TotpError {}

fn key_label(key_identifier: &Option<String>) -> String {
    match key_identifier {
        Some(key_identifier) => format!("Key for identifier '{key_identifier}'"),
        None => "Common key".to_owned(),
    }
}
