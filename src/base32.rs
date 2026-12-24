use std::sync::LazyLock;

use data_encoding::{BASE32_NOPAD, Encoding, Specification};

/// The Base32 alphabet of RFC 4648, without its padding.
const BASE32_ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The characters of a Base32 block, and the lengths of a last block whose last character brings no byte: its five
/// bits are dropped with it.
const BLOCK_LENGTH: usize = 8;
const LENGTHS_WITH_AN_IDLE_CHARACTER: [usize; 3] = [1, 3, 6];

/// Base32 read as `blackcube/totp` reads it: the last bits that do not fill a byte are dropped, whatever they are.
static LENIENT_BASE32: LazyLock<Encoding> = LazyLock::new(|| {
    let mut specification = Specification::new();

    specification.symbols.push_str(BASE32_ALPHABET);
    specification.check_trailing_bits = false;

    // the specification is the RFC 4648 alphabet, 32 distinct symbols
    specification.encoding().expect("a Base32 specification")
});

/// A Base32 string in its canonical form: upper case, unspaced, unpadded. Spaces are what an authenticator app shows
/// to make a key readable, and `=` is the padding of RFC 4648: both are dropped rather than refused.
pub(crate) fn normalize(encoded: &str) -> String {
    let unspaced: String = encoded
        .chars()
        .filter(|character| is_space(*character) == false)
        .collect();

    unspaced.to_ascii_uppercase().trim_end_matches('=').to_owned()
}

/// The bytes of a normalized Base32 string, `None` when it holds a character outside the alphabet: skipped, it would
/// silently change the key.
pub(crate) fn decode(normalized: &str) -> Option<Vec<u8>> {
    let idle_characters = match LENGTHS_WITH_AN_IDLE_CHARACTER.contains(&(normalized.len() % BLOCK_LENGTH)) {
        true => 1,
        false => 0,
    };

    match normalized
        .bytes()
        .all(|symbol| BASE32_ALPHABET.as_bytes().contains(&symbol))
    {
        true => LENIENT_BASE32
            .decode(&normalized.as_bytes()[..normalized.len() - idle_characters])
            .ok(),
        false => None,
    }
}

/// Bytes written in Base32, without padding.
pub(crate) fn encode(bytes: &[u8]) -> String {
    BASE32_NOPAD.encode(bytes)
}

/// What the `\s` of the PHP drops: the ASCII spaces, the vertical tab included.
fn is_space(character: char) -> bool {
    character.is_ascii_whitespace() || character == '\u{0B}'
}
