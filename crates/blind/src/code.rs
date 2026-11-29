//! Short pairing codes.
//!
//! A pairing code is the slot's locator (40 bits the service picked, 8 characters) followed by a
//! secret the inviting device picked (at least 30 bits, 6 characters or more), both in Crockford
//! base32. The joiner sends only the locator to the service; the secret is the password of the
//! PAKE (`baton_identity::Pake`) the two devices run through the slot, so the service, which sees
//! the locator and the PAKE messages, can make one online guess per slot and never an offline one.

use crate::Locator;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Characters of an encoded locator.
pub const LOCATOR_CHARS: usize = 8;

/// The fewest characters of a secret.
pub const MIN_SECRET_CHARS: usize = 6;

/// The most characters of a secret.
pub const MAX_SECRET_CHARS: usize = 16;

/// The longest code input read (separators included).
pub const MAX_INPUT: usize = 64;

fn value(c: u8) -> Option<u8> {
    let c = c.to_ascii_uppercase();
    let c = match c {
        b'O' => b'0',
        b'I' | b'L' => b'1',
        c => c,
    };
    ALPHABET.iter().position(|&a| a == c).map(|p| p as u8)
}

/// The locator as 8 characters.
pub fn encode_locator(locator: &Locator) -> String {
    let mut n = 0u64;
    for b in locator {
        n = (n << 8) | u64::from(*b);
    }
    (0..LOCATOR_CHARS)
        .rev()
        .map(|i| ALPHABET[((n >> (i * 5)) & 31) as usize] as char)
        .collect()
}

/// A pairing code: the locator, a dash, the secret in groups of four characters.
pub fn format_code(locator: &Locator, secret: &[u8]) -> String {
    let mut out = encode_locator(locator);
    for chunk in secret.chunks(4) {
        out.push('-');
        out.extend(chunk.iter().map(|&v| ALPHABET[(v & 31) as usize] as char));
    }
    out
}

/// A code as typed: its locator and its secret as 5-bit values. Dashes and spaces are ignored,
/// case is folded, `O` reads as `0` and `I`, `L` as `1`. Refuses input over [`MAX_INPUT`] bytes,
/// other characters, and a secret outside [`MIN_SECRET_CHARS`]..=[`MAX_SECRET_CHARS`]. Never
/// panics.
pub fn parse_code(input: &str) -> Option<(Locator, Vec<u8>)> {
    if input.len() > MAX_INPUT {
        return None;
    }
    let mut values = Vec::with_capacity(LOCATOR_CHARS + MAX_SECRET_CHARS);
    for &c in input.as_bytes() {
        if c == b'-' || c == b' ' {
            continue;
        }
        values.push(value(c)?);
    }
    if values.len() < LOCATOR_CHARS + MIN_SECRET_CHARS
        || values.len() > LOCATOR_CHARS + MAX_SECRET_CHARS
    {
        return None;
    }
    let mut n = 0u64;
    for v in &values[..LOCATOR_CHARS] {
        n = (n << 5) | u64::from(*v);
    }
    let bytes = n.to_be_bytes();
    let mut locator = [0u8; 5];
    locator.copy_from_slice(&bytes[3..]);
    Some((locator, values[LOCATOR_CHARS..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn codes_round_trip_and_forgive_typing() {
        let loc = [0x12, 0x34, 0x56, 0x78, 0x9a];
        let secret = [1, 2, 3, 30, 31, 0, 9];
        let code = format_code(&loc, &secret);
        assert_eq!(parse_code(&code), Some((loc, secret.to_vec())));
        let typed = code.to_lowercase().replace('-', " ").replace('0', "o");
        assert_eq!(parse_code(&typed), Some((loc, secret.to_vec())));
    }

    #[test]
    fn bad_codes_are_refused() {
        let loc = [0xff; 5];
        assert_eq!(
            parse_code(&format_code(&loc, &[1; 5])),
            None,
            "short secret"
        );
        assert_eq!(
            parse_code(&format_code(&loc, &[1; 17])),
            None,
            "long secret"
        );
        assert_eq!(
            parse_code("ZZZZZZZZ-UUUU-UU"),
            None,
            "U is not in the alphabet"
        );
        assert_eq!(parse_code(&"-".repeat(65)), None);
        assert_eq!(parse_code("ZZZZZZZZ-é123-45"), None);
    }

    proptest! {
        #[test]
        fn any_input_never_panics(s in ".{0,80}") {
            let _ = parse_code(&s);
        }

        #[test]
        fn locators_round_trip(loc in any::<[u8; 5]>(), secret in proptest::collection::vec(0u8..32, 6..=16)) {
            prop_assert_eq!(parse_code(&format_code(&loc, &secret)), Some((loc, secret)));
        }
    }
}
