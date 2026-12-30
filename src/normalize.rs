// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use percent_encoding::percent_decode_str;
use std::borrow::Cow;

/// Maximum number of decode passes. Protects against pathological
/// multi-encoded payloads while defeating common single/double encoding bypasses.
pub const MAX_DECODE_ROUNDS: usize = 3;

/// Percent-decode a value repeatedly until stable or the round cap is reached.
/// Returns a borrow when the input needs no decoding (zero-allocation fast path).
pub fn decode_percent(input: &str) -> Cow<'_, str> {
    let mut current = Cow::Borrowed(input);
    for _ in 0..MAX_DECODE_ROUNDS {
        if !current.contains('%') {
            break;
        }
        let decoded = percent_decode_str(current.as_ref()).decode_utf8_lossy();
        if decoded.as_ref() == current.as_ref() {
            break;
        }
        let owned = decoded.into_owned();
        current = Cow::Owned(owned);
    }
    current
}

/// Decode a query string: application/x-www-form-urlencoded `+` means space,
/// then percent-decode repeatedly (anti-bypass). Borrows when no decoding applies.
pub fn decode_query(input: &str) -> Cow<'_, str> {
    let mut current = if input.contains('+') {
        Cow::Owned(input.replace('+', " "))
    } else {
        Cow::Borrowed(input)
    };
    for _ in 0..MAX_DECODE_ROUNDS {
        if !current.contains('%') {
            break;
        }
        let decoded = percent_decode_str(current.as_ref()).decode_utf8_lossy();
        if decoded.as_ref() == current.as_ref() {
            break;
        }
        let owned = decoded.into_owned();
        current = Cow::Owned(owned);
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn leaves_clean_input_borrowed() {
        let input = "/app/v1/items";
        let decoded = decode_percent(input);
        assert!(matches!(decoded, Cow::Borrowed(_)));
        assert_eq!(decoded, input);
    }

    #[test]
    fn decodes_single_percent_encoding() {
        assert_eq!(decode_percent("/%2e%2e/etc%2fpasswd"), "/../etc/passwd");
        assert_eq!(decode_query("q=union%20select"), "q=union select");
    }

    #[test]
    fn decodes_double_and_triple_encoding() {
        assert_eq!(decode_percent("%252e%252e%252f"), "../");
        assert_eq!(
            decode_query("q=%2527%2520union%2520select"),
            "q=' union select"
        );
    }

    #[test]
    fn decodes_plus_as_space_in_query() {
        assert_eq!(decode_query("q=a+b%2Fc"), "q=a b/c");
        assert_eq!(decode_query("q=a+b"), "q=a b");
    }

    #[test]
    fn decode_rounds_are_bounded() {
        // five nested encoding layers cannot be fully unwrapped by 3 rounds
        let decoded = decode_percent("%252525252e");
        assert_ne!(decoded, ".");
    }

    #[test]
    fn invalid_percent_escape_is_preserved() {
        assert_eq!(decode_percent("/100%zz"), "/100%zz");
        assert_eq!(decode_percent("/%e2"), "/\u{FFFD}");
    }
}
