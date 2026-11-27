//! Python-compatible text primitives.
//!
//! The guest must agree with the reference auditor, and the reference is Python:
//! `str.splitlines`, `str.split`, `str.strip` and the `re` module's `\s`, `\w`,
//! `\b` and `(?i)` all have Unicode-aware definitions that differ from Rust's
//! defaults at the edges. Each helper names the Python behaviour it reproduces.
//!
//! Known, deliberate approximations (all exotic; the differential test reports
//! any that occur in the corpus):
//! * `\d` and `int()` accept only ASCII digits (Python also accepts other Nd digits).
//! * `(?i)` is exact only for ASCII pattern characters, which is all the IOS
//!   patterns contain (see [`Cursor::lit`]).
//! * `str.casefold` covers the full foldings that can produce ASCII letters
//!   (`ß`, `ſ`, the Latin ligatures); other scripts fold as `to_lowercase`.

use alloc::string::String;
use alloc::vec::Vec;

/// `str.isspace()`, which is also exactly what `re`'s `\s` matches in str patterns.
pub fn is_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\x0b'
            | '\x0c'
            | '\r'
            | '\x1c'..='\x1f'
            | ' '
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// `re`'s `\w` in str patterns.
pub fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `str.splitlines()` (no keepends).
///
/// Scans bytes rather than decoding characters (RQ6). That is exact because the
/// input is valid UTF-8: the only multi-byte breaks are U+0085 (`C2 85`),
/// U+2028 (`E2 80 A8`) and U+2029 (`E2 80 A9`), and `C2`/`E2` are always lead
/// bytes, so every split point is a character boundary.
pub fn splitlines(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut lines = Vec::new();
    let (mut start, mut i) = (0, 0);
    while i < bytes.len() {
        let break_len = match bytes[i] {
            b'\n' | b'\x0b' | b'\x0c' | b'\x1c' | b'\x1d' | b'\x1e' => 1,
            b'\r' => 1 + usize::from(bytes.get(i + 1) == Some(&b'\n')),
            0xC2 if bytes.get(i + 1) == Some(&0x85) => 2,
            0xE2 if bytes.get(i + 1) == Some(&0x80) && matches!(bytes.get(i + 2), Some(0xA8 | 0xA9)) => 3,
            _ => 0,
        };
        if break_len == 0 {
            i += 1;
        } else {
            lines.push(&s[start..i]);
            i += break_len;
            start = i;
        }
    }
    if start < bytes.len() {
        lines.push(&s[start..]);
    }
    lines
}

/// `str.lstrip()`.
pub fn lstrip(s: &str) -> &str {
    s.trim_start_matches(is_space)
}

/// `str.rstrip()`.
pub fn rstrip(s: &str) -> &str {
    s.trim_end_matches(is_space)
}

/// `str.strip()`.
pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// `str.split()` with no separator: split on whitespace runs, drop empties.
pub fn split(s: &str) -> Vec<&str> {
    s.split(is_space).filter(|token| !token.is_empty()).collect()
}

/// `str.lower()`.
pub fn lower(s: &str) -> String {
    s.to_lowercase()
}

/// `str.casefold()` (see module note).
pub fn casefold(s: &str) -> String {
    let mut folded = String::with_capacity(s.len());
    for c in s.to_lowercase().chars() {
        match c {
            'ß' => folded.push_str("ss"),
            'ſ' => folded.push('s'),
            '\u{fb00}' => folded.push_str("ff"),
            '\u{fb01}' => folded.push_str("fi"),
            '\u{fb02}' => folded.push_str("fl"),
            '\u{fb03}' => folded.push_str("ffi"),
            '\u{fb04}' => folded.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => folded.push_str("st"),
            other => folded.push(other),
        }
    }
    folded
}

/// ciscoconfparse2's `indent`: `len(text) - len(text.lstrip())`, in characters,
/// i.e. the number of leading whitespace characters (counted without walking
/// the rest of the line).
pub fn indent(s: &str) -> usize {
    s.chars().take_while(|c| is_space(*c)).count()
}

/// The letter a line's first non-blank character matches under `(?i)`, as an
/// index 0..26, or `None` if it matches no ASCII letter. Mirrors [`Cursor::lit`]:
/// besides ASCII case, `İ`/`ı` match `i` and `ſ` matches `s` (KELVIN SIGN, which
/// matches `k`, is included for completeness).
pub fn letter_key(body: &str) -> Option<usize> {
    let c = body.chars().next()?;
    let letter = if c.is_ascii_alphabetic() {
        c.to_ascii_lowercase()
    } else {
        match c {
            '\u{130}' | '\u{131}' => 'i',
            '\u{17f}' => 's',
            '\u{212a}' => 'k',
            _ => return None,
        }
    };
    Some(usize::from(letter as u8 - b'a'))
}

/// Case-insensitive match of a text character against an ASCII pattern
/// character, as `re` does it under `(?i)`.
///
/// sre treats two characters as equal when their simple lowercase mappings
/// agree or they share an entry in its equivalence table. For an ASCII pattern
/// letter that admits exactly four non-ASCII characters: U+0130 `İ` (simple
/// lowercase `i`), U+0131 `ı` (equivalence with `i`), U+017F `ſ` (equivalence
/// with `s`) and U+212A KELVIN SIGN (simple lowercase `k`). The adversarial
/// fuzz corpus found the `İ` case, which a naive `to_lowercase` misses.
fn ci_eq(text: char, pattern: char) -> bool {
    debug_assert!(pattern.is_ascii());
    if text.is_ascii() {
        return text.eq_ignore_ascii_case(&pattern);
    }
    matches!(
        (text, pattern.to_ascii_lowercase()),
        ('\u{130}' | '\u{131}', 'i') | ('\u{17f}', 's') | ('\u{212a}', 'k')
    )
}

/// `shlex.split(text)` in POSIX mode, as the Junos parser tokenises statements
/// so that a quoted value (a password hash, a banner) stays one token.
///
/// `None` is Python's `ValueError`: an unbalanced quote or a trailing escape.
/// Note that shlex splits on `' \t\r\n'` only, not on Unicode whitespace.
pub fn shlex_split(text: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut token: Option<String> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' => {
                if let Some(finished) = token.take() {
                    tokens.push(finished);
                }
            }
            '\'' => {
                let current = token.get_or_insert_with(String::new);
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(inner) => current.push(inner),
                        None => return None,
                    }
                }
            }
            '"' => {
                let current = token.get_or_insert_with(String::new);
                loop {
                    match chars.next() {
                        Some('"') => break,
                        // In double quotes the escape only applies to `"` and `\`.
                        Some('\\') => match chars.next() {
                            Some(escaped @ ('"' | '\\')) => current.push(escaped),
                            Some(other) => {
                                current.push('\\');
                                current.push(other);
                            }
                            None => return None,
                        },
                        Some(inner) => current.push(inner),
                        None => return None,
                    }
                }
            }
            '\\' => match chars.next() {
                Some(escaped) => token.get_or_insert_with(String::new).push(escaped),
                None => return None,
            },
            _ => token.get_or_insert_with(String::new).push(c),
        }
    }
    if let Some(finished) = token.take() {
        tokens.push(finished);
    }
    Some(tokens)
}

/// The trailing integer of a line: the group of `re.search(r"(\d+)\s*$", s)`.
pub fn trailing_int(s: &str) -> Option<i64> {
    let body = rstrip(s);
    let digits_start = body.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    let digits = &body[digits_start..];
    if digits.is_empty() {
        return None;
    }
    Some(parse_int(digits))
}

/// `int()` of an ASCII digit string, saturating instead of growing without bound.
pub fn parse_int(digits: &str) -> i64 {
    digits
        .bytes()
        .fold(0i64, |acc, b| acc.saturating_mul(10).saturating_add(i64::from(b - b'0')))
}

/// A cursor over one line, with the handful of `re` constructs the IOS
/// patterns use. Every pattern is anchored with `^`, so matching is a single
/// left-to-right walk; the few places where `re` would backtrack are handled
/// explicitly by the caller with [`Cursor::save`]/[`Cursor::restore`].
#[derive(Clone, Copy)]
pub struct Cursor<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(text: &'a str) -> Self {
        Cursor { text, pos: 0 }
    }

    pub fn save(&self) -> usize {
        self.pos
    }

    pub fn restore(&mut self, pos: usize) {
        self.pos = pos;
    }

    pub fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    /// `\s*`
    pub fn ws0(&mut self) {
        let rest = self.rest();
        self.pos += rest.len() - lstrip(rest).len();
    }

    /// `\s+`
    pub fn ws1(&mut self) -> bool {
        let before = self.pos;
        self.ws0();
        self.pos > before
    }

    /// `\S+`
    pub fn nonws1(&mut self) -> bool {
        let rest = self.rest();
        let len = rest.find(is_space).unwrap_or(rest.len());
        self.pos += len;
        len > 0
    }

    /// A literal under `(?i)`. On failure the cursor is left unchanged.
    ///
    /// An "ASCII prefix -> bytewise compare" fast path was tried and measured
    /// +6% *slower* in the guest: nearly every call fails on its first or second
    /// character, and checking the whole prefix for ASCII first costs more than
    /// the early-exit loop below (RQ6, O5).
    pub fn lit(&mut self, literal: &str) -> bool {
        let mut offset = 0;
        let mut text_chars = self.rest().chars();
        for pattern_char in literal.chars() {
            match text_chars.next() {
                Some(c) if ci_eq(c, pattern_char) => offset += c.len_utf8(),
                _ => return false,
            }
        }
        self.pos += offset;
        true
    }

    /// `\d` (one ASCII digit).
    pub fn digit(&mut self) -> bool {
        match self.rest().chars().next() {
            Some(c) if c.is_ascii_digit() => {
                self.pos += 1;
                true
            }
            _ => false,
        }
    }

    /// `\d+`, returning the digits.
    pub fn digits1(&mut self) -> Option<&'a str> {
        let rest = self.rest();
        let len = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        if len == 0 {
            return None;
        }
        self.pos += len;
        Some(&rest[..len])
    }

    /// `\b` at the current position.
    pub fn boundary(&self) -> bool {
        let before = self.text[..self.pos].chars().next_back().map_or(false, is_word);
        let after = self.rest().chars().next().map_or(false, is_word);
        before != after
    }

    /// `\s*$` (the lines never contain a newline, so `$` is end of text).
    pub fn end_ws(&self) -> bool {
        lstrip(self.rest()).is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitlines_matches_python() {
        assert_eq!(splitlines(""), Vec::<&str>::new());
        assert_eq!(splitlines("\n"), ["" ]);
        assert_eq!(splitlines("a\r\nb\rc\n\nd"), ["a", "b", "c", "", "d"]);
        assert_eq!(splitlines("a\x0bb\x1cc\u{2028}d\x1fe"), ["a", "b", "c", "d\x1fe"]);
        assert_eq!(splitlines("x\u{85}y\u{2029}z\r"), ["x", "y", "z"]);
        // `…` is E2 80 A6 and NBSP is C2 A0: same lead bytes as breaks, not breaks.
        assert_eq!(splitlines("a…b\u{a0}c€\n"), ["a…b\u{a0}c€"]);
    }

    #[test]
    fn whitespace_follows_str_isspace() {
        assert_eq!(split(" a\u{a0}b\x1fc  "), ["a", "b", "c"]);
        assert_eq!(indent("\t transport"), 2);
        assert_eq!(strip("\u{3000}x "), "x");
    }

    #[test]
    fn cursor_constructs() {
        let mut c = Cursor::new("  LINE VTY 0 4");
        c.ws0();
        assert!(c.lit("line vty") && c.boundary());
        let mut c = Cursor::new("line vtyx");
        assert!(c.lit("line vty") && !c.boundary());
        // Python: re.match("(?i)ip", "İp") and "ıp" both match.
        assert!(Cursor::new("\u{130}p http").lit("ip"));
        assert!(Cursor::new("\u{131}p http").lit("ip"));
        assert!(Cursor::new("\u{17f}nmp").lit("snmp"));
        assert!(!Cursor::new("\u{e9}").lit("e"));
        // Fast path and slow path agree at the ASCII/non-ASCII seam.
        assert!(Cursor::new("IP SSH").lit("ip ssh"));
        assert!(!Cursor::new("ip").lit("ip ssh"));
        assert!(Cursor::new("\u{131}P ssh").lit("ip ssh"));
        assert_eq!(casefold("PUBLIC\u{17f}"), "publics");
    }

    #[test]
    fn shlex_matches_python() {
        assert_eq!(shlex_split("set system host-name r1").unwrap(), ["set", "system", "host-name", "r1"]);
        assert_eq!(shlex_split("message \"Authorized use only\"").unwrap(), ["message", "Authorized use only"]);
        assert_eq!(shlex_split(r#"a "b\"c" 'd e'"#).unwrap(), ["a", "b\"c", "d e"]);
        assert_eq!(shlex_split(r#"encrypted-password "$6$x\y""#).unwrap(), ["encrypted-password", "$6$x\\y"]);
        assert_eq!(shlex_split("a\\ b").unwrap(), ["a b"]);
        assert!(shlex_split("unbalanced \"quote").is_none());
        assert!(shlex_split("trailing\\").is_none());
        assert_eq!(trailing_int("ip ssh version 2  "), Some(2));
        assert_eq!(trailing_int("ip ssh version 2 x"), None);
    }
}
