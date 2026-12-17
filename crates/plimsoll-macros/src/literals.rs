//! VerifiedMark Core `v0.2` string/byte literal translation for `spec_tests!` table cells.
//!
//! Translates unified escapes (`\|`, `\uXXXX`) and single-quoted UTF-8 string literals (`'...'`)
//! into valid Rust string literal syntax (`SPEC.md` §2 #5, §8.1).

use std::fmt::Write as _;

use crate::lifetimes::skip_rust_lifetime;

/// Translates VerifiedMark string literals inside a table-cell expression into Rust literals.
pub(crate) fn translate_cell_literals(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len() + 8);
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        let prev_is_ident = i > 0 && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_');
        if !prev_is_ident
            && matches!(ch, 'r' | 'b' | 'c')
            && let Some(next_i) = skip_raw_string(&chars, i)
        {
            out.extend(&chars[i..next_i]);
            i = next_i;
            continue;
        }
        if ch == 'b' && !prev_is_ident && chars.get(i + 1) == Some(&'"') {
            if let Some((rendered, next_i)) = translate_byte_string(&chars, i + 1) {
                out.push_str(&rendered);
                i = next_i;
                continue;
            }
            if let Some(next_i) = skip_double_quoted(&chars, i + 1) {
                out.extend(&chars[i..next_i]);
                i = next_i;
                continue;
            }
        }
        if ch == 'b'
            && !prev_is_ident
            && chars.get(i + 1) == Some(&'\'')
            && let Some(next_i) = skip_byte_char(&chars, i + 1)
        {
            if next_i - i == 5 && chars[i + 2] == '\\' && chars[i + 3] == '|' {
                out.push_str("b'|'");
            } else {
                out.extend(&chars[i..next_i]);
            }
            i = next_i;
            continue;
        }
        if ch == '"' && !prev_is_ident {
            if let Some((decoded, next_i)) = parse_quoted_utf8(&chars, i, '"') {
                let _ = write!(out, "{decoded:?}");
                i = next_i;
                continue;
            }
            if let Some(next_i) = skip_double_quoted(&chars, i) {
                out.extend(&chars[i..next_i]);
                i = next_i;
                continue;
            }
        }
        if ch == '\'' && !prev_is_ident {
            if let Some(next_i) = skip_rust_lifetime(&chars, i) {
                out.extend(&chars[i..next_i]);
                i = next_i;
                continue;
            }
            if let Some((decoded, next_i)) = parse_quoted_utf8(&chars, i, '\'') {
                let _ = write!(out, "{decoded:?}");
                i = next_i;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn skip_raw_string(chars: &[char], start: usize) -> Option<usize> {
    let mut j = match chars.get(start)? {
        'r' => start + 1,
        'b' | 'c' if chars.get(start + 1) == Some(&'r') => start + 2,
        _ => return None,
    };
    let mut hashes = 0usize;
    while chars.get(j) == Some(&'#') {
        hashes += 1;
        j += 1;
    }
    if chars.get(j) != Some(&'"') {
        return None;
    }
    j += 1;
    while j < chars.len() {
        if chars[j] == '"'
            && chars
                .get(j + 1..j + 1 + hashes)
                .is_some_and(|s| s.iter().all(|&c| c == '#'))
        {
            return Some(j + 1 + hashes);
        }
        j += 1;
    }
    None
}

fn skip_double_quoted(chars: &[char], quote_idx: usize) -> Option<usize> {
    let mut j = quote_idx + 1;
    while j < chars.len() {
        if chars[j] == '\\' {
            j += 2;
            continue;
        }
        if chars[j] == '"' {
            return Some(j + 1);
        }
        j += 1;
    }
    None
}

fn translate_byte_string(chars: &[char], quote_idx: usize) -> Option<(String, usize)> {
    let mut i = quote_idx + 1;
    let mut out = String::from("b\"");
    while i < chars.len() {
        match chars[i] {
            '"' => {
                out.push('"');
                return Some((out, i + 1));
            }
            '\\' => {
                let esc = *chars.get(i + 1)?;
                if esc == '|' {
                    out.push('|');
                    i += 2;
                } else if esc == 'u' {
                    let (ch, next_i) = parse_unicode4(chars, i + 2)?;
                    let mut buf = [0u8; 4];
                    for &b in ch.encode_utf8(&mut buf).as_bytes() {
                        let _ = write!(out, "\\x{b:02x}");
                    }
                    i = next_i;
                } else {
                    out.push('\\');
                    out.push(esc);
                    i += 2;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    None
}

fn skip_byte_char(chars: &[char], quote_idx: usize) -> Option<usize> {
    let i = quote_idx + 1;
    let &first = chars.get(i)?;
    let after = if first == '\\' {
        let &esc = chars.get(i + 1)?;
        if esc == 'x' { i + 4 } else { i + 2 }
    } else {
        i + 1
    };
    (chars.get(after) == Some(&'\'')).then_some(after + 1)
}

fn parse_quoted_utf8(chars: &[char], start: usize, quote: char) -> Option<(String, usize)> {
    let mut i = start + 1;
    let mut out = String::new();
    while i < chars.len() {
        let ch = chars[i];
        if ch == quote {
            return Some((out, i + 1));
        }
        if ch == '\\' {
            let esc = *chars.get(i + 1)?;
            match esc {
                'n' => {
                    out.push('\n');
                    i += 2;
                }
                'r' => {
                    out.push('\r');
                    i += 2;
                }
                't' => {
                    out.push('\t');
                    i += 2;
                }
                '0' => {
                    out.push('\0');
                    i += 2;
                }
                '\\' => {
                    out.push('\\');
                    i += 2;
                }
                '"' => {
                    out.push('"');
                    i += 2;
                }
                '\'' => {
                    out.push('\'');
                    i += 2;
                }
                '|' => {
                    out.push('|');
                    i += 2;
                }
                'x' => {
                    let h1 = *chars.get(i + 2)?;
                    let h2 = *chars.get(i + 3)?;
                    let hex: String = [h1, h2].into_iter().collect();
                    let byte = u8::from_str_radix(&hex, 16).ok()?;
                    if byte > 0x7F {
                        return None;
                    }
                    out.push(byte as char);
                    i += 4;
                }
                'u' => {
                    let (decoded, next_i) = parse_unicode4(chars, i + 2)?;
                    out.push(decoded);
                    i = next_i;
                }
                _ => return None,
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    None
}

fn parse_unicode4(chars: &[char], idx: usize) -> Option<(char, usize)> {
    if chars.get(idx) == Some(&'{') {
        let mut j = idx + 1;
        let mut hex = String::new();
        while j < chars.len() && chars[j] != '}' {
            hex.push(chars[j]);
            j += 1;
        }
        if chars.get(j) != Some(&'}') || hex.is_empty() || hex.len() > 6 {
            return None;
        }
        let code = u32::from_str_radix(&hex, 16).ok()?;
        return Some((char::from_u32(code)?, j + 1));
    }
    let slice = chars.get(idx..idx + 4)?;
    let hex: String = slice.iter().collect();
    let code = u32::from_str_radix(&hex, 16).ok()?;
    Some((char::from_u32(code)?, idx + 4))
}

#[cfg(test)]
mod tests {
    use super::translate_cell_literals;

    #[test]
    fn unescapes_pipe_in_byte_char_literals() {
        assert_eq!(translate_cell_literals(r"b'\|'"), "b'|'");
        assert_eq!(translate_cell_literals(r"(b'\|', b'\\')"), r"(b'|', b'\\')");
        assert_eq!(translate_cell_literals(r"b'\x7c'"), r"b'\x7c'");
        assert_eq!(translate_cell_literals(r"b'\''"), r"b'\''");
    }

    #[test]
    fn preserves_raw_string_and_byte_string_literals() {
        assert_eq!(translate_cell_literals(r#"r"a\|b""#), r#"r"a\|b""#);
        assert_eq!(translate_cell_literals(r#"r"a\u0041b""#), r#"r"a\u0041b""#);
        assert_eq!(
            translate_cell_literals(r##"r#"foo "bar" \u0041"#"##),
            r##"r#"foo "bar" \u0041"#"##
        );
        assert_eq!(translate_cell_literals(r#"br"\x41""#), r#"br"\x41""#);
        assert_eq!(translate_cell_literals(r#"cr"a\|b""#), r#"cr"a\|b""#);
        assert_eq!(
            translate_cell_literals(r#"(r"\", "a\|b")"#),
            r#"(r"\", "a|b")"#
        );
        assert_eq!(translate_cell_literals(r#"r"\p 'x'""#), r#"r"\p 'x'""#);
    }

    #[test]
    fn does_not_desync_on_invalid_double_quoted_escapes() {
        assert_eq!(translate_cell_literals(r#""\p 'x'""#), r#""\p 'x'""#);
        assert_eq!(
            translate_cell_literals(r#"("\p", "a\|b")"#),
            r#"("\p", "a|b")"#
        );
        assert_eq!(
            translate_cell_literals(r#"(b"\u{110000}", 'ok')"#),
            r#"(b"\u{110000}", "ok")"#
        );
    }

    #[test]
    fn preserves_rust_lifetimes_while_translating_single_quoted_strings() {
        assert_eq!(
            translate_cell_literals("foo::<'a, 'b>(x)"),
            "foo::<'a, 'b>(x)"
        );
        assert_eq!(
            translate_cell_literals(r#"foo::<'static>("it's")"#),
            r#"foo::<'static>("it's")"#
        );
        assert_eq!(translate_cell_literals("(&'a x, &'b y)"), "(&'a x, &'b y)");
        assert_eq!(
            translate_cell_literals("Cow::<'static, str>::Borrowed('hello, world')"),
            r#"Cow::<'static, str>::Borrowed("hello, world")"#
        );
        assert_eq!(
            translate_cell_literals("f('a, b', 'c, d')"),
            r#"f("a, b", "c, d")"#
        );
        assert_eq!(
            translate_cell_literals("'outer: loop { break 'outer 'done'; }"),
            r#"'outer: loop { break 'outer "done"; }"#
        );
        assert_eq!(
            translate_cell_literals("x < 'hello world'"),
            r#"x < "hello world""#
        );
    }

    #[test]
    fn translates_single_quoted_strings_with_colons_and_comparisons() {
        assert_eq!(
            translate_cell_literals("'https://example.com'"),
            r#""https://example.com""#
        );
        assert_eq!(
            translate_cell_literals("'Host: example.com'"),
            r#""Host: example.com""#
        );
        assert_eq!(
            translate_cell_literals("f('localhost:8080')"),
            r#"f("localhost:8080")"#
        );
        assert_eq!(
            translate_cell_literals("('a: 1', 'b: 2')"),
            r#"("a: 1", "b: 2")"#
        );
        assert_eq!(
            translate_cell_literals("('http://a/', 'ok')"),
            r#"("http://a/", "ok")"#
        );
        assert_eq!(translate_cell_literals("('a: ', 'b')"), r#"("a: ", "b")"#);
        assert_eq!(translate_cell_literals("'a: format'"), r#""a: format""#);
        assert_eq!(translate_cell_literals("'a: loop'"), r#""a: loop""#);
        assert_eq!(translate_cell_literals("'a: while'"), r#""a: while""#);
        assert_eq!(translate_cell_literals("'a: for'"), r#""a: for""#);
        assert_eq!(translate_cell_literals("x < 'a, b'"), r#"x < "a, b""#);
        assert_eq!(
            translate_cell_literals("(x < y, 'a, b')"),
            r#"(x < y, "a, b")"#
        );
        assert_eq!(translate_cell_literals("x < 'a: b'"), r#"x < "a: b""#);
        assert_eq!(
            translate_cell_literals("S { k: 'a, b' }"),
            r#"S { k: "a, b" }"#
        );
        // Real labels and lifetime bounds remain untouched.
        assert_eq!(
            translate_cell_literals("'blk: { break 'blk 'ok'; }"),
            r#"'blk: { break 'blk "ok"; }"#
        );
        assert_eq!(
            translate_cell_literals("'w: while flag { break 'w; }"),
            "'w: while flag { break 'w; }"
        );
        assert_eq!(
            translate_cell_literals("'f: for i in 0..1 { continue 'f; }"),
            "'f: for i in 0..1 { continue 'f; }"
        );
        assert_eq!(
            translate_cell_literals("for<'a: 'b> fn(&'a str)"),
            "for<'a: 'b> fn(&'a str)"
        );
        assert_eq!(
            translate_cell_literals("Cow<'static, str>::Borrowed('a: b')"),
            r#"Cow<'static, str>::Borrowed("a: b")"#
        );
    }
}
