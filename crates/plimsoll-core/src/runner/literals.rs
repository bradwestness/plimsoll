//! VerifiedMark Core literal, timestamp, duration, and expression sugar helpers for Stage 8.

use std::fmt::Write as _;

/// Parses a quoted UTF-8 or byte literal (`"..."`, `'...'`, `b"..."`, `b'...'`) at the start of `input`.
///
/// Returns `(decoded_bytes, is_byte_literal, rest_of_input)`.
pub fn parse_quoted_literal(input: &str) -> Result<(Vec<u8>, bool, &str), String> {
    let s = input.trim_start();
    let (is_bytes, quote, rest) = if let Some(after) = s.strip_prefix("b\"") {
        (true, '"', after)
    } else if let Some(after) = s.strip_prefix("b'") {
        (true, '\'', after)
    } else if let Some(after) = s.strip_prefix('"') {
        (false, '"', after)
    } else if let Some(after) = s.strip_prefix('\'') {
        (false, '\'', after)
    } else {
        return Err(format!("expected quoted literal near '{s}'"));
    };

    let mut out = Vec::new();
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == quote {
            return Ok((out, is_bytes, &rest[idx + ch.len_utf8()..]));
        }
        if ch == '\\' {
            decode_escape(&mut chars, &mut out, is_bytes)?;
        } else if is_bytes {
            if !ch.is_ascii() {
                return Err(format!("non-ASCII character '{ch}' in byte literal"));
            }
            out.push(ch as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
    Err("unterminated quoted literal".to_string())
}

fn decode_escape(
    chars: &mut std::str::CharIndices<'_>,
    out: &mut Vec<u8>,
    is_bytes: bool,
) -> Result<(), String> {
    let Some((_, esc)) = chars.next() else {
        return Err("unterminated escape sequence in literal".to_string());
    };
    match esc {
        'n' => out.push(b'\n'),
        'r' => out.push(b'\r'),
        't' => out.push(b'\t'),
        '0' => out.push(b'\0'),
        '\\' => out.push(b'\\'),
        '"' => out.push(b'"'),
        '\'' => out.push(b'\''),
        '|' => out.push(b'|'),
        'x' => {
            let h1 = next_hex(chars)?;
            let h2 = next_hex(chars)?;
            let byte = (h1 << 4) | h2;
            if !is_bytes && byte > 0x7F {
                return Err(format!(
                    "non-ASCII \\x{byte:02x} escape in UTF-8 string literal (use b\"...\" or \\uXXXX)"
                ));
            }
            out.push(byte);
        }
        'u' if !is_bytes => decode_unicode_escape(chars, out)?,
        other => return Err(format!("unsupported escape '\\{other}' in literal")),
    }
    Ok(())
}

fn next_hex(chars: &mut std::str::CharIndices<'_>) -> Result<u8, String> {
    let Some((_, ch)) = chars.next() else {
        return Err("truncated hex escape in literal".to_string());
    };
    ch.to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
        .ok_or_else(|| format!("invalid hex digit '{ch}' in escape"))
}

fn decode_unicode_escape(
    chars: &mut std::str::CharIndices<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let mut peek = chars.clone();
    let code = if matches!(peek.next(), Some((_, '{'))) {
        let _ = chars.next();
        let mut hex = String::new();
        let mut closed = false;
        for (_, ch) in chars.by_ref() {
            if ch == '}' {
                closed = true;
                break;
            }
            hex.push(ch);
        }
        if !closed || hex.is_empty() || hex.len() > 6 {
            return Err("invalid \\u{...} escape in literal".to_string());
        }
        u32::from_str_radix(&hex, 16)
            .map_err(|_| format!("invalid \\u{{{hex}}} escape in literal"))?
    } else {
        let mut val = 0u32;
        for _ in 0..4 {
            val = (val << 4) | u32::from(next_hex(chars)?);
        }
        val
    };
    let ch = char::from_u32(code).ok_or_else(|| format!("invalid Unicode scalar U+{code:04X}"))?;
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    Ok(())
}

/// Parses an entire string as a single quoted byte/UTF-8 literal (no trailing tokens allowed).
pub fn parse_exact_bytes_literal(input: &str) -> Result<Vec<u8>, String> {
    let (bytes, _, rest) = parse_quoted_literal(input)?;
    if !rest.trim().is_empty() {
        return Err(format!("unexpected trailing tokens '{rest}' after literal"));
    }
    Ok(bytes)
}

/// Parses an entire string as a single quoted UTF-8 string literal (no trailing tokens allowed).
pub fn parse_exact_utf8_literal(input: &str) -> Result<String, String> {
    let (bytes, is_bytes, rest) = parse_quoted_literal(input)?;
    if is_bytes {
        return Err("expected UTF-8 string literal, found byte literal".to_string());
    }
    if !rest.trim().is_empty() {
        return Err(format!("unexpected trailing tokens '{rest}' after literal"));
    }
    String::from_utf8(bytes).map_err(|_| "literal is not valid UTF-8".to_string())
}

/// Emits a safe Rust byte-slice expression (`b"...".as_slice()`) for arbitrary bytes.
pub fn emit_byte_slice_expr(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 16);
    out.push_str("b\"");
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7E => out.push(b as char),
            _ => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out.push_str("\".as_slice()");
    out
}

/// Emits a safe Rust string literal expression (`"..."`).
pub fn emit_str_expr(text: &str) -> String {
    format!("{text:?}")
}

/// Validates a VerifiedMark Core duration literal (`<int>(ms|s|m|h)`).
pub fn validate_duration_literal(duration: &str) -> Result<String, String> {
    let trimmed = duration.trim();
    let (digits, scale): (&str, i64) = if let Some(v) = trimmed.strip_suffix("ms") {
        (v, 1)
    } else if let Some(v) = trimmed.strip_suffix('s') {
        (v, 1_000)
    } else if let Some(v) = trimmed.strip_suffix('m') {
        (v, 60_000)
    } else if let Some(v) = trimmed.strip_suffix('h') {
        (v, 3_600_000)
    } else {
        return Err(format!(
            "invalid advance_clock duration '{duration}'; expected <int>(ms|s|m|h)"
        ));
    };
    let amount: i64 = digits
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration amount in '{duration}'"))?;
    if amount < 0 {
        return Err(format!("duration '{duration}' must be non-negative"));
    }
    let _ = amount
        .checked_mul(scale)
        .ok_or_else(|| format!("duration '{duration}' overflows i64 milliseconds"))?;
    Ok(trimmed.to_string())
}

/// Validates a strict RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]Z` or `+00:00`).
pub fn validate_rfc3339_utc(ts: &str) -> Result<String, String> {
    let trimmed = ts.trim();
    let core = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .or_else(|| trimmed.strip_suffix("+00:00"))
        .ok_or_else(|| format!("clock timestamp must be RFC3339 UTC ('Z' or '+00:00'): '{ts}'"))?;
    let (date_part, time_part) = core
        .split_once('T')
        .or_else(|| core.split_once('t'))
        .ok_or_else(|| format!("invalid RFC3339 clock timestamp '{ts}'"))?;
    let db = date_part.as_bytes();
    if db.len() != 10 || db[4] != b'-' || db[7] != b'-' {
        return Err(format!("invalid RFC3339 date in '{ts}'"));
    }
    let year: i64 = date_part[0..4]
        .parse()
        .map_err(|_| format!("invalid year in '{ts}'"))?;
    let month: i64 = date_part[5..7]
        .parse()
        .map_err(|_| format!("invalid month in '{ts}'"))?;
    let day: i64 = date_part[8..10]
        .parse()
        .map_err(|_| format!("invalid day in '{ts}'"))?;
    if !(1..=12).contains(&month) {
        return Err(format!("month out of range in '{ts}'"));
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    };
    if !(1..=max_day).contains(&day) {
        return Err(format!("day out of range in '{ts}'"));
    }
    let (hms, frac) = match time_part.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (time_part, None),
    };
    let tb = hms.as_bytes();
    if tb.len() != 8 || tb[2] != b':' || tb[5] != b':' {
        return Err(format!("invalid RFC3339 time in '{ts}'"));
    }
    let hour: i64 = hms[0..2]
        .parse()
        .map_err(|_| format!("invalid hour in '{ts}'"))?;
    let minute: i64 = hms[3..5]
        .parse()
        .map_err(|_| format!("invalid minute in '{ts}'"))?;
    let second: i64 = hms[6..8]
        .parse()
        .map_err(|_| format!("invalid second in '{ts}'"))?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return Err(format!("time out of range in '{ts}'"));
    }
    if let Some(f) = frac
        && (f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("invalid fractional seconds in '{ts}'"));
    }
    Ok(trimmed.to_string())
}

/// Translates VerifiedMark Core expression sugar (`and`/`or`/`not`, single-quoted strings,
/// `len`/`starts_with`/`ends_with`/`contains` free functions) into a valid Rust expression.
pub fn translate_core_expr_to_rust(raw: &str) -> Result<String, String> {
    let out = rewrite_core_tokens(raw)?;
    let _parsed = syn::parse_str::<syn::Expr>(&out)
        .map_err(|err| format!("invalid expression '{raw}' (translated '{out}'): {err}"))?;
    Ok(out)
}

/// Returns `true` if `raw` mentions standalone identifier `ident` outside string literals.
pub fn expr_mentions_ident(raw: &str, ident: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        let rest = &raw[i..];
        if (rest.starts_with("b\"") || rest.starts_with("b'"))
            && !prev_is_ident_char(raw, i)
            && let Ok((_, _, after)) = parse_quoted_literal(rest)
        {
            i = raw.len() - after.len();
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            if let Ok((_, _, after)) = parse_quoted_literal(rest) {
                i = raw.len() - after.len();
                continue;
            }
            i += 1;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if &raw[start..i] == ident {
                // Ignore field access `.result` or path segment `::result`
                let prev = raw[..start].trim_end();
                if !prev.ends_with('.') && !prev.ends_with("::") {
                    return true;
                }
            }
            continue;
        }
        i += rest.chars().next().map_or(1, char::len_utf8);
    }
    false
}

fn rewrite_core_tokens(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len() + 16);
    let mut i = 0usize;
    let mut depth = (0usize, 0usize, 0usize);
    let mut pending_not_depths: Vec<(usize, usize, usize)> = Vec::new();
    while i < bytes.len() {
        let rest = &raw[i..];
        if let Some(next_i) = try_rewrite_quoted_token(raw, i, &mut out)? {
            i = next_i;
            continue;
        }
        if rest.starts_with("&&") {
            return Err("operator '&&' was removed in VerifiedMark v0.2; use 'and'".to_string());
        }
        if rest.starts_with("||") {
            return Err("operator '||' was removed in VerifiedMark v0.2; use 'or'".to_string());
        }
        if rest.starts_with("=>") {
            return Err(
                "operator '=>' was removed in VerifiedMark v0.2; use 'implies'".to_string(),
            );
        }
        if bytes[i] == b'!' && !rest.starts_with("!=") {
            return Err("operator '!' was removed in VerifiedMark v0.2; use 'not'".to_string());
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            rewrite_ident_token(raw, start, i, depth, &mut pending_not_depths, &mut out);
            continue;
        }
        let ch = rest.chars().next().ok_or("unexpected end of expression")?;
        update_delimiters(ch, &mut depth, &mut pending_not_depths, &mut out);
        out.push(ch);
        i += ch.len_utf8();
    }
    while pending_not_depths.pop().is_some() {
        out.push(')');
    }
    Ok(out)
}

fn try_rewrite_quoted_token(
    raw: &str,
    i: usize,
    out: &mut String,
) -> Result<Option<usize>, String> {
    let rest = &raw[i..];
    let b = raw.as_bytes()[i];
    if rest.starts_with("b\"") && !prev_is_ident_char(raw, i) {
        let (decoded, _, after) = parse_quoted_literal(rest)?;
        out.push_str(&emit_byte_slice_expr(&decoded));
        return Ok(Some(raw.len() - after.len()));
    }
    if rest.starts_with("b'") && !prev_is_ident_char(raw, i) {
        let (decoded, _, after) = parse_quoted_literal(rest)?;
        if decoded.len() == 1 {
            out.push_str(&raw[i..raw.len() - after.len()]);
        } else {
            out.push_str(&emit_byte_slice_expr(&decoded));
        }
        return Ok(Some(raw.len() - after.len()));
    }
    if b == b'"' || b == b'\'' {
        let (decoded, _, after) = parse_quoted_literal(rest)?;
        let text = String::from_utf8(decoded)
            .map_err(|_| "quoted literal is not valid UTF-8".to_string())?;
        out.push_str(&emit_str_expr(&text));
        return Ok(Some(raw.len() - after.len()));
    }
    Ok(None)
}

fn rewrite_ident_token(
    raw: &str,
    start: usize,
    end: usize,
    depth: (usize, usize, usize),
    pending_not_depths: &mut Vec<(usize, usize, usize)>,
    out: &mut String,
) {
    let word = &raw[start..end];
    let prev = raw[..start].trim_end();
    let is_member = prev.ends_with('.') || prev.ends_with("::");
    let followed_by_paren = raw[end..].trim_start().starts_with('(');
    match word {
        "and" if !is_member => {
            close_nots_at_depth(out, pending_not_depths, depth);
            out.push_str("&&");
        }
        "or" if !is_member => {
            close_nots_at_depth(out, pending_not_depths, depth);
            out.push_str("||");
        }
        "not" if !is_member => {
            out.push_str("!(");
            pending_not_depths.push(depth);
        }
        "len" if !is_member && followed_by_paren => out.push_str("__plimsoll_len"),
        "is_empty" if !is_member && followed_by_paren => out.push_str("__plimsoll_is_empty"),
        "is_ascii" if !is_member && followed_by_paren => out.push_str("__plimsoll_is_ascii"),
        "is_ascii_printable" if !is_member && followed_by_paren => {
            out.push_str("__plimsoll_is_ascii_printable");
        }
        "is_ascii_alphanumeric" if !is_member && followed_by_paren => {
            out.push_str("__plimsoll_is_ascii_alphanumeric");
        }
        "has_control_chars" if !is_member && followed_by_paren => {
            out.push_str("__plimsoll_has_control_chars");
        }
        "starts_with" if !is_member && followed_by_paren => out.push_str("__plimsoll_starts_with"),
        "ends_with" if !is_member && followed_by_paren => out.push_str("__plimsoll_ends_with"),
        "contains" if !is_member && followed_by_paren => out.push_str("__plimsoll_contains"),
        _ => out.push_str(word),
    }
}

fn update_delimiters(
    ch: char,
    depth: &mut (usize, usize, usize),
    pending_not_depths: &mut Vec<(usize, usize, usize)>,
    out: &mut String,
) {
    match ch {
        '(' => depth.0 += 1,
        '[' => depth.1 += 1,
        '{' => depth.2 += 1,
        ',' | ')' | ']' | '}' => {
            close_nots_at_depth(out, pending_not_depths, *depth);
            match ch {
                ')' => depth.0 = depth.0.saturating_sub(1),
                ']' => depth.1 = depth.1.saturating_sub(1),
                '}' => depth.2 = depth.2.saturating_sub(1),
                _ => {}
            }
        }
        _ => {}
    }
}

fn close_nots_at_depth(
    out: &mut String,
    stack: &mut Vec<(usize, usize, usize)>,
    depth: (usize, usize, usize),
) {
    while stack.last() == Some(&depth) {
        stack.pop();
        out.push(')');
    }
}

fn prev_is_ident_char(raw: &str, idx: usize) -> bool {
    idx > 0 && {
        let b = raw.as_bytes()[idx - 1];
        b.is_ascii_alphanumeric() || b == b'_'
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_core_not_precedence_safely_for_comparisons() {
        assert_eq!(
            translate_core_expr_to_rust("not x == 5").expect("not eq"),
            "!( x == 5)"
        );
        assert_eq!(
            translate_core_expr_to_rust("not a == 1 and not b < 2").expect("not and not"),
            "!( a == 1 )&& !( b < 2)"
        );
        assert_eq!(
            translate_core_expr_to_rust("not (a or b)").expect("not parens"),
            "!( (a || b))"
        );
        assert_eq!(
            translate_core_expr_to_rust("not flag").expect("not ident"),
            "!( flag)"
        );
    }
}
