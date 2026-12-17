//! Rust lifetime and label disambiguation for `'` tokens in `spec_tests!` table cells.
//!
//! Distinguishes Rust lifetimes (`&'a T`, `Foo::<'a, 'b>`, `for<'a: 'b>`) and loop/block labels
//! (`'outer: loop { ... }`, `'blk: { ... }`) from VerifiedMark Core `v0.2` single-quoted UTF-8
//! string literals (`'https://example.com'`, `'a: b'`).

/// Returns the end index (exclusive) of a Rust lifetime or label starting at `quote_idx`,
/// or `None` when `'` starts a character or single-quoted string literal.
pub(crate) fn skip_rust_lifetime(chars: &[char], quote_idx: usize) -> Option<usize> {
    let first = *chars.get(quote_idx + 1)?;
    if !is_ident_start(first) {
        return None;
    }
    let mut end = quote_idx + 2;
    while chars.get(end).is_some_and(|&c| is_ident_char(c)) {
        end += 1;
    }
    // A closing `'` immediately after the identifier is a char or single-quoted string literal.
    if chars.get(end) == Some(&'\'') {
        return None;
    }
    is_lifetime_context(chars, quote_idx, end).then_some(end)
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn prev_nw_idx(chars: &[char], before: usize) -> Option<usize> {
    chars[..before].iter().rposition(|c| !c.is_whitespace())
}

fn next_nw_idx(chars: &[char], from: usize) -> Option<usize> {
    chars[from..]
        .iter()
        .position(|c| !c.is_whitespace())
        .map(|o| from + o)
}

fn next_nw(chars: &[char], from: usize) -> Option<char> {
    next_nw_idx(chars, from).map(|i| chars[i])
}

fn ident_ending_at(chars: &[char], end_inclusive: usize) -> String {
    let p = end_inclusive + 1;
    let s = chars[..p]
        .iter()
        .rposition(|&ch| !is_ident_char(ch))
        .map_or(0, |k| k + 1);
    chars[s..p].iter().collect()
}

fn is_lifetime_outlives_colon(chars: &[char], colon_idx: usize) -> bool {
    chars.get(colon_idx) == Some(&':')
        && chars.get(colon_idx + 1) != Some(&':')
        && next_nw_idx(chars, colon_idx + 1).is_some_and(|k| {
            chars[k] == '\'' && chars.get(k + 1).is_some_and(|&c| is_ident_start(c))
        })
}

fn is_bound_position(chars: &[char], quote_idx: usize, prev_idx: Option<usize>) -> bool {
    let Some(idx) = prev_idx else {
        return false;
    };
    match chars[idx] {
        '<' => is_generic_angle(chars, idx),
        ',' => has_unclosed_angle(chars, quote_idx),
        c if is_ident_char(c) => ident_ending_at(chars, idx) == "where",
        _ => false,
    }
}

fn is_colon_label_or_bound(
    chars: &[char],
    quote_idx: usize,
    end: usize,
    prev_idx: Option<usize>,
) -> bool {
    if chars.get(end) != Some(&':') || chars.get(end + 1) == Some(&':') {
        return false;
    }
    let Some(k) = next_nw_idx(chars, end + 1) else {
        return false;
    };
    match chars[k] {
        '{' => true,
        '\'' => {
            chars.get(k + 1).is_some_and(|&c| is_ident_start(c))
                && is_bound_position(chars, quote_idx, prev_idx)
        }
        c if is_ident_start(c) => {
            let mut word_end = k + 1;
            while chars.get(word_end).is_some_and(|&ch| is_ident_char(ch)) {
                word_end += 1;
            }
            let word: String = chars[k..word_end].iter().collect();
            match word.as_str() {
                "loop" => next_nw(chars, word_end) == Some('{'),
                "while" | "for" => {
                    chars.get(word_end) != Some(&'\'')
                        && next_nw(chars, word_end).is_some_and(|ch| ch != '\'')
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn is_lifetime_follower(chars: &[char], end: usize) -> bool {
    let Some(next_idx) = next_nw_idx(chars, end) else {
        return false;
    };
    match chars[next_idx] {
        '>' | ',' | '+' => true,
        ':' => is_lifetime_outlives_colon(chars, next_idx),
        _ => false,
    }
}

fn is_generic_angle(chars: &[char], angle_idx: usize) -> bool {
    if angle_idx == 0 || chars[angle_idx - 1] == '<' {
        return false;
    }
    let Some(prev) = prev_nw_idx(chars, angle_idx) else {
        return false;
    };
    if chars[prev] == ':' && prev > 0 && chars[prev - 1] == ':' {
        return true;
    }
    if prev + 1 != angle_idx || !is_ident_char(chars[prev]) {
        return false;
    }
    let word = ident_ending_at(chars, prev);
    if word.starts_with(|c: char| c.is_ascii_uppercase()) || matches!(word.as_str(), "impl" | "for")
    {
        return true;
    }
    prev_nw_idx(chars, prev + 1 - word.len()).is_some_and(|idx| {
        is_ident_char(chars[idx])
            && matches!(
                ident_ending_at(chars, idx).as_str(),
                "fn" | "struct" | "enum" | "trait" | "union" | "type"
            )
    })
}

fn preceded_by_lifetime(chars: &[char], before: usize) -> bool {
    let Some(idx) = prev_nw_idx(chars, before) else {
        return false;
    };
    if !is_ident_char(chars[idx]) {
        return false;
    }
    let start = idx + 1 - ident_ending_at(chars, idx).len();
    start > 0 && chars[start - 1] == '\'' && is_ident_start(chars[start])
}

fn is_lifetime_context(chars: &[char], quote_idx: usize, end: usize) -> bool {
    let prev_idx = prev_nw_idx(chars, quote_idx);
    if is_colon_label_or_bound(chars, quote_idx, end, prev_idx) {
        return true;
    }
    let Some(idx) = prev_idx else {
        return false;
    };
    match chars[idx] {
        '&' => true,
        '<' => is_generic_angle(chars, idx) && is_lifetime_follower(chars, end),
        ',' => has_unclosed_angle(chars, quote_idx) && is_lifetime_follower(chars, end),
        '+' => matches!(next_nw(chars, end), None | Some('>' | ',' | ')' | ';')),
        ':' if (idx == 0 || chars[idx - 1] != ':') && preceded_by_lifetime(chars, idx) => {
            matches!(
                next_nw(chars, end),
                None | Some('>' | ',' | '+' | '{' | ')')
            )
        }
        c if c.is_ascii_alphabetic() => {
            matches!(ident_ending_at(chars, idx).as_str(), "break" | "continue")
        }
        _ => false,
    }
}

fn has_unclosed_angle(chars: &[char], idx: usize) -> bool {
    let mut depth = 0i32;
    for (i, &c) in chars[..idx].iter().enumerate().rev() {
        match c {
            '>' if i > 0 && matches!(chars[i - 1], '=' | '-') => {}
            '>' => depth += 1,
            '<' if depth == 0 => return is_generic_angle(chars, i),
            '<' => depth -= 1,
            '(' | '[' | '{' | ';' => return false,
            _ => {}
        }
    }
    false
}
