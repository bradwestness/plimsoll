//! String- and S-expression-aware SMT-LIB2 `(get-model)` parser.

use std::collections::BTreeMap;

/// Parses `(define-fun <name> () <Sort> <value>)` entries from a Z3 `(get-model)` response.
pub fn parse_z3_model(stdout: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut cursor = SexpCursor::new(stdout);
    loop {
        if let Some(expr) = cursor.next_sexp() {
            collect_model_entries(expr, &mut map);
        } else if !cursor.skip_stray_rparen() {
            break;
        }
    }
    map
}

fn collect_model_entries(expr: &str, map: &mut BTreeMap<String, String>) {
    let Some(inner) = strip_outer_parens(expr) else {
        return;
    };
    let mut cur = SexpCursor::new(inner);
    let Some(first) = cur.next_sexp() else {
        return;
    };
    if first == "define-fun" {
        if let Some((name, value)) = parse_define_fun_tail(&mut cur) {
            map.insert(name, value);
        }
        return;
    }
    if first.starts_with('(') {
        parse_define_fun_form(first, map);
    }
    while let Some(child) = cur.next_sexp() {
        parse_define_fun_form(child, map);
    }
}

fn parse_define_fun_form(form: &str, map: &mut BTreeMap<String, String>) {
    let Some(inner) = strip_outer_parens(form) else {
        return;
    };
    let mut cur = SexpCursor::new(inner);
    if cur.next_sexp() != Some("define-fun") {
        return;
    }
    if let Some((name, value)) = parse_define_fun_tail(&mut cur) {
        map.insert(name, value);
    }
}

fn parse_define_fun_tail(cur: &mut SexpCursor<'_>) -> Option<(String, String)> {
    let raw_name = cur.next_sexp()?;
    let params = cur.next_sexp()?;
    if !is_empty_smt_list(params) {
        return None;
    }
    let _sort = cur.next_sexp()?;
    let raw_value = cur.next_sexp()?;
    if cur.next_sexp().is_some() {
        return None;
    }
    let collapsed = collapse_smt_whitespace(raw_value);
    if collapsed.is_empty() {
        return None;
    }
    Some((
        unquote_smt_symbol(raw_name).to_string(),
        normalize_smt_value(&collapsed),
    ))
}

fn strip_outer_parens(s: &str) -> Option<&str> {
    s.strip_prefix('(')?.strip_suffix(')')
}

fn is_empty_smt_list(s: &str) -> bool {
    let Some(inner) = strip_outer_parens(s) else {
        return false;
    };
    let mut cur = SexpCursor::new(inner);
    cur.skip_ws_and_comments();
    cur.pos == inner.len()
}

fn unquote_smt_symbol(name: &str) -> &str {
    name.strip_prefix('|')
        .and_then(|rest| rest.strip_suffix('|'))
        .unwrap_or(name)
}

struct SexpCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> SexpCursor<'a> {
    const fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws_and_comments(&mut self) {
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b';' {
                self.pos = scan_smt_comment_end(bytes, self.pos);
            } else {
                break;
            }
        }
    }

    fn skip_stray_rparen(&mut self) -> bool {
        self.skip_ws_and_comments();
        if self.src.as_bytes().get(self.pos) == Some(&b')') {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn next_sexp(&mut self) -> Option<&'a str> {
        self.skip_ws_and_comments();
        let bytes = self.src.as_bytes();
        let start = self.pos;
        let end = match *bytes.get(start)? {
            b')' => return None,
            b'"' => scan_smt_string_end(bytes, start)?,
            b'|' => scan_smt_quoted_symbol_end(bytes, start)?,
            b'(' => scan_smt_list_end(bytes, start)?,
            _ => scan_smt_atom_end(bytes, start),
        };
        self.pos = end;
        Some(&self.src[start..end])
    }
}

fn scan_smt_comment_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn scan_smt_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if bytes.get(i + 1) == Some(&b'"') {
                i += 2;
            } else {
                return Some(i + 1);
            }
        } else {
            i += 1;
        }
    }
    None
}

fn scan_smt_quoted_symbol_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'|' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn scan_smt_atom_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len()
        && !bytes[i].is_ascii_whitespace()
        && !matches!(bytes[i], b'(' | b')' | b'"' | b'|' | b';')
    {
        i += 1;
    }
    i
}

fn scan_smt_list_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut depth: usize = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            b'"' => i = scan_smt_string_end(bytes, i)?,
            b'|' => i = scan_smt_quoted_symbol_end(bytes, i)?,
            b';' => i = scan_smt_comment_end(bytes, i),
            _ => i += 1,
        }
    }
    None
}

fn push_space_if_needed(out: &mut String, pending_space: &mut bool) {
    if *pending_space && !out.is_empty() && !out.ends_with('(') {
        out.push(' ');
    }
    *pending_space = false;
}

fn collapse_smt_whitespace(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut pending_space = false;

    while i < bytes.len() {
        match bytes[i] {
            b if b.is_ascii_whitespace() => {
                pending_space = true;
                i += 1;
            }
            b';' => {
                pending_space = true;
                i = scan_smt_comment_end(bytes, i);
            }
            b'"' => {
                push_space_if_needed(&mut out, &mut pending_space);
                let end = scan_smt_string_end(bytes, i).unwrap_or(bytes.len());
                out.push_str(&raw[i..end]);
                i = end;
            }
            b'|' => {
                push_space_if_needed(&mut out, &mut pending_space);
                let end = scan_smt_quoted_symbol_end(bytes, i).unwrap_or(bytes.len());
                out.push_str(&raw[i..end]);
                i = end;
            }
            b'(' => {
                push_space_if_needed(&mut out, &mut pending_space);
                out.push('(');
                i += 1;
            }
            b')' => {
                pending_space = false;
                out.push(')');
                i += 1;
            }
            _ => {
                push_space_if_needed(&mut out, &mut pending_space);
                let end = scan_smt_atom_end(bytes, i);
                out.push_str(&raw[i..end]);
                i = end;
            }
        }
    }

    out
}

fn normalize_smt_value(raw: &str) -> String {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix("(- ").and_then(|r| r.strip_suffix(')')) {
        let inner = inner.trim();
        if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return format!("-{inner}");
        }
    }
    if let Some(hex) = s.strip_prefix("#x")
        && let Ok(v) = u128::from_str_radix(hex, 16)
    {
        return v.to_string();
    }
    if let Some(bin) = s.strip_prefix("#b")
        && let Ok(v) = u128::from_str_radix(bin, 2)
    {
        return v.to_string();
    }
    if let Some(rest) = s.strip_prefix("(_ bv").and_then(|r| r.strip_suffix(')'))
        && let Some((num, width)) = rest.split_once(' ')
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
        && !width.is_empty()
        && width.bytes().all(|b| b.is_ascii_digit())
    {
        return num.to_string();
    }
    s.to_string()
}
