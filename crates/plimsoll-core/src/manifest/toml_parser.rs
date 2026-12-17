//! Zero-dependency deterministic recursive-descent TOML 1.0 parser.

use std::collections::BTreeMap;

pub(crate) type TomlTable = BTreeMap<String, TomlVal>;

#[derive(Debug, Clone)]
pub(crate) enum TomlVal {
    Str(String),
    Bool(bool),
    Other,
    Array(Vec<Self>),
    Table(TomlTable),
}

#[derive(Debug, Clone)]
enum PathStep {
    Key(String),
    LastElem,
}

pub(crate) fn parse_toml(src: &str) -> Result<TomlTable, String> {
    TomlParser {
        src,
        bytes: src.as_bytes(),
        pos: 0,
    }
    .parse_document()
}

struct TomlParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl TomlParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        self.bytes[self.pos..].starts_with(s.as_bytes())
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_comment(&mut self) {
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'\n' {
                break;
            }
        }
    }

    fn skip_trivia(&mut self) {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.pos += 1;
            }
            if self.peek() == Some(b'#') {
                self.skip_comment();
            } else {
                break;
            }
        }
    }

    fn expect_eol(&mut self) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.pos += 1;
                Ok(())
            }
            Some(b'\r') if self.bytes.get(self.pos + 1) == Some(&b'\n') => {
                self.pos += 2;
                Ok(())
            }
            Some(b'#') => {
                self.skip_comment();
                Ok(())
            }
            Some(b) => Err(format!("unexpected byte 0x{b:02x} at offset {}", self.pos)),
        }
    }

    fn parse_document(&mut self) -> Result<TomlTable, String> {
        let mut root = TomlTable::new();
        let mut cur_path: Vec<PathStep> = Vec::new();
        loop {
            self.skip_trivia();
            if self.pos >= self.bytes.len() {
                break;
            }
            if self.peek() == Some(b'[') {
                let is_array = self.starts_with("[[");
                self.pos += if is_array { 2 } else { 1 };
                let keys = self.parse_key_path()?;
                self.skip_ws();
                let close = if is_array { "]]" } else { "]" };
                if !self.starts_with(close) {
                    return Err(format!("expected '{close}' at offset {}", self.pos));
                }
                self.pos += close.len();
                self.expect_eol()?;
                cur_path = resolve_header(&mut root, &keys, is_array)?;
            } else {
                let (keys, val) = self.parse_key_val()?;
                self.expect_eol()?;
                let target = navigate_steps(&mut root, &cur_path)?;
                insert_key_path(target, &keys, val)?;
            }
        }
        Ok(root)
    }

    fn parse_key_val(&mut self) -> Result<(Vec<String>, TomlVal), String> {
        let keys = self.parse_key_path()?;
        self.skip_ws();
        if self.peek() != Some(b'=') {
            return Err(format!("expected '=' at offset {}", self.pos));
        }
        self.pos += 1;
        self.skip_ws();
        Ok((keys, self.parse_value()?))
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>, String> {
        let mut keys = Vec::new();
        loop {
            self.skip_ws();
            keys.push(self.parse_simple_key()?);
            self.skip_ws();
            if self.peek() == Some(b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(keys)
    }

    fn parse_simple_key(&mut self) -> Result<String, String> {
        match self.peek() {
            Some(b'"') => self.parse_string(b'"', false),
            Some(b'\'') => self.parse_string(b'\'', false),
            Some(_) => {
                let start = self.pos;
                while self
                    .peek()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                {
                    self.pos += 1;
                }
                if self.pos == start {
                    return Err(format!("expected key at offset {start}"));
                }
                Ok(self.src[start..self.pos].to_string())
            }
            None => Err("unexpected EOF while parsing key".to_string()),
        }
    }

    fn parse_value(&mut self) -> Result<TomlVal, String> {
        if self.starts_with("\"\"\"") {
            Ok(TomlVal::Str(self.parse_string(b'"', true)?))
        } else if self.starts_with("'''") {
            Ok(TomlVal::Str(self.parse_string(b'\'', true)?))
        } else if let Some(q @ (b'"' | b'\'')) = self.peek() {
            Ok(TomlVal::Str(self.parse_string(q, false)?))
        } else if self.peek() == Some(b'[') {
            self.parse_array()
        } else if self.peek() == Some(b'{') {
            self.parse_inline_table()
        } else {
            let start = self.pos;
            while let Some(b) = self.peek() {
                if matches!(b, b',' | b']' | b'}' | b'#' | b'\r' | b'\n') {
                    break;
                }
                self.pos += 1;
            }
            let raw = self.src[start..self.pos].trim();
            if raw.is_empty() {
                return Err(format!("expected value at offset {start}"));
            }
            Ok(match raw {
                "true" => TomlVal::Bool(true),
                "false" => TomlVal::Bool(false),
                _ => TomlVal::Other,
            })
        }
    }

    fn parse_array(&mut self) -> Result<TomlVal, String> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_trivia();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(TomlVal::Array(items));
            }
            items.push(self.parse_value()?);
            if self.consume_delim(b']')? {
                return Ok(TomlVal::Array(items));
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<TomlVal, String> {
        self.pos += 1;
        let mut tbl = TomlTable::new();
        loop {
            self.skip_trivia();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(TomlVal::Table(tbl));
            }
            let (keys, val) = self.parse_key_val()?;
            insert_key_path(&mut tbl, &keys, val)?;
            if self.consume_delim(b'}')? {
                return Ok(TomlVal::Table(tbl));
            }
        }
    }

    fn consume_delim(&mut self, close: u8) -> Result<bool, String> {
        self.skip_trivia();
        match self.peek() {
            Some(b',') => {
                self.pos += 1;
                Ok(false)
            }
            Some(b) if b == close => {
                self.pos += 1;
                Ok(true)
            }
            _ => Err(format!(
                "expected ',' or '{}' at offset {}",
                close as char, self.pos
            )),
        }
    }

    fn parse_string(&mut self, quote: u8, multiline: bool) -> Result<String, String> {
        self.pos += if multiline { 3 } else { 1 };
        if multiline {
            if self.starts_with("\r\n") {
                self.pos += 2;
            } else if self.peek() == Some(b'\n') {
                self.pos += 1;
            }
        }
        let is_basic = quote == b'"';
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(b) = self.peek() {
            if b == quote {
                out.push_str(&self.src[chunk_start..self.pos]);
                if !multiline {
                    self.pos += 1;
                    return Ok(out);
                }
                let mut run = 0;
                while self.bytes.get(self.pos + run) == Some(&quote) {
                    run += 1;
                }
                if run > 5 {
                    return Err(format!(
                        "too many consecutive quotes at offset {}",
                        self.pos
                    ));
                }
                if run >= 3 {
                    for _ in 0..(run - 3) {
                        out.push(quote as char);
                    }
                    self.pos += run;
                    return Ok(out);
                }
                out.push(quote as char);
                self.pos += 1;
                chunk_start = self.pos;
            } else if is_basic && b == b'\\' {
                out.push_str(&self.src[chunk_start..self.pos]);
                self.pos += 1;
                self.decode_escape(multiline, &mut out)?;
                chunk_start = self.pos;
            } else if !multiline && matches!(b, b'\n' | b'\r') {
                return Err(format!("unterminated string at offset {}", self.pos));
            } else {
                self.pos += 1;
            }
        }
        Err("unterminated string at EOF".to_string())
    }

    fn decode_escape(&mut self, multiline: bool, out: &mut String) -> Result<(), String> {
        let Some(esc) = self.peek() else {
            return Err("unterminated escape sequence at EOF".to_string());
        };
        if multiline && matches!(esc, b' ' | b'\t' | b'\r' | b'\n') {
            self.skip_ws();
            if !matches!(self.peek(), Some(b'\r' | b'\n')) {
                return Err(format!("invalid line-ending backslash at {}", self.pos));
            }
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.pos += 1;
            }
            return Ok(());
        }
        self.pos += 1;
        let ch = match esc {
            b'b' => '\u{0008}',
            b't' => '\t',
            b'n' => '\n',
            b'f' => '\u{000C}',
            b'r' => '\r',
            b'"' => '"',
            b'\\' => '\\',
            b'u' => self.decode_hex_scalar(4)?,
            b'U' => self.decode_hex_scalar(8)?,
            _ => return Err(format!("invalid TOML escape '\\x{esc:02x}'")),
        };
        out.push(ch);
        Ok(())
    }

    fn decode_hex_scalar(&mut self, digits: usize) -> Result<char, String> {
        let end = self.pos.saturating_add(digits);
        let Some(slice) = self.src.get(self.pos..end) else {
            return Err("truncated Unicode escape in TOML string".to_string());
        };
        if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid Unicode escape '{slice}' in TOML string"));
        }
        self.pos = end;
        let code = u32::from_str_radix(slice, 16)
            .map_err(|_| format!("invalid Unicode escape '{slice}'"))?;
        char::from_u32(code).ok_or_else(|| format!("invalid Unicode scalar U+{code:04X}"))
    }
}

fn resolve_header(
    root: &mut TomlTable,
    keys: &[String],
    is_array: bool,
) -> Result<Vec<PathStep>, String> {
    let mut cur = root;
    let mut steps = Vec::new();
    for (idx, key) in keys.iter().enumerate() {
        steps.push(PathStep::Key(key.clone()));
        if idx + 1 == keys.len() && is_array {
            let entry = cur
                .entry(key.clone())
                .or_insert_with(|| TomlVal::Array(Vec::new()));
            let TomlVal::Array(arr) = entry else {
                return Err(format!("key '{key}' redefined as array of tables"));
            };
            arr.push(TomlVal::Table(TomlTable::new()));
            steps.push(PathStep::LastElem);
            break;
        }
        let entry = cur
            .entry(key.clone())
            .or_insert_with(|| TomlVal::Table(TomlTable::new()));
        cur = match entry {
            TomlVal::Table(t) => t,
            TomlVal::Array(arr) => {
                steps.push(PathStep::LastElem);
                match arr.last_mut() {
                    Some(TomlVal::Table(t)) => t,
                    _ => return Err(format!("key '{key}' is not a table array")),
                }
            }
            _ => return Err(format!("key '{key}' redefined as table")),
        };
    }
    Ok(steps)
}

fn navigate_steps<'a>(
    root: &'a mut TomlTable,
    steps: &[PathStep],
) -> Result<&'a mut TomlTable, String> {
    let mut cur = root;
    let mut i = 0;
    while i < steps.len() {
        let PathStep::Key(ref k) = steps[i] else {
            return Err("invalid internal table step".to_string());
        };
        let entry = cur
            .get_mut(k)
            .ok_or_else(|| format!("missing table '{k}'"))?;
        cur = match entry {
            TomlVal::Table(t) => t,
            TomlVal::Array(arr) => {
                i += 1;
                match arr.last_mut() {
                    Some(TomlVal::Table(t)) => t,
                    _ => return Err(format!("missing array element for '{k}'")),
                }
            }
            _ => return Err(format!("key '{k}' is not a table")),
        };
        i += 1;
    }
    Ok(cur)
}

fn insert_key_path(target: &mut TomlTable, keys: &[String], val: TomlVal) -> Result<(), String> {
    let mut cur = target;
    for key in &keys[..keys.len() - 1] {
        let entry = cur
            .entry(key.clone())
            .or_insert_with(|| TomlVal::Table(TomlTable::new()));
        let TomlVal::Table(next) = entry else {
            return Err(format!("cannot index non-table key '{key}'"));
        };
        cur = next;
    }
    let last = &keys[keys.len() - 1];
    if cur.contains_key(last) {
        return Err(format!("duplicate TOML key '{last}'"));
    }
    cur.insert(last.clone(), val);
    Ok(())
}
