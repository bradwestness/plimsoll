//! Tokenizer for VerifiedMark contract expressions (`SPEC.md` §6.3).

/// Lexical token in a VerifiedMark contract expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    /// Decimal or `0x` hex integer literal.
    Int(i128),
    /// Double-quoted UTF-8 string literal.
    Str(String),
    /// Byte-string literal (`b"..."`).
    ByteStr(Vec<u8>),
    /// Identifier or `::`-qualified path (`x`, `VesselState::Berthed`, `Some`).
    Ident(String),
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `[`
    LBracket,
    /// `]`
    RBracket,
    /// `,`
    Comma,
    /// `.`
    Dot,
    /// `!`
    Bang,
    /// `+`
    Plus,
    /// `-`
    Minus,
    /// `*`
    Star,
    /// `/`
    Slash,
    /// `%`
    Percent,
    /// `<<`
    Shl,
    /// `>>`
    Shr,
    /// `&`
    Amp,
    /// `&&`
    AmpAmp,
    /// `^`
    Caret,
    /// `|`
    Pipe,
    /// `||`
    PipePipe,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
    /// `==`
    EqEq,
    /// `!=`
    Ne,
    /// `=>`
    FatArrow,
    /// End of input.
    Eof,
}

/// Tokenizes a VerifiedMark contract expression.
pub fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let mut out = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '"' {
            let (tok, next_i) = lex_string(&chars, i)?;
            out.push(tok);
            i = next_i;
            continue;
        }
        if ch == 'b' && chars.get(i + 1) == Some(&'"') {
            let (tok, next_i) = lex_byte_string(&chars, i + 1)?;
            out.push(tok);
            i = next_i;
            continue;
        }
        if ch == 'b' && chars.get(i + 1) == Some(&'\'') {
            let (tok, next_i) = lex_byte_char(&chars, i + 1)?;
            out.push(tok);
            i = next_i;
            continue;
        }
        if ch.is_ascii_digit() {
            let (tok, next_i) = lex_number(&chars, i)?;
            out.push(tok);
            i = next_i;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < chars.len() {
                if chars[i].is_ascii_alphanumeric() || chars[i] == '_' {
                    i += 1;
                } else if chars[i] == ':' && i + 1 < chars.len() && chars[i + 1] == ':' {
                    i += 2;
                } else {
                    break;
                }
            }
            let ident: String = chars[start..i].iter().collect();
            out.push(Token::Ident(ident));
            continue;
        }
        let next = chars.get(i + 1).copied();
        let (tok, step) = match (ch, next) {
            ('(', _) => (Token::LParen, 1),
            (')', _) => (Token::RParen, 1),
            ('[', _) => (Token::LBracket, 1),
            (']', _) => (Token::RBracket, 1),
            (',', _) => (Token::Comma, 1),
            ('.', _) => (Token::Dot, 1),
            ('+', _) => (Token::Plus, 1),
            ('-', _) => (Token::Minus, 1),
            ('*', _) => (Token::Star, 1),
            ('/', _) => (Token::Slash, 1),
            ('%', _) => (Token::Percent, 1),
            ('^', _) => (Token::Caret, 1),
            ('<', Some('<')) => (Token::Shl, 2),
            ('<', Some('=')) => (Token::Le, 2),
            ('<', _) => (Token::Lt, 1),
            ('>', Some('>')) => (Token::Shr, 2),
            ('>', Some('=')) => (Token::Ge, 2),
            ('>', _) => (Token::Gt, 1),
            ('=', Some('=')) => (Token::EqEq, 2),
            ('=', Some('>')) => (Token::FatArrow, 2),
            ('!', Some('=')) => (Token::Ne, 2),
            ('!', _) => (Token::Bang, 1),
            ('&', Some('&')) => (Token::AmpAmp, 2),
            ('&', _) => (Token::Amp, 1),
            ('|', Some('|')) => (Token::PipePipe, 2),
            ('|', _) => (Token::Pipe, 1),
            _ => {
                return Err(format!(
                    "unexpected character '{ch}' in contract expression"
                ));
            }
        };
        out.push(tok);
        i += step;
    }
    out.push(Token::Eof);
    Ok(out)
}

fn lex_number(chars: &[char], start: usize) -> Result<(Token, usize), String> {
    let mut i = start;
    if chars[i] == '0' && i + 1 < chars.len() && matches!(chars[i + 1], 'x' | 'X') {
        i += 2;
        let hex_start = i;
        while i < chars.len() && (chars[i].is_ascii_hexdigit() || chars[i] == '_') {
            i += 1;
        }
        let hex: String = chars[hex_start..i].iter().filter(|&&c| c != '_').collect();
        let val =
            i128::from_str_radix(&hex, 16).map_err(|_| format!("invalid hex literal '0x{hex}'"))?;
        Ok((Token::Int(val), i))
    } else {
        while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') {
            i += 1;
        }
        let dec: String = chars[start..i].iter().filter(|&&c| c != '_').collect();
        let val: i128 = dec
            .parse()
            .map_err(|_| format!("invalid integer literal '{dec}'"))?;
        Ok((Token::Int(val), i))
    }
}

fn lex_string(chars: &[char], start: usize) -> Result<(Token, usize), String> {
    let mut i = start + 1;
    let mut out = String::new();
    while i < chars.len() {
        match chars[i] {
            '"' => return Ok((Token::Str(out), i + 1)),
            '\\' => {
                i += 1;
                let Some(&esc) = chars.get(i) else {
                    return Err("unterminated escape sequence in string literal".to_string());
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '0' => out.push('\0'),
                    other => {
                        return Err(format!(
                            "unsupported escape '\\{other}' in contract string literal"
                        ));
                    }
                }
                i += 1;
            }
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    Err("unterminated string literal in contract expression".to_string())
}

fn lex_byte_string(chars: &[char], quote_idx: usize) -> Result<(Token, usize), String> {
    let mut i = quote_idx + 1;
    let mut out = Vec::new();
    while i < chars.len() {
        match chars[i] {
            '"' => return Ok((Token::ByteStr(out), i + 1)),
            '\\' => {
                let (byte, next_i) = lex_byte_escape(chars, i + 1)?;
                out.push(byte);
                i = next_i;
            }
            ch if ch.is_ascii() => {
                out.push(ch as u8);
                i += 1;
            }
            ch => {
                return Err(format!(
                    "non-ASCII character '{ch}' in contract byte string literal"
                ));
            }
        }
    }
    Err("unterminated byte string literal in contract expression".to_string())
}

fn lex_byte_char(chars: &[char], quote_idx: usize) -> Result<(Token, usize), String> {
    let i = quote_idx + 1;
    let (byte, after) = match chars.get(i).copied() {
        Some('\\') => lex_byte_escape(chars, i + 1)?,
        Some(ch) if ch.is_ascii() && ch != '\'' => (ch as u8, i + 1),
        _ => return Err("malformed byte char literal in contract expression".to_string()),
    };
    if chars.get(after) != Some(&'\'') {
        return Err("unterminated byte char literal in contract expression".to_string());
    }
    Ok((Token::Int(i128::from(byte)), after + 1))
}

fn lex_byte_escape(chars: &[char], esc_idx: usize) -> Result<(u8, usize), String> {
    let Some(&esc) = chars.get(esc_idx) else {
        return Err("unterminated escape sequence in byte literal".to_string());
    };
    match esc {
        '"' => Ok((b'"', esc_idx + 1)),
        '\'' => Ok((b'\'', esc_idx + 1)),
        '\\' => Ok((b'\\', esc_idx + 1)),
        'n' => Ok((b'\n', esc_idx + 1)),
        'r' => Ok((b'\r', esc_idx + 1)),
        't' => Ok((b'\t', esc_idx + 1)),
        '0' => Ok((0, esc_idx + 1)),
        'x' => {
            let (Some(&h1), Some(&h2)) = (chars.get(esc_idx + 1), chars.get(esc_idx + 2)) else {
                return Err("incomplete \\xNN hex escape in byte literal".to_string());
            };
            let hex: String = [h1, h2].into_iter().collect();
            let val = u8::from_str_radix(&hex, 16)
                .map_err(|_| format!("invalid hex byte escape '\\x{hex}'"))?;
            Ok((val, esc_idx + 3))
        }
        other => Err(format!("unsupported escape '\\{other}' in byte literal")),
    }
}
