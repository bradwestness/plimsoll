//! Recursive-descent parser for VerifiedMark Core `v0.1` + Rust Profile contract expressions.
//!
//! Follows the exact operator precedence table in `SPEC.md` §6.3.

use crate::smt::lexer::{Token, tokenize};

/// Parsed contract expression AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractExpr {
    /// Integer literal (decimal or `0x` hex).
    Int(i128),
    /// UTF-8 string literal (`"..."`).
    Str(String),
    /// Boolean literal (`true` / `false`).
    Bool(bool),
    /// Identifier or path (`x`, `VesselState::Berthed`, `MAX_CAP`, `None`).
    Ident(String),
    /// Function or constructor call (`Some(x)`, `Ok(v)`, `Err(e)`, `old(self.count)`, `unwrap(r)`).
    Call {
        /// Callee or constructor name.
        name: String,
        /// Positional arguments.
        args: Vec<ContractExpr>,
    },
    /// Field access (`x.field` or `pair.0`).
    Field {
        /// Receiver expression.
        base: Box<ContractExpr>,
        /// Field name or tuple index.
        field: String,
    },
    /// Unary negation (`!` / `not` or arithmetic `-`).
    Unary {
        /// Unary operator.
        op: UnaryOp,
        /// Operand.
        expr: Box<ContractExpr>,
    },
    /// Binary operation.
    Binary {
        /// Binary operator.
        op: BinOp,
        /// Left-hand side.
        lhs: Box<ContractExpr>,
        /// Right-hand side.
        rhs: Box<ContractExpr>,
    },
    /// Variant test (`x is Some`, `x is not Err`).
    IsVariant {
        /// Target expression.
        expr: Box<ContractExpr>,
        /// `true` for `is not`.
        negated: bool,
        /// Variant name (`Some`, `None`, `Ok`, `Err`, or enum variant).
        variant: String,
    },
    /// Conditional (`if <c> then <a> else <b>`).
    IfThenElse {
        /// Condition.
        cond: Box<ContractExpr>,
        /// Then branch.
        then_expr: Box<ContractExpr>,
        /// Else branch.
        else_expr: Box<ContractExpr>,
    },
}

/// Unary operator in contract expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    /// Logical negation (`!` / `not`).
    Not,
    /// Arithmetic unary minus (`-`).
    Neg,
}

/// Binary operator in contract expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    /// `*`
    Mul,
    /// `/`
    Div,
    /// `%`
    Rem,
    /// `+`
    Add,
    /// `-`
    Sub,
    /// `<<`
    Shl,
    /// `>>`
    Shr,
    /// `&`
    BitAnd,
    /// `^`
    BitXor,
    /// `|`
    BitOr,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `and` / `&&`
    And,
    /// `or` / `||`
    Or,
    /// `implies` / `=>`
    Implies,
}

/// Parses a VerifiedMark contract expression into a [`ContractExpr`] AST.
pub fn parse_contract_expr(input: &str) -> Result<ContractExpr, String> {
    let tokens = tokenize(input)?;
    let mut parser = ExprParser { tokens, pos: 0 };
    let expr = parser.parse_implies()?;
    if parser.peek() != &Token::Eof {
        return Err(format!(
            "unexpected trailing token {:?} in contract expression '{input}'",
            parser.peek()
        ));
    }
    Ok(expr)
}

struct ExprParser {
    tokens: Vec<Token>,
    pos: usize,
}

impl ExprParser {
    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if matches!(self.peek(), Token::Ident(s) if s == kw) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn parse_implies(&mut self) -> Result<ContractExpr, String> {
        let lhs = self.parse_or()?;
        if self.eat_kw("implies") || matches!(self.peek(), Token::FatArrow) {
            if matches!(self.peek(), Token::FatArrow) {
                self.advance();
            }
            let rhs = self.parse_implies()?;
            return Ok(ContractExpr::Binary {
                op: BinOp::Implies,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            });
        }
        Ok(lhs)
    }

    fn parse_or(&mut self) -> Result<ContractExpr, String> {
        let mut lhs = self.parse_and()?;
        while self.eat_kw("or") || matches!(self.peek(), Token::PipePipe) {
            if matches!(self.peek(), Token::PipePipe) {
                self.advance();
            }
            let rhs = self.parse_and()?;
            lhs = ContractExpr::Binary {
                op: BinOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<ContractExpr, String> {
        let mut lhs = self.parse_equality()?;
        while self.eat_kw("and") || matches!(self.peek(), Token::AmpAmp) {
            if matches!(self.peek(), Token::AmpAmp) {
                self.advance();
            }
            let rhs = self.parse_equality()?;
            lhs = ContractExpr::Binary {
                op: BinOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_equality(&mut self) -> Result<ContractExpr, String> {
        let lhs = self.parse_ordering()?;
        let op = match self.peek() {
            Token::EqEq => Some(BinOp::Eq),
            Token::Ne => Some(BinOp::Ne),
            _ => None,
        };
        if let Some(op) = op {
            self.advance();
            let rhs = self.parse_ordering()?;
            return Ok(ContractExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            });
        }
        Ok(lhs)
    }

    fn parse_ordering(&mut self) -> Result<ContractExpr, String> {
        let first = self.parse_bitor()?;
        if self.eat_kw("is") {
            let negated = self.eat_kw("not");
            let variant = match self.advance() {
                Token::Ident(v) => v,
                other => return Err(format!("expected variant name after 'is', found {other:?}")),
            };
            return Ok(ContractExpr::IsVariant {
                expr: Box::new(first),
                negated,
                variant,
            });
        }
        if self.eat_kw("between") {
            let lo = self.parse_bitor()?;
            if !self.eat_kw("and") {
                return Err("expected 'and' in 'between <lo> and <hi>'".to_string());
            }
            let hi = self.parse_bitor()?;
            return Ok(ContractExpr::Binary {
                op: BinOp::And,
                lhs: Box::new(ContractExpr::Binary {
                    op: BinOp::Le,
                    lhs: Box::new(lo),
                    rhs: Box::new(first.clone()),
                }),
                rhs: Box::new(ContractExpr::Binary {
                    op: BinOp::Le,
                    lhs: Box::new(first),
                    rhs: Box::new(hi),
                }),
            });
        }

        // Chained ordering comparisons: `a <= b <= c` -> `(a <= b) and (b <= c)`.
        let mut chain: Vec<(BinOp, ContractExpr)> = Vec::new();
        while let Some(op) = match self.peek() {
            Token::Lt => Some(BinOp::Lt),
            Token::Le => Some(BinOp::Le),
            Token::Gt => Some(BinOp::Gt),
            Token::Ge => Some(BinOp::Ge),
            _ => None,
        } {
            self.advance();
            chain.push((op, self.parse_bitor()?));
        }
        if chain.is_empty() {
            return Ok(first);
        }
        let mut prev = first;
        let mut combined: Option<ContractExpr> = None;
        for (op, next) in chain {
            let cmp = ContractExpr::Binary {
                op,
                lhs: Box::new(prev),
                rhs: Box::new(next.clone()),
            };
            combined = Some(match combined {
                None => cmp,
                Some(acc) => ContractExpr::Binary {
                    op: BinOp::And,
                    lhs: Box::new(acc),
                    rhs: Box::new(cmp),
                },
            });
            prev = next;
        }
        Ok(combined.unwrap_or(prev))
    }

    fn parse_bitor(&mut self) -> Result<ContractExpr, String> {
        let mut lhs = self.parse_bitxor()?;
        while matches!(self.peek(), Token::Pipe) {
            self.advance();
            let rhs = self.parse_bitxor()?;
            lhs = ContractExpr::Binary {
                op: BinOp::BitOr,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<ContractExpr, String> {
        let mut lhs = self.parse_bitand()?;
        while matches!(self.peek(), Token::Caret) {
            self.advance();
            let rhs = self.parse_bitand()?;
            lhs = ContractExpr::Binary {
                op: BinOp::BitXor,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<ContractExpr, String> {
        let mut lhs = self.parse_shift()?;
        while matches!(self.peek(), Token::Amp) {
            self.advance();
            let rhs = self.parse_shift()?;
            lhs = ContractExpr::Binary {
                op: BinOp::BitAnd,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<ContractExpr, String> {
        let mut lhs = self.parse_additive()?;
        while let Some(op) = match self.peek() {
            Token::Shl => Some(BinOp::Shl),
            Token::Shr => Some(BinOp::Shr),
            _ => None,
        } {
            self.advance();
            let rhs = self.parse_additive()?;
            lhs = ContractExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_additive(&mut self) -> Result<ContractExpr, String> {
        let mut lhs = self.parse_multiplicative()?;
        while let Some(op) = match self.peek() {
            Token::Plus => Some(BinOp::Add),
            Token::Minus => Some(BinOp::Sub),
            _ => None,
        } {
            self.advance();
            let rhs = self.parse_multiplicative()?;
            lhs = ContractExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_multiplicative(&mut self) -> Result<ContractExpr, String> {
        let mut lhs = self.parse_unary()?;
        while let Some(op) = match self.peek() {
            Token::Star => Some(BinOp::Mul),
            Token::Slash => Some(BinOp::Div),
            Token::Percent => Some(BinOp::Rem),
            _ => None,
        } {
            self.advance();
            let rhs = self.parse_unary()?;
            lhs = ContractExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<ContractExpr, String> {
        if matches!(self.peek(), Token::Bang) || self.eat_kw("not") {
            if matches!(self.peek(), Token::Bang) {
                self.advance();
            }
            let expr = self.parse_unary()?;
            return Ok(ContractExpr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(expr),
            });
        }
        if matches!(self.peek(), Token::Minus) {
            self.advance();
            let expr = self.parse_unary()?;
            return Ok(ContractExpr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(expr),
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<ContractExpr, String> {
        let mut base = self.parse_primary()?;
        while matches!(self.peek(), Token::Dot) {
            self.advance();
            let field = match self.advance() {
                Token::Ident(name) => name,
                Token::Int(idx) => idx.to_string(),
                other => return Err(format!("expected field name after '.', found {other:?}")),
            };
            base = ContractExpr::Field {
                base: Box::new(base),
                field,
            };
        }
        Ok(base)
    }

    fn parse_primary(&mut self) -> Result<ContractExpr, String> {
        if self.eat_kw("if") {
            let cond = self.parse_implies()?;
            if !self.eat_kw("then") {
                return Err("expected 'then' in 'if ... then ... else ...'".to_string());
            }
            let then_expr = self.parse_implies()?;
            if !self.eat_kw("else") {
                return Err("expected 'else' in 'if ... then ... else ...'".to_string());
            }
            let else_expr = self.parse_implies()?;
            return Ok(ContractExpr::IfThenElse {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            });
        }
        match self.advance() {
            Token::Int(v) => Ok(ContractExpr::Int(v)),
            Token::Str(s) => Ok(ContractExpr::Str(s)),
            Token::LParen => {
                let expr = self.parse_implies()?;
                if !matches!(self.advance(), Token::RParen) {
                    return Err("expected ')' to close parenthesized expression".to_string());
                }
                Ok(expr)
            }
            Token::Ident(name) => {
                if name == "true" {
                    return Ok(ContractExpr::Bool(true));
                }
                if name == "false" {
                    return Ok(ContractExpr::Bool(false));
                }
                if matches!(self.peek(), Token::LParen) {
                    self.advance();
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Token::RParen) {
                        loop {
                            args.push(self.parse_implies()?);
                            if matches!(self.peek(), Token::Comma) {
                                self.advance();
                            } else {
                                break;
                            }
                        }
                    }
                    if !matches!(self.advance(), Token::RParen) {
                        return Err(format!("expected ')' closing call to '{name}'"));
                    }
                    return Ok(ContractExpr::Call { name, args });
                }
                Ok(ContractExpr::Ident(name))
            }
            other => Err(format!("unexpected token {other:?} in contract expression")),
        }
    }
}
