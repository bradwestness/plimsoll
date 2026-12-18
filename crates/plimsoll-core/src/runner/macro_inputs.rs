//! Extracts Rust expressions from supported standard macros in crate-context sources.

use syn::parse::{ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{Expr, ItemFn, ItemMacro, ItemMod, Macro, Pat, Token};

#[derive(Default)]
pub(super) struct MacroInputs {
    pub expressions: Vec<Expr>,
    pub unsupported: Option<String>,
}

impl<'ast> Visit<'ast> for MacroInputs {
    fn visit_item_mod(&mut self, item: &'ast ItemMod) {
        if !test_only(&item.attrs) {
            syn::visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast ItemFn) {
        if !test_only(&item.attrs) {
            syn::visit::visit_item_fn(self, item);
        }
    }

    fn visit_item_macro(&mut self, item: &'ast ItemMacro) {
        if !test_only(&item.attrs) {
            self.unsupported = Some(
                item.mac
                    .path
                    .segments
                    .last()
                    .map_or_else(String::new, |part| part.ident.to_string()),
            );
        }
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        let segments: Vec<_> = mac
            .path
            .segments
            .iter()
            .map(|part| part.ident.to_string())
            .collect();
        let name = segments.last().map_or("", String::as_str);
        let tokens = mac.tokens.clone();
        let args = match (segments.as_slice(), name) {
            ([.., prefix, _], _) if !matches!(prefix.as_str(), "std" | "core" | "alloc") => None,
            (_, "matches") => parse_matches.parse2(tokens).ok(),
            (_, "vec") => parse_vec.parse2(tokens).ok(),
            (_, "cfg" | "stringify") => Some(Vec::new()),
            (
                _,
                "assert" | "assert_eq" | "assert_ne" | "debug_assert" | "debug_assert_eq"
                | "debug_assert_ne" | "format" | "format_args" | "write" | "writeln" | "print"
                | "println" | "eprint" | "eprintln" | "panic" | "unreachable" | "todo"
                | "unimplemented" | "dbg" | "concat" | "env" | "option_env" | "include_str"
                | "include_bytes" | "file" | "line" | "column" | "module_path",
            ) => Punctuated::<Expr, Token![,]>::parse_terminated
                .parse2(tokens)
                .ok()
                .map(|values| values.into_iter().collect()),
            _ => None,
        };
        if let Some(args) = args {
            for arg in &args {
                self.visit_expr(arg);
            }
            self.expressions.extend(args);
        } else {
            self.unsupported = Some(segments.join("::"));
        }
    }
}

fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| matches!(&attr.meta, syn::Meta::List(list) if list.path.is_ident("cfg") && list.tokens.to_string() == "test"))
}

fn parse_matches(input: ParseStream<'_>) -> syn::Result<Vec<Expr>> {
    let mut args = vec![input.parse()?];
    input.parse::<Token![,]>()?;
    Pat::parse_multi_with_leading_vert(input)?;
    if input.peek(Token![if]) {
        input.parse::<Token![if]>()?;
        args.push(input.parse()?);
    }
    input.parse::<Option<Token![,]>>()?;
    Ok(args)
}

fn parse_vec(input: ParseStream<'_>) -> syn::Result<Vec<Expr>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let first = input.parse()?;
    if input.peek(Token![;]) {
        input.parse::<Token![;]>()?;
        return Ok(vec![first, input.parse()?]);
    }
    let mut args = vec![first];
    if !input.is_empty() {
        input.parse::<Token![,]>()?;
        args.extend(Punctuated::<Expr, Token![,]>::parse_terminated(input)?);
    }
    Ok(args)
}
