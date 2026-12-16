//! Expands `plimsoll::spec_tests!("path/to/spec.rs.v.md" [, module_path])` into `#[test]` functions.

use std::collections::BTreeMap;
use std::path::PathBuf;

use proc_macro::TokenStream;
use proc_macro2::Span;
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::{Expr, Ident, LitStr, Path, Token};

struct SpecTestsInput {
    spec_path: LitStr,
    module_path: Option<Path>,
}

impl Parse for SpecTestsInput {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let spec_path: LitStr = input.parse()?;
        let module_path = if input.peek(Token![,]) {
            let _: Token![,] = input.parse()?;
            Some(input.parse()?)
        } else {
            None
        };
        Ok(Self {
            spec_path,
            module_path,
        })
    }
}

struct ParsedTable {
    fn_name: String,
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

pub(crate) fn expand(input: TokenStream) -> TokenStream {
    let parsed = match syn::parse::<SpecTestsInput>(input) {
        Ok(v) => v,
        Err(err) => return err.to_compile_error().into(),
    };

    let rel = parsed.spec_path.value();
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains("..")
        || rel.contains(':')
    {
        return syn::Error::new(
            parsed.spec_path.span(),
            "plimsoll::spec_tests! requires a safe manifest-relative path without '..' or drive prefixes",
        )
        .to_compile_error()
        .into();
    }

    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(err) => {
            return syn::Error::new(
                Span::call_site(),
                format!("CARGO_MANIFEST_DIR is not set: {err}"),
            )
            .to_compile_error()
            .into();
        }
    };

    let full_path = manifest_dir.join(&rel);
    let content = match std::fs::read_to_string(&full_path) {
        Ok(text) => text,
        Err(err) => {
            return syn::Error::new(
                parsed.spec_path.span(),
                format!("failed to read spec '{}': {err}", full_path.display()),
            )
            .to_compile_error()
            .into();
        }
    };

    let (constants, tables) = extract_constants_and_tables(&content);
    let mut test_fns = Vec::new();
    let span = parsed.spec_path.span();

    for table in tables {
        match build_table_tests(&table, parsed.module_path.as_ref(), &constants, span) {
            Ok(mut fns) => test_fns.append(&mut fns),
            Err(err) => return err.to_compile_error().into(),
        }
    }

    let rel_lit = &parsed.spec_path;
    quote! {
        const _: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/", #rel_lit));
        #(#test_fns)*
    }
    .into()
}

fn build_table_tests(
    table: &ParsedTable,
    module_path: Option<&Path>,
    constants: &BTreeMap<String, String>,
    span: Span,
) -> syn::Result<Vec<proc_macro2::TokenStream>> {
    let Some(ret_idx) = table.headers.iter().position(|h| h == "returns") else {
        return Ok(Vec::new());
    };
    let fn_ident = syn::parse_str::<Path>(&table.fn_name).map_err(|err| {
        syn::Error::new(
            span,
            format!("invalid function name '{}': {err}", table.fn_name),
        )
    })?;
    let callee = if let Some(prefix) = module_path {
        quote!(#prefix :: #fn_ident)
    } else {
        quote!(#fn_ident)
    };
    let safe_fn_slug = table.fn_name.replace("::", "_");
    let mut out = Vec::new();

    for (row_idx, row) in table.rows.iter().enumerate() {
        if row.len() != table.headers.len() {
            continue;
        }
        let mut args = Vec::new();
        for (col_idx, cell) in row.iter().enumerate() {
            if col_idx == ret_idx
                || table.headers[col_idx] == "seed"
                || table.headers[col_idx] == "stdout"
            {
                continue;
            }
            let raw = resolve_cell(cell, constants);
            let expr = syn::parse_str::<Expr>(&raw).map_err(|err| {
                syn::Error::new(
                    span,
                    format!(
                        "cannot parse example arg '{raw}' for '{}' row {}: {err}",
                        table.fn_name,
                        row_idx + 1
                    ),
                )
            })?;
            args.push(expr);
        }
        let raw_expected = resolve_cell(&row[ret_idx], constants);
        let expected_expr = syn::parse_str::<Expr>(&raw_expected).map_err(|err| {
            syn::Error::new(
                span,
                format!(
                    "cannot parse expected return '{raw_expected}' for '{}' row {}: {err}",
                    table.fn_name,
                    row_idx + 1
                ),
            )
        })?;
        let test_name: Ident =
            format_ident!("plimsoll_example_{}_row_{}", safe_fn_slug, row_idx + 1);
        out.push(quote! {
            #[test]
            fn #test_name() {
                assert_eq!(#callee(#(#args),*), #expected_expr);
            }
        });
    }
    Ok(out)
}

fn resolve_cell(cell: &str, constants: &BTreeMap<String, String>) -> String {
    let trimmed = cell.trim().trim_matches('`').trim();
    if let Some(val) = constants.get(trimmed) {
        return val.clone();
    }
    if trimmed == "unit" {
        return "()".to_string();
    }
    trimmed.to_string()
}

fn extract_constants_and_tables(content: &str) -> (BTreeMap<String, String>, Vec<ParsedTable>) {
    let mut constants = BTreeMap::new();
    let mut tables = Vec::new();
    let mut section = String::new();
    let mut cur_fn: Option<String> = None;
    let mut in_fence = false;
    let mut cur_headers: Option<Vec<String>> = None;
    let mut expect_sep = false;
    let mut cur_rows: Vec<Vec<String>> = Vec::new();

    for raw in content.lines() {
        let line = raw.trim();
        if line.starts_with("```") || line.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(h2) = line.strip_prefix("## ") {
            flush_table(
                &mut tables,
                cur_fn.as_deref(),
                &mut cur_headers,
                &mut cur_rows,
            );
            expect_sep = false;
            cur_fn = None;
            section = h2.trim().to_ascii_lowercase();
            continue;
        }
        if section == "constants"
            && let Some(rest) = line.strip_prefix("- ")
        {
            let inner = rest.trim().trim_matches('`').trim();
            if let Some((k, v)) = inner.split_once('=') {
                constants.insert(k.trim().to_string(), v.trim().to_string());
            }
            continue;
        }
        if section == "behavior"
            && let Some(h3) = line.strip_prefix("### ")
        {
            flush_table(
                &mut tables,
                cur_fn.as_deref(),
                &mut cur_headers,
                &mut cur_rows,
            );
            expect_sep = false;
            cur_fn = extract_fn_name(h3.trim());
            continue;
        }
        if section == "behavior" && cur_fn.is_some() && line.starts_with('|') {
            let cells = split_pipe_row(line);
            if cur_headers.is_none() {
                cur_headers = Some(cells);
                expect_sep = true;
            } else if expect_sep {
                expect_sep = false;
            } else {
                cur_rows.push(cells);
            }
            continue;
        }
        if line.is_empty() {
            flush_table(
                &mut tables,
                cur_fn.as_deref(),
                &mut cur_headers,
                &mut cur_rows,
            );
            expect_sep = false;
        }
    }
    flush_table(
        &mut tables,
        cur_fn.as_deref(),
        &mut cur_headers,
        &mut cur_rows,
    );
    (constants, tables)
}

fn flush_table(
    tables: &mut Vec<ParsedTable>,
    cur_fn: Option<&str>,
    cur_headers: &mut Option<Vec<String>>,
    cur_rows: &mut Vec<Vec<String>>,
) {
    if let (Some(fn_name), Some(headers)) = (cur_fn, cur_headers.take())
        && !cur_rows.is_empty()
    {
        tables.push(ParsedTable {
            fn_name: fn_name.to_string(),
            headers,
            rows: std::mem::take(cur_rows),
        });
    }
    cur_rows.clear();
}

fn extract_fn_name(sig: &str) -> Option<String> {
    let inner = sig.trim().strip_prefix('`')?.strip_suffix('`')?;
    let open = inner.find('(')?;
    let name = inner[..open].trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn split_pipe_row(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    inner.split('|').map(|c| c.trim().to_string()).collect()
}
