//! Convert example rows to single-invocation scenarios for the shared runner.

use std::collections::{BTreeMap, BTreeSet};
use std::{fs, path::Path as FsPath};

use quote::ToTokens;
use syn::{Expr, ExprPath, Lit, Path, PathArguments, UnOp};

use crate::analyzer::{ParsedModule, exports::normalize_type};
use crate::runner::literals::{
    emit_byte_literal, parse_exact_utf8_literal, translate_core_expr_to_rust,
};
use crate::runner::scenario_ast::{
    GivenStep, ParsedScenario, ParsedScenarioStep, WhenStep, parse_then,
};
use crate::runner::scenario_call::parse_when;
use crate::spec::syntax::is_safe_at_file_path;
use crate::spec::{SpecExampleTable, SpecFunction};

pub(super) struct ParsedExample {
    pub(super) invocation: ParsedScenario,
    pub(super) inputs: BTreeMap<String, String>,
}

pub(super) fn parse_examples(
    function: &SpecFunction,
    module: &ParsedModule,
    constants: &BTreeMap<&str, &str>,
    host_traits: &BTreeSet<String>,
    directory: &FsPath,
) -> Result<Vec<ParsedExample>, String> {
    let mut rows = if let Some(table) = &function.examples {
        parse_table(function, table, module, constants, host_traits, directory)?
    } else {
        Vec::new()
    };
    rows.extend(parse_cases(
        function,
        module,
        constants,
        host_traits,
        directory,
    )?);
    Ok(rows)
}

fn parse_table(
    function: &SpecFunction,
    table: &SpecExampleTable,
    module: &ParsedModule,
    constants: &BTreeMap<&str, &str>,
    host_traits: &BTreeSet<String>,
    directory: &FsPath,
) -> Result<Vec<ParsedExample>, String> {
    let params: BTreeSet<_> = function
        .parameters
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    let header_set: BTreeSet<_> = table.headers.iter().map(String::as_str).collect();
    let requires_return = !matches!(function.return_type.as_str(), "()" | "unit");
    if table.headers.len() != header_set.len()
        || (requires_return && !header_set.contains("returns"))
        || header_set.iter().any(|key| {
            !params.contains(key)
                && !matches!(*key, "returns" | "seed" | "stdin" | "stdout" | "stderr")
        })
    {
        return Err(
            "expected unique argument, returns, seed, stdin, stdout, or stderr columns".to_string(),
        );
    }
    table
        .rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            parse_row(
                function,
                table,
                row,
                index,
                module,
                constants,
                host_traits,
                directory,
            )
            .map_err(|error| format!("example row {}: {error}", index + 1))
        })
        .collect()
}

fn parse_cases(
    function: &SpecFunction,
    module: &ParsedModule,
    constants: &BTreeMap<&str, &str>,
    host_traits: &BTreeSet<String>,
    directory: &FsPath,
) -> Result<Vec<ParsedExample>, String> {
    let mut parsed = Vec::new();
    for (index, case) in function.cases.iter().enumerate() {
        let label = format!("case #{}: {}", index + 1, case.label);
        let table = SpecExampleTable {
            headers: case.bindings.keys().cloned().collect(),
            rows: vec![
                case.bindings
                    .iter()
                    .map(|(key, value)| {
                        if case.fenced_bindings.contains(key) {
                            format!("{value:?}")
                        } else {
                            value.clone()
                        }
                    })
                    .collect(),
            ],
        };
        let rows = parse_table(function, &table, module, constants, host_traits, directory)
            .map_err(|error| format!("{label}: {error}"))?;
        for mut row in rows {
            row.invocation.label.clone_from(&label);
            parsed.push(row);
        }
    }
    Ok(parsed)
}

#[allow(clippy::too_many_arguments)]
fn parse_row(
    function: &SpecFunction,
    table: &SpecExampleTable,
    row: &[String],
    index: usize,
    module: &ParsedModule,
    constants: &BTreeMap<&str, &str>,
    host_traits: &BTreeSet<String>,
    directory: &FsPath,
) -> Result<ParsedExample, String> {
    let cells: BTreeMap<_, _> = table.headers.iter().map(String::as_str).zip(row).collect();
    let mut inputs = BTreeMap::new();
    let mut arguments = Vec::new();
    for param in &function.parameters {
        if let Some(value) = cells.get(param.name.as_str()) {
            let cell = value.trim();
            let literal = resolve_cell(cell, constants, module, directory, &param.ty)?;
            inputs.insert(param.name.clone(), literal.clone());
            arguments.push(literal);
        }
    }
    let call = format!("{}({})", function.name, arguments.join(", "));
    let when = parse_when(&call, module, host_traits)?;
    let WhenStep::Call { return_type, .. } = &when else {
        return Err("an example must invoke an exported function".to_string());
    };
    // Host adapters can supply the first parameter when the table omits it.
    if function
        .parameters
        .iter()
        .skip(1)
        .any(|p| !inputs.contains_key(&p.name))
    {
        return Err("missing required argument column".to_string());
    }
    let mut steps = vec![ParsedScenarioStep::When(when.clone())];
    if let Some(seed) = cells.get("seed")
        && !inputs.contains_key("seed")
    {
        let seed = seed.trim().parse().map_err(|_| "invalid example seed")?;
        steps.insert(0, ParsedScenarioStep::Given(GivenStep::Seed { seed }));
    }
    if let Some(stdin) = cells.get("stdin")
        && !inputs.contains_key("stdin")
    {
        let expected_stdin = resolve_cell(stdin, constants, module, directory, "bytes")?;
        let bytes = crate::runner::literals::parse_exact_bytes_literal(&expected_stdin)?;
        steps.insert(
            0,
            ParsedScenarioStep::Given(GivenStep::Stdin { input: bytes }),
        );
    }
    let expected = cells.get("returns").map_or(Ok("()".to_string()), |val| {
        resolve_cell(val, constants, module, directory, return_type)
    })?;
    steps.push(ParsedScenarioStep::Then(parse_then(
        &format!("returns == {expected}"),
        Some(return_type),
    )?));
    if let Some(stdout) = cells.get("stdout")
        && !inputs.contains_key("stdout")
    {
        let expected_stdout = resolve_cell(stdout, constants, module, directory, "bytes")?;
        steps.push(ParsedScenarioStep::Then(parse_then(
            &format!("stdout == {expected_stdout}"),
            Some(return_type),
        )?));
    }
    if let Some(stderr) = cells.get("stderr")
        && !inputs.contains_key("stderr")
    {
        let expected_stderr = resolve_cell(stderr, constants, module, directory, "bytes")?;
        steps.push(ParsedScenarioStep::Then(parse_then(
            &format!("stderr == {expected_stderr}"),
            Some(return_type),
        )?));
    }
    Ok(ParsedExample {
        invocation: ParsedScenario {
            label: format!("example row {}", index + 1),
            owner_fn: function.name.clone(),
            line: function.line,
            steps,
        },
        inputs,
    })
}

fn resolve_cell(
    raw: &str,
    constants: &BTreeMap<&str, &str>,
    module: &ParsedModule,
    directory: &FsPath,
    ty: &str,
) -> Result<String, String> {
    let raw = raw.trim();
    let raw = raw
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .unwrap_or(raw);
    let raw = constants.get(raw).copied().unwrap_or(raw);
    if let Some(reference) = raw.strip_prefix("@file(") {
        return fixture_literal(reference, directory, ty);
    }
    let normalized = raw.replace(',', "");
    let cell = if raw.contains(',') && normalized.parse::<i128>().is_ok() {
        normalized
    } else if raw == "unit" {
        "()".to_string()
    } else {
        raw.to_string()
    };
    if crate::runner::literals::parse_quoted_literal(&cell)
        .is_ok_and(|(_, _, rest)| rest.is_empty())
    {
        return Ok(cell);
    }
    let rust = translate_core_expr_to_rust(&cell)?;
    let mut expr = syn::parse_str(&rust)
        .map_err(|error| format!("invalid example value '{cell}': {error}"))?;
    if canonical_data(&mut expr, module) {
        Ok(expr.into_token_stream().to_string())
    } else {
        Err(format!(
            "expected a literal or data constructor in '{cell}'"
        ))
    }
}

fn fixture_literal(reference: &str, directory: &FsPath, ty: &str) -> Result<String, String> {
    let path = parse_exact_utf8_literal(
        reference
            .strip_suffix(')')
            .ok_or("unclosed @file fixture")?,
    )?;
    if !is_safe_at_file_path(&path) {
        return Err(format!("unsafe @file fixture path '{path}'"));
    }
    let root = fs::canonicalize(directory)
        .map_err(|error| format!("cannot resolve spec directory: {error}"))?;
    let file = fs::canonicalize(root.join(&path))
        .map_err(|error| format!("cannot resolve fixture '{path}': {error}"))?;
    if !file.starts_with(&root) || !file.is_file() {
        return Err(format!(
            "fixture '{path}' must be a regular file inside the spec directory"
        ));
    }
    let bytes =
        fs::read(&file).map_err(|error| format!("cannot read fixture '{path}': {error}"))?;
    if matches!(normalize_type(ty).as_str(), "&str" | "String") {
        let text = String::from_utf8(bytes)
            .map_err(|_| format!("text fixture '{path}' is not valid UTF-8"))?;
        return Ok(format!("{text:?}"));
    }
    // The existing call and assertion parsers coerce byte literals to their native types.
    Ok(emit_byte_literal(&bytes))
}

fn canonical_data(expr: &mut Expr, module: &ParsedModule) -> bool {
    match expr {
        Expr::Lit(literal) => {
            literal.attrs.is_empty()
                && matches!(
                    literal.lit,
                    Lit::Bool(_) | Lit::Int(_) | Lit::Float(_) | Lit::Str(_) | Lit::ByteStr(_)
                )
        }
        Expr::Unary(value) => {
            value.attrs.is_empty()
                && matches!(value.op, UnOp::Neg(_))
                && canonical_data(&mut value.expr, module)
        }
        Expr::Reference(value) => {
            value.attrs.is_empty()
                && value.mutability.is_none()
                && canonical_data(&mut value.expr, module)
        }
        Expr::Array(array) => {
            array.attrs.is_empty() && array.elems.iter_mut().all(|v| canonical_data(v, module))
        }
        Expr::Tuple(tuple) => tuple.attrs.is_empty() && tuple.elems.is_empty(),
        Expr::Paren(value) => value.attrs.is_empty() && canonical_data(&mut value.expr, module),
        Expr::Path(path) => data_path(path, module, false),
        Expr::Call(call) => {
            let Expr::Path(path) = call.func.as_mut() else {
                return false;
            };
            call.attrs.is_empty()
                && data_path(path, module, true)
                && call.args.iter_mut().all(|v| canonical_data(v, module))
        }
        Expr::Struct(record) => {
            record.attrs.is_empty()
                && record.qself.is_none()
                && record.rest.is_none()
                && (is_variant(&record.path, module)
                    || record
                        .path
                        .get_ident()
                        .is_some_and(|name| module.structs.contains_key(&name.to_string())))
                && record
                    .fields
                    .iter_mut()
                    .all(|f| f.attrs.is_empty() && canonical_data(&mut f.expr, module))
        }
        _ => false,
    }
}

fn data_path(path: &mut ExprPath, module: &ParsedModule, constructor: bool) -> bool {
    if path.qself.is_some() || !path.attrs.is_empty() {
        return false;
    }
    if let Some(ident) = path.path.get_ident() {
        path.path = match (ident.to_string().as_str(), constructor) {
            ("None", false) => syn::parse_quote!(::core::option::Option::None),
            ("Some", true) => syn::parse_quote!(::core::option::Option::Some),
            ("Ok", true) => syn::parse_quote!(::core::result::Result::Ok),
            ("Err", true) => syn::parse_quote!(::core::result::Result::Err),
            _ => return false,
        };
        return true;
    }
    is_variant(&path.path, module)
}

fn is_variant(path: &Path, module: &ParsedModule) -> bool {
    if path.leading_colon.is_some()
        || path
            .segments
            .iter()
            .any(|s| !matches!(s.arguments, PathArguments::None))
    {
        return false;
    }
    let mut names: Vec<_> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let Some(variant) = names.pop() else {
        return false;
    };
    module
        .enums
        .get(&names.join("::"))
        .is_some_and(|variants| variants.contains(&variant))
}
