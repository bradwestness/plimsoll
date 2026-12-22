//! SMT-LIB2 lowering for Core `v0.5` `permutation(a, b)` (`SPEC.md` §6.3).

use std::collections::BTreeMap;

use crate::smt::contract_lower::ContractScope;
use crate::smt::expr::ContractExpr;
use crate::smt::seq::{MAX_STATIC_FORALL_SPAN, seq_elem_smt_sort};
use crate::smt::types::{RustType, is_bv_mode};
use crate::smt::value::{SmtVal, same_rust_type};

/// Lowers `permutation(a, b)` for matching byte slices (`&[u8]` / `Vec<u8>`) or scalar sequences
/// (`[T; N]` / `&[T]` / `Vec<T>`).
pub(crate) fn lower_permutation(
    scope: &mut ContractScope<'_, '_>,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    if args.len() != 2 {
        return Err(format!(
            "`permutation` requires exactly 2 arguments `permutation(a, b)`, got {}",
            args.len()
        ));
    }
    if is_bv_mode(scope.ctx.overflow) {
        return Err(
            "`permutation(...)` is not supported in bit-vector overflow mode (fail-closed)"
                .to_string(),
        );
    }
    let a = scope.lower(&args[0], env, None)?;
    let b = scope.lower(&args[1], env, None)?;
    let (a_ty, a_smt) = a.as_scalar()?;
    let (b_ty, b_smt) = b.as_scalar()?;
    let (a_smt, b_smt) = (a_smt.to_string(), b_smt.to_string());

    match (a_ty, b_ty) {
        (RustType::Bytes, RustType::Bytes) => Ok(lower_symbolic_permutation(
            scope,
            &a_smt,
            &b_smt,
            "(_ BitVec 8)",
            "bv8",
        )),
        (
            RustType::Seq {
                elem: elem_a,
                fixed_len: len_a,
            },
            RustType::Seq {
                elem: elem_b,
                fixed_len: len_b,
            },
        ) => {
            if !same_rust_type(elem_a, elem_b) {
                return Err(format!(
                    "`permutation(a, b)` requires matching sequence element types, got {elem_a:?} and {elem_b:?}"
                ));
            }
            if let (Some(na), Some(nb)) = (len_a, len_b) {
                if na != nb {
                    return Ok(SmtVal::Scalar {
                        ty: RustType::Bool,
                        expr: "false".to_string(),
                    });
                }
                if *na == 0 {
                    return Ok(SmtVal::Scalar {
                        ty: RustType::Bool,
                        expr: "true".to_string(),
                    });
                }
                if i128::try_from(*na).is_ok_and(|n| n <= MAX_STATIC_FORALL_SPAN) {
                    return Ok(expand_static_permutation(&a_smt, &b_smt, *na));
                }
            }
            let elem_sort = seq_elem_smt_sort(elem_a, scope.ctx.overflow);
            let tag = if elem_sort == "Bool" { "bool" } else { "int" };
            Ok(lower_symbolic_permutation(
                scope, &a_smt, &b_smt, &elem_sort, tag,
            ))
        }
        _ => Err(
            "`permutation(a, b)` requires two matching byte slices or scalar sequences".to_string(),
        ),
    }
}

fn expand_static_permutation(a_smt: &str, b_smt: &str, len: usize) -> SmtVal {
    let mut checks = Vec::with_capacity(len);
    for k in 0..len {
        let vk = format!("(seq.nth {a_smt} {k})");
        let count_a = static_mult_sum(a_smt, len, &vk);
        let count_b = static_mult_sum(b_smt, len, &vk);
        checks.push(format!("(= {count_a} {count_b})"));
    }
    let expr = if checks.len() == 1 {
        checks.remove(0)
    } else {
        format!("(and {})", checks.join(" "))
    };
    SmtVal::Scalar {
        ty: RustType::Bool,
        expr,
    }
}

fn static_mult_sum(seq_smt: &str, len: usize, val_smt: &str) -> String {
    let terms: Vec<String> = (0..len)
        .map(|i| format!("(ite (= (seq.nth {seq_smt} {i}) {val_smt}) 1 0)"))
        .collect();
    if terms.len() == 1 {
        terms[0].clone()
    } else {
        format!("(+ {})", terms.join(" "))
    }
}

fn lower_symbolic_permutation(
    scope: &ContractScope<'_, '_>,
    a_smt: &str,
    b_smt: &str,
    elem_sort: &str,
    tag: &str,
) -> SmtVal {
    let fn_name = format!("__plimsoll_seq_count_{tag}");
    let decl = format!(
        "(define-fun-rec {fn_name} ((__s (Seq {elem_sort})) (__n Int) (__v {elem_sort})) Int \
         (ite (<= __n 0) 0 (+ ({fn_name} __s (- __n 1) __v) \
         (ite (= (seq.nth __s (- __n 1)) __v) 1 0))))"
    );
    let qid = {
        let mut aux = scope.ctx.contract_aux.borrow_mut();
        aux.push_unique_decl(&fn_name, decl);
        aux.next_id()
    };
    let v = format!("__perm_v_{qid}");
    let expr = format!(
        "(and (= (seq.len {a_smt}) (seq.len {b_smt})) \
         (forall (({v} {elem_sort})) \
         (= ({fn_name} {a_smt} (seq.len {a_smt}) {v}) ({fn_name} {b_smt} (seq.len {b_smt}) {v}))))"
    );
    SmtVal::Scalar {
        ty: RustType::Bool,
        expr,
    }
}
