//! Lexical type-scope and `#[cfg]` helpers for the capability analyzer.

use std::collections::BTreeSet;

use syn::{Attribute, Item, Stmt, UseTree};

/// Returns `true` if `attrs` contains a literal `#[cfg(test)]` attribute.
pub(crate) fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if let syn::Meta::List(ml) = &attr.meta
            && ml.path.is_ident("cfg")
        {
            return ml.tokens.to_string().trim() == "test";
        }
        false
    })
}

/// Returns `true` if `attrs` may conditionally exclude an item via `cfg` / `cfg_attr(..., cfg(...))`.
pub(crate) fn has_conditional_cfg(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let Some(last) = attr.path().segments.last() else {
            return false;
        };
        last.ident == "cfg"
            || (last.ident == "cfg_attr"
                && matches!(&attr.meta, syn::Meta::List(ml) if ml.tokens.to_string().contains("cfg")))
    })
}

/// Collects unconditional `struct`, `enum`, and `trait` names declared directly in a scope.
pub(crate) fn collect_unconditional_item_types<'a>(
    items: impl IntoIterator<Item = &'a Item>,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for item in items {
        match item {
            Item::Struct(s) if !has_conditional_cfg(&s.attrs) => {
                names.insert(s.ident.to_string());
            }
            Item::Enum(e) if !has_conditional_cfg(&e.attrs) => {
                names.insert(e.ident.to_string());
            }
            Item::Trait(t) if !has_conditional_cfg(&t.attrs) => {
                names.insert(t.ident.to_string());
            }
            _ => {}
        }
    }
    names
}

/// Returns `true` if a `use` tree contains any wildcard (`*`) import.
pub(crate) fn use_tree_has_glob(tree: &UseTree) -> bool {
    match tree {
        UseTree::Glob(_) => true,
        UseTree::Path(p) => use_tree_has_glob(&p.tree),
        UseTree::Group(g) => g.items.iter().any(use_tree_has_glob),
        UseTree::Name(_) | UseTree::Rename(_) => false,
    }
}

fn collect_use_bound_names(tree: &UseTree, out: &mut BTreeSet<String>) {
    match tree {
        UseTree::Path(p) => collect_use_bound_names(&p.tree, out),
        UseTree::Name(n) => {
            out.insert(n.ident.to_string());
        }
        UseTree::Rename(r) => {
            out.insert(r.rename.to_string());
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_bound_names(item, out);
            }
        }
        UseTree::Glob(_) => {}
    }
}

/// Collects type-namespace names introduced inside a block that shadow outer local types.
pub(crate) fn collect_block_shadowed_names(stmts: &[Stmt]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for stmt in stmts {
        let Stmt::Item(item) = stmt else {
            continue;
        };
        match item {
            Item::Use(u) if !is_cfg_test(&u.attrs) => {
                collect_use_bound_names(&u.tree, &mut names);
            }
            Item::Type(t) => {
                names.insert(t.ident.to_string());
            }
            Item::Mod(m) => {
                names.insert(m.ident.to_string());
            }
            Item::Struct(s) if has_conditional_cfg(&s.attrs) => {
                names.insert(s.ident.to_string());
            }
            Item::Enum(e) if has_conditional_cfg(&e.attrs) => {
                names.insert(e.ident.to_string());
            }
            Item::Trait(t) if has_conditional_cfg(&t.attrs) => {
                names.insert(t.ident.to_string());
            }
            _ => {}
        }
    }
    names
}
