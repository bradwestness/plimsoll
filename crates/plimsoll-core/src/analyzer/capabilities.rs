//! Static Rust capability confinement analyzer (`verifiedmark-rust/0.2` §4).
//!
//! Walks the full `syn::File` AST—including `*.g.rs` implementations—ignoring `#[allow(...)]`
//! attributes so agent-owned code can never bypass `## Permissions` rules.

use std::collections::BTreeSet;

use syn::visit::{self, Visit};
use syn::{
    Block, Expr, ExprPath, ExprUnsafe, Item, ItemFn, ItemForeignMod, ItemImpl, ItemMod, ItemStatic,
    ItemTrait, Macro, Path, QSelf, StaticMutability, Stmt, TypePath, UseTree,
};

use super::scopes::{
    collect_block_shadowed_names, collect_unconditional_item_types, is_cfg_test, use_tree_has_glob,
};
use crate::spec::{Diagnostic, SpecDocument};

/// Checks a parsed Rust source file against the specification's `## Permissions`.
pub fn check_capabilities(
    file: &syn::File,
    spec: &SpecDocument,
    spec_path: &str,
) -> Vec<Diagnostic> {
    let module_types = collect_unconditional_item_types(&file.items);
    let lexical_types = module_types.clone();
    let mut visitor = CapabilityVisitor {
        spec,
        spec_path,
        module_types,
        lexical_types,
        in_qself_path: false,
        diagnostics: Vec::new(),
    };
    visitor.visit_file(file);
    visitor.diagnostics
}

struct CapabilityVisitor<'a> {
    spec: &'a SpecDocument,
    spec_path: &'a str,
    module_types: BTreeSet<String>,
    lexical_types: BTreeSet<String>,
    in_qself_path: bool,
    diagnostics: Vec<Diagnostic>,
}

impl CapabilityVisitor<'_> {
    fn visit_qself_and_path(&mut self, qself: Option<&QSelf>, path: &Path) {
        if let Some(q) = qself {
            let prev = std::mem::replace(&mut self.in_qself_path, false);
            visit::visit_qself(self, q);
            self.in_qself_path = prev;
        }
        let prev = std::mem::replace(&mut self.in_qself_path, qself.is_some());
        self.visit_path(path);
        self.in_qself_path = prev;
    }

    fn is_exempt_local_segment(
        &self,
        segments: &[String],
        idx: usize,
        leading_colon: bool,
        is_use: bool,
    ) -> bool {
        if leading_colon || self.in_qself_path {
            return false;
        }
        if !is_use && idx == 0 {
            return self.lexical_types.contains(&segments[0]);
        }
        if idx == 1 && segments.first().is_some_and(|s| s == "self") {
            return self.module_types.contains(&segments[1]);
        }
        false
    }

    fn require_cap(&mut self, cap: &str, detail: &str) {
        if !self.spec.permissions.allows(cap) {
            self.diagnostics.push(
                Diagnostic::error(
                    "capabilities",
                    format!("forbidden capability '{cap}' under '## Permissions': {detail}"),
                )
                .with_spec(self.spec_path),
            );
        }
    }

    fn require_non_pure(&mut self, detail: &str) {
        if self.spec.permissions.is_pure() {
            self.diagnostics.push(
                Diagnostic::error(
                    "capabilities",
                    format!("forbidden impure construct under '- Only: pure': {detail}"),
                )
                .with_spec(self.spec_path),
            );
        }
    }

    fn check_path_segments(&mut self, segments: &[String], leading_colon: bool, is_use: bool) {
        if segments.is_empty() {
            return;
        }
        let joined = segments.join("::");
        if segments[0] == "alloc" {
            self.require_cap("alloc", &format!("heap allocation API via `{joined}`"));
        }
        // Handle `std::...` or `::std::...`
        let rest = if segments[0] == "std" {
            &segments[1..]
        } else {
            segments
        };
        if let Some(first) = rest.first() {
            match first.as_str() {
                "vec" | "boxed" | "string" if segments[0] == "std" => {
                    self.require_cap("alloc", &format!("heap allocation API via `{joined}`"));
                }
                "fs" => {
                    self.require_cap("fs", &format!("ambient filesystem access via `{joined}`"));
                }
                "net" => self.require_cap("net", &format!("ambient network access via `{joined}`")),
                "io" => self.require_cap("io", &format!("ambient I/O access via `{joined}`")),
                "env" => {
                    self.require_cap("env", &format!("ambient environment access via `{joined}`"));
                }
                "process" => {
                    self.require_cap("process", &format!("ambient process access via `{joined}`"));
                }
                "time" => {
                    self.require_cap("clock", &format!("ambient clock access via `{joined}`"));
                }
                "thread" => {
                    self.require_cap("threads", &format!("ambient thread access via `{joined}`"));
                }
                _ => {}
            }
        }
        for (idx, seg) in segments.iter().enumerate() {
            if self.is_exempt_local_segment(segments, idx, leading_colon, is_use) {
                continue;
            }
            match seg.as_str() {
                "Vec" | "String" | "Box" => {
                    self.require_cap(
                        "alloc",
                        &format!("heap-allocating type `{joined}` requires `alloc` capability"),
                    );
                }
                "HashMap" | "HashSet" | "RandomState" => {
                    self.require_cap(
                        "rng",
                        &format!(
                            "`{joined}` uses ambient OS RandomState; use BTreeMap/BTreeSet in pure modules or allow `rng`"
                        ),
                    );
                }
                "SystemTime" | "Instant" => {
                    self.require_cap("clock", &format!("ambient host API `{joined}`"));
                }
                "Command" => {
                    self.require_cap("process", &format!("ambient host API `{joined}`"));
                }
                "TcpStream" | "TcpListener" | "UdpSocket" => {
                    self.require_cap("net", &format!("ambient host API `{joined}`"));
                }
                _ => {}
            }
        }
    }

    fn walk_use_tree(&mut self, prefix: &mut Vec<String>, tree: &UseTree, leading_colon: bool) {
        match tree {
            UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.walk_use_tree(prefix, &p.tree, leading_colon);
                prefix.pop();
            }
            UseTree::Name(n) => {
                prefix.push(n.ident.to_string());
                self.check_path_segments(prefix, leading_colon, true);
                prefix.pop();
            }
            UseTree::Rename(r) => {
                prefix.push(r.ident.to_string());
                self.check_path_segments(prefix, leading_colon, true);
                prefix.pop();
            }
            UseTree::Glob(_) => {
                self.check_path_segments(prefix, leading_colon, true);
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.walk_use_tree(prefix, item, leading_colon);
                }
            }
        }
    }
}

fn type_mentions_interior_mutability(ty: &syn::Type) -> Option<&'static str> {
    let text = quote_type_compact(ty);
    [
        "AtomicBool",
        "AtomicI8",
        "AtomicI16",
        "AtomicI32",
        "AtomicI64",
        "AtomicIsize",
        "AtomicU8",
        "AtomicU16",
        "AtomicU32",
        "AtomicU64",
        "AtomicUsize",
        "AtomicPtr",
        "Mutex",
        "RwLock",
        "OnceLock",
        "LazyLock",
        "RefCell",
        "Cell",
        "UnsafeCell",
    ]
    .into_iter()
    .find(|&forbidden| text.contains(forbidden))
}

fn quote_type_compact(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(tp) => tp
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::"),
        syn::Type::Reference(r) => quote_type_compact(&r.elem),
        syn::Type::Group(g) => quote_type_compact(&g.elem),
        syn::Type::Paren(p) => quote_type_compact(&p.elem),
        _ => String::new(),
    }
}

impl<'ast> Visit<'ast> for CapabilityVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        if let Some((_, items)) = &node.content {
            let inner_types = collect_unconditional_item_types(items);
            let prev_module = std::mem::replace(&mut self.module_types, inner_types.clone());
            let prev_lexical = std::mem::replace(&mut self.lexical_types, inner_types);
            visit::visit_item_mod(self, node);
            self.module_types = prev_module;
            self.lexical_types = prev_lexical;
        } else {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_block(&mut self, node: &'ast Block) {
        let has_glob_use = node.stmts.iter().any(|stmt| {
            matches!(
                stmt,
                Stmt::Item(Item::Use(u)) if !is_cfg_test(&u.attrs) && use_tree_has_glob(&u.tree)
            )
        });
        let shadowed = collect_block_shadowed_names(&node.stmts);
        let own_types =
            collect_unconditional_item_types(node.stmts.iter().filter_map(|stmt| match stmt {
                Stmt::Item(item) => Some(item),
                _ => None,
            }));

        if !has_glob_use && shadowed.is_empty() && own_types.is_empty() {
            visit::visit_block(self, node);
            return;
        }

        let prev_lexical = self.lexical_types.clone();
        if has_glob_use {
            self.lexical_types = own_types;
        } else {
            for name in &shadowed {
                self.lexical_types.remove(name);
            }
            self.lexical_types.extend(own_types);
        }
        visit::visit_block(self, node);
        self.lexical_types = prev_lexical;
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        if matches!(node.sig.safety, syn::Safety::Unsafe(_)) {
            self.require_cap("unsafe", &format!("unsafe fn `{}`", node.sig.ident));
        }
        if node.sig.abi.is_some() {
            self.require_cap("unsafe", &format!("extern ABI fn `{}`", node.sig.ident));
        }
        if node.sig.asyncness.is_some() {
            self.require_cap("async", &format!("async fn `{}`", node.sig.ident));
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        if node.unsafety.is_some() {
            self.require_cap("unsafe", "unsafe impl block");
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        if node.unsafety.is_some() {
            self.require_cap("unsafe", &format!("unsafe trait `{}`", node.ident));
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        self.require_cap("unsafe", "extern FFI block");
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        if matches!(node.mutability, StaticMutability::Mut(_)) {
            self.require_cap("unsafe", &format!("`static mut {}`", node.ident));
        }
        if let Some(kind) = type_mentions_interior_mutability(&node.ty) {
            self.require_non_pure(&format!(
                "global interior-mutable static `{}` of type `{kind}`",
                node.ident
            ));
        }
        visit::visit_item_static(self, node);
    }

    fn visit_item(&mut self, node: &'ast Item) {
        if let Item::Use(u) = node {
            if is_cfg_test(&u.attrs) {
                return;
            }
            let mut prefix = Vec::new();
            self.walk_use_tree(&mut prefix, &u.tree, u.leading_colon.is_some());
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        self.require_cap("unsafe", "`unsafe { ... }` block");
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if let Expr::Async(_) = node {
            self.require_cap("async", "`async { ... }` block");
        }
        visit::visit_expr(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        self.visit_qself_and_path(node.qself.as_ref(), &node.path);
    }

    fn visit_type_path(&mut self, node: &'ast TypePath) {
        self.visit_qself_and_path(node.qself.as_ref(), &node.path);
    }

    fn visit_path(&mut self, node: &'ast Path) {
        let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
        self.check_path_segments(&segs, node.leading_colon.is_some(), false);
        let prev = std::mem::replace(&mut self.in_qself_path, false);
        visit::visit_path(self, node);
        self.in_qself_path = prev;
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        let name = node
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        match name.as_str() {
            "vec" | "format" => {
                self.require_cap("alloc", &format!("heap-allocating macro `{name}!`"));
            }
            "print" | "println" | "eprint" | "eprintln" | "dbg" => {
                self.require_cap("io", &format!("console macro `{name}!`"));
            }
            "thread_local" => {
                self.require_non_pure("`thread_local!` ambient mutable state");
            }
            _ => {}
        }
        visit::visit_macro(self, node);
    }
}
