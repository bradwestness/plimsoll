//! Static Rust capability confinement analyzer (`verifiedmark-rust/0.1` §4).
//!
//! Walks the full `syn::File` AST—including `*.g.rs` implementations—ignoring `#[allow(...)]`
//! attributes so agent-owned code can never bypass `## Permissions` rules.

use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprUnsafe, Item, ItemFn, ItemForeignMod, ItemImpl, ItemMod, ItemStatic,
    ItemTrait, Macro, Path, StaticMutability, UseTree,
};

use crate::spec::{Diagnostic, SpecDocument};

/// Checks a parsed Rust source file against the specification's `## Permissions`.
pub fn check_capabilities(
    file: &syn::File,
    spec: &SpecDocument,
    spec_path: &str,
) -> Vec<Diagnostic> {
    let mut visitor = CapabilityVisitor {
        spec,
        spec_path,
        diagnostics: Vec::new(),
    };
    visitor.visit_file(file);
    visitor.diagnostics
}

struct CapabilityVisitor<'a> {
    spec: &'a SpecDocument,
    spec_path: &'a str,
    diagnostics: Vec<Diagnostic>,
}

impl CapabilityVisitor<'_> {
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

    fn check_path_segments(&mut self, segments: &[String]) {
        if segments.is_empty() {
            return;
        }
        let joined = segments.join("::");
        // Handle `std::...` or `::std::...`
        let rest = if segments[0] == "std" {
            &segments[1..]
        } else {
            segments
        };
        if let Some(first) = rest.first() {
            match first.as_str() {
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
        if segments
            .iter()
            .any(|s| s == "HashMap" || s == "HashSet" || s == "RandomState")
        {
            self.require_cap(
                "rng",
                &format!(
                    "`{joined}` uses ambient OS RandomState; use BTreeMap/BTreeSet in pure modules or allow `rng`"
                ),
            );
        }
        if segments.iter().any(|s| {
            matches!(
                s.as_str(),
                "SystemTime" | "Instant" | "Command" | "TcpStream" | "TcpListener" | "UdpSocket"
            )
        }) {
            let cap = match segments.last().map(String::as_str) {
                Some("SystemTime" | "Instant") => "clock",
                Some("Command") => "process",
                _ => "net",
            };
            self.require_cap(cap, &format!("ambient host API `{joined}`"));
        }
    }

    fn walk_use_tree(&mut self, prefix: &mut Vec<String>, tree: &UseTree) {
        match tree {
            UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.walk_use_tree(prefix, &p.tree);
                prefix.pop();
            }
            UseTree::Name(n) => {
                prefix.push(n.ident.to_string());
                self.check_path_segments(prefix);
                prefix.pop();
            }
            UseTree::Rename(r) => {
                prefix.push(r.ident.to_string());
                self.check_path_segments(prefix);
                prefix.pop();
            }
            UseTree::Glob(_) => {
                self.check_path_segments(prefix);
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.walk_use_tree(prefix, item);
                }
            }
        }
    }
}

fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if let syn::Meta::List(ml) = &attr.meta
            && ml.path.is_ident("cfg")
        {
            return ml.tokens.to_string().trim() == "test";
        }
        false
    })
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
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        if node.sig.unsafety.is_some() {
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
            self.walk_use_tree(&mut prefix, &u.tree);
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

    fn visit_path(&mut self, node: &'ast Path) {
        let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
        self.check_path_segments(&segs);
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        let name = node
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        match name.as_str() {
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
