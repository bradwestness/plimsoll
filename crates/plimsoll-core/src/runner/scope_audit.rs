//! Configuration and capability checks for executable specs using crate context.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use syn::visit::Visit;
use syn::{ItemMod, Meta};

use super::crate_context::read_source;
use super::macro_inputs::MacroInputs;
use crate::analyzer::check_capabilities;
use crate::spec::SpecDocument;

pub(super) fn is_stable_crate_attribute(meta: &Meta) -> bool {
    !meta.path().is_ident("cfg") && !meta.path().is_ident("cfg_attr")
}

#[derive(Default)]
struct ContextSyntax {
    uses_crate: bool,
    conditional: bool,
}

impl<'ast> Visit<'ast> for ContextSyntax {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        self.conditional |= !is_stable_crate_attribute(&attr.meta)
            && !matches!(&attr.meta, Meta::List(list) if list.path.is_ident("cfg") && list.tokens.to_string() == "test");
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.uses_crate |= path
            .segments
            .first()
            .is_some_and(|first| first.ident == "crate" || first.ident == "super");
        syn::visit::visit_path(self, path);
    }

    fn visit_use_path(&mut self, path: &'ast syn::UsePath) {
        self.uses_crate |= path.ident == "crate" || path.ident == "super";
        syn::visit::visit_use_path(self, path);
    }

    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        self.uses_crate |= module.content.is_none();
        syn::visit::visit_item_mod(self, module);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.uses_crate |= mac.path.segments.last().is_some_and(|segment| {
            matches!(
                segment.ident.to_string().as_str(),
                "cfg"
                    | "file"
                    | "module_path"
                    | "env"
                    | "option_env"
                    | "include"
                    | "include_str"
                    | "include_bytes"
            )
        });
        syn::visit::visit_macro(self, mac);
    }
}

pub(super) fn check_paired_configuration(file: &syn::File, path: &Path) -> Result<(), String> {
    let mut syntax = ContextSyntax::default();
    syntax.visit_file(file);
    if syntax.conditional {
        return Err(format!(
            "conditional Rust items in '{}' can select a different implementation from the one checked by Plimsoll",
            path.display()
        ));
    }
    Ok(())
}

pub(super) fn audit(sources: &BTreeSet<PathBuf>, spec: &SpecDocument) -> Result<(), String> {
    for path in sources {
        let source = read_source(path)?;
        let mut file = syn::parse_file(&source).map_err(|err| err.to_string())?;
        let display = path.display().to_string();
        let mut macros = MacroInputs::default();
        macros.visit_file(&file);
        if let Some(name) = macros.unsupported {
            return Err(format!(
                "cannot check capabilities of macro '{name}!' in executable spec crate context '{display}'"
            ));
        }
        let args = macros.expressions;
        file.items
            .push(syn::parse_quote! { const _: () = { #(let _ = #args;)* }; });
        if let Some(diag) = check_capabilities(&file, spec, &display).first() {
            return Err(format!(
                "crate context '{display}' violates the executable spec's permissions: {}",
                diag.message
            ));
        }
    }
    Ok(())
}

pub(super) fn uses_crate_context(file: &syn::File) -> bool {
    let mut syntax = ContextSyntax::default();
    syntax.visit_file(file);
    if !syntax.uses_crate {
        let mut macros = MacroInputs::default();
        macros.visit_file(file);
        for expr in &macros.expressions {
            syntax.visit_expr(expr);
        }
    }
    syntax.uses_crate
}
