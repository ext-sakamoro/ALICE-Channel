//! Lists every function a crate's source makes public, with each parameter's type, by parsing the source
//! with `syn` (not by matching text): free functions, inherent and trait `impl` methods, trait declarations,
//! whatever their qualifiers (`const` / `async` / `unsafe` / `extern`) and however their generics are laid
//! out. Modules are followed from `lib.rs` through `mod` declarations; the `cfg` attributes on the function,
//! its `impl` or trait and every enclosing module are reported with it.
//!
//! A parameter is a key when its type holds `[u8; N]` with N = 32 (a literal, or a `const` of the scanned
//! source whose value is 32), `[u8; N]` whose N cannot be resolved here (failing closed), or a path whose
//! last segment is one of the names given with `--key-type`. References, `Option`, tuples, generic arguments,
//! associated-type bindings, `impl Trait` and `dyn Trait` bounds are looked through, and a generic parameter
//! is read through its bounds (inline and `where`, the function's and its `impl`'s or trait's). A local
//! `type` alias, reached by any path, is read through its target (an alias defined twice with other targets counts as a key), and
//! `Self` in an `impl` is that `impl`'s type. The arguments of a closure bound (`Fn(..)`) are not keys the
//! caller passes and are not read. A function whose name holds a text given with `--name-contains` is listed
//! whatever its parameters (its parameters then shown may be empty). An item-level macro whose tokens hold
//! `fn` (a `macro_rules!` or a call), and a call of a macro defined outside the source (other than
//! `compile_error!` / `thread_local!`), are problems: the functions they expand to are not read here (failing
//! closed).
//!
//! Usage: `sigscan <src dir> [--key-type Name]... [--name-contains text]...`; one tab-separated line per public function that takes a
//! key: `fn <TAB> file <TAB> line <TAB> qualified name <TAB> cfg;cfg;... <TAB> param: type | param: type`,
//! then `scanned <TAB> <functions read>`. Problems (a source that does not parse, a `#[path]` module, a module
//! file not found, a `.rs` file no module reaches, an item macro as above) are lines `problem <TAB> ...` and give exit status 1.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::{
    Attribute, Expr, FnArg, GenericArgument, Generics, ImplItem, Item, Lit, Pat, PathArguments,
    Signature, TraitItem, Type, TypeParamBound, Visibility, WherePredicate,
};

/// how deep a type is read through generic bounds before it counts as a key (a bound naming its own
/// parameter would loop; failing closed)
const MAX_DEPTH: usize = 16;

struct Scan {
    root: PathBuf,
    key_types: Vec<String>,
    names: Vec<String>,
    consts: BTreeMap<String, Option<u128>>,
    out: Vec<String>,
    problems: Vec<String>,
    read: usize,
    reached: Vec<PathBuf>,
    /// bounds of the generic parameters in scope (impl or trait, then the function), by name
    bounds: Vec<(String, Vec<TypeParamBound>)>,
    /// `macro_rules!` defined in the scanned source (their bodies are checked where defined)
    local_macros: Vec<String>,
    /// `type` aliases of the source, by name (a name defined twice with other targets resolves to nothing)
    aliases: BTreeMap<String, Option<Type>>,
    /// the `Self` of the `impl` being read
    self_ty: Option<Type>,
    /// the aliases being resolved now (outermost first)
    resolving: std::cell::RefCell<Vec<String>>,
}

/// item macros from outside the source known to expand to no function
const NO_FN_MACROS: &[&str] = &["compile_error", "thread_local"];

fn bounds_of(g: &Generics) -> Vec<(String, Vec<TypeParamBound>)> {
    let mut out: Vec<(String, Vec<TypeParamBound>)> = g
        .type_params()
        .map(|p| (p.ident.to_string(), p.bounds.iter().cloned().collect()))
        .collect();
    if let Some(w) = &g.where_clause {
        for pred in &w.predicates {
            if let WherePredicate::Type(pt) = pred {
                if let Type::Path(tp) = &pt.bounded_ty {
                    if tp.qself.is_none() {
                        if let Some(id) = tp.path.get_ident() {
                            out.push((id.to_string(), pt.bounds.iter().cloned().collect()));
                        }
                    }
                }
            }
        }
    }
    out
}

fn holds_fn(ts: &TokenStream) -> bool {
    ts.clone().into_iter().any(|tt| match tt {
        TokenTree::Ident(i) => i == "fn",
        TokenTree::Group(g) => holds_fn(&g.stream()),
        _ => false,
    })
}

fn cfgs(attrs: &[Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .map(|a| a.meta.to_token_stream().to_string())
        .collect()
}

fn int_of(e: &Expr) -> Option<u128> {
    match e {
        Expr::Lit(l) => match &l.lit {
            Lit::Int(i) => i.base10_parse().ok(),
            _ => None,
        },
        Expr::Paren(p) => int_of(&p.expr),
        Expr::Group(g) => int_of(&g.expr),
        _ => None,
    }
}

impl Scan {
    fn file_of(&mut self, dir: &Path, name: &str) -> Option<PathBuf> {
        let a = dir.join(format!("{name}.rs"));
        let b = dir.join(name).join("mod.rs");
        match (a.exists(), b.exists()) {
            (true, false) => Some(a),
            (false, true) => Some(b),
            _ => {
                self.problems.push(format!(
                    "module `{name}` under {} not found once",
                    dir.display()
                ));
                None
            }
        }
    }

    fn parse(&mut self, path: &Path) -> Option<syn::File> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| self.problems.push(format!("{}: {e}", path.display())))
            .ok()?;
        syn::parse_file(&text)
            .map_err(|e| {
                self.problems
                    .push(format!("{}: does not parse: {e}", path.display()))
            })
            .ok()
    }

    /// First pass: every `const` of the source, by name (a name defined twice with other values resolves to
    /// nothing)
    fn collect_consts(&mut self, items: &[Item], dir: &Path) {
        for item in items {
            match item {
                Item::Const(c) => {
                    let v = int_of(&c.expr);
                    let e = self.consts.entry(c.ident.to_string()).or_insert(v);
                    if *e != v {
                        *e = None;
                    }
                }
                Item::Macro(m) => {
                    if let Some(id) = &m.ident {
                        self.local_macros.push(id.to_string());
                    }
                }
                Item::Type(ty) => {
                    let v = (*ty.ty).clone();
                    let text = v.to_token_stream().to_string();
                    let e = self
                        .aliases
                        .entry(ty.ident.to_string())
                        .or_insert_with(|| Some(v));
                    if !e
                        .as_ref()
                        .is_some_and(|e| e.to_token_stream().to_string() == text)
                    {
                        *e = None;
                    }
                }
                Item::Impl(i) => {
                    for it in &i.items {
                        if let ImplItem::Const(c) = it {
                            let v = int_of(&c.expr);
                            let e = self.consts.entry(c.ident.to_string()).or_insert(v);
                            if *e != v {
                                *e = None;
                            }
                        }
                    }
                }
                Item::Mod(m) => {
                    let sub = dir.join(m.ident.to_string());
                    if let Some((_, inner)) = &m.content {
                        self.collect_consts(inner, &sub);
                    } else if let Some(p) = self.file_of(dir, &m.ident.to_string()) {
                        if let Some(f) = self.parse(&p) {
                            self.collect_consts(&f.items, &sub);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn is_key(&self, t: &Type) -> bool {
        self.key_at(t, 0)
    }

    fn bound_is_key(&self, b: &TypeParamBound, d: usize) -> bool {
        match b {
            TypeParamBound::Trait(tb) => self.path_is_key(&tb.path, d),
            _ => false,
        }
    }

    fn path_is_key(&self, path: &syn::Path, d: usize) -> bool {
        path.segments.iter().any(|s| {
            (std::ptr::eq(s, path.segments.last().unwrap())
                && self.key_types.iter().any(|k| s.ident == k))
                || match &s.arguments {
                    PathArguments::AngleBracketed(a) => a.args.iter().any(|g| match g {
                        GenericArgument::Type(t) => self.key_at(t, d + 1),
                        GenericArgument::AssocType(a) => self.key_at(&a.ty, d + 1),
                        GenericArgument::Constraint(c) => {
                            c.bounds.iter().any(|b| self.bound_is_key(b, d + 1))
                        }
                        _ => false,
                    }),
                    _ => false,
                }
        })
    }

    fn key_at(&self, t: &Type, d: usize) -> bool {
        if d > MAX_DEPTH {
            return true;
        }
        match t {
            Type::Array(a) => {
                let byte = matches!(&*a.elem, Type::Path(p) if p.path.is_ident("u8"));
                if !byte {
                    return self.key_at(&a.elem, d + 1);
                }
                match &a.len {
                    Expr::Path(p) => {
                        let last = p
                            .path
                            .segments
                            .last()
                            .map(|s| s.ident.to_string())
                            .unwrap_or_default();
                        // a const that is not 32 is not a key; one not resolved here may be
                        !matches!(self.consts.get(&last), Some(Some(v)) if *v != 32)
                    }
                    e => int_of(e).is_none_or(|v| v == 32),
                }
            }
            Type::Reference(r) => self.key_at(&r.elem, d + 1),
            Type::Paren(p) => self.key_at(&p.elem, d + 1),
            Type::Group(g) => self.key_at(&g.elem, d + 1),
            Type::Tuple(t) => t.elems.iter().any(|e| self.key_at(e, d + 1)),
            Type::Slice(s) => self.key_at(&s.elem, d + 1),
            Type::Ptr(p) => self.key_at(&p.elem, d + 1),
            Type::ImplTrait(i) => i.bounds.iter().any(|b| self.bound_is_key(b, d + 1)),
            Type::TraitObject(o) => o.bounds.iter().any(|b| self.bound_is_key(b, d + 1)),
            Type::Path(p) if p.qself.is_none() && p.path.is_ident("Self") => {
                // `Self` is the type of the enclosing `impl` (in a trait declaration it is not known here)
                self.self_ty.as_ref().is_some_and(|s| self.key_at(s, d + 1))
            }
            Type::Path(p)
                if p.qself.is_none()
                    && p.path.segments.last().is_some_and(|s| {
                        let name = s.ident.to_string();
                        self.aliases.contains_key(&name) && !self.resolving.borrow().contains(&name)
                    }) =>
            {
                // a local alias, reached by any path (`K`, `m::K`, `crate::m::K`), is read through its target; one
                // whose target is not known counts as a key. An alias being resolved is not resolved again (a
                // target naming a type of the same name elsewhere, `type Result<T> = core::result::Result<T, E>`)
                let name = p.path.segments.last().unwrap().ident.to_string();
                match &self.aliases[&name] {
                    Some(target) => {
                        self.resolving.borrow_mut().push(name);
                        let key = self.key_at(target, d + 1);
                        self.resolving.borrow_mut().pop();
                        key || self.path_is_key(&p.path, d)
                    }
                    None => true,
                }
            }
            Type::Path(p) => {
                let generic = p.qself.is_none()
                    && p.path.get_ident().is_some_and(|id| {
                        self.bounds.iter().any(|(n, bs)| {
                            id == n && bs.iter().any(|b| self.bound_is_key(b, d + 1))
                        })
                    });
                generic || self.path_is_key(&p.path, d)
            }
            _ => false,
        }
    }

    fn sig(&mut self, file: &str, owner: &str, sig: &Signature, gates: &[String]) {
        self.read += 1;
        let outer = self.bounds.len();
        self.bounds.extend(bounds_of(&sig.generics));
        self.sig_in_scope(file, owner, sig, gates);
        self.bounds.truncate(outer);
    }

    fn macro_problem(&mut self, file: &str, mac: &syn::Macro, name: Option<&syn::Ident>) {
        let line = mac.path.segments[0].ident.span().start().line;
        let what = name.map_or_else(
            || mac.path.to_token_stream().to_string().replace(' ', ""),
            |n| n.to_string(),
        );
        if holds_fn(&mac.tokens) {
            self.problems.push(format!(
                "{file}:{line}: item macro `{what}!` holds `fn`: the functions it expands to are not read"
            ));
            return;
        }
        if name.is_some() {
            return;
        }
        let last = mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        let local = mac.path.segments.len() == 1 && self.local_macros.contains(&last);
        if !local && !NO_FN_MACROS.contains(&last.as_str()) {
            self.problems.push(format!(
                "{file}:{line}: item macro `{what}!` is defined outside the source: what it expands to is not read"
            ));
        }
    }

    fn sig_in_scope(&mut self, file: &str, owner: &str, sig: &Signature, gates: &[String]) {
        let mut keys = Vec::new();
        for arg in &sig.inputs {
            if let FnArg::Typed(pt) = arg {
                if self.is_key(&pt.ty) {
                    let name = match &*pt.pat {
                        Pat::Ident(i) => i.ident.to_string(),
                        p => p.to_token_stream().to_string(),
                    };
                    keys.push(format!("{name}: {}", pt.ty.to_token_stream()));
                }
            }
        }
        let named = self
            .names
            .iter()
            .any(|n| sig.ident.to_string().contains(n.as_str()));
        if keys.is_empty() && !named {
            return;
        }
        let line = sig.ident.span().start().line;
        let qual = if owner.is_empty() {
            sig.ident.to_string()
        } else {
            format!("{owner}::{}", sig.ident)
        };
        self.out.push(format!(
            "fn\t{file}\t{line}\t{qual}\t{}\t{}",
            gates.join(";"),
            keys.join(" | ")
        ));
    }

    fn items(
        &mut self,
        items: &[Item],
        file: &str,
        dir: &Path,
        gates: &[String],
        public_path: bool,
    ) {
        for item in items {
            match item {
                Item::Fn(f) => {
                    if public_path && matches!(f.vis, Visibility::Public(_)) {
                        let g = [gates, &cfgs(&f.attrs)].concat();
                        self.sig(file, "", &f.sig, &g);
                    }
                }
                Item::Impl(i) => {
                    let outer = self.bounds.len();
                    self.bounds.extend(bounds_of(&i.generics));
                    let outer_self = self.self_ty.replace((*i.self_ty).clone());
                    let owner = i.self_ty.to_token_stream().to_string().replace(' ', "");
                    let g = [gates, &cfgs(&i.attrs)].concat();
                    let trait_impl = i.trait_.is_some();
                    for it in &i.items {
                        match it {
                            ImplItem::Fn(f) => {
                                if public_path
                                    && (trait_impl || matches!(f.vis, Visibility::Public(_)))
                                {
                                    let g2 = [&g[..], &cfgs(&f.attrs)].concat();
                                    self.sig(file, &owner, &f.sig, &g2);
                                }
                            }
                            ImplItem::Macro(m) => self.macro_problem(file, &m.mac, None),
                            _ => {}
                        }
                    }
                    self.bounds.truncate(outer);
                    self.self_ty = outer_self;
                }
                Item::Trait(t) => {
                    if public_path && matches!(t.vis, Visibility::Public(_)) {
                        let outer = self.bounds.len();
                        self.bounds.extend(bounds_of(&t.generics));
                        let g = [gates, &cfgs(&t.attrs)].concat();
                        for it in &t.items {
                            match it {
                                TraitItem::Fn(f) => {
                                    let g2 = [&g[..], &cfgs(&f.attrs)].concat();
                                    self.sig(file, &t.ident.to_string(), &f.sig, &g2);
                                }
                                TraitItem::Macro(m) => self.macro_problem(file, &m.mac, None),
                                _ => {}
                            }
                        }
                        self.bounds.truncate(outer);
                    }
                }
                Item::Mod(m) => {
                    if m.attrs.iter().any(|a| a.path().is_ident("path")) {
                        self.problems
                            .push(format!("{file}: module `{}` has #[path]", m.ident));
                        continue;
                    }
                    let g = [gates, &cfgs(&m.attrs)].concat();
                    // a module that is not `pub` hides its functions unless re-exported: read them all anyway
                    let sub = dir.join(m.ident.to_string());
                    if let Some((_, inner)) = &m.content {
                        self.items(inner, file, &sub, &g, public_path);
                    } else if let Some(p) = self.file_of(dir, &m.ident.to_string()) {
                        self.reached.push(p.clone());
                        if let Some(f) = self.parse(&p) {
                            let rel = p
                                .strip_prefix(&self.root)
                                .unwrap_or(&p)
                                .to_string_lossy()
                                .replace('\\', "/");
                            let g2 = [&g[..], &cfgs(&f.attrs)].concat();
                            self.items(&f.items, &rel, &sub, &g2, public_path);
                        }
                    }
                }
                Item::Macro(m) => self.macro_problem(file, &m.mac, m.ident.as_ref()),
                _ => {}
            }
        }
    }
}

fn all_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            all_rs(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let root = PathBuf::from(
        args.next()
            .expect("usage: sigscan <src dir> [--key-type Name]..."),
    );
    let mut key_types = Vec::new();
    let mut names = Vec::new();
    while let Some(a) = args.next() {
        let v = args.next().unwrap_or_else(|| panic!("{a} needs a value"));
        match a.as_str() {
            "--key-type" => key_types.push(v),
            "--name-contains" => names.push(v),
            _ => panic!("unknown argument {a}"),
        }
    }
    let mut s = Scan {
        root: root.clone(),
        key_types,
        names,
        consts: BTreeMap::new(),
        out: Vec::new(),
        problems: Vec::new(),
        read: 0,
        reached: Vec::new(),
        bounds: Vec::new(),
        local_macros: Vec::new(),
        aliases: BTreeMap::new(),
        self_ty: None,
        resolving: std::cell::RefCell::new(Vec::new()),
    };
    let lib = root.join("lib.rs");
    s.reached.push(lib.clone());
    if let Some(f) = s.parse(&lib) {
        s.collect_consts(&f.items, &root);
        let g = cfgs(&f.attrs);
        s.items(&f.items, "lib.rs", &root, &g, true);
    }
    let mut every = Vec::new();
    all_rs(&root, &mut every);
    for p in every {
        if !s.reached.contains(&p) {
            s.problems
                .push(format!("{}: no module reaches this file", p.display()));
        }
    }
    let mut text = String::new();
    for l in &s.out {
        let _ = writeln!(text, "{l}");
    }
    for p in &s.problems {
        let _ = writeln!(text, "problem\t{p}");
    }
    let _ = writeln!(text, "scanned\t{}", s.read);
    print!("{text}");
    std::process::exit(i32::from(!s.problems.is_empty()));
}
