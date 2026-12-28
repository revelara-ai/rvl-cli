//! SCIP symbol parsing for rust-analyzer monikers.
//!
//! rust-analyzer stamps every occurrence with a symbol of the form
//! `rust-analyzer cargo <crate> <version> <descriptor>`, where the descriptor
//! encodes the path: `pool/impl#[PoolOptions]acquire_timeout().` is the
//! inherent method, `impl#[PgPool][Executor]execute().` is a trait method
//! resolved to its impl (concrete receiver), `Executor#execute().` is the
//! trait method itself (dyn or generic dispatch — the moniker alone cannot
//! tell those apart, see the moniker fixture test), and `info!` is a macro.
//!
//! Names may be backtick-escaped and can then contain spaces
//! (`` result/impl#[`Result<T, E>`][Try]branch(). ``), so the descriptor is
//! everything after the fourth space-separated field, and name reading is
//! quote-aware.
//!
//! Newer rust-analyzer releases (1.101.0 on) open every descriptor with the
//! build target: `lib/Client#`, `bin/app/main().`, and the crate root is
//! `lib/` or `bin/app/` instead of `crate/`. That prefix is not a module, and
//! a crate may have a real module named `lib` or `bin`, so the form is
//! decided once per index ([`detect_form`]) and passed to [`parse_with`].

/// What the terminal descriptor of a symbol denotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    /// `name().` preceded by a type or impl descriptor.
    Method,
    /// `name().` preceded only by namespaces.
    Function,
    /// `name!`.
    Macro,
    /// `name#` as the terminal descriptor.
    Type,
}

/// A parsed rust-analyzer moniker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSymbol {
    pub crate_name: String,
    pub crate_version: String,
    pub kind: SymbolKind,
    /// Leading namespace segments (`pool` in `pool/impl#[PoolOptions]new().`).
    pub module_path: Vec<String>,
    /// Terminal name: the method, function, macro, or type name.
    pub name: String,
    /// `impl#[SelfType]…` — the concrete self type when resolved to an impl.
    pub self_type: Option<String>,
    /// `impl#[SelfType][Trait]…` — the trait the impl implements, when the
    /// method reached the impl through a trait.
    pub via_trait: Option<String>,
    /// `Owner#name().` — the declaring type/trait when NOT resolved to an
    /// impl. For method calls this is trait-level dispatch (dyn or generic).
    pub owner_type: Option<String>,
}

impl ParsedSymbol {
    /// `crate::mod1::mod2` — the crate-qualified module path.
    pub fn crate_module_path(&self) -> String {
        let mut s = self.crate_name.clone();
        for m in &self.module_path {
            s.push_str("::");
            s.push_str(m);
        }
        s
    }

    /// The crate-qualified path of the concrete self type, when present.
    pub fn self_type_path(&self) -> Option<String> {
        self.self_type
            .as_ref()
            .map(|t| format!("{}::{}", self.crate_module_path(), t))
    }

    /// The crate-qualified path of the declaring type/trait, when present.
    pub fn owner_type_path(&self) -> Option<String> {
        self.owner_type
            .as_ref()
            .map(|t| format!("{}::{}", self.crate_module_path(), t))
    }
}

/// How an index's descriptors begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolForm {
    /// The descriptor starts at the module path; the crate root is `crate/`.
    Plain,
    /// The descriptor starts with the build target (`lib/`, `bin/<name>/`).
    TargetNamespaced,
}

/// The descriptor field of a cargo symbol, without parsing it.
fn descriptor(symbol: &str) -> Option<&str> {
    let mut parts = symbol.splitn(5, ' ');
    if parts.next()? != "rust-analyzer" || parts.next()? != "cargo" {
        return None;
    }
    parts.nth(2)
}

/// Whether `desc` is a target root: `lib/` or `bin/<name>/`.
fn is_target_root(desc: &str) -> bool {
    if desc == "lib/" {
        return true;
    }
    desc.strip_prefix("bin/")
        .and_then(|rest| rest.strip_suffix('/'))
        .is_some_and(is_target_name)
}

/// Whether `name` can be the `<name>` of a `bin/<name>/` target.
fn is_target_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['/', '#', '.', '!', '(', '['])
}

/// Whether `desc` opens with a target namespace: `lib/` or `bin/<name>/`.
fn has_target_prefix(desc: &str) -> bool {
    desc.starts_with("lib/")
        || desc
            .strip_prefix("bin/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(name, _)| is_target_name(name))
}

/// Decide the descriptor form of one index from its symbols.
///
/// A crate seen with a `crate/` root is in the plain form. A crate seen with
/// a target root and no `crate/` root is in the target form (a plain-form
/// crate with a real module named `lib` has a `crate/` root too, so it stays
/// plain). An index with crates in both forms is an error.
///
/// With no root symbol at all, the cargo symbols decide: in the target form
/// every one opens with a target namespace, so a single one that does not
/// rules that form out. An index with no cargo symbol has nothing to misread
/// and is read in the plain form.
pub fn detect_form<'a>(symbols: impl IntoIterator<Item = &'a str>) -> anyhow::Result<SymbolForm> {
    use std::collections::BTreeMap;
    // (crate, version) -> (has `crate/`, has a target root)
    let mut roots: BTreeMap<(&str, &str), (bool, bool)> = BTreeMap::new();
    // (any cargo symbol, any cargo symbol without a target namespace)
    let (mut cargo, mut unprefixed) = (false, false);
    for symbol in symbols {
        let Some(desc) = descriptor(symbol) else {
            continue;
        };
        cargo = true;
        unprefixed |= !has_target_prefix(desc);
        let plain = desc == "crate/";
        let target = is_target_root(desc);
        if !plain && !target {
            continue;
        }
        let mut parts = symbol.splitn(5, ' ').skip(2);
        let key = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let e = roots.entry(key).or_default();
        e.0 |= plain;
        e.1 |= target;
    }
    let plain = roots.iter().find(|(_, (p, _))| *p);
    let target = roots.iter().find(|(_, (p, t))| *t && !*p);
    match (plain, target) {
        (Some(((pc, pv), _)), Some(((tc, tv), _))) => anyhow::bail!(
            "the SCIP index mixes two symbol forms: {pc} {pv} has a `crate/` root, \
             {tc} {tv} has a build-target root and none; index the workspace again \
             with one rust-analyzer release"
        ),
        (Some(_), None) => Ok(SymbolForm::Plain),
        (None, Some(_)) => Ok(SymbolForm::TargetNamespaced),
        (None, None) if !cargo || unprefixed => Ok(SymbolForm::Plain),
        (None, None) => Ok(SymbolForm::TargetNamespaced),
    }
}

/// One descriptor token.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Namespace(String),
    Type(String),
    Term(String),
    Method(String),
    Macro(String),
    TypeParam(String),
}

/// Read a possibly-backtick-quoted name starting at `chars[i]`; returns
/// (name, next index). A quoted name may contain any character but a backtick.
fn read_name(chars: &[char], mut i: usize) -> (String, usize) {
    let mut name = String::new();
    if i < chars.len() && chars[i] == '`' {
        i += 1;
        while i < chars.len() && chars[i] != '`' {
            name.push(chars[i]);
            i += 1;
        }
        i += 1; // closing backtick
        return (name, i);
    }
    while i < chars.len() && !matches!(chars[i], '/' | '#' | '.' | '!' | '(' | '[' | ']') {
        name.push(chars[i]);
        i += 1;
    }
    (name, i)
}

/// Tokenize a descriptor string. Unknown shapes yield `None` (skip, never
/// guess: a moniker this parser does not understand must not become a site).
fn tokenize(desc: &str) -> Option<Vec<Tok>> {
    let chars: Vec<char> = desc.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '[' {
            let (name, ni) = read_name(&chars, i + 1);
            i = ni;
            if i >= chars.len() || chars[i] != ']' {
                return None;
            }
            i += 1;
            toks.push(Tok::TypeParam(name));
            continue;
        }
        let (name, ni) = read_name(&chars, i);
        i = ni;
        if name.is_empty() {
            return None;
        }
        if i >= chars.len() {
            return None; // descriptor must end with a suffix character
        }
        match chars[i] {
            '/' => {
                toks.push(Tok::Namespace(name));
                i += 1;
            }
            '#' => {
                toks.push(Tok::Type(name));
                i += 1;
            }
            '!' => {
                toks.push(Tok::Macro(name));
                i += 1;
            }
            '.' => {
                toks.push(Tok::Term(name));
                i += 1;
            }
            '(' => {
                // method: `name(<optional disambiguator>).`
                while i < chars.len() && chars[i] != ')' {
                    i += 1;
                }
                if i + 1 >= chars.len() || chars[i + 1] != '.' {
                    return None;
                }
                i += 2;
                toks.push(Tok::Method(name));
            }
            _ => return None,
        }
    }
    Some(toks)
}

/// Parse a plain-form symbol; see [`parse_with`].
pub fn parse(symbol: &str) -> Option<ParsedSymbol> {
    parse_with(symbol, SymbolForm::Plain)
}

/// Parse a full rust-analyzer SCIP symbol in the given form. Returns `None`
/// for local symbols, non-cargo schemes, target-form symbols without a known
/// target namespace, and descriptor shapes this consumer does not recognize.
pub fn parse_with(symbol: &str, form: SymbolForm) -> Option<ParsedSymbol> {
    if symbol.starts_with("local ") {
        return None;
    }
    // scheme manager crate version descriptor — descriptor may contain spaces
    // (backtick-escaped names), so split off exactly four fields.
    let mut parts = symbol.splitn(5, ' ');
    let scheme = parts.next()?;
    let manager = parts.next()?;
    let crate_name = parts.next()?.to_string();
    let crate_version = parts.next()?.to_string();
    let desc = parts.next()?;
    if scheme != "rust-analyzer" || manager != "cargo" {
        return None;
    }
    let mut toks = tokenize(desc)?;
    if form == SymbolForm::TargetNamespaced {
        let target_len = match toks.as_slice() {
            [Tok::Namespace(t), ..] if t == "lib" => 1,
            [Tok::Namespace(t), Tok::Namespace(_), ..] if t == "bin" => 2,
            _ => return None,
        };
        toks.drain(..target_len);
    }
    let terminal = toks.last()?.clone();

    let mut module_path = Vec::new();
    // Namespaces before any type/impl descriptor form the module path.
    for t in &toks {
        match t {
            Tok::Namespace(n) => module_path.push(n.clone()),
            _ => break,
        }
    }

    match terminal {
        Tok::Macro(name) => Some(ParsedSymbol {
            crate_name,
            crate_version,
            kind: SymbolKind::Macro,
            module_path,
            name,
            self_type: None,
            via_trait: None,
            owner_type: None,
        }),
        Tok::Type(name) => Some(ParsedSymbol {
            crate_name,
            crate_version,
            kind: SymbolKind::Type,
            module_path,
            name,
            self_type: None,
            via_trait: None,
            owner_type: None,
        }),
        Tok::Method(name) => {
            // Walk the tokens before the method: an `impl` type descriptor
            // carries [SelfType] and optionally [Trait]; a plain type
            // descriptor is the declaring type/trait.
            let mut self_type = None;
            let mut via_trait = None;
            let mut owner_type = None;
            let mut after_impl = false;
            for t in &toks[..toks.len() - 1] {
                match t {
                    Tok::Type(n) if n == "impl" => {
                        after_impl = true;
                        self_type = None;
                        via_trait = None;
                    }
                    Tok::Type(n) => {
                        owner_type = Some(n.clone());
                        after_impl = false;
                    }
                    Tok::TypeParam(n) if after_impl => {
                        if self_type.is_none() {
                            self_type = Some(n.clone());
                        } else if via_trait.is_none() {
                            via_trait = Some(n.clone());
                        }
                    }
                    _ => {}
                }
            }
            let kind = if self_type.is_some() || owner_type.is_some() {
                SymbolKind::Method
            } else {
                SymbolKind::Function
            };
            Some(ParsedSymbol {
                crate_name,
                crate_version,
                kind,
                module_path,
                name,
                self_type,
                via_trait,
                owner_type,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherent_method_carries_the_self_type() {
        let p = parse("rust-analyzer cargo reqwest 0.11.0 impl#[Client]get().").unwrap();
        assert_eq!(p.crate_name, "reqwest");
        assert_eq!(
            p.crate_version, "0.11.0",
            "the moniker's crate version is provenance a future migration needs"
        );
        assert_eq!(p.kind, SymbolKind::Method);
        assert_eq!(p.name, "get");
        assert_eq!(p.self_type.as_deref(), Some("Client"));
        assert_eq!(p.via_trait, None);
        assert_eq!(p.self_type_path().as_deref(), Some("reqwest::Client"));
    }

    #[test]
    fn trait_impl_method_carries_self_type_and_trait() {
        let p = parse("rust-analyzer cargo sqlx 0.7.0 impl#[PgPool][Executor]execute().").unwrap();
        assert_eq!(p.kind, SymbolKind::Method);
        assert_eq!(p.name, "execute");
        assert_eq!(p.self_type.as_deref(), Some("PgPool"));
        assert_eq!(p.via_trait.as_deref(), Some("Executor"));
    }

    #[test]
    fn trait_method_decl_is_owner_typed_not_self_typed() {
        let p = parse("rust-analyzer cargo sqlx 0.7.0 Executor#execute().").unwrap();
        assert_eq!(p.kind, SymbolKind::Method);
        assert_eq!(p.self_type, None);
        assert_eq!(p.owner_type.as_deref(), Some("Executor"));
        assert_eq!(p.owner_type_path().as_deref(), Some("sqlx::Executor"));
    }

    #[test]
    fn module_scoped_free_function() {
        let p = parse("rust-analyzer cargo tokio 1.0.0 task/spawn_blocking().").unwrap();
        assert_eq!(p.kind, SymbolKind::Function);
        assert_eq!(p.name, "spawn_blocking");
        assert_eq!(p.module_path, vec!["task".to_string()]);
        assert_eq!(p.crate_module_path(), "tokio::task");
    }

    #[test]
    fn a_real_lib_module_stays_in_the_target_form() {
        // Only the target segment goes; a module named `lib` under it stays.
        let p = parse_with(
            "rust-analyzer cargo quarry 1.2.0 lib/lib/Agent#",
            SymbolForm::TargetNamespaced,
        )
        .unwrap();
        assert_eq!(p.name, "Agent");
        assert_eq!(p.module_path, vec!["lib".to_string()]);
        assert_eq!(p.crate_module_path(), "quarry::lib");
    }

    #[test]
    fn crate_root_free_function() {
        let p = parse("rust-analyzer cargo tokio 1.0.0 spawn().").unwrap();
        assert_eq!(p.kind, SymbolKind::Function);
        assert_eq!(p.name, "spawn");
        assert!(p.module_path.is_empty());
    }

    #[test]
    fn macro_symbol() {
        let p = parse("rust-analyzer cargo tracing 0.1.0 info!").unwrap();
        assert_eq!(p.kind, SymbolKind::Macro);
        assert_eq!(p.name, "info");
    }

    #[test]
    fn module_scoped_inherent_method() {
        let p = parse("rust-analyzer cargo sqlx 0.7.0 pool/impl#[PoolOptions]acquire_timeout().")
            .unwrap();
        assert_eq!(p.kind, SymbolKind::Method);
        assert_eq!(p.name, "acquire_timeout");
        assert_eq!(p.module_path, vec!["pool".to_string()]);
        assert_eq!(
            p.self_type_path().as_deref(),
            Some("sqlx::pool::PoolOptions")
        );
    }

    #[test]
    fn backticked_names_with_spaces_parse() {
        // core's Try::branch on Result: the descriptor itself contains a
        // space inside a backticked name. Must parse, not shear at the space.
        let p = parse(
            "rust-analyzer cargo core https://github.com/rust-lang/rust/library/core \
             result/impl#[`Result<T, E>`][Try]branch().",
        )
        .unwrap();
        assert_eq!(p.name, "branch");
        assert_eq!(p.self_type.as_deref(), Some("Result<T, E>"));
        assert_eq!(p.via_trait.as_deref(), Some("Try"));
    }

    #[test]
    fn locals_and_foreign_schemes_are_skipped() {
        assert!(parse("local 3").is_none());
        assert!(parse("scip-typescript npm ts 5.0 x.").is_none());
    }

    #[test]
    fn crate_root_symbol_is_not_a_callable() {
        // `crate/` — a namespace with nothing after it is not a site.
        assert!(parse("rust-analyzer cargo reqwest 0.11.0 crate/").is_none());
    }

    /// Parse the same descriptor in both forms and require one result.
    fn same_in_both_forms(head: &str, plain: &str, namespaced: &str) -> ParsedSymbol {
        let a = parse_with(&format!("{head} {plain}"), SymbolForm::Plain).unwrap();
        let b = parse_with(
            &format!("{head} {namespaced}"),
            SymbolForm::TargetNamespaced,
        )
        .unwrap();
        assert_eq!(a, b, "{plain} and {namespaced} must parse alike");
        a
    }

    #[test]
    fn library_type_is_the_same_in_both_forms() {
        let p = same_in_both_forms("rust-analyzer cargo webkit 2.4.0", "Agent#", "lib/Agent#");
        assert_eq!(p.kind, SymbolKind::Type);
        assert!(p.module_path.is_empty());
        assert_eq!(p.crate_module_path(), "webkit");
    }

    #[test]
    fn library_submodule_type_is_the_same_in_both_forms() {
        let p = same_in_both_forms(
            "rust-analyzer cargo stashdb 0.3.1",
            "pool/PoolConfig#",
            "lib/pool/PoolConfig#",
        );
        assert_eq!(p.module_path, vec!["pool".to_string()]);
    }

    #[test]
    fn impl_method_with_a_trait_is_the_same_in_both_forms() {
        let p = same_in_both_forms(
            "rust-analyzer cargo stashdb 0.3.1",
            "impl#[StashPool][Runner]run().",
            "lib/impl#[StashPool][Runner]run().",
        );
        assert_eq!(p.self_type_path().as_deref(), Some("stashdb::StashPool"));
        assert_eq!(p.via_trait.as_deref(), Some("Runner"));
    }

    #[test]
    fn dyn_trait_method_is_the_same_in_both_forms() {
        let p = same_in_both_forms(
            "rust-analyzer cargo stashdb 0.3.1",
            "Runner#run().",
            "lib/Runner#run().",
        );
        assert_eq!(p.owner_type_path().as_deref(), Some("stashdb::Runner"));
    }

    #[test]
    fn binary_function_is_the_same_in_both_forms() {
        let p = same_in_both_forms(
            "rust-analyzer cargo tidepool-app 0.1.0",
            "open_agent().",
            "bin/tidepool_app/open_agent().",
        );
        assert_eq!(p.kind, SymbolKind::Function);
        assert!(p.module_path.is_empty());
    }

    #[test]
    fn target_roots_are_not_callables() {
        let f = SymbolForm::TargetNamespaced;
        assert!(parse_with("rust-analyzer cargo webkit 2.4.0 lib/", f).is_none());
        assert!(parse_with(
            "rust-analyzer cargo tidepool-app 0.1.0 bin/tidepool_app/",
            f
        )
        .is_none());
        // A target-form symbol with no known target is skipped, not guessed.
        assert!(parse_with("rust-analyzer cargo webkit 2.4.0 Agent#", f).is_none());
    }

    #[test]
    fn a_real_lib_module_stays_in_the_plain_form() {
        let syms = [
            "rust-analyzer cargo quarry 1.2.0 crate/",
            "rust-analyzer cargo quarry 1.2.0 lib/",
            "rust-analyzer cargo quarry 1.2.0 lib/Slab#",
            "rust-analyzer cargo quarry 1.2.0 bin/tool/",
        ];
        let form = detect_form(syms).unwrap();
        assert_eq!(form, SymbolForm::Plain);
        let p = parse_with(syms[2], form).unwrap();
        assert_eq!(p.module_path, vec!["lib".to_string()]);
        assert_eq!(p.crate_module_path(), "quarry::lib");
    }

    #[test]
    fn an_index_with_target_roots_is_target_namespaced() {
        let syms = [
            "local 4",
            "rust-analyzer cargo webkit 2.4.0 lib/",
            "rust-analyzer cargo webkit 2.4.0 lib/Agent#",
            "rust-analyzer cargo tidepool-app 0.1.0 bin/tidepool_app/",
        ];
        assert_eq!(detect_form(syms).unwrap(), SymbolForm::TargetNamespaced);
        assert_eq!(detect_form(["local 1"]).unwrap(), SymbolForm::Plain);
    }

    #[test]
    fn a_target_form_index_with_no_root_is_target_namespaced() {
        let syms = [
            "local 2",
            "rust-analyzer cargo ferncast 0.4.2 lib/Beacon#",
            "rust-analyzer cargo ferncast 0.4.2 lib/relay/impl#[Beacon]emit().",
            "rust-analyzer cargo ferncast-cli 0.4.2 bin/ferncast/run().",
        ];
        let form = detect_form(syms).unwrap();
        assert_eq!(form, SymbolForm::TargetNamespaced);
        let p = parse_with(syms[2], form).unwrap();
        assert_eq!(p.crate_module_path(), "ferncast::relay");
    }

    #[test]
    fn a_plain_form_index_with_no_root_is_plain() {
        // One symbol under a real `lib` module, one that is not: the
        // second could not appear in the target form.
        let syms = [
            "rust-analyzer cargo ferncast 0.4.2 lib/Beacon#",
            "rust-analyzer cargo ferncast 0.4.2 relay/impl#[Beacon]emit().",
        ];
        let form = detect_form(syms).unwrap();
        assert_eq!(form, SymbolForm::Plain);
        let p = parse_with(syms[0], form).unwrap();
        assert_eq!(p.crate_module_path(), "ferncast::lib");
    }

    #[test]
    fn an_index_with_no_cargo_symbols_is_plain() {
        assert_eq!(detect_form([]).unwrap(), SymbolForm::Plain);
        let syms = ["local 7", "scip-typescript npm fernkit 1.0.0 x."];
        assert_eq!(detect_form(syms).unwrap(), SymbolForm::Plain);
    }

    #[test]
    fn a_bin_module_without_a_target_name_is_not_a_target_namespace() {
        assert!(has_target_prefix("bin/ferncast/run()."));
        assert!(!has_target_prefix("bin/run()."));
        assert!(!has_target_prefix("binary/run()."));
        assert!(!has_target_prefix("crate/"));
    }

    #[test]
    fn an_index_with_both_forms_is_an_error() {
        let syms = [
            "rust-analyzer cargo webkit 2.4.0 crate/",
            "rust-analyzer cargo stashdb 0.3.1 lib/",
        ];
        let err = detect_form(syms).unwrap_err().to_string();
        assert!(err.contains("mixes two symbol forms"), "{err}");
        assert!(
            err.contains("webkit 2.4.0") && err.contains("stashdb 0.3.1"),
            "{err}"
        );
    }
}
