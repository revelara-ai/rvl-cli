//! Deterministic propagation: apply specs to every call site, no inference.
//!
//! This is the half of the pipeline that runs locally with zero model calls,
//! and it is why the scanner can ship as a Rust binary plus a JSON cache
//! rather than as a model.
//!
//! Nothing here decides reliability semantics. It looks up what the specs say
//! and combines them mechanically.

use rvl_core::{ConstArg, CtxEvidence, Site, Snippet, Verdict};
use rvl_spec::{
    spec_gate, ApiSpec, Bounds, CapacityArg, ConfigSpec, DefaultBound, Family, Mechanism, Scope,
    ServedBound, SpecCache, VersionedDefault,
};
use std::collections::HashMap;
use std::time::Duration;

/// The library's default for an API at the version the repository locks for
/// a source file: [`ApiSpec::default_for`] read against the repository's
/// lockfiles. `None` when the spec measures its default for no version.
pub type LockedDefault<'a> = &'a dyn Fn(&ApiSpec, &str) -> Option<VersionedDefault>;

pub mod probe_handler;
pub mod server_entry;

/// Evidence of a bound, and how much of the call it covers.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub site_id: String,
    pub verdict: Verdict,
    pub reason: String,
}

fn has_deadline_call(src: &str) -> bool {
    src.contains("context.WithTimeout")
        || src.contains("context.WithDeadline")
        || src.contains("asyncio.wait_for")
        || src.contains("asyncio.timeout")
        || src.contains("anyio.fail_after")
}

/// A deadline imposed by the database session rather than by the language.
///
/// `SET lock_timeout` and `SET statement_timeout` bound work that no
/// language-level construct touches, and a migration harness that sets
/// lock_timeout is bounded by the canon's own rule -- DDL runs under a small
/// lock_timeout with bounded acquisition retries, while statement_timeout is
/// deliberately relaxed so index builds can run long.
fn has_session_bound(src: &str) -> bool {
    let lower = src.to_ascii_lowercase();
    [
        "lock_timeout",
        "statement_timeout",
        "idle_in_transaction_session_timeout",
    ]
    .iter()
    .any(|k| lower.contains(k))
        && lower.contains("set")
}

/// The timeout-ish argument a call's SNIPPET TEXT shows, as `(key, value)`.
///
/// This is the v1 substring heuristic, returning the value it saw instead of a
/// bare bool. The boolean answer ("does this call mention a timeout argument?")
/// is unchanged -- same keys, same order, same hit -- but `timeout=0` is
/// textual evidence of a VALUE, and a spec that declares `0` unbounded has to
/// be able to see it. Without this the fallback path kept the exact false pass
/// the const-args path was fixed for.
///
/// The value is the token after the separator, up to whitespace or an
/// argument/call delimiter; empty when the text shows nothing parseable, which
/// is the honest answer for `timeout=cfg.Timeout` -- a name, not a value.
fn snippet_timeout_arg(call: &str) -> Option<(&'static str, String)> {
    let lower = call.to_ascii_lowercase();
    for key in ["timeout=", "timeout:", "deadline=", "deadline:"] {
        let Some(at) = lower.find(key) else { continue };
        let value: String = call
            .get(at + key.len()..)
            .unwrap_or_default()
            .trim_start()
            .chars()
            .take_while(|c| !c.is_whitespace() && !"),;]}".contains(*c))
            .collect();
        return Some((key.trim_end_matches(['=', ':']), value));
    }
    None
}

/// Whether the value text [`snippet_timeout_arg`] returned shows a literal: a
/// number (`5`, `2.5`, the `10` of `10 * time.Second`), a quoted string, or
/// the first element of a tuple (`(3, 10)`). Anything else -- a name, an
/// attribute, a call, nothing at all -- is an expression whose value the text
/// does not show.
fn snippet_value_is_literal(value: &str) -> bool {
    let v = value.trim_start_matches(['(', '[']);
    let v = v.strip_prefix(['-', '+']).unwrap_or(v);
    let mut chars = v.chars();
    match chars.next() {
        Some(c) if c.is_ascii_digit() || c == '"' || c == '\'' => true,
        Some('.') => chars.next().is_some_and(|c| c.is_ascii_digit()),
        _ => false,
    }
}

/// A schema-v2 constant argument whose KEYWORD NAME says it is a timeout.
/// Name-keyed only: a bare positional constant says nothing about being a
/// timeout — that would take the API's signature, which is spec knowledge.
/// Mirrors the `timeout=`/`deadline=` text heuristic over structured evidence.
fn const_timeout_arg(site: &Site) -> Option<&ConstArg> {
    site.const_args.iter().find(|a| {
        let name = a.name.to_ascii_lowercase();
        name.contains("timeout") || name.contains("deadline")
    })
}

/// A decorator or annotation carrying a time bound. Looks at the decorators the
/// retriever reported on chain roots and at the enclosing source, since a
/// decorator sits textually above the function it bounds.
fn has_bounding_decorator(site: &Site, specs: &SpecCache) -> bool {
    let decorated = site
        .provenance
        .chain_roots
        .iter()
        .flat_map(|r| r.decorators.iter())
        .any(|d| decorator_bounds(d, specs));
    decorated
        || site
            .enclosing_function_body
            .lines()
            .take_while(|l| l.trim_start().starts_with('@') || l.trim().is_empty())
            .any(|l| decorator_bounds(l, specs))
}

/// Whether one decorator's text carries a time bound.
///
/// Any identifier mentioning a bound key credits one, as before, with ONE
/// exception: a key given a value that a decorator spec for this
/// decorator declares as "no bound". `@shared_task(time_limit=0)` switches
/// celery's limit off, and crediting the key's mere presence was the same
/// value-blind false pass an earlier change removed from the call-arg path. Which
/// values mean that is library knowledge, read off the decorator's own spec
/// and never decided here: with no spec, every value credits as it did.
///
/// A disabled limit only withholds the credit. The decorator is ambient
/// context, and the call may still carry a bound of its own, so the search
/// goes on rather than calling the site unbounded.
fn decorator_bounds(deco: &str, specs: &SpecCache) -> bool {
    const KEYS: [&str; 4] = ["time_limit", "soft_time_limit", "timeout", "deadline"];
    let text = deco.trim_start();
    let callable = text
        .trim_start_matches('@')
        .split(|c: char| c == '(' || c.is_whitespace())
        .next()
        .unwrap_or_default();
    let mut rest = text;
    while let Some(at) = rest.find(is_ident_char) {
        let tail = &rest[at..];
        let len = tail.find(|c| !is_ident_char(c)).unwrap_or(tail.len());
        let (ident, after) = tail.split_at(len);
        rest = after;
        if !KEYS.iter().any(|k| ident.contains(k)) {
            continue;
        }
        let disabled = KEYS.contains(&ident)
            && keyword_value(after).is_some_and(|v| {
                !v.is_empty() && specs.decorator_is_unbounded_sentinel(callable, v)
            });
        if !disabled {
            return true;
        }
    }
    false
}

/// A timeout wrapper around the awaited call itself:
/// `tokio::time::timeout(d, client.get(url).send()).await`.
///
/// The wrapper drops the future it holds when the time is up, and that cancels
/// the call, so it bounds the whole call. The evidence is the call sitting
/// inside the wrapper's own parentheses in the call's statement. The enclosing
/// function is deliberately not read: a `timeout` around some other future in
/// the same body says nothing about this one, which is the body-presence
/// false pass [`has_deadline_call`] is known for.
///
/// The wrapper is the free function `timeout` or `timeout_at`, written with
/// its `time::` path or imported bare. A method (`.timeout(d)`) is a builder
/// setting or an unrelated value, and the call_arg mechanism answers for it.
/// A wrapper that is not awaited is never polled, so it earns nothing.
fn wrapped_in_timeout(site: &Site) -> bool {
    if site.lang != "rust" || site.method.is_empty() {
        return false;
    }
    let src = site.snippet.as_str();
    idents(src).any(|(at, ident)| {
        let before = &src[..at];
        if !matches!(ident, "timeout" | "timeout_at")
            || before.ends_with('.')
            || (before.ends_with("::") && !before.ends_with("time::"))
        {
            return false;
        }
        let Some((args, rest)) = paren_group(&src[at + ident.len()..]) else {
            return false;
        };
        rest.trim_start().starts_with(".await")
            && idents(args)
                .any(|(i, name)| name == site.method && args[i + name.len()..].starts_with('('))
    })
}

/// Every identifier in `src`, with the byte offset it starts at.
fn idents(src: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut from = 0;
    std::iter::from_fn(move || {
        let at = from + src[from..].find(is_ident_char)?;
        let len = src[at..]
            .find(|c| !is_ident_char(c))
            .unwrap_or(src.len() - at);
        from = at + len;
        Some((at, &src[at..from]))
    })
}

/// The argument text of a call and the text after its closing parenthesis,
/// when `after` (the text following the callee's name) opens with `(` and the
/// parentheses balance. A parenthesis inside a string literal does not count.
fn paren_group(after: &str) -> Option<(&str, &str)> {
    if !after.starts_with('(') {
        return None;
    }
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for (i, c) in after.char_indices() {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&after[1..i], &after[i + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

/// The value a keyword argument is given, when `after` (the text following
/// its name) opens with `=` or `:`: the token up to whitespace or an
/// argument/call delimiter. None when the name is not being assigned.
fn keyword_value(after: &str) -> Option<&str> {
    let rest = after.trim_start();
    let rest = rest
        .strip_prefix('=')
        .filter(|r| !r.starts_with('='))
        .or_else(|| rest.strip_prefix(':').filter(|r| !r.starts_with(':')))?
        .trim_start();
    let end = rest
        .find(|c: char| c.is_whitespace() || "),;]}".contains(c))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The value a construction snippet gives `field`, when it sets it.
///
/// Two shapes count. A retriever that emits the field itself as a snippet
/// puts its name in `symbol` (the value is unknown, returned empty). goindex
/// does not: its construction snippets carry the TYPE in `symbol` and the
/// literal's text in `source` (`http.Client{Timeout: 10 * time.Second}`), so
/// the evidence is the field name followed by `:`, `=` or `(` in that text --
/// a struct-literal key, an assignment, a keyword argument, an object-literal
/// key, or a builder call. `:=`, `::` and `==` are excluded: a local named
/// `timeout`, a path, and a comparison set nothing.
///
/// Only the construction's OWN fields count: a match is accepted at most one
/// literal deep and one argument list deep. The retrievers emit the literal
/// itself, the whole assignment or declaration statement, or the options
/// object inside the constructor call, and each of those puts the client's
/// fields at that depth; anything deeper belongs to a nested type.
/// `http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Timeout:
/// 30 * time.Second}).DialContext}}` bounds only the dial and blocks forever
/// on a slow body read, and crediting the dialer's `Timeout` as the client's
/// is the false negative this lane exists to close.
fn field_set_value(c: &Snippet, field: &str) -> Option<String> {
    if c.symbol == field {
        return Some(String::new());
    }
    let src = c.source.as_str();
    let mut from = 0;
    while let Some(at) = src[from..].find(field) {
        let start = from + at;
        let end = start + field.len();
        from = end;
        if src[..start].chars().next_back().is_some_and(is_ident_char) {
            continue;
        }
        let rest = src[end..].trim_start();
        if rest.starts_with(|ch: char| is_ident_char(ch)) {
            continue;
        }
        let (literals, args) = nesting(&src[..start]);
        if literals > 1 || args > 1 {
            continue;
        }
        let call = rest.starts_with('(');
        let sets = (rest.starts_with(':') && !rest.starts_with("::") && !rest.starts_with(":="))
            || (rest.starts_with('=') && !rest.starts_with("=="))
            || call;
        if sets {
            return Some(value_after(&rest[1..], call));
        }
    }
    None
}

/// Whether a construction snippet shows `field` being SET, to any value.
#[cfg(test)]
fn construction_sets_field(c: &Snippet, field: &str) -> bool {
    field_set_value(c, field).is_some()
}

/// How many literals (`{`, `[`) and argument lists (`(`) are still open at
/// the end of `prefix`.
fn nesting(prefix: &str) -> (i32, i32) {
    let (mut literals, mut args) = (0, 0);
    for ch in prefix.chars() {
        match ch {
            '{' | '[' => literals += 1,
            '}' | ']' => literals -= 1,
            '(' => args += 1,
            ')' => args -= 1,
            _ => {}
        }
    }
    (literals, args)
}

/// The value text after a setter token: the argument list of a builder
/// `call`, or a key's or assignment's right-hand side up to the next `,`,
/// `;`, newline or closer at the same depth. Brackets inside the value are
/// balanced, so `time.Duration(0)` comes back whole.
fn value_after(rest: &str, call: bool) -> String {
    let mut depth = 0i32;
    let mut end = rest.len();
    for (i, ch) in rest.char_indices() {
        match ch {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => {
                if depth == 0 {
                    end = i;
                    break;
                }
                depth -= 1;
            }
            ',' | ';' | '\n' if depth == 0 && !call => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    rest[..end].trim().to_string()
}

/// What the spec's fields say about the constructions at the site: the first
/// field a construction sets, with the construction, and the value when that
/// value is a spec-declared unbounded sentinel. A construction that sets the
/// field to a real value outweighs one that sets it to a sentinel, on
/// purpose: goindex attaches every construction of the type to the site, and
/// a whole-call bound found anywhere wins over a sentinel elsewhere, as it
/// does for every other mechanism.
fn field_evidence<'a>(
    s: &'a ConfigSpec,
    constructions: &'a [Snippet],
) -> Option<(&'a str, &'a Snippet, Option<String>)> {
    let mut sentinel = None;
    for f in &s.fields {
        for c in constructions {
            if let Some(v) = field_set_value(c, f) {
                if !v.is_empty() && s.is_unbounded_sentinel(&v) {
                    sentinel.get_or_insert((f.as_str(), c, Some(v)));
                } else {
                    return Some((f.as_str(), c, None));
                }
            }
        }
    }
    sentinel
}

fn cite(c: &Snippet) -> String {
    if c.file.is_empty() {
        String::new()
    } else {
        format!(" at {}:{}", c.file, c.line)
    }
}

/// What one config spec proves at one site, given the constructions the
/// retriever attached to it.
enum ConfigEvidence {
    Whole(String),
    Phase(String),
    /// A named field set to a spec-declared unbounded sentinel: positive
    /// evidence the bound was switched off, the CallArg lane's
    /// `unbounded_sentinels` read against a construction.
    Unbounded(String),
    /// The spec was found for this client and cannot be checked here, so it
    /// must be credited neither as a pass nor as a violation.
    Unresolved(String),
    None,
}

/// Read a config spec against the site's constructions.
///
/// The key is a type; the bound lives in a field of it. `net/http.Client` is
/// bounded end to end by `Timeout` and `http.Client{}` blocks forever, and the
/// served spec keyed on the bare type satisfied both: it never looked. A
/// whole-call `this_client` spec is now credited on one of two grounds: the
/// library bounds the type by default (`default_bound`), so constructing it
/// is the evidence; or a construction sets one of the fields the spec names.
/// A spec that says neither is reported as unresolved rather than credited,
/// because nothing at the site can corroborate or refute it. A declared bound
/// is exempt: an operator's claim about the type as deployed, not about a
/// field.
///
/// `untraced`: the retriever could not trace which value reaches the call's
/// receiver, so `constructions` are candidates of the type found elsewhere. A
/// field one of them sets, to a bound or to a sentinel, is then evidence about
/// some other client, and the site abstains on it rather than passing or
/// failing. A default bound is a fact about the type and still counts.
fn config_evidence(
    s: &ConfigSpec,
    key: &str,
    constructions: &[Snippet],
    untraced: bool,
) -> ConfigEvidence {
    // A declared (.revelara.yaml) bound carries its policy provenance into
    // the reason: the finding must be auditable back to the declaration.
    if s.declared {
        return ConfigEvidence::Whole(format!("bound {}", s.rationale));
    }
    if s.names_no_bounding_field() {
        return ConfigEvidence::Unresolved(format!(
            "client config {key} names no bounding field or default"
        ));
    }
    let default = match s.default_bound {
        DefaultBound::Seconds { seconds, .. } => Some(seconds),
        _ => None,
    };
    let mut set = field_evidence(s, constructions);
    if untraced && set.is_some() {
        if default.is_none() {
            return ConfigEvidence::Unresolved(format!(
                "client config {key}: the construction that reaches this call was not traced, \
                 and a construction of the type elsewhere cannot vouch for it"
            ));
        }
        set = None;
    }
    match s.bounds {
        Bounds::WholeCall => match (default, set) {
            // A sentinel beats the library default too: the author wrote the
            // value that turns it off.
            (_, Some((field, at, Some(value)))) => ConfigEvidence::Unbounded(format!(
                "client config {key} sets {field} to the spec-declared unbounded sentinel {value}{}",
                cite(at)
            )),
            (Some(seconds), _) => ConfigEvidence::Whole(format!(
                "client config {key} bounds by default ({seconds}s)"
            )),
            (None, Some((field, at, None))) => {
                ConfigEvidence::Whole(format!("client config {key} sets {field}{}", cite(at)))
            }
            // A bare whole-call spec outside the this_client shape reached
            // through a construction's symbol: read as it always was.
            (None, None) if s.fields.is_empty() => {
                ConfigEvidence::Whole(format!("client config {key}"))
            }
            (None, None) => ConfigEvidence::None,
        },
        // Phase-only never satisfies, so a bare phase-only spec keeps
        // reporting its (partial) bound; a field-naming one reports it only
        // when the field is actually set.
        Bounds::PhaseOnly => match (default, set) {
            // A phase field switched off bounds nothing, not even a phase.
            (_, Some((_, _, Some(_)))) => ConfigEvidence::None,
            (Some(seconds), _) => ConfigEvidence::Phase(format!(
                "client config {key} bounds only a phase by default ({seconds}s)"
            )),
            (None, Some((field, at, None))) => ConfigEvidence::Phase(format!(
                "client config {key} bounds only a phase (sets {field}{})",
                cite(at)
            )),
            (None, None) if s.fields.is_empty() => {
                ConfigEvidence::Phase(format!("client config {key} bounds only a phase"))
            }
            (None, None) => ConfigEvidence::None,
        },
        _ => ConfigEvidence::None,
    }
}

/// File one config spec's evidence into the site's tallies. Reasons are
/// deduplicated: the same spec is commonly reached both through a
/// construction's symbol and through the call's client_type.
fn record(
    ev: ConfigEvidence,
    whole: &mut Vec<String>,
    phase: &mut Vec<String>,
    unbounded: &mut Vec<String>,
    unresolved: &mut Option<String>,
) {
    match ev {
        ConfigEvidence::Whole(r) => {
            if !whole.contains(&r) {
                whole.push(r)
            }
        }
        ConfigEvidence::Phase(r) => {
            if !phase.contains(&r) {
                phase.push(r)
            }
        }
        ConfigEvidence::Unbounded(r) => {
            if !unbounded.contains(&r) {
                unbounded.push(r)
            }
        }
        ConfigEvidence::Unresolved(r) => {
            unresolved.get_or_insert(r);
        }
        ConfigEvidence::None => {}
    }
}

fn is_served_request_root(site: &Site) -> bool {
    site.provenance
        .chain_roots
        .iter()
        .any(|r| r.signature.contains("http.ResponseWriter"))
}

/// What one construction gives the spec's capacity argument.
enum Capacity {
    /// A positive integer literal: the receiver can fill, so the call blocks.
    Finite,
    /// Absent, zero or negative: no limit. Carries how it was written, for
    /// the reason (`no maxsize`, `maxsize=0`).
    Unbounded(String),
    /// The constructor call or the argument's value could not be read.
    Unreadable,
}

/// The top-level arguments of the first call to `name` in `src`, or `None`
/// when `src` shows no such call or the call does not close. Brackets and
/// string literals are skipped, so a comma inside either splits nothing.
fn call_args<'a>(src: &'a str, name: &str) -> Option<Vec<&'a str>> {
    let mut from = 0;
    let open = loop {
        let start = from + src[from..].find(name)?;
        let end = start + name.len();
        from = end;
        if src[..start].chars().next_back().is_some_and(is_ident_char) {
            continue;
        }
        let rest = &src[end..];
        let trimmed = rest.trim_start();
        if trimmed.starts_with('(') {
            break end + (rest.len() - trimmed.len()) + 1;
        }
    };
    let body = &src[open..];
    let mut args = Vec::new();
    let (mut depth, mut arg_start) = (0i32, 0);
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, ch) in body.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth > 0 => depth -= 1,
            ')' => {
                args.push(&body[arg_start..i]);
                return Some(args);
            }
            ',' if depth == 0 => {
                args.push(&body[arg_start..i]);
                arg_start = i + 1;
            }
            _ => {}
        }
    }
    None
}

/// Read the capacity argument off one construction snippet.
///
/// The snippet carries the constructed TYPE in `symbol` and the statement in
/// `source` (`q = queue.Queue(maxsize=10)`, or `q = Queue(10)` under a `from`
/// import), so the constructor is the type's last path segment. Only an
/// integer literal is read as a capacity: a name, an expression, or a `*`/`**`
/// expansion that may carry the argument is unreadable, and the site abstains
/// on it rather than guessing in either direction.
fn capacity_of(c: &Snippet, arg: &CapacityArg) -> Capacity {
    let ctor = c.symbol.rsplit('.').next().unwrap_or(&c.symbol);
    if ctor.is_empty() {
        return Capacity::Unreadable;
    }
    let Some(args) = call_args(&c.source, ctor) else {
        return Capacity::Unreadable;
    };
    let mut value = None;
    let mut position = 0;
    for a in args.iter().map(|a| a.trim()).filter(|a| !a.is_empty()) {
        if a.starts_with('*') {
            return Capacity::Unreadable;
        }
        let keyword = a.split_once('=').filter(|(k, v)| {
            let k = k.trim();
            !k.is_empty() && k.chars().all(is_ident_char) && !v.starts_with('=')
        });
        match keyword {
            Some((k, v)) if k.trim() == arg.name => value = Some(v.trim()),
            Some(_) => {}
            // With no declared position a positional argument cannot be
            // placed, and it may be the capacity.
            None if arg.position.is_none() => return Capacity::Unreadable,
            None => {
                if arg.position == Some(position) {
                    value = Some(a);
                }
                position += 1;
            }
        }
    }
    let Some(v) = value else {
        return Capacity::Unbounded(format!("no {}", arg.name));
    };
    match v.replace('_', "").parse::<i64>() {
        Ok(n) if n > 0 => Capacity::Finite,
        Ok(_) => Capacity::Unbounded(format!("{}={v}", arg.name)),
        Err(_) => Capacity::Unreadable,
    }
}

/// Whether the call's premise -- a receiver that can fill -- holds at a site.
enum CanBlock {
    /// A construction gives the receiver a finite capacity: judge as usual.
    Yes,
    /// Every construction that reaches the receiver is unbounded.
    No(String),
    /// Not known; the reason says what was missing.
    Unknown(String),
}

/// Read a spec's capacity precondition against the site's constructions.
///
/// `queue.Queue.put` blocks "if the queue is full", and a queue built with no
/// `maxsize` is never full. One finite construction among those reaching the
/// receiver is enough for the call to block. Clearing the site takes every
/// one of them unbounded, and a construction that was not traced to the
/// receiver, was not found, or whose capacity is not a literal leaves the
/// question open: ignorance is not evidence, in either direction.
fn can_block(site: &Site, spec: &ApiSpec, arg: &CapacityArg) -> CanBlock {
    let premise = format!(
        "{} blocks only on a {} with a finite {}",
        spec.method, spec.type_name, arg.name
    );
    if site.client_construction_scope == rvl_core::CONSTRUCTION_SCOPE_TYPE {
        return CanBlock::Unknown(format!(
            "{premise}, and the construction that reaches this call was not traced"
        ));
    }
    let Some(first) = site.client_construction.first() else {
        return CanBlock::Unknown(format!(
            "{premise}, and the construction of this one was not found"
        ));
    };
    let mut unbounded = None;
    let mut unreadable = None;
    for c in &site.client_construction {
        match capacity_of(c, arg) {
            Capacity::Finite => return CanBlock::Yes,
            Capacity::Unbounded(how) => {
                unbounded.get_or_insert((how, c));
            }
            Capacity::Unreadable => {
                unreadable.get_or_insert(c);
            }
        }
    }
    if let Some(c) = unreadable {
        return CanBlock::Unknown(format!(
            "{premise}, and its {} could not be read from the construction{}",
            arg.name,
            cite(c)
        ));
    }
    let (how, c) = unbounded.unwrap_or_else(|| (format!("no {}", arg.name), first));
    CanBlock::No(format!(
        "cannot block: unbounded queue ({} constructed with {how}{})",
        spec.type_name,
        cite(c)
    ))
}

/// Apply the specs to one site.
pub fn propagate(
    site: &Site,
    specs: &SpecCache,
    served: &ServedBound,
    // Repo-level client bounds, resolved per I/O family. A call is broadened
    // only by its OWN family's bound, so one client's timeout can
    // never mask another family's unbounded calls.
    client: &HashMap<Family, ServedBound>,
    locked_default: LockedDefault,
    // The longest library default that bounds a call; `None` is no limit.
    default_limit: Option<Duration>,
) -> Finding {
    let finding = judge(site, specs, served, client, locked_default, default_limit);
    // The capacity precondition is read AFTER the judgment, and only over a
    // site the judgment decided from evidence. A verdict the gates forced
    // (no spec, non-blocking, wrong site kind, low confidence) never reached
    // the question of a bound, and stays exactly as it was.
    if !matches!(finding.verdict, Verdict::Violates | Verdict::Satisfies) {
        return finding;
    }
    let Some((spec, arg)) = specs
        .api_for(site)
        .and_then(|s| s.capacity_arg.as_ref().map(|a| (s, a)))
    else {
        return finding;
    };
    match can_block(site, spec, arg) {
        CanBlock::Yes => finding,
        // Not a flavour of Satisfies, even when the call carries a timeout:
        // nothing is being bounded, because nothing can block.
        CanBlock::No(reason) => Finding {
            verdict: Verdict::NotApplicable,
            reason,
            ..finding
        },
        // A bound found is a bound whichever queue this is. A violation is
        // not: it asserts the call can block, which is the unknown.
        CanBlock::Unknown(reason) if finding.verdict == Verdict::Violates => Finding {
            verdict: Verdict::Abstain,
            reason,
            ..finding
        },
        CanBlock::Unknown(_) => finding,
    }
}

/// The deadline judgment for one site, before any capacity precondition.
fn judge(
    site: &Site,
    specs: &SpecCache,
    served: &ServedBound,
    client: &HashMap<Family, ServedBound>,
    locked_default: LockedDefault,
    default_limit: Option<Duration>,
) -> Finding {
    let id = site.id();
    // Site kinds with their OWN lane are never a client-call question: a
    // server-entry registration is judged by the server-entry
    // lane even when a G1 spec is keyed to the same (type, method) — scoring
    // a route registration as an unbounded call would be a category error.
    // Kinds that RIDE this lane's judgment machinery (background_job,
    // an earlier change) fall through to the applicability gate below instead.
    if site.site_kind == rvl_core::SITE_KIND_SERVER_ENTRY {
        return Finding {
            site_id: id,
            verdict: Verdict::NotApplicable,
            reason: format!(
                "site_kind {} is judged by its own lane, not the client-call lane",
                site.site_kind
            ),
        };
    }
    // And for a misuse-shape aggregate: the misuse lane judges it. Its
    // question is the shape of error handling or of an await, never a
    // deadline, even where its identity is a callee a G1 spec is keyed to.
    if site.is_misuse_shape() {
        return Finding {
            site_id: id,
            verdict: Verdict::NotApplicable,
            reason: format!(
                "{} site: not a client-call surface, API specs do not apply",
                site.site_kind
            ),
        };
    }
    // Same for G4 emission points: an API spec judges CALLS.
    if site.is_emission_point() {
        return Finding {
            site_id: id,
            verdict: Verdict::NotApplicable,
            reason: format!(
                "{} site: not a client-call surface, API specs do not apply",
                site.site_kind
            ),
        };
    }
    // And for an unsized-construction packet: the construction-bounds lane
    // judges it. Its question is a size bound, never a deadline.
    if site.is_unsized_construction() {
        return Finding {
            site_id: id,
            verdict: Verdict::NotApplicable,
            reason: format!(
                "{} site: not a client-call surface, API specs do not apply",
                site.site_kind
            ),
        };
    }
    // And for a protective site: retrieval output, reported as it is. No
    // lane judges it, and a limiter's Get is not a call to bound.
    if site.is_protective_site() {
        return Finding {
            site_id: id,
            verdict: Verdict::NotApplicable,
            reason: format!(
                "{} site: not a client-call surface, API specs do not apply",
                site.site_kind
            ),
        };
    }
    let spec = specs.api_for(site);

    // Any other kinded site WITHOUT a client-call spec is likewise not this
    // lane's question; with a spec it reaches the applicability gate, so a
    // spec declaring job-altitude coverage flows through ordinary judgment.
    if !site.site_kind.is_empty() && spec.is_none() {
        return Finding {
            site_id: id,
            verdict: Verdict::NotApplicable,
            reason: format!(
                "site_kind {} is judged by its own lane, not the client-call lane",
                site.site_kind
            ),
        };
    }

    // Applicability by site kind (G3). A spec governs only the
    // site kinds it declares (empty = the classic G1 call site), so a
    // call-site judgment is never silently re-applied at job altitude, nor a
    // job-altitude spec to classic calls. Wrong-altitude specs ABSTAIN — the
    // site routes to a spec author, exactly like a missing spec, because a
    // spec error is multiplied across every site using the API at once.
    if let Some(s) = spec {
        if !s.applies_to(&site.site_kind) {
            let kind = if site.site_kind.is_empty() {
                "call_site"
            } else {
                &site.site_kind
            };
            return Finding {
                site_id: id,
                verdict: Verdict::Abstain,
                reason: format!("spec does not declare applicability to site kind {kind}"),
            };
        }
    }

    if let Some((verdict, reason)) = spec_gate(spec) {
        return Finding {
            site_id: id,
            verdict,
            reason,
        };
    }

    // Scope is checked AFTER the API gate so a non-I/O call in an exempt scope
    // still reports as not_applicable rather than as a scope pass: those are
    // different facts and collapsing them hides extractor errors.
    let scope = site.scope();
    if let Some(sp) = specs.scope_exempt(scope.as_str()) {
        return Finding {
            site_id: id,
            verdict: Verdict::Satisfies,
            reason: format!(
                "scope {} is not governed by this control: {}",
                scope.as_str(),
                sp.rationale
            ),
        };
    }
    let spec = spec.expect("spec_gate returns None only when a spec exists");

    let mut whole: Vec<String> = Vec::new();
    let mut phase: Vec<String> = Vec::new();
    // Positive evidence that the call is UNBOUNDED: a resolved argument value
    // the spec declares as an unbounded sentinel.
    let mut unbounded: Vec<String> = Vec::new();
    let mut served_unresolved = false;
    let mut client_unresolved = false;
    let mut untraced_family = false;
    let mut construction_unresolved = false;
    // An exact-type config spec for this client that names no bounding
    // field, so the site could not check it.
    let mut config_unresolved: Option<String> = None;
    // A timeout argument whose value the retriever could not resolve, on an API
    // whose spec says SOME values of it mean no bound.
    let mut value_unresolved = false;

    // AMBIENT mechanisms are checked for every blocking API, regardless of what
    // the spec lists. The distinction the first version missed: bounded_by
    // conflates two different kinds of mechanism.
    //
    //   API-specific  does THIS API take a timeout argument? does its client
    //                 carry timeout config? Only the spec knows.
    //   Ambient       a supervising deadline bounds whatever runs under it. A
    //                 database call inside @shared_task(time_limit=120) is
    //                 bounded whether or not the DB API "supports decorators",
    //                 because the bound is a property of the SITE's context,
    //                 not of the callee.
    let scope_src = site.scope_source();
    // That is tractable in go/ast and is the next increment. Until then the
    // counts inform the packet and do not decide.
    if has_deadline_call(&scope_src) {
        whole.push("deadline derived in scope".into());
    }
    // Dataflow, not body presence. This asks whether the ctx ARRIVING at the
    // call was assigned from WithTimeout, and on those same two sites it
    // correctly reports unbounded.
    match site.provenance.ctx_evidence() {
        CtxEvidence::AllBounded => {
            whole.push("every direct caller passes a ctx traced to a deadline".into());
        }
        CtxEvidence::Mixed { bounded, total } => {
            // One unbounded path is real exposure even when others are bounded.
            phase.push(format!(
                "{} of {total} direct callers pass an unbounded ctx",
                total - bounded
            ));
        }
        CtxEvidence::NoneBounded | CtxEvidence::Unknown => {}
    }
    // A session bound established BY this very call does not bound it. Only
    // bounds set elsewhere in scope count.
    if has_session_bound(&scope_src) && !has_session_bound(&site.snippet) {
        whole.push("database session bound set in scope".into());
    }
    if has_bounding_decorator(site, specs) {
        whole.push("bounding decorator on the enclosing function".into());
    }
    for m in &spec.bounded_by {
        match m {
            Mechanism::CallArg => {
                // v2 evidence first: a constant-valued timeout argument
                // carries its RESOLVED VALUE and provenance into the reason
                // (the config-lane resolved-value principle), so the finding
                // is auditable back to what the retriever actually saw. The
                // snippet-text heuristic remains the v1 fallback.
                //
                // VALUE-AWARE: the name of the argument is not
                // the question, its value is. Many libraries spell "no
                // timeout" as a value of the timeout argument itself --
                // requests' `timeout=None` blocks forever, `CURLOPT_TIMEOUT 0`
                // never fires, JDBC's `setQueryTimeout(0)` means no limit --
                // so crediting any timeout-named argument reproduces exactly
                // the false pass the v1 substring heuristic had. WHICH values
                // mean that is library knowledge, so it is read off the spec
                // (`unbounded_sentinels`) and never decided here; a spec that
                // declares none behaves exactly as before.
                if let Some(a) = const_timeout_arg(site) {
                    if !spec.unbounded_sentinels.is_empty() && a.value.trim().is_empty() {
                        // UNRESOLVED, not unbounded. The retriever saw the
                        // argument but could not fold its value, and this API
                        // has values that mean no bound -- so we genuinely do
                        // not know which case this is. That is the abstain
                        // case: it routes to a human rather than passing
                        // silently, and it is deliberately NOT a violation,
                        // because ignorance is not evidence.
                        value_unresolved = true;
                    } else if spec.is_unbounded_sentinel(&a.value) {
                        // RESOLVED sentinel: positive evidence of
                        // unboundedness, not absence of evidence. The author
                        // wrote the value that turns the bound off, so this
                        // decides a violation (below) with the value and its
                        // provenance cited -- the distinction from the abstain
                        // case above is exactly resolved-vs-unknown.
                        unbounded.push(format!(
                            "the timeout argument at the call is the spec-declared unbounded sentinel {}={} ({})",
                            a.name, a.value, a.how
                        ));
                    } else {
                        whole.push(format!(
                            "timeout argument at the call ({}={}, {})",
                            a.name, a.value, a.how
                        ));
                    }
                } else if let Some((key, value)) = snippet_timeout_arg(&site.snippet) {
                    // The v1 fallback carries the same false-pass surface for
                    // literal `timeout=0` text, so it is gated the same way.
                    // Its provenance is weaker (snippet text, not a resolved
                    // constant) and the reason says so.
                    //
                    // A NON-CONSTANT argument (`timeout=self.timeout`,
                    // `{ timeout: opts.t }`) is a name, not a value. Under a
                    // spec that declares sentinels it is the same ignorance as
                    // the unfolded const_arg above and abstains the same way;
                    // a spec that declares none still credits
                    // it, as it always has.
                    if !value.is_empty() && spec.is_unbounded_sentinel(&value) {
                        unbounded.push(format!(
                            "the timeout argument at the call is the spec-declared unbounded sentinel {key}={value} (snippet text)"
                        ));
                    } else if !spec.unbounded_sentinels.is_empty()
                        && !snippet_value_is_literal(&value)
                    {
                        value_unresolved = true;
                    } else {
                        whole.push("timeout argument at the call".into());
                    }
                }
            }
            // ServerConfig looked ambient and is not. Whether a server's
            // deadline reaches a call depends on the call's cancellation
            // semantics: http.Server's WriteTimeout deadlines the connection
            // write and never cancels the request context, so it does not
            // bound a pgx query running in that handler.
            Mechanism::ServerConfig if is_served_request_root(site) => match served {
                ServedBound::Conflict(_) => served_unresolved = true,
                ServedBound::Agreed(Bounds::WholeCall) => {
                    whole.push("server config bounds served requests".into())
                }
                ServedBound::Agreed(Bounds::PhaseOnly) => {
                    phase.push("server config bounds only a phase of served requests".into())
                }
                _ => {}
            },
            Mechanism::ClientConfig => {
                let before = whole.len() + phase.len() + unbounded.len();
                let scope = site.client_construction_scope.as_str();
                let untraced = scope == rvl_core::CONSTRUCTION_SCOPE_TYPE;
                // The receiver was traced to a value built where the
                // retriever cannot read: no construction is attached, and
                // finding none is not evidence that the client is unbounded.
                construction_unresolved = scope == rvl_core::CONSTRUCTION_SCOPE_UNRESOLVED;
                // Both exact paths read the spec against the constructions
                // the retriever attached to the site: the type match alone
                // proved nothing when the bound is an optional field
                //, see `config_evidence`.
                //
                // EXACT (a): the client is constructed at this site with a
                // config the specs recognise.
                for c in &site.client_construction {
                    if let Some(s) = specs.config(&c.symbol) {
                        record(
                            config_evidence(s, &c.symbol, &site.client_construction, untraced),
                            &mut whole,
                            &mut phase,
                            &mut unbounded,
                            &mut config_unresolved,
                        );
                    }
                }
                // EXACT (b): the call's own client_type carries a this_client
                // config, even when the construction is not at this site.
                if let Some((s, type_name)) = specs.config_for(site) {
                    if s.scope == Scope::ThisClient && s.confidence >= rvl_spec::MIN_CONFIDENCE {
                        record(
                            config_evidence(s, type_name, &site.client_construction, untraced),
                            &mut whole,
                            &mut phase,
                            &mut unbounded,
                            &mut config_unresolved,
                        );
                    }
                }
                // FAMILY-SCOPED GUARDED BROADENING: only when no exact bound
                // was found, and only from the call's OWN I/O family's
                // repo-level config. A call whose type has no recognised
                // family, or whose family has no config, stays a finding.
                // Conflicting configs within the family abstain to a human —
                // never a guess. An exact spec the lane could not check is not
                // "no exact config": broadening past it would let the same
                // bare spec back in through the family. Nor is an exact field
                // switched off: the repo-level family bound counts that same
                // literal as "sets Timeout" without reading the value, so
                // broadening would re-credit it. Nor is a call whose
                // construction the retriever traced: the client that reaches
                // it is known, and another client of the family bounds nothing
                // about it. The same holds for a client built outside the
                // repository.
                if whole.len() + phase.len() + unbounded.len() == before
                    && config_unresolved.is_none()
                    && scope != rvl_core::CONSTRUCTION_SCOPE_RECEIVER
                    && !construction_unresolved
                {
                    if let Some(bound) = specs
                        .call_family_for(spec, site)
                        .and_then(|f| client.get(&f))
                    {
                        // Where the bound is set, when a construction sets it
                        // in a function its config names.
                        let (agreed, from) = match bound {
                            ServedBound::Agreed(b) => (Some(*b), String::new()),
                            ServedBound::AgreedVia(b, at) => (Some(*b), format!(", set in {at}")),
                            ServedBound::Conflict(_) => {
                                client_unresolved = true;
                                (None, String::new())
                            }
                            ServedBound::None => (None, String::new()),
                        };
                        match agreed {
                            // Untraced: the family bound is another client's.
                            Some(Bounds::WholeCall) if untraced => untraced_family = true,
                            Some(Bounds::WholeCall) => whole.push(format!(
                                "repo constructs this client's family with a single, unconflicted whole-call timeout{from}"
                            )),
                            Some(Bounds::PhaseOnly) => {
                                phase.push(format!("repo client config bounds only a phase{from}"))
                            }
                            _ => {}
                        }
                    }
                }
            }
            // A decorator on the enclosing function is ambient and was read
            // above for every spec. A wrapper around the call is not: whether
            // cancelling the awaited call bounds THIS API is the spec's answer.
            Mechanism::Decorator if wrapped_in_timeout(site) => {
                whole.push("timeout wrapper around the awaited call".into());
            }
            _ => {}
        }
    }

    // A whole-call bound found by ANY mechanism still wins over a sentinel: a
    // celery time_limit or a client-level timeout really does bound a call
    // whose own timeout argument was disabled, and reporting a violation there
    // would be a false positive on a genuinely bounded call.
    if !whole.is_empty() {
        return Finding {
            site_id: id,
            verdict: Verdict::Satisfies,
            reason: whole.join("; "),
        };
    }
    // The unresolved-conflict abstentions come FIRST, ahead of the sentinel
    // violation below: they mean the lane cannot see whether an independent
    // whole-call bound exists, and asserting a violation on top of an admitted
    // blind spot claims more than the evidence supports. The site routes to a
    // human either way -- the conflict is itself the thing to fix.
    if served_unresolved {
        return Finding {
            site_id: id,
            verdict: Verdict::Abstain,
            reason: "conflicting server-config specs".into(),
        };
    }
    if client_unresolved {
        return Finding {
            site_id: id,
            verdict: Verdict::Abstain,
            reason: "conflicting client-config specs in this family".into(),
        };
    }
    if untraced_family {
        return Finding {
            site_id: id,
            verdict: Verdict::Abstain,
            reason: "repo bounds this client's family with a whole-call timeout, but the \
                     construction that reaches this call was not traced"
                .into(),
        };
    }
    // An exact-type config spec that names no bounding field: the
    // lane found the spec for this client and could not check it against the
    // construction, so neither a pass nor a violation is supported. Same
    // class as the conflicts above, and it routes the same way -- to the spec
    // author, who fixes it once for every site using the type. A declared
    // bound in .revelara.yaml closes it per repo in the meantime.
    if let Some(reason) = config_unresolved {
        return Finding {
            site_id: id,
            verdict: Verdict::Abstain,
            reason,
        };
    }
    // Whether that client carries a Timeout is written in the dependency, so
    // the call is neither passed on the type nor failed on the missing field.
    if construction_unresolved {
        return Finding {
            site_id: id,
            verdict: Verdict::Abstain,
            reason: "the client that reaches this call is built outside this repository, \
                     so its bound cannot be read here"
                .into(),
        };
    }
    // Resolved sentinel with nothing else bounding the call: decided, and
    // stronger than the phase-only case below, because the value is not merely
    // a partial bound -- it is the bound switched off.
    if !unbounded.is_empty() {
        return Finding {
            site_id: id,
            verdict: Verdict::Violates,
            reason: unbounded.join("; "),
        };
    }
    if value_unresolved {
        return Finding {
            site_id: id,
            verdict: Verdict::Abstain,
            reason:
                "the timeout argument's value did not resolve, and this API has values that mean no bound"
                    .into(),
        };
    }
    // Options the retriever could not read may carry the timeout, so its
    // absence is not seen. A value it did read decided above.
    if site.options_opaque() {
        return Finding {
            site_id: id,
            verdict: Verdict::Abstain,
            reason:
                "the call passes options the scan could not read, and a timeout may be among them"
                    .into(),
        };
    }
    // A phase-only bound is worse than no bound found, not better: it means the
    // connection setup is bounded and the response read is not, which is
    // exactly the case a naive "a timeout exists nearby" reading gets wrong.
    if !phase.is_empty() {
        return Finding {
            site_id: id,
            verdict: Verdict::Violates,
            reason: format!("only phase bounds: {}", phase.join("; ")),
        };
    }
    if !site.provenance.complete() {
        return Finding {
            site_id: id,
            verdict: Verdict::Abstain,
            reason: "no bound found and the search was truncated".into(),
        };
    }
    // Nothing in the repository bounds the call, so the library's own default
    // does, when one was measured at the version the repository locks. A
    // default of another version, or none, decides nothing. A default longer
    // than the user's limit is measured, but bounds nothing they accept.
    if let Some(VersionedDefault::Measured {
        package,
        version,
        bound: DefaultBound::Seconds { seconds, .. },
    }) = locked_default(spec, &site.file_path)
    {
        if let Some(limit) = default_limit.filter(|l| seconds > l.as_secs_f64()) {
            return Finding {
                site_id: id,
                verdict: Verdict::Violates,
                reason: format!(
                    "library default exceeds the limit ({seconds}s at {package} {version}; limit {}s)",
                    limit.as_secs()
                ),
            };
        }
        return Finding {
            site_id: id,
            verdict: Verdict::Satisfies,
            reason: format!("library default bounds the call ({seconds}s at {package} {version})"),
        };
    }
    Finding {
        site_id: id,
        verdict: Verdict::Violates,
        reason: "no bound anywhere and the search was complete".into(),
    }
}

/// The control every call-site violation this crate decides checks: each one
/// says the call has no bound in time. A class judgment may name another.
pub const CONTROL: &str = "RC-019";

pub fn propagate_all(
    sites: &[Site],
    specs: &SpecCache,
    served: &ServedBound,
    client: &HashMap<Family, ServedBound>,
    locked_default: LockedDefault,
    default_limit: Option<Duration>,
) -> Vec<Finding> {
    sites
        .iter()
        .map(|s| propagate(s, specs, served, client, locked_default, default_limit))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rvl_core::{Provenance, RootFact, Snippet};
    use rvl_spec::{
        ApiSpec, Blocking, BlockingIntent, ConfigSpec, DecoratorSpec, DefaultBound, Scope,
        ScopeSpec, SpecFile,
    };
    use std::collections::HashMap;

    /// [`super::propagate`] in a repository whose lockfiles name no version
    /// any spec measured.
    fn propagate(
        site: &Site,
        specs: &SpecCache,
        served: &ServedBound,
        client: &HashMap<Family, ServedBound>,
    ) -> Finding {
        super::propagate(site, specs, served, client, &|_, _| None, None)
    }

    fn cache(bounded_by: Vec<Mechanism>, configs: Vec<ConfigSpec>) -> SpecCache {
        cache_with_sentinels(bounded_by, configs, vec![])
    }

    /// The same cache, with the API declaring which argument values mean "no
    /// bound". `vec![]` is every spec authored before the field
    /// existed, which is what makes the declared/undeclared pairs below a
    /// parity test rather than two unrelated cases.
    fn cache_with_sentinels(
        bounded_by: Vec<Mechanism>,
        configs: Vec<ConfigSpec>,
        unbounded_sentinels: Vec<String>,
    ) -> SpecCache {
        SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: "db.Pool".into(),
                method: "Query".into(),
                blocking: Blocking::Yes,
                bounded_by,
                confidence: 0.9,
                rationale: String::new(),
                site_count: 1,
                site_kinds: vec![],
                unbounded_sentinels,
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family: None,
                capacity_arg: None,
            }],
            configs,
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        })
    }

    fn site() -> Site {
        Site {
            file_path: "a.go".into(),
            line_number: 1,
            method: "Query".into(),
            client_type: "db.Pool".into(),
            ..Default::default()
        }
    }

    // --- G3 background-job sites: spec applicability by site_kind ---

    /// A job-altitude spec: the same timeout-judgment machinery, declared
    /// applicable to background_job sites (RC-060 / job-altitude re-application).
    fn job_cache(bounded_by: Vec<Mechanism>) -> SpecCache {
        SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: "github.com/robfig/cron/v3.Cron".into(),
                method: "AddFunc".into(),
                blocking: Blocking::Yes,
                bounded_by,
                confidence: 0.9,
                rationale: "RC-060: a registered job runs unattended; the run bound must exist at registration altitude".into(),
                site_count: 1,
                site_kinds: vec!["background_job".into()],
                unbounded_sentinels: vec![],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family: None,
                capacity_arg: None,
            }],
            configs: vec![],
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        })
    }

    fn job_site() -> Site {
        Site {
            file_path: "internal/jobs/cron.go".into(),
            line_number: 12,
            method: "AddFunc".into(),
            client_type: "github.com/robfig/cron/v3.Cron".into(),
            site_kind: "background_job".into(),
            ..Default::default()
        }
    }

    // --- blocking by design ---

    /// A cache whose one spec is the class under test, with the intent the
    /// caller names.
    fn intent_cache(type_name: &str, method: &str, intent: BlockingIntent) -> SpecCache {
        SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: type_name.into(),
                method: method.into(),
                blocking: Blocking::Yes,
                bounded_by: vec![Mechanism::None],
                confidence: 1.0,
                rationale: String::new(),
                site_count: 4,
                site_kinds: vec![],
                unbounded_sentinels: vec![],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: intent,
                family: None,
                capacity_arg: None,
            }],
            configs: vec![],
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        })
    }

    fn intent_site(type_name: &str, method: &str) -> Site {
        Site {
            file_path: "backend/app/__init__.py".into(),
            line_number: 81,
            method: method.into(),
            client_type: type_name.into(),
            ..Default::default()
        }
    }

    #[test]
    fn a_by_design_site_resolves_instead_of_violating() {
        // uvicorn.run blocks until the process is killed. With no intent it is
        // a violation asking for a deadline; with the intent declared it is a
        // resolved not-applicable, and the reason names the class and the role
        // so the coverage line can print them.
        let f = propagate(
            &intent_site("uvicorn", "run"),
            &intent_cache(
                "uvicorn",
                "run",
                BlockingIntent::ByDesign {
                    role: rvl_spec::DesignRole::ServerMainLoop,
                },
            ),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::NotApplicable);
        assert!(f.verdict.is_resolved(), "resolved, not abstained");
        assert_eq!(
            rvl_spec::by_design_label(&f.reason),
            Some("uvicorn.run (server main loop)")
        );
    }

    // --- framework_type spec lookup ---

    /// A Django manager call as pyindex emits it: the concrete, per-model
    /// client_type, and the framework class beside it.
    fn manager_site() -> Site {
        Site {
            framework_type: "django.db.models.Manager".into(),
            ..intent_site("app.models.X.objects", "get")
        }
    }

    #[test]
    fn a_spec_keyed_on_the_framework_type_applies_to_a_concrete_client_type() {
        // The server authors ONE spec for every model's manager. The site's
        // client_type names one model, so a client_type-only lookup matches
        // nothing and the collapsed spec never applies.
        let cache = intent_cache(
            "django.db.models.Manager",
            "get",
            BlockingIntent::Incidental,
        );
        let f = propagate(&manager_site(), &cache, &ServedBound::None, &HashMap::new());
        assert_eq!(f.verdict, Verdict::Violates);
        assert_eq!(f.reason, "no bound anywhere and the search was complete");

        // The pair: the same site without the framework type has no spec.
        let f = propagate(
            &intent_site("app.models.X.objects", "get"),
            &cache,
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Abstain);
        assert!(f.reason.starts_with("no spec"), "{}", f.reason);
    }

    #[test]
    fn a_spec_keyed_on_the_client_type_still_applies_to_a_framework_site() {
        // A cache authored before the server collapsed the specs is keyed on
        // the concrete type. The lookup falls back to it.
        let f = propagate(
            &manager_site(),
            &intent_cache("app.models.X.objects", "get", BlockingIntent::Incidental),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates);
    }

    /// The same site with the same spec MINUS the intent — the state every
    /// cache in the fleet is in today — must still violate. This is the pair
    /// that proves the suppression is the field and not something else.
    #[test]
    fn the_same_class_without_the_intent_still_violates() {
        let f = propagate(
            &intent_site("uvicorn", "run"),
            &intent_cache("uvicorn", "run", BlockingIntent::Incidental),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates);
        assert_eq!(f.reason, "no bound anywhere and the search was complete");
    }

    /// requests/subprocess are genuine defects and must be untouched. Asserted
    /// on the FULL finding — verdict and reason byte-for-byte — because the
    /// reason string is what the ladder renders and what coverage buckets.
    #[test]
    fn the_genuine_defects_are_byte_identical_with_the_field_present() {
        for (t, m) in [("requests", "post"), ("subprocess", "run")] {
            let f = propagate(
                &intent_site(t, m),
                &intent_cache(t, m, BlockingIntent::Incidental),
                &ServedBound::None,
                &HashMap::new(),
            );
            assert_eq!(f.verdict, Verdict::Violates, "{t}.{m}");
            assert_eq!(
                f.reason, "no bound anywhere and the search was complete",
                "{t}.{m}"
            );
            assert_eq!(rvl_spec::by_design_label(&f.reason), None, "{t}.{m}");
        }
    }

    #[test]
    fn a_by_design_class_that_does_carry_a_bound_is_still_not_a_finding() {
        // A stream write inside a bounded context resolves either way; the
        // point is only that neither path produces a violation.
        let mut s = intent_site("sys.stdout", "write");
        s.enclosing_function_body =
            "async with asyncio.timeout(5):\n    sys.stdout.write(x)".into();
        let f = propagate(
            &s,
            &intent_cache(
                "sys.stdout",
                "write",
                BlockingIntent::ByDesign {
                    role: rvl_spec::DesignRole::StreamWrite,
                },
            ),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_ne!(f.verdict, Verdict::Violates);
    }

    #[test]
    fn a_classic_spec_never_decides_a_background_job_site() {
        // The applicability guard: the cache holds only a G1 call-site spec
        // for this api key. A background-job registration must ABSTAIN and
        // route to a spec author, never inherit a judgment authored for a
        // different altitude — spec error is multiplied, not isolated.
        let mut s = site();
        s.site_kind = "background_job".into();
        let f = propagate(
            &s,
            &cache(vec![Mechanism::Context], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Abstain);
        assert!(
            f.reason.contains("site kind"),
            "the reason must name the applicability gap: {}",
            f.reason
        );
    }

    #[test]
    fn a_job_altitude_spec_never_leaks_onto_classic_call_sites() {
        // The reverse guard: a spec declared for background_job only must not
        // decide a classic call site with the same api key.
        let mut s = site();
        s.method = "AddFunc".into();
        s.client_type = "github.com/robfig/cron/v3.Cron".into();
        let f = propagate(
            &s,
            &job_cache(vec![Mechanism::Context]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Abstain);
        assert!(f.reason.contains("site kind"), "{}", f.reason);
    }

    #[test]
    fn an_unbounded_job_registration_with_complete_search_violates() {
        // Job-altitude re-application of the EXISTING judgment: no bound
        // anywhere, complete search -> violation, exactly as at G1 altitude.
        let f = propagate(
            &job_site(),
            &job_cache(vec![Mechanism::Context]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates);
    }

    #[test]
    fn a_deadline_derived_in_the_registered_closure_satisfies_at_job_altitude() {
        // The registered closure derives its own deadline; the ambient
        // deadline machinery (unchanged) must see it through the enclosing
        // body, the same way it would for a G1 call site.
        let mut s = job_site();
        s.enclosing_function_body =
            "func run() {\n  c.AddFunc(\"@hourly\", func() {\n    ctx, cancel := context.WithTimeout(context.Background(), time.Minute)\n    defer cancel()\n    work(ctx)\n  })\n}"
                .into();
        let f = propagate(
            &s,
            &job_cache(vec![Mechanism::Context]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies);
    }

    #[test]
    fn a_bounding_decorator_on_the_task_satisfies_at_job_altitude() {
        // Celery's idiom: @shared_task(time_limit=120) IS the job bound. The
        // existing Decorator mechanism applies unchanged at job altitude.
        let mut s = Site {
            file_path: "app/tasks.py".into(),
            line_number: 8,
            method: "shared_task".into(),
            client_type: "celery".into(),
            site_kind: "background_job".into(),
            ..Default::default()
        };
        s.enclosing_function_body =
            "@shared_task(time_limit=120)\ndef rebuild_index():\n    walk()".into();
        let specs = SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: "celery".into(),
                method: "shared_task".into(),
                blocking: Blocking::Yes,
                bounded_by: vec![Mechanism::Decorator],
                confidence: 0.9,
                rationale: String::new(),
                site_count: 1,
                site_kinds: vec!["background_job".into()],
                unbounded_sentinels: vec![],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family: None,
                capacity_arg: None,
            }],
            configs: vec![],
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        });
        let f = propagate(&s, &specs, &ServedBound::None, &HashMap::new());
        assert_eq!(f.verdict, Verdict::Satisfies);
    }

    #[test]
    fn a_server_entry_site_is_never_judged_by_the_client_call_lane() {
        // G2: even with a G1 spec keyed to the same (type,
        // method), a server-entry registration is not a blocking-call
        // question. It reports NotApplicable here and is judged by the
        // server-entry lane instead.
        let mut s = site();
        s.site_kind = rvl_core::SITE_KIND_SERVER_ENTRY.into();
        let f = propagate(
            &s,
            &cache(vec![Mechanism::Context], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::NotApplicable);
        assert!(
            f.reason.contains("server_entry"),
            "the reason must name the kind that was routed away: {}",
            f.reason
        );
    }

    #[test]
    fn misuse_shape_sites_are_never_judged_by_g1_specs() {
        // A blocking_in_async packet is keyed to the callee (`requests.get`),
        // which a G1 API spec can name too. It asks about the async function
        // around the call, not about a deadline, and must not become an
        // unbounded call.
        let mut s = site();
        s.site_kind = rvl_core::SITE_KIND_MISUSE.into();
        let f = propagate(
            &s,
            &cache(vec![Mechanism::Context], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::NotApplicable, "{}", f.reason);
    }

    #[test]
    fn unsized_construction_sites_are_never_judged_by_g1_specs() {
        // The same guard for the construction-bounds lane: a packet whose
        // (client_type, method) collides with a G1 API spec asks about a size
        // bound, not a deadline, and must not become an unbounded call.
        let mut s = site();
        s.site_kind = rvl_core::SITE_KIND_UNSIZED.into();
        let f = propagate(
            &s,
            &cache(vec![Mechanism::Context], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::NotApplicable, "{}", f.reason);
    }

    #[test]
    fn emission_point_sites_are_never_judged_by_g1_specs() {
        // G4: spec applicability filters on site_kind. An
        // emission aggregate whose (client_type, method) happens to collide
        // with a G1 API spec must NOT be judged as a blocking call — the G1
        // control does not govern emission points. The scan pipeline also
        // partitions emission sites out before propagation; this guard is the
        // defense for every other caller (eval harness, future lanes).
        let mut s = site();
        s.site_kind = rvl_core::SITE_KIND_EMISSION.into();
        let f = propagate(
            &s,
            &cache(vec![Mechanism::Context], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(
            f.verdict,
            Verdict::NotApplicable,
            "an emission point is not a client-call surface: {}",
            f.reason
        );
        assert!(
            f.reason.contains("emission"),
            "the reason must name the routing: {}",
            f.reason
        );
    }

    #[test]
    fn complete_search_with_no_bound_is_a_violation() {
        let f = propagate(
            &site(),
            &cache(vec![Mechanism::Context], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates);
        assert!(f.reason.contains("complete"));
    }

    fn client_cfg(bounds: Bounds) -> ConfigSpec {
        ConfigSpec {
            type_name: "db.Pool".into(),
            bounds,
            scope: Scope::ThisClient,
            confidence: 0.9,
            rationale: String::new(),
            fields: vec![],
            default_bound: DefaultBound::Unknown,
            unbounded_sentinels: vec![],
            declared: false,
            family: None,
        }
    }

    #[test]
    fn client_config_exact_bare_type_abstains_instead_of_satisfying() {
        // The call's own client_type carries a whole-call this_client config
        // and there is no per-site construction. This used to SATISFY on the
        // exact type match alone, which is the this change false negative: the
        // spec names no field, so nothing at the site can show whether the
        // bound the spec has in mind was ever set. It now abstains, naming
        // what the spec is missing, so the site routes to a spec author
        // instead of passing on a claim nothing can check.
        let f = propagate(
            &site(),
            &cache(
                vec![Mechanism::ClientConfig],
                vec![client_cfg(Bounds::WholeCall)],
            ),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
        assert!(
            f.reason.contains("names no bounding field"),
            "the reason must say what the spec is missing: {}",
            f.reason
        );
    }

    // --- field evidence for client configs ---

    /// The API half of the repro: `net/http.Client.Do`, bounded by client
    /// config, over whatever config specs the caller names.
    fn http_do_cache(configs: Vec<ConfigSpec>) -> SpecCache {
        SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: "net/http.Client".into(),
                method: "Do".into(),
                blocking: Blocking::Yes,
                bounded_by: vec![Mechanism::ClientConfig],
                confidence: 0.95,
                rationale: String::new(),
                site_count: 1,
                site_kinds: vec![],
                unbounded_sentinels: vec![],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family: None,
                capacity_arg: None,
            }],
            configs,
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        })
    }

    fn http_client_cfg(bounds: Bounds, fields: &[&str]) -> ConfigSpec {
        ConfigSpec {
            type_name: "net/http.Client".into(),
            bounds,
            scope: Scope::ThisClient,
            confidence: 1.0,
            rationale:
                "net/http.Client has a Timeout field that bounds the entire HTTP request end-to-end"
                    .into(),
            fields: fields.iter().map(|f| f.to_string()).collect(),
            default_bound: DefaultBound::Unknown,
            unbounded_sentinels: vec![],
            declared: false,
            family: None,
        }
    }

    /// A `c.Do(req)` site whose only construction is the literal `source`,
    /// exactly as goindex puts it on the wire: the construction's symbol is
    /// the TYPE, never a field name, and the field evidence, if any, is the
    /// literal's text.
    fn http_do_site(source: &str) -> Site {
        Site {
            file_path: "main.go".into(),
            line_number: 7,
            method: "Do".into(),
            client_type: "net/http.Client".into(),
            snippet: "c.Do(req)".into(),
            client_construction: vec![Snippet {
                file: "main.go".into(),
                line: 6,
                symbol: "net/http.Client".into(),
                source: source.into(),
            }],
            ..Default::default()
        }
    }

    fn scoped(mut s: Site, scope: &str) -> Site {
        s.client_construction_scope = scope.into();
        s
    }

    #[test]
    fn an_untraced_bounded_construction_abstains_never_satisfies() {
        // One bounded client elsewhere in the repo must not vouch for a call
        // whose own receiver goindex could not trace.
        let f = propagate(
            &scoped(
                http_do_site("http.Client{Timeout: 5 * time.Second}"),
                rvl_core::CONSTRUCTION_SCOPE_TYPE,
            ),
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
        assert!(f.reason.contains("not traced"), "{}", f.reason);
    }

    #[test]
    fn a_traced_bounded_construction_satisfies() {
        let f = propagate(
            &scoped(
                http_do_site("http.Client{Timeout: 5 * time.Second}"),
                rvl_core::CONSTRUCTION_SCOPE_RECEIVER,
            ),
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
    }

    #[test]
    fn a_traced_unbounded_client_is_not_rescued_by_family_broadening() {
        // The repo bounds some other HTTP client; this call's own client is
        // http.Client{}, and the retriever says so.
        let client = HashMap::from([(Family::Http, ServedBound::Agreed(Bounds::WholeCall))]);
        let f = propagate(
            &scoped(
                http_do_site("http.Client{}"),
                rvl_core::CONSTRUCTION_SCOPE_RECEIVER,
            ),
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &client,
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
    }

    #[test]
    fn a_traced_library_value_with_no_construction_violates() {
        // http.DefaultClient: traced, and nothing in the repo configures it.
        let mut s = scoped(http_do_site(""), rvl_core::CONSTRUCTION_SCOPE_RECEIVER);
        s.client_construction.clear();
        let client = HashMap::from([(Family::Http, ServedBound::Agreed(Bounds::WholeCall))]);
        let f = propagate(
            &s,
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &client,
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
    }

    #[test]
    fn untraced_family_broadening_abstains_never_satisfies() {
        let mut s = scoped(http_do_site(""), rvl_core::CONSTRUCTION_SCOPE_TYPE);
        s.client_construction.clear();
        let client = HashMap::from([(Family::Http, ServedBound::Agreed(Bounds::WholeCall))]);
        let f = propagate(
            &s,
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &client,
        );
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
        assert!(f.reason.contains("not traced"), "{}", f.reason);
    }

    #[test]
    fn a_client_built_outside_the_repo_abstains_never_violates() {
        // The receiver was traced to a dependency's call result: no
        // construction is readable, and that is not evidence of no bound.
        let mut s = scoped(http_do_site(""), rvl_core::CONSTRUCTION_SCOPE_UNRESOLVED);
        s.client_construction.clear();
        // Another HTTP client the repo bounds says nothing about this one.
        let client = HashMap::from([(Family::Http, ServedBound::Agreed(Bounds::WholeCall))]);
        let f = propagate(
            &s,
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &client,
        );
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
        assert!(f.reason.contains("outside this repository"), "{}", f.reason);
    }

    #[test]
    fn a_deadline_in_scope_bounds_a_client_built_outside_the_repo() {
        let mut s = scoped(http_do_site(""), rvl_core::CONSTRUCTION_SCOPE_UNRESOLVED);
        s.client_construction.clear();
        s.enclosing_function_body =
            "ctx, cancel := context.WithTimeout(ctx, time.Second)\nc.Do(req)".into();
        let f = propagate(
            &s,
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
    }

    #[test]
    fn an_untraced_sentinel_abstains_never_violates() {
        // Timeout: 0 on some other client of the type says nothing about this one.
        let mut cfg = http_client_cfg(Bounds::WholeCall, &["Timeout"]);
        cfg.unbounded_sentinels = vec!["0".into()];
        let f = propagate(
            &scoped(
                http_do_site("http.Client{Timeout: 0}"),
                rvl_core::CONSTRUCTION_SCOPE_TYPE,
            ),
            &http_do_cache(vec![cfg]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
    }

    #[test]
    fn an_empty_client_literal_never_satisfies_a_bare_type_config() {
        // THE this change repro: `&http.Client{}` blocks forever, and the served
        // spec keyed on the bare type credited it whole-call twice over
        // ("client config net/http.Client; client config net/http.Client").
        let f = propagate(
            &http_do_site("http.Client{}"),
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &[])]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_ne!(f.verdict, Verdict::Satisfies, "{}", f.reason);
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
        assert_eq!(
            f.reason,
            "client config net/http.Client names no bounding field or default"
        );
    }

    #[test]
    fn a_type_bounded_by_default_satisfies_on_the_bare_type() {
        // System.Net.Http.HttpClient enforces a 100s Timeout unless it is
        // explicitly disabled: constructing the type is the evidence, and
        // the spec says so in `default_bound` rather than in prose.
        let mut by_default = http_client_cfg(Bounds::WholeCall, &[]);
        by_default.type_name = "System.Net.Http.HttpClient".into();
        by_default.default_bound = DefaultBound::Seconds {
            seconds: 100.0,
            attempts: 1,
        };
        let mut s = http_do_site("new HttpClient()");
        s.client_type = "System.Net.Http.HttpClient".into();
        s.client_construction[0].symbol = "System.Net.Http.HttpClient".into();
        let mut cache = http_do_cache(vec![by_default]);
        cache.merge(SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: "System.Net.Http.HttpClient".into(),
                method: "Do".into(),
                blocking: Blocking::Yes,
                bounded_by: vec![Mechanism::ClientConfig],
                confidence: 0.95,
                rationale: String::new(),
                site_count: 1,
                site_kinds: vec![],
                unbounded_sentinels: vec![],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family: None,
                capacity_arg: None,
            }],
            configs: vec![],
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        }));
        let f = propagate(&s, &cache, &ServedBound::None, &HashMap::new());
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
        assert_eq!(
            f.reason,
            "client config System.Net.Http.HttpClient bounds by default (100s)"
        );
    }

    #[test]
    fn a_bare_type_config_abstains_even_when_the_literal_sets_the_field() {
        // Without the spec naming its field, the propagator has no way to
        // know that `Timeout` is the bound and `Transport` is not: that is
        // library knowledge and it stays in the spec. The site abstains until
        // the spec is re-authored with `fields`; it never guesses from text.
        let f = propagate(
            &http_do_site("http.Client{Timeout: 10 * time.Second}"),
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &[])]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
    }

    #[test]
    fn a_config_naming_the_field_satisfies_when_a_construction_sets_it() {
        let f = propagate(
            &http_do_site("http.Client{Timeout: 10 * time.Second}"),
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
        assert!(
            f.reason.contains("Timeout") && f.reason.contains("main.go:6"),
            "the reason must cite the field and where it was set: {}",
            f.reason
        );
    }

    #[test]
    fn a_field_level_construction_symbol_is_field_evidence() {
        // A retriever that emits the field itself as a construction snippet
        // (symbol = field name) is read the same way as one that emits the
        // literal's text.
        let mut s = http_do_site("http.Client{}");
        s.client_construction.push(Snippet {
            file: "main.go".into(),
            line: 6,
            symbol: "Timeout".into(),
            source: "10 * time.Second".into(),
        });
        let f = propagate(
            &s,
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
    }

    #[test]
    fn a_config_naming_the_field_violates_when_no_construction_sets_it() {
        // With the spec naming `Timeout`, an empty literal is the absence the
        // search was complete enough to assert: the field is not there.
        let f = propagate(
            &http_do_site("http.Client{}"),
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
    }

    #[test]
    fn a_phase_only_field_bounds_only_a_phase() {
        // The transport's ResponseHeaderTimeout is set and the client's
        // Timeout is not: the response body read is unbounded, so this is
        // the phase-only violation, not a whole-call pass.
        let mut s = http_do_site("http.Client{Transport: tr}");
        s.client_construction.push(Snippet {
            file: "main.go".into(),
            line: 5,
            symbol: "net/http.Transport".into(),
            source: "http.Transport{ResponseHeaderTimeout: 5 * time.Second}".into(),
        });
        let f = propagate(
            &s,
            &http_do_cache(vec![
                http_client_cfg(Bounds::WholeCall, &["Timeout"]),
                ConfigSpec {
                    type_name: "net/http.Transport".into(),
                    bounds: Bounds::PhaseOnly,
                    scope: Scope::ThisClient,
                    confidence: 0.9,
                    rationale: String::new(),
                    fields: vec!["ResponseHeaderTimeout".into()],
                    default_bound: DefaultBound::Unknown,
                    unbounded_sentinels: vec![],
                    declared: false,
                    family: None,
                },
            ]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
        assert!(
            f.reason.contains("only phase") && f.reason.contains("ResponseHeaderTimeout"),
            "{}",
            f.reason
        );
    }

    #[test]
    fn a_declared_bound_still_satisfies_without_field_evidence() {
        // A `.revelara.yaml` declaration is an operator's claim about the
        // type as deployed, not about a field. It keeps satisfying unchanged
        // and its reason keeps the policy provenance.
        let mut declared = http_client_cfg(Bounds::WholeCall, &[]);
        declared.declared = true;
        declared.rationale = "declared in .revelara.yaml: egress proxy enforces 30s".into();
        let f = propagate(
            &http_do_site("http.Client{}"),
            &http_do_cache(vec![declared]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
        assert!(
            f.reason.contains("declared in .revelara.yaml"),
            "{}",
            f.reason
        );
    }

    #[test]
    fn a_bare_type_config_is_not_rescued_by_family_broadening() {
        // An exact-type spec the lane cannot check is not "no exact bound
        // found": broadening from the family would let the same bare spec
        // back in through the side door.
        let client = HashMap::from([(Family::Http, ServedBound::Agreed(Bounds::WholeCall))]);
        let f = propagate(
            &http_do_site("http.Client{}"),
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &[])]),
            &ServedBound::None,
            &client,
        );
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
    }

    #[test]
    fn construction_sets_field_reads_the_shapes_the_retrievers_emit() {
        let src = |s: &str| Snippet {
            source: s.into(),
            ..Default::default()
        };
        // Set: a Go struct-literal key, a Go assignment, a Python keyword
        // argument, a TS object-literal key, a Java builder call.
        for s in [
            "http.Client{Timeout: 10 * time.Second}",
            "http.Client{\n\tTransport: tr,\n\tTimeout:   5 * time.Second,\n}",
            "c.Timeout = 5 * time.Second",
            "requests.Session(Timeout=5)",
            "axios.create({ Timeout: 5000 })",
            "HttpClient.newBuilder().Timeout(Duration.ofSeconds(5))",
        ] {
            assert!(construction_sets_field(&src(s), "Timeout"), "{s}");
        }
        // Not set: a different field with the name inside it, a comparison, a
        // local `:=`, a path, a bare mention, and an empty literal.
        for s in [
            "http.Client{ReadTimeout: 5 * time.Second}",
            "http.Client{Timeouts: cfg}",
            "if c.Timeout == 0 { return }",
            "Timeout := 5 * time.Second",
            "Timeout::Default",
            "// Timeout is configured elsewhere",
            "http.Client{}",
        ] {
            assert!(!construction_sets_field(&src(s), "Timeout"), "{s}");
        }
        // Not set: a field of a NESTED literal or argument list belongs to
        // the nested type. The Go dialer idiom sets only a dial timeout and
        // blocks forever on a slow body read; crediting it as the client's
        // `Timeout` is the false negative this lane exists to close.
        for s in [
            "http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 30 * time.Second}).DialContext}}",
            "http.Client{\n\tTransport: &http.Transport{\n\t\tDial: (&net.Dialer{\n\t\t\tTimeout: 30 * time.Second,\n\t\t}).Dial,\n\t},\n}",
            "axios.create({ httpsAgent: new Agent({ Timeout: 1 }) })",
            "httpx.Client(transport=Transport(Timeout=5))",
        ] {
            assert!(!construction_sets_field(&src(s), "Timeout"), "{s}");
        }
        // Still set: the client's own field beside a nested literal.
        assert!(construction_sets_field(
            &src("http.Client{Transport: &http.Transport{DialContext: d.DialContext}, Timeout: 10 * time.Second}"),
            "Timeout"
        ));
        // A field-level snippet names the field in its symbol.
        assert!(construction_sets_field(
            &Snippet {
                symbol: "Timeout".into(),
                ..Default::default()
            },
            "Timeout"
        ));
    }

    #[test]
    fn field_set_value_reads_the_value_a_construction_gives_the_field() {
        let src = |s: &str| Snippet {
            source: s.into(),
            ..Default::default()
        };
        for (s, want) in [
            ("http.Client{Timeout: 0}", "0"),
            ("http.Client{Timeout: time.Duration(0)}", "time.Duration(0)"),
            (
                "http.Client{\n\tTransport: tr,\n\tTimeout:   5 * time.Second,\n}",
                "5 * time.Second",
            ),
            ("c.Timeout = 5 * time.Second", "5 * time.Second"),
            ("requests.Session(Timeout=None)", "None"),
            ("axios.create({ Timeout: 5000 })", "5000"),
            (
                "HttpClient.newBuilder().Timeout(Duration.ZERO)",
                "Duration.ZERO",
            ),
        ] {
            assert_eq!(
                field_set_value(&src(s), "Timeout").as_deref(),
                Some(want),
                "{s}"
            );
        }
        assert_eq!(field_set_value(&src("http.Client{}"), "Timeout"), None);
        // A field-level snippet sets the field but carries no value.
        assert_eq!(
            field_set_value(
                &Snippet {
                    symbol: "Timeout".into(),
                    ..Default::default()
                },
                "Timeout"
            )
            .as_deref(),
            Some("")
        );
    }

    #[test]
    fn a_field_set_to_a_declared_unbounded_sentinel_violates_instead_of_satisfying() {
        // `http.Client{Timeout: 0}` is Go for "no timeout": the author wrote
        // the value that turns the bound off. Same principle as the CallArg
        // lane: a resolved sentinel is positive evidence of
        // unboundedness, decided as a violation with the value cited.
        let mut spec = http_client_cfg(Bounds::WholeCall, &["Timeout"]);
        spec.unbounded_sentinels = vec!["0".into()];
        let f = propagate(
            &http_do_site("http.Client{Timeout: 0}"),
            &http_do_cache(vec![spec]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
        assert!(
            f.reason.contains("Timeout")
                && f.reason.contains("sentinel")
                && f.reason.contains("main.go:6"),
            "the reason must cite the field, the sentinel and where it was set: {}",
            f.reason
        );
    }

    #[test]
    fn a_sentinel_valued_field_is_outweighed_by_a_bounded_construction_of_the_same_type() {
        // goindex attaches every construction of the type to the site. One
        // literal turning the bound off beside one setting it is read the way
        // every other mechanism is: a whole-call bound found anywhere wins.
        let mut spec = http_client_cfg(Bounds::WholeCall, &["Timeout"]);
        spec.unbounded_sentinels = vec!["0".into()];
        let mut s = http_do_site("http.Client{Timeout: 0}");
        s.client_construction.push(Snippet {
            file: "other.go".into(),
            line: 3,
            symbol: "net/http.Client".into(),
            source: "http.Client{Timeout: 10 * time.Second}".into(),
        });
        let f = propagate(
            &s,
            &http_do_cache(vec![spec]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
        assert!(f.reason.contains("other.go:3"), "{}", f.reason);
    }

    #[test]
    fn a_sentinel_valued_field_is_not_rescued_by_family_broadening() {
        // The repo-level family bound is built from which fields a literal
        // sets, not their values, so the same `Timeout: 0` literal reads as
        // "sets Timeout" there. An exact field switched off is an exact
        // answer, and broadening past it would re-credit the literal.
        let mut spec = http_client_cfg(Bounds::WholeCall, &["Timeout"]);
        spec.unbounded_sentinels = vec!["0".into()];
        let client = HashMap::from([(Family::Http, ServedBound::Agreed(Bounds::WholeCall))]);
        let f = propagate(
            &http_do_site("http.Client{Timeout: 0}"),
            &http_do_cache(vec![spec]),
            &ServedBound::None,
            &client,
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
    }

    #[test]
    fn an_undeclared_config_sentinel_still_credits_the_set_field() {
        // The parity half: a spec that declares no sentinels credits any set
        // value, exactly as it did before the field existed. The gap is the
        // spec author's to close, never guessed here.
        let f = propagate(
            &http_do_site("http.Client{Timeout: 0}"),
            &http_do_cache(vec![http_client_cfg(Bounds::WholeCall, &["Timeout"])]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
    }

    #[test]
    fn a_bare_type_config_matched_through_a_construction_abstains_too() {
        // Path (a): the spec is reached through the construction's symbol,
        // not the call's client_type. Same shape, same answer.
        let mut s = site();
        s.client_construction = vec![Snippet {
            symbol: "net/http.Client".into(),
            source: "http.Client{}".into(),
            ..Default::default()
        }];
        let f = propagate(
            &s,
            &cache(
                vec![Mechanism::ClientConfig],
                vec![http_client_cfg(Bounds::WholeCall, &[])],
            ),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
    }

    // A ClientConfig-bounded call on a recognised DB client type, no exact config.
    fn db_call() -> (Site, SpecCache) {
        let cache = SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: "typeorm.QueryRunner".into(),
                method: "query".into(),
                blocking: Blocking::Yes,
                bounded_by: vec![Mechanism::ClientConfig],
                confidence: 0.9,
                rationale: String::new(),
                site_count: 1,
                site_kinds: vec![],
                unbounded_sentinels: vec![],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family: None,
                capacity_arg: None,
            }],
            configs: vec![],
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        });
        let site = Site {
            file_path: "a.ts".into(),
            line_number: 1,
            method: "query".into(),
            client_type: "typeorm.QueryRunner".into(),
            ..Default::default()
        };
        (site, cache)
    }

    #[test]
    fn family_broadening_satisfies_within_the_same_family() {
        // A DB call is broadened by the Database family's single whole-call bound.
        let (s, cache) = db_call();
        let client = HashMap::from([(Family::Database, ServedBound::Agreed(Bounds::WholeCall))]);
        let f = propagate(&s, &cache, &ServedBound::None, &client);
        assert_eq!(f.verdict, Verdict::Satisfies);
    }

    // A ClientConfig-bounded call on a type the keyword classifier misses.
    fn untyped_db_call(family: Option<Family>) -> (Site, SpecCache) {
        let (mut site, _) = db_call();
        site.client_type = "orm.Repository".into();
        let cache = SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: "orm.Repository".into(),
                method: "query".into(),
                blocking: Blocking::Yes,
                bounded_by: vec![Mechanism::ClientConfig],
                confidence: 0.9,
                rationale: String::new(),
                site_count: 1,
                site_kinds: vec![],
                unbounded_sentinels: vec![],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family,
                capacity_arg: None,
            }],
            ..Default::default()
        });
        (site, cache)
    }

    #[test]
    fn an_authored_family_broadens_a_call_the_keywords_miss() {
        let client = HashMap::from([(Family::Database, ServedBound::Agreed(Bounds::WholeCall))]);
        // Untagged, a bare `Repository` has no family: still a finding.
        let (s, cache) = untyped_db_call(None);
        assert_eq!(
            propagate(&s, &cache, &ServedBound::None, &client).verdict,
            Verdict::Violates
        );
        // Tagged `database`, the Database family's bound reaches it.
        let (s, cache) = untyped_db_call(Some(Family::Database));
        let f = propagate(&s, &cache, &ServedBound::None, &client);
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
    }

    #[test]
    fn an_authored_family_keeps_the_immich_guard() {
        // The tag names ONE family; another family's bound still masks nothing.
        let (s, cache) = untyped_db_call(Some(Family::Database));
        let client = HashMap::from([(Family::Http, ServedBound::Agreed(Bounds::WholeCall))]);
        assert_eq!(
            propagate(&s, &cache, &ServedBound::None, &client).verdict,
            Verdict::Violates
        );
    }

    #[test]
    fn family_broadening_never_crosses_families_the_immich_guard() {
        // THE cross-family false-negative guard: a DB call must NOT be
        // satisfied by an HTTP client's whole-call timeout.
        let (s, cache) = db_call();
        let client = HashMap::from([(Family::Http, ServedBound::Agreed(Bounds::WholeCall))]);
        let f = propagate(&s, &cache, &ServedBound::None, &client);
        assert_eq!(f.verdict, Verdict::Violates);
    }

    #[test]
    fn family_conflict_abstains_never_guesses() {
        let (s, cache) = db_call();
        let client = HashMap::from([(
            Family::Database,
            ServedBound::Conflict(vec!["a".into(), "b".into()]),
        )]);
        let f = propagate(&s, &cache, &ServedBound::None, &client);
        assert_eq!(f.verdict, Verdict::Abstain);
    }

    #[test]
    fn client_config_with_no_bound_still_violates_the_soundness_guard() {
        // THE false-negative guard: a client_config-bounded call with no exact
        // config must NOT be silently satisfied.
        let f = propagate(
            &site(),
            &cache(vec![Mechanism::ClientConfig], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates);
    }

    #[test]
    fn truncated_search_abstains_instead_of_asserting() {
        let mut s = site();
        s.provenance = Provenance {
            hit_caller_budget: true,
            ..Default::default()
        };
        let f = propagate(
            &s,
            &cache(vec![Mechanism::Context], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(
            f.verdict,
            Verdict::Abstain,
            "absence is only evidence when the search was complete"
        );
    }

    #[test]
    fn body_presence_of_a_deadline_still_decides_nothing() {
        // The regression this guards: both callers CONTAIN a WithTimeout and
        // neither passes it here. Only the dataflow counts may move a verdict.
        let mut s = site();
        s.provenance = Provenance {
            ancestors_traced: 2,
            ancestors_with_deadline: 2,
            direct_callers: 2,
            direct_callers_passing_bounded_ctx: 0,
            enclosing_takes_context: true,
            ..Default::default()
        };
        assert_eq!(
            propagate(
                &s,
                &cache(vec![Mechanism::Context], vec![]),
                &ServedBound::None,
                &HashMap::new()
            )
            .verdict,
            Verdict::Violates
        );
    }

    #[test]
    fn dataflow_confirmed_bounded_ctx_satisfies() {
        let mut s = site();
        s.provenance = Provenance {
            direct_callers: 3,
            direct_callers_passing_bounded_ctx: 3,
            ..Default::default()
        };
        assert_eq!(
            propagate(
                &s,
                &cache(vec![Mechanism::Context], vec![]),
                &ServedBound::None,
                &HashMap::new()
            )
            .verdict,
            Verdict::Satisfies
        );
    }

    #[test]
    fn one_unbounded_path_among_several_is_not_a_pass() {
        let mut s = site();
        s.provenance = Provenance {
            direct_callers: 4,
            direct_callers_passing_bounded_ctx: 3,
            ..Default::default()
        };
        let f = propagate(
            &s,
            &cache(vec![Mechanism::Context], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates);
        assert!(f.reason.contains("1 of 4"));
    }

    #[test]
    fn deadline_in_a_callee_counts_the_same_as_one_in_a_caller() {
        let mut s = site();
        s.callees = vec![Snippet {
            source: "ctx, cancel := context.WithTimeout(ctx, d)".into(),
            ..Default::default()
        }];
        let f = propagate(
            &s,
            &cache(vec![Mechanism::Context], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies);
    }

    #[test]
    fn a_const_timeout_arg_carries_its_resolved_value_into_the_reason() {
        // Schema v2 evidence: the retriever resolved the timeout argument's
        // VALUE, so the finding cites it with provenance (config-lane
        // resolved-value principle) instead of a bare substring claim.
        let mut s = site();
        s.snippet = "pool.Query(sql, timeout=DEFAULT_TIMEOUT)".into();
        s.const_args = vec![ConstArg {
            index: 1,
            name: "timeout".into(),
            value: "5".into(),
            how: "named_constant".into(),
        }];
        let f = propagate(
            &s,
            &cache(vec![Mechanism::CallArg], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies);
        assert!(
            f.reason.contains("timeout=5") && f.reason.contains("named_constant"),
            "the reason must cite the resolved value and how it was determined: {}",
            f.reason
        );
    }

    /// A site whose call carries a resolved `timeout=None`.
    fn sentinel_site() -> Site {
        let mut s = site();
        s.snippet = "requests.get(url, timeout=None)".into();
        s.const_args = vec![ConstArg {
            index: 1,
            name: "timeout".into(),
            value: "None".into(),
            how: "literal".into(),
        }];
        s
    }

    #[test]
    fn a_resolved_unbounded_sentinel_violates_instead_of_satisfying() {
        // an earlier change, THE false-pass this issue exists for: requests'
        // timeout=None blocks forever, so a resolved sentinel value must not
        // credit a bound. It VIOLATES rather than abstains because a resolved
        // sentinel is positive evidence of unboundedness -- the author
        // explicitly turned the bound off -- not absence of evidence.
        let f = propagate(
            &sentinel_site(),
            &cache_with_sentinels(vec![Mechanism::CallArg], vec![], vec!["None".into()]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(
            f.verdict,
            Verdict::Violates,
            "a declared unbounded sentinel must never satisfy: {}",
            f.reason
        );
        assert!(
            f.reason.contains("timeout=None") && f.reason.contains("literal"),
            "the reason must cite the resolved value and how it was determined: {}",
            f.reason
        );
    }

    #[test]
    fn an_undeclared_sentinel_value_still_satisfies_the_parity_guard() {
        // The compatibility half of the pair above: the SAME site under a spec
        // that declares no sentinels -- every spec authored before this field
        // existed -- behaves exactly as it did, so the new field changes
        // nothing until someone declares knowledge.
        let f = propagate(
            &sentinel_site(),
            &cache(vec![Mechanism::CallArg], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(
            f.verdict,
            Verdict::Satisfies,
            "undeclared sentinels must leave the call-arg mechanism untouched: {}",
            f.reason
        );
    }

    #[test]
    fn a_sentinel_in_snippet_text_violates_through_the_v1_fallback() {
        // The substring fallback carried the identical false pass: with no
        // const_args to consume, `timeout=0` text credited a bound. It is now
        // gated on the same spec knowledge, with weaker provenance named in
        // the reason.
        let mut s = site();
        s.snippet = "pool.Query(sql, timeout=0)".into();
        let f = propagate(
            &s,
            &cache_with_sentinels(vec![Mechanism::CallArg], vec![], vec!["0".into()]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
        assert!(
            f.reason.contains("timeout=0") && f.reason.contains("snippet text"),
            "the reason must cite the value and its weaker provenance: {}",
            f.reason
        );
    }

    #[test]
    fn a_colon_separated_sentinel_option_is_read_the_same_way() {
        // The TypeScript/option-object idiom (`{ timeout: 0 }`) reaches the
        // fallback as `timeout:` text, and must not credit a bound either.
        let mut s = site();
        s.snippet = "queue.add('rebuild', data, { timeout: 0 })".into();
        let f = propagate(
            &s,
            &cache_with_sentinels(vec![Mechanism::CallArg], vec![], vec!["0".into()]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
        assert!(f.reason.contains("timeout=0"), "{}", f.reason);
    }

    #[test]
    fn a_non_sentinel_value_still_satisfies_under_a_sentinel_declaring_spec() {
        // Declaring sentinels must not turn the mechanism off: a real timeout
        // still bounds the call, and still cites its resolved value.
        let mut s = sentinel_site();
        s.const_args[0].value = "5".into();
        let f = propagate(
            &s,
            &cache_with_sentinels(
                vec![Mechanism::CallArg],
                vec![],
                vec!["None".into(), "0".into()],
            ),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
        assert!(f.reason.contains("timeout=5"), "{}", f.reason);
    }

    #[test]
    fn an_unresolved_timeout_value_abstains_rather_than_guessing() {
        // The other half of the resolved/unknown distinction: the retriever
        // reported the argument but no value, on an API where some values mean
        // no bound. Neither "bounded" nor "unbounded" is supported by that, so
        // the site routes to a human instead of either.
        let mut s = sentinel_site();
        s.const_args[0].value = String::new();
        s.const_args[0].how = "unresolved".into();
        let f = propagate(
            &s,
            &cache_with_sentinels(vec![Mechanism::CallArg], vec![], vec!["None".into()]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(
            f.verdict,
            Verdict::Abstain,
            "an unknown value is ignorance, not evidence: {}",
            f.reason
        );
        assert!(f.reason.contains("did not resolve"), "{}", f.reason);
    }

    /// The v1 fallback over one snippet, under a spec declaring `sentinels`.
    fn fallback(snippet: &str, sentinels: &[&str]) -> Finding {
        let mut s = site();
        s.snippet = snippet.into();
        propagate(
            &s,
            &cache_with_sentinels(
                vec![Mechanism::CallArg],
                vec![],
                sentinels.iter().map(|v| v.to_string()).collect(),
            ),
            &ServedBound::None,
            &HashMap::new(),
        )
    }

    #[test]
    fn a_non_constant_timeout_argument_abstains_under_a_sentinel_declaring_spec() {
        // an earlier change: `timeout=self.timeout` is a name, not a value. On an
        // API where some values of that argument mean no bound, a value the
        // lane cannot see is undecidable, so it routes to a human like the
        // unfolded const_arg does -- and never to a violation.
        for snippet in [
            "pool.Query(sql, timeout=self.timeout)",
            "queue.add('rebuild', data, { timeout: opts.t })",
            "pool.Query(sql, timeout=get_timeout())",
            "pool.Query(sql, timeout=)",
        ] {
            let f = fallback(snippet, &["None", "0"]);
            assert_eq!(f.verdict, Verdict::Abstain, "{snippet}: {}", f.reason);
            assert!(f.reason.contains("did not resolve"), "{}", f.reason);
        }
    }

    #[test]
    fn a_non_constant_timeout_argument_still_satisfies_without_declared_sentinels() {
        // The parity guard: a spec that declares no sentinels says no value of
        // the argument turns the bound off, so the v1 heuristic is untouched.
        let f = fallback("pool.Query(sql, timeout=self.timeout)", &[]);
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
    }

    #[test]
    fn a_literal_timeout_in_snippet_text_still_satisfies_under_a_sentinel_declaring_spec() {
        // TypeScript reports no keyword names, so `{ timeout: 5000 }` only ever
        // reaches the fallback. Text that shows a real value is a bound.
        for snippet in [
            "queue.add('rebuild', data, { timeout: 5000 })",
            "pool.Query(sql, timeout=2.5)",
            "pool.Query(sql, timeout=(3, 10))",
            "pool.Query(sql, timeout='5s')",
        ] {
            let f = fallback(snippet, &["None", "0"]);
            assert_eq!(f.verdict, Verdict::Satisfies, "{snippet}: {}", f.reason);
        }
    }

    #[test]
    fn an_independent_bound_outranks_a_non_constant_timeout_argument() {
        let mut s = site();
        s.snippet = "pool.Query(sql, timeout=self.timeout)".into();
        s.enclosing_function_body =
            "@shared_task(time_limit=120)\ndef sync():\n    pool.Query(sql, timeout=self.timeout)"
                .into();
        let f = propagate(
            &s,
            &cache_with_sentinels(vec![Mechanism::CallArg], vec![], vec!["None".into()]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
    }

    #[test]
    fn an_independent_bound_outranks_a_sentinel_no_false_positive() {
        // A sentinel says the call's OWN timeout is off, not that nothing
        // bounds the call. `requests.get(timeout=None)` inside
        // @shared_task(time_limit=120) is killed at 120s, so reporting a
        // violation there would be a false positive on a bounded call.
        let mut s = sentinel_site();
        s.enclosing_function_body =
            "@shared_task(time_limit=120)\ndef sync():\n    requests.get(url, timeout=None)".into();
        let f = propagate(
            &s,
            &cache_with_sentinels(vec![Mechanism::CallArg], vec![], vec!["None".into()]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(
            f.verdict,
            Verdict::Satisfies,
            "an ambient whole-call bound still bounds the call: {}",
            f.reason
        );
    }

    #[test]
    fn a_sentinel_does_not_override_an_admitted_blind_spot() {
        // Conflicting client-config specs mean the lane cannot see whether an
        // independent whole-call bound exists. Asserting a violation on top of
        // that would claim more than the evidence supports, so the conflict
        // abstention still wins and the human resolves the conflict first.
        let mut s = sentinel_site();
        s.client_type = "typeorm.QueryRunner".into();
        s.method = "query".into();
        let specs = SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: "typeorm.QueryRunner".into(),
                method: "query".into(),
                blocking: Blocking::Yes,
                bounded_by: vec![Mechanism::CallArg, Mechanism::ClientConfig],
                confidence: 0.9,
                rationale: String::new(),
                site_count: 1,
                site_kinds: vec![],
                unbounded_sentinels: vec!["None".into()],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family: None,
                capacity_arg: None,
            }],
            configs: vec![],
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        });
        let client = HashMap::from([(
            Family::Database,
            ServedBound::Conflict(vec!["a".into(), "b".into()]),
        )]);
        let f = propagate(&s, &specs, &ServedBound::None, &client);
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
    }

    #[test]
    fn a_positional_const_arg_without_a_name_is_not_credited_as_a_timeout() {
        // A bare positional constant says nothing about BEING a timeout —
        // only the spec knows the API's signature. Without a timeout-ish
        // keyword name (and no timeout text in the snippet) CallArg finds
        // nothing.
        let mut s = site();
        s.snippet = "pool.Query(sql, 5)".into();
        s.const_args = vec![ConstArg {
            index: 1,
            name: String::new(),
            value: "5".into(),
            how: "literal".into(),
        }];
        let f = propagate(
            &s,
            &cache(vec![Mechanism::CallArg], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates);
    }

    #[test]
    fn an_api_specific_mechanism_the_spec_omits_is_never_searched_for() {
        // call_arg is API-specific: only the spec knows whether this API takes
        // a timeout argument, so a timeout-looking argument must not be
        // credited when the spec does not list it. This is what stops
        // propagation inventing bounds.
        let mut s = site();
        s.snippet = "pool.Query(sql, timeout=5)".into();
        let f = propagate(
            &s,
            &cache(vec![Mechanism::ClientConfig], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Violates);
    }

    #[test]
    fn ambient_bounds_apply_even_when_the_spec_omits_them() {
        // A DB call inside @shared_task(time_limit=120) is bounded whether or
        // not the DB API's spec mentions decorators: the bound belongs to the
        // site's context, not to the callee.
        let mut s = site();
        s.enclosing_function_body =
            "@shared_task(time_limit=120)\ndef build():\n    pool.Query(q)".into();
        let f = propagate(
            &s,
            &cache(vec![Mechanism::ClientConfig], vec![]),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies);
    }

    #[test]
    fn phase_only_client_config_is_a_violation_not_a_pass() {
        let mut s = site();
        s.client_construction = vec![Snippet {
            symbol: "redis.Options".into(),
            ..Default::default()
        }];
        let specs = cache(
            vec![Mechanism::ClientConfig],
            vec![ConfigSpec {
                type_name: "redis.Options".into(),
                bounds: Bounds::PhaseOnly,
                scope: Scope::ThisClient,
                confidence: 0.9,
                rationale: String::new(),
                fields: vec![],
                default_bound: DefaultBound::Unknown,
                unbounded_sentinels: vec![],
                declared: false,
                family: None,
            }],
        );
        let f = propagate(&s, &specs, &ServedBound::None, &HashMap::new());
        assert_eq!(f.verdict, Verdict::Violates);
        assert!(f.reason.contains("phase"));
    }

    #[test]
    fn a_bounding_decorator_satisfies_when_the_spec_allows_it() {
        // @shared_task(time_limit=120) bounds every call in the task.
        let mut s = site();
        s.enclosing_function_body =
            "@shared_task(time_limit=120)\ndef build_report():\n    db.query()".into();
        let specs = cache(vec![Mechanism::Decorator], vec![]);
        assert_eq!(
            propagate(&s, &specs, &ServedBound::None, &HashMap::new()).verdict,
            Verdict::Satisfies
        );
    }

    /// The Decorator-mechanism cache plus a celery decorator spec declaring
    /// `0` and `None` as the values that switch a task's limit off.
    fn cache_with_celery_decorator_spec() -> SpecCache {
        let mut specs = cache(vec![Mechanism::Decorator], vec![]);
        specs.merge(SpecCache::from_file(SpecFile {
            decorators: vec![DecoratorSpec {
                identity: "celery.shared_task".into(),
                names: vec!["shared_task".into(), "task".into()],
                unbounded_sentinels: vec!["0".into(), "None".into()],
                confidence: 0.9,
                rationale: String::new(),
            }],
            ..Default::default()
        }));
        specs
    }

    fn credits_decorator(s: &Site, specs: &SpecCache) -> bool {
        propagate(s, specs, &ServedBound::None, &HashMap::new())
            .reason
            .contains("bounding decorator")
    }

    #[test]
    fn a_decorator_limit_set_to_a_declared_sentinel_is_not_a_bound() {
        // an earlier change: @shared_task(time_limit=0) and time_limit=None switch
        // celery's limit OFF. Crediting the key's mere presence is the same
        // value-blind false pass an earlier change removed from the call-arg path.
        let specs = cache_with_celery_decorator_spec();
        for deco in [
            "@shared_task(time_limit=0)",
            "@shared_task(time_limit=None)",
            "@app.task(bind=True, time_limit = 0, soft_time_limit=None)",
        ] {
            let mut s = site();
            s.enclosing_function_body = format!("{deco}\ndef build_report():\n    db.query()");
            let f = propagate(&s, &specs, &ServedBound::None, &HashMap::new());
            assert_ne!(f.verdict, Verdict::Satisfies, "{deco}: {}", f.reason);
            assert!(
                !f.reason.contains("bounding decorator"),
                "{deco}: {}",
                f.reason
            );
        }
    }

    #[test]
    fn a_retriever_reported_decorator_is_value_aware_too() {
        let specs = cache_with_celery_decorator_spec();
        let mut s = site();
        s.provenance.chain_roots = vec![RootFact {
            decorators: vec!["@shared_task(time_limit=0)".into()],
            ..Default::default()
        }];
        assert!(!credits_decorator(&s, &specs));
        s.provenance.chain_roots[0].decorators = vec!["@shared_task(time_limit=120)".into()];
        assert!(credits_decorator(&s, &specs));
    }

    #[test]
    fn one_real_limit_on_the_decorator_still_bounds_the_task() {
        // A soft limit of 60s is a real bound even when the hard limit is off.
        let specs = cache_with_celery_decorator_spec();
        let mut s = site();
        s.enclosing_function_body =
            "@shared_task(time_limit=0, soft_time_limit=60)\ndef f():\n    db.query()".into();
        assert!(credits_decorator(&s, &specs));
        // An unresolved value is not a sentinel: a name proves nothing either
        // way, and the earlier answer stands.
        s.enclosing_function_body =
            "@shared_task(time_limit=settings.LIMIT)\ndef f():\n    db.query()".into();
        assert!(credits_decorator(&s, &specs));
    }

    #[test]
    fn without_a_decorator_spec_a_sentinel_value_still_credits_as_before() {
        // Which values disable a bound is library knowledge. No spec, no
        // knowledge: propagation hard-codes nothing and behaves as it did.
        let mut s = site();
        s.enclosing_function_body = "@shared_task(time_limit=0)\ndef f():\n    db.query()".into();
        assert!(credits_decorator(
            &s,
            &cache(vec![Mechanism::Decorator], vec![])
        ));
        // And a spec for a DIFFERENT decorator does not reach this one.
        s.enclosing_function_body = "@retry(timeout=0)\ndef f():\n    db.query()".into();
        assert!(credits_decorator(&s, &cache_with_celery_decorator_spec()));
    }

    /// A Rust call site and a cache whose one spec governs it, bounded by the
    /// given mechanisms.
    fn rust_call(method: &str, snippet: &str, bounded_by: Vec<Mechanism>) -> (Site, SpecCache) {
        let s = Site {
            file_path: "src/fetch.rs".into(),
            line_number: 2,
            method: method.into(),
            client_type: "reqwest".into(),
            lang: "rust".into(),
            snippet: snippet.into(),
            enclosing_function_body: format!("async fn fetch() {{\n    {snippet}\n}}"),
            ..Default::default()
        };
        let specs = SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: "reqwest".into(),
                method: method.into(),
                blocking: Blocking::Yes,
                bounded_by,
                confidence: 0.9,
                rationale: String::new(),
                site_count: 1,
                site_kinds: vec![],
                unbounded_sentinels: vec![],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family: None,
                capacity_arg: None,
            }],
            ..Default::default()
        });
        (s, specs)
    }

    fn rust_verdict(method: &str, snippet: &str, bounded_by: Vec<Mechanism>) -> Finding {
        let (s, specs) = rust_call(method, snippet, bounded_by);
        propagate(&s, &specs, &ServedBound::None, &HashMap::new())
    }

    #[test]
    fn a_rust_call_awaited_inside_a_tokio_timeout_is_bounded() {
        // tokio::time::timeout drops the future it wraps when the duration
        // elapses, which cancels the request: a whole-call bound.
        for snippet in [
            "let r = tokio::time::timeout(d, reqwest::get(url)).await?;",
            "let r = time::timeout(d, reqwest::get(url)).await;",
            "let r = timeout(Duration::from_secs(5), reqwest::get(url)).await??;",
            "let r = tokio::time::timeout_at(deadline, reqwest::get(url)).await?;",
            "match tokio::time::timeout(d, reqwest::get(url))\n        .await\n    {",
        ] {
            let f = rust_verdict("get", snippet, vec![Mechanism::Decorator]);
            assert_eq!(f.verdict, Verdict::Satisfies, "{snippet}: {}", f.reason);
            assert!(f.reason.contains("timeout wrapper"), "{}", f.reason);
        }
    }

    #[test]
    fn a_wrapped_builder_chain_is_bounded_across_lines() {
        let f = rust_verdict(
            "send",
            "let resp = tokio::time::timeout(\n        d,\n        client.get(url).send(),\n    )\n    .await??;",
            vec![Mechanism::Decorator],
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
    }

    #[test]
    fn the_same_rust_call_with_no_wrapper_violates() {
        let f = rust_verdict(
            "get",
            "let r = reqwest::get(url).await?;",
            vec![Mechanism::Decorator],
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
    }

    #[test]
    fn a_timeout_elsewhere_in_the_function_does_not_bound_the_call() {
        // Wrapping the call expression is the evidence. A timeout around some
        // other future in the same body says nothing about this call.
        let (mut s, specs) = rust_call(
            "get",
            "let r = reqwest::get(url).await?;",
            vec![Mechanism::Decorator],
        );
        s.enclosing_function_body = "async fn fetch() {\n    tokio::time::timeout(d, warm_up()).await?;\n    let r = reqwest::get(url).await?;\n}".into();
        let f = propagate(&s, &specs, &ServedBound::None, &HashMap::new());
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
    }

    #[test]
    fn only_a_wrapper_around_the_call_itself_counts() {
        for (method, snippet) in [
            // The call is outside the wrapper's parentheses.
            (
                "get",
                "let r = (tokio::time::timeout(d, warm_up()).await, reqwest::get(url).await);",
            ),
            // A wrapper nobody awaits is never polled, so it bounds nothing here.
            (
                "get",
                "let pending = tokio::time::timeout(d, reqwest::get(url));",
            ),
            // `.timeout(d)` is a method of some other value, not the wrapper.
            // Whether it bounds the call is the call_arg question.
            ("send", "let r = client.get(url).timeout(d).send().await?;"),
            (
                "send",
                "let r = limits.timeout(client.get(url).send()).await?;",
            ),
            // A longer name that ends in `timeout` is another function.
            ("get", "let r = no_timeout(d, reqwest::get(url)).await?;"),
        ] {
            let f = rust_verdict(method, snippet, vec![Mechanism::Decorator]);
            assert_eq!(f.verdict, Verdict::Violates, "{snippet}: {}", f.reason);
        }
    }

    #[test]
    fn a_parenthesis_in_a_string_does_not_end_the_wrapper() {
        let f = rust_verdict(
            "get",
            "let r = timeout(d, reqwest::get(\"http://h/a)b\")).await?;",
            vec![Mechanism::Decorator],
        );
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
        let f = rust_verdict(
            "get",
            "let r = (timeout(d, warm(\"(\")).await, reqwest::get(url).await);",
            vec![Mechanism::Decorator],
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
    }

    #[test]
    fn a_timeout_wrapper_is_credited_only_when_the_spec_lists_it() {
        // Whether a cancelling wrapper bounds this API is the spec's answer.
        let f = rust_verdict(
            "get",
            "let r = tokio::time::timeout(d, reqwest::get(url)).await?;",
            vec![Mechanism::ClientConfig],
        );
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
    }

    #[test]
    fn a_timeout_wrapper_is_read_on_rust_sites_only() {
        let (mut s, specs) = rust_call(
            "get",
            "r = timeout(d, reqwest.get(url)).await",
            vec![Mechanism::Decorator],
        );
        s.lang = "python".into();
        let f = propagate(&s, &specs, &ServedBound::None, &HashMap::new());
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
    }

    #[test]
    fn a_session_level_bound_counts_as_a_bound() {
        // migrations/env.py sets lock_timeout, which is exactly what the canon
        // asks of DDL. No language-level construct is involved, so the
        // language-only detector called a correctly-bounded migration a
        // violation.
        let mut s = site();
        s.file_path = "migrations/env.py".into();
        s.enclosing_function_body =
            "def run_migrations():\n    conn.execute(\"SET lock_timeout = '2s'\")".into();
        assert_eq!(
            propagate(
                &s,
                &cache(vec![Mechanism::ClientConfig], vec![]),
                &ServedBound::None,
                &HashMap::new()
            )
            .verdict,
            Verdict::Satisfies
        );
    }

    #[test]
    fn the_statement_that_sets_the_bound_is_not_bounded_by_it() {
        let mut s = site();
        s.snippet = "tx.Exec(ctx, \"SET statement_timeout = '30s'\")".into();
        s.enclosing_function_body = s.snippet.clone();
        assert_eq!(
            propagate(
                &s,
                &cache(vec![Mechanism::ClientConfig], vec![]),
                &ServedBound::None,
                &HashMap::new()
            )
            .verdict,
            Verdict::Violates,
            "crediting the bound-setter with its own bound is circular"
        );
    }

    #[test]
    fn a_server_conflict_does_not_reach_apis_that_no_server_bounds() {
        // The spec does not list ServerConfig, so a server-spec conflict is
        // irrelevant to this call and must not force an abstention.
        let mut s = site();
        s.provenance = Provenance {
            chain_roots: vec![RootFact {
                signature: "func(w http.ResponseWriter, r *http.Request)".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let conflict = ServedBound::Conflict(vec!["a=WholeCall".into(), "b=PhaseOnly".into()]);
        assert_eq!(
            propagate(
                &s,
                &cache(vec![Mechanism::ClientConfig], vec![]),
                &conflict,
                &HashMap::new()
            )
            .verdict,
            Verdict::Violates
        );
    }

    #[test]
    fn a_timeout_word_without_a_set_is_not_a_session_bound() {
        // "# TODO: add a statement_timeout" must not count as having one.
        let mut s = site();
        s.enclosing_function_body = "# TODO: add a statement_timeout here\npool.Query(q)".into();
        assert_eq!(
            propagate(
                &s,
                &cache(vec![Mechanism::ClientConfig], vec![]),
                &ServedBound::None,
                &HashMap::new()
            )
            .verdict,
            Verdict::Violates
        );
    }

    #[test]
    fn an_exempt_scope_satisfies_by_non_applicability() {
        let mut s = site();
        s.file_path = "scripts/seed_dev_data.py".into();
        let mut f = SpecFile {
            apis: vec![ApiSpec {
                type_name: "db.Pool".into(),
                method: "Query".into(),
                blocking: Blocking::Yes,
                bounded_by: vec![Mechanism::Context],
                confidence: 0.9,
                rationale: String::new(),
                site_count: 1,
                site_kinds: vec![],
                unbounded_sentinels: vec![],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family: None,
                capacity_arg: None,
            }],
            configs: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            scopes: vec![ScopeSpec {
                scope: "dev_only".into(),
                applies: false,
                confidence: 0.9,
                rationale: "local tooling fails open".into(),
            }],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        };
        let specs = SpecCache::from_file(f.clone());
        assert_eq!(
            propagate(&s, &specs, &ServedBound::None, &HashMap::new()).verdict,
            Verdict::Satisfies
        );

        // A low-confidence exemption must NOT fire: silently exempting a scope
        // is how a real violation disappears.
        f.scopes[0].confidence = 0.3;
        let weak = SpecCache::from_file(f);
        assert_eq!(
            propagate(&s, &weak, &ServedBound::None, &HashMap::new()).verdict,
            Verdict::Violates
        );
    }

    #[test]
    fn conflicting_server_specs_abstain_on_served_sites_only() {
        let mut served_site = site();
        served_site.provenance = Provenance {
            chain_roots: vec![RootFact {
                signature: "func(w http.ResponseWriter, r *http.Request)".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let specs = cache(vec![Mechanism::ServerConfig], vec![]);
        let conflict = ServedBound::Conflict(vec!["a=WholeCall".into(), "b=PhaseOnly".into()]);
        assert_eq!(
            propagate(&served_site, &specs, &conflict, &HashMap::new()).verdict,
            Verdict::Abstain
        );
        // A site not reached through a handler is unaffected by the conflict.
        assert_eq!(
            propagate(&site(), &specs, &conflict, &HashMap::new()).verdict,
            Verdict::Violates
        );
    }

    // --- capacity precondition: a put on an unbounded queue ---

    /// The served `queue.Queue.put` spec, plus the capacity argument: blocking,
    /// bounded by its own `timeout=`, `None` meaning no bound.
    fn queue_cache(capacity_arg: Option<rvl_spec::CapacityArg>) -> SpecCache {
        SpecCache::from_file(SpecFile {
            apis: vec![ApiSpec {
                type_name: "queue.Queue".into(),
                method: "put".into(),
                blocking: Blocking::Yes,
                bounded_by: vec![Mechanism::CallArg],
                confidence: 1.0,
                rationale: String::new(),
                site_count: 1,
                site_kinds: vec![],
                unbounded_sentinels: vec!["None".into()],
                default_bound: DefaultBound::Unknown,
                default_bounds: vec![],
                blocking_intent: BlockingIntent::Incidental,
                family: None,
                capacity_arg,
            }],
            configs: vec![],
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        })
    }

    fn maxsize() -> Option<rvl_spec::CapacityArg> {
        Some(rvl_spec::CapacityArg {
            name: "maxsize".into(),
            position: Some(0),
        })
    }

    /// `q.put(x)` with the given construction statements traced to `q`.
    fn put_site(constructions: &[&str]) -> Site {
        Site {
            file_path: "client.py".into(),
            line_number: 418,
            method: "put".into(),
            client_type: "queue.Queue".into(),
            snippet: "q.put(x)".into(),
            client_construction: constructions
                .iter()
                .enumerate()
                .map(|(i, src)| Snippet {
                    file: "client.py".into(),
                    line: 54 + i as u32,
                    symbol: "queue.Queue".into(),
                    source: (*src).into(),
                })
                .collect(),
            ..Default::default()
        }
    }

    fn put(constructions: &[&str]) -> Finding {
        propagate(
            &put_site(constructions),
            &queue_cache(maxsize()),
            &ServedBound::None,
            &HashMap::new(),
        )
    }

    #[test]
    fn put_on_a_queue_built_with_no_maxsize_cannot_block() {
        let f = put(&["q = queue.Queue()"]);
        assert_eq!(f.verdict, Verdict::NotApplicable);
        assert_eq!(
            f.reason,
            "cannot block: unbounded queue (queue.Queue constructed with no maxsize at client.py:54)"
        );
    }

    #[test]
    fn a_zero_or_negative_maxsize_is_unbounded_too() {
        for src in [
            "q = queue.Queue(maxsize=0)",
            "q = queue.Queue(0)",
            "q = Queue(-1)",
            "self._q: Queue = Queue( maxsize = -1 )",
        ] {
            let f = put(&[src]);
            assert_eq!(f.verdict, Verdict::NotApplicable, "{src}");
            assert!(
                f.reason.starts_with("cannot block: unbounded queue"),
                "{src}"
            );
        }
        assert_eq!(
            put(&["q = queue.Queue(maxsize=0)"]).reason,
            "cannot block: unbounded queue (queue.Queue constructed with maxsize=0 at client.py:54)"
        );
    }

    /// The other half of the pair: a real capacity leaves the site exactly as
    /// it was, byte for byte.
    #[test]
    fn put_on_a_bounded_queue_with_no_timeout_still_violates() {
        for src in [
            "q = queue.Queue(maxsize=10)",
            "q = queue.Queue(10)",
            "q = Queue(1_000)",
        ] {
            let f = put(&[src]);
            assert_eq!(f.verdict, Verdict::Violates, "{src}");
            assert_eq!(
                f.reason, "no bound anywhere and the search was complete",
                "{src}"
            );
        }
    }

    #[test]
    fn a_bounded_queue_with_a_timeout_still_satisfies() {
        let mut s = put_site(&["q = queue.Queue(maxsize=10)"]);
        s.snippet = "q.put(x, timeout=5)".into();
        let f = propagate(
            &s,
            &queue_cache(maxsize()),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Satisfies);
    }

    #[test]
    fn a_put_whose_construction_was_not_found_abstains() {
        let f = put(&[]);
        assert_eq!(f.verdict, Verdict::Abstain);
        assert_eq!(
            f.reason,
            "put blocks only on a queue.Queue with a finite maxsize, and the construction of this one was not found"
        );
    }

    /// goindex's `type` scope: the constructions are candidates of the type
    /// found elsewhere, so they say nothing about this receiver.
    #[test]
    fn an_untraced_construction_abstains_rather_than_clearing_the_site() {
        let mut s = put_site(&["q = queue.Queue()"]);
        s.client_construction_scope = rvl_core::CONSTRUCTION_SCOPE_TYPE.into();
        let f = propagate(
            &s,
            &queue_cache(maxsize()),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Abstain);
    }

    #[test]
    fn a_maxsize_that_is_not_a_literal_abstains() {
        for src in [
            "q = queue.Queue(maxsize=n)",
            "q = queue.Queue(cfg.size)",
            "q = queue.Queue(*args)",
            "q = queue.Queue(**opts)",
            "q = make_queue()",
        ] {
            let f = put(&[src]);
            assert_eq!(f.verdict, Verdict::Abstain, "{src}");
        }
    }

    /// Several constructions reach the receiver. One finite capacity among
    /// them is enough for the call to block, so the site is judged as usual;
    /// an unreadable one beside unbounded ones leaves the question open.
    #[test]
    fn several_constructions_clear_the_site_only_when_all_are_unbounded() {
        assert_eq!(
            put(&["q = queue.Queue()", "q = queue.Queue(maxsize=0)"]).verdict,
            Verdict::NotApplicable
        );
        assert_eq!(
            put(&["q = queue.Queue()", "q = queue.Queue(maxsize=10)"]).verdict,
            Verdict::Violates
        );
        assert_eq!(
            put(&["q = queue.Queue()", "q = queue.Queue(maxsize=n)"]).verdict,
            Verdict::Abstain
        );
    }

    /// An unbounded queue cannot block whatever the call passes: the timeout
    /// is not what resolves it, so the site is not credited with a bound.
    #[test]
    fn an_unbounded_queue_is_not_applicable_even_with_a_timeout_argument() {
        let mut s = put_site(&["q = queue.Queue()"]);
        s.snippet = "q.put(x, timeout=None)".into();
        let f = propagate(
            &s,
            &queue_cache(maxsize()),
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::NotApplicable);
    }

    /// The pair that proves the field is what changes the verdict: the same
    /// site under the spec as served today is untouched.
    #[test]
    fn a_spec_without_capacity_arg_judges_the_site_as_before() {
        for srcs in [&["q = queue.Queue()"][..], &[][..]] {
            let f = propagate(
                &put_site(srcs),
                &queue_cache(None),
                &ServedBound::None,
                &HashMap::new(),
            );
            assert_eq!(f.verdict, Verdict::Violates);
            assert_eq!(f.reason, "no bound anywhere and the search was complete");
        }
    }

    /// A keyword-only capacity is never read from a positional argument.
    #[test]
    fn a_capacity_arg_with_no_position_ignores_positional_arguments() {
        let specs = queue_cache(Some(rvl_spec::CapacityArg {
            name: "maxsize".into(),
            position: None,
        }));
        let f = propagate(
            &put_site(&["q = queue.Queue(10)"]),
            &specs,
            &ServedBound::None,
            &HashMap::new(),
        );
        assert_eq!(f.verdict, Verdict::Abstain);
    }

    // --- the library's default at the locked version ---

    /// `db.Pool.Query` with its default measured at example-db 2.4.1 as
    /// `bound`, a JSON default bound.
    fn measured_cache(bound: &str) -> SpecCache {
        SpecCache::load(&format!(
            r#"{{"apis":[{{"type":"db.Pool","method":"Query","blocking":"yes",
                 "bounded_by":["call_arg"],"confidence":0.9,"unbounded_sentinels":["None"],
                 "default_bounds":[{{"package":"example-db","version":"2.4.1",{bound}}}]}}],
               "configs":[]}}"#
        ))
        .unwrap()
    }

    /// The judge in a repository that locks example-db at `version`, with
    /// no limit on the library default.
    fn judged_at(site: &Site, specs: &SpecCache, version: &str) -> Finding {
        judged_with_limit(site, specs, version, None)
    }

    /// [`judged_at`] with `limit` on the library default.
    fn judged_with_limit(
        site: &Site,
        specs: &SpecCache,
        version: &str,
        limit: Option<std::time::Duration>,
    ) -> Finding {
        let locked = |spec: &ApiSpec, _: &str| {
            spec.default_for(|_| rvl_spec::LockedVersion::One(version.into()))
        };
        super::propagate(
            site,
            specs,
            &ServedBound::None,
            &HashMap::new(),
            &locked,
            limit,
        )
    }

    const HOUR: Option<std::time::Duration> = Some(std::time::Duration::from_secs(3600));

    #[test]
    fn a_default_at_the_limit_bounds_the_call() {
        let specs = measured_cache(r#""kind":"seconds","seconds":3600"#);
        let f = judged_with_limit(&site(), &specs, "2.4.1", HOUR);
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
        assert_eq!(
            f.reason,
            "library default bounds the call (3600s at example-db 2.4.1)"
        );
    }

    #[test]
    fn a_default_over_the_limit_violates() {
        let specs = measured_cache(r#""kind":"seconds","seconds":3601"#);
        let f = judged_with_limit(&site(), &specs, "2.4.1", HOUR);
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
        assert_eq!(
            f.reason,
            "library default exceeds the limit (3601s at example-db 2.4.1; limit 3600s)"
        );
    }

    #[test]
    fn with_no_limit_a_day_long_default_bounds_the_call() {
        let specs = measured_cache(r#""kind":"seconds","seconds":86400"#);
        let f = judged_with_limit(&site(), &specs, "2.4.1", None);
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
    }

    const SECONDS_30: &str = r#""kind":"seconds","seconds":30"#;

    #[test]
    fn a_default_measured_at_the_locked_version_bounds_the_call() {
        let f = judged_at(&site(), &measured_cache(SECONDS_30), "2.4.1");
        assert_eq!(f.verdict, Verdict::Satisfies, "{}", f.reason);
        assert_eq!(
            f.reason,
            "library default bounds the call (30s at example-db 2.4.1)"
        );
    }

    #[test]
    fn a_default_measured_as_none_still_violates() {
        let f = judged_at(&site(), &measured_cache(r#""kind":"none""#), "2.4.1");
        assert_eq!(f.verdict, Verdict::Violates);
        assert_eq!(f.reason, "no bound anywhere and the search was complete");
    }

    #[test]
    fn a_default_of_another_version_decides_nothing() {
        let f = judged_at(&site(), &measured_cache(SECONDS_30), "2.5.0");
        assert_eq!(f.verdict, Verdict::Violates);
        assert_eq!(f.reason, "no bound anywhere and the search was complete");
    }

    #[test]
    fn an_unbounded_sentinel_beats_the_locked_default() {
        let f = judged_at(&sentinel_site(), &measured_cache(SECONDS_30), "2.4.1");
        assert_eq!(f.verdict, Verdict::Violates, "{}", f.reason);
        assert!(f.reason.contains("sentinel"), "{}", f.reason);
    }

    #[test]
    fn a_truncated_search_abstains_whatever_the_default() {
        let mut s = site();
        s.provenance = Provenance {
            hit_depth_cap: true,
            ..Default::default()
        };
        let f = judged_at(&s, &measured_cache(SECONDS_30), "2.4.1");
        assert_eq!(f.verdict, Verdict::Abstain, "{}", f.reason);
    }
}
