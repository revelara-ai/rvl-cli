//! RC-027 error-reporting facts and verdict: whether a repository that runs a
//! listening server reports its errors to a central system, with alert rules
//! on top.
//!
//! RETRIEVAL ([`observe`]) records presence only, as repo-relative paths: a
//! server entry point, an error-tracker SDK a production dependency manifest
//! names or service source imports (never a word in a file: a comment, a
//! string, a document), a tracker init in service source that imports the
//! SDK, a log-shipping config, an alert rule on error rate. JUDGEMENT
//! ([`evaluate`]) satisfies on a tracker init, or on alert rules on error
//! rate where no tracker SDK is a dependency. Where a server runs it violates
//! when the SDK is a dependency and no service code initialises it, and when
//! there is neither a tracker nor an alert rule on error rate; log shipping
//! alone alerts no one. A violation stands only when the repository reads as
//! a service ([`crate::repo_kind`]: a server entry point and a deployment
//! manifest) and the walk was complete. Documentation, API descriptions and
//! test code are never evidence: only service code and manifests are read.
//!
//! The server entry points are narrower than [`crate::repo_kind`]'s, on
//! purpose: a framework that wraps `ListenAndServe` in a library function
//! has no tracker of its own and is not a service, so a Go listener counts
//! only in `package main` or in a package only a served `main` can build
//! (see [`delegated`]), and a JS listener only as `app.listen(`, a
//! `createServer(...).listen(` chain on one line, or a `next start` script.

use crate::inventory::read_capped;
use crate::repo_kind::{in_service_code, is_test_source};
use crate::{ErrorReportingFacts, RepoStructure, StructureFinding};
use rvl_core::Verdict;
use std::collections::BTreeSet;
use std::path::Path;

/// The paths kept per fact: enough to show, bounded for a large tree.
pub const MAX_PATHS: usize = 5;

/// Build output and vendored code the walk still descends into: the
/// inventory skips `target`, `build`, `dist`, `vendor` and `node_modules`.
const NOT_OURS: &[&str] = &["out", "third_party", "third-party"];

/// Directories of test code. A tracker referenced only here reports nothing.
const TEST_DIRS: &[&str] = &[
    "test",
    "tests",
    "testdata",
    "test-data",
    "test_data",
    "testing",
    "testutil",
    "testutils",
    "mock",
    "mocks",
    "fixtures",
    "__tests__",
];

/// Error-tracker SDKs, as a dependency or an imported package names them,
/// lowercased. Each matches as a whole word (see [`has_sdk`]).
const TRACKER_SDKS: &[&str] = &[
    "getsentry/sentry-go",
    "sentry_sdk",
    "sentry-sdk",
    "@sentry/",
    "bugsnag",
    "rollbar",
    "honeybadger",
    "airbrake",
    "gobrake",
    "pybrake",
    "dd-trace",
    "ddtrace",
];

/// The calls that initialise a tracker, by source extension.
const TRACKER_INITS: &[(&[&str], &[&str])] = &[
    (
        &["go"],
        &[
            "sentry.Init(",
            "bugsnag.Configure(",
            "rollbar.SetToken(",
            "rollbar.New(",
            "honeybadger.Configure(",
            "gobrake.NewNotifier",
            "tracer.Start(",
        ],
    ),
    (
        &["py"],
        &[
            "sentry_sdk.init(",
            "bugsnag.configure(",
            "rollbar.init(",
            "honeybadger.configure(",
            "pybrake.Notifier(",
            "patch_all(",
            "ddtrace.auto",
        ],
    ),
    (
        JS_EXTS,
        &[
            "Sentry.init(",
            "Bugsnag.start(",
            "new Rollbar(",
            "Rollbar.init(",
            "Honeybadger.configure(",
            "new Notifier(",
            "tracer.init(",
            "\").init(",
            "').init(",
            "dd-trace/init",
        ],
    ),
];

const JS_EXTS: &[&str] = &["js", "jsx", "mjs", "cjs", "ts", "tsx"];

/// Dependency manifests whose production dependencies name a tracker SDK as
/// well as an import does (see [`dependencies`]).
const MANIFESTS: &[&str] = &["go.mod", "package.json", "pyproject.toml", "Pipfile"];

/// File-name markers of a log shipper's config, lowercased.
const SHIPPER_NAMES: &[&str] = &[
    "fluent-bit",
    "fluentbit",
    "fluentd",
    "fluent.conf",
    "td-agent",
    "promtail",
    "otel-collector",
    "otelcol",
];

/// Log-shipper images a manifest or compose file runs.
const SHIPPER_IMAGES: &[&str] = &[
    "fluent/fluent-bit",
    "fluent/fluentd",
    "timberio/vector",
    "grafana/promtail",
    "otel/opentelemetry-collector",
];

/// Terraform resources of the Sentry provider that define an alert.
const SENTRY_ALERTS: &[&str] = &[
    "\"sentry_issue_alert\"",
    "\"sentry_metric_alert\"",
    "\"sentry_alert_rule\"",
];

/// What an alert on error rate names in its name or expression, lowercased.
const ERROR_TERMS: &[&str] = &["error", "5xx", "5..", "=~\"5", "fail", "exception", "panic"];

/// Top-level keys of an API description (OpenAPI, Swagger, AsyncAPI) or a
/// JSON Schema: a file that describes data, never one that configures alerts.
const API_DESCRIPTION_KEYS: &[&str] = &[
    "openapi:",
    "swagger:",
    "asyncapi:",
    "$schema:",
    "\"$schema\":",
];

/// The error-reporting facts, accumulated over the walk.
#[derive(Default)]
pub(crate) struct Acc {
    listeners: BTreeSet<String>,
    /// Production manifests and service source that depend on or import a
    /// tracker SDK.
    tracker_sdks: BTreeSet<String>,
    tracker_inits: BTreeSet<String>,
    log_shipping: BTreeSet<String>,
    /// Alert rule files with an alert on error rate.
    alert_rules: BTreeSet<String>,
    /// Directories holding a Go `package main` file in service code.
    go_mains: BTreeSet<String>,
    /// Go files outside `package main` that start a server.
    go_servers: BTreeSet<String>,
}

impl Acc {
    pub(crate) fn finish(mut self) -> ErrorReportingFacts {
        for rp in &self.go_servers {
            if delegated(rp, &self.go_mains) {
                self.listeners.insert(rp.clone());
            }
        }
        let cap = |s: BTreeSet<String>| s.into_iter().take(MAX_PATHS).collect();
        ErrorReportingFacts {
            listeners: cap(self.listeners),
            tracker_sdks: cap(self.tracker_sdks),
            tracker_inits: cap(self.tracker_inits),
            log_shipping: cap(self.log_shipping),
            alert_rules: cap(self.alert_rules),
        }
    }
}

/// Whether repo-relative `rp` sits under a directory of `names`.
/// Whether the file at `rp` is build output or vendored code the walk
/// still descends into.
pub(crate) fn not_ours(rp: &str) -> bool {
    under(rp, NOT_OURS)
}

fn under(rp: &str, names: &[&str]) -> bool {
    let mut dirs: Vec<&str> = rp.split('/').collect();
    dirs.pop();
    dirs.iter()
        .any(|d| names.contains(&d.to_ascii_lowercase().as_str()))
}

/// Record what the file at repo-relative `rp` says about error reporting.
pub(crate) fn observe(path: &Path, rp: &str, name: &str, ext: &str, acc: &mut Acc) {
    if under(rp, NOT_OURS) || under(rp, TEST_DIRS) || is_test_source(name) {
        return;
    }
    let lower = name.to_ascii_lowercase();
    let service = in_service_code(rp);
    if MANIFESTS.contains(&name) || (lower.starts_with("requirements") && ext == "txt") {
        let text = read_capped(path);
        if service && dependencies(name, &text).iter().any(|d| has_sdk(d)) {
            acc.tracker_sdks.insert(rp.to_string());
        }
        if service && name == "package.json" && next_server(&text, path) {
            acc.listeners.insert(rp.to_string());
        }
        return;
    }
    if service && lower.starts_with("gunicorn") && ext == "py" {
        acc.listeners.insert(rp.to_string());
    }
    if SHIPPER_NAMES.iter().any(|s| lower.contains(s))
        || (lower.starts_with("vector.") && matches!(ext, "toml" | "yaml" | "yml"))
    {
        acc.log_shipping.insert(rp.to_string());
    }
    match ext {
        "go" | "py" => source(path, rp, ext, service, acc),
        _ if JS_EXTS.contains(&ext) && !name.ends_with(".d.ts") => {
            source(path, rp, ext, service, acc)
        }
        "yaml" | "yml" => {
            let text = read_capped(path);
            if SHIPPER_IMAGES.iter().any(|i| text.contains(i)) {
                acc.log_shipping.insert(rp.to_string());
            }
            if service && error_alert_rules(&text) {
                acc.alert_rules.insert(rp.to_string());
            }
        }
        "tf" if service => {
            let text = read_capped(path);
            if SENTRY_ALERTS.iter().any(|r| text.contains(r)) {
                acc.alert_rules.insert(rp.to_string());
            }
        }
        _ => {}
    }
}

/// Whether `text`, a dependency or an imported package, names a tracker SDK. A name that starts or ends with a
/// letter or digit must not run on into another there: `rollbar` is not in
/// `scrollbar`, a CSS and UI word.
fn has_sdk(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    TRACKER_SDKS.iter().any(|s| {
        let (first, last) = (s.chars().next(), s.chars().last());
        text.match_indices(s).any(|(i, _)| {
            !(word(first) && word(text[..i].chars().last()))
                && !(word(last) && word(text[i + s.len()..].chars().next()))
        })
    })
}

/// The production dependencies `text`, a manifest named `name`, declares:
/// `dependencies` of a `package.json` (not `devDependencies`), direct
/// `require`s of a `go.mod`, the `[packages]` of a `Pipfile`, the project and
/// Poetry dependencies of a `pyproject.toml` (not a dev or test group), and
/// the requirements of a `requirements*.txt`.
fn dependencies(name: &str, text: &str) -> Vec<String> {
    match name {
        "package.json" => serde_json::from_str::<serde_json::Value>(text)
            .ok()
            .and_then(|v| v.get("dependencies").and_then(|d| d.as_object()).cloned())
            .map(|d| d.keys().cloned().collect())
            .unwrap_or_default(),
        "go.mod" => {
            let mut out = Vec::new();
            let mut block = false;
            for l in text.lines().map(str::trim) {
                if l.contains("// indirect") {
                    continue;
                }
                if block {
                    if l.starts_with(')') {
                        block = false;
                    } else if let Some(m) = l.split_whitespace().next() {
                        out.push(m.to_string());
                    }
                } else if let Some(rest) = l.strip_prefix("require") {
                    let rest = rest.trim_start();
                    if rest.starts_with('(') {
                        block = true;
                    } else if let Some(m) = rest.split_whitespace().next() {
                        out.push(m.to_string());
                    }
                }
            }
            out
        }
        "Pipfile" | "pyproject.toml" => {
            let mut out = Vec::new();
            let mut section = "";
            let mut array = false;
            for l in text.lines().map(str::trim) {
                if l.starts_with('[') && !array {
                    section = l;
                    continue;
                }
                if array {
                    out.extend(quoted_all(l).into_iter().map(requirement_name));
                    array = !l.trim_end().ends_with(']');
                    continue;
                }
                let Some((key, value)) = l.split_once('=') else {
                    continue;
                };
                let key = key.trim().trim_matches('"');
                let dev = section.contains("dev") || section.contains("test");
                if section == "[project]" && key == "dependencies" {
                    out.extend(quoted_all(value).into_iter().map(requirement_name));
                    array = !value.trim_end().ends_with(']');
                } else if !dev && (section == "[packages]" || section.ends_with(".dependencies]")) {
                    out.push(key.to_string());
                }
            }
            out
        }
        _ => text
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .filter(|l| !l.is_empty() && !l.starts_with('-'))
            .map(requirement_name)
            .collect(),
    }
}

/// The package a Python requirement (`sentry-sdk[flask]>=2.0`) names.
fn requirement_name(req: &str) -> String {
    req.trim()
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .next()
        .unwrap_or("")
        .to_string()
}

/// Every double- or single-quoted string on `line`.
fn quoted_all(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(i) = rest.find(['"', '\'', '`']) {
        let q = &rest[i..i + 1];
        let Some(j) = rest[i + 1..].find(q) else {
            break;
        };
        out.push(&rest[i + 1..i + 1 + j]);
        rest = &rest[i + 2 + j..];
    }
    out
}

/// The lines of source `text` that are not whole-line comments.
fn code_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim_start).filter(|l| {
        !(l.starts_with("//") || l.starts_with('#') || l.starts_with("/*") || l.starts_with('*'))
    })
}

/// The packages a source file of extension `ext` imports: a Go import path,
/// a Python top-level module, a JS package (`@scope/name` or `name`; a
/// relative import is the repository's own code).
fn imports(text: &str, ext: &str) -> Vec<String> {
    let mut out = Vec::new();
    match ext {
        "go" => {
            let mut block = false;
            for l in code_lines(text).map(str::trim) {
                if block {
                    if l.starts_with(')') {
                        block = false;
                    } else if let Some(p) = quoted_all(l).first() {
                        out.push(p.to_string());
                    }
                } else if let Some(rest) = l.strip_prefix("import") {
                    let rest = rest.trim_start();
                    if rest.starts_with('(') {
                        block = true;
                    } else if rest.len() < l.len() - "import".len() || rest.starts_with('"') {
                        out.extend(quoted_all(rest).first().map(|p| p.to_string()));
                    }
                }
            }
        }
        "py" => {
            let top = |m: &str| m.trim().split(['.', ' ']).next().unwrap_or("").to_string();
            for l in code_lines(text) {
                if let Some(rest) = l.strip_prefix("import ") {
                    out.extend(rest.split(',').map(top));
                } else if let Some(rest) = l.strip_prefix("from ") {
                    if !rest.starts_with('.') {
                        out.push(top(rest));
                    }
                }
            }
        }
        _ => {
            for l in code_lines(text) {
                for marker in ["from ", "require(", "import(", "import "] {
                    let mut rest = l;
                    while let Some(i) = rest.find(marker) {
                        rest = &rest[i + marker.len()..];
                        let Some(spec) = rest
                            .trim_start()
                            .strip_prefix(['"', '\''])
                            .and_then(|r| r.split(['"', '\'']).next())
                        else {
                            continue;
                        };
                        if spec.starts_with(['.', '/']) {
                            continue;
                        }
                        let n = if spec.starts_with('@') { 2 } else { 1 };
                        out.push(spec.split('/').take(n).collect::<Vec<_>>().join("/"));
                    }
                }
            }
        }
    }
    out.retain(|p| !p.is_empty());
    out
}

fn source(path: &Path, rp: &str, ext: &str, service: bool, acc: &mut Acc) {
    let text = read_capped(path);
    if service && imports(&text, ext).iter().any(|i| has_sdk(i)) {
        acc.tracker_sdks.insert(rp.to_string());
        let mut inits = TRACKER_INITS
            .iter()
            .filter(|(exts, _)| exts.contains(&ext))
            .flat_map(|(_, calls)| calls.iter());
        if inits.any(|c| code_lines(&text).any(|l| l.contains(c))) {
            acc.tracker_inits.insert(rp.to_string());
        }
    }
    if ext == "go" && !go_built(&text) {
        return;
    }
    if service && listens(&text, ext) {
        acc.listeners.insert(rp.to_string());
    }
    if ext == "go" {
        if !go_main(&text) {
            // An httptest server is a test helper's, not the binary's.
            if go_serves(&text) && !text.contains("httptest.") {
                acc.go_servers.insert(rp.to_string());
            }
        } else if service {
            let dir = rp.rsplit_once('/').map_or("", |(d, _)| d);
            acc.go_mains.insert(dir.to_string());
        }
    }
}

/// A server entry point in a source file of extension `ext`.
fn listens(text: &str, ext: &str) -> bool {
    match ext {
        "go" => go_main(text) && go_serves(text),
        "py" => {
            text.contains("uvicorn.run(")
                || (text.contains("app.run(")
                    && (text.contains("Flask(") || text.contains("FastAPI(")))
                || ((text.contains("from http.server import")
                    || text.contains("import http.server"))
                    && (text.contains("HTTPServer((") || text.contains(".serve_forever(")))
        }
        _ => text.lines().any(|l| {
            l.contains("app.listen(") || (l.contains("createServer(") && l.contains(".listen("))
        }),
    }
}

/// Whether a Go source is ever built: `//go:build ignore` or `none` keeps a
/// file (a dev helper, a generator) out of every build.
fn go_built(text: &str) -> bool {
    !text
        .lines()
        .any(|l| matches!(l.trim(), "//go:build ignore" | "//go:build none"))
}

fn go_main(text: &str) -> bool {
    text.lines().any(|l| l.trim() == "package main")
}

/// A Go source that starts a server.
fn go_serves(text: &str) -> bool {
    text.contains("ListenAndServe(")
        || text.contains("ListenAndServeTLS(")
        || text.contains("net.Listen(")
        || ((text.contains("grpc.NewServer(") || text.contains("http.Server{"))
            && text.contains(".Serve("))
}

/// Whether the Go server outside `package main` at `rp` is a served
/// binary's own, given the directories of `package main` files in service
/// code (`mains`). It is when it sits below a `main` under a `cmd/<name>/`
/// directory (the command's own packages), or under an `internal/`
/// directory in service code whose parent's tree holds a `main`: Go lets
/// only that tree import an `internal/` package, so its server is not a
/// library's API for others.
fn delegated(rp: &str, mains: &BTreeSet<String>) -> bool {
    let in_cmd = mains.iter().any(|m| {
        let parts: Vec<&str> = m.split('/').collect();
        parts.len() >= 2 && parts[parts.len() - 2] == "cmd" && rp.starts_with(&format!("{m}/"))
    });
    let dirs: Vec<&str> = rp.split('/').collect();
    let in_internal = in_service_code(rp)
        && dirs[..dirs.len() - 1]
            .iter()
            .position(|d| *d == "internal")
            .is_some_and(|i| {
                let root = dirs[..i].join("/");
                mains
                    .iter()
                    .any(|m| root.is_empty() || *m == root || m.starts_with(&format!("{root}/")))
            });
    in_cmd || in_internal
}

/// A `package.json` whose `start` script runs `next start`: a Next.js
/// server. A sibling `next.config.*` with `output: 'export'` builds static
/// files that `next start` does not serve, so it does not count.
fn next_server(text: &str, path: &Path) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let start = v
        .pointer("/scripts/start")
        .and_then(|s| s.as_str())
        .unwrap_or("");
    if !start.contains("next start") {
        return false;
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    !["js", "mjs", "cjs", "ts"].iter().any(|e| {
        let config: String = read_capped(&dir.join(format!("next.config.{e}")))
            .split_whitespace()
            .collect();
        config.contains("output:'export'") || config.contains("output:\"export\"")
    })
}

/// An alert rule file (see [`alert_rules`]) with an alert on error rate: an
/// alert whose name or expression names errors, 5xx responses or failures.
/// An API description or a JSON Schema that happens to hold the same keys
/// describes data and alerts no one.
fn error_alert_rules(text: &str) -> bool {
    if text
        .lines()
        .any(|l| API_DESCRIPTION_KEYS.iter().any(|k| l.starts_with(k)))
        || !alert_rules(text)
    {
        return false;
    }
    let mut said = String::new();
    let mut expr_indent: Option<usize> = None;
    for l in text.lines() {
        let indent = l.len() - l.trim_start().len();
        let key = l.trim_start().trim_start_matches("- ");
        if let Some(i) = expr_indent {
            if indent > i && !l.trim().is_empty() {
                said.push_str(l);
                said.push('\n');
                continue;
            }
            expr_indent = None;
        }
        if key.starts_with("alert:") {
            said.push_str(key);
            said.push('\n');
        } else if key.starts_with("expr:") {
            said.push_str(key);
            said.push('\n');
            expr_indent = Some(indent + (l.trim_start().len() - key.len()));
        }
    }
    let said = said.to_ascii_lowercase();
    ERROR_TERMS.iter().any(|t| said.contains(t))
}

/// A Prometheus alerting-rule file: a `PrometheusRule` resource, or a rule
/// file with `groups:` and an `alert:` rule.
fn alert_rules(text: &str) -> bool {
    let line_is = |p: &str| {
        text.lines()
            .any(|l| l.trim_start().trim_start_matches("- ").starts_with(p))
    };
    text.lines().any(|l| l.trim_end() == "kind: PrometheusRule")
        || (line_is("groups:") && line_is("alert:"))
}

const CONTROL: &str = "RC-027";
const CONTROL_NAME: &str = "error reporting";

/// What the violation's absence claim searched.
const SEARCHED: &str = "no error-tracker SDK (sentry, bugsnag, rollbar, honeybadger, airbrake, \
                        datadog) in a production dependency manifest or an import in service \
                        code, and no alert rule on error rate";

/// RC-027 from the facts. Satisfies (partially: where the tracker's or the
/// rule's alerts go is not read) on a tracker init, or on alert rules on
/// error rate where no tracker SDK is a dependency. Where a server runs in a
/// completely walked tree of a repository read as a service, violates on a
/// tracker SDK no service code initialises, and on neither a tracker nor an
/// alert rule on error rate. Abstains otherwise: no server, or a truncated
/// walk.
pub(crate) fn evaluate(facts: &RepoStructure) -> StructureFinding {
    crate::only_in_a_service(from_the_tree(facts), &facts.repo_kind)
}

/// RC-027 from the tree's error-reporting facts alone, before the
/// repository's kind is read.
fn from_the_tree(facts: &RepoStructure) -> StructureFinding {
    let e = &facts.error_reporting;
    let mk = |verdict, reason: String, evidence: Vec<String>| StructureFinding {
        control: CONTROL,
        control_name: CONTROL_NAME,
        verdict,
        reason,
        evidence,
        detail: String::new(),
        fix: "initialise an error tracker (Sentry, Bugsnag, Rollbar) in each service's entry \
              point and commit alert rules on new or spiking errors"
            .into(),
        severity: "medium",
        weak: false,
    };
    let rules = || {
        if e.alert_rules.is_empty() {
            "no alert rule on error rate is committed".to_string()
        } else {
            format!(
                "alert rules on error rate are committed ({})",
                e.alert_rules.join(", ")
            )
        }
    };
    if !e.tracker_inits.is_empty() {
        return mk(
            Verdict::Satisfies,
            format!(
                "partial: an error tracker is initialised in service code ({}) and {}; where \
                 its alerts go is not read",
                e.tracker_inits.join(", "),
                rules()
            ),
            [e.tracker_inits.clone(), e.alert_rules.clone()].concat(),
        );
    }
    if e.listeners.is_empty() {
        return mk(
            Verdict::Abstain,
            "no listening server in non-test code: a library or a CLI".into(),
            vec![],
        );
    }
    if !facts.walk_complete {
        return mk(
            Verdict::Abstain,
            "walk truncated: absence of an error tracker init is not evidence".into(),
            vec![],
        );
    }
    if !e.tracker_sdks.is_empty() {
        return mk(
            Verdict::Violates,
            format!(
                "an error-tracker SDK is a dependency ({}) but no service code initialises it \
                 (sentry.Init, Sentry.init, sentry_sdk.init or the equivalent), so it reports \
                 nothing; {}",
                e.tracker_sdks.join(", "),
                rules()
            ),
            e.tracker_sdks.clone(),
        )
        .with_detail(format!("listening servers: {}", e.listeners.join(", ")));
    }
    if !e.alert_rules.is_empty() {
        return mk(
            Verdict::Satisfies,
            format!(
                "partial: no error tracker, but {}; where the alerts go is not read",
                rules()
            ),
            e.alert_rules.clone(),
        );
    }
    let shipping = if e.log_shipping.is_empty() {
        "; no log-shipping config (fluent-bit, fluentd, vector, promtail, otel-collector) \
         either"
            .to_string()
    } else {
        format!(
            "; log shipping ({}) alone alerts no one on errors",
            e.log_shipping.join(", ")
        )
    };
    mk(
        Verdict::Violates,
        format!(
            "a listening server in non-test code ({}) and {SEARCHED}{shipping}",
            e.listeners.join(", ")
        ),
        e.listeners.clone(),
    )
    .with_detail(format!("listening servers: {}", e.listeners.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The inventory of a tree of `(path, text)` files.
    fn facts(files: &[(&str, &str)]) -> RepoStructure {
        let dir = tempfile::tempdir().unwrap();
        for (rp, text) in files {
            let path = dir.path().join(rp);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        crate::inventory(dir.path())
    }

    /// RC-027 on a tree, read from its error-reporting facts alone: what the
    /// tree says before the repository's kind gates a violation.
    fn judge(files: &[(&str, &str)]) -> StructureFinding {
        from_the_tree(&facts(files))
    }

    fn assert_verdict(want: Verdict, files: &[(&str, &str)]) {
        let f = judge(files);
        assert_eq!(f.verdict, want, "{:?}: {}", files[0].0, f.reason);
    }

    const GO_MOD: (&str, &str) = ("go.mod", "module example.com/svc\n\ngo 1.22\n");

    const SERVER: (&str, &str) = (
        "main.go",
        "package main\n\nfunc main() { http.ListenAndServe(\":8080\", nil) }\n",
    );
    const DOCKERFILE: (&str, &str) = ("Dockerfile", "FROM scratch\nEXPOSE 8080\n");

    /// A violation stands only in a repository read as a service: a server
    /// entry point and a deployment manifest.
    #[test]
    fn only_a_deployed_service_violates() {
        let f = evaluate(&facts(&[GO_MOD, SERVER, DOCKERFILE]));
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert_eq!(f.evidence, ["main.go"]);

        // A server and no deployment manifest: not read as a service.
        let f = evaluate(&facts(&[GO_MOD, SERVER]));
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(
            f.reason.starts_with("no deployment manifest found"),
            "{f:?}"
        );
        assert!(f.reason.contains("main.go"), "{f:?}");

        // A CLI main only.
        let cli = ("main.go", "package main\n\nfunc main() { flag.Parse() }\n");
        let f = evaluate(&facts(&[GO_MOD, cli, DOCKERFILE]));
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");

        // A tool by its own account, deployed or not.
        let readme = ("README.md", "A vulnerability scanner for Go modules.\n");
        let f = evaluate(&facts(&[GO_MOD, SERVER, DOCKERFILE, readme]));
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(
            f.reason
                .starts_with("the repository reads as a tool (README says"),
            "{f:?}"
        );

        // A satisfied repository stays satisfied whatever its kind.
        let f = evaluate(&facts(&[
            GO_MOD,
            (
                "main.go",
                "package main\n\nimport \"github.com/getsentry/sentry-go\"\n\nfunc main() { sentry.Init(o) }\n",
            ),
            ("deploy/rules.yaml", "groups:\n  - rules:\n      - alert: Errors\n"),
        ]));
        assert_eq!(f.verdict, Verdict::Satisfies, "{f:?}");
    }

    const UVICORN: (&str, &str) = (
        "app/main.py",
        "import uvicorn\nfrom fastapi import FastAPI\n\napp = FastAPI()\n\nif __name__ == \"__main__\":\n    uvicorn.run(app)\n",
    );

    /// An error-tracker SDK counts from a production dependency or an
    /// import, never from a word in a file.
    #[test]
    fn a_tracker_counts_only_from_a_dependency_or_an_import() {
        // Satisfies: the manifest names the SDK and the service imports and
        // initialises it.
        let f = judge(&[
            UVICORN,
            (
                "requirements.txt",
                "fastapi==0.110\nsentry-sdk[fastapi]==2.0.0\n",
            ),
            (
                "app/observability.py",
                "import sentry_sdk\n\ndef setup():\n    sentry_sdk.init(dsn=DSN)\n",
            ),
        ]);
        assert_eq!(f.verdict, Verdict::Satisfies, "{f:?}");
        assert!(f.reason.contains("app/observability.py"), "{f:?}");

        // Violates: source that only mentions trackers in a comment and a
        // string is no SDK.
        let words = (
            "app/errors.py",
            "# TODO: report these to Sentry or Rollbar (sentry_sdk)\nMSG = \"see sentry_sdk.init docs\"\n",
        );
        let f = judge(&[UVICORN, words]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert!(facts(&[UVICORN, words])
            .error_reporting
            .tracker_sdks
            .is_empty());

        // Documentation, an API schema, a dev dependency and a docs example
        // that mention the SDK are not a tracker.
        let files = [
            UVICORN,
            (
                "README.md",
                "Errors go to Sentry:\n\n```python\nimport sentry_sdk\nsentry_sdk.init(dsn=DSN)\n```\n",
            ),
            (
                "openapi.yaml",
                "openapi: 3.0.0\ncomponents:\n  schemas:\n    Settings:\n      properties:\n        sentry_sdk:\n          type: string\n",
            ),
            (
                "schema.json",
                "{\"$schema\": \"https://json-schema.org/draft/2020-12/schema\", \"properties\": {\"rollbar\": {}}}",
            ),
            (
                "docs/examples/app.py",
                "import sentry_sdk\nsentry_sdk.init(dsn=DSN)\n",
            ),
            (
                "web/package.json",
                r#"{"name": "rollbar-demo", "devDependencies": {"@sentry/cli": "^2"}}"#,
            ),
        ];
        let f = judge(&files);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        let e = facts(&files).error_reporting;
        assert!(
            e.tracker_sdks.is_empty() && e.tracker_inits.is_empty(),
            "{e:?}"
        );
    }

    /// Whether service code initialises the SDK decides between satisfies
    /// and violates.
    #[test]
    fn an_sdk_dependency_needs_an_init() {
        let go_mod = (
            "go.mod",
            "module example.com/svc\n\ngo 1.22\n\nrequire (\n\tgithub.com/getsentry/sentry-go v0.27.0\n)\n",
        );
        // Satisfies: the service's main initialises it.
        let f = judge(&[
            go_mod,
            (
                "cmd/api/main.go",
                "package main\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/getsentry/sentry-go\"\n)\n\n\
                 func main() {\n\tsentry.Init(sentry.ClientOptions{Dsn: os.Getenv(\"SENTRY_DSN\")})\n\
                 \thttp.ListenAndServe(\":8080\", nil)\n}\n",
            ),
        ]);
        assert_eq!(f.verdict, Verdict::Satisfies, "{f:?}");
        assert_eq!(f.evidence, ["cmd/api/main.go"]);

        // Violates: a dependency, an import that only captures, an init
        // commented out.
        let f = evaluate(&facts(&[
            go_mod,
            DOCKERFILE,
            (
                "cmd/api/main.go",
                "package main\n\nimport \"github.com/getsentry/sentry-go\"\n\n\
                 func main() {\n\t// sentry.Init(sentry.ClientOptions{})\n\
                 \tdefer sentry.Recover()\n\thttp.ListenAndServe(\":8080\", nil)\n}\n",
            ),
        ]));
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert!(f.reason.contains("go.mod"), "{f:?}");
        assert!(f.reason.contains("no service code initialises it"), "{f:?}");

        // An init in documentation or a docs example is not the service's.
        let f = judge(&[
            go_mod,
            SERVER,
            (
                "docs/setup.md",
                "Call `sentry.Init(sentry.ClientOptions{})` in main.\n",
            ),
            (
                "docs/examples/main.go",
                "package main\n\nimport \"github.com/getsentry/sentry-go\"\n\nfunc main() { sentry.Init(o) }\n",
            ),
        ]);
        assert_ne!(f.verdict, Verdict::Satisfies, "{f:?}");
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
    }

    const ERROR_RULE: (&str, &str) = (
        "deploy/alerts.yaml",
        "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nspec:\n  groups:\n    - name: api\n      rules:\n        - alert: ApiDown\n          expr: |\n            sum(rate(http_requests_total{code=~\"5..\"}[5m]))\n              / sum(rate(http_requests_total[5m])) > 0.05\n",
    );

    /// A deployed service with neither a tracker nor an alert rule on error
    /// rate violates; an alert rule on error rate satisfies.
    #[test]
    fn a_service_needs_a_tracker_or_an_alert_on_error_rate() {
        // Satisfies: an alert rule on the 5xx rate.
        let f = evaluate(&facts(&[GO_MOD, SERVER, DOCKERFILE, ERROR_RULE]));
        assert_eq!(f.verdict, Verdict::Satisfies, "{f:?}");
        assert_eq!(f.evidence, ["deploy/alerts.yaml"]);

        // Violates: an alert rule on latency only, and log shipping.
        let latency = (
            "deploy/alerts.yaml",
            "groups:\n  - name: api\n    rules:\n      - alert: SlowRequests\n        expr: histogram_quantile(0.99, rate(latency_bucket[5m])) > 1\n",
        );
        let shipper = ("deploy/fluent-bit.conf", "[OUTPUT]\n    Name loki\n");
        let f = evaluate(&facts(&[GO_MOD, SERVER, DOCKERFILE, latency, shipper]));
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert!(f.reason.contains("deploy/fluent-bit.conf"), "{f:?}");

        // Alert rules in documentation and an API description that holds the
        // same keys are not alerts.
        let f = evaluate(&facts(&[
            GO_MOD,
            SERVER,
            DOCKERFILE,
            ("docs/alerts.yaml", ERROR_RULE.1),
            (
                "api/openapi.yaml",
                "openapi: 3.1.0\ncomponents:\n  schemas:\n    groups:\n      type: array\n    Rule:\n      properties:\n        alert:\n          description: error rate\n",
            ),
            ("docs/monitoring.md", "We alert on the 5xx error rate.\n"),
        ]));
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
    }

    #[test]
    fn an_api_description_holds_no_alert_rules() {
        let openapi = "openapi: 3.1.0\ncomponents:\n  examples:\n    groups:\n      value:\n        - alert: HighErrorRate\n          expr: errors_total > 0\n";
        assert!(alert_rules(openapi));
        assert!(!error_alert_rules(openapi));
        assert!(error_alert_rules(&openapi.replace("openapi: 3.1.0\n", "")));
    }

    #[test]
    fn production_dependencies_and_imports() {
        let pkg =
            r#"{"dependencies": {"@sentry/node": "^8"}, "devDependencies": {"rollbar": "^2"}}"#;
        assert_eq!(dependencies("package.json", pkg), ["@sentry/node"]);
        let go_mod = "require github.com/rollbar/rollbar-go v1.4.5\nrequire (\n\tgithub.com/x/y v1\n\tgithub.com/getsentry/sentry-go v0.27.0 // indirect\n)\n";
        assert_eq!(
            dependencies("go.mod", go_mod),
            ["github.com/rollbar/rollbar-go", "github.com/x/y"]
        );
        let pyproject = "[project]\nname = \"svc\"\ndependencies = [\n  \"sentry-sdk[flask]>=2\",\n  \"flask\",\n]\n\n[tool.poetry.group.dev.dependencies]\nrollbar = \"*\"\n";
        assert_eq!(
            dependencies("pyproject.toml", pyproject),
            ["sentry-sdk", "flask"]
        );
        assert_eq!(
            dependencies(
                "Pipfile",
                "[packages]\nrollbar = \"*\"\n\n[dev-packages]\nbugsnag = \"*\"\n"
            ),
            ["rollbar"]
        );
        assert_eq!(
            imports(
                "import * as Sentry from \"@sentry/node/esm\";\nconst r = require('rollbar');\nimport x from './sentry';\n",
                "ts"
            ),
            ["@sentry/node", "rollbar"]
        );
        assert_eq!(
            imports("import os, sentry_sdk.integrations as s\nfrom ddtrace import patch_all\nfrom . import rollbar\n", "py"),
            ["os", "sentry_sdk", "ddtrace"]
        );
    }

    #[test]
    fn an_sdk_name_matches_as_a_whole_word() {
        for text in [
            "<ScrollAreaPrimitive.ScrollAreaScrollbar>",
            "<nav className=\"scrollbar-none flex h-11\">",
            "// add right margin so scrollbar doesn't touch browser panel",
        ] {
            assert!(!has_sdk(text), "{text}");
        }
        for text in [
            "import * as Rollbar from \"rollbar\";",
            "\"rollbar\": \"^2.26.0\",",
            "rollbar.init(\"token\")",
            "\"@sentry/node\": \"^8\"",
            "import sentry_sdk",
            "github.com/getsentry/sentry-go v0.27.0",
            "github.com/airbrake/gobrake/v5",
            "@bugsnag/js",
        ] {
            assert!(has_sdk(text), "{text}");
        }
    }

    #[test]
    fn a_scrollbar_beside_a_server_is_not_a_tracker() {
        assert_verdict(
            Verdict::Violates,
            &[
                (
                    "serv/web/src/components/ui/scroll-area.jsx",
                    "<ScrollAreaPrimitive.ScrollAreaScrollbar>\n</ScrollAreaPrimitive.ScrollAreaScrollbar>\n",
                ),
                (
                    "serv/web/src/components/Layout/Header.jsx",
                    "<nav className=\"scrollbar-none flex h-11\">\n",
                ),
                GO_MOD,
                (
                    "main.go",
                    "package main\n\nfunc main() { http.ListenAndServe(\":8080\", nil) }\n",
                ),
            ],
        );
        assert_verdict(
            Verdict::Violates,
            &[
                (
                    "frontend/src/components/chat/ChatView.tsx",
                    "// In expanded mode, add right margin so scrollbar doesn't touch browser panel\n",
                ),
                (
                    "src/magentic_ui/backend/cli.py",
                    "import uvicorn\n\ndef run():\n    uvicorn.run(\"app:app\")\n",
                ),
            ],
        );
    }

    #[test]
    fn a_go_main_that_delegates_its_listener_is_a_service() {
        assert_verdict(
            Verdict::Violates,
            &[
                (
                    "cmd/tusd/main.go",
                    "package main\n\nimport (\n\t\"github.com/tus/tusd/v2/cmd/tusd/cli\"\n)\n\n\
                     func main() {\n\tcli.ParseFlags()\n\tcli.CreateComposer()\n\tcli.Serve()\n}\n",
                ),
                (
                    "cmd/tusd/cli/listener.go",
                    "package cli\n\nfunc NewListener(addr string) (net.Listener, error) {\n\
                     \treturn net.Listen(\"tcp\", addr)\n}\n",
                ),
                ("cmd/tusd/cli/serve.go", "package cli\n\nfunc Serve() {}\n"),
                GO_MOD,
            ],
        );
        assert_verdict(
            Verdict::Violates,
            &[
                (
                    "cmd/gluetun/main.go",
                    "package main\n\nfunc main() { run() }\n",
                ),
                (
                    "internal/httpserver/run.go",
                    "package httpserver\n\nfunc (s *Server) Run(ctx context.Context) {\n\
                     \tserver := http.Server{\n\t\tAddr: s.address,\n\t\tHandler: s.handler,\n\t}\n\
                     \terr = server.Serve(listener)\n}\n",
                ),
                GO_MOD,
            ],
        );
    }

    #[test]
    fn a_go_library_still_abstains() {
        let server = "package lib\n\nfunc (e *Engine) Run() { http.ListenAndServe(a, e) }\n";
        for files in [
            &[GO_MOD, ("gin.go", server)][..],
            &[
                GO_MOD,
                ("lib.go", server),
                ("examples/demo/main.go", "package main\n"),
            ],
            &[
                GO_MOD,
                ("cmd/gosec/main.go", "package main\n"),
                ("server/server.go", server),
            ],
            &[
                GO_MOD,
                ("cmd/tool/main.go", "package main\n"),
                ("pkg/internal/srv/srv.go", server),
            ],
            &[
                GO_MOD,
                (
                    "fs/rc/js/serve.go",
                    "//go:build none\n\npackage main\n\nfunc main() { http.ListenAndServe(\":3000\", m) }\n",
                ),
            ],
            &[
                GO_MOD,
                ("main.go", "package main\n"),
                (
                    "internal/grid/debug.go",
                    "package grid\n\nfunc start() { l, _ := net.Listen(\"tcp\", a); httptest.NewUnstartedServer(h) }\n",
                ),
            ],
            &[
                GO_MOD,
                ("cmd/tool/main.go", "package main\n"),
                ("cmd/tool/serve_test.go", server),
            ],
        ] {
            assert_verdict(Verdict::Abstain, files);
        }
    }

    #[test]
    fn an_http_server_from_the_standard_library_listens() {
        // hermes-webui.
        assert_verdict(
            Verdict::Violates,
            &[(
                "server.py",
                "from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n\n\
                 class QuietHTTPServer(ThreadingHTTPServer):\n    pass\n\n\
                 def main():\n    _abort_if_already_serving(HOST, PORT)\n\
                 \x20   httpd = QuietHTTPServer((HOST, PORT), Handler)\n",
            )],
        );
        assert!(listens(
            "import http.server\ns = http.server.HTTPServer(addr, H)\ns.serve_forever()\n",
            "py"
        ));
        assert!(!listens(
            "from http.server import BaseHTTPRequestHandler\n",
            "py"
        ));
    }

    #[test]
    fn next_start_is_a_server_unless_exported() {
        let morphic = r#"{"scripts": {"dev": "next dev", "build": "next build", "start": "next start"},
            "dependencies": {"next": "^16.2.6"}}"#;
        let nextchat = r#"{"scripts": {"dev": "concurrently -r \"yarn run mask:watch\" \"next dev\"",
            "start": "next start"}, "dependencies": {"next": "^14.1.1"}}"#;
        for pkg in [morphic, nextchat] {
            assert_verdict(Verdict::Violates, &[("package.json", pkg)]);
        }
        assert_verdict(
            Verdict::Abstain,
            &[
                ("package.json", morphic),
                (
                    "next.config.mjs",
                    "export default {\n  output: 'export',\n}\n",
                ),
            ],
        );
        // A tracker in the manifest that nothing initialises reports nothing.
        let tracked =
            r#"{"scripts": {"start": "next start"}, "dependencies": {"@sentry/nextjs": "^8"}}"#;
        assert_verdict(Verdict::Violates, &[("package.json", tracked)]);
        // Its init in the server config satisfies.
        assert_verdict(
            Verdict::Satisfies,
            &[
                ("package.json", tracked),
                (
                    "sentry.server.config.ts",
                    "import * as Sentry from \"@sentry/nextjs\";\n\nSentry.init({ dsn: process.env.SENTRY_DSN });\n",
                ),
            ],
        );
        // A library's dev script is not a server.
        let lib = r#"{"scripts": {"dev": "next dev", "start": "node dist/cli.js"}}"#;
        assert_verdict(Verdict::Abstain, &[("package.json", lib)]);
    }

    #[test]
    fn a_go_listener_counts_only_in_package_main() {
        let main = "package main\n\nfunc main() { http.ListenAndServe(\":80\", nil) }\n";
        assert!(listens(main, "go"));
        let lib = "package gin\n\nfunc (e *Engine) Run() { http.ListenAndServe(a, e) }\n";
        assert!(!listens(lib, "go"));
        let grpc = "package main\nfunc main() { s := grpc.NewServer(); s.Serve(l) }\n";
        assert!(listens(grpc, "go"));
    }

    #[test]
    fn python_and_js_listeners() {
        assert!(listens("import uvicorn\nuvicorn.run(app)\n", "py"));
        assert!(listens("app = Flask(__name__)\napp.run()\n", "py"));
        assert!(
            !listens("app.run()\n", "py"),
            "app.run alone is not a server"
        );
        assert!(listens("app.listen(3000)\n", "ts"));
        assert!(listens("http.createServer(h).listen(80)\n", "js"));
        // A framework's listen helper splits the two: not a service entry point.
        assert!(!listens(
            "const server = http.createServer(this.callback());\nreturn server.listen(...args);\n",
            "js"
        ));
    }

    #[test]
    fn alert_rule_files() {
        assert!(alert_rules(
            "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\n"
        ));
        assert!(alert_rules(
            "groups:\n  - name: api\n    rules:\n      - alert: HighErrorRate\n"
        ));
        assert!(!alert_rules(
            "groups:\n  - name: api\n    rules:\n      - record: x\n"
        ));
    }
}
