//! RC-069 ingress rate limiting and load shedding: whether a deployed service
//! holds any rate limiting, throttling or load shedding in its code or
//! config.
//!
//! RETRIEVAL ([`ingress_limits`]) records presence only, in its own walk of
//! the tree:
//!
//! - `entry_points`: service source files ([`in_service_code`], not a test
//!   file) that start a server a client reaches over the network, outside a
//!   non-production, teaching or scrape-only path.
//! - `unix_socket_only`: every one of them listens on a unix socket, so the
//!   server takes no traffic from the network.
//! - `deploy`: deployment manifests (a Dockerfile that exposes a port, a
//!   Helm chart, a Kubernetes workload, a Procfile `web` process) in the
//!   same production paths.
//! - `limiter_files`, `limiter_paths`, `limiter_settings`: the config and
//!   code files that put a limiter on the service's inbound traffic, each
//!   with the kind of setting that does ([`read_limiters`]): an ingress-nginx
//!   limit annotation, an nginx `limit_req` or `limit_conn` directive, an
//!   Envoy or Istio rate-limit filter, API gateway throttling or a WAF rate
//!   rule in Terraform, a Traefik or Kong rate-limit plugin attached to a
//!   route, or a limiter middleware installed on the server's router.
//! - `unread_paths`, `unread_settings`: the files whose limiter setting has
//!   a templated value, so whether it limits anything is not read.
//!
//!   Tests, examples, docs, vendored trees, prose, lock files, API
//!   descriptions (OpenAPI, JSON Schema) and data JSON are not evidence, and
//!   neither is a file that only names a limiter: a comment, an import, a
//!   limiter built and never installed.
//! - `repository_token`: the token of the scanned root's own name that
//!   marks the repository as sample or teaching material, or as one that
//!   serves no client traffic (a metrics exporter, a CSI driver).
//!
//! VERDICT ([`evaluate`]) satisfies when a limiter guards the ingress, and
//! violates in a completely walked repository read as a service, with an
//! entry point and a manifest of its own, where none does. It abstains when
//! the only limiter's value is templated.
//!
//! Privacy: the facts are paths, counts, a token and the scanner's own
//! labels for a kind of setting, never source text.

use crate::error_reporting::MAX_PATHS;
use crate::inventory::{read_capped, rel, SKIP_DIRS};
use crate::repo_kind::{
    dockerfile_serves, in_service_code, is_source, is_test_source, k8s_workload, LISTENERS,
    NOT_THE_REPO,
};
use crate::{RepoStructure, StructureFinding};
use rvl_config::non_production;
use rvl_core::Verdict;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// What the tree shows about a service's ingress limits (RC-069):
/// repo-relative paths, sorted, at most [`MAX_PATHS`] per list.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngressLimitsFacts {
    /// Service source files that start a network server.
    #[serde(default)]
    pub entry_points: Vec<String>,
    /// Every entry point listens on a unix socket.
    #[serde(default)]
    pub unix_socket_only: bool,
    /// Deployment manifests in a production path.
    #[serde(default)]
    pub deploy: Vec<String>,
    /// How many config or code files put a limiter on the ingress.
    #[serde(default)]
    pub limiter_files: u32,
    /// The first of them.
    #[serde(default)]
    pub limiter_paths: Vec<String>,
    /// The kind of setting that does, one per path of `limiter_paths`.
    #[serde(default)]
    pub limiter_settings: Vec<String>,
    /// Files whose limiter setting has a templated value.
    #[serde(default)]
    pub unread_paths: Vec<String>,
    /// The kind of that setting, one per path of `unread_paths`.
    #[serde(default)]
    pub unread_settings: Vec<String>,
    /// The token of the root directory's name that marks the repository as
    /// sample, teaching or non-serving material, if any.
    #[serde(default)]
    pub repository_token: Option<String>,
}

/// What code or config says, lowercased and matched as substrings, when it
/// may limit or shed what a service accepts: rate limits and throttles in
/// any spelling, the nginx and ingress-nginx limit directives and
/// annotations, limiter libraries (Go `x/time/rate`, tollbooth, httprate,
/// redis_rate, slowapi, Bucket4j, Rack::Attack, governor), the token and
/// leaky bucket algorithms, a 429 answer, caps on requests in flight, load
/// shedding, backpressure and semaphores. A file that names none is not
/// read for a limiter; one that does is read by [`read_limiters`].
pub const LIMITER_VOCABULARY: &[&str] = &[
    "ratelimit",
    "rate-limit",
    "rate_limit",
    "rate limit",
    "limit-rps",
    "limit_rps",
    "limit-rpm",
    "limit_rpm",
    "limit_req",
    "limit_conn",
    "limit-connections",
    "limit-burst",
    "throttl",
    "limiter",
    "slowapi",
    "golang.org/x/time/rate",
    "tollbooth",
    "redis_rate",
    "bucket4j",
    "rack-attack",
    "rack::attack",
    "httprate",
    "governor",
    "concurrencylimit",
    "inflightreq",
    "rate_based_statement",
    "loadshed",
    "leaky bucket",
    "token bucket",
    "toomanyrequests",
    "too many requests",
    "status 429",
    "concurrency limit",
    "max concurren",
    "max in flight",
    "load shed",
    "backpressure",
    "semaphore",
    "限流",
];

/// Server markers of [`LISTENERS`] that also match clients, tools and
/// tests (a bare listen, a dev-server `app.run`), so they do not make an
/// entry point here.
const GENERIC_LISTENERS: &[&str] = &[
    "net.Listen(",
    ".listen(",
    "app.run(",
    "serve_forever(",
    "TcpListener::bind",
];

/// Web-framework constructors that start a server, by source extension, on
/// top of [`LISTENERS`].
const FRAMEWORK_SERVERS: &[(&[&str], &[&str])] = &[
    (&["go"], &["gin.New(", "chi.NewRouter("]),
    (&["py"], &["get_wsgi_application(", "get_asgi_application("]),
    (
        &["js", "mjs", "cjs", "ts"],
        &["NestFactory.create(", "new Hono("],
    ),
    (&["java", "kt"], &["@RestController"]),
];

/// What a server's source says when it listens on a unix socket.
const UNIX_SOCKET_MARKERS: &[&str] = &["\"unix\"", "'unix'", "unix://", "AF_UNIX", "UnixListener"];

/// Substrings of a lowercased entry-point path that mark a scrape or probe
/// endpoint, which serves the platform and not clients.
const SCRAPE_ONLY: &[&str] = &[
    "metric",
    "health",
    "pprof",
    "probe",
    "exporter",
    "telemetry",
    "debug",
];

/// Tokens of the root directory's name, on top of
/// [`non_production::root_token`], that mark a repository as teaching
/// material or as one that serves no client traffic: a metrics exporter, a
/// CSI driver (gRPC to the kubelet on a node-local socket).
const NOT_SERVING_REPOSITORY_TOKENS: &[&str] = &[
    "edition",
    "book",
    "academy",
    "learn",
    "class",
    "codespaces",
    "exercises",
    "bootcamp",
    "exporter",
    "csi",
];

/// Prefixes of a numbered teaching directory (`chapter3/`, `day-2/`).
const TEACHING_DIR_PREFIXES: &[&str] = &["chapter", "ch", "day", "lesson", "module"];

/// Extensions, lowercased, of the code and config files the vocabulary is
/// read in.
const READ_EXTS: &[&str] = &[
    "go",
    "py",
    "js",
    "mjs",
    "cjs",
    "ts",
    "tsx",
    "jsx",
    "rs",
    "java",
    "kt",
    "cs",
    "rb",
    "php",
    "scala",
    "ex",
    "exs",
    "lua",
    "c",
    "cc",
    "cpp",
    "h",
    "swift",
    "groovy",
    "yaml",
    "yml",
    "json",
    "toml",
    "tf",
    "hcl",
    "tpl",
    "conf",
    "cfg",
    "ini",
    "properties",
    "xml",
    "cue",
    "jsonnet",
    "libsonnet",
];

/// Lock files: dependency resolution data, not config.
const LOCK_FILES: &[&str] = &["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml"];

/// Read the ingress-limit facts of the repository at `root`, in a walk that
/// skips vendored and build directories and the directories that say what
/// the repository works on (tests, examples, docs).
pub fn ingress_limits(root: &Path) -> IngressLimitsFacts {
    let mut entry = BTreeSet::new();
    let mut unix = 0usize;
    let mut deploy = BTreeSet::new();
    let mut limiters = Limiters::default();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(ft) = e.file_type() else {
                continue;
            };
            let name = e.file_name().to_string_lossy().into_owned();
            if ft.is_dir() {
                let lower = name.to_ascii_lowercase();
                if !SKIP_DIRS.contains(&name.as_str()) && !NOT_THE_REPO.contains(&lower.as_str()) {
                    stack.push(e.path());
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let path = e.path();
            let rp = rel(root, &path);
            let ext = Path::new(&name)
                .extension()
                .and_then(|x| x.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let reads = READ_EXTS.contains(&ext.as_str()) && !is_test_file(&name, &ext);
            let manifest = is_manifest(&name, &ext);
            if !reads && !manifest {
                continue;
            }
            let text = read_capped(&path);
            if reads && !is_lock_file(&name) && evidence_path(&rp) && !api_description(&name, &text)
            {
                read_limiters(&rp, &ext, &text, &mut limiters);
            }
            if !production(&rp) {
                continue;
            }
            if manifest && deploys(&name, &ext, &text) {
                deploy.insert(rp);
            } else if is_source(&ext) && reads && serves_clients(&ext, &text) {
                if UNIX_SOCKET_MARKERS.iter().any(|m| text.contains(m)) {
                    unix += 1;
                }
                entry.insert(rp);
            }
        }
    }
    let unix_socket_only = !entry.is_empty() && unix == entry.len();
    let cap = |s: BTreeSet<String>| s.into_iter().take(MAX_PATHS).collect();
    let guards = limiters.guarding();
    let unread: BTreeMap<_, _> = limiters
        .templated
        .into_iter()
        .filter(|(rp, _)| !guards.contains_key(rp))
        .collect();
    let split = |m: BTreeMap<String, &str>| -> (Vec<String>, Vec<String>) {
        m.into_iter()
            .take(MAX_PATHS)
            .map(|(rp, label)| (rp, label.to_string()))
            .unzip()
    };
    let limiter_files = u32::try_from(guards.len()).unwrap_or(u32::MAX);
    let (limiter_paths, limiter_settings) = split(guards);
    let (unread_paths, unread_settings) = split(unread);
    IngressLimitsFacts {
        entry_points: cap(entry),
        unix_socket_only,
        deploy: cap(deploy),
        limiter_files,
        limiter_paths,
        limiter_settings,
        unread_paths,
        unread_settings,
        repository_token: repository_token(root),
    }
}

/// Whether config or code `text` names a limiter: a [`LIMITER_VOCABULARY`]
/// entry in any case.
fn names_a_limiter(text: &str) -> bool {
    let lower = text.to_lowercase();
    LIMITER_VOCABULARY.iter().any(|w| lower.contains(w))
}

/// Directories of documentation, analysis or data, on top of the walk's
/// [`NOT_THE_REPO`]: what they hold describes or measures a limiter, it does
/// not put one in place.
const NOT_EVIDENCE_DIRS: &[&str] = &[
    "documentation",
    "wiki",
    "site",
    "website",
    "manual",
    "guide",
    "guides",
    "analysis",
    "data",
    "dataset",
    "datasets",
    "reports",
];

/// Whether a limiter in the file at repo-relative `rp` can guard the
/// deployed service: in service code, in no non-production, teaching,
/// documentation or data directory.
fn evidence_path(rp: &str) -> bool {
    let dir = rp.rsplit_once('/').map_or("", |(d, _)| d);
    in_service_code(rp)
        && non_production::path_token(&format!("{dir}/")).is_none()
        && !dir.split('/').any(|d| {
            teaching_dir(d) || NOT_EVIDENCE_DIRS.contains(&d.to_ascii_lowercase().as_str())
        })
}

/// Whether the file `name` with `text` describes an API (OpenAPI, Swagger,
/// AsyncAPI, JSON Schema): a limit it documents is not one in place.
fn api_description(name: &str, text: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if ["openapi", "swagger", "asyncapi", ".schema."]
        .iter()
        .any(|t| name.contains(t))
    {
        return true;
    }
    let head: String = text.chars().take(2048).collect::<String>().to_lowercase();
    ["\"openapi\"", "\"swagger\"", "\"asyncapi\"", "\"$schema\""]
        .iter()
        .any(|k| head.contains(k))
        || head.lines().any(|l| {
            ["openapi:", "swagger:", "asyncapi:"]
                .iter()
                .any(|k| l.starts_with(k))
        })
}

/// What one setting says about a limiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// It limits the service's inbound traffic; the label names the setting.
    Guards(&'static str),
    /// It would, but its value is templated and not read.
    Templated(&'static str),
}

/// The limiters of one walk.
#[derive(Default)]
struct Limiters {
    /// Files with a limiter on the ingress, with the first setting read.
    guards: BTreeMap<String, &'static str>,
    /// Files with a limiter setting whose value is templated.
    templated: BTreeMap<String, &'static str>,
    /// Traefik middlewares and Kong plugins that limit, by name, path and
    /// label: they guard only a route that names them.
    attachable: Vec<(String, String, &'static str)>,
    /// The names routes attach middlewares and plugins by.
    attached: BTreeSet<String>,
}

impl Limiters {
    fn note(&mut self, rp: &str, reading: Reading) {
        let (map, label) = match reading {
            Reading::Guards(l) => (&mut self.guards, l),
            Reading::Templated(l) => (&mut self.templated, l),
        };
        map.entry(rp.to_string()).or_insert(label);
    }

    /// The files with a limiter on the ingress, attachable ones included
    /// when a route names them (a Kubernetes reference may carry the
    /// namespace as a prefix).
    fn guarding(&self) -> BTreeMap<String, &'static str> {
        let mut guards = self.guards.clone();
        for (name, rp, label) in &self.attachable {
            let suffix = format!("-{name}");
            if self
                .attached
                .iter()
                .any(|r| r == name || r.ends_with(&suffix))
            {
                guards.entry(rp.clone()).or_insert(label);
            }
        }
        guards
    }
}

/// Source extensions read for a limiter middleware.
const CODE_EXTS: &[&str] = &[
    "go", "py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "rs", "java", "kt", "cs", "rb", "php",
    "scala", "ex", "exs",
];

/// Read the limiters of the file at `rp` with extension `ext` into `acc`.
/// A file that names no [`LIMITER_VOCABULARY`] entry holds none, though a
/// manifest may still attach one by name.
fn read_limiters(rp: &str, ext: &str, text: &str, acc: &mut Limiters) {
    let yaml = matches!(ext, "yaml" | "yml" | "tpl");
    if yaml || ext == "toml" {
        attached_names(text, &mut acc.attached);
    }
    if !names_a_limiter(text) {
        return;
    }
    let readings: Vec<Reading> = match ext {
        "json" if text.contains("\"typed_config\"") => envoy(text).into_iter().collect(),
        "tf" | "hcl" => terraform(text).into_iter().collect(),
        "conf" => nginx(text).into_iter().collect(),
        _ if yaml => [ingress_nginx(text), nginx(text), envoy(text)]
            .into_iter()
            .flatten()
            .collect(),
        _ if CODE_EXTS.contains(&ext) => middleware(ext, text).into_iter().collect(),
        _ => vec![],
    };
    for r in readings {
        acc.note(rp, r);
    }
    if yaml || ext == "toml" {
        plugins(rp, text, acc);
    }
}

/// The lines of config or code, trimmed, without blank and comment lines.
fn config_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|l| {
        !l.is_empty()
            && !["#", "//", "/*", "*", "--"]
                .iter()
                .any(|c| l.starts_with(c))
    })
}

/// What a setting's value says.
#[derive(Debug, PartialEq, Eq)]
enum Value {
    /// A number above zero.
    Positive,
    /// A template, variable or expression.
    Templated,
    /// Anything else: zero, a negative (off), a word.
    Other,
}

/// Template and variable markers in a value.
const TEMPLATE_MARKERS: &[&str] = &["{{", "${", "<%", "var.", "local.", "module."];

/// Read the value `v` after a `:` or `=`, quotes, a trailing comma and an
/// end-of-line comment removed.
fn value_of(v: &str) -> Value {
    let v = v.split(" #").next().unwrap_or(v).trim();
    let v = v
        .trim_end_matches(',')
        .trim()
        .trim_matches(['"', '\''])
        .trim();
    if TEMPLATE_MARKERS.iter().any(|m| v.contains(m)) {
        Value::Templated
    } else if v.parse::<f64>().is_ok_and(|n| n > 0.0) {
        Value::Positive
    } else {
        Value::Other
    }
}

/// The reading of a limiter setting labelled `label` with value `v`.
fn reading_of(label: &'static str, v: &str) -> Option<Reading> {
    match value_of(v) {
        Value::Positive => Some(Reading::Guards(label)),
        Value::Templated => Some(Reading::Templated(label)),
        Value::Other => None,
    }
}

/// A setting's guarding reading if any, else its first templated one.
fn decide(readings: impl IntoIterator<Item = Reading>) -> Option<Reading> {
    let mut templated = None;
    for r in readings {
        match r {
            Reading::Guards(_) => return Some(r),
            Reading::Templated(_) => {
                templated.get_or_insert(r);
            }
        }
    }
    templated
}

/// The ingress-nginx annotations that limit a host's traffic, with labels.
const INGRESS_NGINX_LIMITS: &[(&str, &str)] = &[
    ("limit-rps", "the ingress-nginx limit-rps annotation"),
    ("limit-rpm", "the ingress-nginx limit-rpm annotation"),
    (
        "limit-connections",
        "the ingress-nginx limit-connections annotation",
    ),
    (
        "global-rate-limit",
        "the ingress-nginx global-rate-limit annotation",
    ),
];

/// An ingress-nginx limit annotation with a value above zero.
fn ingress_nginx(text: &str) -> Option<Reading> {
    const PREFIX: &str = "nginx.ingress.kubernetes.io/";
    decide(config_lines(text).filter_map(|l| {
        let rest = &l[l.find(PREFIX)? + PREFIX.len()..];
        let (key, value) = rest.split_once(':')?;
        let key = key.trim().trim_end_matches(['"', '\'']);
        let (_, label) = INGRESS_NGINX_LIMITS.iter().find(|(k, _)| *k == key)?;
        reading_of(label, value)
    }))
}

/// An nginx `limit_req` or `limit_conn` directive, which applies a zone's
/// limit (the `_zone` directives only define one).
fn nginx(text: &str) -> Option<Reading> {
    config_lines(text).find_map(|l| {
        let (directive, rest) = l.split_once(char::is_whitespace)?;
        if rest.trim().is_empty() {
            return None;
        }
        match directive {
            "limit_req" => Some(Reading::Guards("an nginx limit_req directive")),
            "limit_conn" => Some(Reading::Guards("an nginx limit_conn directive")),
            _ => None,
        }
    })
}

/// An Envoy or Istio rate-limit filter, or an Envoy Gateway rate-limit
/// policy. The HTTP local rate-limit filter enforces nothing until
/// `filter_enforced` is set.
fn envoy(text: &str) -> Option<Reading> {
    let body = config_lines(text)
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    let has = |names: &[&str]| names.iter().any(|n| body.contains(n));
    if has(&[
        "envoy.filters.network.local_ratelimit",
        "envoy.extensions.filters.network.local_ratelimit",
    ]) {
        return Some(Reading::Guards("an Envoy network local rate-limit filter"));
    }
    if has(&[
        "envoy.filters.http.ratelimit",
        "envoy.extensions.filters.http.ratelimit.",
    ]) {
        return Some(Reading::Guards("an Envoy global rate-limit filter"));
    }
    if has(&[
        "envoy.filters.http.local_ratelimit",
        "envoy.extensions.filters.http.local_ratelimit",
    ]) && body.contains("filter_enforced")
    {
        const LABEL: &str = "an Envoy local rate-limit filter";
        let templated = body.lines().any(|l| {
            (l.contains("max_tokens") || l.contains("tokens_per_fill"))
                && TEMPLATE_MARKERS[..3].iter().any(|m| l.contains(m))
        });
        return Some(if templated {
            Reading::Templated(LABEL)
        } else {
            Reading::Guards(LABEL)
        });
    }
    (body.contains("kind: backendtrafficpolicy") && body.contains("ratelimit:"))
        .then_some(Reading::Guards("an Envoy Gateway rate-limit policy"))
}

/// API gateway throttling, a WAF rate-based rule, a Cloud Armor rate limit
/// or an API Management rate-limit policy in Terraform.
fn terraform(text: &str) -> Option<Reading> {
    let usage_plan = text.contains("throttle_settings");
    decide(config_lines(text).filter_map(|l| {
        let lower = l.to_ascii_lowercase();
        if lower.starts_with("rate_based_statement") {
            return Some(Reading::Guards("a WAF rate-based rule"));
        }
        if lower.starts_with("rate_limit_options") {
            return Some(Reading::Guards("a Cloud Armor rate-limit rule"));
        }
        if lower.contains("<rate-limit") {
            return Some(Reading::Guards("an API Management rate-limit policy"));
        }
        let (key, value) = l.split_once('=')?;
        let label = match key.trim() {
            "throttling_rate_limit" => "the API gateway throttling_rate_limit setting",
            "throttling_burst_limit" => "the API gateway throttling_burst_limit setting",
            "rate_limit" if usage_plan => "the API gateway usage plan rate_limit",
            "burst_limit" if usage_plan => "the API gateway usage plan burst_limit",
            _ => return None,
        };
        reading_of(label, value)
    }))
}

/// What a line of code says when it names a limiter, lowercased.
const LIMITER_WORDS: &[&str] = &[
    "ratelimit",
    "rate_limit",
    "rate-limit",
    "limiter",
    "throttl",
    "governor",
    "concurrencylimit",
    "loadshed",
    "rack::attack",
    "httprate",
    "tollbooth",
    "slowapi",
];

/// Calls, lowercased, that install what the same line names on a router,
/// a server or an app: middleware, a layer, an interceptor, a filter, a
/// guard, or the handler a server serves.
const REGISTRATIONS: &[&str] = &[
    ".use(",
    ".layer(",
    ".wrap(",
    "add_middleware(",
    "middleware.use",
    "->middleware(",
    "route::middleware(",
    "useratelimiter(",
    "requireratelimiting(",
    "unaryinterceptor(",
    "streaminterceptor(",
    "addinterceptor(",
    "addfilter",
    "useguards(",
    "useclass:",
    "init_app(",
    "app=app",
    "(app,",
    "(app)",
    "listenandserve",
    "handler:",
];

/// Calls and attributes, lowercased, that install a limiter by
/// themselves: tollbooth's handler wrappers, Laravel's throttle middleware,
/// ASP.NET Core's rate-limiting attribute.
const SELF_REGISTERING: &[&str] = &[
    "limithandler(",
    "limitfunchandler(",
    "'throttle:",
    "\"throttle:",
    "[enableratelimiting",
];

/// Lines, lowercased, that import or define and so install nothing.
const NOT_INSTALLING: &[&str] = &[
    "import ",
    "from ",
    "use ",
    "using ",
    "require",
    "package ",
    "func ",
    "def ",
    "async def ",
    "fn ",
    "pub fn ",
    "pub async fn ",
    "class ",
    "function ",
    "export function ",
    "type ",
    "interface ",
];

/// A limiter installed on the server's router: a line that names a limiter
/// and installs it ([`REGISTRATIONS`]), a decorator or annotation that
/// names one on a route, a Django `MIDDLEWARE` entry, or a call that
/// installs one by itself. A limiter imported or built and never installed
/// does not count.
fn middleware(ext: &str, text: &str) -> Option<Reading> {
    config_lines(text)
        .any(|l| {
            let lower = l.to_lowercase();
            if NOT_INSTALLING.iter().any(|p| lower.starts_with(p)) {
                return false;
            }
            if SELF_REGISTERING.iter().any(|m| lower.contains(m)) {
                return true;
            }
            LIMITER_WORDS.iter().any(|w| lower.contains(w))
                && (REGISTRATIONS.iter().any(|m| lower.contains(m))
                    || lower.starts_with('@')
                    || (ext == "py"
                        && lower.starts_with(['\'', '"'])
                        && lower.contains("middleware")))
        })
        .then_some(Reading::Guards(
            "rate-limit middleware installed on the router",
        ))
}

const TRAEFIK: &str = "a Traefik rate-limit middleware";
const KONG: &str = "a Kong rate-limiting plugin";

/// The Kong plugins that limit a route's request rate.
const KONG_LIMITS: &[&str] = &["rate-limiting", "rate-limiting-advanced"];

/// Traefik middlewares and Kong plugins that limit: a Traefik
/// `rateLimit` or `inFlightReq` middleware (a CRD, a file-provider entry or
/// a Docker label) or a Kong rate-limiting plugin (a `KongPlugin`, a
/// `KongClusterPlugin` or a declarative config entry). A Kong global
/// cluster plugin or declarative entry applies by itself; the others guard
/// a route that names them ([`attached_names`]).
fn plugins(rp: &str, text: &str, acc: &mut Limiters) {
    let mut attachable = |name: &str, label| {
        if TEMPLATE_MARKERS[..3].iter().any(|m| name.contains(m)) {
            acc.templated.entry(rp.to_string()).or_insert(label);
        } else if !name.is_empty() {
            acc.attachable
                .push((name.to_string(), rp.to_string(), label));
        }
    };
    for l in config_lines(text) {
        let lower = l.to_ascii_lowercase();
        let rest = lower
            .split_once("traefik.http.middlewares.")
            .map(|(_, r)| r)
            .or_else(|| lower.strip_prefix("[http.middlewares."));
        if let Some((name, tail)) = rest.and_then(|r| r.split_once('.')) {
            if tail.starts_with("ratelimit") || tail.starts_with("inflightreq") {
                attachable(name.trim_matches(['"', '\'']), TRAEFIK);
            }
        }
    }
    let mut global = false;
    for doc in text.split("\n---") {
        match top_level(doc, "kind").as_deref() {
            Some("Middleware") => {
                if has_key(doc, &["ratelimit:", "inflightreq:"]) {
                    attachable(&metadata_name(doc).unwrap_or_default(), TRAEFIK);
                }
            }
            Some(kind @ ("KongPlugin" | "KongClusterPlugin")) => {
                if kong_limit(doc) {
                    if kind == "KongClusterPlugin" && kong_global(doc) {
                        global = true;
                    } else {
                        attachable(&metadata_name(doc).unwrap_or_default(), KONG);
                    }
                }
            }
            _ => {
                if doc.contains("_format_version") && kong_limit(doc) {
                    global = true;
                }
                if has_key(doc, &["middlewares:"]) {
                    for name in middleware_entries(doc) {
                        attachable(&name, TRAEFIK);
                    }
                }
            }
        }
    }
    if global {
        acc.note(rp, Reading::Guards(KONG));
    }
}

/// The leading spaces of `line`.
fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// The value of top-level key `key` in YAML document `doc`, unquoted.
fn top_level(doc: &str, key: &str) -> Option<String> {
    doc.lines().find_map(|l| {
        let v = l.strip_prefix(key)?.strip_prefix(':')?;
        Some(v.trim().trim_matches(['"', '\'']).to_string())
    })
}

/// Whether YAML document `doc` has a key of `keys`, lowercased, on a line.
fn has_key(doc: &str, keys: &[&str]) -> bool {
    config_lines(doc).any(|l| {
        let l = l.to_ascii_lowercase();
        keys.iter().any(|k| l.starts_with(k))
    })
}

/// The `metadata.name` of a Kubernetes YAML document.
fn metadata_name(doc: &str) -> Option<String> {
    let mut lines = doc.lines().skip_while(|l| l.trim_end() != "metadata:");
    lines.next()?;
    lines
        .take_while(|l| l.trim().is_empty() || indent_of(l) > 0)
        .find_map(|l| l.trim().strip_prefix("name:"))
        .map(|v| v.trim().trim_matches(['"', '\'']).to_string())
}

/// Whether a Kong document enables a rate-limiting plugin.
fn kong_limit(doc: &str) -> bool {
    config_lines(doc).any(|l| {
        let l = l.trim_start_matches("- ");
        ["plugin:", "name:"].iter().any(|k| {
            l.strip_prefix(k)
                .is_some_and(|v| KONG_LIMITS.contains(&v.trim().trim_matches(['"', '\''])))
        })
    })
}

/// Whether a `KongClusterPlugin` carries the `global: "true"` label, which
/// applies it to every route.
fn kong_global(doc: &str) -> bool {
    config_lines(doc).any(|l| {
        l.strip_prefix("global:")
            .is_some_and(|v| v.trim().trim_matches(['"', '\'']) == "true")
    })
}

/// The names of the Traefik file-provider middlewares of `doc` that limit:
/// the key a `rateLimit:` or `inFlightReq:` line sits under.
fn middleware_entries(doc: &str) -> Vec<String> {
    let lines: Vec<&str> = doc.lines().collect();
    let mut names = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let key = l.trim().to_ascii_lowercase();
        if !(key.starts_with("ratelimit:") || key.starts_with("inflightreq:")) {
            continue;
        }
        let indent = indent_of(l);
        let parent = lines[..i]
            .iter()
            .rev()
            .find(|p| !p.trim().is_empty() && indent_of(p) < indent);
        if let Some(name) = parent.and_then(|p| p.trim().strip_suffix(':')) {
            names.push(name.trim_matches(['"', '\'']).to_ascii_lowercase());
        }
    }
    names
}

/// The names a route attaches middlewares or plugins by, lowercased and
/// without a `@provider` suffix: a Kong `konghq.com/plugins` annotation, or
/// a Traefik `middlewares` key, label or annotation, inline or as a list.
fn attached_names(text: &str, out: &mut BTreeSet<String>) {
    let mut push = |tok: &str| {
        let tok = tok.split('@').next().unwrap_or(tok).trim();
        if !tok.is_empty() {
            out.insert(tok.to_string());
        }
    };
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let rest = if let Some(at) = lower.find("konghq.com/plugins") {
            &lower[at + "konghq.com/plugins".len()..]
        } else if let Some(at) = lower.rfind("middlewares") {
            &lower[at + "middlewares".len()..]
        } else {
            continue;
        };
        let rest = rest.trim_start_matches(['"', '\'']).trim_start();
        let Some(value) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('=')) else {
            continue;
        };
        if !value.trim().is_empty() {
            value
                .split([',', '[', ']', '"', '\'', ' ', '\t'])
                .for_each(&mut push);
            continue;
        }
        let indent = indent_of(line);
        for next in &lines[i + 1..] {
            if next.trim().is_empty() {
                continue;
            }
            let item = next.trim().strip_prefix("- ");
            if indent_of(next) < indent || (indent_of(next) == indent && item.is_none()) {
                break;
            }
            if let Some(item) = item {
                let item = item.trim();
                let item = item.strip_prefix("name:").unwrap_or(item);
                push(&item.trim().trim_matches(['"', '\'']).to_ascii_lowercase());
            }
        }
    }
}

/// Whether source `text` of extension `ext` starts a server a client
/// reaches: a [`LISTENERS`] marker that is not generic, or a framework
/// constructor.
fn serves_clients(ext: &str, text: &str) -> bool {
    [LISTENERS, FRAMEWORK_SERVERS]
        .iter()
        .flat_map(|t| t.iter())
        .filter(|(exts, _)| exts.contains(&ext))
        .flat_map(|(_, markers)| markers.iter())
        .filter(|m| !GENERIC_LISTENERS.contains(m))
        .any(|m| text.contains(m))
}

/// A file that may deploy the service: a Dockerfile, a Helm chart, a
/// Procfile or a YAML manifest.
fn is_manifest(name: &str, ext: &str) -> bool {
    name == "Dockerfile"
        || name.starts_with("Dockerfile.")
        || ext == "dockerfile"
        || name == "Chart.yaml"
        || name == "Procfile"
        || ext == "yaml"
        || ext == "yml"
}

/// Whether the manifest `name` with `text` deploys a long-running server.
fn deploys(name: &str, ext: &str, text: &str) -> bool {
    if name == "Chart.yaml" {
        true
    } else if name == "Procfile" {
        text.lines().any(|l| l.starts_with("web:"))
    } else if ext == "yaml" || ext == "yml" {
        k8s_workload(text)
    } else {
        dockerfile_serves(text)
    }
}

/// Test files by name, beyond [`is_test_source`]: Rust, JVM, .NET and Ruby
/// conventions.
fn is_test_file(name: &str, ext: &str) -> bool {
    let stem = name.strip_suffix(&format!(".{ext}")).unwrap_or(name);
    is_test_source(name)
        || stem.ends_with("_test")
        || stem.ends_with("_spec")
        || (matches!(ext, "java" | "kt" | "cs" | "scala" | "groovy")
            && (stem.ends_with("Test") || stem.ends_with("Tests")))
}

fn is_lock_file(name: &str) -> bool {
    LOCK_FILES.contains(&name) || name.ends_with(".lock")
}

/// Whether the entry point or manifest at repo-relative `rp` is part of
/// what the service deploys: in service code, in no directory with a
/// non-production token, in no numbered teaching directory, and not a
/// scrape or probe endpoint.
fn production(rp: &str) -> bool {
    let dir = rp.rsplit_once('/').map_or("", |(d, _)| d);
    let lower = rp.to_ascii_lowercase();
    in_service_code(rp)
        && non_production::path_token(&format!("{dir}/")).is_none()
        && !dir.split('/').any(teaching_dir)
        && !SCRAPE_ONLY.iter().any(|t| lower.contains(t))
}

/// A directory of teaching material: `exercises`, a numbered directory, or
/// a chapter, day, lesson or module number.
fn teaching_dir(d: &str) -> bool {
    let d = d.to_ascii_lowercase();
    if d == "exercises" || d.starts_with(|c: char| c.is_ascii_digit()) {
        return true;
    }
    TEACHING_DIR_PREFIXES.iter().any(|p| {
        d.strip_prefix(p)
            .map(|rest| rest.trim_start_matches(['-', '_']))
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    })
}

/// The token of the scanned root's name that marks it as sample, teaching
/// or non-serving material: [`non_production::root_token`], then a whole
/// token of [`NOT_SERVING_REPOSITORY_TOKENS`].
fn repository_token(root: &Path) -> Option<String> {
    if let Some(t) = non_production::root_token(root) {
        return Some(t.to_string());
    }
    let name = match root.file_name() {
        Some(n) => n.to_os_string(),
        None => root.canonicalize().ok()?.file_name()?.to_os_string(),
    };
    let name = name.to_string_lossy().to_lowercase();
    name.split(|c: char| !c.is_alphanumeric())
        .find(|t| NOT_SERVING_REPOSITORY_TOKENS.contains(t))
        .map(str::to_string)
}

const CONTROL: &str = "RC-069";
const CONTROL_NAME: &str = "ingress rate limiting and load shedding";

/// RC-069 from the facts: satisfies when a limiter guards the ingress;
/// violates only in a completely walked repository read as a service, with
/// a network entry point and a manifest of its own in production paths,
/// where none does. Abstains otherwise, and when the only limiter's value
/// is templated.
pub(crate) fn evaluate(facts: &RepoStructure) -> StructureFinding {
    crate::only_in_a_service(from_the_tree(facts), &facts.repo_kind)
}

/// RC-069 from the tree's ingress facts alone, before the repository's
/// kind is read.
fn from_the_tree(facts: &RepoStructure) -> StructureFinding {
    let g = &facts.ingress_limits;
    let mk = |verdict, reason: String, evidence: Vec<String>| StructureFinding {
        control: CONTROL,
        control_name: CONTROL_NAME,
        verdict,
        reason,
        evidence,
        detail: String::new(),
        fix: "limit requests per caller at the service or its ingress (a rate-limit middleware, \
              an ingress or gateway rate-limit setting) and cap requests in flight, rejecting \
              the excess with 429 or 503 before any work is done; make the limits configurable \
              and keep health checks exempt"
            .into(),
        severity: "medium",
        weak: false,
    };
    if let Some(token) = &g.repository_token {
        return mk(
            Verdict::Abstain,
            format!(
                "the repository's name marks it as sample, teaching or non-serving material \
                 ({token})"
            ),
            vec![],
        );
    }
    if let Some((path, setting)) = g.limiter_paths.first().zip(g.limiter_settings.first()) {
        let more = match g.limiter_files {
            0 | 1 => String::new(),
            n => format!(", and {} more file(s)", n - 1),
        };
        return mk(
            Verdict::Satisfies,
            format!("{setting} in {path} limits the service's inbound traffic{more}"),
            g.limiter_paths.clone(),
        );
    }
    if g.entry_points.is_empty() {
        return mk(
            Verdict::Abstain,
            "no server entry point for client traffic in a production path".into(),
            vec![],
        );
    }
    if g.deploy.is_empty() {
        return mk(
            Verdict::Abstain,
            "no deployment manifest in a production path".into(),
            vec![],
        );
    }
    if g.unix_socket_only {
        return mk(
            Verdict::Abstain,
            format!(
                "every server entry point listens on a unix socket ({}): no network ingress",
                g.entry_points.join(", ")
            ),
            g.entry_points.clone(),
        );
    }
    if let Some((path, setting)) = g.unread_paths.first().zip(g.unread_settings.first()) {
        return mk(
            Verdict::Abstain,
            format!(
                "{setting} in {path} has a templated value: whether it limits the ingress is \
                 not read"
            ),
            g.unread_paths.clone(),
        );
    }
    if !facts.walk_complete {
        return mk(
            Verdict::Abstain,
            "walk truncated: absence of a limiter is not evidence".into(),
            vec![],
        );
    }
    mk(
        Verdict::Violates,
        format!(
            "the service starts a server ({} entry point(s)) and is deployed ({} file(s)), and \
             no ingress, proxy or gateway setting and no router middleware limits its \
             request rate or sheds load",
            g.entry_points.len(),
            g.deploy.len()
        ),
        [g.entry_points.clone(), g.deploy.clone()].concat(),
    )
    .with_detail(format!(
        "entry points: {}; deployed by: {}",
        g.entry_points.join(", "),
        g.deploy.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RepoKind;

    /// The inventory of a tree of `(path, text)` files under a root named
    /// `root`.
    fn facts_in(root: &str, files: &[(&str, &str)]) -> RepoStructure {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join(root);
        for (rp, text) in files {
            let path = base.join(rp);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        crate::inventory(&base)
    }

    fn verdict(files: &[(&str, &str)]) -> StructureFinding {
        evaluate(&facts_in("orders", files))
    }

    const GO_MOD: (&str, &str) = ("go.mod", "module example.com/orders\n\ngo 1.22\n");
    const SERVER: (&str, &str) = (
        "cmd/orders/main.go",
        "package main\n\nfunc main() { http.ListenAndServe(\":8080\", routes()) }\n",
    );
    const WORKLOAD: (&str, &str) = (
        "deploy/orders.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: orders\n",
    );

    /// The flagged class: a deployed server with no limiter anywhere.
    #[test]
    fn a_service_with_no_limiter_violates() {
        let f = verdict(&[GO_MOD, SERVER, WORKLOAD]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert_eq!(f.evidence, [SERVER.0, WORKLOAD.0], "{f:?}");
    }

    /// A limiter an ingress, a proxy or the router applies satisfies, and
    /// the reason names the file and the setting; one only built, or a
    /// comment that names a 429, does not.
    #[test]
    fn a_limiter_on_the_ingress_satisfies_and_a_named_one_does_not() {
        for (limiter, setting) in [
            (
                (
                    "deploy/ingress.yaml",
                    "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n    \
                     nginx.ingress.kubernetes.io/limit-rps: \"10\"\n",
                ),
                "the ingress-nginx limit-rps annotation",
            ),
            (
                ("config/nginx.conf", "limit_req zone=api burst=20;\n"),
                "an nginx limit_req directive",
            ),
        ] {
            let f = verdict(&[GO_MOD, SERVER, WORKLOAD, limiter]);
            assert_eq!(f.verdict, Verdict::Satisfies, "{limiter:?}: {f:?}");
            assert_eq!(f.evidence, [limiter.0], "{f:?}");
            assert_eq!(
                f.reason,
                format!("{setting} in {} limits the service's inbound traffic", limiter.0)
            );
        }
        for named in [
            (
                "internal/middleware/limit.go",
                "package middleware\n\nimport \"golang.org/x/time/rate\"\n\nvar l = rate.NewLimiter(10, 20)\n",
            ),
            (
                "internal/http/shed.go",
                "package http\n\n// Reply 429 Too Many Requests when the queue is full.\n",
            ),
        ] {
            let f = verdict(&[GO_MOD, SERVER, WORKLOAD, named]);
            assert_eq!(f.verdict, Verdict::Violates, "{named:?}: {f:?}");
        }
    }

    /// One limiter kind: a file that satisfies, one of the same kind that
    /// does not limit (the service violates), and documentation or an API
    /// description that names it (the result is not satisfies).
    struct Case {
        guards: &'static [(&'static str, &'static str)],
        setting: &'static str,
        does_not: &'static [(&'static str, &'static str)],
        mentions: &'static [(&'static str, &'static str)],
    }

    fn check(kind: &str, case: &Case) {
        let base = [GO_MOD, SERVER, WORKLOAD];
        let f = verdict(&[&base[..], case.guards].concat());
        assert_eq!(f.verdict, Verdict::Satisfies, "{kind}: {f:?}");
        assert!(f.reason.starts_with(case.setting), "{kind}: {f:?}");
        let f = verdict(&[&base[..], case.does_not].concat());
        assert_eq!(f.verdict, Verdict::Violates, "{kind}: {f:?}");
        let f = verdict(&[&base[..], case.mentions].concat());
        assert_ne!(f.verdict, Verdict::Satisfies, "{kind}: {f:?}");
    }

    /// An API description file that documents a limit.
    const OPENAPI: (&str, &str) = (
        "api/openapi.yaml",
        "openapi: 3.0.0\npaths:\n  /orders:\n    get:\n      x-ratelimit-limit: 100\n      \
         description: rate limited by nginx limit_req and \
         nginx.ingress.kubernetes.io/limit-rps: 10\n",
    );

    #[test]
    fn ingress_nginx_annotations() {
        check(
            "ingress-nginx",
            &Case {
                guards: &[(
                    "deploy/ingress.yaml",
                    "kind: Ingress\nmetadata:\n  name: orders\n  annotations:\n    \
                     nginx.ingress.kubernetes.io/limit-connections: \"20\"\n",
                )],
                setting: "the ingress-nginx limit-connections annotation",
                does_not: &[(
                    "deploy/ingress.yaml",
                    "kind: Ingress\nmetadata:\n  annotations:\n    \
                     nginx.ingress.kubernetes.io/limit-rps: \"0\"\n    \
                     nginx.ingress.kubernetes.io/limit-burst-multiplier: \"5\"\n",
                )],
                mentions: &[
                    (
                        "docs/ingress.yaml",
                        "nginx.ingress.kubernetes.io/limit-rps: \"10\"\n",
                    ),
                    OPENAPI,
                ],
            },
        );
    }

    #[test]
    fn nginx_limit_directives() {
        check(
            "nginx",
            &Case {
                guards: &[(
                    "deploy/nginx-config.yaml",
                    "kind: ConfigMap\ndata:\n  default.conf: |\n    \
                     limit_conn_zone $binary_remote_addr zone=addr:10m;\n    \
                     server {\n      limit_conn addr 10;\n    }\n",
                )],
                setting: "an nginx limit_conn directive",
                does_not: &[(
                    "config/nginx.conf",
                    "limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;\n\
                     # limit_req zone=api;\nserver { listen 80; }\n",
                )],
                mentions: &[
                    ("documentation/nginx.conf", "limit_req zone=api burst=20;\n"),
                    OPENAPI,
                ],
            },
        );
    }

    #[test]
    fn envoy_and_istio_rate_limit_filters() {
        check(
            "envoy",
            &Case {
                guards: &[(
                    "deploy/istio/ratelimit.yaml",
                    "apiVersion: networking.istio.io/v1alpha3\nkind: EnvoyFilter\nspec:\n  \
                     configPatches:\n  - patch:\n      value:\n        \
                     name: envoy.filters.http.local_ratelimit\n        typed_config:\n          \
                     token_bucket:\n            max_tokens: 100\n          \
                     filter_enforced:\n            default_value:\n              \
                     numerator: 100\n",
                )],
                setting: "an Envoy local rate-limit filter",
                does_not: &[(
                    "deploy/envoy.yaml",
                    "http_filters:\n- name: envoy.filters.http.local_ratelimit\n  \
                     typed_config:\n    stat_prefix: rl\n    token_bucket:\n      \
                     max_tokens: 100\n- name: envoy.filters.http.router\n",
                )],
                mentions: &[
                    (
                        "analysis/filters.json",
                        "{\"filters\": [\"envoy.filters.http.ratelimit\"]}\n",
                    ),
                    (
                        "api/limits.schema.json",
                        "{\"$schema\": \"x\", \"typed_config\": \"envoy.filters.http.ratelimit\"}\n",
                    ),
                ],
            },
        );
    }

    #[test]
    fn api_gateway_throttling_in_terraform() {
        check(
            "terraform",
            &Case {
                guards: &[(
                    "infra/api.tf",
                    "resource \"aws_api_gateway_method_settings\" \"all\" {\n  \
                     settings {\n    throttling_rate_limit  = 100\n    \
                     throttling_burst_limit = 50\n  }\n}\n",
                )],
                setting: "the API gateway throttling_rate_limit setting",
                does_not: &[(
                    "infra/api.tf",
                    "resource \"aws_api_gateway_method_settings\" \"all\" {\n  \
                     settings {\n    throttling_rate_limit  = -1\n    \
                     metrics_enabled = true\n  }\n}\n",
                )],
                mentions: &[
                    (
                        "wiki/api.tf",
                        "resource \"x\" \"y\" {\n  throttling_rate_limit = 100\n}\n",
                    ),
                    OPENAPI,
                ],
            },
        );
    }

    #[test]
    fn traefik_rate_limit_middlewares() {
        check(
            "traefik",
            &Case {
                guards: &[
                    (
                        "deploy/middleware.yaml",
                        "apiVersion: traefik.io/v1alpha1\nkind: Middleware\nmetadata:\n  \
                         name: orders-rl\nspec:\n  rateLimit:\n    average: 100\n",
                    ),
                    (
                        "deploy/route.yaml",
                        "apiVersion: traefik.io/v1alpha1\nkind: IngressRoute\nspec:\n  \
                         routes:\n  - match: Host(`orders`)\n    middlewares:\n    \
                         - name: orders-rl\n",
                    ),
                ],
                setting: "a Traefik rate-limit middleware",
                does_not: &[(
                    "deploy/middleware.yaml",
                    "apiVersion: traefik.io/v1alpha1\nkind: Middleware\nmetadata:\n  \
                     name: orders-rl\nspec:\n  rateLimit:\n    average: 100\n",
                )],
                mentions: &[
                    (
                        "docs/traefik.yaml",
                        "kind: Middleware\nmetadata:\n  name: rl\nspec:\n  rateLimit:\n    \
                         average: 100\n",
                    ),
                    OPENAPI,
                ],
            },
        );
        // Docker labels: defined and attached on the same service.
        let f = verdict(&[
            GO_MOD,
            SERVER,
            WORKLOAD,
            (
                "docker-compose.yml",
                "services:\n  orders:\n    labels:\n      \
                 - \"traefik.http.middlewares.rl.ratelimit.average=100\"\n      \
                 - \"traefik.http.routers.orders.middlewares=rl@docker\"\n",
            ),
        ]);
        assert_eq!(f.verdict, Verdict::Satisfies, "{f:?}");
    }

    #[test]
    fn kong_rate_limiting_plugins() {
        check(
            "kong",
            &Case {
                guards: &[
                    (
                        "deploy/kong-plugin.yaml",
                        "apiVersion: configuration.konghq.com/v1\nkind: KongPlugin\n\
                         metadata:\n  name: orders-limit\nplugin: rate-limiting\nconfig:\n  \
                         minute: 60\n",
                    ),
                    (
                        "deploy/ingress.yaml",
                        "kind: Ingress\nmetadata:\n  annotations:\n    \
                         konghq.com/plugins: orders-limit\n",
                    ),
                ],
                setting: "a Kong rate-limiting plugin",
                does_not: &[(
                    "deploy/kong-plugin.yaml",
                    "apiVersion: configuration.konghq.com/v1\nkind: KongPlugin\n\
                     metadata:\n  name: orders-limit\nplugin: rate-limiting\nconfig:\n  \
                     minute: 60\n",
                )],
                mentions: &[
                    (
                        "docs/kong.yml",
                        "_format_version: \"3.0\"\nplugins:\n- name: rate-limiting\n",
                    ),
                    OPENAPI,
                ],
            },
        );
        // A declarative config applies its plugins by itself.
        let f = verdict(&[
            GO_MOD,
            SERVER,
            WORKLOAD,
            (
                "kong/kong.yml",
                "_format_version: \"3.0\"\nplugins:\n- name: rate-limiting\n  config:\n    \
                 minute: 60\n",
            ),
        ]);
        assert_eq!(f.verdict, Verdict::Satisfies, "{f:?}");
    }

    #[test]
    fn router_middleware() {
        check(
            "middleware",
            &Case {
                guards: &[(
                    "internal/server/routes.go",
                    "package server\n\nimport \"github.com/go-chi/httprate\"\n\n\
                     func routes() http.Handler {\n\tr := chi.NewRouter()\n\t\
                     r.Use(httprate.LimitByIP(100, time.Minute))\n\treturn r\n}\n",
                )],
                setting: "rate-limit middleware installed on the router",
                does_not: &[(
                    "internal/server/limit.go",
                    "package server\n\nimport \"github.com/go-chi/httprate\"\n\n\
                     // RateLimit caps requests per caller.\n\
                     func RateLimitMiddleware(next http.Handler) http.Handler {\n\t\
                     return httprate.LimitByIP(100, time.Minute)(next)\n}\n",
                )],
                mentions: &[
                    (
                        "README.md",
                        "Install `r.Use(httprate.LimitByIP(100, time.Minute))`.\n",
                    ),
                    (
                        "docs/limit.go",
                        "package docs\n\nfunc x() { r.Use(rateLimiter) }\n",
                    ),
                    OPENAPI,
                ],
            },
        );
        for installed in [
            (
                "src/app.js",
                "const limiter = rateLimit({ max: 100 });\napp.use(limiter);\n",
            ),
            (
                "app/main.py",
                "app.state.limiter = limiter\napp.add_middleware(SlowAPIMiddleware)\n",
            ),
            (
                "app/views.py",
                "@limiter.limit(\"5/minute\")\ndef orders(): ...\n",
            ),
            (
                "src/main.rs",
                "let app = Router::new().layer(GovernorLayer { config });\n",
            ),
            (
                "config/application.rb",
                "config.middleware.use Rack::Attack\n",
            ),
        ] {
            let f = verdict(&[GO_MOD, SERVER, WORKLOAD, installed]);
            assert_eq!(f.verdict, Verdict::Satisfies, "{installed:?}: {f:?}");
        }
    }

    /// A limiter whose value is templated abstains, and names the file and
    /// the setting; a readable one elsewhere still satisfies.
    #[test]
    fn a_templated_limit_abstains() {
        let templated = (
            "chart/templates/ingress.yaml",
            "kind: Ingress\nmetadata:\n  annotations:\n    \
             nginx.ingress.kubernetes.io/limit-rps: {{ .Values.rps | quote }}\n",
        );
        let f = verdict(&[GO_MOD, SERVER, WORKLOAD, templated]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert_eq!(f.evidence, [templated.0], "{f:?}");
        assert!(
            f.reason.starts_with(
                "the ingress-nginx limit-rps annotation in chart/templates/ingress.yaml"
            ),
            "{f:?}"
        );
        let tf = ("infra/api.tf", "throttling_rate_limit = var.api_rate\n");
        let f = verdict(&[GO_MOD, SERVER, WORKLOAD, tf]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        let f = verdict(&[
            GO_MOD,
            SERVER,
            WORKLOAD,
            templated,
            ("config/nginx.conf", "limit_req zone=api;\n"),
        ]);
        assert_eq!(f.verdict, Verdict::Satisfies, "{f:?}");
    }

    /// A server that listens only on a unix socket takes no network
    /// traffic to limit.
    #[test]
    fn a_server_on_a_unix_socket_only_abstains() {
        let socket = (
            "cmd/orders/main.go",
            "package main\n\nfunc main() {\n\tl, _ := net.Listen(\"unix\", \"/run/orders.sock\")\n\
             \ts := grpc.NewServer()\n\ts.Serve(l)\n}\n",
        );
        let f = verdict(&[GO_MOD, socket, WORKLOAD]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.starts_with("every server entry point"), "{f:?}");

        // A second, network entry point is flagged.
        let f = verdict(&[GO_MOD, socket, ("cmd/api/main.go", SERVER.1), WORKLOAD]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
    }

    /// The vocabulary is not read in tests, docs, examples or prose.
    #[test]
    fn a_limiter_named_outside_code_and_config_does_not_count() {
        let f = verdict(&[
            GO_MOD,
            SERVER,
            WORKLOAD,
            ("README.md", "Add a rate limiter before production.\n"),
            ("cmd/orders/main_test.go", "// throttle\n"),
            ("docs/limits.yaml", "rate_limit: 10\n"),
            (
                "examples/limit/main.go",
                "import \"golang.org/x/time/rate\"\n",
            ),
            ("vendor/x/limiter.go", "type Limiter struct{}\n"),
            ("yarn.lock", "rate-limiter-flexible@^2:\n"),
        ]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
    }

    /// Repositories named as teaching material or as serving no clients
    /// abstain; the same tree under a service's name is flagged above.
    #[test]
    fn a_sample_teaching_or_non_serving_repository_abstains() {
        for (root, token) in [
            ("k8s-examples", "examples"),
            ("go-bootcamp", "bootcamp"),
            ("nvme-csi-driver", "csi"),
            ("queue-exporter", "exporter"),
        ] {
            let f = evaluate(&facts_in(root, &[GO_MOD, SERVER, WORKLOAD]));
            assert_eq!(f.verdict, Verdict::Abstain, "{root}: {f:?}");
            assert!(f.reason.ends_with(&format!("({token})")), "{root}: {f:?}");
        }
    }

    /// An entry point or manifest in a teaching, non-production or scrape
    /// path is not the service's own.
    #[test]
    fn entry_points_outside_production_paths_do_not_count() {
        for rp in [
            "chapter3/server/main.go",
            "day-2/main.go",
            "01-intro/main.go",
            "dev/main.go",
            "cmd/metrics/main.go",
            "internal/healthz/server.go",
        ] {
            let f = verdict(&[GO_MOD, (rp, SERVER.1), WORKLOAD]);
            assert_eq!(f.verdict, Verdict::Abstain, "{rp}: {f:?}");
            assert!(f.reason.starts_with("no server entry point"), "{rp}: {f:?}");
        }
        let f = verdict(&[
            GO_MOD,
            SERVER,
            ("lesson4/orders.yaml", WORKLOAD.1),
            ("Dockerfile", "FROM scratch\nENTRYPOINT [\"/orders\"]\n"),
        ]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
    }

    /// A tool, or a server with no deployment, is not a deployed service.
    #[test]
    fn only_a_deployed_service_violates() {
        let readme = ("README.md", "A port scanner for clusters.\n");
        let f = verdict(&[GO_MOD, SERVER, WORKLOAD, readme]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(
            f.reason.starts_with("the repository reads as a tool"),
            "{f:?}"
        );
        let facts = facts_in("orders", &[GO_MOD, SERVER]);
        assert_ne!(facts.repo_kind.kind, RepoKind::Service);
        assert_eq!(evaluate(&facts).verdict, Verdict::Abstain);
    }

    #[test]
    fn a_truncated_walk_abstains() {
        let mut facts = facts_in("orders", &[GO_MOD, SERVER, WORKLOAD]);
        facts.walk_complete = false;
        let f = evaluate(&facts);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.starts_with("walk truncated"), "{f:?}");
    }

    #[test]
    fn the_vocabulary_ignores_case() {
        for text in [
            "app.use(rateLimit({ windowMs: 60000 }))",
            "@limiter.limit(\"5/minute\")",
            "from slowapi import Limiter",
            "RATE_LIMIT_PER_MINUTE=60",
            "throw new TooManyRequestsException();",
            "sem := semaphore.NewWeighted(64)",
            "Bucket4j.builder()",
            "# max concurrent requests per pod",
            "接口限流",
        ] {
            assert!(names_a_limiter(text), "{text}");
        }
        for text in ["limit: 10", "max_retries: 3", "timeout: 5s"] {
            assert!(!names_a_limiter(text), "{text}");
        }
    }

    #[test]
    fn framework_constructors_serve_and_generic_listens_do_not() {
        assert!(serves_clients("go", "r := chi.NewRouter()"));
        assert!(serves_clients(
            "ts",
            "const app = await NestFactory.create(AppModule);"
        ));
        assert!(serves_clients("java", "@RestController\nclass Orders {}"));
        assert!(!serves_clients("go", "l, _ := net.Listen(\"tcp\", addr)"));
        assert!(!serves_clients("js", "server.listen(3000)"));
        assert!(!serves_clients("py", "app.run()"));
    }
}
