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
//! - `limiter_files`, `limiter_paths`: the code and config files that name
//!   rate limiting or load shedding ([`LIMITER_VOCABULARY`]). Tests,
//!   examples, docs, vendored trees, prose, data and lock files are not
//!   read.
//! - `repository_token`: the token of the scanned root's own name that
//!   marks the repository as sample or teaching material, or as one that
//!   serves no client traffic (a metrics exporter, a CSI driver).
//!
//! VERDICT ([`evaluate`]) violates only in a completely walked repository
//! read as a service, with an entry point and a manifest of its own, where
//! no code or config file names a limiter. A file that does abstains rather
//! than satisfies: whether its limiter guards the ingress is not read.
//!
//! Privacy: the facts are paths, a count and a token, never source text.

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
use std::collections::BTreeSet;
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
    /// How many code or config files name a limiter.
    #[serde(default)]
    pub limiter_files: u32,
    /// The first of them.
    #[serde(default)]
    pub limiter_paths: Vec<String>,
    /// The token of the root directory's name that marks the repository as
    /// sample, teaching or non-serving material, if any.
    #[serde(default)]
    pub repository_token: Option<String>,
}

/// What code or config says, lowercased and matched as substrings, when it
/// limits or sheds what a service accepts: rate limits and throttles in any
/// spelling, the nginx and ingress-nginx limit directives and annotations,
/// limiter libraries (Go `x/time/rate`, tollbooth, redis_rate, slowapi,
/// Bucket4j, Rack::Attack), the token and leaky bucket algorithms, a 429
/// answer, caps on requests in flight, load shedding, backpressure and
/// semaphores.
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
    let mut limiter = BTreeSet::new();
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
            if reads && !is_lock_file(&name) && names_a_limiter(&text) {
                limiter.insert(rp.clone());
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
    IngressLimitsFacts {
        entry_points: cap(entry),
        unix_socket_only,
        deploy: cap(deploy),
        limiter_files: u32::try_from(limiter.len()).unwrap_or(u32::MAX),
        limiter_paths: cap(limiter),
        repository_token: repository_token(root),
    }
}

/// Whether config or code `text` names a limiter: a [`LIMITER_VOCABULARY`]
/// entry in any case.
fn names_a_limiter(text: &str) -> bool {
    let lower = text.to_lowercase();
    LIMITER_VOCABULARY.iter().any(|w| lower.contains(w))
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

/// RC-069 from the facts: violates only in a completely walked repository
/// read as a service, with a network entry point and a manifest of its own
/// in production paths, where no code or config file names a limiter.
/// Abstains otherwise, and never satisfies.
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
    if g.limiter_files > 0 {
        return mk(
            Verdict::Abstain,
            format!(
                "rate limiting or load shedding named in {} code or config file(s) ({}); \
                 whether it guards the ingress is not read",
                g.limiter_files,
                g.limiter_paths.join(", ")
            ),
            g.limiter_paths.clone(),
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
             no code or config file limits its request rate or sheds load",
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

    /// The twins: a limiter in middleware, or one an ingress declares.
    #[test]
    fn a_limiter_in_code_or_config_abstains() {
        for limiter in [
            (
                "internal/middleware/limit.go",
                "package middleware\n\nimport \"golang.org/x/time/rate\"\n\nvar l = rate.NewLimiter(10, 20)\n",
            ),
            (
                "deploy/ingress.yaml",
                "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n    \
                 nginx.ingress.kubernetes.io/limit-rps: \"10\"\n",
            ),
            ("config/nginx.conf", "limit_req zone=api burst=20;\n"),
            (
                "internal/http/shed.go",
                "package http\n\n// Reply 429 Too Many Requests when the queue is full.\n",
            ),
        ] {
            let f = verdict(&[GO_MOD, SERVER, WORKLOAD, limiter]);
            assert_eq!(f.verdict, Verdict::Abstain, "{limiter:?}: {f:?}");
            assert_eq!(f.evidence, [limiter.0], "{f:?}");
        }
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
