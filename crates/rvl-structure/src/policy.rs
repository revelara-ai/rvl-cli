//! RC-049 policy-as-code and RC-045 approved-registry facts and verdicts:
//! whether a repository that delivers Kubernetes workloads defines admission
//! policy, what its policies require, and whether they enforce it.
//!
//! RETRIEVAL ([`policy`]) is one walk of the tree that skips `.git` and build
//! output but descends vendored trees, since a policy a repository vendors is
//! still one it applies. Its facts, named as the record carries them:
//!
//! - `k8s.delivery-workloads`: files in a production path ([`production`])
//!   with a `Deployment`, `StatefulSet`, `DaemonSet`, `CronJob` or Argo
//!   `Rollout` (a `kind:` line at column 0 of a `.yaml`, `.yml` or `.tpl`
//!   file, so Helm templates count).
//! - `k8s.environment-workloads`: the workload files in a production path
//!   ([`production`]) under a directory named for an environment or a
//!   cluster ([`ENVIRONMENT_DIRS`]): the repository holds cluster config of
//!   its own.
//! - `k8s.admission-policy-objects`: admission policy objects in any path
//!   ([`admission_policy`]).
//! - `k8s.admission-policy-reads-image`: an admission policy object names
//!   images or registries, or lies in a Helm template whose rendered text is
//!   not read.
//! - `repo.rego-files`: `.rego` files in any path.
//! - `repo.policy-engine-named`: a file outside vendored trees and lock
//!   files names a policy engine ([`ENGINE_MARKERS`]).
//! - `repo.registry-allowlist-vocabulary`: a file outside vendored trees and
//!   lock files names an image or registry allow-list ([`REGISTRY_MARKERS`]).
//! - `registry_policies` and `workload_policies`: the policies read
//!   ([`read_enforcement`]) that restrict image registries, and those that
//!   require resource limits or a security context ([`Subject`]), each with
//!   the file and the setting that decides whether it enforces.
//! - `repo.other-policies`: the policies read that require neither.
//! - `engine_paths`: config files that name a policy engine.
//!
//! Only configuration counts as evidence ([`evidence`]): documentation,
//! tests and fixtures, samples, API descriptions and JSON data never do.
//!
//! DECISION ([`evaluate_policy_as_code`], [`evaluate_approved_registry`])
//! runs on a completely walked repository that delivers workloads and is not
//! sample material ([`non_production::root_token`]). It satisfies when an
//! enforcing policy covers the control, violates when the policies that
//! cover it only audit or none covers it, and abstains only when the
//! deciding setting is templated or lies outside the repository.
//!
//! Privacy: the facts are counts, booleans, paths and setting names, never
//! file text.

use crate::error_reporting::MAX_PATHS;
use crate::inventory::{read_capped, rel, SKIP_DIRS};
use crate::{RepoStructure, StructureFinding};
use rvl_config::non_production;
use rvl_core::Verdict;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// What the tree shows about admission policy (RC-049, RC-045).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyFacts {
    /// Workload manifest files in a production path.
    #[serde(default, rename = "k8s.delivery-workloads")]
    pub delivery_workloads: u32,
    /// Workload manifest files in a production path under an environment or
    /// cluster directory.
    #[serde(default, rename = "k8s.environment-workloads")]
    pub environment_workloads: u32,
    /// Admission policy objects, in any path.
    #[serde(default, rename = "k8s.admission-policy-objects")]
    pub admission_policy_objects: u32,
    /// An admission policy object names images or registries, or lies in a
    /// Helm template.
    #[serde(default, rename = "k8s.admission-policy-reads-image")]
    pub admission_policy_reads_image: bool,
    /// `.rego` files, in any path.
    #[serde(default, rename = "repo.rego-files")]
    pub rego_files: u32,
    /// A file outside vendored trees and lock files names a policy engine.
    #[serde(default, rename = "repo.policy-engine-named")]
    pub policy_engine_named: bool,
    /// A file outside vendored trees and lock files names an image or
    /// registry allow-list.
    #[serde(default, rename = "repo.registry-allowlist-vocabulary")]
    pub registry_allowlist_vocabulary: bool,
    /// Repo-relative paths of the delivery workload files, sorted, at most
    /// [`MAX_PATHS`].
    #[serde(default)]
    pub workload_paths: Vec<String>,
    /// Repo-relative paths of the files that hold an admission policy
    /// object, sorted, at most [`MAX_PATHS`].
    #[serde(default)]
    pub policy_paths: Vec<String>,
    /// The token of the root directory's name that marks the repository as
    /// sample material, if any.
    #[serde(default)]
    pub sample_repository: Option<String>,
    /// The policies read that restrict image registries, sorted enforcing
    /// first, then unread, then audit-only: at most [`MAX_PATHS`].
    #[serde(default)]
    pub registry_policies: Vec<PolicyRead>,
    /// The policies read that require resource limits or a security
    /// context, sorted as `registry_policies` is.
    #[serde(default)]
    pub workload_policies: Vec<PolicyRead>,
    /// The policies read that require neither.
    #[serde(default, rename = "repo.other-policies")]
    pub other_policies: u32,
    /// Repo-relative paths of config files that name a policy engine,
    /// sorted, at most [`MAX_PATHS`].
    #[serde(default)]
    pub engine_paths: Vec<String>,
}

/// Whether a policy enforces what it requires. The order is the order a
/// decision reads them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Enforcement {
    /// It rejects what breaks it: Kyverno `Enforce`, Gatekeeper `deny`, a
    /// binding's `Deny`, a CI check whose failure fails the job.
    Enforce,
    /// The deciding setting is templated or lies outside the repository.
    Unread,
    /// It only reports: audit, warn, dry run, or a CI check whose failure
    /// does not fail the job.
    Audit,
}

/// One policy, read for whether it enforces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PolicyRead {
    pub enforcement: Enforcement,
    /// The repo-relative file that holds the policy or runs the check.
    pub path: String,
    /// The setting that decided, by key and recognized value: never the
    /// file's text.
    pub setting: String,
}

/// Workload kinds that deliver a long-running or scheduled service.
const WORKLOAD_KINDS: &[&str] = &[
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "CronJob",
    "Rollout",
];

/// Admission policy kinds of Kyverno, Gatekeeper, the built-in admission
/// policies, PodSecurityPolicy, the Sigstore policy controller and
/// Kubewarden, whatever their API group. Kyverno's namespaced `Policy` is
/// matched by its API group ([`admission_policy`]): the bare kind is too
/// common a word.
const POLICY_KINDS: &[&str] = &[
    "ClusterPolicy",
    "ValidatingPolicy",
    "ImageValidatingPolicy",
    "ClusterImagePolicy",
    "ConstraintTemplate",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
    "MutatingAdmissionPolicy",
    "PodSecurityPolicy",
    "ClusterAdmissionPolicy",
    "AdmissionPolicy",
];

/// Directory segments that hold code another project wrote: a workload
/// there is not delivered by this repository, and its text names nothing
/// this repository chose. A policy object there still counts.
const VENDORED_DIRS: &[&str] = &[
    "vendor",
    "third_party",
    "node_modules",
    "upstream",
    ".terraform",
];

/// Directory tokens, lowercased, whose workloads deploy a test rig, a
/// retired tree or library code rather than the service, on top of the
/// shared non-production path tokens ([`non_production::path_token`]).
const NON_DELIVERY_DIR_TOKENS: &[&str] = &[
    "integration",
    "integrations",
    "bench",
    "benchmark",
    "benchmarks",
    "perf",
    "chaos",
    "archive",
    "archived",
    "deprecated",
    "pkg",
    "internal",
    "assets",
];

/// Directory names, lowercased, that hold the config of an environment or a
/// cluster the repository deploys to.
pub const ENVIRONMENT_DIRS: &[&str] = &[
    "prod",
    "production",
    "staging",
    "clusters",
    "environments",
    "overlays",
    "live",
    "infra",
    "apps",
    "gitops",
];

/// Build output directories the walk skips: [`SKIP_DIRS`] less the vendored
/// trees, which it reads for policy objects.
fn skipped(dir: &str) -> bool {
    SKIP_DIRS.contains(&dir) && !VENDORED_DIRS.contains(&dir)
}

/// What a file says when it names an admission or CI policy engine:
/// Kyverno, OPA Gatekeeper and conftest, Binary Authorization, the Sigstore
/// policy controller, Kubewarden, jsPolicy, Ratify, Connaisseur, Portieris
/// and Fairwinds. Matched lowercased, as substrings; `~` stands for `-`,
/// `_`, a space or nothing ([`holds`]).
pub const ENGINE_MARKERS: &[&str] = &[
    "kyverno",
    "gatekeeper.sh",
    "gatekeeper-system",
    "open-policy-agent",
    "openpolicyagent",
    "opa-gatekeeper",
    "k8srequired",
    "constrainttemplate",
    "conftest test",
    "conftest verify",
    "conftest pull",
    "conftest push",
    "/conftest@",
    "/conftest:",
    "/conftest\"",
    "/conftest'",
    "/conftest ",
    "setup-conftest",
    "binary~authorization",
    "sigstore/policy-controller",
    "policy.sigstore.dev",
    "policy_controller",
    "policycontroller",
    "kubewarden",
    "jspolicy",
    "ratify-project",
    "deislabs/ratify",
    "connaisseur",
    "portieris",
    "fairwinds",
];

/// What a file says when it names an image or registry allow-list: allowed,
/// trusted or approved registries and repositories, image policies and
/// signature verification, Binary Authorization and the Kubernetes
/// `ImagePolicyWebhook`. Matched as [`ENGINE_MARKERS`] are.
pub const REGISTRY_MARKERS: &[&str] = &[
    "allowed~repos",
    "restrict~image",
    "image~registr",
    "trusted~registr",
    "registry~allow",
    "registry~white",
    "registries~allow",
    "registries~white",
    "allowed~registr",
    "approved~registr",
    "binary~authorization",
    "imagepolicywebhook",
    "clusterimagepolicy",
    "imagevalidatingpolicy",
    "verifyimages",
    "imagereferences",
    "allowed~images",
    "image~allow",
    "image~policy",
    "registry~polic",
    "k8sallowedrepos",
    "disallowed~repos",
    "disallowed~registr",
    "disallowed~tags",
];

/// What an admission policy's text says, lowercased, when it reads images.
const IMAGE_MARKERS: &[&str] = &["image", "registr", "allowedrepos", "repos:"];

/// Whether lowercased `text` holds a marker of `markers`, each `~` read as
/// `-`, `_`, a space or nothing.
fn holds(text: &str, markers: &[&str]) -> bool {
    markers.iter().any(|m| {
        if m.contains('~') {
            ["-", "_", " ", ""]
                .iter()
                .any(|sep| text.contains(&m.replace('~', sep)))
        } else {
            text.contains(m)
        }
    })
}

/// Read the policy facts of the repository at `root`.
pub fn policy(root: &Path) -> PolicyFacts {
    let mut facts = PolicyFacts {
        sample_repository: non_production::root_token(root).map(str::to_string),
        ..PolicyFacts::default()
    };
    let mut workloads = BTreeSet::new();
    let mut policies = BTreeSet::new();
    let mut engines = BTreeSet::new();
    let mut pending = Pending::default();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if ft.is_dir() {
                if !skipped(&name) {
                    stack.push(entry.path());
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let path = entry.path();
            let rp = rel(root, &path);
            let vendored = dirs(&rp).any(|d| VENDORED_DIRS.contains(&d));
            let ext = Path::new(&name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "rego" {
                facts.rego_files += 1;
            }
            let manifest = matches!(ext.as_str(), "yaml" | "yml" | "tpl");
            if vendored && !manifest {
                continue;
            }
            let text = read_capped(&path);
            let counts = evidence(&rp);
            if ext == "rego" && counts {
                pending.rego.push((rp.clone(), text.clone()));
            }
            if ci_file(&rp) {
                pending.ci.push((rp.clone(), text.clone()));
            }
            if manifest {
                let template = ext == "tpl" || dirs(&rp).any(|d| d == "templates");
                let mut workload = false;
                for doc in documents(&text) {
                    let kind = top_level(doc, "kind:");
                    if WORKLOAD_KINDS.contains(&kind) {
                        workload = true;
                    } else if admission_policy(kind, top_level(doc, "apiVersion:")) {
                        facts.admission_policy_objects += 1;
                        policies.insert(rp.clone());
                        if counts {
                            pending.docs.push(PolicyDoc {
                                path: rp.clone(),
                                kind: kind.to_string(),
                                api: top_level(doc, "apiVersion:").to_string(),
                                text: doc.to_string(),
                            });
                        }
                        if template || holds(&doc.to_lowercase(), IMAGE_MARKERS) {
                            facts.admission_policy_reads_image = true;
                        }
                    }
                }
                if workload && !vendored && production(&rp) {
                    facts.delivery_workloads += 1;
                    workloads.insert(rp.clone());
                    if dirs(&rp).any(|d| ENVIRONMENT_DIRS.contains(&d.to_lowercase().as_str())) {
                        facts.environment_workloads += 1;
                    }
                }
            }
            if vendored || lock_file(&name) || text.contains('\0') {
                continue;
            }
            let lower = text.to_lowercase();
            let engine = holds(&lower, ENGINE_MARKERS);
            facts.policy_engine_named |= engine;
            facts.registry_allowlist_vocabulary |= holds(&lower, REGISTRY_MARKERS);
            if engine && counts && matches!(ext.as_str(), "yaml" | "yml" | "tpl" | "tf") {
                engines.insert(rp.clone());
            }
            if ext == "tf" && counts && lower.contains("google_binary_authorization_policy") {
                pending.binauthz.push((rp.clone(), text.clone()));
            }
        }
    }
    let reads = read_enforcement(root, &pending);
    facts.registry_policies = reads.registry;
    facts.workload_policies = reads.workload;
    facts.other_policies = reads.other;
    facts.workload_paths = workloads.into_iter().take(MAX_PATHS).collect();
    facts.policy_paths = policies.into_iter().take(MAX_PATHS).collect();
    facts.engine_paths = engines.into_iter().take(MAX_PATHS).collect();
    facts
}

/// The directory segments of repo-relative `rp`, its file name excluded.
fn dirs(rp: &str) -> impl Iterator<Item = &str> {
    let mut segments: Vec<&str> = rp.split('/').collect();
    segments.pop();
    segments.into_iter()
}

/// Whether a manifest at repo-relative `rp` is in a production path: no
/// shared non-production token, no vendored segment and no
/// [`NON_DELIVERY_DIR_TOKENS`] token in its directories.
fn production(rp: &str) -> bool {
    non_production::path_token(rp).is_none()
        && !dirs(rp).any(|d| {
            VENDORED_DIRS.contains(&d)
                || d.split(|c: char| !c.is_alphanumeric())
                    .any(|t| NON_DELIVERY_DIR_TOKENS.contains(&t.to_lowercase().as_str()))
        })
}

/// Whether a file named `name` is a dependency lock file: its text names
/// packages, not what the repository configures.
fn lock_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".lock")
        || lower.ends_with(".lockb")
        || lower.ends_with(".lockfile")
        || lower.ends_with("-lock.json")
        || lower.ends_with("-lock.yaml")
        || lower.ends_with(".lock.hcl")
        || lower.ends_with(".lock.json")
        || matches!(lower.as_str(), "go.sum" | "npm-shrinkwrap.json")
}

/// The YAML documents of `text`, split on `---` lines.
fn documents(text: &str) -> impl Iterator<Item = &str> {
    let mut docs = Vec::new();
    let mut start = 0;
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if line.trim_end() == "---" || line.starts_with("--- ") {
            docs.push(&text[start..at]);
            start = at + line.len();
        }
        at += line.len();
    }
    docs.push(&text[start..]);
    docs.into_iter()
}

/// The value of the first column-0 `key` line of a YAML document, unquoted,
/// or "".
fn top_level<'a>(doc: &'a str, key: &str) -> &'a str {
    doc.lines()
        .find_map(|l| l.strip_prefix(key))
        .map_or("", |v| v.trim().trim_matches(|c| c == '"' || c == '\''))
}

/// Whether an object of `kind` under `api_version` is an admission policy:
/// a [`POLICY_KINDS`] kind, Kyverno's namespaced `Policy`, or any
/// Gatekeeper constraint.
fn admission_policy(kind: &str, api_version: &str) -> bool {
    POLICY_KINDS.contains(&kind)
        || (kind == "Policy" && api_version.starts_with("kyverno.io/"))
        || (!kind.is_empty() && api_version.starts_with("constraints.gatekeeper.sh/"))
}

/// Path tokens, lowercased, of documentation, tests and fixtures, samples
/// and API descriptions: a policy there is not evidence that one is in place.
const NON_EVIDENCE_TOKENS: &[&str] = &[
    "docs",
    "doc",
    "documentation",
    "book",
    "wiki",
    "website",
    "test",
    "tests",
    "testing",
    "testdata",
    "e2e",
    "fixture",
    "fixtures",
    "mock",
    "mocks",
    "fake",
    "golden",
    "example",
    "examples",
    "sample",
    "samples",
    "demo",
    "demos",
    "tutorial",
    "tutorials",
    "snippet",
    "snippets",
    "openapi",
    "swagger",
    "schema",
    "schemas",
    "jsonschema",
];

/// Extensions of documentation and data files, lowercased.
const NON_EVIDENCE_EXTENSIONS: &[&str] = &[
    "md", "markdown", "mdx", "rst", "adoc", "txt", "html", "htm", "json",
];

/// Whether the file at repo-relative `rp` can be evidence that a policy is
/// in place: configuration or code, not documentation, a test or fixture, a
/// sample, an API description or JSON data.
fn evidence(rp: &str) -> bool {
    let ext = rp
        .rsplit_once('.')
        .map_or("", |(_, e)| e)
        .to_ascii_lowercase();
    !NON_EVIDENCE_EXTENSIONS.contains(&ext.as_str())
        && !rp.split('/').any(|seg| {
            seg.split(|c: char| !c.is_alphanumeric())
                .any(|t| NON_EVIDENCE_TOKENS.contains(&t.to_lowercase().as_str()))
        })
}

/// Whether the file at repo-relative `rp` is a CI pipeline definition.
fn ci_file(rp: &str) -> bool {
    let lower = rp.to_ascii_lowercase();
    let yaml = lower.ends_with(".yml") || lower.ends_with(".yaml");
    (yaml
        && [
            ".github/workflows/",
            ".gitlab/",
            ".circleci/",
            ".buildkite/",
            ".tekton/",
        ]
        .iter()
        .any(|d| lower.starts_with(d)))
        || matches!(
            lower.as_str(),
            ".gitlab-ci.yml"
                | "azure-pipelines.yml"
                | "bitbucket-pipelines.yml"
                | ".drone.yml"
                | "jenkinsfile"
        )
}

/// What the walk keeps for [`read_enforcement`]: the files whose policies
/// are read once every file is known.
#[derive(Default)]
struct Pending {
    /// Admission policy objects in evidence paths.
    docs: Vec<PolicyDoc>,
    /// `(path, text)` of the Rego files in evidence paths.
    rego: Vec<(String, String)>,
    /// `(path, text)` of the CI pipeline files.
    ci: Vec<(String, String)>,
    /// `(path, text)` of the Terraform files with a Binary Authorization
    /// policy.
    binauthz: Vec<(String, String)>,
}

/// One admission policy object.
struct PolicyDoc {
    path: String,
    kind: String,
    api: String,
    text: String,
}

/// What a policy requires, as far as these rules care.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Subject {
    /// It restricts the registries images come from.
    registry: bool,
    /// It requires resource limits or a security context.
    workload: bool,
}

/// What a policy's text says, lowercased, when it restricts image
/// registries. Matched as [`ENGINE_MARKERS`] are.
const REGISTRY_RULE_MARKERS: &[&str] = &[
    "allowed~repos",
    "trusted~repos",
    "allowed~registr",
    "trusted~registr",
    "approved~registr",
    "registry~allow",
    "registries~allow",
    "repos:",
];

/// Words that, on a line that names an image, compare it with a registry.
const REGISTRY_LINE_WORDS: &[&str] = &[
    "startswith",
    "registr",
    "glob.match",
    "regex.match",
    "re_match",
];

/// What a policy's text says, lowercased, when it requires resource limits
/// or a security context.
const WORKLOAD_MARKERS: &[&str] = &[
    "limits",
    "securitycontext",
    "runasnonroot",
    "runasuser",
    "privileged",
    "allowprivilegeescalation",
    "readonlyrootfilesystem",
    "seccompprofile",
    "capabilities",
    "podsecurity",
    "psp",
];

impl Subject {
    /// What policy `text` requires. A `registry://` module reference names
    /// where the policy comes from, not what it allows.
    fn of(text: &str) -> Self {
        let lower = text.to_lowercase().replace("registry://", "");
        Subject {
            registry: holds(&lower, REGISTRY_RULE_MARKERS)
                || lower.lines().any(|l| {
                    (l.contains("image") && REGISTRY_LINE_WORDS.iter().any(|w| l.contains(w)))
                        || image_pattern(l)
                }),
            workload: holds(&lower, WORKLOAD_MARKERS),
        }
    }

    /// Both subjects: what a policy whose text is not read may require.
    const ANY: Subject = Subject {
        registry: true,
        workload: true,
    };

    fn or(self, other: Subject) -> Subject {
        Subject {
            registry: self.registry || other.registry,
            workload: self.workload || other.workload,
        }
    }

    fn any(self) -> bool {
        self.registry || self.workload
    }
}

/// Whether `line` is an `image:` or `glob:` pattern that admits images from
/// a named repository: an alternative with a `/` and a wildcard that is not
/// negated.
fn image_pattern(line: &str) -> bool {
    let Some(v) = value_of(line, "image").or_else(|| value_of(line, "glob")) else {
        return false;
    };
    v.split('|')
        .map(str::trim)
        .any(|alt| !alt.starts_with('!') && alt.contains('/') && alt.contains('*'))
}

/// The number of leading spaces of `line`.
fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// `v` without surrounding quotes.
fn unquote(v: &str) -> &str {
    v.trim().trim_matches(|c| c == '"' || c == '\'')
}

/// The value of `key` on a `key: value` or `- key: value` YAML line,
/// unquoted and without a trailing comment.
fn value_of<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let t = line.trim_start();
    let t = t.strip_prefix("- ").unwrap_or(t).trim_start();
    let v = t.strip_prefix(key)?.strip_prefix(':')?;
    Some(unquote(v.split(" #").next().unwrap_or("")))
}

/// Whether a value is filled in at render or run time.
fn templated(v: &str) -> bool {
    v.contains("{{") || v.contains("${") || v.starts_with('$')
}

/// How a policy whose `key` is set to `v` enforces: `enforce` values
/// enforce, `audit` values and unrecognized ones do not, and a templated one
/// is not read. Values match without regard to case.
fn setting(key: &str, v: &str, enforce: &[&str], audit: &[&str]) -> (Enforcement, String) {
    if templated(v) {
        return (Enforcement::Unread, format!("{key} is templated"));
    }
    if let Some(k) = enforce.iter().find(|k| k.eq_ignore_ascii_case(v)) {
        return (Enforcement::Enforce, format!("{key}: {k}"));
    }
    if let Some(k) = audit.iter().find(|k| k.eq_ignore_ascii_case(v)) {
        return (Enforcement::Audit, format!("{key}: {k}"));
    }
    (
        Enforcement::Audit,
        format!("{key} names no enforcing action"),
    )
}

/// The first value of `key` in `doc`.
fn first_value<'a>(doc: &'a str, key: &str) -> Option<&'a str> {
    doc.lines().find_map(|l| value_of(l, key))
}

/// The items of the `rules:` list of a Kyverno policy, or the whole
/// document when it has none.
fn kyverno_rules(doc: &str) -> Vec<String> {
    let lines: Vec<&str> = doc.lines().collect();
    let Some(r) = lines
        .iter()
        .position(|l| l.trim() == "rules:" && indent(l) <= 4)
    else {
        return vec![doc.to_string()];
    };
    let body = |l: &str| !l.trim().is_empty() && !l.trim_start().starts_with('#');
    let Some(first) = lines[r + 1..].iter().find(|l| body(l)) else {
        return vec![doc.to_string()];
    };
    if !first.trim_start().starts_with('-') {
        return vec![doc.to_string()];
    }
    let item = indent(first);
    let mut rules: Vec<String> = Vec::new();
    for line in &lines[r + 1..] {
        if body(line) {
            let at = indent(line);
            let dash = line.trim_start().starts_with('-');
            if at < item || (at == item && !dash) {
                break;
            }
            if at == item {
                rules.push(String::new());
            }
        }
        if let Some(rule) = rules.last_mut() {
            rule.push_str(line);
            rule.push('\n');
        }
    }
    rules
}

/// How each validating rule of a Kyverno policy enforces: a rule's
/// `failureAction`, else the policy's `validationFailureAction`, else Audit,
/// Kyverno's default. Mutating and generating rules require nothing.
fn kyverno(doc: &str) -> Vec<(Subject, Enforcement, String)> {
    let spec = first_value(doc, "validationFailureAction");
    kyverno_rules(doc)
        .into_iter()
        .filter(|rule| {
            rule.lines()
                .any(|l| value_of(l, "validate").is_some() || value_of(l, "verifyImages").is_some())
        })
        .map(|rule| {
            let (enforcement, set) = match (first_value(&rule, "failureAction"), spec) {
                (Some(v), _) => setting("failureAction", v, &["Enforce"], &["Audit"]),
                (None, Some(v)) => setting("validationFailureAction", v, &["Enforce"], &["Audit"]),
                (None, None) => (
                    Enforcement::Audit,
                    "validationFailureAction not set (Audit by default)".to_string(),
                ),
            };
            (Subject::of(&rule), enforcement, set)
        })
        .collect()
}

/// How a Gatekeeper constraint enforces: its `enforcementAction`, deny by
/// default; a scoped one enforces when one of its scopes denies.
fn gatekeeper(doc: &str) -> (Enforcement, String) {
    match first_value(doc, "enforcementAction") {
        None => (
            Enforcement::Enforce,
            "enforcementAction not set (deny by default)".to_string(),
        ),
        Some(v) if v.eq_ignore_ascii_case("scoped") => {
            if doc
                .lines()
                .any(|l| value_of(l, "action").is_some_and(|a| a.eq_ignore_ascii_case("deny")))
            {
                (
                    Enforcement::Enforce,
                    "enforcementAction: scoped, with a deny action".to_string(),
                )
            } else {
                (
                    Enforcement::Audit,
                    "enforcementAction: scoped, with no deny action".to_string(),
                )
            }
        }
        Some(v) => setting("enforcementAction", v, &["deny"], &["dryrun", "warn"]),
    }
}

/// How a policy with `validationActions` enforces (a
/// ValidatingAdmissionPolicyBinding, a Kyverno ValidatingPolicy): when the
/// list holds `Deny`.
fn validation_actions(doc: &str) -> (Enforcement, String) {
    let lines: Vec<&str> = doc.lines().collect();
    let Some(i) = lines
        .iter()
        .position(|l| value_of(l, "validationActions").is_some())
    else {
        return (Enforcement::Audit, "validationActions not set".to_string());
    };
    let v = value_of(lines[i], "validationActions").unwrap_or("");
    let items: Vec<&str> = if v.is_empty() {
        lines[i + 1..]
            .iter()
            .map(|l| l.trim())
            .take_while(|l| l.starts_with('-'))
            .map(|l| unquote(&l[1..]))
            .collect()
    } else {
        v.trim_start_matches('[')
            .trim_end_matches(']')
            .split(',')
            .map(unquote)
            .collect()
    };
    if templated(v) || items.iter().any(|i| templated(i)) {
        return (
            Enforcement::Unread,
            "validationActions is templated".to_string(),
        );
    }
    let known: Vec<&str> = ["Deny", "Warn", "Audit"]
        .into_iter()
        .filter(|k| items.iter().any(|i| i.eq_ignore_ascii_case(k)))
        .collect();
    let enforcement = if known.contains(&"Deny") {
        Enforcement::Enforce
    } else {
        Enforcement::Audit
    };
    (
        enforcement,
        format!("validationActions: [{}]", known.join(", ")),
    )
}

/// How a Binary Authorization policy in Terraform enforces: when an
/// admission rule blocks.
fn binary_authorization(text: &str) -> (Enforcement, String) {
    let modes: Vec<&str> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("enforcement_mode"))
        .filter_map(|l| l.trim().strip_prefix('='))
        .map(unquote)
        .collect();
    if modes
        .iter()
        .any(|m| m.eq_ignore_ascii_case("ENFORCED_BLOCK_AND_AUDIT_LOG"))
    {
        return (
            Enforcement::Enforce,
            "enforcement_mode: ENFORCED_BLOCK_AND_AUDIT_LOG".to_string(),
        );
    }
    if modes.iter().any(|m| {
        templated(m)
            || ["var.", "local.", "module.", "each."]
                .iter()
                .any(|p| m.starts_with(p))
    }) {
        return (
            Enforcement::Unread,
            "enforcement_mode is templated".to_string(),
        );
    }
    if modes
        .iter()
        .any(|m| m.eq_ignore_ascii_case("DRYRUN_AUDIT_LOG_ONLY"))
    {
        return (
            Enforcement::Audit,
            "enforcement_mode: DRYRUN_AUDIT_LOG_ONLY".to_string(),
        );
    }
    (Enforcement::Audit, "enforcement_mode not set".to_string())
}

/// The policy commands a CI step runs against the repository's files.
const CI_TOOLS: &[&str] = &["conftest test", "kyverno apply", "gator test", "opa eval"];

/// One policy command in a CI pipeline.
struct CiCheck {
    /// Whether its failure fails the job, and the setting that says so.
    enforcement: Enforcement,
    setting: String,
    /// The repo-relative policy paths it reads, or why they are not read.
    policies: Result<Vec<String>, &'static str>,
}

/// The policy commands of CI file `text`.
fn ci_checks(text: &str) -> Vec<CiCheck> {
    let lines: Vec<&str> = text.lines().collect();
    let mut checks = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        for &tool in CI_TOOLS {
            let Some(at) = line.match_indices(tool).map(|(at, _)| at).find(|&at| {
                line[..at]
                    .chars()
                    .last()
                    .is_none_or(|c| " /'\"`(".contains(c))
            }) else {
                continue;
            };
            let mut cmd = line[at..].to_string();
            let mut next = i + 1;
            while cmd.trim_end().ends_with('\\') && next < lines.len() {
                cmd = format!(
                    "{} {}",
                    cmd.trim_end().trim_end_matches('\\'),
                    lines[next].trim()
                );
                next += 1;
            }
            checks.push(ci_check(tool, &cmd, &lines, i));
        }
    }
    checks
}

/// The values of `flags` among `args`, as `-f value` or `-f=value`.
fn flag_values(args: &[&str], flags: &[&str]) -> Vec<String> {
    let mut values = Vec::new();
    for (i, a) in args.iter().enumerate() {
        for f in flags {
            if a == f {
                if let Some(v) = args.get(i + 1) {
                    values.push(v.to_string());
                }
            } else if let Some(v) = a.strip_prefix(f).and_then(|v| v.strip_prefix('=')) {
                values.push(v.to_string());
            }
        }
    }
    values
}

/// Read the CI check `cmd` (from its tool name on) at line `i` of `lines`.
fn ci_check(tool: &'static str, cmd: &str, lines: &[&str], i: usize) -> CiCheck {
    let end = ["||", "&&", ";", "|"]
        .iter()
        .filter_map(|sep| cmd.find(sep))
        .min()
        .unwrap_or(cmd.len());
    let (segment, rest) = cmd.split_at(end);
    let args: Vec<&str> = segment
        .split_whitespace()
        .skip(2)
        .map(|a| a.trim_matches(|c| "\"'`()".contains(c)))
        .filter(|a| !a.is_empty())
        .collect();
    let policies = match tool {
        "conftest test" if args.iter().any(|a| *a == "--update" || *a == "-u") => {
            Err("its policies are pulled from outside the repository")
        }
        "conftest test" => {
            let p = flag_values(&args, &["-p", "--policy"]);
            Ok(if p.is_empty() {
                vec!["policy".to_string()]
            } else {
                p
            })
        }
        "kyverno apply" => Ok(args
            .iter()
            .take_while(|a| !a.starts_with('-'))
            .map(|a| a.to_string())
            .collect()),
        "gator test" => Ok(flag_values(&args, &["-f", "--filename"])),
        _ => Ok(flag_values(&args, &["-d", "--data", "-b", "--bundle"])),
    };
    let policies = match policies {
        Ok(p) if p.is_empty() => Err("it names no policy path"),
        p => p,
    };
    let fallback = rest
        .trim_start()
        .strip_prefix("||")
        .map(str::trim)
        .filter(|f| !(f.starts_with("exit 1") || f.starts_with("false")));
    let (enforcement, setting) = if fallback.is_some() {
        (
            Enforcement::Audit,
            format!("a || fallback swallows the failure of {tool}"),
        )
    } else if tool == "conftest test" && args.contains(&"--no-fail") {
        (Enforcement::Audit, "conftest test --no-fail".to_string())
    } else if tool == "opa eval" && !args.iter().any(|a| a.starts_with("--fail")) {
        (Enforcement::Audit, "opa eval without --fail".to_string())
    } else if let Some((enforcement, flag)) = allowed_failure(lines, i) {
        (enforcement, format!("{flag} on the {tool} step"))
    } else {
        (Enforcement::Enforce, format!("{tool} fails the job"))
    };
    CiCheck {
        enforcement,
        setting,
        policies,
    }
}

/// Whether line `i` of a CI file lies in a step or job that lets it fail
/// (`continue-on-error`, `allow_failure`): the flag is a key of the line
/// itself or of an enclosing block.
fn allowed_failure(lines: &[&str], i: usize) -> Option<(Enforcement, String)> {
    let mut level = indent(lines[i]) + 1;
    for at in (0..=i).rev() {
        let line = lines[at];
        if line.trim().is_empty() || line.trim_start().starts_with('#') || indent(line) >= level {
            continue;
        }
        level = indent(line);
        if let Some(found) = failure_flag(line) {
            return Some(found);
        }
        let mut child = None;
        for l in &lines[at + 1..] {
            if l.trim().is_empty() || l.trim_start().starts_with('#') {
                continue;
            }
            if indent(l) <= level {
                break;
            }
            let c = *child.get_or_insert(indent(l));
            if indent(l) == c {
                if let Some(found) = failure_flag(l) {
                    return Some(found);
                }
            }
        }
        if level == 0 {
            break;
        }
    }
    None
}

/// The failure flag `line` sets, if any.
fn failure_flag(line: &str) -> Option<(Enforcement, String)> {
    ["continue-on-error", "allow_failure"]
        .iter()
        .find_map(|key| {
            let v = value_of(line, key)?;
            if templated(v) {
                Some((Enforcement::Unread, format!("{key} is templated")))
            } else {
                v.eq_ignore_ascii_case("true")
                    .then(|| (Enforcement::Audit, format!("{key}: true")))
            }
        })
}

/// The policies read, each by what it requires.
#[derive(Default)]
struct Reads {
    registry: Vec<PolicyRead>,
    workload: Vec<PolicyRead>,
    other: u32,
}

impl Reads {
    fn add(&mut self, path: &str, subject: Subject, enforcement: Enforcement, setting: String) {
        if !subject.any() {
            self.other += 1;
            return;
        }
        let read = PolicyRead {
            enforcement,
            path: path.to_string(),
            setting,
        };
        if subject.registry {
            self.registry.push(read.clone());
        }
        if subject.workload {
            self.workload.push(read);
        }
    }

    /// A policy whose subject is not read: it can decide nothing unless it
    /// may enforce.
    fn add_unread(&mut self, path: &str, enforcement: Enforcement, setting: String) {
        if enforcement == Enforcement::Audit {
            self.other += 1;
        } else {
            self.add(path, Subject::ANY, Enforcement::Unread, setting);
        }
    }

    fn finish(mut self) -> Self {
        for list in [&mut self.registry, &mut self.workload] {
            list.sort();
            list.dedup();
            list.truncate(MAX_PATHS);
        }
        self
    }
}

/// Read what each policy of `pending` requires and whether it enforces it:
/// Kyverno policies, Gatekeeper constraints, ValidatingAdmissionPolicy
/// bindings, Kubewarden and Sigstore policies, Binary Authorization in
/// Terraform, policy checks in CI, and Rego files nothing in the repository
/// runs.
fn read_enforcement(root: &Path, pending: &Pending) -> Reads {
    let mut reads = Reads::default();
    let named = |kind: &str, name: &str| {
        pending.docs.iter().find(|d| {
            d.kind == kind && first_value(&d.text, "name") == Some(name) && !name.is_empty()
        })
    };
    let mut bound = BTreeSet::new();
    for d in &pending.docs {
        let (kind, api, text) = (d.kind.as_str(), d.api.as_str(), d.text.as_str());
        if api.starts_with("kyverno.io/") {
            let rules = kyverno(text);
            if rules.is_empty() {
                reads.other += 1;
            }
            for (subject, enforcement, set) in rules {
                reads.add(&d.path, subject, enforcement, set);
            }
        } else if api.starts_with("policies.kyverno.io/") {
            let (enforcement, set) = validation_actions(text);
            reads.add(&d.path, Subject::of(text), enforcement, set);
        } else if api.starts_with("constraints.gatekeeper.sh/") {
            let template = pending.docs.iter().find(|t| {
                t.kind == "ConstraintTemplate"
                    && t.text.lines().any(|l| value_of(l, "kind") == Some(kind))
            });
            let subject = template.map_or(Subject::default(), |t| Subject::of(&t.text));
            let (enforcement, set) = gatekeeper(text);
            reads.add(&d.path, Subject::of(text).or(subject), enforcement, set);
        } else if kind == "ValidatingAdmissionPolicyBinding" {
            let (enforcement, set) = validation_actions(text);
            let name = first_value(text, "policyName").unwrap_or("");
            match named("ValidatingAdmissionPolicy", name) {
                Some(policy) => {
                    bound.insert(name.to_string());
                    reads.add(&d.path, Subject::of(&policy.text), enforcement, set);
                }
                None => reads.add_unread(
                    &d.path,
                    enforcement,
                    format!("{set}, for a ValidatingAdmissionPolicy that is not in the repository"),
                ),
            }
        } else if api.starts_with("policies.kubewarden.io/") {
            let (enforcement, set) = match first_value(text, "mode") {
                Some(v) => setting("mode", v, &["protect"], &["monitor"]),
                None => (
                    Enforcement::Enforce,
                    "mode not set (protect by default)".to_string(),
                ),
            };
            reads.add(&d.path, Subject::of(text), enforcement, set);
        } else if api.starts_with("policy.sigstore.dev/") {
            let (enforcement, set) = match first_value(text, "mode") {
                Some(v) => setting("mode", v, &["enforce"], &["warn"]),
                None => (
                    Enforcement::Enforce,
                    "mode not set (enforce by default)".to_string(),
                ),
            };
            reads.add(&d.path, Subject::of(text), enforcement, set);
        } else if matches!(kind, "PodSecurityPolicy" | "MutatingAdmissionPolicy") {
            reads.other += 1;
        }
    }
    for d in &pending.docs {
        if d.kind != "ValidatingAdmissionPolicy" {
            continue;
        }
        let name = first_value(&d.text, "name").unwrap_or("");
        if bound.contains(name) {
            continue;
        }
        reads.add(
            &d.path,
            Subject::of(&d.text),
            Enforcement::Unread,
            "no ValidatingAdmissionPolicyBinding in the repository binds it".to_string(),
        );
    }
    for (path, text) in &pending.binauthz {
        let lower = text.to_lowercase();
        let subject = Subject {
            registry: [
                "admission_whitelist_patterns",
                "always_deny",
                "require_attestation",
            ]
            .iter()
            .any(|m| lower.contains(m)),
            workload: false,
        };
        let (enforcement, set) = binary_authorization(text);
        reads.add(path, subject, enforcement, set);
    }
    let mut ran = BTreeSet::new();
    for (path, text) in &pending.ci {
        for check in ci_checks(text) {
            match ci_subject(root, &check.policies, pending, &mut ran) {
                Ok(subject) => reads.add(path, subject, check.enforcement, check.setting),
                Err(why) => reads.add_unread(
                    path,
                    check.enforcement,
                    format!("{}, but {why}", check.setting),
                ),
            }
        }
    }
    for (path, text) in &pending.rego {
        if !ran.contains(path) {
            reads.add(
                path,
                Subject::of(text),
                Enforcement::Unread,
                "no CI step or admission object in the repository runs it".to_string(),
            );
        }
    }
    reads.finish()
}

/// What the policies a CI check reads require: the Rego files and policy
/// objects under its paths, each marked in `ran`. Err when a path is
/// templated or lies outside the repository.
fn ci_subject(
    root: &Path,
    policies: &Result<Vec<String>, &'static str>,
    pending: &Pending,
    ran: &mut BTreeSet<String>,
) -> Result<Subject, &'static str> {
    let paths = policies.as_ref().map_err(|why| *why)?;
    let mut subject = Subject::default();
    for p in paths {
        if templated(p) {
            return Err("its policy path is templated");
        }
        let p = p.trim_start_matches("./").trim_end_matches('/');
        if p.contains("://")
            || p.starts_with('/')
            || p.starts_with('~')
            || p.split('/').any(|s| s == "..")
            || !root.join(p).exists()
        {
            return Err("its policies are not in the repository");
        }
        let under =
            |rp: &str| p == "." || p.is_empty() || rp == p || rp.starts_with(&format!("{p}/"));
        for (rp, text) in &pending.rego {
            if under(rp) {
                subject = subject.or(Subject::of(text));
                ran.insert(rp.clone());
            }
        }
        for d in pending.docs.iter().filter(|d| under(&d.path)) {
            subject = subject.or(Subject::of(&d.text));
        }
    }
    Ok(subject)
}

/// Whether RC-045 decides a repository with no workload in a production
/// path under an environment or cluster directory: one that ships a chart
/// or manifests for other people's clusters. Off: such a repository abstains, and saying
/// so is [`chart_only`]'s only effect.
const DECIDE_CHART_ONLY: bool = false;

/// The finding a rule returns for a repository that ships workloads but no
/// environment or cluster config of its own, when [`DECIDE_CHART_ONLY`] is
/// off.
fn chart_only(p: &PolicyFacts) -> Option<String> {
    (!DECIDE_CHART_ONLY && p.environment_workloads == 0).then(|| {
        format!(
            "workload manifests ({}) but none under an environment or cluster directory: the \
             repository ships a chart or manifests for other clusters, which this rule leaves undecided",
            p.workload_paths.join(", ")
        )
    })
}

/// Why a rule abstains before it reads policy: sample material, no
/// delivered workload, or a truncated walk.
fn out_of_scope(facts: &RepoStructure) -> Option<String> {
    let p = &facts.policy;
    if let Some(token) = &p.sample_repository {
        return Some(format!(
            "the repository's name marks it as sample material ({token})"
        ));
    }
    if p.delivery_workloads == 0 {
        return Some(
            "no Kubernetes workload (Deployment, StatefulSet, DaemonSet, CronJob, Rollout) in a \
             production path"
                .into(),
        );
    }
    if !facts.walk_complete {
        return Some("walk truncated: absence of admission policy is not evidence".into());
    }
    None
}

/// The paths a policy finding counts: its workloads, and its admission
/// policy objects when there are any.
fn policy_detail(p: &PolicyFacts) -> String {
    let mut detail = format!("workloads: {}", p.workload_paths.join(", "));
    if !p.policy_paths.is_empty() {
        detail.push_str(&format!("; policies: {}", p.policy_paths.join(", ")));
    }
    detail
}

/// Each policy of `reads` as `path: setting`.
fn reads_detail(reads: &[PolicyRead]) -> String {
    reads
        .iter()
        .map(|r| format!("{}: {}", r.path, r.setting))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Why a rule abstains when no policy is read but a config file names a
/// policy engine: its policies lie outside the repository.
fn engine_only(p: &PolicyFacts) -> Option<String> {
    let none_read =
        p.registry_policies.is_empty() && p.workload_policies.is_empty() && p.other_policies == 0;
    (none_read && !p.engine_paths.is_empty()).then(|| {
        format!(
            "{} names a policy engine, and none of its policies is in the repository",
            p.engine_paths.join(", ")
        )
    })
}

/// How many distinct policies were read.
fn policies_read(p: &PolicyFacts) -> usize {
    let mut paths: BTreeSet<(&str, &str)> = BTreeSet::new();
    for r in p.registry_policies.iter().chain(&p.workload_policies) {
        paths.insert((&r.path, &r.setting));
    }
    paths.len() + p.other_policies as usize
}

/// What `reads` (sorted, [`Enforcement`] first) decides about a control
/// whose policies `what`: the first enforcing policy satisfies, the first
/// unread one abstains, and audit-only policies violate, class `audit-only`.
fn decide_reads(
    reads: &[PolicyRead],
    what: &str,
    mk: &dyn Fn(Verdict, String, Vec<String>) -> StructureFinding,
) -> Option<StructureFinding> {
    let first = reads.first()?;
    let at = format!("{}: {}", first.path, first.setting);
    Some(match first.enforcement {
        Enforcement::Enforce => mk(
            Verdict::Satisfies,
            format!("{at} enforces a policy that {what}"),
            vec![first.path.clone()],
        ),
        Enforcement::Unread => mk(
            Verdict::Abstain,
            format!("{at}: whether the policy that {what} enforces is not read"),
            vec![first.path.clone()],
        ),
        Enforcement::Audit => mk(
            Verdict::Violates,
            format!("audit-only: no policy that {what} enforces ({at})"),
            reads.iter().map(|r| r.path.clone()).collect(),
        )
        .with_detail(reads_detail(reads)),
    })
}

fn finding(
    control: &'static str,
    control_name: &'static str,
    fix: &'static str,
) -> impl Fn(Verdict, String, Vec<String>) -> StructureFinding {
    move |verdict, reason, evidence| StructureFinding {
        control,
        control_name,
        verdict,
        reason,
        evidence,
        detail: String::new(),
        fix: fix.to_string(),
        severity: "medium",
        weak: false,
    }
}

/// RC-049 from the facts: satisfies when an enforcing policy requires
/// resource limits or a security context; violates, class `audit-only`,
/// when such policies only audit, `no-policy` when the repository reads no
/// policy at all, and `no-workload-policy` when its policies require
/// neither. Abstains when the deciding setting is not read, or when a
/// config file names an engine whose policies lie outside the repository.
pub(crate) fn evaluate_policy_as_code(facts: &RepoStructure) -> StructureFinding {
    let p = &facts.policy;
    let mk = finding(
        "RC-049",
        "policy as code",
        "define admission policy as code beside the workloads (Kyverno policies, Gatekeeper \
         constraints or ValidatingAdmissionPolicy) that requires resource limits and a security \
         context, and set it to enforce",
    );
    if let Some(why) = out_of_scope(facts) {
        return mk(Verdict::Abstain, why, vec![]);
    }
    if let Some(f) = decide_reads(
        &p.workload_policies,
        "requires resource limits or a security context",
        &mk,
    ) {
        return f;
    }
    if let Some(why) = engine_only(p) {
        return mk(Verdict::Abstain, why, p.engine_paths.clone());
    }
    let read = policies_read(p);
    if read == 0 {
        return mk(
            Verdict::Violates,
            format!(
                "no-policy: the repository delivers Kubernetes workloads ({} file(s)) and \
                 defines no admission policy or CI policy check outside documentation and tests",
                p.workload_paths.len()
            ),
            p.workload_paths.clone(),
        )
        .with_detail(policy_detail(p));
    }
    mk(
        Verdict::Violates,
        format!(
            "no-workload-policy: the repository's policies ({read}) require neither resource \
             limits nor a security context"
        ),
        [p.workload_paths.clone(), p.policy_paths.clone()].concat(),
    )
    .with_detail(policy_detail(p))
}

/// RC-045 from the facts: satisfies when an enforcing policy restricts
/// image registries. For a repository with environment or cluster config
/// of its own ([`chart_only`]) it violates, class `audit-only`, when its
/// registry policies only audit, `no-policy` when it reads no policy at
/// all (RC-049's class), and `no-registry-policy` when no policy restricts
/// registries. Abstains when the deciding setting is not read, or when a
/// config file names an engine whose policies lie outside the repository.
pub(crate) fn evaluate_approved_registry(facts: &RepoStructure) -> StructureFinding {
    let p = &facts.policy;
    let mk = finding(
        "RC-045",
        "approved registry enforcement",
        "enforce an allow-list of image registries at admission (a Kyverno or Gatekeeper \
         policy, or a ValidatingAdmissionPolicy on image references)",
    );
    if let Some(why) = out_of_scope(facts) {
        return mk(Verdict::Abstain, why, vec![]);
    }
    let what = "restricts image registries";
    if let Some(f) =
        decide_reads(&p.registry_policies, what, &mk).filter(|f| f.verdict == Verdict::Satisfies)
    {
        return f;
    }
    if let Some(why) = chart_only(p) {
        return mk(Verdict::Abstain, why, p.workload_paths.clone());
    }
    if let Some(f) = decide_reads(&p.registry_policies, what, &mk) {
        return f;
    }
    if let Some(why) = engine_only(p) {
        return mk(Verdict::Abstain, why, p.engine_paths.clone());
    }
    let workloads = p.workload_paths.len();
    let read = policies_read(p);
    if read == 0 {
        return mk(
            Verdict::Violates,
            format!(
                "no-policy: the repository delivers Kubernetes workloads ({workloads} file(s)) \
                 and defines no admission policy, so no policy restricts image registries"
            ),
            p.workload_paths.clone(),
        )
        .with_detail(policy_detail(p));
    }
    mk(
        Verdict::Violates,
        format!(
            "no-registry-policy: the repository's policies ({read}) do not restrict image \
             registries for the workloads ({workloads} file(s))"
        ),
        [p.workload_paths.clone(), p.policy_paths.clone()].concat(),
    )
    .with_detail(policy_detail(p))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn rc049(files: &[(&str, &str)]) -> StructureFinding {
        evaluate_policy_as_code(&facts_in("api", files))
    }

    fn rc045(files: &[(&str, &str)]) -> StructureFinding {
        evaluate_approved_registry(&facts_in("api", files))
    }

    const DEPLOYMENT: &str =
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  labels:\n    \
         pod-security.kubernetes.io/enforce: restricted\n";
    const WORKLOAD: (&str, &str) = ("deploy/api.yaml", DEPLOYMENT);
    const CLUSTER_WORKLOAD: (&str, &str) = ("clusters/prod/api.yaml", DEPLOYMENT);
    const LABEL_POLICY: (&str, &str) = (
        "policies/require-labels.yaml",
        "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: require-labels\n\
         spec:\n  rules:\n    - name: check-team\n      validate:\n        pattern:\n          \
         metadata:\n            labels:\n              team: \"?*\"\n",
    );
    const IMAGE_POLICY: (&str, &str) = (
        "policies/allowed-repos.yaml",
        "apiVersion: constraints.gatekeeper.sh/v1beta1\nkind: K8sAllowedRepos\nmetadata:\n  \
         name: prod-repos\nspec:\n  parameters:\n    repos:\n      - \"ghcr.io/acme/\"\n",
    );

    /// RC-049 `no-policy`: workloads and no policy of any kind. Pod Security
    /// Admission labels on the workload do not count as policy.
    #[test]
    fn workloads_without_policy_violate_rc049() {
        for workload in [
            WORKLOAD,
            ("charts/api/templates/deployment.yaml", DEPLOYMENT),
            (
                "charts/api/templates/_cron.tpl",
                "{{- define \"cron\" }}\napiVersion: batch/v1\nkind: CronJob\n{{- end }}\n",
            ),
        ] {
            let f = rc049(&[workload]);
            assert_eq!(f.verdict, Verdict::Violates, "{workload:?}: {f:?}");
            assert!(f.reason.starts_with("no-policy:"), "{f:?}");
            assert_eq!(f.evidence, [workload.0], "{f:?}");
        }
    }

    /// Policies that require neither resource limits nor a security context
    /// violate RC-049; one in a test path, or named only in a README, is no
    /// policy at all. A CI check whose policies are not in the repository
    /// abstains.
    #[test]
    fn policies_that_require_neither_violate_rc049() {
        for (policy, verdict, class) in [
            (LABEL_POLICY, Verdict::Violates, "no-workload-policy"),
            (IMAGE_POLICY, Verdict::Violates, "no-workload-policy"),
            (
                ("vendor/acme/policy.yaml", LABEL_POLICY.1),
                Verdict::Violates,
                "no-workload-policy",
            ),
            (
                (
                    "test/vap.yaml",
                    "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\n",
                ),
                Verdict::Violates,
                "no-policy",
            ),
            (
                ("policy/deny.rego", "package main\n"),
                Verdict::Violates,
                "no-workload-policy",
            ),
            (
                (
                    ".github/workflows/policy.yml",
                    "jobs:\n  check:\n    steps:\n      - uses: instrumenta/conftest-action@v1\n      \
                     - run: conftest test deploy/\n",
                ),
                Verdict::Abstain,
                ".github/workflows/policy.yml: conftest test fails the job, but its policies are \
                 not in the repository",
            ),
            (
                ("README.md", "Install Kyverno before applying.\n"),
                Verdict::Violates,
                "no-policy",
            ),
        ] {
            let f = rc049(&[WORKLOAD, policy]);
            assert_eq!(f.verdict, verdict, "{policy:?}: {f:?}");
            assert!(f.reason.starts_with(class), "{policy:?}: {f:?}");
        }
    }

    /// Ordinary words that share a policy engine's name are not one.
    #[test]
    fn near_names_of_an_engine_do_not_count() {
        for (rp, text) in [
            ("tests/conftest.py", "import pytest\n"),
            (
                "docs/auth.md",
                "The gatekeeper service ratifies a policy controller.\n",
            ),
            (
                "docs/rbac.yaml",
                "rules:\n  - apiGroups: [policy]\n    resources: [podsecuritypolicies]\n",
            ),
        ] {
            let f = rc049(&[WORKLOAD, (rp, text)]);
            assert_eq!(f.verdict, Verdict::Violates, "{rp}: {f:?}");
        }
    }

    /// A workload only in a test, vendored or library path is not delivered.
    #[test]
    fn workloads_outside_a_delivery_path_do_not_count() {
        for rp in [
            "test/e2e/api.yaml",
            "examples/api.yaml",
            "vendor/acme/api.yaml",
            "third_party/acme/api.yaml",
            "integration/api.yaml",
            "internal/chart/api.yaml",
        ] {
            let f = rc049(&[(rp, DEPLOYMENT)]);
            assert_eq!(f.verdict, Verdict::Abstain, "{rp}: {f:?}");
            assert!(
                f.reason.starts_with("no Kubernetes workload"),
                "{rp}: {f:?}"
            );
        }
    }

    #[test]
    fn a_sample_repository_abstains() {
        let facts = facts_in("k8s-examples", &[CLUSTER_WORKLOAD]);
        for f in [
            evaluate_policy_as_code(&facts),
            evaluate_approved_registry(&facts),
        ] {
            assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
            assert!(f.reason.contains("sample material"), "{f:?}");
        }
    }

    #[test]
    fn a_truncated_walk_abstains() {
        let mut facts = facts_in("api", &[CLUSTER_WORKLOAD]);
        facts.walk_complete = false;
        for f in [
            evaluate_policy_as_code(&facts),
            evaluate_approved_registry(&facts),
        ] {
            assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
            assert!(f.reason.starts_with("walk truncated"), "{f:?}");
        }
    }

    /// RC-045 `no-policy`: cluster config of its own and no policy at all.
    /// The twin with a policy on image repositories, deny by default,
    /// satisfies.
    #[test]
    fn cluster_config_without_policy_violates_rc045() {
        let f = rc045(&[CLUSTER_WORKLOAD]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert!(f.reason.starts_with("no-policy:"), "{f:?}");

        let f = rc045(&[CLUSTER_WORKLOAD, IMAGE_POLICY]);
        assert_eq!(f.verdict, Verdict::Satisfies, "{f:?}");
        assert_eq!(f.evidence, [IMAGE_POLICY.0], "{f:?}");
    }

    /// RC-045 `no-registry-policy`: policies that never name an image. An
    /// allow-list named only in documentation changes nothing.
    #[test]
    fn policies_that_never_read_images_violate_rc045() {
        let f = rc045(&[CLUSTER_WORKLOAD, LABEL_POLICY]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert!(f.reason.starts_with("no-registry-policy"), "{f:?}");
        assert_eq!(f.evidence, [CLUSTER_WORKLOAD.0, LABEL_POLICY.0], "{f:?}");

        let f = rc045(&[
            CLUSTER_WORKLOAD,
            LABEL_POLICY,
            ("docs/policy.md", "Only trusted registries are admitted.\n"),
        ]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert!(f.reason.starts_with("no-registry-policy"), "{f:?}");
    }

    /// A policy object in a Helm template is read as written, and so is a
    /// Rego file: neither restricts registries here, so both violate.
    #[test]
    fn a_helm_template_or_rego_without_registries_violates_rc045() {
        for policy in [
            ("charts/policy/templates/labels.yaml", LABEL_POLICY.1),
            ("policy/images.rego", "package images\n"),
        ] {
            let f = rc045(&[CLUSTER_WORKLOAD, policy]);
            assert_eq!(f.verdict, Verdict::Violates, "{policy:?}: {f:?}");
            assert!(f.reason.starts_with("no-registry-policy"), "{f:?}");
        }
    }

    /// A repository with no production workload under an environment or
    /// cluster directory ships its workloads for other clusters: RC-045
    /// abstains, while RC-049 still decides it.
    #[test]
    fn a_chart_without_cluster_config_is_out_of_scope_by_rc045() {
        let facts = facts_in("api", &[WORKLOAD]);
        let f = evaluate_approved_registry(&facts);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.contains("leaves undecided"), "{f:?}");
        assert_eq!(evaluate_policy_as_code(&facts).verdict, Verdict::Violates);
    }

    /// A workload under an environment directory in a test path is not
    /// cluster config of the repository's own.
    #[test]
    fn a_test_overlay_is_not_cluster_config() {
        let f = rc045(&[WORKLOAD, ("test/overlays/api.yaml", DEPLOYMENT)]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");

        let f = rc045(&[CLUSTER_WORKLOAD]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
    }

    /// A Kyverno ClusterPolicy with one validate rule over containers:
    /// `spec_action` its `validationFailureAction`, `rule_action` the rule's
    /// `failureAction`, `container` the container pattern.
    fn kyverno_policy(
        spec_action: Option<&str>,
        rule_action: Option<&str>,
        container: &str,
    ) -> String {
        let spec = spec_action.map_or(String::new(), |a| {
            format!("  validationFailureAction: {a}\n")
        });
        let rule = rule_action.map_or(String::new(), |a| format!("        failureAction: {a}\n"));
        format!(
            "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: check\nspec:\n\
             {spec}  rules:\n    - name: check\n      match:\n        any:\n          - resources:\n\
             \x20             kinds: [Pod]\n      validate:\n{rule}        pattern:\n          spec:\n\
             \x20           containers:\n{container}"
        )
    }

    const REGISTRY_PATTERN: &str =
        "              - image: \"ghcr.io/acme/* | registry.acme.io/*\"\n";
    const LIMITS_PATTERN: &str =
        "              - resources:\n                  limits:\n                    memory: \"?*\"\n";
    const SECURITY_PATTERN: &str =
        "              - securityContext:\n                  runAsNonRoot: true\n";

    /// Assert `f` has `verdict` and its reason holds each of `says`.
    fn expect(f: &StructureFinding, verdict: Verdict, says: &[&str]) {
        assert_eq!(f.verdict, verdict, "{f:?}");
        for s in says {
            assert!(f.reason.contains(s), "{s}: {f:?}");
        }
    }

    /// Kyverno: the policy's `validationFailureAction` decides, Audit when
    /// unset, and a rule's `failureAction` overrides it.
    #[test]
    fn kyverno_failure_action_decides_both_rules() {
        let path = "policies/check.yaml";
        let cases = [
            (
                Some("Enforce"),
                None,
                Verdict::Satisfies,
                "validationFailureAction: Enforce",
            ),
            (
                Some("enforce"),
                None,
                Verdict::Satisfies,
                "validationFailureAction: Enforce",
            ),
            (
                Some("Audit"),
                None,
                Verdict::Violates,
                "validationFailureAction: Audit",
            ),
            (
                None,
                None,
                Verdict::Violates,
                "validationFailureAction not set",
            ),
            (
                Some("Audit"),
                Some("Enforce"),
                Verdict::Satisfies,
                "failureAction: Enforce",
            ),
            (
                Some("Enforce"),
                Some("Audit"),
                Verdict::Violates,
                "failureAction: Audit",
            ),
        ];
        for (spec, rule, verdict, setting) in cases {
            let text = kyverno_policy(spec, rule, REGISTRY_PATTERN);
            let f = rc045(&[CLUSTER_WORKLOAD, (path, &text)]);
            expect(&f, verdict, &[path, setting, "restricts image registries"]);
            if verdict == Verdict::Violates {
                assert!(f.reason.starts_with("audit-only"), "{f:?}");
            }
            for pattern in [LIMITS_PATTERN, SECURITY_PATTERN] {
                let text = kyverno_policy(spec, rule, pattern);
                let f = rc049(&[WORKLOAD, (path, &text)]);
                expect(
                    &f,
                    verdict,
                    &[path, setting, "resource limits or a security context"],
                );
            }
        }
    }

    /// A Gatekeeper constraint denies unless its `enforcementAction` says
    /// dryrun or warn; what it requires is read from its kind and its
    /// ConstraintTemplate.
    #[test]
    fn gatekeeper_enforcement_action_decides_both_rules() {
        let limits = |action: &str| {
            format!(
                "apiVersion: constraints.gatekeeper.sh/v1beta1\nkind: K8sContainerLimits\n\
                 metadata:\n  name: limits\nspec:\n{action}  parameters:\n    memory: 1Gi\n"
            )
        };
        let repos = |action: &str| {
            IMAGE_POLICY
                .1
                .replace("spec:\n", &format!("spec:\n{action}"))
        };
        for (action, verdict, setting) in [
            (
                "",
                Verdict::Satisfies,
                "enforcementAction not set (deny by default)",
            ),
            (
                "  enforcementAction: deny\n",
                Verdict::Satisfies,
                "enforcementAction: deny",
            ),
            (
                "  enforcementAction: dryrun\n",
                Verdict::Violates,
                "enforcementAction: dryrun",
            ),
            (
                "  enforcementAction: warn\n",
                Verdict::Violates,
                "enforcementAction: warn",
            ),
        ] {
            let f = rc045(&[CLUSTER_WORKLOAD, (IMAGE_POLICY.0, &repos(action))]);
            expect(&f, verdict, &[IMAGE_POLICY.0, setting]);
            let f = rc049(&[WORKLOAD, ("policies/limits.yaml", &limits(action))]);
            expect(&f, verdict, &["policies/limits.yaml", setting]);
        }

        let constraint = "apiVersion: constraints.gatekeeper.sh/v1beta1\nkind: K8sTrustedImages\n\
                          metadata:\n  name: trusted\n";
        let template = "apiVersion: templates.gatekeeper.sh/v1\nkind: ConstraintTemplate\n\
                        metadata:\n  name: k8strustedimages\nspec:\n  crd:\n    spec:\n      names:\n\
                        \x20       kind: K8sTrustedImages\n  targets:\n    - rego: |\n        \
                        violation[{\"msg\": msg}] {\n          not startswith(input.review.object.spec.containers[_].image, \"ghcr.io/\")\n\
                        \x20       }\n";
        let f = rc045(&[CLUSTER_WORKLOAD, ("policies/trusted.yaml", constraint)]);
        expect(&f, Verdict::Violates, &["no-registry-policy"]);
        let f = rc045(&[
            CLUSTER_WORKLOAD,
            ("policies/trusted.yaml", constraint),
            ("policies/template.yaml", template),
        ]);
        expect(&f, Verdict::Satisfies, &["policies/trusted.yaml"]);
    }

    const VAP_REGISTRY: &str = "apiVersion: admissionregistration.k8s.io/v1\n\
        kind: ValidatingAdmissionPolicy\nmetadata:\n  name: trusted-images\nspec:\n  validations:\n\
        \x20   - expression: \"object.spec.template.spec.containers.all(c, c.image.startsWith('ghcr.io/acme/'))\"\n";
    const VAP_LIMITS: &str = "apiVersion: admissionregistration.k8s.io/v1\n\
        kind: ValidatingAdmissionPolicy\nmetadata:\n  name: trusted-images\nspec:\n  validations:\n\
        \x20   - expression: \"object.spec.template.spec.containers.all(c, has(c.resources.limits))\"\n";

    fn binding(actions: &str) -> String {
        format!(
            "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\n\
             metadata:\n  name: trusted-images-binding\nspec:\n  policyName: trusted-images\n{actions}"
        )
    }

    /// A ValidatingAdmissionPolicy enforces through a binding whose
    /// `validationActions` hold Deny. Without its binding, or its policy, in
    /// the repository, the rule abstains.
    #[test]
    fn admission_policy_binding_decides_both_rules() {
        for (actions, verdict, setting) in [
            (
                "  validationActions: [Deny]\n",
                Verdict::Satisfies,
                "validationActions: [Deny]",
            ),
            (
                "  validationActions:\n    - Deny\n    - Audit\n",
                Verdict::Satisfies,
                "validationActions: [Deny, Audit]",
            ),
            (
                "  validationActions: [Warn, Audit]\n",
                Verdict::Violates,
                "validationActions: [Warn, Audit]",
            ),
        ] {
            let bound = binding(actions);
            let f = rc045(&[
                CLUSTER_WORKLOAD,
                ("policies/vap.yaml", VAP_REGISTRY),
                ("policies/binding.yaml", &bound),
            ]);
            expect(&f, verdict, &["policies/binding.yaml", setting]);
            let f = rc049(&[
                WORKLOAD,
                ("policies/vap.yaml", VAP_LIMITS),
                ("policies/binding.yaml", &bound),
            ]);
            expect(&f, verdict, &["policies/binding.yaml", setting]);
        }

        let f = rc045(&[CLUSTER_WORKLOAD, ("policies/vap.yaml", VAP_REGISTRY)]);
        expect(
            &f,
            Verdict::Abstain,
            &["policies/vap.yaml", "no ValidatingAdmissionPolicyBinding"],
        );
        let bound = binding("  validationActions: [Deny]\n");
        let f = rc049(&[WORKLOAD, ("policies/binding.yaml", &bound)]);
        expect(
            &f,
            Verdict::Abstain,
            &["policies/binding.yaml", "not in the repository"],
        );
    }

    /// A GitHub Actions workflow that runs conftest on the manifests, the
    /// step's extra lines in `step`.
    fn workflow(step: &str, command: &str) -> String {
        format!(
            "name: policy\non: [pull_request]\njobs:\n  policy:\n    runs-on: ubuntu-latest\n    \
             steps:\n      - uses: actions/checkout@v4\n      - name: Check manifests\n{step}        \
             run: {command}\n"
        )
    }

    const REGISTRY_REGO: (&str, &str) = (
        "policy/registry.rego",
        "package main\n\ndeny[msg] {\n  container := input.spec.template.spec.containers[_]\n  \
         not startswith(container.image, \"ghcr.io/acme/\")\n  msg := \"untrusted registry\"\n}\n",
    );
    const LIMITS_REGO: (&str, &str) = (
        "policy/limits.rego",
        "package main\n\ndeny[msg] {\n  container := input.spec.template.spec.containers[_]\n  \
         not container.resources.limits.memory\n  msg := \"no memory limit\"\n}\n",
    );
    const WORKFLOW: &str = ".github/workflows/policy.yml";

    /// A policy check in CI enforces when its failure fails the job.
    #[test]
    fn a_ci_policy_check_decides_both_rules() {
        let cmd = "conftest test deploy/ --policy policy/";
        for (step, command, verdict, setting) in [
            (
                "",
                cmd.to_string(),
                Verdict::Satisfies,
                "conftest test fails the job",
            ),
            (
                "        continue-on-error: true\n",
                cmd.to_string(),
                Verdict::Violates,
                "continue-on-error: true",
            ),
            (
                "",
                format!("{cmd} || true"),
                Verdict::Violates,
                "a || fallback",
            ),
            (
                "",
                format!("{cmd} --no-fail"),
                Verdict::Violates,
                "conftest test --no-fail",
            ),
        ] {
            let ci = workflow(step, &command);
            let f = rc045(&[CLUSTER_WORKLOAD, REGISTRY_REGO, (WORKFLOW, &ci)]);
            expect(&f, verdict, &[WORKFLOW, setting]);
            let f = rc049(&[WORKLOAD, LIMITS_REGO, (WORKFLOW, &ci)]);
            expect(&f, verdict, &[WORKFLOW, setting]);
        }

        let gitlab = "policy:\n  stage: test\n  allow_failure: true\n  script:\n    \
                      - conftest test deploy/ -p policy\n";
        let f = rc045(&[CLUSTER_WORKLOAD, REGISTRY_REGO, (".gitlab-ci.yml", gitlab)]);
        expect(
            &f,
            Verdict::Violates,
            &[".gitlab-ci.yml", "allow_failure: true"],
        );

        // The policy path is filled in at run time: not read.
        let ci = workflow("", "conftest test deploy/ --policy ${{ inputs.policy }}");
        let f = rc045(&[CLUSTER_WORKLOAD, (WORKFLOW, &ci)]);
        expect(&f, Verdict::Abstain, &[WORKFLOW, "templated"]);

        // A Rego file nothing in the repository runs.
        let f = rc049(&[WORKLOAD, LIMITS_REGO]);
        expect(&f, Verdict::Abstain, &[LIMITS_REGO.0, "runs it"]);
    }

    /// An enforcing policy in documentation, an API description, a test
    /// fixture, a sample or JSON data is not evidence: neither rule
    /// satisfies.
    #[test]
    fn documentation_and_api_schemas_never_satisfy() {
        let registry = kyverno_policy(Some("Enforce"), None, REGISTRY_PATTERN);
        let limits = kyverno_policy(Some("Enforce"), None, LIMITS_PATTERN);
        let doc_ci = workflow("", "conftest test deploy/ --policy policy/");
        for rp in [
            "docs/policies/check.yaml",
            "documentation/check.yaml",
            "api/openapi.yaml",
            "schemas/clusterpolicy.yaml",
            "policies/check.schema.yaml",
            "test/fixtures/check.yaml",
            "examples/check.yaml",
            "analysis/policies.json",
            "README.md",
        ] {
            let f = rc045(&[CLUSTER_WORKLOAD, (rp, &registry)]);
            assert_ne!(f.verdict, Verdict::Satisfies, "{rp}: {f:?}");
            expect(&f, Verdict::Violates, &["no-policy"]);
            let f = rc049(&[WORKLOAD, (rp, &limits)]);
            expect(&f, Verdict::Violates, &["no-policy"]);
        }
        // CI text in a documentation tree, with its Rego in docs too.
        let f = rc045(&[
            CLUSTER_WORKLOAD,
            ("docs/ci/policy.yml", &doc_ci),
            ("docs/policy/registry.rego", REGISTRY_REGO.1),
        ]);
        expect(&f, Verdict::Violates, &["no-policy"]);
        // A CI check whose only Rego is a test of the policy.
        let ci = workflow("", "conftest test deploy/ --policy policy/");
        let f = rc045(&[
            CLUSTER_WORKLOAD,
            ("policy/registry_test.rego", REGISTRY_REGO.1),
            (WORKFLOW, &ci),
        ]);
        expect(&f, Verdict::Violates, &["no-registry-policy"]);
    }

    /// A templated enforcement value, or an engine whose policies are not in
    /// the repository, is not read: both rules abstain and say where.
    #[test]
    fn templated_values_and_outside_policies_abstain() {
        let rp = "charts/policy/templates/check.yaml";
        let registry = kyverno_policy(Some("{{ .Values.failureAction }}"), None, REGISTRY_PATTERN);
        let f = rc045(&[CLUSTER_WORKLOAD, (rp, &registry)]);
        expect(
            &f,
            Verdict::Abstain,
            &[rp, "validationFailureAction is templated"],
        );
        let limits = kyverno_policy(Some("{{ .Values.failureAction }}"), None, LIMITS_PATTERN);
        let f = rc049(&[WORKLOAD, (rp, &limits)]);
        expect(
            &f,
            Verdict::Abstain,
            &[rp, "validationFailureAction is templated"],
        );

        let release = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  \
                       name: kyverno\nspec:\n  chart:\n    spec:\n      chart: kyverno\n";
        let rp = "clusters/prod/kyverno.yaml";
        let f = rc045(&[CLUSTER_WORKLOAD, (rp, release)]);
        expect(&f, Verdict::Abstain, &[rp, "names a policy engine"]);
        let f = rc049(&[CLUSTER_WORKLOAD, (rp, release)]);
        expect(&f, Verdict::Abstain, &[rp, "names a policy engine"]);
    }

    /// Kubewarden and Binary Authorization carry their own modes.
    #[test]
    fn kubewarden_and_binary_authorization_modes_decide_rc045() {
        let kubewarden = |mode: &str| {
            format!(
                "apiVersion: policies.kubewarden.io/v1\nkind: ClusterAdmissionPolicy\nmetadata:\n  \
                 name: trusted-repos\nspec:\n  module: registry://ghcr.io/kubewarden/policies/trusted-repos:v1\n\
                 {mode}  settings:\n    registries:\n      allow: [ghcr.io]\n"
            )
        };
        let rp = "policies/kubewarden.yaml";
        let f = rc045(&[CLUSTER_WORKLOAD, (rp, &kubewarden("  mode: protect\n"))]);
        expect(&f, Verdict::Satisfies, &[rp, "mode: protect"]);
        let f = rc045(&[CLUSTER_WORKLOAD, (rp, &kubewarden("  mode: monitor\n"))]);
        expect(&f, Verdict::Violates, &[rp, "mode: monitor"]);

        let binauthz = |mode: &str| {
            format!(
                "resource \"google_binary_authorization_policy\" \"policy\" {{\n  \
                 admission_whitelist_patterns {{\n    name_pattern = \"gcr.io/acme/*\"\n  }}\n  \
                 default_admission_rule {{\n    evaluation_mode  = \"ALWAYS_DENY\"\n    \
                 enforcement_mode = {mode}\n  }}\n}}\n"
            )
        };
        let rp = "infra/binauthz.tf";
        let f = rc045(&[
            CLUSTER_WORKLOAD,
            (rp, &binauthz("\"ENFORCED_BLOCK_AND_AUDIT_LOG\"")),
        ]);
        expect(
            &f,
            Verdict::Satisfies,
            &[rp, "ENFORCED_BLOCK_AND_AUDIT_LOG"],
        );
        let f = rc045(&[
            CLUSTER_WORKLOAD,
            (rp, &binauthz("\"DRYRUN_AUDIT_LOG_ONLY\"")),
        ]);
        expect(&f, Verdict::Violates, &[rp, "DRYRUN_AUDIT_LOG_ONLY"]);
        let f = rc045(&[CLUSTER_WORKLOAD, (rp, &binauthz("var.enforcement_mode"))]);
        expect(&f, Verdict::Abstain, &[rp, "templated"]);
    }

    #[test]
    fn facts_carry_their_record_names() {
        let facts = facts_in("api", &[CLUSTER_WORKLOAD, IMAGE_POLICY, ("p.rego", "")]);
        let json = serde_json::to_value(&facts.policy).unwrap();
        assert_eq!(json["k8s.delivery-workloads"], 1);
        assert_eq!(json["k8s.environment-workloads"], 1);
        assert_eq!(json["k8s.admission-policy-objects"], 1);
        assert_eq!(json["k8s.admission-policy-reads-image"], true);
        assert_eq!(json["repo.rego-files"], 1);
        assert_eq!(json["repo.policy-engine-named"], true);
        assert_eq!(json["repo.registry-allowlist-vocabulary"], true);
    }

    #[test]
    fn markers_take_any_separator_and_skip_lock_files() {
        for text in [
            "allowed_repos",
            "allowed repos",
            "allowedrepos",
            "image-policy",
        ] {
            assert!(holds(text, REGISTRY_MARKERS), "{text}");
        }
        for text in ["imagepullpolicy: always", "registry: ghcr.io"] {
            assert!(!holds(text, REGISTRY_MARKERS), "{text}");
        }
        for name in [
            "Cargo.lock",
            "package-lock.json",
            "go.sum",
            ".terraform.lock.hcl",
        ] {
            assert!(lock_file(name), "{name}");
        }
        assert!(!lock_file("values.yaml"));
    }
}
