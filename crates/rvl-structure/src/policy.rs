//! RC-049 policy-as-code and RC-045 approved-registry facts and verdicts:
//! whether a repository that delivers Kubernetes workloads defines any
//! admission policy, and whether any of its policies restricts where images
//! come from.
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
//!
//! DECISION ([`evaluate_policy_as_code`], [`evaluate_approved_registry`])
//! violates only on a completely walked repository that delivers workloads
//! and is not sample material ([`non_production::root_token`]); it abstains
//! everywhere else and never satisfies: what a policy enforces, and whether
//! it is installed, is not read.
//!
//! Privacy: the facts are counts, booleans and paths, never file text.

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
            facts.policy_engine_named |= holds(&lower, ENGINE_MARKERS);
            facts.registry_allowlist_vocabulary |= holds(&lower, REGISTRY_MARKERS);
        }
    }
    facts.workload_paths = workloads.into_iter().take(MAX_PATHS).collect();
    facts.policy_paths = policies.into_iter().take(MAX_PATHS).collect();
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

/// Why a repository defines policy as code, if it does: an admission policy
/// object, a Rego file or a policy engine named. Counts only: the paths are
/// [`policy_detail`]'s.
fn policy_present(p: &PolicyFacts) -> Option<String> {
    if p.admission_policy_objects > 0 {
        return Some(format!(
            "{} admission policy object(s)",
            p.admission_policy_objects
        ));
    }
    if p.rego_files > 0 {
        return Some(format!("{} Rego file(s)", p.rego_files));
    }
    p.policy_engine_named
        .then(|| "a policy engine is named in the repository".to_string())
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

/// RC-049 from the facts: violates, class `no-policy`, when a repository
/// delivers workloads and defines no admission policy object, no Rego file
/// and names no policy engine. Abstains otherwise: what a policy present
/// enforces is not read.
pub(crate) fn evaluate_policy_as_code(facts: &RepoStructure) -> StructureFinding {
    let p = &facts.policy;
    let mk = finding(
        "RC-049",
        "policy as code",
        "define admission policy as code beside the workloads (Kyverno policies, Gatekeeper \
         constraints or ValidatingAdmissionPolicy) and enforce it in the cluster",
    );
    if let Some(why) = out_of_scope(facts) {
        return mk(Verdict::Abstain, why, vec![]);
    }
    if let Some(present) = policy_present(p) {
        return mk(
            Verdict::Abstain,
            format!("{present}; whether it enforces is not read"),
            p.policy_paths.clone(),
        )
        .with_detail(policy_detail(p));
    }
    mk(
        Verdict::Violates,
        format!(
            "no-policy: the repository delivers Kubernetes workloads ({} file(s)) and defines \
             no admission policy object, no Rego file and names no policy engine",
            p.workload_paths.len()
        ),
        p.workload_paths.clone(),
    )
    .with_detail(policy_detail(p))
}

/// RC-045 from the facts, for a repository with environment or cluster
/// config of its own ([`chart_only`]): violates, class `no-policy`, when it
/// defines no policy as code at all (RC-049's class), or class
/// `no-registry-policy` when its policy objects or engine never name an
/// image or registry allow-list. Abstains when a Rego file or a policy that
/// reads images is present, since what either allows is not read.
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
    if p.rego_files > 0 {
        return mk(
            Verdict::Abstain,
            format!(
                "{} Rego file(s); which images they allow is not read",
                p.rego_files
            ),
            vec![],
        );
    }
    if p.admission_policy_reads_image {
        return mk(
            Verdict::Abstain,
            format!(
                "an admission policy names images or registries, or is a Helm template ({}); \
                 what it allows is not read",
                p.policy_paths.join(", ")
            ),
            p.policy_paths.clone(),
        );
    }
    if let Some(why) = chart_only(p) {
        return mk(Verdict::Abstain, why, p.workload_paths.clone());
    }
    let workloads = p.workload_paths.len();
    let Some(present) = policy_present(p) else {
        return mk(
            Verdict::Violates,
            format!(
                "no-policy: the repository delivers Kubernetes workloads ({workloads} file(s)) \
                 and defines no admission policy, so no policy restricts image registries"
            ),
            p.workload_paths.clone(),
        )
        .with_detail(policy_detail(p));
    };
    if p.registry_allowlist_vocabulary {
        return mk(
            Verdict::Abstain,
            format!("{present}, and a file names an image or registry allow-list; whether it is enforced is not read"),
            p.policy_paths.clone(),
        )
        .with_detail(policy_detail(p));
    }
    mk(
        Verdict::Violates,
        format!(
            "no-registry-policy: {present}, and no policy or file names an image \
             or registry allow-list for the workloads ({workloads} file(s))"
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

    /// The twins: any policy object, in any path, a Rego file or a named
    /// engine makes RC-049 abstain.
    #[test]
    fn any_policy_makes_rc049_abstain() {
        for policy in [
            LABEL_POLICY,
            IMAGE_POLICY,
            ("vendor/acme/policy.yaml", LABEL_POLICY.1),
            (
                "test/vap.yaml",
                "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\n",
            ),
            ("policy/deny.rego", "package main\n"),
            (
                ".github/workflows/policy.yml",
                "jobs:\n  check:\n    steps:\n      - uses: instrumenta/conftest-action@v1\n      \
                 - run: conftest test deploy/\n",
            ),
            ("README.md", "Install Kyverno before applying.\n"),
        ] {
            let f = rc049(&[WORKLOAD, policy]);
            assert_eq!(f.verdict, Verdict::Abstain, "{policy:?}: {f:?}");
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
    /// The twin with a policy on image repositories abstains.
    #[test]
    fn cluster_config_without_policy_violates_rc045() {
        let f = rc045(&[CLUSTER_WORKLOAD]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert!(f.reason.starts_with("no-policy:"), "{f:?}");

        let f = rc045(&[CLUSTER_WORKLOAD, IMAGE_POLICY]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert_eq!(f.evidence, [IMAGE_POLICY.0], "{f:?}");
    }

    /// RC-045 `no-registry-policy`: policies that never name an image, and
    /// no allow-list anywhere. The twin that names an allow-list abstains.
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
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
    }

    /// A policy object in a Helm template is not read for images, nor is a
    /// Rego file: either abstains.
    #[test]
    fn templated_policy_or_rego_makes_rc045_abstain() {
        for policy in [
            ("charts/policy/templates/labels.yaml", LABEL_POLICY.1),
            ("policy/images.rego", "package images\n"),
        ] {
            let f = rc045(&[CLUSTER_WORKLOAD, policy]);
            assert_eq!(f.verdict, Verdict::Abstain, "{policy:?}: {f:?}");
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
