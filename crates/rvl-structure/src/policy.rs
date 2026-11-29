//! RC-049 policy-as-code and RC-045 approved registry enforcement: whether a
//! repository that deploys Kubernetes workloads defines any admission policy,
//! and whether one of its policies is about the images it admits.
//!
//! RETRIEVAL ([`observe`]) is its own walk: the admission policy objects and
//! Rego files are counted in every path, vendored trees and tests included,
//! because a policy anywhere in the tree can be the one a cluster loads; the
//! workloads are counted only on a production path, and the name and
//! vocabulary scans read only the repository's own files. Each fact is a
//! count, a flag or a class, with at most [`MAX_PATHS`] paths as evidence.
//!
//! JUDGEMENT ([`policy_as_code`], [`approved_registries`]) violates only on
//! the measured classes: `no-policy` for RC-049, and `no-policy` or
//! `no-registry-policy` for RC-045. RC-045 judges only a repository with its
//! own cluster config ([`RepoShape::OwnCluster`]); one that ships only a
//! chart or workload manifests for other people's clusters is undecided
//! until [`JUDGE_WORKLOADS_ONLY`] is switched on. A repository whose
//! policies are all in audit mode is not told apart here: it abstains.
//!
//! Privacy: the facts are counts, flags and repo-relative paths, never the
//! text of a file.

use crate::inventory::{read_capped, rel};
use crate::{RepoStructure, StructureFinding};
use regex::Regex;
use rvl_config::non_production;
use rvl_core::Verdict;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::LazyLock;

/// The evidence paths kept per list.
pub const MAX_PATHS: usize = 5;

/// Whether RC-045 judges a repository that ships workloads with no
/// environment or cluster directory of its own ([`RepoShape::WorkloadsOnly`]).
/// Off: whether the rule applies to such a repository is not settled, so it
/// is undecided there.
const JUDGE_WORKLOADS_ONLY: bool = false;

/// Directories this walk does not descend into: the git store, installed
/// packages and caches, none of them tracked in an ordinary repository.
const UNTRACKED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".next",
    ".cache",
];

/// Path segments of a vendored copy of another project: its workloads are
/// not delivered by this repository, and its words name nothing of ours.
const VENDORED_SEGMENTS: &[&str] = &[
    "vendor",
    "third_party",
    "node_modules",
    "upstream",
    ".terraform",
];

/// Path segments of build output, left out of the name and vocabulary scans.
const BUILD_SEGMENTS: &[&str] = &["dist", "build", "out", "target"];

/// Directory tokens, on top of [`non_production::path_token`], under which a
/// workload is not one the repository delivers: integration and benchmark
/// rigs, chaos experiments, retired trees, and library or asset code that
/// another project embeds.
const NOT_DELIVERY_TOKENS: &[&str] = &[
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

/// The workload kinds a delivery manifest declares, as `kind: <Kind>` at
/// column 0 of a YAML file or a Helm template.
const WORKLOAD_KINDS: &[&str] = &[
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "CronJob",
    "Rollout",
];

/// Directory names of an environment or a cluster: a workload under one is
/// the repository's own cluster config, not a chart for someone else's.
const CLUSTER_DIRS: &[&str] = &[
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

/// Admission policy kinds under any apiVersion: Kyverno, Gatekeeper,
/// Sigstore's policy controller, Kubewarden and the built-in admission
/// policies. Kyverno's namespaced `Policy` needs a `kyverno.io/` apiVersion,
/// and every kind under `constraints.gatekeeper.sh/` is a constraint
/// ([`is_admission_policy`]).
const ADMISSION_POLICY_KINDS: &[&str] = &[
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

/// Lowercased text of an admission policy object that says it reads the
/// image a pod runs or the registry it comes from.
const IMAGE_TOKENS: &[&str] = &["image", "registr", "allowedrepos", "repos:"];

/// Exact names of admission policy engines and their installs, matched
/// case-insensitively in the repository's own files. Bare `gatekeeper`,
/// `ratify`, `conftest` (pytest's `conftest.py`) and `policy controller` are
/// ordinary words and are not listed; neither are CI linters, which admit
/// nothing to a cluster.
static POLICY_ENGINE_NAMES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)kyverno|gatekeeper.sh|gatekeeper-system|open-policy-agent|openpolicyagent|opa-gatekeeper|k8srequired|constrainttemplate|conftest (test|verify|pull|push)|/conftest[@:"' ]|setup-conftest|binary[-_ ]?authorization|sigstore/policy-controller|policy.sigstore.dev|policy_controller|policycontroller|kubewarden|jspolicy|ratify-project|deislabs/ratify|connaisseur|portieris|polaris[- ]webhook|fairwinds"#,
    )
    .expect("policy engine pattern compiles")
});

/// Wording of an image registry allow-list or image admission policy,
/// matched case-insensitively in the repository's own files.
static REGISTRY_ALLOWLIST_WORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)allowed[-_ ]?repos|restrict[-_ ]?image|image[-_ ]?registr|trusted[-_ ]?registr|registr(y|ies)[-_ ]?(allow|white)|allowed[-_ ]?registr|approved[-_ ]?registr|binary[-_ ]?authorization|ImagePolicyWebhook|ClusterImagePolicy|ImageValidatingPolicy|verifyImages|imageReferences|allowed[-_ ]?images|image[-_ ]?allow|image[-_ ]?policy|registry[-_ ]?polic|k8sallowedrepos|disallowed[-_ ]?(repos|registr|tags)",
    )
    .expect("registry allow-list pattern compiles")
});

/// What the policy facts say about a repository, for one rule. Each rule's
/// class fact takes a subset of these values.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyClass {
    /// Workloads, and no admission policy object, Rego file or engine name.
    NoPolicy,
    /// Admission policy objects present (RC-049).
    PolicyObjects,
    /// Rego files present.
    RegoFiles,
    /// No policy object or Rego file, but a policy engine is named (RC-049).
    EngineNamed,
    /// An admission policy object reads the image field (RC-045).
    PolicyReadsImage,
    /// Policies or an engine, none about images, and registry allow-list
    /// wording in the repository's files (RC-045).
    RegistryVocabulary,
    /// Policies or an engine, none about images, and no registry allow-list
    /// wording (RC-045).
    NoRegistryPolicy,
    /// No workload manifest on a production path.
    NoDeliveryWorkloads,
    /// The repository's name marks it sample or teaching material.
    SampleRepository,
    /// A directory could not be read: an absence is not evidence.
    #[default]
    WalkIncomplete,
}

/// Where a repository's workloads sit.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RepoShape {
    /// A workload manifest sits under an environment or cluster directory.
    OwnCluster,
    /// Workload manifests, none under such a directory: a chart or manifests
    /// for other people's clusters.
    WorkloadsOnly,
    /// No workload manifest on a production path.
    #[default]
    None,
}

/// The repository's admission policy facts. The spec-facing keys are the
/// dotted names; the path lists are evidence.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyFacts {
    /// Files on a production path holding a Deployment, StatefulSet,
    /// DaemonSet, CronJob or Rollout.
    #[serde(rename = "k8s.delivery-workloads", default)]
    pub delivery_workloads: u32,
    /// Admission policy objects in any path.
    #[serde(rename = "k8s.admission-policy-objects", default)]
    pub admission_policy_objects: u32,
    /// An admission policy object names an image or a registry, or sits in a
    /// Helm template whose values are out of sight.
    #[serde(rename = "k8s.admission-policy-reads-image", default)]
    pub admission_policy_reads_image: bool,
    /// `*.rego` files in any path.
    #[serde(rename = "repo.rego-files", default)]
    pub rego_files: u32,
    /// A file of the repository's own names an admission policy engine.
    #[serde(rename = "repo.policy-engine-named", default)]
    pub policy_engine_named: bool,
    /// A file of the repository's own holds registry allow-list wording.
    #[serde(rename = "repo.registry-allowlist-vocabulary", default)]
    pub registry_allowlist_vocabulary: bool,
    #[serde(rename = "k8s.repo-shape", default)]
    pub repo_shape: RepoShape,
    /// RC-049's class.
    #[serde(rename = "k8s.admission-policy-class", default)]
    pub admission_policy_class: PolicyClass,
    /// RC-045's class.
    #[serde(rename = "k8s.registry-policy-class", default)]
    pub registry_policy_class: PolicyClass,
    /// The sample-repository token of the scanned root's name, if any.
    #[serde(default)]
    pub sample_token: Option<String>,
    #[serde(default)]
    pub workload_files: Vec<String>,
    /// Workload files under an environment or cluster directory.
    #[serde(default)]
    pub cluster_dir_files: Vec<String>,
    /// Files holding an admission policy object or Rego.
    #[serde(default)]
    pub policy_files: Vec<String>,
    #[serde(default)]
    pub engine_files: Vec<String>,
    #[serde(default)]
    pub vocabulary_files: Vec<String>,
}

fn keep(list: &mut Vec<String>, rp: &str) {
    if list.len() < MAX_PATHS && list.last().map(String::as_str) != Some(rp) {
        list.push(rp.to_string());
    }
}

/// Whether a directory segment of `rp` is one of `names`, lowercased.
fn under(rp: &str, names: &[&str]) -> bool {
    let mut dirs: Vec<&str> = rp.split('/').collect();
    dirs.pop();
    dirs.iter()
        .any(|d| names.contains(&d.to_ascii_lowercase().as_str()))
}

/// Whether a whole alphanumeric token of `rp`'s directory is one of `names`.
fn dir_token(rp: &str, names: &[&str]) -> bool {
    let dir = rp.rsplit_once('/').map_or("", |(d, _)| d);
    dir.split(|c: char| !c.is_alphanumeric())
        .any(|t| names.contains(&t.to_ascii_lowercase().as_str()))
}

fn is_lock_file(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [".lock", ".lockb", "-lock.json", "-lock.yaml", "-lock.yml"]
        .iter()
        .any(|s| n.ends_with(s))
        || matches!(n.as_str(), "go.sum" | "npm-shrinkwrap.json")
}

/// The value of a top-level `key:` line, unquoted, without a comment.
fn top_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let v = line.strip_prefix(key)?.strip_prefix(':')?;
    let v = v.split('#').next().unwrap_or("").trim();
    Some(v.trim_matches(|c| c == '"' || c == '\''))
}

/// The YAML documents of `text`, split on `---` lines.
fn documents(text: &str) -> Vec<&str> {
    let mut docs = Vec::new();
    let (mut start, mut pos) = (0, 0);
    for line in text.split_inclusive('\n') {
        if line.starts_with("---") {
            docs.push(&text[start..pos]);
            start = pos + line.len();
        }
        pos += line.len();
    }
    docs.push(&text[start..]);
    docs
}

fn is_admission_policy(kind: &str, api_version: &str) -> bool {
    ADMISSION_POLICY_KINDS.contains(&kind)
        || (kind == "Policy" && api_version.starts_with("kyverno.io/"))
        || api_version.starts_with("constraints.gatekeeper.sh/")
}

#[derive(Default)]
struct Acc {
    facts: PolicyFacts,
    walk_complete: bool,
}

impl Acc {
    fn file(&mut self, path: &Path, rp: &str, name: &str) {
        let ext = Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let f = &mut self.facts;
        if ext == "rego" {
            f.rego_files += 1;
            keep(&mut f.policy_files, rp);
            return;
        }
        let vendored = under(rp, VENDORED_SEGMENTS);
        let ours = !vendored && !under(rp, BUILD_SEGMENTS) && !is_lock_file(name);
        let manifest = matches!(ext.as_str(), "yaml" | "yml" | "tpl");
        let scan_words =
            ours && (f.engine_files.len() < MAX_PATHS || f.vocabulary_files.len() < MAX_PATHS);
        if !manifest && !scan_words {
            return;
        }
        let text = read_capped(path);
        if text.contains('\0') {
            return;
        }
        if manifest {
            self.policy_objects(rp, &ext, &text);
            if !vendored {
                self.workload(rp, &text);
            }
        }
        let f = &mut self.facts;
        if scan_words {
            if f.engine_files.len() < MAX_PATHS && POLICY_ENGINE_NAMES.is_match(&text) {
                f.policy_engine_named = true;
                keep(&mut f.engine_files, rp);
            }
            if f.vocabulary_files.len() < MAX_PATHS && REGISTRY_ALLOWLIST_WORDS.is_match(&text) {
                f.registry_allowlist_vocabulary = true;
                keep(&mut f.vocabulary_files, rp);
            }
        }
    }

    /// Count the admission policy objects of a manifest in any path.
    fn policy_objects(&mut self, rp: &str, ext: &str, text: &str) {
        let template = ext == "tpl" || under(rp, &["templates"]) || text.contains("{{");
        for doc in documents(text) {
            let (mut kind, mut api_version) = (None, "");
            for line in doc.lines() {
                if let Some(v) = top_value(line, "kind") {
                    kind = Some(v);
                } else if let Some(v) = top_value(line, "apiVersion") {
                    api_version = v;
                }
            }
            if !kind.is_some_and(|k| is_admission_policy(k, api_version)) {
                continue;
            }
            let f = &mut self.facts;
            f.admission_policy_objects += 1;
            keep(&mut f.policy_files, rp);
            let lower = doc.to_ascii_lowercase();
            if template || IMAGE_TOKENS.iter().any(|t| lower.contains(t)) {
                f.admission_policy_reads_image = true;
            }
        }
    }

    /// Record a workload manifest outside a vendored tree: on a production
    /// path it is delivered, and under an environment or cluster directory
    /// it is the repository's own cluster config. An environment named on
    /// both lists (`staging`) is cluster config without being production.
    fn workload(&mut self, rp: &str, text: &str) {
        let workload = text
            .lines()
            .any(|line| top_value(line, "kind").is_some_and(|k| WORKLOAD_KINDS.contains(&k)));
        if !workload || dir_token(rp, NOT_DELIVERY_TOKENS) {
            return;
        }
        let token = non_production::path_token(rp);
        let f = &mut self.facts;
        if token.is_none() {
            f.delivery_workloads += 1;
            keep(&mut f.workload_files, rp);
        }
        if under(rp, CLUSTER_DIRS) && token.is_none_or(|t| CLUSTER_DIRS.contains(&t)) {
            keep(&mut f.cluster_dir_files, rp);
        }
    }

    fn finish(self, sample_token: Option<&str>) -> PolicyFacts {
        let mut f = self.facts;
        f.sample_token = sample_token.map(str::to_string);
        f.repo_shape = match (f.delivery_workloads, f.cluster_dir_files.is_empty()) {
            (0, _) => RepoShape::None,
            (_, false) => RepoShape::OwnCluster,
            (_, true) => RepoShape::WorkloadsOnly,
        };
        f.admission_policy_class = if !self.walk_complete {
            PolicyClass::WalkIncomplete
        } else if f.sample_token.is_some() {
            PolicyClass::SampleRepository
        } else if f.delivery_workloads == 0 {
            PolicyClass::NoDeliveryWorkloads
        } else if f.admission_policy_objects > 0 {
            PolicyClass::PolicyObjects
        } else if f.rego_files > 0 {
            PolicyClass::RegoFiles
        } else if f.policy_engine_named {
            PolicyClass::EngineNamed
        } else {
            PolicyClass::NoPolicy
        };
        f.registry_policy_class = match f.admission_policy_class {
            c @ (PolicyClass::WalkIncomplete
            | PolicyClass::SampleRepository
            | PolicyClass::NoDeliveryWorkloads) => c,
            _ if f.rego_files > 0 => PolicyClass::RegoFiles,
            _ if f.admission_policy_reads_image => PolicyClass::PolicyReadsImage,
            PolicyClass::NoPolicy => PolicyClass::NoPolicy,
            _ if f.registry_allowlist_vocabulary => PolicyClass::RegistryVocabulary,
            _ => PolicyClass::NoRegistryPolicy,
        };
        f
    }
}

/// Read the admission policy facts of the repository at `root`.
pub(crate) fn observe(root: &Path) -> PolicyFacts {
    let mut acc = Acc {
        walk_complete: true,
        ..Default::default()
    };
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            acc.walk_complete = false;
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                acc.walk_complete = false;
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if ft.is_dir() {
                if !UNTRACKED_DIRS.contains(&name.as_str()) {
                    stack.push(entry.path());
                }
            } else if ft.is_file() {
                acc.file(&entry.path(), &rel(root, &entry.path()), &name);
            }
        }
    }
    acc.finish(non_production::root_token(root))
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
        fix: fix.to_string(),
        severity: "medium",
        weak: false,
    }
}

/// The verdict of a class both rules read the same way, if `class` is one.
fn held_back(p: &PolicyFacts, class: PolicyClass) -> Option<(Verdict, String, Vec<String>)> {
    Some(match class {
        PolicyClass::WalkIncomplete => (
            Verdict::Abstain,
            "walk truncated: absence of an admission policy is not evidence".into(),
            vec![],
        ),
        PolicyClass::SampleRepository => (
            Verdict::Abstain,
            format!(
                "sample or teaching repository ({}): its manifests are not deployed",
                p.sample_token.as_deref().unwrap_or("")
            ),
            vec![],
        ),
        PolicyClass::NoDeliveryWorkloads => (
            Verdict::NotApplicable,
            "no Deployment, StatefulSet, DaemonSet, CronJob or Rollout manifest on a production \
             path"
                .into(),
            vec![],
        ),
        PolicyClass::RegoFiles => (
            Verdict::Abstain,
            format!(
                "{} Rego file(s): a policy engine may load them",
                p.rego_files
            ),
            p.policy_files.clone(),
        ),
        _ => return None,
    })
}

fn no_policy_reason(p: &PolicyFacts) -> String {
    format!(
        "{} workload manifest(s) on a production path ({}) and no admission policy object, Rego \
         file or policy engine named anywhere in the repository",
        p.delivery_workloads,
        p.workload_files.join(", ")
    )
}

/// RC-049: a repository that delivers workloads defines an admission policy.
pub(crate) fn policy_as_code(facts: &RepoStructure) -> StructureFinding {
    let mk = finding(
        "RC-049",
        "policy-as-code",
        "define admission policies for the workloads this repository deploys (Kyverno, \
         Gatekeeper, a ValidatingAdmissionPolicy) and run them in enforce mode",
    );
    let Some(p) = &facts.admission_policy else {
        return mk(
            Verdict::Abstain,
            "admission policy facts not retrieved".into(),
            vec![],
        );
    };
    if let Some((verdict, reason, evidence)) = held_back(p, p.admission_policy_class) {
        return mk(verdict, reason, evidence);
    }
    match p.admission_policy_class {
        PolicyClass::NoPolicy => mk(
            Verdict::Violates,
            no_policy_reason(p),
            p.workload_files.clone(),
        ),
        PolicyClass::EngineNamed => mk(
            Verdict::Abstain,
            format!(
                "a policy engine is named ({}): its policies may live outside the repository",
                p.engine_files.join(", ")
            ),
            p.engine_files.clone(),
        ),
        _ => mk(
            Verdict::Abstain,
            format!(
                "{} admission policy object(s) ({}): whether they enforce is not judged",
                p.admission_policy_objects,
                p.policy_files.join(", ")
            ),
            p.policy_files.clone(),
        ),
    }
}

/// RC-045: a repository with its own cluster config admits images only from
/// approved registries.
pub(crate) fn approved_registries(facts: &RepoStructure) -> StructureFinding {
    let mk = finding(
        "RC-045",
        "approved registry enforcement",
        "add an admission policy that admits images only from approved registries (a Kyverno \
         validate rule on the image, a Gatekeeper K8sAllowedRepos constraint, a \
         ValidatingAdmissionPolicy on the image field)",
    );
    let Some(p) = &facts.admission_policy else {
        return mk(
            Verdict::Abstain,
            "admission policy facts not retrieved".into(),
            vec![],
        );
    };
    if let Some((verdict, reason, evidence)) = held_back(p, p.registry_policy_class) {
        return mk(verdict, reason, evidence);
    }
    let reason = match p.registry_policy_class {
        PolicyClass::NoPolicy => no_policy_reason(p),
        PolicyClass::NoRegistryPolicy => format!(
            "{} workload manifest(s) on a production path ({}); the admission policies or \
             policy engine ({}) never read an image field, and no file holds registry \
             allow-list wording",
            p.delivery_workloads,
            p.workload_files.join(", "),
            p.policy_files
                .iter()
                .chain(&p.engine_files)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ),
        PolicyClass::PolicyReadsImage => {
            return mk(
                Verdict::Abstain,
                format!(
                    "an admission policy reads the image field or is templated ({}): whether it \
                     restricts registries is not judged",
                    p.policy_files.join(", ")
                ),
                p.policy_files.clone(),
            )
        }
        _ => {
            return mk(
                Verdict::Abstain,
                format!(
                    "registry allow-list wording in {}: a registry policy may be enforced \
                     outside the repository",
                    p.vocabulary_files.join(", ")
                ),
                p.vocabulary_files.clone(),
            )
        }
    };
    if p.repo_shape != RepoShape::OwnCluster && !JUDGE_WORKLOADS_ONLY {
        return mk(
            Verdict::Abstain,
            format!(
                "undecided: no workload manifest under an environment or cluster directory ({}), \
                 so the repository may ship workloads for other people's clusters; judged only \
                 for a repository with its own cluster config, where it would violate: {reason}",
                CLUSTER_DIRS.join(", ")
            ),
            p.workload_files.clone(),
        );
    }
    let shape = match p.repo_shape {
        RepoShape::OwnCluster => "own-cluster",
        _ => "workloads-only",
    };
    mk(
        Verdict::Violates,
        format!("{reason} [shape: {shape}]"),
        p.workload_files.clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    const DEPLOYMENT: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n\
                              spec:\n  template:\n    spec:\n      containers:\n      - name: api\n\
                              \x20       image: ghcr.io/acme/api:1.0\n";

    /// A Kyverno policy that reads nothing about images.
    const LABEL_POLICY: &str = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  \
                                name: require-team-label\nspec:\n  rules:\n  - name: team\n    \
                                validate:\n      pattern:\n        metadata:\n          labels:\n  \
                                \x20         team: \"?*\"\n";

    /// A Gatekeeper constraint that restricts registries.
    const REPOS_CONSTRAINT: &str = "apiVersion: constraints.gatekeeper.sh/v1beta1\nkind: \
                                    K8sAllowedRepos\nmetadata:\n  name: allowed\nspec:\n  \
                                    parameters:\n    repos:\n    - ghcr.io/acme/\n";

    fn facts(root: &Path) -> RepoStructure {
        RepoStructure {
            admission_policy: Some(observe(root)),
            ..Default::default()
        }
    }

    fn dir(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join(name);
        std::fs::create_dir(&root).unwrap();
        (tmp, root)
    }

    #[test]
    fn rc049_workloads_with_no_policy_violate() {
        let (_t, root) = dir("shop");
        write(&root, "deploy/api.yaml", DEPLOYMENT);
        let f = facts(&root);
        let p = f.admission_policy.as_ref().unwrap();
        assert_eq!(p.delivery_workloads, 1);
        assert_eq!(p.admission_policy_class, PolicyClass::NoPolicy);
        let v = policy_as_code(&f);
        assert_eq!(v.verdict, Verdict::Violates, "{}", v.reason);
        assert_eq!(v.evidence, vec!["deploy/api.yaml"]);
    }

    #[test]
    fn rc049_a_policy_object_anywhere_holds_the_violation_back() {
        let (_t, root) = dir("shop");
        write(&root, "deploy/api.yaml", DEPLOYMENT);
        write(&root, "vendor/policies/team.yaml", LABEL_POLICY);
        let f = facts(&root);
        let p = f.admission_policy.as_ref().unwrap();
        assert_eq!(p.admission_policy_objects, 1);
        assert_eq!(p.admission_policy_class, PolicyClass::PolicyObjects);
        assert_eq!(policy_as_code(&f).verdict, Verdict::Abstain);
    }

    #[test]
    fn rc049_rego_or_an_engine_name_holds_the_violation_back() {
        let (_t, root) = dir("shop");
        write(&root, "deploy/api.yaml", DEPLOYMENT);
        write(&root, "policy/deny.rego", "package main\n");
        let p = observe(&root);
        assert_eq!(p.admission_policy_class, PolicyClass::RegoFiles);

        let (_t, root) = dir("shop");
        write(&root, "deploy/api.yaml", DEPLOYMENT);
        write(&root, "README.md", "Install Kyverno before the chart.\n");
        let p = observe(&root);
        assert_eq!(p.admission_policy_class, PolicyClass::EngineNamed);
        assert_eq!(p.engine_files, vec!["README.md"]);
    }

    #[test]
    fn rc049_ordinary_words_and_ci_linters_name_no_engine() {
        let (_t, root) = dir("shop");
        write(&root, "deploy/api.yaml", DEPLOYMENT);
        write(&root, "tests/conftest.py", "import pytest\n");
        write(
            &root,
            "docs/notes.md",
            "The gatekeeper role reviews it; ratify the change.\n",
        );
        write(&root, "ci.sh", "kube-linter lint deploy/\ncheckov -d .\n");
        let p = observe(&root);
        assert!(!p.policy_engine_named);
        assert_eq!(p.admission_policy_class, PolicyClass::NoPolicy);
    }

    #[test]
    fn rc049_workloads_off_a_production_path_are_not_delivered() {
        let (_t, root) = dir("shop");
        for rp in [
            "examples/api.yaml",
            "test/e2e/api.yaml",
            "vendor/x/api.yaml",
            "internal/chart/api.yaml",
            "chaos/api.yaml",
        ] {
            write(&root, rp, DEPLOYMENT);
        }
        let f = facts(&root);
        let p = f.admission_policy.as_ref().unwrap();
        assert_eq!(p.delivery_workloads, 0);
        assert_eq!(p.admission_policy_class, PolicyClass::NoDeliveryWorkloads);
        assert_eq!(policy_as_code(&f).verdict, Verdict::NotApplicable);
    }

    #[test]
    fn both_rules_abstain_in_a_sample_repository() {
        let (_t, root) = dir("k8s-examples");
        write(&root, "prod/api.yaml", DEPLOYMENT);
        let f = facts(&root);
        assert_eq!(policy_as_code(&f).verdict, Verdict::Abstain);
        assert_eq!(approved_registries(&f).verdict, Verdict::Abstain);
    }

    #[test]
    fn a_helm_template_workload_is_delivered() {
        let (_t, root) = dir("shop");
        write(
            &root,
            "charts/api/templates/deployment.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n",
        );
        assert_eq!(observe(&root).delivery_workloads, 1);
    }

    #[test]
    fn rc045_own_cluster_with_no_policy_violates() {
        let (_t, root) = dir("platform");
        write(&root, "clusters/prod/api.yaml", DEPLOYMENT);
        let f = facts(&root);
        let p = f.admission_policy.as_ref().unwrap();
        assert_eq!(p.repo_shape, RepoShape::OwnCluster);
        assert_eq!(p.registry_policy_class, PolicyClass::NoPolicy);
        let v = approved_registries(&f);
        assert_eq!(v.verdict, Verdict::Violates, "{}", v.reason);
        assert!(v.reason.contains("own-cluster"), "{}", v.reason);
    }

    #[test]
    fn rc045_own_cluster_with_policies_none_about_images_violates() {
        let (_t, root) = dir("platform");
        write(&root, "clusters/prod/api.yaml", DEPLOYMENT);
        write(&root, "clusters/prod/policy.yaml", LABEL_POLICY);
        let f = facts(&root);
        let p = f.admission_policy.as_ref().unwrap();
        assert_eq!(p.registry_policy_class, PolicyClass::NoRegistryPolicy);
        assert_eq!(approved_registries(&f).verdict, Verdict::Violates);
        assert_eq!(policy_as_code(&f).verdict, Verdict::Abstain);
    }

    #[test]
    fn rc045_a_policy_that_reads_images_or_allow_list_wording_holds_back() {
        let (_t, root) = dir("platform");
        write(&root, "clusters/prod/api.yaml", DEPLOYMENT);
        write(&root, "clusters/prod/repos.yaml", REPOS_CONSTRAINT);
        let f = facts(&root);
        let p = f.admission_policy.as_ref().unwrap();
        assert!(p.admission_policy_reads_image);
        assert_eq!(p.registry_policy_class, PolicyClass::PolicyReadsImage);
        assert_eq!(approved_registries(&f).verdict, Verdict::Abstain);

        let (_t, root) = dir("platform");
        write(&root, "clusters/prod/api.yaml", DEPLOYMENT);
        write(&root, "clusters/prod/policy.yaml", LABEL_POLICY);
        write(
            &root,
            "docs/security.md",
            "Only trusted registries are admitted.\n",
        );
        let p = observe(&root);
        assert_eq!(p.registry_policy_class, PolicyClass::RegistryVocabulary);
    }

    #[test]
    fn rc045_a_repository_with_no_cluster_directory_is_undecided() {
        let (_t, root) = dir("widget");
        write(&root, "charts/widget/templates/deployment.yaml", DEPLOYMENT);
        let f = facts(&root);
        let p = f.admission_policy.as_ref().unwrap();
        assert_eq!(p.repo_shape, RepoShape::WorkloadsOnly);
        assert_eq!(p.registry_policy_class, PolicyClass::NoPolicy);
        let v = approved_registries(&f);
        assert_eq!(v.verdict, Verdict::Abstain);
        assert!(v.reason.starts_with("undecided"), "{}", v.reason);
        assert_eq!(policy_as_code(&f).verdict, Verdict::Violates);
    }

    #[test]
    fn a_staging_overlay_is_cluster_config_but_not_delivered() {
        let (_t, root) = dir("platform");
        write(&root, "deploy/api.yaml", DEPLOYMENT);
        write(&root, "overlays/staging/api.yaml", DEPLOYMENT);
        let p = observe(&root);
        assert_eq!(p.delivery_workloads, 1);
        assert_eq!(p.repo_shape, RepoShape::OwnCluster);
    }

    #[test]
    fn the_facts_serialize_under_their_spec_names_and_old_records_parse() {
        let (_t, root) = dir("platform");
        write(&root, "clusters/prod/api.yaml", DEPLOYMENT);
        let v = serde_json::to_value(observe(&root)).unwrap();
        assert_eq!(v["k8s.delivery-workloads"], 1);
        assert_eq!(v["k8s.admission-policy-objects"], 0);
        assert_eq!(v["k8s.admission-policy-reads-image"], false);
        assert_eq!(v["repo.rego-files"], 0);
        assert_eq!(v["repo.policy-engine-named"], false);
        assert_eq!(v["repo.registry-allowlist-vocabulary"], false);
        assert_eq!(v["k8s.repo-shape"], "own-cluster");
        assert_eq!(v["k8s.admission-policy-class"], "no-policy");
        assert_eq!(v["k8s.registry-policy-class"], "no-policy");

        let old = RepoStructure::default();
        assert_eq!(policy_as_code(&old).verdict, Verdict::Abstain);
        assert_eq!(approved_registries(&old).verdict, Verdict::Abstain);
    }
}
