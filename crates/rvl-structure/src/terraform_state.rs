//! RC-016 Terraform state facts and verdict: whether the repository's
//! Terraform root modules keep their state anywhere but a local file.
//!
//! RETRIEVAL ([`terraform_state`]) reads, in its own walk of the tree:
//!
//! - `tf_files`: how many `*.tf` files there are.
//! - `sample_repository`: the token of the scanned root's own name that
//!   marks the repository as sample or reusable material.
//! - `orchestration`: a file of a tool that runs Terraform and configures
//!   its state itself (Terragrunt, Atlantis, Pulumi).
//! - `committed_state`: state files with resources in them, in a
//!   production path, that git tracks in the scanned repository.
//! - `tracked_unread`: there were state files, but the tracked files could
//!   not be read (no git repository, or git failed): none counts as
//!   committed.
//! - `roots`: the production root modules, each with its backend. A root is
//!   a directory of `*.tf` files no other directory calls as a module, in a
//!   production path, that configures a provider and declares resources, and
//!   whose providers are not all local-only.
//! - `other_backends`: directories outside `roots` with a backend or cloud
//!   block.
//! - `external_backend`: a script, CI or config file that hands Terraform
//!   its backend from outside the `*.tf` files.
//!
//! JUDGEMENT ([`evaluate`]) violates on a committed state file, or when every
//! production root keeps local state and nothing in the repository names a
//! backend. It never satisfies: it abstains with no Terraform files, when every
//! production root names a remote backend, and on sample repositories,
//! orchestrated state, mixed setups and many-root repositories.
//!
//! Privacy: the facts are paths, tokens and backend types, never file text.

use crate::error_reporting::MAX_PATHS;
use crate::inventory::{read_capped, rel, SKIP_DIRS};
use crate::{RepoStructure, StructureFinding};
use rvl_config::non_production;
use rvl_core::Verdict;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::Path;

/// What the tree shows about where Terraform keeps its state (RC-016).
/// Path lists are repo-relative and sorted; `committed_state`,
/// `other_backends` hold at most [`MAX_PATHS`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerraformStateFacts {
    /// `*.tf` files in the tree.
    #[serde(default)]
    pub tf_files: u32,
    /// The token of the root directory's name that marks the repository as
    /// sample or reusable material, if any.
    #[serde(default)]
    pub sample_repository: Option<String>,
    /// A Terragrunt, Atlantis or Pulumi project file, if any.
    #[serde(default)]
    pub orchestration: Option<String>,
    /// State files with resources, in a production path, tracked by git.
    #[serde(default)]
    pub committed_state: Vec<String>,
    /// The tree held state files but the tracked files could not be read,
    /// so none counts as committed.
    #[serde(default)]
    pub tracked_unread: bool,
    /// Every production root module, by directory.
    #[serde(default)]
    pub roots: Vec<TerraformRoot>,
    /// Directories that are not production roots and hold a backend or
    /// cloud block.
    #[serde(default)]
    pub other_backends: Vec<String>,
    /// A non-Terraform file that supplies a backend from outside the `*.tf`
    /// files. Read only when there is a production root.
    #[serde(default)]
    pub external_backend: Option<String>,
}

/// One production root module.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerraformRoot {
    /// Repo-relative directory; empty for the repository root.
    pub dir: String,
    /// The type of its `backend "<type>"` block, `cloud` for a `cloud`
    /// block, or none.
    #[serde(default)]
    pub backend: Option<String>,
}

/// Repository-name tokens that mark the repository as sample, teaching or
/// reusable material (module and provider libraries, templates, personal
/// config), on top of the shared sample-repository tokens
/// ([`non_production::root_token`]).
const SAMPLE_REPOSITORY_TOKENS: &[&str] = &[
    "module",
    "modules",
    "terraform",
    "provider",
    "template",
    "templates",
    "boilerplate",
    "starter",
    "skeleton",
    "patterns",
    "reference",
    "blueprint",
    "blueprints",
    "kickstart",
    "kickstarter",
    "poc",
    "guides",
    "guide",
    "study",
    "specs",
    "dotfiles",
    "nixfiles",
    "scripts",
];

/// File names of tools that run Terraform and configure its state
/// themselves: Terragrunt, Atlantis and Pulumi.
const ORCHESTRATION_FILES: &[&str] =
    &["terragrunt.hcl", "root.hcl", "atlantis.yaml", "Pulumi.yaml"];

/// Path tokens of reusable and scaffolding trees, whose Terraform is not
/// applied as it stands, on top of the shared non-production path tokens
/// ([`non_production::path_token`]).
const NON_PRODUCTION_PATH_TOKENS: &[&str] = &[
    "template",
    "templates",
    "skeleton",
    "boilerplate",
    "modules",
    "module",
];

/// Path tokens of load-test, benchmark, hackathon, pattern and contributed
/// trees, whose stacks are short-lived or illustrative.
const SHORT_LIVED_PATH_TOKENS: &[&str] = &[
    "loadtest",
    "benchmark",
    "bench",
    "hacks",
    "hackathon",
    "patterns",
    "contrib",
];

/// Providers that create a cluster on the local machine.
const LOCAL_CLUSTER_PROVIDERS: &[&str] = &["kind", "k3d", "docker"];

/// Providers whose resources live only on the local machine or in the state
/// itself.
const LOCAL_PROVIDERS: &[&str] = &[
    "local", "null", "random", "tls", "time", "external", "archive", "template", "http",
];

/// Providers that talk to a cluster some other provider or tool set up. A
/// root with only these may target a real cluster, so they make a root
/// local-only only beside a local provider.
const IN_CLUSTER_PROVIDERS: &[&str] = &["kubernetes", "helm", "kubectl", "flux"];

/// A root needs at least this many `resource` and `module` blocks to be
/// judged as infrastructure rather than a stub.
const MIN_ROOT_BLOCKS: u32 = 3;

/// A repository with more production roots than this is a large estate whose
/// state wiring a file-level read does not see whole: the rule abstains.
const MAX_ROOTS: usize = 20;

/// Directories Terraform and Terragrunt write their caches to, never
/// committed: `.terraform/terraform.tfstate` there records the backend, not
/// managed state.
const CACHE_DIRS: &[&str] = &[".terraform", ".terragrunt-cache"];

/// Extensions, lowercased, of the script, CI, config and document files a
/// backend may be supplied from. Makefiles are read by name.
const EXTERNAL_EXTS: &[&str] = &["sh", "yml", "yaml", "md", "hcl", "json", "toml", "py"];

/// Makefile names read for a backend supplied from outside.
const MAKEFILES: &[&str] = &["Makefile", "makefile", "GNUmakefile"];

/// What a script, CI or config file says, lowercased, when it hands
/// Terraform its backend or runs it under a service that keeps its state:
/// `-backend-config` and backend files, backend and workspace environment
/// variables, remote state reads, and the Terraform automation services.
const EXTERNAL_BACKEND_MARKERS: &[&str] = &[
    "-backend-config",
    "backend-config",
    "tf_backend",
    "remote_state {",
    "tf_cloud_organization",
    "tf_workspace",
    "terraform_remote_state",
    "-backend=",
    "backend.tf",
    "backend.hcl",
    "generate \"backend\"",
    "atlantis",
    "spacelift",
    "terraform cloud",
    "env0",
    "scalr",
    "pulumi",
];

/// Characters of each external file read for [`EXTERNAL_BACKEND_MARKERS`].
const MAX_EXTERNAL_CHARS: usize = 200_000;

/// Read the Terraform state facts of the repository at `root`, in a walk that
/// skips vendored, build and Terraform cache directories.
pub fn terraform_state(root: &Path) -> TerraformStateFacts {
    let mut tf: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut states = Vec::new();
    let mut external = Vec::new();
    let mut orchestration = BTreeSet::new();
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
                if !SKIP_DIRS.contains(&name.as_str()) && !CACHE_DIRS.contains(&name.as_str()) {
                    stack.push(entry.path());
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let path = entry.path();
            let rp = rel(root, &path);
            let ext = Path::new(&name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ORCHESTRATION_FILES.contains(&name.as_str()) {
                orchestration.insert(rp.clone());
            }
            if ext == "tf" {
                tf.entry(parent(&rp).to_string())
                    .or_default()
                    .push(read_capped(&path));
            } else if name.ends_with(".tfstate") || name.ends_with(".tfstate.backup") {
                states.push((rp, path));
            } else if EXTERNAL_EXTS.contains(&ext.as_str()) || MAKEFILES.contains(&name.as_str()) {
                external.push((rp, path));
            }
        }
    }
    let tf_files = tf.values().map(|files| files.len() as u32).sum();
    if tf_files == 0 {
        return TerraformStateFacts::default();
    }

    let mut committed: Vec<String> = states
        .into_iter()
        .filter(|(rp, path)| {
            !non_production_path(parent(rp)) && {
                let text = read_capped(path);
                text.contains("\"resources\": [") && text.contains("\"type\"")
            }
        })
        .map(|(rp, _)| rp)
        .collect();
    // A state file in the tree is committed only when git tracks it.
    let mut tracked_unread = false;
    if !committed.is_empty() {
        match tracked_state_files(root) {
            Some(tracked) => committed.retain(|rp| tracked.contains(rp)),
            None => {
                tracked_unread = true;
                committed.clear();
            }
        }
    }
    committed.sort();
    committed.truncate(MAX_PATHS);

    let modules: BTreeMap<&str, Module> = tf
        .iter()
        .map(|(dir, files)| (dir.as_str(), Module::read(dir, files)))
        .collect();
    let called: BTreeSet<&str> = modules
        .iter()
        .flat_map(|(dir, m)| m.calls.iter().filter(move |t| t.as_str() != *dir))
        .map(String::as_str)
        .collect();
    let mut roots = Vec::new();
    let mut other_backends = Vec::new();
    for (dir, m) in &modules {
        if !called.contains(dir) && production_root(dir, m) {
            roots.push(TerraformRoot {
                dir: dir.to_string(),
                backend: m.backend.clone(),
            });
        } else if m.backend.is_some() {
            other_backends.push(dir.to_string());
        }
    }
    other_backends.truncate(MAX_PATHS);

    external.sort();
    let external_backend = if roots.is_empty() {
        None
    } else {
        external
            .into_iter()
            .find(|(_, path)| names_a_backend(&read_chars(path)))
            .map(|(rp, _)| rp)
    };

    TerraformStateFacts {
        tf_files,
        sample_repository: sample_repository(root),
        orchestration: orchestration.into_iter().next(),
        committed_state: committed,
        tracked_unread,
        roots,
        other_backends,
        external_backend,
    }
}

/// The repo-relative paths of the state files git tracks under `root`, or
/// `None` when the tracked files cannot be read: no git repository, or git
/// fails.
fn tracked_state_files(root: &Path) -> Option<BTreeSet<String>> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        // The scanned repository's own config must not choose a program
        // for git to run while it reads the index.
        .args(["-c", "core.fsmonitor=false"])
        .args(["ls-files", "-z", "--", "*.tfstate", "*.tfstate.backup"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        out.stdout
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect(),
    )
}

/// What the `*.tf` files of one directory declare.
#[derive(Debug, Default)]
struct Module {
    /// Provider names of its `provider "<name>"` blocks, lowercased.
    providers: BTreeSet<String>,
    /// Its `resource` and `module` blocks.
    blocks: u32,
    /// Its backend type, `cloud` for a `cloud` block.
    backend: Option<String>,
    /// The directories its local `source = "./..."` or `"../..."` module
    /// calls resolve to.
    calls: BTreeSet<String>,
}

impl Module {
    fn read(dir: &str, files: &[String]) -> Self {
        let mut m = Module::default();
        for line in files.iter().flat_map(|text| text.lines()) {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            if let Some(name) = block_label(line, "provider") {
                m.providers.insert(name.to_lowercase());
            } else if block_label(line, "resource").is_some()
                || block_label(line, "module").is_some()
            {
                m.blocks += 1;
            } else if let Some(kind) = block_label(line, "backend") {
                m.backend.get_or_insert_with(|| kind.to_string());
            } else if line
                .strip_prefix("cloud")
                .is_some_and(|rest| rest.trim_start().starts_with('{'))
            {
                m.backend.get_or_insert_with(|| "cloud".to_string());
            } else if let Some(target) = local_source(line).and_then(|s| join(dir, s)) {
                m.calls.insert(target);
            }
        }
        m
    }

    /// A root whose every provider runs on the local machine or talks to a
    /// cluster, with at least one local provider: its state describes
    /// nothing outside the machine it runs on.
    fn local_only(&self) -> bool {
        let local = |p: &str| LOCAL_CLUSTER_PROVIDERS.contains(&p) || LOCAL_PROVIDERS.contains(&p);
        self.providers.iter().any(|p| local(p))
            && self
                .providers
                .iter()
                .all(|p| local(p) || IN_CLUSTER_PROVIDERS.contains(&p.as_str()))
    }
}

/// Whether the uncalled module in `dir` is a production root: a production
/// path, not a short-lived tree, a provider and enough blocks, and not
/// local-only.
fn production_root(dir: &str, m: &Module) -> bool {
    !non_production_path(dir)
        && !tokens(dir).any(|t| SHORT_LIVED_PATH_TOKENS.contains(&t.as_str()))
        && !m.providers.is_empty()
        && m.blocks >= MIN_ROOT_BLOCKS
        && !m.local_only()
}

/// Whether directory `dir` is in a non-production path: a shared
/// non-production token or a [`NON_PRODUCTION_PATH_TOKENS`] token.
fn non_production_path(dir: &str) -> bool {
    // The trailing slash makes every segment a directory, none a file stem.
    non_production::path_token(&format!("{dir}/")).is_some()
        || tokens(dir).any(|t| NON_PRODUCTION_PATH_TOKENS.contains(&t.as_str()))
}

/// The sample-repository token of the scanned root's name: the shared one,
/// then a [`SAMPLE_REPOSITORY_TOKENS`] token.
fn sample_repository(root: &Path) -> Option<String> {
    if let Some(token) = non_production::root_token(root) {
        return Some(token.to_string());
    }
    let name = match root.file_name() {
        Some(name) => name.to_os_string(),
        None => root.canonicalize().ok()?.file_name()?.to_os_string(),
    };
    let name = name.to_string_lossy();
    let token = tokens(&name).find(|t| SAMPLE_REPOSITORY_TOKENS.contains(&t.as_str()));
    token
}

/// The lowercased runs of letters and digits of `s`.
fn tokens(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_lowercase)
}

/// The directory of a repo-relative path, empty at the root.
fn parent(rp: &str) -> &str {
    rp.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// The quoted label of a `keyword "label"` block opening, if `line` is one.
fn block_label<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(keyword)?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start().strip_prefix('"')?;
    rest.split_once('"').map(|(label, _)| label)
}

/// The local path of a `source = "./..."` or `source = "../..."` line.
fn local_source(line: &str) -> Option<&str> {
    let rest = line
        .strip_prefix("source")?
        .trim_start()
        .strip_prefix('=')?;
    let value = rest.trim_start().strip_prefix('"')?.split_once('"')?.0;
    (value.starts_with("./") || value.starts_with("../")).then_some(value)
}

/// `rel` resolved against directory `dir`, both repo-relative; `None` when
/// it climbs out of the repository.
fn join(dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            seg => parts.push(seg),
        }
    }
    Some(parts.join("/"))
}

/// The first [`MAX_EXTERNAL_CHARS`] characters of the file at `path`.
fn read_chars(path: &Path) -> String {
    let Ok(f) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut buf = Vec::new();
    // A character is at most four bytes.
    let _ = f.take(4 * MAX_EXTERNAL_CHARS as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf)
        .chars()
        .take(MAX_EXTERNAL_CHARS)
        .collect()
}

/// Whether `text` names a backend supplied from outside the `*.tf` files.
fn names_a_backend(text: &str) -> bool {
    let lower = text.to_lowercase();
    EXTERNAL_BACKEND_MARKERS.iter().any(|m| lower.contains(m))
}

const CONTROL: &str = "RC-016";
const CONTROL_NAME: &str = "infrastructure as code";

/// RC-016 from the facts: violates on committed state, or on production
/// roots that all keep local state with no backend named anywhere in a
/// completely walked repository. Abstains otherwise, with no Terraform files
/// and when every production root names a remote backend included: a remote
/// backend alone does not show the control is met. Never satisfies.
pub(crate) fn evaluate(facts: &RepoStructure) -> StructureFinding {
    let t = &facts.terraform_state;
    let mk = |verdict, reason: String, evidence: Vec<String>| StructureFinding {
        control: CONTROL,
        control_name: CONTROL_NAME,
        verdict,
        reason: if t.tracked_unread {
            format!(
                "{reason}; tracked files could not be read, so no state file counts as committed"
            )
        } else {
            reason
        },
        evidence,
        detail: String::new(),
        fix: "keep Terraform state in a remote backend (a `backend` block for S3, GCS, azurerm \
              or similar, or a `cloud` block) and remove committed state files from the \
              repository"
            .into(),
        severity: "medium",
        weak: false,
    };
    if t.tf_files == 0 {
        return mk(Verdict::Abstain, "no Terraform files".into(), vec![]);
    }
    if let Some(token) = &t.sample_repository {
        return mk(
            Verdict::Abstain,
            format!("the repository's name marks it as sample or reusable material ({token})"),
            vec![],
        );
    }
    if let Some(file) = &t.orchestration {
        return mk(
            Verdict::Abstain,
            format!("Terraform runs under a tool that configures its state ({file})"),
            vec![file.clone()],
        );
    }
    if !t.committed_state.is_empty() {
        return mk(
            Verdict::Violates,
            format!(
                "{} Terraform state file(s) committed",
                t.committed_state.len()
            ),
            t.committed_state.clone(),
        )
        .with_detail(format!(
            "Terraform state file committed: {}",
            t.committed_state.join(", ")
        ));
    }
    let dirs = |roots: &[&TerraformRoot]| -> Vec<String> {
        roots
            .iter()
            .take(MAX_PATHS)
            .map(|r| display_dir(&r.dir))
            .collect()
    };
    let all: Vec<&TerraformRoot> = t.roots.iter().collect();
    if all.is_empty() {
        return mk(
            Verdict::Abstain,
            "no production Terraform root module (each is called as a module, in a test, \
             example or reusable path, too small, or local-only)"
                .into(),
            vec![],
        );
    }
    if all.len() > MAX_ROOTS {
        return mk(
            Verdict::Abstain,
            format!(
                "{} production Terraform root modules: too many to judge their state wiring \
                 from the files",
                all.len()
            ),
            vec![],
        );
    }
    let remote = |r: &&TerraformRoot| r.backend.as_deref().is_some_and(|b| b != "local");
    if all.iter().all(remote) {
        return mk(
            Verdict::Abstain,
            format!(
                "every production Terraform root module names a remote backend, which alone \
                 does not show the control is met: {}",
                all.iter()
                    .map(|r| format!(
                        "{} ({})",
                        display_dir(&r.dir),
                        r.backend.as_deref().unwrap_or_default()
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            dirs(&all),
        );
    }
    if all.iter().any(remote) || !t.other_backends.is_empty() {
        let with: Vec<&TerraformRoot> = all.iter().copied().filter(remote).collect();
        let evidence = [dirs(&with), t.other_backends.clone()].concat();
        return mk(
            Verdict::Abstain,
            format!(
                "a backend is declared in some Terraform directories but not every production \
                 root module ({})",
                evidence.join(", ")
            ),
            evidence,
        );
    }
    if let Some(file) = &t.external_backend {
        return mk(
            Verdict::Abstain,
            format!("the backend may be supplied from outside the Terraform files ({file})"),
            vec![file.clone()],
        );
    }
    if !facts.walk_complete {
        return mk(
            Verdict::Abstain,
            "walk truncated: absence of a backend is not evidence".into(),
            vec![],
        );
    }
    mk(
        Verdict::Violates,
        format!(
            "{} production Terraform root module(s), none with a remote backend, and no backend \
             named anywhere in the repository: state is kept in local files",
            all.len()
        ),
        dirs(&all),
    )
    .with_detail(format!("root modules: {}", dirs(&all).join(", ")))
}

/// A root directory as shown in a reason: `.` for the repository root.
fn display_dir(dir: &str) -> String {
    if dir.is_empty() {
        ".".to_string()
    } else {
        dir.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The inventory of a tree of `(path, text)` files under a root named
    /// `root`, in no git repository.
    fn facts_in(root: &str, files: &[(&str, &str)]) -> RepoStructure {
        facts_with(root, files, |_| {})
    }

    /// The inventory of a tree of `(path, text)` files under a root named
    /// `root`, after `setup` runs on the root.
    fn facts_with(root: &str, files: &[(&str, &str)], setup: impl Fn(&Path)) -> RepoStructure {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join(root);
        std::fs::create_dir_all(&base).unwrap();
        for (rp, text) in files {
            let path = base.join(rp);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        setup(&base);
        crate::inventory(&base)
    }

    fn git(root: &Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    /// The verdict on a git repository where every file not ignored is
    /// tracked; `-f` adds even ignored ones.
    fn verdict_tracked(files: &[(&str, &str)], add: &[&str]) -> StructureFinding {
        evaluate(&facts_with("infra", files, |root| {
            git(root, &["init", "-q"]);
            git(root, &[&["add"], add].concat());
        }))
    }

    fn verdict_in(root: &str, files: &[(&str, &str)]) -> StructureFinding {
        evaluate(&facts_in(root, files))
    }

    fn verdict(files: &[(&str, &str)]) -> StructureFinding {
        verdict_in("infra", files)
    }

    /// A root module's text: a provider and three resources, plus `extra`.
    fn stack(provider: &str, extra: &str) -> String {
        format!(
            "provider \"{provider}\" {{\n  region = \"eu-west-1\"\n}}\n\n\
             resource \"{provider}_a\" \"one\" {{}}\n\
             resource \"{provider}_b\" \"two\" {{}}\n\
             resource \"{provider}_c\" \"three\" {{}}\n{extra}"
        )
    }

    const S3: &str = "terraform {\n  backend \"s3\" {\n    bucket = \"state\"\n  }\n}\n";

    fn assert_flagged(f: &StructureFinding) {
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
    }

    fn assert_abstains(f: &StructureFinding, reason: &str) {
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.contains(reason), "{reason}: {f:?}");
    }

    /// The flagged class: a production root with no backend, and nothing
    /// in the repository that names one.
    #[test]
    fn a_root_with_local_state_violates() {
        let main = stack("aws", "");
        let f = verdict(&[("envs/prod/main.tf", &main)]);
        assert_flagged(&f);
        assert_eq!(f.evidence, ["envs/prod"], "{f:?}");

        let f = verdict(&[("main.tf", &main), ("README.md", "Run terraform apply.\n")]);
        assert_flagged(&f);
        assert_eq!(f.evidence, ["."], "{f:?}");
    }

    /// An explicit `local` backend is local state too.
    #[test]
    fn a_local_backend_violates() {
        let main = stack("aws", "terraform {\n  backend \"local\" {}\n}\n");
        assert_flagged(&verdict(&[("main.tf", &main)]));
    }

    #[test]
    fn no_terraform_abstains() {
        let f = verdict(&[("README.md", "nothing here\n")]);
        assert_abstains(&f, "no Terraform files");
        let f = verdict(&[("stack.yaml", "AWSTemplateFormatVersion: '2010-09-09'\n")]);
        assert_abstains(&f, "no Terraform files");
    }

    /// The twin of the flagged root, in a repository whose name marks it
    /// sample or reusable material: by a shared token and by this rule's.
    #[test]
    fn a_sample_repository_abstains() {
        let main = stack("aws", "");
        for root in ["aws-examples", "terraform-aws-vpc", "infra-starter"] {
            let f = verdict_in(root, &[("main.tf", &main)]);
            assert_abstains(&f, "sample or reusable material");
        }
    }

    /// Terragrunt, Atlantis and Pulumi configure state themselves.
    #[test]
    fn an_orchestrated_repository_abstains() {
        let main = stack("aws", "");
        for file in [
            "live/terragrunt.hcl",
            "root.hcl",
            "atlantis.yaml",
            "Pulumi.yaml",
        ] {
            let f = verdict(&[("main.tf", &main), (file, "x\n")]);
            assert_abstains(&f, "configures its state");
            assert_eq!(f.evidence, [file], "{f:?}");
        }
    }

    const STATE: &str = "{\n  \"version\": 4,\n  \"resources\": [\n    {\n      \"type\": \"aws_s3_bucket\"\n    }\n  ]\n}\n";

    /// State with resources that git tracks is flagged, even beside a
    /// remote backend.
    #[test]
    fn tracked_state_violates() {
        let main = stack("aws", S3);
        for file in ["terraform.tfstate", "envs/prod/terraform.tfstate.backup"] {
            let f = verdict_tracked(&[("main.tf", &main), (file, STATE)], &["-A"]);
            assert_flagged(&f);
            assert_eq!(f.evidence, [file], "{f:?}");
        }
    }

    /// Reading the tracked files runs no program the scanned repository
    /// configures.
    #[cfg(unix)]
    #[test]
    fn tracked_state_is_read_without_running_a_configured_program() {
        use std::os::unix::fs::PermissionsExt;

        let outside = tempfile::tempdir().unwrap();
        let marker = outside.path().join("ran");
        let script = outside.path().join("monitor.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let main = stack("aws", S3);
        let files = [("main.tf", main.as_str()), ("terraform.tfstate", STATE)];
        let f = evaluate(&facts_with("infra", &files, |root| {
            git(root, &["init", "-q"]);
            git(root, &["add", "-A"]);
            let config = root.join(".git/config");
            let mut text = std::fs::read_to_string(&config).unwrap();
            text.push_str(&format!("[core]\n\tfsmonitor = {}\n", script.display()));
            std::fs::write(&config, text).unwrap();
        }));
        assert_flagged(&f);
        assert_eq!(f.evidence, ["terraform.tfstate"], "{f:?}");
        assert!(!marker.exists(), "the configured program ran");
    }

    /// The twin: the same file, ignored and untracked, beside a remote
    /// backend.
    #[test]
    fn untracked_ignored_state_is_not_committed() {
        let files = [
            ("main.tf", stack("aws", S3)),
            (".gitignore", "*.tfstate\n".to_string()),
            ("terraform.tfstate", STATE.to_string()),
        ];
        let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (*p, t.as_str())).collect();
        let f = verdict_tracked(&files, &["-A"]);
        assert_abstains(&f, "names a remote backend");
        assert!(!f.reason.contains("could not be read"), "{f:?}");
    }

    /// With no git repository no state file counts as committed, the
    /// reason says why, and the rest of the rule still runs.
    #[test]
    fn with_no_git_repository_no_state_is_committed() {
        let f = verdict(&[("main.tf", &stack("aws", S3)), ("terraform.tfstate", STATE)]);
        assert_abstains(&f, "names a remote backend");
        assert!(
            f.reason.contains("tracked files could not be read"),
            "{f:?}"
        );

        let f = verdict(&[("main.tf", &stack("aws", "")), ("terraform.tfstate", STATE)]);
        assert_flagged(&f);
        assert_eq!(f.evidence, ["."], "{f:?}");
        assert!(
            f.reason.contains("tracked files could not be read"),
            "{f:?}"
        );
    }

    /// The twins, tracked: state under a test path, state with no resource,
    /// and the backend cache Terraform keeps in `.terraform/`.
    #[test]
    fn test_empty_or_cached_state_is_not_committed_state() {
        let main = stack("aws", S3);
        for (file, text) in [
            ("test/fixtures/terraform.tfstate", STATE),
            ("terraform.tfstate", "{\n  \"version\": 4\n}\n"),
            (".terraform/terraform.tfstate", STATE),
        ] {
            let f = verdict_tracked(&[("main.tf", &main), (file, text)], &["-A", "-f"]);
            assert_abstains(&f, "names a remote backend");
        }
    }

    /// Each twin of the flagged root that is not a production root: called
    /// as a module, in a non-production or short-lived path, too small, with
    /// no provider, or local-only.
    #[test]
    fn a_directory_that_is_no_production_root_abstains() {
        let main = stack("aws", "");
        let caller = format!(
            "{}module \"net\" {{\n  source = \"../../net\"\n}}\n",
            stack("aws", S3)
        );
        // Called from another directory: the caller has a backend.
        let f = verdict(&[("net/main.tf", &main), ("envs/prod/main.tf", &caller)]);
        assert_abstains(&f, "names a remote backend");
        assert_eq!(f.evidence, ["envs/prod"], "{f:?}");

        for dir in [
            "examples/basic",
            "test/fixture",
            "modules/vpc",
            "templates/app",
            "loadtest",
            "contrib/aws",
            "dev",
        ] {
            let path = format!("{dir}/main.tf");
            let f = verdict(&[(&path, &main)]);
            assert_abstains(&f, "no production Terraform root module");
        }

        let small =
            "provider \"aws\" {}\nresource \"aws_a\" \"one\" {}\nresource \"aws_b\" \"two\" {}\n";
        let unconfigured = "resource \"aws_a\" \"one\" {}\nresource \"aws_b\" \"two\" {}\n\
                            resource \"aws_c\" \"three\" {}\n";
        for text in [small, unconfigured] {
            let f = verdict(&[("main.tf", text)]);
            assert_abstains(&f, "no production Terraform root module");
        }
    }

    /// A root that runs only local providers, or local and in-cluster ones,
    /// keeps no state about anything outside the machine; one with only
    /// in-cluster providers may target a real cluster and is flagged.
    #[test]
    fn local_only_roots_abstain_and_in_cluster_roots_violate() {
        for providers in [&["kind", "helm"][..], &["docker"], &["random", "null"]] {
            let text: String = providers
                .iter()
                .map(|p| format!("provider \"{p}\" {{}}\n"))
                .chain((0..3).map(|i| format!("resource \"x\" \"r{i}\" {{}}\n")))
                .collect();
            let f = verdict(&[("main.tf", &text)]);
            assert_abstains(&f, "no production Terraform root module");
        }
        let in_cluster = format!("provider \"helm\" {{}}\n{}", stack("kubernetes", ""));
        assert_flagged(&verdict(&[("main.tf", &in_cluster)]));
        let mixed = format!("provider \"kind\" {{}}\n{}", stack("aws", ""));
        assert_flagged(&verdict(&[("main.tf", &mixed)]));
    }

    /// Up to the limit of roots is judged; past it, the rule abstains.
    #[test]
    fn many_roots_abstain() {
        let main = stack("aws", "");
        let paths =
            |n: usize| -> Vec<String> { (0..n).map(|i| format!("stacks/s{i}/main.tf")).collect() };
        let tree = |paths: &[String]| -> RepoStructure {
            let files: Vec<(&str, &str)> =
                paths.iter().map(|p| (p.as_str(), main.as_str())).collect();
            facts_in("infra", &files)
        };
        assert_flagged(&evaluate(&tree(&paths(MAX_ROOTS))));
        let f = evaluate(&tree(&paths(MAX_ROOTS + 1)));
        assert_abstains(&f, "too many");
    }

    /// Every root with a remote backend, or a cloud block, abstains: the
    /// rule never satisfies.
    #[test]
    fn remote_backends_abstain() {
        let cloud = stack(
            "google",
            "terraform {\n  cloud {\n    organization = \"acme\"\n  }\n}\n",
        );
        let f = verdict(&[
            ("envs/prod/main.tf", &stack("aws", S3)),
            ("envs/shared/main.tf", &cloud),
        ]);
        assert_abstains(&f, "alone does not show the control is met");
        assert!(f.reason.contains("envs/shared (cloud)"), "{f:?}");
    }

    /// A backend in some directories but not every root is mixed.
    #[test]
    fn mixed_backends_abstain() {
        let f = verdict(&[
            ("envs/prod/main.tf", &stack("aws", S3)),
            ("envs/edge/main.tf", &stack("aws", "")),
        ]);
        assert_abstains(&f, "not every production root");
        assert_eq!(f.evidence, ["envs/prod"], "{f:?}");

        // A backend outside the roots: here a test stack.
        let f = verdict(&[
            ("envs/prod/main.tf", &stack("aws", "")),
            ("test/main.tf", &stack("aws", S3)),
        ]);
        assert_abstains(&f, "not every production root");
        assert_eq!(f.evidence, ["test"], "{f:?}");
    }

    /// A backend handed in by a script, CI or config file abstains; the
    /// same text in a tfvars file does not count.
    #[test]
    fn a_backend_supplied_from_outside_abstains() {
        let main = stack("aws", "");
        for (file, text) in [
            (
                "Makefile",
                "init:\n\tterraform init -backend-config=prod.hcl\n",
            ),
            (
                ".github/workflows/apply.yml",
                "env:\n  TF_WORKSPACE: prod\n",
            ),
            ("scripts/init.sh", "terraform init -backend=true\n"),
            ("README.md", "Applied through Terraform Cloud.\n"),
        ] {
            let f = verdict(&[("main.tf", &main), (file, text)]);
            assert_abstains(&f, "supplied from outside");
            assert_eq!(f.evidence, [file], "{f:?}");
        }
        let f = verdict(&[
            ("main.tf", &main),
            ("prod.tfvars", "note = \"-backend-config\"\n"),
        ]);
        assert_flagged(&f);
    }

    #[test]
    fn a_truncated_walk_abstains() {
        let mut facts = facts_in("infra", &[("main.tf", &stack("aws", ""))]);
        facts.walk_complete = false;
        assert_abstains(&evaluate(&facts), "walk truncated");
    }

    #[test]
    fn commented_blocks_and_remote_sources_do_not_count() {
        let text = format!(
            "# backend \"s3\" {{}}\n// provider \"google\" {{}}\n{}module \"vpc\" {{\n  \
             source = \"terraform-aws-modules/vpc/aws\"\n}}\n",
            stack("aws", "")
        );
        let facts = facts_in("infra", &[("main.tf", &text)]);
        let roots = &facts.terraform_state.roots;
        assert_eq!(roots.len(), 1, "{roots:?}");
        assert_eq!(roots[0].backend, None);
    }

    #[test]
    fn local_sources_resolve_against_the_caller() {
        assert_eq!(
            join("envs/prod", "../../modules/vpc").as_deref(),
            Some("modules/vpc")
        );
        assert_eq!(join("", "./net").as_deref(), Some("net"));
        assert_eq!(join("a", "../../x"), None);
        assert_eq!(local_source("source = \"./net\""), Some("./net"));
        assert_eq!(local_source("source=\"../x\""), Some("../x"));
        assert_eq!(local_source("source = \"git::https://x\""), None);
    }
}
