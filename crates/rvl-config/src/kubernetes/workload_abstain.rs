//! Workloads that are teaching, tooling or test material, read from what
//! the workload itself and its files say rather than from the shared path
//! lists alone, and the memory-limit-with-autoscaler abstain of the
//! resource-request facts.
//!
//! "The workload" of a packet is the Deployment, StatefulSet or DaemonSet
//! its unit names (`deployment:web`, `container:deployment/web/app`). For a
//! plain manifest it is the document in the packet's own file; for a
//! kustomization it is the repository document of that kind and name whose
//! file path shares the longest prefix with the kustomization's (a patch
//! fragment only when no whole document is found).
//!
//! A packet is dropped, as [`super::dispatch`] drops every other
//! non-production unit, when:
//!
//!   * a path token of the packet's file or of the workload's file is a
//!     teaching or tooling word ([`TEACHING_PATH_TOKENS`], or the shared
//!     [`crate::non_production::path_token`] for the workload's file), or
//!     a directory of either is numbered like a course
//!     ([`numbered_dir`]), or the scanned repository's name holds a
//!     teaching word ([`TEACHING_REPOSITORY_SUBSTRINGS`]);
//!   * the workload runs one idle container: a shell or debug pod that
//!     waits for someone to attach, sleeps, or tails a file
//!     ([`idle_container`]);
//!   * a comment of the workload's document, or of its file's head, says
//!     it is not for production ([`non_production_comment`]);
//!   * the workload or its pod template carries an environment label
//!     naming a non-production environment ([`ENV_LABEL_KEYS`]);
//!   * the workload's directory holds a policy or operator test suite
//!     ([`POLICY_TEST_FILES`]): its manifests are the suite's inputs.
//!
//! A container's resource-request facts are carried undecided when it
//! declares a memory limit and a HorizontalPodAutoscaler of the repository
//! targets its workload: the autoscaler sizes the workload, and the limit
//! bounds each copy. Each workload and container unit also carries the
//! guard predicate [`HPA_TARGET_KEY`].

use super::kustomize::image_name;
use crate::non_production as np;
use crate::{ConfigPredicate, Retrieved};
use serde_yaml::Value;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Whether a HorizontalPodAutoscaler of the repository targets the
/// workload by name: `true` or `false`.
pub(super) const HPA_TARGET_KEY: &str = "workload.hpa_target";

/// The resource-request facts the autoscaler abstain applies to.
const REQUEST_KEYS: &[&str] = &[
    "container.resources.requests.cpu",
    "container.resources.requests.memory",
];

/// The memory limit the autoscaler abstain reads.
const MEMORY_LIMIT_KEY: &str = "container.resources.limits.memory";

/// Path tokens (directories and file stem, split on every character that
/// is not a letter or digit, lower-cased) that name course material, a
/// how-to, a debugging or load-generation tool, or a scratch area. Read on
/// top of the shared [`crate::non_production::NON_PRODUCTION_TOKENS`].
pub const TEACHING_PATH_TOKENS: &[&str] = &[
    "chapter",
    "lesson",
    "lecture",
    "module",
    "exercise",
    "exercises",
    "guide",
    "guides",
    "bible",
    "mastering",
    "howto",
    "learn",
    "learning",
    "bootcamp",
    "academy",
    "handbook",
    "cookbook",
    "katacoda",
    "kata",
    "troubleshoot",
    "troubleshooting",
    "debug",
    "utils",
    "toolbox",
    "testapp",
    "testenv",
    "simulator",
    "simulators",
    "locust",
    "loadgen",
    "bench",
    "evaluation",
    "experiment",
    "experiments",
    "sbx",
    "ejemplo",
    "ejemplos",
    "exam",
    "interview",
    "talk",
    "talks",
    "blog",
    "kubecon",
    "101",
    "basics",
    "beginner",
    "beginners",
    "getting",
    "started",
    "scratch",
    "practice",
    "practical",
    "study",
    "homework",
    "week",
];

/// Words that, followed by a number, name a directory of a numbered course,
/// on top of the shared [`crate::non_production::LESSON_DIR_WORDS`].
pub const NUMBERED_DIR_WORDS: &[&str] = &["ch", "chap", "lecture", "session", "unit", "ex", "task"];

/// Substrings of the scanned repository's name that mark it as teaching
/// material even inside a longer word, on top of the shared
/// [`crate::non_production::RELEASE_SAMPLE_REPOSITORY_SUBSTRINGS`].
pub const TEACHING_REPOSITORY_SUBSTRINGS: &[&str] = &[
    "bootcamp",
    "academy",
    "mastering",
    "bible",
    "handbook",
    "cookbook",
    "howto",
    "how-to",
    "learn",
    "course",
    "lesson",
    "kata",
    "playground",
    "sandbox",
    "guide",
    "exam",
    "interview",
    "talk",
    "from-scratch",
    "101",
    "deep-dive",
    "deepdive",
    "packt",
    "practic",
];

/// Commands that keep a container alive without serving anything.
pub const IDLE_COMMANDS: &[&str] = &["sleep", "pause", "tail"];

/// Shells whose `-c` script [`idle_container`] reads.
pub const SHELLS: &[&str] = &["sh", "bash", "ash", "dash", "zsh", "ksh"];

/// Text of a shell script that waits forever.
pub const IDLE_SCRIPT_MARKERS: &[&str] = &["sleep", "tail -f", "while true", "infinity"];

/// Text of a shell script that starts a program after all, so the script
/// is an entrypoint wrapper rather than an idle loop.
pub const WORKING_SCRIPT_MARKERS: &[&str] =
    &["exec", "python", "node", "java", "npm", "go run", "./"];

/// Label keys that name the environment a workload runs in.
pub const ENV_LABEL_KEYS: &[&str] = &["env", "environment", "stage"];

/// Values of an [`ENV_LABEL_KEYS`] label that name an environment other
/// than production. Matched whole, case-insensitively.
pub const NON_PRODUCTION_ENV_LABEL_VALUES: &[&str] = &[
    "dev",
    "development",
    "test",
    "testing",
    "staging",
    "stage",
    "sandbox",
    "demo",
    "qa",
    "local",
];

/// Files of a policy or operator test suite (Kyverno CLI, Chainsaw, KUTTL):
/// the manifests beside one are the suite's inputs.
pub const POLICY_TEST_FILES: &[&str] = &[
    "kyverno-test.yaml",
    "kyverno-test.yml",
    "chainsaw-test.yaml",
    "chainsaw-test.yml",
    "kuttl-test.yaml",
];

/// Phrases of a comment that say a manifest is not for production. Matched
/// as substrings of the lower-cased comment. [`non_production_comment`]
/// adds the phrase shapes a plain list cannot hold.
pub const NON_PRODUCTION_COMMENT_PHRASES: &[&str] = &[
    "development only",
    "for dev",
    "for local dev",
    "for testing",
    "for local testing",
    "for demo",
    "for local demo",
    "staging",
    "manual testing",
    "not for production",
    "not intended for production",
    "not suitable for production",
    "not meant for production",
    "for production use",
    "for production prefer",
    "for production, use",
    "for production, prefer",
    "quickstart",
    "quick-start",
    "quick start",
];

/// Words of a comment, matched whole, that say a manifest is not for
/// production.
pub const NON_PRODUCTION_COMMENT_WORDS: &[&str] = &["example", "demo", "sandbox", "poc"];

/// A YAML file larger than this is not read for workloads or autoscalers.
const MAX_FILE_BYTES: u64 = 4 << 20;

/// Kinds a workload of this module is.
const WORKLOAD_KINDS: &[(&str, &str)] = &[
    ("deployment", "Deployment"),
    ("statefulset", "StatefulSet"),
    ("daemonset", "DaemonSet"),
];

/// One Deployment, StatefulSet or DaemonSet document of the repository.
struct Doc {
    file: String,
    kind: String,
    name: String,
    value: Value,
    /// The comments of the document and of its file's head, lower-cased.
    comments: Vec<String>,
}

#[derive(Default)]
struct Index {
    docs: Vec<Doc>,
    /// Every `scaleTargetRef.name` of a HorizontalPodAutoscaler.
    hpa_targets: BTreeSet<String>,
}

/// The workloads and autoscalers this module reads beyond one packet,
/// indexed once per scan on the first workload packet that asks.
pub(crate) struct Workloads<'a> {
    root: Option<&'a Path>,
    index: OnceCell<Index>,
}

impl<'a> Workloads<'a> {
    pub(crate) fn new(root: Option<&'a Path>) -> Self {
        Self {
            root,
            index: OnceCell::new(),
        }
    }

    /// Without a root only the file in hand is read.
    fn index(&self, rel_path: &str, contents: &str) -> &Index {
        self.index.get_or_init(|| {
            let mut index = Index::default();
            match self.root {
                Some(root) => {
                    let mut files: Vec<(String, std::path::PathBuf)> = crate::walk(root)
                        .flatten()
                        .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
                        .map(|e| {
                            let path = e.into_path();
                            let rel = path
                                .strip_prefix(root)
                                .unwrap_or(&path)
                                .to_string_lossy()
                                .replace('\\', "/");
                            (rel, path)
                        })
                        .filter(|(rel, _)| rel.ends_with(".yaml") || rel.ends_with(".yml"))
                        .collect();
                    // The longest-prefix tie must not depend on directory order.
                    files.sort();
                    for (rel, path) in files {
                        let small =
                            std::fs::metadata(&path).is_ok_and(|m| m.len() <= MAX_FILE_BYTES);
                        if let Some(text) =
                            small.then(|| std::fs::read_to_string(&path).ok()).flatten()
                        {
                            index.add(&rel, &text);
                        }
                    }
                }
                None => index.add(rel_path, contents),
            }
            index
        })
    }

    /// Drop the packets of teaching, tooling and test workloads, carry the
    /// request facts of an autoscaled container with a memory limit
    /// undecided, and add the [`HPA_TARGET_KEY`] predicates (see the module).
    pub(super) fn apply(&self, rel_path: &str, contents: &str, got: &mut Retrieved) {
        if got.packets.is_empty() {
            return;
        }
        let repo_word = self.root.and_then(teaching_repository);
        if repo_word.is_some() {
            got.packets.clear();
            return;
        }
        // The limits are the rendered facts of the same retrieval.
        let limited: BTreeSet<(String, String)> = got
            .packets
            .iter()
            .filter(|p| p.key == MEMORY_LIMIT_KEY)
            .filter(|p| p.resolved_value.as_deref().is_some_and(|v| v != "none"))
            .map(|p| (p.file_path.clone(), p.unit.clone()))
            .collect();
        let mut dropped: BTreeMap<(String, String), bool> = BTreeMap::new();
        let mut targets: BTreeMap<(String, String), bool> = BTreeMap::new();
        let mut kept = Vec::with_capacity(got.packets.len());
        for mut p in std::mem::take(&mut got.packets) {
            let at = (p.file_path.clone(), p.unit.clone());
            let unit = unit_workload(&p.unit);
            let drop = *dropped.entry(at.clone()).or_insert_with(|| {
                let doc = unit.and_then(|(kind, name, _)| {
                    self.workload(rel_path, contents, &p.file_path, kind, name)
                });
                self.abstain(&p.file_path, doc).is_some()
            });
            if drop {
                continue;
            }
            if let Some((_, name, container)) = unit {
                let targeted = self.index(rel_path, contents).hpa_targets.contains(name);
                if targeted
                    && container.is_some()
                    && limited.contains(&at)
                    && REQUEST_KEYS.contains(&p.key.as_str())
                {
                    np::undecide(
                        &mut p,
                        "the container has a memory limit and a HorizontalPodAutoscaler \
                         scales its workload",
                    );
                }
                if self.root.is_some() {
                    targets.insert(at, targeted);
                }
            }
            kept.push(p);
        }
        got.packets = kept;
        for ((file_path, unit), targeted) in targets {
            got.predicates.push(ConfigPredicate {
                file_path,
                unit,
                key: crate::key_ledger::declared("kubernetes", HPA_TARGET_KEY),
                values: vec![targeted.to_string()],
            });
        }
    }

    /// The workload of kind `kind_lower` and `name` for a packet anchored
    /// to `file`: the document whose file shares the longest prefix with
    /// it, a whole document before a patch fragment.
    fn workload(
        &self,
        rel_path: &str,
        contents: &str,
        file: &str,
        kind_lower: &str,
        name: &str,
    ) -> Option<&Doc> {
        let kind = WORKLOAD_KINDS
            .iter()
            .find(|(lower, _)| *lower == kind_lower)?
            .1;
        let index = self.index(rel_path, contents);
        let shared = |d: &Doc| {
            d.file
                .bytes()
                .zip(file.bytes())
                .take_while(|(a, b)| a == b)
                .count()
        };
        let candidates = || {
            index
                .docs
                .iter()
                .filter(|d| d.kind == kind && d.name == name)
        };
        let best = |patch: bool| {
            candidates()
                .filter(|d| d.file == file || np::patch_fragment(self.root, &d.file) == patch)
                // The first sorted of a tie wins.
                .fold(None::<&Doc>, |best, d| match best {
                    Some(b) if shared(b) >= shared(d) => Some(b),
                    _ => Some(d),
                })
        };
        best(false).or_else(|| best(true))
    }

    /// Why the workload of kind `kind_lower` and `name`, for a packet
    /// anchored to `file`, is teaching, tooling or test material.
    pub(super) fn abstains(
        &self,
        rel_path: &str,
        contents: &str,
        file: &str,
        kind_lower: &str,
        name: &str,
    ) -> Option<String> {
        self.abstain(
            file,
            self.workload(rel_path, contents, file, kind_lower, name),
        )
    }

    /// Why the packet at `file` whose workload is `doc` is teaching,
    /// tooling or test material, or `None` when nothing says so.
    fn abstain(&self, file: &str, doc: Option<&Doc>) -> Option<String> {
        if let Some(token) = teaching_path(file) {
            return Some(format!("teaching or tooling path: {token}"));
        }
        let doc = doc?;
        if let Some(token) =
            teaching_path(&doc.file).or_else(|| np::path_token(&doc.file).map(str::to_string))
        {
            return Some(format!("teaching or tooling workload path: {token}"));
        }
        if idle_container(&doc.value, &doc.kind) {
            return Some("the workload runs one idle container".into());
        }
        if let Some(phrase) = doc.comments.iter().find_map(|c| non_production_comment(c)) {
            return Some(format!("a comment says it is not for production: {phrase}"));
        }
        if let Some(label) = env_label(&doc.value) {
            return Some(format!("non-production environment label: {label}"));
        }
        if let Some(suite) = self
            .root
            .and_then(|root| policy_test_sibling(root, &doc.file))
        {
            return Some(format!("a policy test suite lies beside it: {suite}"));
        }
        None
    }
}

impl Index {
    /// Index the workload and autoscaler documents of the YAML file `rel`.
    fn add(&mut self, rel: &str, text: &str) {
        let head = head_comments(text);
        for chunk in documents(text) {
            let Ok(value) = serde_yaml::from_str::<Value>(chunk) else {
                continue;
            };
            let Some(kind) = value.get("kind").and_then(Value::as_str) else {
                continue;
            };
            if kind == "HorizontalPodAutoscaler" {
                let target = value
                    .get("spec")
                    .and_then(|s| s.get("scaleTargetRef"))
                    .and_then(|t| t.get("name"))
                    .and_then(Value::as_str);
                self.hpa_targets.extend(target.map(str::to_string));
                continue;
            }
            if !WORKLOAD_KINDS.iter().any(|(_, k)| *k == kind) {
                continue;
            }
            let Some(name) = value
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let mut comments = head.clone();
            comments.extend(comments_of(chunk));
            let (kind, name) = (kind.to_string(), name.to_string());
            self.docs.push(Doc {
                file: rel.to_string(),
                kind,
                name,
                value,
                comments,
            });
        }
    }
}

/// The kind (lower-case), name and container of a workload or container
/// unit (`deployment:web`, `container:deployment/web/app`).
fn unit_workload(unit: &str) -> Option<(&str, &str, Option<&str>)> {
    if let Some(rest) = unit.strip_prefix("container:") {
        let mut parts = rest.splitn(3, '/');
        let (kind, name, container) = (parts.next()?, parts.next()?, parts.next()?);
        return Some((kind, name, Some(container)));
    }
    let (kind, name) = unit.split_once(':')?;
    WORKLOAD_KINDS
        .iter()
        .any(|(lower, _)| *lower == kind)
        .then_some((kind, name, None))
}

/// The YAML documents of a file: its text split on `---` lines.
pub(super) fn documents(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end();
        if bare == "---" || bare.starts_with("--- ") {
            out.push(&text[start..at]);
            start = at + line.len();
        }
        at += line.len();
    }
    out.push(&text[start..]);
    out
}

/// The comment lines of a file before its first YAML line, lower-cased.
pub(super) fn head_comments(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let bare = line.trim();
        if let Some(comment) = bare.strip_prefix('#') {
            out.push(comment.to_lowercase());
        } else if !(bare.is_empty() || bare == "---") {
            break;
        }
    }
    out
}

/// The comments of a document, lower-cased: whole comment lines, and the
/// text after ` #` on a line with no quote before it.
fn comments_of(chunk: &str) -> Vec<String> {
    chunk
        .lines()
        .filter_map(|line| {
            let bare = line.trim_start();
            if let Some(comment) = bare.strip_prefix('#') {
                return Some(comment.to_lowercase());
            }
            let at = line.find(" #")?;
            let before = &line[..at];
            (!before.contains('"') && !before.contains('\'')).then(|| line[at + 2..].to_lowercase())
        })
        .collect()
}

/// The path tokens of `rel_path`: its directories and file stem, split on
/// every character that is not a letter or digit, lower-cased.
fn path_tokens(rel_path: &str) -> impl Iterator<Item = String> + '_ {
    let stem_end = match rel_path.rfind('.') {
        Some(dot) if dot > rel_path.rfind('/').map_or(0, |s| s + 1) => dot,
        _ => rel_path.len(),
    };
    rel_path[..stem_end]
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_ascii_lowercase)
}

/// The [`TEACHING_PATH_TOKENS`] token or numbered directory of `rel_path`.
fn teaching_path(rel_path: &str) -> Option<String> {
    if let Some(token) = path_tokens(rel_path).find(|t| TEACHING_PATH_TOKENS.contains(&t.as_str()))
    {
        return Some(token);
    }
    let dir = rel_path.rsplit_once('/').map_or("", |(d, _)| d);
    dir.split('/').find(|s| numbered_dir(s)).map(str::to_string)
}

/// Whether a directory name is a course word ([`NUMBERED_DIR_WORDS`] or
/// the shared [`crate::non_production::LESSON_DIR_WORDS`]), an optional
/// `-`, `_` or space, a number of one to three digits, and then nothing or
/// a separator (`chapter3`, `lab-02_setup`, `day 1.intro`).
fn numbered_dir(segment: &str) -> bool {
    let seg = segment.to_ascii_lowercase();
    NUMBERED_DIR_WORDS
        .iter()
        .chain(np::LESSON_DIR_WORDS)
        .filter_map(|w| seg.strip_prefix(w))
        .any(|rest| {
            let rest = rest.strip_prefix(['-', '_', ' ']).unwrap_or(rest);
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            (1..=3).contains(&digits)
                && rest[digits..]
                    .chars()
                    .next()
                    .is_none_or(|c| matches!(c, '-' | '_' | ' ' | '.'))
        })
}

/// The teaching word the scanned repository's name holds, if any.
fn teaching_repository(root: &Path) -> Option<&'static str> {
    let name = match root.file_name() {
        Some(name) => name.to_os_string(),
        None => root.canonicalize().ok()?.file_name()?.to_os_string(),
    };
    let name = name.to_string_lossy().to_lowercase();
    TEACHING_REPOSITORY_SUBSTRINGS
        .iter()
        .chain(np::RELEASE_SAMPLE_REPOSITORY_SUBSTRINGS)
        .find(|w| name.contains(*w))
        .copied()
}

/// The pod spec of a workload document.
fn pod_spec(doc: &Value) -> Option<&Value> {
    doc.get("spec")?.get("template")?.get("spec")
}

/// Whether a workload other than a DaemonSet runs exactly one container
/// that serves nothing: it waits on stdin or a TTY with no ports, runs the
/// `pause` image, or its command sleeps, pauses or tails, directly or as
/// a shell loop that starts no program. A DaemonSet's one container is
/// node tooling that deploys.
fn idle_container(doc: &Value, kind: &str) -> bool {
    if kind == "DaemonSet" {
        return false;
    }
    let Some([c]) = pod_spec(doc)
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_sequence)
        .map(Vec::as_slice)
    else {
        return false;
    };
    let flag = |k: &str| c.get(k).and_then(Value::as_bool) == Some(true);
    let ports = c
        .get("ports")
        .and_then(Value::as_sequence)
        .is_some_and(|p| !p.is_empty());
    if (flag("stdin") || flag("tty")) && !ports {
        return true;
    }
    let image = c.get("image").and_then(Value::as_str).unwrap_or("");
    let repo = image_name(image);
    if repo.rsplit('/').next() == Some("pause") {
        return true;
    }
    let words: Vec<&str> = ["command", "args"]
        .into_iter()
        .filter_map(|k| c.get(k).and_then(Value::as_sequence))
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let Some((first, rest)) = words.split_first() else {
        return false;
    };
    let program = first.split_whitespace().next().unwrap_or("");
    let program = program.rsplit('/').next().unwrap_or(program);
    if IDLE_COMMANDS.contains(&program) {
        return true;
    }
    if !SHELLS.contains(&program) {
        return false;
    }
    let script = rest.join(" ");
    IDLE_SCRIPT_MARKERS.iter().any(|m| script.contains(m))
        && !WORKING_SCRIPT_MARKERS.iter().any(|m| script.contains(m))
}

/// The `key=value` of a non-production environment label of the workload
/// or its pod template, if any.
fn env_label(doc: &Value) -> Option<String> {
    let labels = |v: Option<&Value>| {
        v.and_then(|m| m.get("metadata"))
            .and_then(|m| m.get("labels"))
            .and_then(Value::as_mapping)
            .cloned()
    };
    let template = doc.get("spec").and_then(|s| s.get("template"));
    [labels(Some(doc)), labels(template)]
        .into_iter()
        .flatten()
        .flatten()
        .find_map(|(k, v)| {
            let (k, v) = (k.as_str()?, v.as_str()?);
            let lower = v.to_ascii_lowercase();
            (ENV_LABEL_KEYS.contains(&k)
                && NON_PRODUCTION_ENV_LABEL_VALUES.contains(&lower.as_str()))
            .then(|| format!("{k}={v}"))
        })
}

/// The [`POLICY_TEST_FILES`] name in the directory of `rel_path`, if any.
fn policy_test_sibling(root: &Path, rel_path: &str) -> Option<&'static str> {
    let dir = root.join(rel_path.rsplit_once('/').map_or("", |(d, _)| d));
    POLICY_TEST_FILES
        .iter()
        .find(|f| dir.join(f).is_file())
        .copied()
}

/// What in a lower-cased comment says the manifest is not for production:
/// a [`NON_PRODUCTION_COMMENT_PHRASES`] entry, a whole
/// [`NON_PRODUCTION_COMMENT_WORDS`] word, a word starting `trial`, or a
/// pairing of development with test, staging or a single node (`dev/test`,
/// `development or staging`).
fn non_production_comment(comment: &str) -> Option<&'static str> {
    if let Some(p) = NON_PRODUCTION_COMMENT_PHRASES
        .iter()
        .find(|p| comment.contains(*p))
    {
        return Some(p);
    }
    if let Some(w) = NON_PRODUCTION_COMMENT_WORDS
        .iter()
        .find(|w| word_at(comment, w, true))
    {
        return Some(w);
    }
    if word_at(comment, "trial", false) {
        return Some("trial");
    }
    dev_pairing(comment).then_some("development paired with test or staging")
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Whether `word` occurs in `text` at a word start, and, when `whole`,
/// at a word end too.
fn word_at(text: &str, word: &str, whole: bool) -> bool {
    text.match_indices(word).any(|(at, _)| {
        let start = !text[..at].chars().next_back().is_some_and(is_word);
        let end = !text[at + word.len()..].chars().next().is_some_and(is_word);
        start && (end || !whole)
    })
}

/// `dev` or `development`, an optional space, `/`, `or` or `and`, an
/// optional space, then `test`, `staging` or `single`.
fn dev_pairing(text: &str) -> bool {
    text.match_indices("dev").any(|(at, _)| {
        let rest = &text[at + 3..];
        [rest.strip_prefix("elopment"), Some(rest)]
            .into_iter()
            .flatten()
            .any(|rest| {
                let rest = rest.strip_prefix(' ').unwrap_or(rest);
                ["/", "or", "and"]
                    .iter()
                    .filter_map(|j| rest.strip_prefix(j))
                    .any(|rest| {
                        let rest = rest.strip_prefix(' ').unwrap_or(rest);
                        ["test", "staging", "single"]
                            .iter()
                            .any(|t| rest.starts_with(t))
                    })
            })
    })
}

#[cfg(test)]
mod tests {
    use super::super::Kubernetes;
    use super::*;
    use crate::ConfigPacket;
    use crate::ConfigRetriever;

    fn deploy(name: &str, extra_meta: &str, container: &str) -> String {
        format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {name}\n{extra_meta}spec:\n  template:\n    spec:\n      containers:\n{container}"
        )
    }

    const SERVING: &str = "        - name: app\n          image: ghcr.io/acme/app:v1\n          ports:\n            - containerPort: 8080\n";

    /// Write `files` under a repository named `repo` and retrieve them as
    /// the walk would.
    fn scan(repo: &str, files: &[(&str, &str)]) -> Retrieved {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(repo);
        let mut claimed = Vec::new();
        for (rel, contents) in files {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
            if Kubernetes.matches(rel) || Kubernetes.matches_head(rel, contents) {
                claimed.push((rel.to_string(), contents.to_string()));
            }
        }
        claimed.sort();
        Kubernetes.retrieve_all(&root, &claimed, "snap")
    }

    fn requests(got: &Retrieved) -> Vec<&ConfigPacket> {
        got.packets
            .iter()
            .filter(|p| p.key == "container.resources.requests.cpu")
            .collect()
    }

    fn flagged(repo: &str, files: &[(&str, &str)]) -> bool {
        let got = scan(repo, files);
        let rows = requests(&got);
        assert!(rows.len() <= 1, "{rows:?}");
        rows.first()
            .is_some_and(|p| p.resolved_value.as_deref() == Some("none"))
    }

    #[test]
    fn a_teaching_path_or_repository_abstains_and_a_service_path_is_flagged() {
        let d = deploy("web", "", SERVING);
        for path in [
            "chapter-3/deploy.yaml",
            "k8s/troubleshooting/web.yaml",
            "course/ch04/web.yaml",
            "manifests/lecture_2.intro/web.yaml",
        ] {
            assert!(!flagged("platform", &[(path, &d)]), "{path}");
        }
        assert!(!flagged("k8s-bootcamp", &[("k8s/web.yaml", &d)]));
        assert!(flagged("platform", &[("k8s/web.yaml", &d)]));
        // A token inside a longer word and a number past three digits deploy.
        assert!(flagged("platform", &[("modules-api/web.yaml", &d)]));
        assert!(flagged("platform", &[("deploy/v1/web.yaml", &d)]));
        assert!(flagged("platform", &[("unit1000/web.yaml", &d)]));
    }

    #[test]
    fn a_kustomization_abstains_on_the_path_of_its_workload_file() {
        let d = deploy("web", "", SERVING);
        let overlay = |base: &str| {
            let kz = format!("resources:\n  - ../../{base}/web.yaml\n");
            let got = scan(
                "platform",
                &[
                    ("deploy/prod/kustomization.yaml", &kz),
                    (&format!("{base}/web.yaml"), &d),
                ],
            );
            requests(&got)
                .iter()
                .any(|p| p.file_path == "deploy/prod/kustomization.yaml")
        };
        assert!(!overlay("lesson"));
        assert!(overlay("base"));
    }

    #[test]
    fn one_idle_container_abstains_and_a_daemonset_or_a_server_is_flagged() {
        for container in [
            "        - name: shell\n          image: ghcr.io/acme/tools:v1\n          stdin: true\n          tty: true\n",
            "        - name: p\n          image: registry.k8s.io/pause:3.9\n",
            "        - name: s\n          image: ghcr.io/acme/tools:v1\n          command: [\"/bin/sleep\", \"infinity\"]\n",
            "        - name: s\n          image: ghcr.io/acme/tools:v1\n          command: [\"sh\", \"-c\"]\n          args: [\"while true; do date; sleep 5; done\"]\n",
        ] {
            let d = deploy("tools", "", container);
            assert!(!flagged("platform", &[("k8s/tools.yaml", &d)]), "{container}");
        }
        let idle = "        - name: shell\n          image: ghcr.io/acme/tools:v1\n          stdin: true\n          tty: true\n";
        let ds = deploy("tools", "", idle).replace("kind: Deployment", "kind: DaemonSet");
        assert!(flagged("platform", &[("k8s/tools.yaml", &ds)]));
        // A shell that execs a program is an entrypoint wrapper.
        let wrapper = "        - name: s\n          image: ghcr.io/acme/app:v1\n          command: [\"sh\", \"-c\", \"sleep 2 && exec ./server\"]\n";
        assert!(flagged(
            "platform",
            &[("k8s/app.yaml", &deploy("app", "", wrapper))]
        ));
        // A TTY beside a port serves.
        let tty = format!("{SERVING}          tty: true\n");
        assert!(flagged(
            "platform",
            &[("k8s/app.yaml", &deploy("app", "", &tty))]
        ));
    }

    #[test]
    fn a_non_production_comment_abstains_and_a_plain_one_is_flagged() {
        for (head, d) in [
            ("# Quick start manifest\n", deploy("web", "", SERVING)),
            (
                "",
                deploy("web", "  # not intended for production use\n", SERVING),
            ),
            (
                "# deploys web\n",
                deploy("web", "", &format!("{SERVING}          # dev/test only\n")),
            ),
            ("# a PoC\n", deploy("web", "", SERVING)),
        ] {
            let text = format!("{head}{d}");
            assert!(!flagged("platform", &[("k8s/web.yaml", &text)]), "{text}");
        }
        let text = format!("# The web tier.\n{}", deploy("web", "", SERVING));
        assert!(flagged("platform", &[("k8s/web.yaml", &text)]));
        // A comment of another document of the file is not the workload's.
        let text = format!(
            "apiVersion: v1\nkind: Service\nmetadata:\n  name: web # demo\n---\n{}",
            deploy("web", "", SERVING)
        );
        assert!(flagged("platform", &[("k8s/web.yaml", &text)]));
    }

    #[test]
    fn a_non_production_env_label_abstains_and_a_production_one_is_flagged() {
        let d = deploy("web", "  labels:\n    env: Staging\n", SERVING);
        assert!(!flagged("platform", &[("k8s/web.yaml", &d)]));
        let d = deploy("web", "", SERVING).replace(
            "  template:\n",
            "  template:\n    metadata:\n      labels:\n        environment: qa\n",
        );
        assert!(!flagged("platform", &[("k8s/web.yaml", &d)]));
        let d = deploy("web", "  labels:\n    env: prod\n", SERVING);
        assert!(flagged("platform", &[("k8s/web.yaml", &d)]));
        let d = deploy("web", "  labels:\n    tier: dev\n", SERVING);
        assert!(flagged("platform", &[("k8s/web.yaml", &d)]));
    }

    #[test]
    fn a_policy_test_sibling_abstains_and_another_file_is_flagged() {
        let d = deploy("web", "", SERVING);
        assert!(!flagged(
            "platform",
            &[
                ("policies/require-requests/resource.yaml", &d),
                ("policies/require-requests/kyverno-test.yaml", "name: t\n"),
            ]
        ));
        assert!(flagged(
            "platform",
            &[
                ("policies/require-requests/resource.yaml", &d),
                ("policies/require-requests/notes.yaml", "name: t\n"),
            ]
        ));
    }

    const HPA: &str = "apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata:\n  name: web\nspec:\n  scaleTargetRef:\n    apiVersion: apps/v1\n    kind: Deployment\n    name: web\n  minReplicas: 2\n  maxReplicas: 5\n";

    #[test]
    fn a_memory_limit_with_an_autoscaler_abstains_and_without_one_is_flagged() {
        let limited = format!(
            "{SERVING}          resources:\n            limits:\n              memory: 256Mi\n"
        );
        let d = deploy("web", "", &limited);
        let got = scan("platform", &[("k8s/web.yaml", &d), ("k8s/hpa.yaml", HPA)]);
        let rows: Vec<_> = got
            .packets
            .iter()
            .filter(|p| REQUEST_KEYS.contains(&p.key.as_str()))
            .collect();
        assert_eq!(rows.len(), 2, "{rows:?}");
        for p in rows {
            let v = p.resolved_value.as_deref().unwrap_or("");
            assert!(v.starts_with(crate::UNDECIDED_PREFIX), "{p:?}");
        }
        // The limits themselves stay facts.
        assert!(got.packets.iter().any(|p| {
            p.key == "container.resources.limits.memory"
                && p.resolved_value.as_deref() == Some("256Mi")
        }));
        assert!(flagged("platform", &[("k8s/web.yaml", &d)]));
        // An autoscaler without a memory limit still asks for requests.
        let d = deploy("web", "", SERVING);
        assert!(flagged(
            "platform",
            &[("k8s/web.yaml", &d), ("k8s/hpa.yaml", HPA)]
        ));
    }

    #[test]
    fn the_hpa_target_predicate_marks_each_workload_and_container_unit() {
        let d = deploy("web", "", SERVING);
        let value = |got: &Retrieved, unit: &str| {
            got.predicates
                .iter()
                .find(|f| f.key == HPA_TARGET_KEY && f.unit == unit)
                .map(|f| f.values.clone())
        };
        let got = scan("platform", &[("k8s/web.yaml", &d), ("k8s/hpa.yaml", HPA)]);
        assert_eq!(
            value(&got, "deployment:web"),
            Some(vec!["true".to_string()])
        );
        assert_eq!(
            value(&got, "container:deployment/web/app"),
            Some(vec!["true".to_string()])
        );
        assert!(got.packets.iter().all(|p| p.key != HPA_TARGET_KEY));
        let got = scan("platform", &[("k8s/web.yaml", &d)]);
        assert_eq!(
            value(&got, "deployment:web"),
            Some(vec!["false".to_string()])
        );
        // Without the repository the answer is unknown: no predicate.
        let got = Kubernetes.retrieve("k8s/web.yaml", &d, "snap");
        assert_eq!(value(&got, "deployment:web"), None);
    }

    #[test]
    fn the_comment_shapes_match_as_written() {
        for c in [
            "development or staging",
            "dev and single node",
            "for local development",
            "trial account",
            "an example",
        ] {
            assert!(non_production_comment(c).is_some(), "{c}");
        }
        for c in [
            "examples of limits",
            "the industrial line",
            "devices or tests",
            "demolition",
        ] {
            assert_eq!(non_production_comment(c), None, "{c}");
        }
    }
}
