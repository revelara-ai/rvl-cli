//! The one classifier every config retriever asks two questions of: is this
//! unit deployed to production at all, and is it a whole unit or a fragment
//! another file completes?
//!
//! A spec judges what is deployed. A manifest, module or rule file under a
//! test, example, dev or teaching tree, or in a repository that is sample
//! material as a whole, is not, so its facts must not become findings
//! (frame cells C1, test or fixture, and C2, dev-only or experimental). A
//! kustomize patch is a fragment of a workload: a key it does not author is
//! carried by the base it patches, so its absence is no fact about the
//! workload.
//!
//! Each retriever applies the answers in one way, stated in its own module:
//! the Kubernetes retriever emits nothing for a non-production unit (what it
//! already did for test material); the operator, Argo/Flux, Prometheus,
//! Alertmanager and Terraform retrievers emit the unit's facts valued
//! [`crate::UNDECIDED_PREFIX`] and the reason ([`undecide_unit`]), so the
//! verification lane abstains and says why.

use crate::{ConfigPacket, Resolution, Retrieved};
use serde_yaml::Value;
use std::path::Path;

/// Path tokens that mark a config unit as not deployed to production. A
/// path is split on every non-alphanumeric character, directory segments
/// and the file stem alike, and lower-cased; a unit is non-production when
/// any WHOLE token, or two adjacent tokens of one segment joined by `-`, is
/// listed here, so `devops/`, `latest/`, `contest/` and `production/`
/// deploy. Every unit under a `.github/` directory is non-production too
/// ([`GITHUB_DIR`]).
///
/// Exact segments alone missed most of these: the stem and the hyphenated
/// parts carry the signal.
///
/// `performance` is not listed: a service named for it (`performance-api`)
/// deploys, while the short and test-shaped names do not. The test is on path
/// tokens only: a rollout strategy named `canary` in a document is a key, not
/// a path, and stays a fact.
pub const NON_PRODUCTION_TOKENS: &[&str] = &[
    "test",
    "tests",
    "testing",
    "testdata",
    "e2e",
    "fixture",
    "fixtures",
    "mocks",
    "fake",
    "fakedata",
    "golden",
    "example",
    "examples",
    "sample",
    "samples",
    "demo",
    "demos",
    "tutorial",
    "tutorials",
    "training",
    "course",
    "courses",
    "lab",
    "labs",
    "workshop",
    "workshops",
    "snippet",
    "snippets",
    "cheatsheet",
    "cheatsheets",
    "ci",
    "dev",
    "development",
    "local",
    "kind",
    "temp",
    "tmp",
    "playground",
    "sandbox",
    "scenarios",
    "quickstart",
    "hack",
    "docs",
    "doc",
    "book",
    "poc",
    "prototype",
    "bootstrap",
    "localstack",
    "single-node",
    "singlenode",
    "archive",
    "archived",
    "wiremock",
    "mock",
    "stress",
    "preview",
    "canary",
    "staging",
    "stage",
    "perf",
    "benchmark",
    "benchmarks",
    "loadtest",
    "load-test",
];

/// Path tokens that mark an Argo CD Application or ApplicationSet, a Flux
/// Kustomization or a HelmRelease as not reconciled into production, on top
/// of [`NON_PRODUCTION_TOKENS`]. Read only through [`gitops_path_token`] and
/// [`gitops_value_token`], by the Argo/Flux retriever.
pub const GITOPS_NON_PRODUCTION_TOKENS: &[&str] = &[
    "stg",
    "nonprod",
    "k3d",
    "qa",
    "uat",
    "integration",
    "int",
    "experimental",
    "template",
    "templates",
    "skeleton",
    "deprecated",
    "legacy",
    "old",
    "disabled",
    "unused",
    "backup",
    "bak",
    "attic",
];

/// Repository-name tokens that mark a GitOps repository as a home or
/// teaching lab, on top of [`SAMPLE_REPOSITORY_TOKENS`].
pub const GITOPS_SAMPLE_REPOSITORY_TOKENS: &[&str] = &["lab", "labs"];

/// A directory segment whose units are not deployed: the manifests under
/// `.github/` are applied by CI jobs (the e2e clients a workflow installs),
/// and the workflow files there have a retriever of their own that does not
/// ask this classifier.
pub const GITHUB_DIR: &str = ".github";

pub const SAMPLE_REPOSITORY_TOKENS: &[&str] = &[
    "samples",
    "sample",
    "examples",
    "example",
    "training",
    "tutorial",
    "tutorials",
    "workshop",
    "course",
    "cheatsheets",
    "blog",
    "blogcode",
    "demo",
    "demos",
    "learning",
    "playground",
    "lab",
    "labs",
    "homelab",
    "talks",
    "codelab",
    "codelabs",
];

/// Tokens of a workflow file's stem or a job id that mark a GitHub Actions
/// unit as reaching a non-production environment (frame cell C5), for the
/// static cloud key fact (RC-072).
pub const NON_PRODUCTION_WORKFLOW_TOKENS: &[&str] = &[
    "dev",
    "development",
    "test",
    "tests",
    "testing",
    "e2e",
    "sandbox",
    "demo",
    "preview",
    "playground",
    "local",
];

/// Upper-case substrings of a secret's name that mark an AWS-shaped key as
/// one for an S3-compatible third party (Cloudflare R2, DigitalOcean
/// Spaces, MinIO, Backblaze B2 and the like), which no cloud federation
/// replaces (frame cell C6).
pub const S3_COMPATIBLE_SECRET_TOKENS: &[&str] = &[
    "R2",
    "CLOUDFLARE",
    "CF_",
    "SPACES",
    "DIGITALOCEAN",
    "DO_",
    "MINIO",
    "B2_",
    "BACKBLAZE",
    "WASABI",
    "SCALEWAY",
    "SCW",
    "OSS",
    "ALIYUN",
    "LINODE",
    "HETZNER",
    "TIGRIS",
    "STORJ",
    "GARAGE",
    "CEPH",
    "OVH",
    "YANDEX",
    "IDRIVE",
    "SUPABASE",
];

/// Text in a workflow file that points its AWS-shaped keys at an
/// S3-compatible endpoint: an endpoint input or variable, or one of those
/// providers' host names. Matched case-sensitively, as written.
pub const S3_COMPATIBLE_FILE_MARKERS: &[&str] = &[
    "endpoint-url",
    "endpoint_url",
    "ENDPOINT",
    "r2.cloudflarestorage.com",
    "digitaloceanspaces.com",
    "backblazeb2.com",
    "wasabisys.com",
    "scw.cloud",
    "aliyuncs.com",
    "linodeobjects.com",
    "your-objectstorage.com",
    "storage.dev",
    "tigris.dev",
    "storjshare.io",
    "cloud.ovh.net",
    "yandexcloud.net",
    "idrivee2",
    "supabase.co",
];

/// Directory tokens under which a Terraform static credential is not one a
/// deployment holds: a retired tree, or library and asset code another
/// module embeds. Asked of the static credential fact (RC-072) only, on top
/// of [`path_token`] (which already holds `archive` and `archived`): `pkg`
/// and `internal` hold deployed code in general.
pub const STATIC_CREDENTIAL_DIR_TOKENS: &[&str] = &["deprecated", "pkg", "internal", "assets"];

/// Tokens of a rule file's path, or of the scanned root's own name, that mark
/// the rules as a pack another project wrote or a tool generated: a monitoring
/// mixin, a vendored or upstream copy. Its gaps are the upstream's, not this
/// repository's (frame cell C4).
pub const VENDORED_TOKENS: &[&str] = &[
    "mixin",
    "mixins",
    "vendor",
    "vendored",
    "upstream",
    "generated",
    "thirdparty",
];

/// Path, object-name and namespace tokens that mark a workload's release
/// facts (the tag its image rides, the revision history it keeps) as not
/// deployed to production, on top of [`NON_PRODUCTION_TOKENS`]. Read only
/// through [`release_token`], by the Kubernetes retriever's release facts.
pub const RELEASE_NON_PRODUCTION_TOKENS: &[&str] = &["stg", "template", "templates", "k3d"];

/// Repository-name tokens that mark a repository as teaching material for
/// the release facts, on top of [`SAMPLE_REPOSITORY_TOKENS`]. Read only
/// through [`release_root_token`].
pub const RELEASE_SAMPLE_REPOSITORY_TOKENS: &[&str] = &[
    "guide",
    "guides",
    "getting-started",
    "practical",
    "exercises",
    "lessons",
    "bootcamp",
    "academy",
    "handbook",
    "study",
    "talks",
    "template",
    "templates",
];

/// Substrings of a repository name that mark it as teaching material for
/// the release facts even inside a longer word (`cloudworkshop`). Read only
/// through [`release_root_token`].
pub const RELEASE_SAMPLE_REPOSITORY_SUBSTRINGS: &[&str] = &[
    "workshop", "tutorial", "training", "example", "sample", "demo",
];

/// Words that, followed by a number, name a directory of a numbered course
/// (`day-2/`, `lesson03/`). Read only through [`lesson_dir`].
pub const LESSON_DIR_WORDS: &[&str] = &[
    "day", "week", "lesson", "chapter", "module", "lab", "part", "step", "section", "exercise",
];

/// Image-name prefixes that point at no registry a cluster pulls from: a
/// documentation domain, the local host, a name to fill in. Read only
/// through [`placeholder_image`].
pub const PLACEHOLDER_REGISTRY_PREFIXES: &[&str] = &[
    "example.org",
    "example.com",
    "example.io",
    "localhost",
    "my-registry",
    "your-registry",
];

/// Text an image name holds when it is a slot to fill in, not a reference.
/// Matched as written. Read only through [`placeholder_image`].
pub const PLACEHOLDER_IMAGE_MARKERS: &[&str] =
    &["placeholder", "<", "REPLACE", "CHANGEME", "YOUR_"];

/// Image tags that name a moving line of builds rather than one build:
/// the image a node pulls under them changes without the manifest
/// changing. Read only through [`mutable_image_tag`].
pub const MUTABLE_IMAGE_TAGS: &[&str] = &[
    "latest", "main", "master", "edge", "nightly", "stable", "dev", "develop", "head", "trunk",
    "canary", "snapshot",
];

/// Text in a CI file, Makefile or script that sets a workload's image at
/// deploy time, so the tag committed in the manifest is not the one that
/// runs. Matched as written. Read only through [`image_rewrite`].
pub const IMAGE_REWRITE_MARKERS: &[&str] = &[
    "kubectl set image",
    "kustomize edit set image",
    "envsubst",
    "--set image.tag",
    "--set-string image.tag",
    "skaffold",
    "ko apply",
    "ko resolve",
    "ko://",
    "tilt up",
    "IMAGE_TAG",
    "IMG=",
    "newTag",
    "image-updater",
    "ImagePolicy",
];

/// File names whose text says how a repository builds and deploys: CI
/// definitions and Makefiles, read for [`image_rewrite`] through
/// [`deploy_script`].
pub const DEPLOY_SCRIPT_NAMES: &[&str] = &[
    ".gitlab-ci.yml",
    "Jenkinsfile",
    "azure-pipelines.yml",
    "bitbucket-pipelines.yml",
    ".drone.yml",
    "cloudbuild.yaml",
    "Makefile",
    "makefile",
    "GNUmakefile",
];

/// File extensions of the scripts [`deploy_script`] reads.
pub const DEPLOY_SCRIPT_EXTENSIONS: &[&str] = &["sh", "mk"];

/// Directories every file of which [`deploy_script`] reads.
pub const DEPLOY_SCRIPT_DIRS: &[&str] = &[".github/workflows", ".circleci"];

/// Files of a development-loop tool that builds the images and sets them on
/// the manifests it applies. Read only through [`image_build_tool`].
pub const IMAGE_BUILD_TOOL_FILES: &[&str] = &["skaffold.yaml", "skaffold.yml", "Tiltfile"];

/// Directories whose documents are kustomize fragments: patches, and the
/// components an overlay mixes in.
const FRAGMENT_DIRS: &[&str] = &["patches", "components"];

/// File-stem tokens that name a patch (`manager_webhook_patch.yaml`).
const FRAGMENT_STEM_TOKENS: &[&str] = &["patch", "patches"];

/// The reason an absent key of a patch fragment carries.
pub const FRAGMENT_REASON: &str = "patch fragment: the base carries this key";

/// The first token of `s` that `list` holds: a token, or two adjacent
/// tokens of one `/`-segment joined by `-` (`single_node` is `single-node`).
fn listed(s: &str, list: &[&'static str]) -> Option<&'static str> {
    listed_tokens(s, list, false)
}

/// [`listed`], with `strip_digits` reading each token without its trailing
/// digits as well (`dev2` is `dev`).
fn listed_tokens(s: &str, list: &[&'static str], strip_digits: bool) -> Option<&'static str> {
    s.split('/').find_map(|segment| {
        let tokens: Vec<String> = segment
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(str::to_lowercase)
            .map(|t| match t.trim_end_matches(|c: char| c.is_ascii_digit()) {
                stripped if strip_digits && !stripped.is_empty() => stripped.to_string(),
                _ => t,
            })
            .collect();
        tokens.iter().enumerate().find_map(|(i, t)| {
            let pair = tokens.get(i + 1).map(|next| format!("{t}-{next}"));
            list.iter()
                .copied()
                .find(|w| *w == t || pair.as_deref() == Some(*w))
        })
    })
}

/// The [`NON_PRODUCTION_WORKFLOW_TOKENS`] token of a workflow file stem or
/// a job id, if any.
pub fn workflow_token(name: &str) -> Option<&'static str> {
    listed(name, NON_PRODUCTION_WORKFLOW_TOKENS)
}

/// The [`S3_COMPATIBLE_SECRET_TOKENS`] token a secret's name holds, if any.
pub fn s3_compatible_secret(name: &str) -> Option<&'static str> {
    let upper = name.to_uppercase();
    S3_COMPATIBLE_SECRET_TOKENS
        .iter()
        .copied()
        .find(|t| upper.contains(t))
}

/// The [`S3_COMPATIBLE_FILE_MARKERS`] entry a file's text holds, if any.
pub fn s3_compatible_file(contents: &str) -> Option<&'static str> {
    S3_COMPATIBLE_FILE_MARKERS
        .iter()
        .copied()
        .find(|m| contents.contains(m))
}

/// The [`STATIC_CREDENTIAL_DIR_TOKENS`] token of `rel_path`'s directory, if
/// any.
pub fn static_credential_dir_token(rel_path: &str) -> Option<&'static str> {
    listed(dir_and_stem(rel_path).0, STATIC_CREDENTIAL_DIR_TOKENS)
}

/// A repo-relative path split into its directory and its file stem (the
/// name without its last extension).
fn dir_and_stem(rel_path: &str) -> (&str, &str) {
    let (dir, name) = rel_path.rsplit_once('/').unwrap_or(("", rel_path));
    (dir, name.rsplit_once('.').map_or(name, |(stem, _)| stem))
}

/// The token that marks `rel_path` non-production, if any.
pub fn path_token(rel_path: &str) -> Option<&'static str> {
    let (dir, stem) = dir_and_stem(rel_path);
    if dir.split('/').any(|seg| seg == GITHUB_DIR) {
        return Some(GITHUB_DIR);
    }
    listed(dir, NON_PRODUCTION_TOKENS).or_else(|| listed(stem, NON_PRODUCTION_TOKENS))
}

/// The token that marks the GitOps object file at `rel_path`
/// non-production: [`path_token`], then [`GITOPS_NON_PRODUCTION_TOKENS`]
/// on its directory and stem.
pub fn gitops_path_token(rel_path: &str) -> Option<&'static str> {
    let (dir, stem) = dir_and_stem(rel_path);
    path_token(rel_path)
        .or_else(|| listed(dir, GITOPS_NON_PRODUCTION_TOKENS))
        .or_else(|| listed(stem, GITOPS_NON_PRODUCTION_TOKENS))
}

/// The token that marks a GitOps target non-production: the same whole
/// token test as [`gitops_path_token`], on a value an object names where it
/// deploys (its name and namespace, a destination, a source path).
pub fn gitops_value_token(value: &str) -> Option<&'static str> {
    listed(value, NON_PRODUCTION_TOKENS).or_else(|| listed(value, GITOPS_NON_PRODUCTION_TOKENS))
}

/// The token that marks a workload's release facts non-production: a
/// [`NON_PRODUCTION_TOKENS`] or [`RELEASE_NON_PRODUCTION_TOKENS`] token of
/// `value` (a path's directory or stem, an object name, a namespace), each
/// token read without its trailing digits too, so a numbered environment
/// (`dev2/`, `stg1`) is the environment.
pub fn release_token(value: &str) -> Option<&'static str> {
    listed_tokens(value, NON_PRODUCTION_TOKENS, true)
        .or_else(|| listed_tokens(value, RELEASE_NON_PRODUCTION_TOKENS, true))
}

/// [`release_token`] of the directory, then the stem, of `rel_path`.
pub fn release_path_token(rel_path: &str) -> Option<&'static str> {
    let (dir, stem) = dir_and_stem(rel_path);
    release_token(dir).or_else(|| release_token(stem))
}

/// The token of the scanned root's name that marks the repository as
/// sample or teaching material for the release facts: [`root_token`], then
/// [`RELEASE_SAMPLE_REPOSITORY_TOKENS`], then a
/// [`RELEASE_SAMPLE_REPOSITORY_SUBSTRINGS`] entry anywhere in the name.
pub fn release_root_token(root: &Path) -> Option<&'static str> {
    let name = root_name(root)?;
    let lower = name.to_lowercase();
    root_token(root)
        .or_else(|| listed(&name, RELEASE_SAMPLE_REPOSITORY_TOKENS))
        .or_else(|| {
            RELEASE_SAMPLE_REPOSITORY_SUBSTRINGS
                .iter()
                .copied()
                .find(|s| lower.contains(s))
        })
}

/// The directory segment of `rel_path` that numbers a lesson of a course:
/// a [`LESSON_DIR_WORDS`] word followed by a number (`day2`, `lesson-03`,
/// `step_1-deploy`), or a segment that starts with a number and a
/// separator (`01-basics`). The file name is not read: numbered manifests
/// (`01-namespace.yaml`) are an apply order, not a lesson.
pub fn lesson_dir(rel_path: &str) -> Option<&str> {
    let (dir, _) = dir_and_stem(rel_path);
    dir.split('/').find(|seg| {
        let lower = seg.to_ascii_lowercase();
        let numbered = |rest: &str| {
            rest.trim_start_matches(['-', '_'])
                .starts_with(|c: char| c.is_ascii_digit())
        };
        let digits = lower.trim_start_matches(|c: char| c.is_ascii_digit());
        (digits.len() < lower.len() && digits.starts_with(['-', '_']))
            || LESSON_DIR_WORDS
                .iter()
                .any(|w| lower.strip_prefix(w).is_some_and(numbered))
    })
}

/// The [`PLACEHOLDER_REGISTRY_PREFIXES`] or [`PLACEHOLDER_IMAGE_MARKERS`]
/// entry of an image name, if any: an image no cluster can pull as written.
pub fn placeholder_image(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    PLACEHOLDER_REGISTRY_PREFIXES
        .iter()
        .copied()
        .find(|p| lower.starts_with(p))
        .or_else(|| {
            PLACEHOLDER_IMAGE_MARKERS
                .iter()
                .copied()
                .find(|m| name.contains(m))
        })
}

/// Whether an image tag is one of [`MUTABLE_IMAGE_TAGS`].
pub fn mutable_image_tag(tag: &str) -> bool {
    MUTABLE_IMAGE_TAGS
        .iter()
        .any(|t| t.eq_ignore_ascii_case(tag))
}

/// What in the text of a CI file, Makefile or script sets an image at
/// deploy time, if anything: an [`IMAGE_REWRITE_MARKERS`] entry, or a line
/// that runs `sed` on an image or a tag, or `yq` on an image.
pub fn image_rewrite(text: &str) -> Option<&'static str> {
    if let Some(m) = IMAGE_REWRITE_MARKERS
        .iter()
        .copied()
        .find(|m| text.contains(m))
    {
        return Some(m);
    }
    text.lines().find_map(|line| {
        let runs = |tool: &str| {
            line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .any(|word| word == tool)
        };
        let lower = line.to_ascii_lowercase();
        if runs("sed") && (lower.contains("image") || lower.contains("tag")) {
            Some("sed")
        } else if runs("yq") && lower.contains("image") {
            Some("yq")
        } else {
            None
        }
    })
}

/// Whether the file at `rel_path` is a CI definition, a Makefile or a
/// script ([`DEPLOY_SCRIPT_NAMES`], [`DEPLOY_SCRIPT_EXTENSIONS`],
/// [`DEPLOY_SCRIPT_DIRS`]).
pub fn deploy_script(rel_path: &str) -> bool {
    let (dir, name) = rel_path.rsplit_once('/').unwrap_or(("", rel_path));
    DEPLOY_SCRIPT_NAMES.contains(&name)
        || name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| DEPLOY_SCRIPT_EXTENSIONS.contains(&ext))
        || DEPLOY_SCRIPT_DIRS
            .iter()
            .any(|d| dir == *d || dir.ends_with(&format!("/{d}")))
}

/// The [`IMAGE_BUILD_TOOL_FILES`] name of the file at `rel_path`, if any.
pub fn image_build_tool(rel_path: &str) -> Option<&'static str> {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    IMAGE_BUILD_TOOL_FILES.iter().copied().find(|f| *f == name)
}

/// Whether a resource name is a template awaiting substitution rather than
/// a name the API accepts: it holds `$NAME`, `${...}`, `{{ ... }}` or an
/// upper-case `PR_NUMBER`. A Kubernetes object name is lower-case letters,
/// digits, `-` and `.`, so any other character means the file is applied
/// only after a script fills it in (a per-pull-request preview, an e2e
/// template), and is a fragment of what deploys. A chart template is
/// rendered before its name is read, so its rendered name is what is asked.
pub fn placeholder_name(name: &str) -> bool {
    name.chars()
        .any(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.'))
}

/// The reason a unit with a [`placeholder_name`] carries.
pub const PLACEHOLDER_REASON: &str = "unexpanded placeholder in the resource name";

/// The token of the scanned root's own directory name that marks the whole
/// repository as sample material, if any. The name is the last component
/// of the path the scan was given (made absolute when it is `.` or ends in
/// `..`); a root with no name, such as `/` or the empty path a rootless
/// retrieval passes, has no token.
pub fn root_token(root: &Path) -> Option<&'static str> {
    listed(&root_name(root)?, SAMPLE_REPOSITORY_TOKENS)
}

/// [`root_token`], then [`GITOPS_SAMPLE_REPOSITORY_TOKENS`].
pub fn gitops_root_token(root: &Path) -> Option<&'static str> {
    root_token(root).or_else(|| listed(&root_name(root)?, GITOPS_SAMPLE_REPOSITORY_TOKENS))
}

/// The last component of the scanned root, made absolute first when the
/// path has none.
fn root_name(root: &Path) -> Option<String> {
    let name = match root.file_name() {
        Some(name) => name.to_os_string(),
        None => root.canonicalize().ok()?.file_name()?.to_os_string(),
    };
    Some(name.to_string_lossy().into_owned())
}

/// The [`VENDORED_TOKENS`] entry of `rel_path` (its directories, then its
/// stem) or of the scanned root's name, if any.
pub fn vendored_token(root: Option<&Path>, rel_path: &str) -> Option<&'static str> {
    let (dir, stem) = dir_and_stem(rel_path);
    listed(dir, VENDORED_TOKENS)
        .or_else(|| listed(stem, VENDORED_TOKENS))
        .or_else(|| listed(&root_name(root?)?, VENDORED_TOKENS))
}

/// Why the unit at `rel_path` is not deployed to production, or `None`
/// when nothing says so. `repo` is the scanned root's [`root_token`], read
/// once per scan by a caller that asks of many units.
pub fn reason(repo: Option<&str>, rel_path: &str) -> Option<String> {
    if let Some(token) = path_token(rel_path) {
        return Some(format!("non-production path: {token}"));
    }
    repo.map(|token| format!("non-production repository: {token}"))
}

/// [`reason`] for a GitOps object file: [`gitops_path_token`], then the
/// repository's [`gitops_root_token`].
pub fn gitops_reason(repo: Option<&str>, rel_path: &str) -> Option<String> {
    if let Some(token) = gitops_path_token(rel_path) {
        return Some(format!("non-production path: {token}"));
    }
    repo.map(|token| format!("non-production repository: {token}"))
}

/// Carry `p` as [`crate::UNDECIDED_PREFIX`] and `why`. A packet already
/// undecided keeps its own reason, and an unresolvable one stays as it is:
/// the lane abstains on both already.
pub fn undecide(p: &mut ConfigPacket, why: &str) {
    let undecided = p
        .resolved_value
        .as_deref()
        .is_some_and(|v| v.starts_with(crate::UNDECIDED_PREFIX));
    if p.resolution == Resolution::Unresolvable || undecided {
        return;
    }
    p.resolved_value = Some(format!("{}{why}", crate::UNDECIDED_PREFIX));
}

/// Undecide every packet of a file at `rel_path` that is not deployed to
/// production. The behavior of every retriever but Kubernetes.
pub fn undecide_unit(root: Option<&Path>, rel_path: &str, out: &mut Retrieved) {
    if let Some(why) = reason(root.and_then(root_token), rel_path) {
        for p in &mut out.packets {
            undecide(p, &why);
        }
    }
}

/// Whether the Kubernetes document file at `rel_path` is a kustomize patch
/// fragment: it lies under a `patches/` or `components/` directory, its
/// stem holds the token `patch`, or (given `root`) a `kustomization.yaml`
/// in its own directory lists it under `patches`, `patchesStrategicMerge`
/// or `patchesJson6902`.
pub fn patch_fragment(root: Option<&Path>, rel_path: &str) -> bool {
    let (dir, stem) = dir_and_stem(rel_path);
    dir.split('/').any(|seg| FRAGMENT_DIRS.contains(&seg))
        || listed(stem, FRAGMENT_STEM_TOKENS).is_some()
        || root.is_some_and(|root| listed_as_patch(root, dir, rel_path))
}

/// Whether a kustomization in `dir` names the file at `rel_path` as a patch.
fn listed_as_patch(root: &Path, dir: &str, rel_path: &str) -> bool {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    ["kustomization.yaml", "kustomization.yml", "Kustomization"]
        .into_iter()
        .filter_map(|k| std::fs::read_to_string(root.join(dir).join(k)).ok())
        .filter_map(|text| serde_yaml::from_str::<Value>(&text).ok())
        .any(|doc| {
            ["patches", "patchesStrategicMerge", "patchesJson6902"]
                .into_iter()
                .filter_map(|field| doc.get(field).and_then(Value::as_sequence))
                .flatten()
                .filter_map(|entry| match entry {
                    Value::String(path) => Some(path.as_str()),
                    Value::Mapping(m) => m.get("path").and_then(Value::as_str),
                    _ => None,
                })
                .any(|path| path.trim_start_matches("./") == name)
        })
}

/// Undecide the packets of a patch fragment whose key the fragment does not
/// author (a provenance step reads it `absent`); the keys it authors stay
/// facts.
pub fn undecide_fragment_absences(packets: &mut [ConfigPacket]) {
    for p in packets {
        if p.provenance.iter().any(|s| s.role == "absent") {
            undecide(p, FRAGMENT_REASON);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_the_frame_check_found_not_deployed_are_non_production() {
        for (path, token) in [
            ("keda-example/rabbitmq/kustomization.yaml", "example"),
            ("deploy/test-apps/unhealthy-app.yaml", "test"),
            ("test-resources/deployment-for-list-items.yaml", "test"),
            (
                "cmd/cli/kubectl-kyverno/_testdata/apply/test-2/resources.yaml",
                "testdata",
            ),
            ("deploy/helm/ci/backing-services.yaml", "ci"),
            ("infra/helm/aisoc/ci/datastores.yaml", "ci"),
            ("development/kind/dex.yaml", "development"),
            (
                "kubernetes/snippets/define-command-in-deployment.yml",
                "snippets",
            ),
            ("scenarios/ciso/app/manifests/application.yaml", "scenarios"),
            (
                "namespaces/live.cluster/hmpps-manage-people-on-probation-dev/deploy.yaml",
                "dev",
            ),
            ("cnpg/cluster-dev.yaml", "dev"),
            ("course/infra/labs/gcp/02-wordpress/main.tf", "course"),
            ("deployment/terraform/environments/temp/main.tf", "temp"),
            ("tests/fixtures/deploy.yaml", "tests"),
            ("src/__mocks__/deploy.yaml", "mocks"),
            ("hack/dev-env/metallb.yaml", "hack"),
            ("k8s/app.test.yaml", "test"),
            (
                ".bootstrap/localstack/manifests/deployment.yaml",
                "bootstrap",
            ),
            (".bootstrap/portal/manifests/deployment.yaml", "bootstrap"),
            ("k8s/single-node/agent.yml", "single-node"),
            ("k8s/single_node/agent.yml", "single-node"),
            (".github/db-client.yaml", ".github"),
            ("ci/.github/kind/store-client.yaml", ".github"),
            ("archive/network/echo.yaml", "archive"),
            ("deploy/wiremock/wiremock-deployment.yaml", "wiremock"),
            ("deploy/mock/api.yaml", "mock"),
            ("k8s/apps/stress-cpu.yaml", "stress"),
            ("cluster/canary/merger.yaml", "canary"),
            ("deploy/staging/api.yaml", "staging"),
            ("envs/stage/main.tf", "stage"),
            ("deploy/preview/api.yaml", "preview"),
            ("prototype/api.yaml", "prototype"),
            ("perf/dashboards/exporters/redis_exporter.yaml", "perf"),
            ("benchmarks/api.yaml", "benchmarks"),
            ("deploy/benchmark-runner.yaml", "benchmark"),
            ("k8s/loadtest/locust.yaml", "loadtest"),
            ("k8s/load-test/locust.yaml", "load-test"),
            ("k8s/load_test/locust.yaml", "load-test"),
        ] {
            assert_eq!(path_token(path), Some(token), "{path}");
        }
    }

    #[test]
    fn deployed_paths_are_not_non_production() {
        for path in [
            "deploy/production/app.yaml",
            "devops/k8s/app.yaml",
            "charts/api/templates/deployment.yaml",
            "clusters/live/apps/api.yaml",
            "infra/prod/db.tf",
            "contest/latest/app.yaml",
            "deploy/production/api.yaml",
            "k8s/node/single.yaml",
            "k8s/single/node/app.yaml",
            "github/k8s/app.yaml",
            "k8s/rollouts/api.yaml",
            "deploy.yaml",
            "deploy/performance-api.yaml",
            "k8s/load/balancer.yaml",
            "superf/api.yaml",
        ] {
            assert_eq!(path_token(path), None, "{path}");
        }
    }

    #[test]
    fn gitops_paths_and_targets_add_their_own_tokens_to_the_shared_list() {
        for (path, token) in [
            ("clusters/stg/apps.yaml", "stg"),
            ("clusters/nonprod/apps.yaml", "nonprod"),
            ("clusters/k3d/apps.yaml", "k3d"),
            ("apps/qa/api.yaml", "qa"),
            ("apps/uat/api.yaml", "uat"),
            ("envs/int/api.yaml", "int"),
            ("envs/integration/api.yaml", "integration"),
            ("apps/experimental/api.yaml", "experimental"),
            ("cluster-template/apps.yaml", "template"),
            ("charts/api/templates/app.yaml", "templates"),
            ("skeleton/apps.yaml", "skeleton"),
            ("apps/deprecated/api.yaml", "deprecated"),
            ("legacy/apps.yaml", "legacy"),
            ("apps/old/api.yaml", "old"),
            ("apps/disabled/api.yaml", "disabled"),
            ("apps/unused/api.yaml", "unused"),
            ("backup/apps.yaml", "backup"),
            ("apps/api.bak.yaml", "bak"),
            ("attic/apps.yaml", "attic"),
            ("clusters/staging/apps.yaml", "staging"),
        ] {
            assert_eq!(gitops_path_token(path), Some(token), "{path}");
        }
        assert_eq!(gitops_path_token("clusters/production/apps.yaml"), None);
        assert_eq!(gitops_path_token("clusters/interop/holdout.yaml"), None);
        // The shared list is unchanged: a chart template still deploys.
        assert_eq!(path_token("charts/api/templates/app.yaml"), None);
        assert_eq!(path_token("legacy/apps.yaml"), None);

        assert_eq!(gitops_value_token("podinfo-qa"), Some("qa"));
        assert_eq!(gitops_value_token("./clusters/staging"), Some("staging"));
        assert_eq!(gitops_value_token("values-dev.yaml"), Some("dev"));
        assert_eq!(gitops_value_token("https://kubernetes.default.svc"), None);
        assert_eq!(gitops_value_token("podinfo"), None);

        assert_eq!(
            gitops_root_token(Path::new("/scans/homelab-labs")),
            Some("homelab")
        );
        assert_eq!(gitops_root_token(Path::new("/scans/k8s-lab")), Some("lab"));
        assert_eq!(gitops_root_token(Path::new("/scans/fleet")), None);
        assert_eq!(root_token(Path::new("/scans/k8s-lab")), Some("lab"));
        assert_eq!(
            gitops_reason(None, "clusters/qa/apps.yaml").as_deref(),
            Some("non-production path: qa")
        );
        assert_eq!(
            gitops_reason(Some("lab"), "clusters/prod/apps.yaml").as_deref(),
            Some("non-production repository: lab")
        );
    }

    #[test]
    fn workflow_tokens_leave_ci_and_staging_deployed() {
        for (name, token) in [
            ("deploy-python-backend-dev", Some("dev")),
            ("e2e_tests", Some("e2e")),
            ("deploy_sandbox", Some("sandbox")),
            ("ci-deploy", None),
            ("deploy-staging", None),
            ("release", None),
        ] {
            assert_eq!(workflow_token(name), token, "{name}");
        }
    }

    #[test]
    fn s3_compatible_secrets_and_endpoints_are_named() {
        assert_eq!(s3_compatible_secret("R2_ACCESS_KEY_ID"), Some("R2"));
        assert_eq!(s3_compatible_secret("do_spaces_key"), Some("SPACES"));
        assert_eq!(s3_compatible_secret("AWS_ACCESS_KEY_ID"), None);
        assert_eq!(
            s3_compatible_file("run: aws s3 sync . s3://b --endpoint-url $E"),
            Some("endpoint-url")
        );
        assert_eq!(s3_compatible_file("run: aws s3 sync . s3://b"), None);
    }

    #[test]
    fn static_credential_dir_tokens_read_the_directory_only() {
        assert_eq!(
            static_credential_dir_token("infra/deprecated/iam.tf"),
            Some("deprecated")
        );
        assert_eq!(static_credential_dir_token("pkg/keys/main.tf"), Some("pkg"));
        assert_eq!(static_credential_dir_token("infra/internal.tf"), None);
        assert_eq!(static_credential_dir_token("infra/prod/iam.tf"), None);
    }

    #[test]
    fn a_name_the_api_would_refuse_is_a_placeholder() {
        for name in [
            "board-deployment-PR_NUMBER",
            "db-$NAME",
            "api-${SUFFIX}",
            "{{ .name }}",
        ] {
            assert!(placeholder_name(name), "{name}");
        }
        for name in ["board-deployment", "db", "api-v2.internal"] {
            assert!(!placeholder_name(name), "{name}");
        }
    }

    #[test]
    fn a_sample_repository_is_named_by_its_root_directory() {
        for (root, token) in [
            ("/scans/kubernetes-training", Some("training")),
            ("/scans/cheatsheets", Some("cheatsheets")),
            ("/scans/blogcode", Some("blogcode")),
            ("/scans/docs-examples", Some("examples")),
            ("/scans/terraform-docs-samples", Some("samples")),
            ("/scans/localstack-terraform-samples", Some("samples")),
            ("/scans/aks-landing-zone-lab", Some("lab")),
            ("/scans/k8s-labs", Some("labs")),
            ("/scans/homelab", Some("homelab")),
            ("/scans/devfest-codelabs", Some("codelabs")),
            ("/scans/conference-talks", Some("talks")),
            ("/scans/platform", None),
            ("/scans/gitlab-runner", None),
            ("/scans/label-studio", None),
            ("", None),
        ] {
            assert_eq!(root_token(Path::new(root)), token, "{root}");
        }
        assert_eq!(
            reason(Some("cheatsheets"), "k8s/app.yaml").as_deref(),
            Some("non-production repository: cheatsheets")
        );
        assert_eq!(
            reason(Some("cheatsheets"), "tests/app.yaml").as_deref(),
            Some("non-production path: tests"),
            "the path names its own token first"
        );
        assert_eq!(reason(None, "k8s/app.yaml"), None);
    }

    #[test]
    fn a_vendored_or_generated_pack_is_named_by_its_path_or_root() {
        for (root, path, token) in [
            (
                "/scans/platform",
                "monitoring/mixins/kubernetes/alerts.yaml",
                Some("mixins"),
            ),
            ("/scans/platform", "rules/node-mixin.yaml", Some("mixin")),
            (
                "/scans/platform",
                "deploy/upstream/rules.yaml",
                Some("upstream"),
            ),
            (
                "/scans/platform",
                "rules/generated_alerts.yml",
                Some("generated"),
            ),
            ("/scans/thirdparty-rules", "rules.yaml", Some("thirdparty")),
            ("/scans/platform", "deploy/prometheus/rules.yaml", None),
            ("/scans/platform", "rules/mixing.yaml", None),
        ] {
            assert_eq!(
                vendored_token(Some(Path::new(root)), path),
                token,
                "{root} {path}"
            );
        }
        assert_eq!(vendored_token(None, "rules/alerts.yaml"), None);
    }

    #[test]
    fn release_tokens_read_a_numbered_environment_as_the_environment() {
        for (value, token) in [
            ("envs_dev2/api", Some("dev")),
            ("clusters/stg1", Some("stg")),
            ("api-test3", Some("test")),
            ("k3d", Some("k3d")),
            ("templates", Some("templates")),
            ("envs_prd/api", None),
            ("v2/api", None),
            ("payments", None),
        ] {
            assert_eq!(release_token(value), token, "{value}");
        }
        assert_eq!(release_path_token("envs/dev2/deployment.yaml"), Some("dev"));
        assert_eq!(release_path_token("k8s/api-stg.yaml"), Some("stg"));
        // The shared lists do not change: a numbered environment is the
        // release facts' reading only.
        assert_eq!(path_token("envs/dev2/deployment.yaml"), None);
        assert_eq!(path_token("clusters/stg/apps.yaml"), None);
    }

    #[test]
    fn a_teaching_repository_is_named_by_token_or_by_substring() {
        for (root, token) in [
            ("/scans/cloudworkshop", Some("workshop")),
            ("/scans/kubernetes-handbook", Some("handbook")),
            ("/scans/k8s-getting-started", Some("getting-started")),
            ("/scans/cloud-native-bootcamp", Some("bootcamp")),
            ("/scans/kubernetes-training", Some("training")),
            ("/scans/payments", None),
            ("/scans/platform", None),
        ] {
            assert_eq!(release_root_token(Path::new(root)), token, "{root}");
        }
        assert_eq!(root_token(Path::new("/scans/cloudworkshop")), None);
    }

    #[test]
    fn a_numbered_lesson_directory_is_named_and_an_apply_order_is_not() {
        for (path, segment) in [
            ("day-2/deploy.yaml", Some("day-2")),
            ("course/Lesson03/deploy.yaml", Some("Lesson03")),
            ("k8s/step_1-deploy/app.yaml", Some("step_1-deploy")),
            ("01-basics/app.yaml", Some("01-basics")),
            ("k8s/01-namespace.yaml", None),
            ("deploy/1.2/app.yaml", None),
            ("k8s/daemonsets/app.yaml", None),
            ("k8s/modules/app.yaml", None),
            ("k8s/labels/app.yaml", None),
        ] {
            assert_eq!(lesson_dir(path), segment, "{path}");
        }
    }

    #[test]
    fn placeholder_images_and_moving_tags_are_named() {
        for (name, marker) in [
            ("example.com/team/api", Some("example.com")),
            ("localhost:5000/api", Some("localhost")),
            ("your-registry/api", Some("your-registry")),
            ("<registry>/api", Some("<")),
            ("ghcr.io/REPLACE_ME/api", Some("REPLACE")),
            ("ghcr.io/acme/api", None),
        ] {
            assert_eq!(placeholder_image(name), marker, "{name}");
        }
        for tag in ["latest", "main", "Nightly", "snapshot"] {
            assert!(mutable_image_tag(tag), "{tag}");
        }
        for tag in ["v1.2.3", "latest-1", "2024.10.01", "sha-1a2b3c"] {
            assert!(!mutable_image_tag(tag), "{tag}");
        }
    }

    #[test]
    fn deploy_scripts_that_set_an_image_are_named() {
        for (text, marker) in [
            (
                "kubectl set image deployment/api app=$REF",
                Some("kubectl set image"),
            ),
            (
                "helm upgrade api ./chart --set image.tag=$SHA",
                Some("--set image.tag"),
            ),
            ("sed -i \"s/TAG/$SHA/\" k8s/api.yaml", Some("sed")),
            ("yq -i '.image = env(REF)' values.yaml", Some("yq")),
            ("docker build -t api .\ndocker push api", None),
            ("used to tag releases", None),
        ] {
            assert_eq!(image_rewrite(text), marker, "{text}");
        }
        for path in [
            ".github/workflows/deploy.yml",
            "Makefile",
            "scripts/deploy.sh",
            "build/images.mk",
            ".gitlab-ci.yml",
        ] {
            assert!(deploy_script(path), "{path}");
        }
        assert!(!deploy_script("k8s/api.yaml"));
        assert_eq!(image_build_tool("dev/skaffold.yaml"), Some("skaffold.yaml"));
        assert_eq!(image_build_tool("Tiltfile"), Some("Tiltfile"));
        assert_eq!(image_build_tool("k8s/api.yaml"), None);
    }

    #[test]
    fn patches_by_directory_stem_or_kustomization_listing_are_fragments() {
        for path in [
            "config/default/manager_webhook_patch.yaml",
            "config/default/manager_prometheus_metrics_patch.yaml",
            "components/image-controller/production/base/manager_resources_patch.yaml",
            "kubernetes/clusters/home/apps/media/immich/app/patches/cnpg.yaml",
        ] {
            assert!(patch_fragment(None, path), "{path}");
        }
        assert!(!patch_fragment(None, "config/manager/manager.yaml"));
        assert!(!patch_fragment(None, "k8s/dispatcher.yaml"));

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("overlay")).unwrap();
        std::fs::write(
            dir.path().join("overlay/kustomization.yaml"),
            "resources: [../base]\npatchesJson6902:\n- path: ./replicas.yaml\n  target: {kind: Deployment, name: web}\n",
        )
        .unwrap();
        assert!(patch_fragment(Some(dir.path()), "overlay/replicas.yaml"));
        assert!(!patch_fragment(Some(dir.path()), "overlay/service.yaml"));
    }
}
