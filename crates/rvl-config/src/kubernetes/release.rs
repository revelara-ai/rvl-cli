//! The release facts of a workload: whether a rollout can be repeated and
//! undone as committed.
//!
//!   * `container.image.tag-mutable` (a Deployment or StatefulSet
//!     container): `true` when the image carries no digest and its tag
//!     names a moving line of builds
//!     ([`crate::non_production::mutable_image_tag`]) or is absent (the
//!     platform pulls `latest`), else `false`. The same manifest then runs
//!     whatever image was pushed last, and re-applying an older commit
//!     does not bring the older image back.
//!   * `workload.revision-history-limit` (an `apps/*` Deployment): the
//!     authored `spec.revisionHistoryLimit`, else the documented default
//!     `10`. It counts the old ReplicaSets kept for `kubectl rollout undo`;
//!     `0` keeps none to undo to.
//!
//! Both are judged only of a workload deployed as committed. A packet of
//! either key is carried [`crate::UNDECIDED_PREFIX`] and the reason when:
//!
//!   * the file's path, the object's name or its namespace holds a
//!     non-production token ([`crate::non_production::release_token`]);
//!   * the scanned repository is named as sample or teaching material
//!     ([`crate::non_production::release_root_token`]), or the file lies in
//!     a numbered lesson directory ([`crate::non_production::lesson_dir`]);
//!   * the file lies in a Helm chart (a `Chart.yaml` at or above it): the
//!     values a release sets are not the committed ones;
//!   * the file does not parse, or is a kustomize patch fragment, or the
//!     Deployment has no containers (a fragment another file completes).
//!
//! The image fact is also undecided when the image name has no `/` (a
//! library image, or a name a code generator leaves for a build to fill
//! in), is a placeholder ([`crate::non_production::placeholder_image`]),
//! is named by a kustomization's `images` (an overlay sets its tag), when a
//! CI file, Makefile or script of the repository sets images at deploy
//! time ([`crate::non_production::image_rewrite`]) or a build tool that
//! does so is configured, and when there is no repository root to read.

use crate::non_production as np;
use crate::{ConfigPacket, Retrieved};
use serde_yaml::Value;
use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::path::Path;

/// Whether a workload container's image rides a tag that moves.
pub(super) const TAG_MUTABLE_KEY: &str = "container.image.tag-mutable";

/// How many old revisions a Deployment keeps to roll back to.
pub(super) const REVISION_HISTORY_KEY: &str = "workload.revision-history-limit";

/// The documented default of `spec.revisionHistoryLimit`.
pub(super) const REVISION_HISTORY_DEFAULT: &str = "10";

/// What the image fact reads beyond one document: the kustomization image
/// names and whether anything sets images at deploy time. Built once per
/// scan, and walked on the first image that asks.
pub(crate) struct RepoFacts<'a> {
    root: Option<&'a Path>,
    scan: OnceCell<Scan>,
}

struct Scan {
    /// Every `images[].name` of every kustomization of the repository.
    kustomize_images: BTreeSet<String>,
    /// What sets images at deploy time, and in which file.
    rewrite: Option<String>,
}

impl<'a> RepoFacts<'a> {
    pub(crate) fn new(root: Option<&'a Path>) -> Self {
        Self {
            root,
            scan: OnceCell::new(),
        }
    }

    fn scan(&self, root: &Path) -> &Scan {
        self.scan.get_or_init(|| {
            let mut scan = Scan {
                kustomize_images: BTreeSet::new(),
                rewrite: None,
            };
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
                .collect();
            // The file a reason names must not depend on directory order.
            files.sort();
            for (rel, path) in files {
                let name = rel.rsplit('/').next().unwrap_or(&rel);
                if matches!(
                    name,
                    "kustomization.yaml" | "kustomization.yml" | "Kustomization"
                ) {
                    scan.kustomize_images.extend(kustomization_images(&path));
                    continue;
                }
                if scan.rewrite.is_some() {
                    continue;
                }
                if let Some(tool) = np::image_build_tool(&rel) {
                    scan.rewrite = Some(format!("{tool} builds and sets the images ({rel})"));
                } else if np::deploy_script(&rel) {
                    let marker = std::fs::read_to_string(&path)
                        .ok()
                        .and_then(|text| np::image_rewrite(&text));
                    if let Some(marker) = marker {
                        scan.rewrite = Some(format!("{rel} sets the image at deploy ({marker})"));
                    }
                }
            }
            scan
        })
    }

    /// Why the image fact of `image` is not judged, or `None` when it is.
    pub(super) fn image_abstain(&self, image: &str) -> Option<String> {
        let name = super::kustomize::image_name(image);
        if !name.contains('/') {
            return Some(
                "the image name has no registry path: a library image or a name a build fills in"
                    .into(),
            );
        }
        if let Some(marker) = np::placeholder_image(name) {
            return Some(format!("placeholder image name ({marker})"));
        }
        let Some(root) = self.root else {
            return Some(
                "the repository was not read: whether a deploy sets the image is unknown".into(),
            );
        };
        let scan = self.scan(root);
        if scan.kustomize_images.contains(name) {
            return Some("a kustomization's images entry sets this image's tag".into());
        }
        scan.rewrite.clone()
    }
}

/// The `images[].name` entries of the kustomization at `path`.
fn kustomization_images(path: &Path) -> Vec<String> {
    let Some(doc) = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_yaml::from_str::<Value>(&text).ok())
    else {
        return Vec::new();
    };
    doc.get("images")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

/// Whether `image` rides a moving tag: no digest, and a tag that is absent
/// or one of [`crate::non_production::MUTABLE_IMAGE_TAGS`].
pub(super) fn tag_mutable(image: &str) -> bool {
    if image.contains('@') {
        return false;
    }
    let name = super::kustomize::image_name(image);
    match image[name.len()..].strip_prefix(':') {
        Some(tag) => np::mutable_image_tag(tag),
        None => true,
    }
}

/// Why the release facts of the object `doc` are not judged: its name or
/// namespace holds a non-production token.
pub(super) fn object_abstain(doc: &Value) -> Option<String> {
    ["name", "namespace"].into_iter().find_map(|field| {
        let value = doc.get("metadata")?.get(field)?.as_str()?;
        np::release_token(value).map(|t| format!("non-production {field}: {t}"))
    })
}

/// Why the release facts anchored to the file at `rel_path` are not
/// judged, or `None` when they are.
fn file_abstain(root: Option<&Path>, rel_path: &str) -> Option<String> {
    if let Some(token) = np::release_path_token(rel_path) {
        return Some(format!("non-production path: {token}"));
    }
    if let Some(token) = root.and_then(np::release_root_token) {
        return Some(format!("non-production repository: {token}"));
    }
    if let Some(segment) = np::lesson_dir(rel_path) {
        return Some(format!("a numbered lesson directory: {segment}"));
    }
    if root.is_some_and(|root| in_chart(root, rel_path)) {
        return Some("a Helm chart file: the release sets its values".into());
    }
    if np::patch_fragment(root, rel_path) {
        return Some(np::FRAGMENT_REASON.into());
    }
    None
}

/// Whether a `Chart.yaml` lies in the directory of `rel_path` or above it.
fn in_chart(root: &Path, rel_path: &str) -> bool {
    let mut dir = rel_path.rsplit_once('/').map_or("", |(d, _)| d);
    loop {
        let here = root.join(dir);
        if here.join("Chart.yaml").is_file() || here.join("Chart.yml").is_file() {
            return true;
        }
        match dir.rsplit_once('/') {
            Some((up, _)) => dir = up,
            None if !dir.is_empty() => dir = "",
            None => return false,
        }
    }
}

fn release_key(p: &ConfigPacket) -> bool {
    p.format == "kubernetes" && (p.key == TAG_MUTABLE_KEY || p.key == REVISION_HISTORY_KEY)
}

/// Carry the release facts of `got` undecided where their file says they
/// are not deployed as committed (see the module).
pub(super) fn undecide_files(root: Option<&Path>, got: &mut Retrieved) {
    let unparseable = got.unparseable > 0;
    for p in got.packets.iter_mut().filter(|p| release_key(p)) {
        let why = if unparseable {
            Some("the file does not parse as YAML".to_string())
        } else {
            file_abstain(root, &p.file_path)
        };
        if let Some(why) = why {
            np::undecide(p, &why);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_moving_or_absent_tag_is_mutable_and_a_digest_never_is() {
        for image in [
            "ghcr.io/acme/api:latest",
            "ghcr.io/acme/api:main",
            "ghcr.io/acme/api:Nightly",
            "ghcr.io/acme/api",
            "registry.io:5000/acme/api",
        ] {
            assert!(tag_mutable(image), "{image}");
        }
        for image in [
            "ghcr.io/acme/api:v1.2.3",
            "ghcr.io/acme/api:latest@sha256:abcd",
            "registry.io:5000/acme/api:2024.1",
        ] {
            assert!(!tag_mutable(image), "{image}");
        }
    }

    #[test]
    fn a_library_or_placeholder_image_abstains_without_reading_the_repo() {
        let facts = RepoFacts::new(None);
        for image in [
            "nginx:latest",
            "controller:latest",
            "example.com/acme/api:latest",
            "<registry>/api:latest",
        ] {
            assert!(facts.image_abstain(image).is_some(), "{image}");
        }
        let why = facts.image_abstain("ghcr.io/acme/api:latest").unwrap();
        assert!(why.contains("not read"), "{why}");
    }

    fn repo(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (rel, text) in files {
            let path = dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        dir
    }

    #[test]
    fn a_kustomization_image_or_a_deploy_rewrite_abstains() {
        let dir = repo(&[(
            "deploy/overlays/prod/kustomization.yaml",
            "resources: [../../base]\nimages:\n  - name: ghcr.io/acme/api\n    newTag: v2\n",
        )]);
        let facts = RepoFacts::new(Some(dir.path()));
        assert!(facts.image_abstain("ghcr.io/acme/api:latest").is_some());
        assert_eq!(facts.image_abstain("ghcr.io/acme/web:latest"), None);

        for (rel, text) in [
            (
                ".github/workflows/deploy.yml",
                "run: kubectl set image deployment/api api=$REF",
            ),
            (
                "Makefile",
                "deploy:\n\tsed -i \"s|image: .*|image: $(REF)|\" k8s/api.yaml\n",
            ),
            (
                "scripts/release.sh",
                "yq -i '.spec.template.spec.containers[0].image = env(REF)' k8s/api.yaml\n",
            ),
            (
                "skaffold.yaml",
                "apiVersion: skaffold/v4beta6\nkind: Config\n",
            ),
        ] {
            let dir = repo(&[(rel, text)]);
            let facts = RepoFacts::new(Some(dir.path()));
            let why = facts.image_abstain("ghcr.io/acme/api:latest");
            assert!(
                why.as_deref().is_some_and(|w| w.contains(rel)),
                "{rel}: {why:?}"
            );
        }
        let dir = repo(&[("Makefile", "build:\n\tcargo build\n")]);
        assert_eq!(
            RepoFacts::new(Some(dir.path())).image_abstain("ghcr.io/acme/api:latest"),
            None
        );
    }

    #[test]
    fn a_file_in_a_chart_a_lesson_or_a_numbered_environment_abstains() {
        let dir = repo(&[("charts/api/Chart.yaml", "name: api\n")]);
        let root = Some(dir.path());
        for rel in [
            "charts/api/manifests/deploy.yaml",
            "course/day-2/deploy.yaml",
            "envs/dev2/api/deployment.yaml",
            "clusters/stg1/api.yaml",
            "config/default/manager_patch.yaml",
        ] {
            assert!(file_abstain(root, rel).is_some(), "{rel}");
        }
        for rel in ["envs/prd/api/deployment.yaml", "k8s/01-api.yaml"] {
            assert_eq!(file_abstain(root, rel), None, "{rel}");
        }
    }
}
