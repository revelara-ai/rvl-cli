//! The version of each package a repository locks.
//!
//! A library default is measured at one exact version
//! ([`rvl_spec::VersionedDefaultBound`]), so applying it needs the version
//! the scanned repository actually runs. This reads it from the files that
//! name one exactly:
//!
//!   * Python packages: `uv.lock`, `poetry.lock`, `Pipfile.lock`, and
//!     `requirements*.txt` lines pinned with `==`.
//!   * Go modules: `go.mod` require lines. `go.sum` is not read for this: it
//!     holds hashes of every version the build considered, not the one it
//!     selected, which `go.mod` lists.
//!   * The Python standard library, as `std` at the CPython minor: from
//!     `.python-version`, a `python` base image tag in a Dockerfile, or a
//!     `requires-python` that names one minor.
//!   * The Go standard library, as `std` at the full release: the `go.mod`
//!     toolchain line, or the go directive when it names a full release.
//!
//! `go.mod`, Dockerfiles and `pyproject.toml` are read through the
//! dependency-manifest retriever ([`crate::dep_manifests`]), and
//! requirements files through its line reader, so no file is parsed two ways.
//!
//! Every version found for a package is kept. Two different ones are
//! [`LockedVersion::Several`]: the repository runs more than one, and no
//! single measured default is the one its calls get.

use crate::dep_manifests::{requirement_lines, DepManifests};
use crate::{ConfigRetriever, Resolution};
use rvl_spec::LockedVersion;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The package name the standard library is keyed on.
pub const STD: &str = "std";

/// Whose lockfiles name a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ecosystem {
    Python,
    Go,
}

impl Ecosystem {
    /// The ecosystem of a source file, from its extension. `None` for a
    /// language whose lockfiles are not read, so its version is unknown.
    pub fn of_path(path: &str) -> Option<Self> {
        let file = path.split(':').next().unwrap_or(path);
        match file.rsplit_once('.').map(|(_, ext)| ext) {
            Some("py" | "pyi") => Some(Ecosystem::Python),
            Some("go") => Some(Ecosystem::Go),
            _ => None,
        }
    }
}

/// The versions a repository locks, per package.
#[derive(Debug, Default)]
pub struct LockedVersions {
    found: BTreeMap<(Ecosystem, String), BTreeSet<String>>,
}

impl LockedVersions {
    /// Read every lockfile and manifest under `root` that names a version,
    /// over the config lane's walk (gitignored and vendored trees left out).
    pub fn read(root: &Path) -> Self {
        let mut out = LockedVersions::default();
        for entry in crate::walk(root).flatten() {
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                continue;
            }
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            if !out.reads(&rel) {
                continue;
            }
            if let Ok(contents) = std::fs::read_to_string(path) {
                out.add_file(&rel, &contents);
            }
        }
        out
    }

    /// The locked version of `package`. Python names compare normalized
    /// (`Google_GenAI` is `google-genai`); Go module paths compare exactly.
    pub fn get(&self, ecosystem: Ecosystem, package: &str) -> LockedVersion {
        match self.found.get(&(ecosystem, key(ecosystem, package))) {
            None => LockedVersion::Unknown,
            Some(v) if v.len() == 1 => LockedVersion::One(v.iter().next().cloned().unwrap()),
            Some(v) => LockedVersion::Several(v.iter().cloned().collect()),
        }
    }

    /// Whether `rel` is a file this reader takes a version from.
    fn reads(&self, rel: &str) -> bool {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        matches!(
            name,
            "uv.lock" | "poetry.lock" | "Pipfile.lock" | ".python-version"
        ) || DepManifests.matches(rel)
    }

    /// Take the versions one file names.
    pub fn add_file(&mut self, rel: &str, contents: &str) {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        match name {
            "uv.lock" | "poetry.lock" => self.toml_lock(contents),
            "Pipfile.lock" => self.pipfile_lock(contents),
            ".python-version" => {
                if let Some(minor) = contents
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty() && !l.starts_with('#'))
                    .and_then(python_minor)
                {
                    self.add(Ecosystem::Python, STD, &minor);
                }
            }
            "go.mod" => {
                self.go_requires(contents);
                self.manifest_versions(rel, contents);
            }
            _ if name.starts_with("requirements") && name.ends_with(".txt") => {
                for line in requirement_lines(contents) {
                    if let Some((package, version)) = requirement_pin(&line) {
                        self.add(Ecosystem::Python, package, version);
                    }
                }
            }
            _ if DepManifests.matches(rel) => self.manifest_versions(rel, contents),
            _ => {}
        }
    }

    fn add(&mut self, ecosystem: Ecosystem, package: &str, version: &str) {
        self.found
            .entry((ecosystem, key(ecosystem, package)))
            .or_default()
            .insert(version.to_string());
    }

    /// `[[package]]` tables with a `name` and a `version`: the shape uv and
    /// poetry both write.
    fn toml_lock(&mut self, contents: &str) {
        let Ok(doc) = contents.parse::<toml::Table>() else {
            return;
        };
        let Some(packages) = doc.get("package").and_then(|p| p.as_array()) else {
            return;
        };
        for p in packages {
            if let (Some(name), Some(version)) = (
                p.get("name").and_then(|v| v.as_str()),
                p.get("version").and_then(|v| v.as_str()),
            ) {
                self.add(Ecosystem::Python, name, version);
            }
        }
    }

    /// `{"default": {"requests": {"version": "==2.31.0"}}, "develop": ...}`.
    fn pipfile_lock(&mut self, contents: &str) {
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(contents) else {
            return;
        };
        for section in ["default", "develop"] {
            let Some(packages) = doc.get(section).and_then(|s| s.as_object()) else {
                continue;
            };
            for (name, p) in packages {
                if let Some(version) = p
                    .get("version")
                    .and_then(|v| v.as_str())
                    .and_then(|v| v.strip_prefix("=="))
                {
                    self.add(Ecosystem::Python, name, version.trim());
                }
            }
        }
    }

    /// `require path version` lines, single and in a block. A module a
    /// `replace` names is left out: the code that runs is the replacement's,
    /// whose version the require line does not give.
    fn go_requires(&mut self, contents: &str) {
        let mut requires: Vec<(String, String)> = Vec::new();
        let mut replaced: BTreeSet<String> = BTreeSet::new();
        let mut block: Option<&str> = None;
        for raw in contents.lines() {
            let line = raw.split("//").next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let body = match block {
                Some(_) if line == ")" => {
                    block = None;
                    continue;
                }
                Some(b) => Some((b, line)),
                None => match line.split_once(char::is_whitespace) {
                    Some((verb @ ("require" | "replace"), rest)) if rest.trim() == "(" => {
                        block = Some(verb);
                        continue;
                    }
                    Some((verb @ ("require" | "replace"), rest)) => Some((verb, rest.trim())),
                    _ => None,
                },
            };
            let Some((verb, body)) = body else { continue };
            let mut fields = body.split_whitespace();
            let (Some(path), Some(second)) = (fields.next(), fields.next()) else {
                continue;
            };
            if verb == "require" {
                requires.push((path.to_string(), second.to_string()));
            } else {
                replaced.insert(path.to_string());
            }
        }
        for (path, version) in requires {
            if !replaced.contains(&path) {
                self.add(Ecosystem::Go, &path, &version);
            }
        }
    }

    /// The standard library versions the dependency-manifest retriever reads:
    /// the go.mod toolchain and go directive, a Dockerfile's base images, and
    /// pyproject's requires-python.
    fn manifest_versions(&mut self, rel: &str, contents: &str) {
        let got = DepManifests.retrieve(rel, contents, "");
        fn authored<'a>(
            got: &'a crate::Retrieved,
            key: &'a str,
        ) -> impl Iterator<Item = &'a crate::ConfigPacket> {
            got.packets
                .iter()
                .filter(move |p| p.key == key && p.resolution == Resolution::AsAuthored)
        }
        let toolchain = authored(&got, "go_mod.toolchain")
            .filter_map(|p| p.resolved_value.as_deref())
            .find(|v| go_release(v.strip_prefix("go").unwrap_or("")));
        let directive = authored(&got, "go_mod.go")
            .filter_map(|p| p.resolved_value.as_deref())
            .find(|v| go_release(v))
            .map(|v| format!("go{v}"));
        if let Some(release) = toolchain.map(str::to_string).or(directive) {
            self.add(Ecosystem::Go, STD, &release);
        }
        for p in authored(&got, "dockerfile.base_image_pin") {
            let image = p
                .provenance
                .last()
                .and_then(|s| s.key_path.strip_prefix("FROM "));
            if let Some(minor) = image.and_then(python_image_minor) {
                self.add(Ecosystem::Python, STD, &minor);
            }
        }
        for p in authored(&got, "pyproject.requires_python") {
            if let Some(minor) = p.resolved_value.as_deref().and_then(single_minor) {
                self.add(Ecosystem::Python, STD, &minor);
            }
        }
    }
}

/// The map key of a package: PEP 503's normalized name for Python, so
/// `Google_GenAI` and `google-genai` are one package.
fn key(ecosystem: Ecosystem, package: &str) -> String {
    match ecosystem {
        Ecosystem::Go => package.to_string(),
        Ecosystem::Python => {
            let mut out = String::with_capacity(package.len());
            let mut sep = false;
            for c in package.trim().chars() {
                if matches!(c, '-' | '_' | '.') {
                    sep = true;
                } else {
                    if sep && !out.is_empty() {
                        out.push('-');
                    }
                    sep = false;
                    out.push(c.to_ascii_lowercase());
                }
            }
            out
        }
    }
}

/// `name[extras]==1.2.3 ; marker --hash=...` as (name, version). A line with
/// any other specifier, several specifiers, a wildcard or a URL pins nothing
/// exactly.
fn requirement_pin(line: &str) -> Option<(&str, &str)> {
    let req = line.split(';').next()?;
    let req = req.split(" --").next()?.trim();
    if req.contains("://") || req.contains('@') || req.contains(',') {
        return None;
    }
    let (name, version) = req.split_once("==")?;
    let version = version.trim();
    if version.is_empty()
        || version.starts_with('=')
        || version.contains('*')
        || version.contains(char::is_whitespace)
    {
        return None;
    }
    let name = name.split('[').next()?.trim();
    (!name.is_empty()).then_some((name, version))
}

/// The `X.Y` minor of a CPython version written `X.Y` or `X.Y.Z`.
fn python_minor(v: &str) -> Option<String> {
    let mut parts = v.trim().split('.');
    let major = parts.next().filter(|p| is_number(p))?;
    let minor = parts.next().filter(|p| is_number(p))?;
    match parts.next() {
        None => Some(format!("{major}.{minor}")),
        Some(patch) if is_number(patch) && parts.next().is_none() => {
            Some(format!("{major}.{minor}"))
        }
        _ => None,
    }
}

/// The minor of a `python` base image: `python:3.14-slim`,
/// `docker.io/library/python:3.14.2@sha256:...`. Another image, or a tag
/// without a minor (`python:3`, `python:latest`), names none.
fn python_image_minor(image: &str) -> Option<String> {
    let image = image.split('@').next()?;
    let last = image.rsplit('/').next()?;
    let (repo, tag) = last.split_once(':')?;
    if repo != "python" {
        return None;
    }
    let version = tag.split('-').next()?;
    python_minor(version)
}

/// The one CPython minor a requires-python names, or `None` when it allows
/// more than one: `==3.14`, `==3.14.*`, `==3.14.2`, `~=3.14.0`, or
/// `>=3.14,<3.15`.
fn single_minor(spec: &str) -> Option<String> {
    let parts: Vec<&str> = spec.split(',').map(str::trim).collect();
    match parts.as_slice() {
        [one] => {
            if let Some(v) = one.strip_prefix("==") {
                python_minor(v.trim().strip_suffix(".*").unwrap_or(v.trim()))
            } else if let Some(v) = one.strip_prefix("~=") {
                // ~=3.14.0 allows 3.14.x only; ~=3.14 allows every 3.x.
                let v = v.trim();
                (v.split('.').count() == 3)
                    .then(|| python_minor(v))
                    .flatten()
            } else {
                None
            }
        }
        [a, b] => {
            let (lo, hi) = match (a.strip_prefix(">="), b.strip_prefix('<')) {
                (Some(lo), Some(hi)) => (lo, hi),
                _ => (b.strip_prefix(">=")?, a.strip_prefix('<')?),
            };
            if hi.starts_with('=') {
                return None;
            }
            let lo = python_minor(lo.trim())?;
            let (major, minor) = lo.split_once('.')?;
            let next = format!("{major}.{}", minor.parse::<u32>().ok()? + 1);
            (python_minor(hi.trim())? == next && is_minor_floor(hi.trim())).then_some(lo)
        }
        _ => None,
    }
}

/// Whether an upper bound is the bare start of a minor (`3.15`, `3.15.0`),
/// so `<` it excludes the whole next minor and nothing below it.
fn is_minor_floor(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    match parts.as_slice() {
        [_, _] => true,
        [_, _, patch] => *patch == "0",
        _ => false,
    }
}

/// A full Go release, `1.26.8`: three numeric parts. `1.26` names a language
/// version, not a release.
fn go_release(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| is_number(p))
}

fn is_number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(files: &[(&str, &str)]) -> LockedVersions {
        let dir = tempfile::tempdir().unwrap();
        for (rel, contents) in files {
            let path = dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        LockedVersions::read(dir.path())
    }

    fn one(v: &str) -> LockedVersion {
        LockedVersion::One(v.to_string())
    }

    #[test]
    fn python_lockfiles_name_exact_versions() {
        let got = read(&[
            (
                "uv.lock",
                "version = 1\n[[package]]\nname = \"sdk\"\nversion = \"3.1.0\"\n",
            ),
            (
                "svc/poetry.lock",
                "[[package]]\nname = \"Google_GenAI\"\nversion = \"1.2.0\"\n",
            ),
            (
                "worker/Pipfile.lock",
                r#"{"default":{"psycopg":{"version":"==3.2.1"}},"develop":{}}"#,
            ),
            (
                "requirements-dev.txt",
                "# tools\nhttpx[http2]==0.27.0 ; python_version >= \"3.10\"\n\
                 ranged>=1.0\nwild==1.*\n-r base.txt\n",
            ),
        ]);
        assert_eq!(got.get(Ecosystem::Python, "sdk"), one("3.1.0"));
        assert_eq!(got.get(Ecosystem::Python, "google-genai"), one("1.2.0"));
        assert_eq!(got.get(Ecosystem::Python, "psycopg"), one("3.2.1"));
        assert_eq!(got.get(Ecosystem::Python, "httpx"), one("0.27.0"));
        assert_eq!(got.get(Ecosystem::Python, "ranged"), LockedVersion::Unknown);
        assert_eq!(got.get(Ecosystem::Python, "wild"), LockedVersion::Unknown);
        // A Python name is not a Go module.
        assert_eq!(got.get(Ecosystem::Go, "sdk"), LockedVersion::Unknown);
    }

    #[test]
    fn two_locked_versions_of_one_package_are_both_kept() {
        let got = read(&[
            (
                "a/uv.lock",
                "[[package]]\nname = \"sdk\"\nversion = \"3.1.0\"\n",
            ),
            ("b/requirements.txt", "sdk==3.2.0\n"),
            ("c/requirements.txt", "sdk==3.1.0\n"),
        ]);
        assert_eq!(
            got.get(Ecosystem::Python, "sdk"),
            LockedVersion::Several(vec!["3.1.0".into(), "3.2.0".into()])
        );
    }

    #[test]
    fn go_mod_requires_and_the_toolchain() {
        let got = read(&[(
            "go.mod",
            "module example.com/app\n\ngo 1.26\n\ntoolchain go1.26.8\n\n\
             require github.com/jackc/pgx/v4 v4.18.3\n\
             require (\n\tgolang.org/x/net v0.30.0 // indirect\n\texample.com/forked v1.0.0\n)\n\
             replace example.com/forked => ../forked\n",
        )]);
        assert_eq!(
            got.get(Ecosystem::Go, "github.com/jackc/pgx/v4"),
            one("v4.18.3")
        );
        assert_eq!(got.get(Ecosystem::Go, "golang.org/x/net"), one("v0.30.0"));
        assert_eq!(
            got.get(Ecosystem::Go, "example.com/forked"),
            LockedVersion::Unknown
        );
        assert_eq!(got.get(Ecosystem::Go, STD), one("go1.26.8"));
        assert_eq!(got.get(Ecosystem::Python, STD), LockedVersion::Unknown);
    }

    #[test]
    fn the_go_directive_names_the_standard_library_only_as_a_full_release() {
        let full = read(&[("go.mod", "module m\n\ngo 1.26.8\n")]);
        assert_eq!(full.get(Ecosystem::Go, STD), one("go1.26.8"));
        let language = read(&[("go.mod", "module m\n\ngo 1.26\n")]);
        assert_eq!(language.get(Ecosystem::Go, STD), LockedVersion::Unknown);
    }

    #[test]
    fn the_python_minor_from_python_version() {
        let got = read(&[(".python-version", "3.14.2\n")]);
        assert_eq!(got.get(Ecosystem::Python, STD), one("3.14"));
        let other = read(&[(".python-version", "pypy3.10\n")]);
        assert_eq!(other.get(Ecosystem::Python, STD), LockedVersion::Unknown);
    }

    #[test]
    fn the_python_minor_from_a_dockerfile_base_image() {
        let got = read(&[(
            "Dockerfile",
            "ARG BASE=python:3.14-slim\nFROM ${BASE} AS build\nFROM build\n\
             FROM docker.io/library/python:3.14.2@sha256:abc\nFROM alpine:3.20\n",
        )]);
        assert_eq!(got.get(Ecosystem::Python, STD), one("3.14"));
        let major_only = read(&[("Dockerfile", "FROM python:3\n")]);
        assert_eq!(
            major_only.get(Ecosystem::Python, STD),
            LockedVersion::Unknown
        );
    }

    #[test]
    fn requires_python_counts_only_when_it_names_one_minor() {
        for (spec, want) in [
            ("==3.14.*", Some("3.14")),
            ("~=3.14.0", Some("3.14")),
            (">=3.14,<3.15", Some("3.14")),
            (">=3.10", None),
            ("~=3.14", None),
            (">=3.13,<3.15", None),
        ] {
            assert_eq!(single_minor(spec).as_deref(), want, "{spec}");
        }
        let got = read(&[(
            "pyproject.toml",
            "[project]\nname = \"app\"\nrequires-python = \"==3.13.*\"\n",
        )]);
        assert_eq!(got.get(Ecosystem::Python, STD), one("3.13"));
    }

    #[test]
    fn the_ecosystem_of_a_site() {
        assert_eq!(Ecosystem::of_path("app/x.py:12"), Some(Ecosystem::Python));
        assert_eq!(Ecosystem::of_path("cmd/main.go:3"), Some(Ecosystem::Go));
        assert_eq!(Ecosystem::of_path("web/a.ts:1"), None);
    }
}
