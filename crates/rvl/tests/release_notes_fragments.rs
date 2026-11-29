//! The release notes of the next release are one file per change under
//! `docs/release-notes.d/`, so two changes never edit the same lines.
//! `ci/collect-release-notes.sh` moves them into `docs/release-notes.md` at a
//! release. Each fragment is one or more `### ` sections, so the collected
//! page keeps its `## <version>` structure.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The crate directory, read at run time. `cargo test` sets CARGO_MANIFEST_DIR
/// for every test process; a binary reused from a shared CARGO_TARGET_DIR still
/// carries the compile-time path of whichever checkout built it, which may be gone.
fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into())
        .into()
}

fn repo_root() -> PathBuf {
    manifest_dir().join("../..")
}

/// The files of `dir`, by name. A release deletes every fragment, and git
/// keeps no empty directory, so a missing `dir` has none.
fn fragments(dir: &Path) -> Vec<(String, String)> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => panic!("{}: {e}", dir.display()),
    };
    let mut out: Vec<(String, String)> = entries
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            (name, text)
        })
        .collect();
    out.sort();
    out
}

/// Why a fragment cannot be collected, or `None` when it can.
fn fragment_problem(name: &str, text: &str) -> Option<String> {
    if !name.ends_with(".md") {
        return Some("is not a .md file".into());
    }
    if !text.starts_with("### ") {
        return Some("does not start with a `### ` heading".into());
    }
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        } else if !fenced && (line.starts_with("# ") || line.starts_with("## ")) {
            return Some(format!("has a heading above `###`: {line}"));
        }
    }
    None
}

#[test]
fn every_fragment_is_a_section_of_the_next_release() {
    let dir = repo_root().join("docs/release-notes.d");
    let problems: Vec<String> = fragments(&dir)
        .iter()
        .filter_map(|(name, text)| fragment_problem(name, text).map(|p| format!("{name} {p}")))
        .collect();
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn the_check_rejects_a_fragment_with_no_section_heading() {
    assert!(fragment_problem("a.md", "### A change\n\n- New: a key.\n").is_none());
    assert!(fragment_problem("a.md", "- New: a key.\n").is_some());
    assert!(fragment_problem("a.md", "## A change\n").is_some());
    assert!(fragment_problem("a.md", "### A change\n\n## 2.0.0\n").is_some());
    assert!(fragment_problem("a.txt", "### A change\n").is_some());
    assert!(fragment_problem("a.md", "### A change\n\n```\n# a comment\n```\n").is_none());
}

/// A section written into `release-notes.md` under the unreleased heading is
/// the shared edit the fragments replace.
#[test]
fn the_unreleased_heading_holds_no_section() {
    let path = repo_root().join("docs/release-notes.md");
    let notes =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let unreleased: Vec<&str> = notes
        .lines()
        .skip_while(|l| !(l.starts_with("## After ") && l.ends_with("(not released yet)")))
        .skip(1)
        .take_while(|l| !l.starts_with("## "))
        .filter(|l| l.starts_with("### "))
        .collect();
    assert!(
        unreleased.is_empty(),
        "move these sections to docs/release-notes.d/: {unreleased:?}"
    );
}

#[test]
fn collecting_moves_the_fragments_under_the_version_heading() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("ci")).unwrap();
    std::fs::create_dir_all(root.join("docs/release-notes.d")).unwrap();
    std::fs::copy(
        repo_root().join("ci/collect-release-notes.sh"),
        root.join("ci/collect-release-notes.sh"),
    )
    .unwrap();
    std::fs::write(
        root.join("docs/release-notes.md"),
        "# Release notes\n\n## After 1.0.0 (not released yet)\n\nA pointer.\n\n\
         ## 1.0.0 (2026-01-01)\n\n### Old\n",
    )
    .unwrap();
    std::fs::write(
        root.join("docs/release-notes.d/b.md"),
        "### B\n\nMinimum: the first release after 1.0.0.\n",
    )
    .unwrap();
    std::fs::write(root.join("docs/release-notes.d/a.md"), "### A\n\n- a\n").unwrap();

    let status = Command::new("bash")
        .arg(root.join("ci/collect-release-notes.sh"))
        .args(["1.1.0", "2026-02-01"])
        .status()
        .unwrap();
    assert!(status.success());

    let notes = std::fs::read_to_string(root.join("docs/release-notes.md")).unwrap();
    assert_eq!(
        notes,
        "# Release notes\n\n## After 1.1.0 (not released yet)\n\nA pointer.\n\n\
         ## 1.1.0 (2026-02-01)\n\n### A\n\n- a\n\n### B\n\nMinimum: 1.1.0.\n\n\
         ## 1.0.0 (2026-01-01)\n\n### Old\n"
    );
    assert!(fragments(&root.join("docs/release-notes.d")).is_empty());
}
