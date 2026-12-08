//! Every finding title a scan of the repository's own test fixtures produces
//! fits the server's limit, so no rule's title can refuse a whole upload.
//!
//! The `fixtures` and `testdata` trees of the workspace are copied into one
//! repository and scanned once per spec set the scan tests use, through the
//! binary; each `--out` row's `description` is the title the upload carries.
//! A rule that lists paths, keys or names puts the list in the row's
//! `detail`, never in its title.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The crate directory, read at run time (see `bare_client_config.rs`).
fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into())
        .into()
}

fn workspace() -> PathBuf {
    manifest_dir().join("..").join("..")
}

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rvl"));
    for k in [
        "RVL_BASE_REF",
        "GITHUB_BASE_REF",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
    ] {
        c.env_remove(k);
    }
    c
}

/// Every `fixtures` or `testdata` directory under `dir`, outermost only,
/// outside build output and hidden directories.
fn fixture_trees(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_dir())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') || name == "target" || name == "node_modules" {
            continue;
        }
        if name == "fixtures" || name == "testdata" {
            out.push(e.path());
        } else {
            fixture_trees(&e.path(), out);
        }
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_tree(&entry.path(), &dest);
        } else if kind.is_file() {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

/// The spec sets the scan tests load with `--specs-file`.
fn spec_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in ["fixtures", "testdata"] {
        for e in std::fs::read_dir(manifest_dir().join("tests").join(dir)).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if name.ends_with(".json") && name.contains("spec") {
                files.push(p);
            }
        }
    }
    files.sort();
    files
}

#[test]
fn every_finding_title_of_a_fixture_scan_fits_the_upload_limit() {
    let root = workspace();
    let mut trees = Vec::new();
    fixture_trees(&root, &mut trees);
    assert!(
        !trees.is_empty(),
        "no fixture trees under {}",
        root.display()
    );

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    for t in &trees {
        copy_tree(t, &repo.join(t.strip_prefix(&root).unwrap()));
    }

    let specs = spec_files();
    assert!(!specs.is_empty(), "no spec sets under tests/");
    let mut titles = 0;
    for spec in &specs {
        let out_path = dir.path().join("out.json");
        let _ = std::fs::remove_file(&out_path);
        let out = bin()
            .arg("scan")
            .arg(&repo)
            .arg("--specs-file")
            .arg(spec)
            .arg("--out")
            .arg(&out_path)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl");
        assert!(
            out_path.is_file(),
            "{}: scan wrote no --out document: {}\n{}",
            spec.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        for f in doc["findings"].as_array().expect("a findings array") {
            let title = f["description"].as_str().expect("a description");
            assert!(
                title.len() <= rvl_core::MAX_FINDING_TITLE_BYTES,
                "{}: {} title of {} bytes: {title}",
                spec.display(),
                f["class"],
                title.len()
            );
            titles += 1;
        }
    }
    assert!(titles > 0, "the fixture scans produced no finding to check");
}
