//! `scan --specs-file` and `--judgments` refuse a file that loads nothing.
//!
//! Every name and value in these fixtures is invented.

use std::path::Path;
use std::process::{Command, Output};

/// A well-formed specs file with two specs in it.
const TWO_SPECS: &str = r#"{"apis":[
    {"type":"example.test/quillkit.Pump","method":"Draw","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.9,"rationale":"Draw waits on the reservoir"},
    {"type":"example.test/quillkit.Pump","method":"Prime","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.9,"rationale":"Prime waits on the valve"}
],"configs":[]}"#;

/// The shape of a whole cache artifact rather than its specs object.
const ARTIFACT_SHAPED: &str = r#"{"schema":7,"content_version":"2031-02-30.quill",
    "specs":{"apis":[]},"judgments":[]}"#;

/// An empty git repository to scan, and a place for the override files.
fn repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("repo")).unwrap();
    let init = Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path().join("repo"))
        .output()
        .expect("git");
    assert!(init.status.success());
    dir
}

fn scan(dir: &Path, extra: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rvl"));
    cmd.arg("scan")
        .arg(dir.join("repo"))
        .env("RVL_CACHE_DIR", dir.join("cache"))
        .env("HOME", dir);
    for (flag, body) in extra {
        let file = dir.join(format!("{}.json", flag.trim_start_matches('-')));
        std::fs::write(&file, body).unwrap();
        cmd.arg(flag).arg(file);
    }
    cmd.output().expect("failed to run rvl")
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn an_artifact_shaped_specs_file_fails_and_names_its_unknown_keys() {
    let dir = repo();
    let out = scan(dir.path(), &[("--specs-file", ARTIFACT_SHAPED)]);
    let all = text(&out);
    assert_eq!(out.status.code(), Some(1), "{all}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("specs-file.json"),
        "names the file: {stderr}"
    );
    assert!(
        stderr.contains("loaded 0 specs"),
        "says the count: {stderr}"
    );
    assert!(
        stderr.contains("unknown top-level keys: content_version, judgments, schema, specs"),
        "lists the unknown keys: {stderr}"
    );
    assert!(!all.contains("specs 0 |"), "must not scan on: {all}");
}

#[test]
fn an_empty_object_specs_file_fails() {
    let dir = repo();
    let out = scan(dir.path(), &[("--specs-file", "{}")]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("loaded 0 specs"), "{}", text(&out));
}

#[test]
fn an_empty_object_judgments_file_fails() {
    let dir = repo();
    let out = scan(
        dir.path(),
        &[("--specs-file", TWO_SPECS), ("--judgments", "{}")],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        stderr.contains("judgments.json"),
        "names the file: {stderr}"
    );
    assert!(
        stderr.contains("loaded 0 judgments"),
        "says the count: {stderr}"
    );
}

#[test]
fn an_empty_array_judgments_file_fails() {
    let dir = repo();
    let out = scan(
        dir.path(),
        &[("--specs-file", TWO_SPECS), ("--judgments", "[]")],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("loaded 0 judgments"), "{}", text(&out));
}

#[test]
fn an_object_judgments_file_names_its_keys() {
    let dir = repo();
    let out = scan(
        dir.path(),
        &[
            ("--specs-file", TWO_SPECS),
            ("--judgments", r#"{"judgments":[],"ledger":"quill"}"#),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("unknown top-level keys: judgments, ledger"),
        "{}",
        text(&out)
    );
}

#[test]
fn a_well_formed_specs_file_loads_and_prints_its_count() {
    let dir = repo();
    let out = scan(dir.path(), &[("--specs-file", TWO_SPECS)]);
    let all = text(&out);
    assert!(out.status.success(), "{all}");
    assert!(all.contains("| specs 2 |"), "{all}");
}

#[test]
fn a_specs_file_with_only_empty_sections_still_loads() {
    let dir = repo();
    let out = scan(
        dir.path(),
        &[("--specs-file", r#"{"apis":[],"configs":[]}"#)],
    );
    let all = text(&out);
    assert!(out.status.success(), "{all}");
    assert!(all.contains("| specs 0 |"), "{all}");
}

#[test]
fn a_specs_file_with_a_comment_key_still_loads() {
    let dir = repo();
    let body = r#"{"_comment":"quill pump seeds","apis":[],"configs":[]}"#;
    let out = scan(dir.path(), &[("--specs-file", body)]);
    assert!(out.status.success(), "{}", text(&out));
}

#[test]
fn a_specs_file_of_comments_alone_fails() {
    let dir = repo();
    let out = scan(dir.path(), &[("--specs-file", r#"{"_comment":"quill"}"#)]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("no spec section"), "{}", text(&out));
}

#[test]
fn a_well_formed_judgments_file_loads() {
    let dir = repo();
    let out = scan(
        dir.path(),
        &[
            ("--specs-file", TWO_SPECS),
            (
                "--judgments",
                r#"[{"api":"example.test/quillkit.Pump.Draw","scope":"runtime","verdict":"surface"}]"#,
            ),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
}
