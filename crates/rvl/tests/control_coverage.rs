//! Which controls `rvl scan` is proven to report, one control at a time.
//!
//! A control reaches the `--out` document by one of three paths: a finding
//! that names it, a `config_sites` row the config lane decided, or a
//! `structure` verdict. Most tests pin one lane on one fixture, so a lane
//! can stop reporting a control and every other test still passes. This one
//! lists every control in `tests/fixtures/control_coverage/controls.json`
//! and scans, through the binary, the fixture trees beside it:
//!
//! - a `proven` control's `violates/` tree must report it as violated on
//!   the path the manifest names, and its `satisfies/` tree, when there is
//!   one, must not report it as violated anywhere;
//! - an `unproven` control's note says why, and any tree it has must not
//!   report it as violated: a control that starts working fails here until
//!   the manifest calls it proven.
//!
//! A config-lane control names its test-grade specs file in `specs`; every
//! other scan runs with no config specs.

use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Every control the manifest must list, each exactly once.
const CONTROLS: &[&str] = &[
    "RC-001", "RC-002", "RC-003", "RC-004", "RC-006", "RC-012", "RC-013", "RC-014", "RC-015",
    "RC-016", "RC-017", "RC-018", "RC-019", "RC-020", "RC-022", "RC-023", "RC-024", "RC-026",
    "RC-027", "RC-028", "RC-030", "RC-032", "RC-033", "RC-034", "RC-036", "RC-040", "RC-041",
    "RC-042", "RC-043", "RC-044", "RC-045", "RC-046", "RC-047", "RC-048", "RC-049", "RC-050",
    "RC-051", "RC-052", "RC-053", "RC-054", "RC-055", "RC-056", "RC-057", "RC-058", "RC-059",
    "RC-060", "RC-061", "RC-062", "RC-063", "RC-064", "RC-066", "RC-067", "RC-069", "RC-070",
    "RC-071", "RC-072", "RC-073", "RC-074", "RC-075", "RC-076", "RC-077", "RC-078", "RC-079",
];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Proven,
    Unproven,
}

/// Where a control shows in the `--out` document.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Lane {
    Finding,
    Config,
    Structure,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    control: String,
    status: Status,
    path: Option<Lane>,
    note: String,
    /// The specs file, relative to `tests/fixtures`.
    #[serde(default)]
    specs: Option<String>,
}

/// The crate directory, read at run time (see `bare_client_config.rs`).
fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into())
        .into()
}

fn fixtures() -> PathBuf {
    manifest_dir().join("tests").join("fixtures")
}

fn coverage_dir() -> PathBuf {
    fixtures().join("control_coverage")
}

fn load_manifest() -> Vec<Entry> {
    let path = coverage_dir().join("controls.json");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// Copy the fixture tree into `to`, so the scan reads a repo of its own and
/// writes nothing into the checkout.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

/// Scan a copy of `tree` with `specs` (no config specs when `None`) and
/// return the `--out` document, or why there is none.
fn scan(tree: &Path, specs: Option<&str>) -> Result<serde_json::Value, String> {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    copy_tree(tree, &repo);
    let specs = match specs {
        Some(rel) => fixtures().join(rel),
        None => {
            let empty = dir.path().join("specs.json");
            std::fs::write(&empty, r#"{"config_keys": []}"#).unwrap();
            empty
        }
    };
    let out_path = dir.path().join("out.json");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rvl"));
    for k in [
        "RVL_BASE_REF",
        "GITHUB_BASE_REF",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
    ] {
        cmd.env_remove(k);
    }
    let out = cmd
        .arg("scan")
        .arg(&repo)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("HOME", dir.path().join("home"))
        .env("RVL_OFFLINE", "1")
        // The call-site helpers are not part of this test: a tree with
        // source files is scanned by the lanes that need none.
        .env("RVL_ALLOW_MISSING_HELPERS", "1")
        .output()
        .expect("failed to run rvl");
    let text = std::fs::read_to_string(&out_path).map_err(|_| {
        format!(
            "scan wrote no --out document: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    serde_json::from_str(&text).map_err(|e| format!("--out is not JSON: {e}"))
}

fn rows<'a>(
    doc: &'a serde_json::Value,
    field: &str,
) -> impl Iterator<Item = &'a serde_json::Value> {
    doc[field].as_array().into_iter().flatten()
}

/// Whether `doc` reports `control` as violated on `lane`.
fn violated_on(doc: &serde_json::Value, control: &str, lane: Lane) -> bool {
    match lane {
        Lane::Finding => rows(doc, "findings").any(|f| f["control"] == control),
        Lane::Config => {
            rows(doc, "config_sites").any(|r| r["control"] == control && r["verdict"] == "violates")
        }
        Lane::Structure => {
            let class = format!("repo_structure.{control}");
            rows(doc, "structure")
                .any(|s| s["class"] == class.as_str() && s["verdict"] == "violates")
        }
    }
}

/// Whether `doc` reports `control` as violated on any lane.
fn violated(doc: &serde_json::Value, control: &str) -> bool {
    [Lane::Finding, Lane::Config, Lane::Structure]
        .into_iter()
        .any(|lane| violated_on(doc, control, lane))
}

/// What `doc` says of `control`, for a failure message.
fn mentions(doc: &serde_json::Value, control: &str) -> String {
    let class = format!("repo_structure.{control}");
    let found: Vec<String> = rows(doc, "findings")
        .filter(|f| f["control"] == control)
        .chain(rows(doc, "config_sites").filter(|r| r["control"] == control))
        .chain(rows(doc, "structure").filter(|s| s["class"] == class.as_str()))
        .map(|v| v.to_string())
        .collect();
    if found.is_empty() {
        "nothing".into()
    } else {
        found.join("\n  ")
    }
}

#[test]
fn the_manifest_lists_every_control_once() {
    let manifest = load_manifest();
    let mut listed: Vec<&str> = manifest.iter().map(|e| e.control.as_str()).collect();
    listed.sort_unstable();
    let mut want = CONTROLS.to_vec();
    want.sort_unstable();
    assert_eq!(listed, want, "controls.json must list each control once");
    for e in &manifest {
        assert!(!e.note.trim().is_empty(), "{}: no note", e.control);
        if matches!(e.status, Status::Proven) {
            assert!(e.path.is_some(), "{}: proven with no path", e.control);
        }
        if let Some(rel) = &e.specs {
            assert!(
                fixtures().join(rel).is_file(),
                "{}: no specs {rel}",
                e.control
            );
        }
    }
}

#[test]
fn each_control_is_reported_as_the_manifest_says() {
    let manifest = load_manifest();
    let work: Vec<(&Entry, &str, PathBuf)> = manifest
        .iter()
        .flat_map(|e| {
            ["violates", "satisfies"]
                .into_iter()
                .map(move |side| (e, side, coverage_dir().join(&e.control).join(side)))
        })
        .filter(|(_, _, tree)| tree.is_dir())
        .collect();
    for e in &manifest {
        if matches!(e.status, Status::Proven) {
            assert!(
                coverage_dir().join(&e.control).join("violates").is_dir(),
                "{}: proven with no violates fixture",
                e.control
            );
        }
    }

    // One scan per tree, a few at a time: each is a process of its own.
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failures = std::sync::Mutex::new(Vec::<String>::new());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some((e, side, tree)) = work.get(i) else {
                    break;
                };
                if let Some(why) = judge(e, side, tree) {
                    failures.lock().unwrap().push(why);
                }
            });
        }
    });
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    assert!(failures.is_empty(), "\n{}", failures.join("\n\n"));
}

/// Why the scan of `tree`, the `side` fixture of `e`, disagrees with the
/// manifest, or `None` when it agrees.
fn judge(e: &Entry, side: &str, tree: &Path) -> Option<String> {
    let c = e.control.as_str();
    let doc = match scan(tree, e.specs.as_deref()) {
        Ok(doc) => doc,
        Err(why) => return Some(format!("{c} {side}: {why}")),
    };
    let ok = match (&e.status, side, e.path) {
        (Status::Proven, "violates", Some(lane)) => violated_on(&doc, c, lane),
        (Status::Proven, _, _) => !violated(&doc, c),
        (Status::Unproven, _, _) => {
            if violated(&doc, c) {
                return Some(format!(
                    "{c} {side}: reported as violated, so it is proven now: move it to \
                     \"proven\" in controls.json; it says:\n  {}",
                    mentions(&doc, c)
                ));
            }
            true
        }
    };
    (!ok).then(|| {
        format!(
            "{c} {side}: expected {}, it says:\n  {}",
            if let (Some(lane), "violates") = (e.path, side) {
                format!("a violation on the {lane:?} path")
            } else {
                "no violation".into()
            },
            mentions(&doc, c)
        )
    })
}
