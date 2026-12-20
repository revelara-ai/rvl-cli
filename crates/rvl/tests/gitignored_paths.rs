//! `rvl scan` reads no gitignored file, whichever lane would read it.
//!
//! The fixture is a git repository whose `.gitignore` lists one directory.
//! The same C source, Cargo manifest, runbook and built JavaScript bundle sit
//! both inside that directory and outside it, so each lane has something to
//! report in both places. The `--out` document must name the files outside
//! and nothing inside.

use std::path::Path;
use std::process::Command;

/// The directory the fixture's `.gitignore` lists.
const IGNORED: &str = "scratch";

fn put(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// One copy of every file under `base` (`""` for the repository root).
fn write_tree(root: &Path, base: &str) {
    let at = |rel: &str| {
        if base.is_empty() {
            rel.to_string()
        } else {
            format!("{base}/{rel}")
        }
    };
    // Declares what it calls, so it parses with no system headers.
    put(
        root,
        &at("src/relay.c"),
        "typedef unsigned long size_t;\n\
         typedef long ssize_t;\n\
         ssize_t recv(int fd, void *buf, size_t len, int flags);\n\
         \n\
         int pump(int fd, char *buf) { return (int)recv(fd, buf, 64, 0); }\n",
    );
    put(
        root,
        &at("Cargo.toml"),
        "[package]\nname = \"tidepool\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n",
    );
    put(
        root,
        &at("runbooks/outage.md"),
        "# Relay outage\n\nRestart the relay and watch the queue drain.\n",
    );
    // A built bundle that carries a token, assembled here so no token-shaped
    // literal sits in this source file.
    let token = format!("gh{}_{}", "p", "q7w8e9r0t1y2u3i4o5p6a7s8d9f0g1h2j3k4");
    put(
        root,
        &at("web/bundle.js"),
        &format!("var k=\"{token}\";fetch(\"https://relay.invalid/v1\",{{headers:{{a:k}}}});\n"),
    );
}

/// Every string anywhere in `v`.
fn strings<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a str>) {
    match v {
        serde_json::Value::String(s) => out.push(s),
        serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| strings(x, out)),
        _ => {}
    }
}

#[test]
fn a_scan_reports_no_file_from_a_gitignored_directory() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("tidepool");
    std::fs::create_dir_all(&repo).unwrap();
    let git = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status();
    if !git.is_ok_and(|s| s.success()) {
        // `.git` is what marks the tree a repository to the walk.
        std::fs::create_dir(repo.join(".git")).unwrap();
    }
    put(&repo, ".gitignore", &format!("{IGNORED}/\n"));
    write_tree(&repo, "");
    write_tree(&repo, IGNORED);

    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"config_keys": []}"#).unwrap();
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
        .env("RVL_ALLOW_MISSING_HELPERS", "1")
        .output()
        .expect("failed to run rvl");
    let text = std::fs::read_to_string(&out_path).unwrap_or_else(|_| {
        panic!(
            "scan wrote no --out document: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut all = Vec::new();
    strings(&doc, &mut all);

    let inside: Vec<&&str> = all
        .iter()
        .filter(|s| s.contains(&format!("{IGNORED}/")))
        .collect();
    assert!(inside.is_empty(), "gitignored files reported: {inside:?}");
    for want in ["Cargo.toml", "runbooks/outage.md", "web/bundle.js"] {
        assert!(
            all.iter().any(|s| s.starts_with(want)),
            "{want} outside the ignored directory is not reported:\n{text}"
        );
    }
    // A finding that counts files counts only the one outside.
    for f in doc["findings"].as_array().into_iter().flatten() {
        assert_eq!(f["site_count"], 1, "{f}");
    }

    // The C/C++ lane needs libclang; it reports the call outside only.
    let c_state = doc["coverage"]["lang_status"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["lang"] == "C/C++")
        .map(|s| (s["state"].as_str().unwrap_or(""), s["detail"].to_string()));
    match c_state {
        Some(("scanned", _)) => {
            let sites: Vec<&str> = doc["sites"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s["site_id"].as_str())
                .collect();
            assert_eq!(sites, ["src/relay.c:5"], "{text}");
        }
        other => rvl_testgate::skip(
            "a_scan_reports_no_file_from_a_gitignored_directory (C/C++ part)",
            format_args!("the C/C++ lane did not scan: {other:?}"),
        ),
    }
}
