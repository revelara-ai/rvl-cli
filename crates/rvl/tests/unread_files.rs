//! A FILE A HELPER COULD NOT READ IS NAMED, AND THE SCAN IS NOT CLEAN.
//!
//! pyindex and javaindex leave out a file they cannot parse (a syntax error,
//! or an expression nested too deeply) and go on with the rest. rvl used to
//! say nothing about it: the file's calls were simply absent, and a commit
//! whose only changed file went unread could print a green check. These
//! tests stand up one unreadable file beside one good file, for each cause,
//! and check every way a scan reaches it: cold, warm (`--incremental` twice),
//! a pre-commit hook scan whose only staged file is the bad one, and
//! `--strict`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn helpers_dir() -> PathBuf {
    manifest_dir().join("..").join("..").join("helpers")
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// One language's case: a good file, a file its helper cannot read, the
/// helper to run them, and the specs that judge the good file.
struct Case {
    name: &'static str,
    /// The helper override env var and the helper it points at.
    helper: (&'static str, PathBuf),
    specs: PathBuf,
    good: (&'static str, String),
    bad: (&'static str, String),
}

fn python_ready(test: &str) -> bool {
    let ok = Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        rvl_testgate::skip(test, "no python3");
    }
    ok
}

fn java_ready(test: &str) -> bool {
    let ok = Command::new("javac")
        .arg("-version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        rvl_testgate::skip(test, "no JDK (javac not available)");
    }
    ok
}

const GOOD_PY: &str = "import requests\n\n\n\
                       def fetch(url):\n    \
                       return requests.get(url, timeout=5)\n";

fn python_case(name: &'static str, bad: String) -> Case {
    Case {
        name,
        helper: (
            "RVL_PYINDEX",
            helpers_dir().join("pyindex").join("pyindex.py"),
        ),
        specs: manifest_dir()
            .join("tests")
            .join("fixtures")
            .join("sentinel_seed_specs.json"),
        good: ("svc/fetch.py", GOOD_PY.to_string()),
        bad: ("svc/broken.py", bad),
    }
}

fn syntax_error_case() -> Case {
    python_case(
        "python syntax error",
        "def broken(:\n    pass\n".to_string(),
    )
}

fn long_expression_case() -> Case {
    python_case(
        "python long expression",
        format!("total = 0{}\n", " + 1".repeat(5000)),
    )
}

fn call_chain_case() -> Case {
    let good = "package com.example.orders;\n\n\
                import java.net.URI;\n\
                import java.net.http.HttpClient;\n\
                import java.net.http.HttpRequest;\n\
                import java.net.http.HttpResponse;\n\n\
                class Fetcher {\n    \
                String fetch(HttpClient client) throws Exception {\n        \
                HttpRequest req = HttpRequest.newBuilder(URI.create(\"https://orders.example.test/v1\")).build();\n        \
                return client.send(req, HttpResponse.BodyHandlers.ofString()).body();\n    \
                }\n}\n";
    let bad = format!(
        "package com.example.orders;\n\nclass Endless {{\n    String build() {{\n        \
         return new StringBuilder(){}.toString();\n    }}\n}}\n",
        ".append(1)".repeat(200_000)
    );
    Case {
        name: "java call chain",
        helper: (
            "RVL_JAVAINDEX",
            helpers_dir().join("javaindex").join("javaindex.java"),
        ),
        specs: manifest_dir()
            .join("tests")
            .join("fixtures")
            .join("java_seed_specs.json"),
        good: ("src/com/example/orders/Fetcher.java", good.to_string()),
        bad: ("src/com/example/orders/Endless.java", bad),
    }
}

/// A git repository holding the good file, committed, and the bad file when
/// `with_bad`, committed too unless `stage_bad`, which only stages it.
struct Repo {
    dir: tempfile::TempDir,
    root: PathBuf,
}

impl Repo {
    fn new(case: &Case, with_bad: bool, stage_bad: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        let write = |(rel, body): &(&str, String)| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        write(&case.good);
        if with_bad && !stage_bad {
            write(&case.bad);
        }
        git(&root, &["init", "-q", "-b", "main"]);
        git(&root, &["config", "user.email", "dev@example.test"]);
        git(&root, &["config", "user.name", "Dev"]);
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-qm", "baseline"]);
        if stage_bad {
            write(&case.bad);
            git(&root, &["add", case.bad.0]);
        }
        Repo { dir, root }
    }

    /// Run `rvl scan . <extra>` and return its output, stdout and stderr
    /// together, and the `--out` document.
    fn scan(&self, case: &Case, extra: &[&str]) -> (Output, String, serde_json::Value) {
        let out_path = self.dir.path().join("out.json");
        let _ = std::fs::remove_file(&out_path);
        let out = Command::new(env!("CARGO_BIN_EXE_rvl"))
            .current_dir(&self.root)
            .args(["scan", "."])
            .args(extra)
            .arg("--specs-file")
            .arg(&case.specs)
            .arg("--out")
            .arg(&out_path)
            .env(case.helper.0, &case.helper.1)
            .env("HOME", self.dir.path().join("home"))
            .env("RVL_CACHE_DIR", self.dir.path().join("cache"))
            .env("RVL_INDEX_DIR", self.dir.path().join("index"))
            .env("RVL_OFFLINE", "1")
            .output()
            .expect("run rvl");
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc = std::fs::read_to_string(&out_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(serde_json::Value::Null);
        (out, all, doc)
    }
}

/// What the good file contributed: the findings and the site counts.
fn good_result(doc: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "findings": doc["findings"],
        "resolved": doc["coverage"]["resolved"],
        "total": doc["coverage"]["total"],
    })
}

/// The bad file is named, the verdict is not clean, and the good file's
/// result is what it is without the bad file beside it.
fn check_cold_and_warm(case: &Case) {
    let alone = Repo::new(case, false, false);
    let (out, all, doc) = alone.scan(case, &[]);
    assert_eq!(out.status.code(), Some(0), "{}: {all}", case.name);
    let want = good_result(&doc);
    assert_ne!(
        want["total"], 0,
        "{}: the good file has sites: {all}",
        case.name
    );

    let repo = Repo::new(case, true, false);
    for (pass, extra) in [
        ("cold", &[][..]),
        ("first incremental", &["--incremental"][..]),
        ("second incremental", &["--incremental"][..]),
    ] {
        let (out, all, doc) = repo.scan(case, extra);
        let what = format!("{} ({pass})", case.name);
        assert_eq!(out.status.code(), Some(0), "{what}: {all}");
        assert!(
            all.contains(&format!(
                "1 file NOT READ (could not be parsed); its calls are not scanned: {}",
                case.bad.0
            )),
            "{what}: COVERAGE names the file: {all}"
        );
        assert!(
            all.contains("NOT CLEAN \u{2014} 1 file not read"),
            "{what}: the verdict is not clean: {all}"
        );
        assert!(!all.contains("commit clean"), "{what}: {all}");
        assert_eq!(good_result(&doc), want, "{what}: the good file's result");
        assert_eq!(
            doc["coverage"]["unread_files"],
            serde_json::json!([case.bad.0]),
            "{what}"
        );
        if pass == "second incremental" {
            assert!(
                all.contains("re-parsed 0 stale"),
                "{what}: the warm pass reused the index, or it proves nothing: {all}"
            );
        }
    }

    // --strict asks for a whole answer or none.
    let (out, all, _) = repo.scan(case, &["--strict"]);
    assert_ne!(out.status.code(), Some(0), "{}: --strict: {all}", case.name);
    assert!(
        all.contains(case.bad.0),
        "{}: --strict names the file: {all}",
        case.name
    );
}

/// A pre-commit hook scan whose only staged file is the bad one.
fn check_hook(case: &Case) {
    let repo = Repo::new(case, true, true);
    // The bad file is built to be too deep to read, and a JDK takes seconds
    // to find that out: under the pre-commit default budget a busy machine
    // cuts the read off first and the test sees a budget cut, not the file.
    // The budget is not what this checks, so it is lifted out of the way.
    let (out, all, _) = repo.scan(
        case,
        &[
            "--incremental",
            "--changed-only",
            "--hook",
            "pre-commit",
            "--scan-budget",
            "10m",
        ],
    );
    // The helper read none of the files it was given, which the gate
    // reports as code it never read.
    assert_eq!(out.status.code(), Some(4), "{}: {all}", case.name);
    assert!(
        all.contains(case.bad.0),
        "{}: the hook names the file: {all}",
        case.name
    );
    assert!(all.contains("NOT CLEAN"), "{}: {all}", case.name);
    assert!(!all.contains("commit clean"), "{}: {all}", case.name);
}

#[test]
fn a_python_file_with_a_syntax_error_is_named_and_the_scan_is_not_clean() {
    if python_ready("a_python_file_with_a_syntax_error_is_named_and_the_scan_is_not_clean") {
        check_cold_and_warm(&syntax_error_case());
    }
}

#[test]
fn a_python_file_with_a_long_expression_is_named_and_the_scan_is_not_clean() {
    if python_ready("a_python_file_with_a_long_expression_is_named_and_the_scan_is_not_clean") {
        check_cold_and_warm(&long_expression_case());
    }
}

#[test]
fn a_java_file_with_a_long_call_chain_is_named_and_the_scan_is_not_clean() {
    if java_ready("a_java_file_with_a_long_call_chain_is_named_and_the_scan_is_not_clean") {
        check_cold_and_warm(&call_chain_case());
    }
}

#[test]
fn a_hook_scan_of_a_staged_python_syntax_error_names_it() {
    if python_ready("a_hook_scan_of_a_staged_python_syntax_error_names_it") {
        check_hook(&syntax_error_case());
    }
}

#[test]
fn a_hook_scan_of_a_staged_python_long_expression_names_it() {
    if python_ready("a_hook_scan_of_a_staged_python_long_expression_names_it") {
        check_hook(&long_expression_case());
    }
}

#[test]
fn a_hook_scan_of_a_staged_java_call_chain_names_it() {
    if java_ready("a_hook_scan_of_a_staged_java_call_chain_names_it") {
        check_hook(&call_chain_case());
    }
}

/// A repository where every file reads says what it always said.
#[test]
fn a_scan_where_every_file_reads_is_unchanged() {
    if !python_ready("a_scan_where_every_file_reads_is_unchanged") {
        return;
    }
    let case = syntax_error_case();
    let repo = Repo::new(&case, false, false);
    for extra in [&[][..], &["--incremental"][..], &["--incremental"][..]] {
        let (out, all, doc) = repo.scan(&case, extra);
        assert_eq!(out.status.code(), Some(0), "{all}");
        assert!(
            all.contains("\u{2713} 0 advisory \u{00b7} commit clean"),
            "{all}"
        );
        assert!(
            !all.contains("NOT READ") && !all.contains("not read"),
            "{all}"
        );
        assert_eq!(doc["coverage"]["parse_incomplete_files"], 0, "{all}");
        assert!(doc["coverage"].get("unread_files").is_none(), "{all}");
    }
}
