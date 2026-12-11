//! `rvl scan` gives each language helper its files, so a helper reads no
//! gitignored file and no test material.
//!
//! Each fixture is a git repository whose `.gitignore` lists one directory,
//! with the same source file inside that directory and outside it. The scan
//! must report the call site outside and nothing inside. A second fixture
//! puts a Python and a TypeScript file under `testdata/`: neither is scanned,
//! and the COVERAGE block counts both as skipped test files.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The directory each fixture's `.gitignore` lists.
const IGNORED: &str = "scratch";

/// The crate directory, read at run time (see http_client_whole_call.rs).
fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into())
        .into()
}

fn helpers_dir() -> PathBuf {
    manifest_dir().join("../../helpers")
}

fn put(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A git repository at `<dir>/<name>` holding `.gitignore`, `project` (the
/// files at the root only) and `source` both at the root and under the
/// ignored directory.
fn repo(dir: &Path, name: &str, project: &[(&str, &str)], source: &[(&str, &str)]) -> PathBuf {
    let root = dir.join(name);
    std::fs::create_dir_all(&root).unwrap();
    let git = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status();
    if !git.is_ok_and(|s| s.success()) {
        // `.git` is what marks the tree a repository to the walk.
        std::fs::create_dir(root.join(".git")).unwrap();
    }
    put(&root, ".gitignore", &format!("{IGNORED}/\n"));
    for (rel, text) in project {
        put(&root, rel, text);
    }
    for (rel, text) in source {
        put(&root, rel, text);
        put(&root, &format!("{IGNORED}/{rel}"), text);
    }
    root
}

/// What one scan produced.
struct Scan {
    stdout: String,
    stderr: String,
    /// Every string in the `--out` document.
    strings: Vec<String>,
    doc: serde_json::Value,
}

fn strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| strings(x, out)),
        _ => {}
    }
}

fn scan(work: &Path, root: &Path, env: &[(&str, &Path)]) -> Scan {
    let specs = work.join("specs.json");
    std::fs::write(&specs, r#"{"apis":[]}"#).unwrap();
    let out_path = work.join(format!(
        "{}.json",
        root.file_name().unwrap().to_string_lossy()
    ));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rvl"));
    for k in [
        "RVL_BASE_REF",
        "GITHUB_BASE_REF",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
    ] {
        cmd.env_remove(k);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd
        .arg("scan")
        .arg(root)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", work.join("cache"))
        .env("HOME", work.join("home"))
        .env("RVL_OFFLINE", "1")
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let text = std::fs::read_to_string(&out_path)
        .unwrap_or_else(|_| panic!("scan wrote no --out document: {stdout}\n{stderr}"));
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut all = Vec::new();
    strings(&doc, &mut all);
    Scan {
        stdout,
        stderr,
        strings: all,
        doc,
    }
}

/// The scan state of `lang` in the COVERAGE block.
fn lang_state(doc: &serde_json::Value, lang: &str) -> Option<String> {
    doc["coverage"]["lang_status"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["lang"] == lang)
        .map(|s| format!("{} {}", s["state"].as_str().unwrap_or(""), s["detail"]))
}

/// The scan names `file` and nothing under the ignored directory.
fn assert_reads_only_outside(s: &Scan, lang: &str, file: &str) {
    let state = lang_state(&s.doc, lang);
    assert!(
        state.as_deref().is_some_and(|st| st.starts_with("scanned")),
        "{lang} was not scanned: {state:?}\n{}\n{}",
        s.stdout,
        s.stderr
    );
    let inside: Vec<&String> = s
        .strings
        .iter()
        .filter(|x| x.contains(&format!("{IGNORED}/")))
        .collect();
    assert!(inside.is_empty(), "gitignored files reported: {inside:?}");
    assert!(
        s.strings.iter().any(|x| x.starts_with(file)),
        "the call site in {file} is not reported:\n{}\n{}",
        s.stdout,
        s.stderr
    );
}

/// Whether `program args` runs at all; prints the skip when not.
fn tool(test: &str, program: &str, args: &[&str], dir: Option<&Path>) -> bool {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(d) = dir {
        cmd.current_dir(d);
    }
    match cmd.output() {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            rvl_testgate::skip(
                test,
                format_args!(
                    "`{program}` is not usable here: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
            );
            false
        }
        Err(e) => {
            rvl_testgate::skip(test, format_args!("`{program}` not available: {e}"));
            false
        }
    }
}

const PY_RELAY: &str =
    "import requests\n\n\ndef pull():\n    return requests.get(\"https://relay.invalid/v1\")\n";
const TS_RELAY: &str = "import axios from 'axios';\n\nexport async function pull() {\n  return axios.get('https://relay.invalid/v1');\n}\n";

#[test]
fn python_helper_reads_no_gitignored_file() {
    let test = "python_helper_reads_no_gitignored_file";
    if !tool(test, "python3", &["--version"], None) {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let root = repo(
        work.path(),
        "lanternpy",
        &[("pyproject.toml", "[project]\nname = \"lanternpy\"\n")],
        &[("relay/pull.py", PY_RELAY)],
    );
    let py = helpers_dir().join("pyindex/pyindex.py");
    let s = scan(work.path(), &root, &[("RVL_PYINDEX", &py)]);
    assert_reads_only_outside(&s, "Python", "relay/pull.py");
}

/// tsindex needs its `typescript` dependency installed beside it.
fn typescript_ready(test: &str) -> bool {
    tool(
        test,
        "node",
        &["-e", "require('typescript')"],
        Some(&helpers_dir().join("tsindex")),
    )
}

#[test]
fn typescript_helper_reads_no_gitignored_file() {
    let test = "typescript_helper_reads_no_gitignored_file";
    if !typescript_ready(test) {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let root = repo(
        work.path(),
        "lanternts",
        &[(
            "package.json",
            "{\"name\": \"lanternts\", \"private\": true}\n",
        )],
        &[("web/pull.ts", TS_RELAY)],
    );
    let ts = helpers_dir().join("tsindex/tsindex.js");
    let s = scan(work.path(), &root, &[("RVL_TSINDEX", &ts)]);
    assert_reads_only_outside(&s, "TypeScript", "web/pull.ts");
}

#[test]
fn go_helper_reads_no_gitignored_file() {
    let test = "go_helper_reads_no_gitignored_file";
    let build = tempfile::tempdir().unwrap();
    let goindex = build.path().join("goindex");
    if !tool(
        test,
        "go",
        &["build", "-o", goindex.to_str().unwrap(), "."],
        Some(&helpers_dir().join("goindex")),
    ) {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let root = repo(
        work.path(),
        "lanterngo",
        &[("go.mod", "module example.invalid/lanterngo\n\ngo 1.22\n")],
        &[(
            "relay/pull.go",
            "package relay\n\nimport \"net/http\"\n\nfunc Pull() (*http.Response, error) {\n\treturn http.Get(\"https://relay.invalid/v1\")\n}\n",
        )],
    );
    let s = scan(work.path(), &root, &[("RVL_GOINDEX", &goindex)]);
    assert_reads_only_outside(&s, "Go", "relay/pull.go");
}

#[test]
fn java_helper_reads_no_gitignored_file() {
    let test = "java_helper_reads_no_gitignored_file";
    if !tool(test, "java", &["-version"], None) {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let root = repo(
        work.path(),
        "lanternjava",
        &[("pom.xml", "<project><artifactId>lanternjava</artifactId></project>\n")],
        &[(
            "src/main/java/relay/Pull.java",
            "package relay;\n\nimport java.net.URI;\nimport java.net.http.HttpClient;\nimport java.net.http.HttpRequest;\nimport java.net.http.HttpResponse;\n\npublic class Pull {\n    public String pull() throws Exception {\n        HttpClient client = HttpClient.newHttpClient();\n        HttpRequest req = HttpRequest.newBuilder(URI.create(\"https://relay.invalid/v1\")).build();\n        return client.send(req, HttpResponse.BodyHandlers.ofString()).body();\n    }\n}\n",
        )],
    );
    let java = helpers_dir().join("javaindex/javaindex.java");
    let s = scan(work.path(), &root, &[("RVL_JAVAINDEX", &java)]);
    assert_reads_only_outside(&s, "Java", "src/main/java/relay/Pull.java");
}

#[test]
fn csharp_helper_reads_no_gitignored_file() {
    let test = "csharp_helper_reads_no_gitignored_file";
    let build = tempfile::tempdir().unwrap();
    if !tool(
        test,
        "dotnet",
        &[
            "build",
            "-c",
            "Release",
            "-o",
            build.path().to_str().unwrap(),
        ],
        Some(&helpers_dir().join("csindex")),
    ) {
        return;
    }
    let csindex = build.path().join("csindex.dll");
    let work = tempfile::tempdir().unwrap();
    let root = repo(
        work.path(),
        "lanterncs",
        &[(
            "Lantern.csproj",
            "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n",
        )],
        &[(
            "Relay/Pull.cs",
            "using System.Net.Http;\nusing System.Threading.Tasks;\n\nnamespace Lantern.Relay\n{\n    public class Pull\n    {\n        private readonly HttpClient client = new HttpClient();\n\n        public Task<string> Fetch()\n        {\n            return client.GetStringAsync(\"https://relay.invalid/v1\");\n        }\n    }\n}\n",
        )],
    );
    let s = scan(work.path(), &root, &[("RVL_CSINDEX", &csindex)]);
    assert_reads_only_outside(&s, "C#", "Relay/Pull.cs");
}

#[test]
fn python_and_typescript_under_testdata_are_counted_not_scanned() {
    let test = "python_and_typescript_under_testdata_are_counted_not_scanned";
    if !tool(test, "python3", &["--version"], None) || !typescript_ready(test) {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let root = repo(
        work.path(),
        "lanternmix",
        &[
            ("pyproject.toml", "[project]\nname = \"lanternmix\"\n"),
            (
                "package.json",
                "{\"name\": \"lanternmix\", \"private\": true}\n",
            ),
            ("relay/pull.py", PY_RELAY),
            ("web/pull.ts", TS_RELAY),
            ("relay/testdata/probe.py", PY_RELAY),
            ("web/testdata/probe.ts", TS_RELAY),
        ],
        &[],
    );
    let py = helpers_dir().join("pyindex/pyindex.py");
    let ts = helpers_dir().join("tsindex/tsindex.js");
    let s = scan(
        work.path(),
        &root,
        &[("RVL_PYINDEX", &py), ("RVL_TSINDEX", &ts)],
    );
    let read: Vec<&String> = s
        .strings
        .iter()
        .filter(|x| x.contains("testdata/"))
        .collect();
    assert!(read.is_empty(), "test material reported: {read:?}");
    for file in ["relay/pull.py", "web/pull.ts"] {
        assert!(
            s.strings.iter().any(|x| x.starts_with(file)),
            "{file} is not reported:\n{}\n{}",
            s.stdout,
            s.stderr
        );
    }
    for lang in ["Python", "TypeScript"] {
        let line = format!("{lang}: 1 test file skipped");
        assert!(
            s.stdout.contains(&line),
            "no `{line}` in COVERAGE:\n{}",
            s.stdout
        );
    }
    assert_eq!(s.doc["coverage"]["test_files_skipped"], 2, "{}", s.stdout);
}
