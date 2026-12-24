//! A FULL SCAN THAT READ SOME LANGUAGES AND NOT ANOTHER IS NOT CLEAN.
//!
//! A Go + TypeScript repo whose TypeScript helper failed printed
//! "1 advisory · commit clean", exit 0, while COVERAGE said TypeScript was not
//! read. The same repo with no Go printed NOT CLEAN. The verdict now names the
//! unread language either way; the exit code still fails open, and `--strict`
//! still exits 1. A language present only as test material does not count.
//!
//! A commit or push scan gives the same verdict over the code it was asked
//! about: a staged Go + TypeScript change whose TypeScript went unread printed
//! a check mark and "0 code sites scanned (none in scope)".

use std::path::{Path, PathBuf};
use std::process::Command;

fn combined(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// A Go repo with one call site, read by a stub goindex, plus a TypeScript
/// file at `ts_path` whose helper is installed and fails.
struct Repo {
    dir: tempfile::TempDir,
    root: PathBuf,
}

impl Repo {
    fn new(ts_path: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir_all(&root).unwrap();
        let write = |rel: &str, body: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        write("go.mod", "module x\n\ngo 1.22\n");
        write(
            "main.go",
            "package main\n\nimport \"net/http\"\n\nfunc main() { http.Get(\"http://x\") }\n",
        );
        write(
            ts_path,
            "export async function get(u: string) {\n  return await fetch(u);\n}\n",
        );
        let main_go = root.join("main.go");
        let goindex = dir.path().join("goindex");
        rvl_testgate::write_executable(
            &goindex,
            &format!(
                "#!/bin/sh\n\
                 echo '{{\"packet_schema\":2,\"kind\":\"repo_config\",\"snapshot_id\":\"t\",\"constructions\":[]}}'\n\
                 echo '{{\"snapshot_id\":\"t\",\"site_key\":\"main.go:5:net/http:Get\",\"file_path\":{go:?},\"line_number\":5,\"func\":\"Get\",\"client_type\":\"x.Unknown\",\"snippet\":\"http.Get(u)\",\"lang\":\"go\"}}'\n\
                 exit 0\n",
                go = main_go.to_str().unwrap(),
            ),
        );
        let tsindex = dir.path().join("tsindex");
        rvl_testgate::write_executable(
            &tsindex,
            "#!/bin/sh\necho 'tsindex: unexpected token in a declaration' >&2\nexit 1\n",
        );
        std::fs::write(dir.path().join("specs.json"), r#"{"apis":[],"configs":[]}"#).unwrap();
        Repo { dir, root }
    }

    /// Make the repo a git work tree: commit `seed` (and nothing else), then
    /// stage every other file.
    fn git_init(&self, seed: &[&str]) {
        self.git(&["init", "-q", "-b", "main"]);
        self.git(&["config", "user.email", "dev@example.invalid"]);
        self.git(&["config", "user.name", "Dev"]);
        self.git(&["config", "commit.gpgsign", "false"]);
        for f in seed {
            self.git(&["add", f]);
        }
        self.git(&["commit", "-q", "--allow-empty", "-m", "seed"]);
        self.git(&["add", "-A"]);
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(args)
            .env("HOME", self.dir.path().join("home"))
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Make the Go file one with no call site, read by a goindex that finds
    /// none.
    fn go_without_call_sites(&self) {
        self.write("main.go", "package main\n\nfunc main() {}\n");
        rvl_testgate::write_executable(
            &self.dir.path().join("goindex"),
            "#!/bin/sh\n\
             echo '{\"packet_schema\":2,\"kind\":\"repo_config\",\"snapshot_id\":\"t\",\"constructions\":[]}'\n\
             echo '{\"packet_schema\":2,\"kind\":\"retrieval_stats\",\"snapshot_id\":\"t\",\"files_total\":1,\"files_parsed\":1}'\n\
             exit 0\n",
        );
    }

    fn write(&self, rel: &str, body: &str) {
        std::fs::write(self.root.join(rel), body).unwrap();
    }

    fn scan(&self, extra: &[&str]) -> std::process::Output {
        let d = self.dir.path();
        let mut c = Command::new(env!("CARGO_BIN_EXE_rvl"));
        c.current_dir(&self.root)
            .args(["scan", "."])
            .args(extra)
            .arg("--specs-file")
            .arg(d.join("specs.json"))
            .env("RVL_GOINDEX", d.join("goindex"))
            .env("RVL_TSINDEX", d.join("tsindex"))
            .env("HOME", d.join("home"))
            .env("RVL_CACHE_DIR", d.join("cache"))
            .env("RVL_INDEX_DIR", d.join("index"))
            .env("RVL_OFFLINE", "1");
        for k in [
            "RVL_BASE_REF",
            "GITHUB_BASE_REF",
            "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
            "RVL_ALLOW_MISSING_HELPERS",
        ] {
            c.env_remove(k);
        }
        c.output().expect("run rvl scan")
    }
}

fn footer(all: &str) -> &str {
    all.lines()
        .rev()
        .find(|l| l.contains("advisory") || l.contains("blocked"))
        .unwrap_or_else(|| panic!("no verdict line:\n{all}"))
}

#[cfg(unix)]
#[test]
fn a_scan_with_one_language_unread_is_not_clean_and_names_it() {
    let repo = Repo::new("src/api.ts");
    let out = repo.scan(&[]);
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(0), "fails open by default:\n{all}");
    let foot = footer(&all);
    assert!(foot.contains("NOT CLEAN"), "{all}");
    assert!(
        foot.contains("TypeScript"),
        "names the unread language:\n{all}"
    );
    assert!(!foot.contains("Go"), "Go was read:\n{all}");
    assert!(!all.contains("commit clean"), "{all}");

    let strict = repo.scan(&["--strict"]);
    assert_eq!(strict.status.code(), Some(1), "{}", combined(&strict));
}

#[cfg(unix)]
#[test]
fn an_unread_language_with_no_production_sources_keeps_the_scan_clean() {
    let repo = Repo::new("scripts/api.ts");
    let out = repo.scan(&[]);
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(0), "{all}");
    assert!(
        all.contains("TypeScript: retriever failed"),
        "the TypeScript lane must have degraded for this to mean anything:\n{all}"
    );
    // The Go call has no spec, so the footer names it rather than saying
    // "commit clean"; the unread TypeScript lane does not change that.
    assert!(footer(&all).starts_with("\u{2713}"), "{all}");
    assert!(!all.contains("NOT CLEAN"), "{all}");
}

/// The gate a commit runs.
const PRE_COMMIT: &[&str] = &["--incremental", "--changed-only", "--hook", "pre-commit"];

/// A fake AWS key, assembled so no key-shaped literal sits in this source.
/// The content lane blocks on it.
fn planted_secret() -> String {
    format!(
        "package main\n\nconst awsKey = \"{}\"\n",
        ["AKIA", "QX7RVL42PARTIAL9"].concat()
    )
}

#[cfg(unix)]
#[test]
fn a_staged_change_with_one_language_unread_is_not_clean_and_names_it() {
    let repo = Repo::new("src/api.ts");
    repo.git_init(&[]);
    let out = repo.scan(PRE_COMMIT);
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(0), "fails open:\n{all}");
    let foot = footer(&all);
    assert!(foot.contains("NOT CLEAN"), "{all}");
    assert!(
        foot.contains("TypeScript"),
        "names the unread language:\n{all}"
    );
    assert!(foot.contains("commit allowed"), "{all}");
    assert!(!foot.contains("Go"), "Go was read:\n{all}");
    assert!(!foot.starts_with('\u{2713}'), "no check mark:\n{all}");
}

#[cfg(unix)]
#[test]
fn a_pushed_change_with_one_language_unread_says_push_allowed() {
    let repo = Repo::new("src/api.ts");
    repo.git_init(&[]);
    let remote = repo.dir.path().join("origin.git");
    repo.git(&["init", "-q", "--bare", remote.to_str().unwrap()]);
    repo.git(&["remote", "add", "origin", remote.to_str().unwrap()]);
    repo.git(&["push", "-q", "-u", "origin", "main"]);
    repo.git(&["commit", "-qm", "change"]);
    let out = repo.scan(&["--incremental", "--changed-only", "--hook", "pre-push"]);
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(0), "fails open:\n{all}");
    let foot = footer(&all);
    assert!(foot.contains("NOT CLEAN"), "{all}");
    assert!(foot.contains("TypeScript"), "{all}");
    assert!(foot.contains("push allowed"), "{all}");
    assert!(!foot.contains("commit"), "{all}");
}

#[cfg(unix)]
#[test]
fn a_staged_change_in_the_readable_language_only_keeps_its_verdict() {
    let repo = Repo::new("src/api.ts");
    // TypeScript is committed already; the change is Go alone.
    repo.git_init(&["src/api.ts"]);
    let out = repo.scan(PRE_COMMIT);
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(0), "{all}");
    let foot = footer(&all);
    assert!(foot.starts_with('\u{2713}'), "{all}");
    assert!(!all.contains("NOT CLEAN"), "{all}");
    assert!(!foot.contains("TypeScript"), "{all}");
}

#[cfg(unix)]
#[test]
fn a_blocking_finding_beside_an_unread_language_still_blocks() {
    let repo = Repo::new("src/api.ts");
    repo.write("keys.go", &planted_secret());
    repo.git_init(&[]);
    let out = repo.scan(PRE_COMMIT);
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(3), "the finding blocks:\n{all}");
    assert!(footer(&all).contains("blocked"), "{all}");
    let coverage = all
        .split_once("COVERAGE")
        .map(|(_, rest)| rest)
        .unwrap_or_else(|| panic!("no COVERAGE:\n{all}"));
    assert!(coverage.contains("TypeScript"), "COVERAGE names it:\n{all}");
}

// The TypeScript files stay unread, so they are asked for on every run; the
// Go file is read once and served from the index after that. A repeat of the
// same scan must not then read as one that read no code at all.
#[cfg(unix)]
#[test]
fn a_repeated_commit_scan_with_one_language_unread_gives_the_same_verdict() {
    let repo = Repo::new("src/api.ts");
    repo.go_without_call_sites();
    repo.git_init(&[]);
    let mut seen = Vec::new();
    for run in 1..=3 {
        let out = repo.scan(PRE_COMMIT);
        let all = combined(&out);
        assert_eq!(out.status.code(), Some(0), "run {run}:\n{all}");
        let foot = footer(&all).to_string();
        assert!(foot.contains("TypeScript"), "run {run}:\n{all}");
        if run > 1 {
            assert!(
                all.contains("reused 1 files"),
                "run {run} must reuse the Go file for this to mean anything:\n{all}"
            );
        }
        seen.push(foot);
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:#?}");
}

#[cfg(unix)]
#[test]
fn a_repeated_commit_scan_whose_only_language_is_unread_exits_4_each_time() {
    let repo = Repo::new("src/api.ts");
    // Go is committed already; the change is TypeScript alone.
    repo.git_init(&["go.mod", "main.go"]);
    for run in 1..=2 {
        let out = repo.scan(PRE_COMMIT);
        let all = combined(&out);
        assert_eq!(out.status.code(), Some(4), "run {run}:\n{all}");
    }
}

// --- A HELPER THAT IS NOT INSTALLED ------------------------------------------
//
// A helper or toolchain that is not installed, for any language, does not
// block a commit and is never called clean or NOT CLEAN: the verdict line
// names the language and COVERAGE carries the install command. A full scan
// that can read no code at all exits 1 as a setup failure, unless
// RVL_ALLOW_MISSING_HELPERS is set. A helper that is installed and fails keeps
// NOT CLEAN.

/// The command COVERAGE names for a missing C# helper.
const CSINDEX_INSTALL: &str =
    "dotnet build helpers/csindex -c Release -o ~/.revelara/helpers/csindex";

/// One call per Python file, of a queue surface the synthetic spec fixture
/// covers and bounds, so a scan that reads it can say "commit clean".
const PY_BOUNDED_PUT: &str = "def push(jobs, item):\n    return jobs.put(item, timeout=5)\n";

const CSPROJ: &str = "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup>\
                      <TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n";

const CS_MAIN: &str =
    "public class Ledger { public static void Main() { System.Console.WriteLine(1); } }\n";

/// A repository with no C# helper anywhere rvl looks: a copy of the binary
/// alone in its directory, an empty helper directory, a HOME with nothing
/// installed and a PATH holding only `git`, so no `node`, `java`, `python3` or
/// `dotnet`. Python is read by a stub that emits one site per file it is asked
/// about, and Go by a stub that finds no call site.
struct NoHelper {
    dir: tempfile::TempDir,
    root: PathBuf,
}

impl NoHelper {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let root = d.join("repo");
        for sub in ["repo", "bin", "tools", "helpers", "home"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
        }
        rvl_testgate::copy_executable(Path::new(env!("CARGO_BIN_EXE_rvl")), &d.join("bin/rvl"));
        let git = std::env::var_os("PATH")
            .and_then(|p| {
                std::env::split_paths(&p)
                    .map(|dir| dir.join("git"))
                    .find(|c| c.is_file())
            })
            .expect("git must exist to run this test");
        #[cfg(unix)]
        std::os::unix::fs::symlink(git, d.join("tools/git")).unwrap();
        rvl_testgate::write_executable(
            &d.join("pyindex"),
            r#"#!/bin/sh
root=""; files=""
while [ $# -gt 0 ]; do
  case "$1" in
    --root) root="$2"; shift ;;
    --files) files="$2"; shift ;;
  esac
  shift
done
echo '{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"t","lang":"python"}'
if [ -z "$files" ]; then
  for f in "$root"/*.py; do files="$files,${f##*/}"; done
fi
IFS=,
for f in $files; do
  [ -n "$f" ] || continue
  echo "{\"packet_schema\":2,\"snapshot_id\":\"t\",\"site_key\":\"$f:2:queue.Queue:put\",\"file_path\":\"$f\",\"line_number\":2,\"func\":\"put\",\"client_type\":\"queue.Queue\",\"snippet\":\"return jobs.put(item, timeout=5)\",\"lang\":\"python\"}"
done
"#,
        );
        rvl_testgate::write_executable(
            &d.join("goindex"),
            "#!/bin/sh\n\
             echo '{\"packet_schema\":2,\"kind\":\"repo_config\",\"snapshot_id\":\"t\",\"constructions\":[]}'\n\
             echo '{\"packet_schema\":2,\"kind\":\"retrieval_stats\",\"snapshot_id\":\"t\",\"files_total\":1,\"files_parsed\":1}'\n\
             exit 0\n",
        );
        NoHelper { dir, root }
    }

    fn write(&self, rel: &str, body: &str) {
        std::fs::write(self.root.join(rel), body).unwrap();
    }

    /// Commit the files written so far, then write and stage `staged`.
    fn commit_then_stage(&self, staged: &[(&str, &str)]) {
        self.git(&["init", "-q", "-b", "main"]);
        self.git(&["config", "user.email", "dev@example.invalid"]);
        self.git(&["config", "user.name", "Dev"]);
        self.git(&["config", "commit.gpgsign", "false"]);
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "base"]);
        for (rel, body) in staged {
            self.write(rel, body);
            self.git(&["add", rel]);
        }
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(args)
            .env("HOME", self.dir.path().join("home"))
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Run the scan; returns its output and the `--out` document, when one
    /// was written.
    fn scan(&self, extra: &[&str]) -> (std::process::Output, Option<serde_json::Value>) {
        self.scan_with(extra, None)
    }

    /// [`NoHelper::scan`] with a TypeScript helper at `tsindex`.
    fn scan_with(
        &self,
        extra: &[&str],
        tsindex: Option<&Path>,
    ) -> (std::process::Output, Option<serde_json::Value>) {
        self.scan_env(extra, tsindex, true, &[])
    }

    /// The scan with neither a Python helper nor `python3`, so Python goes
    /// unread for want of an install, as C# does.
    fn scan_without_python(
        &self,
        extra: &[&str],
        env: &[(&str, &str)],
    ) -> (std::process::Output, Option<serde_json::Value>) {
        self.scan_env(extra, None, false, env)
    }

    fn scan_env(
        &self,
        extra: &[&str],
        tsindex: Option<&Path>,
        python: bool,
        env: &[(&str, &str)],
    ) -> (std::process::Output, Option<serde_json::Value>) {
        let d = self.dir.path();
        let doc = d.join("out.json");
        let _ = std::fs::remove_file(&doc);
        let mut c = Command::new(d.join("bin/rvl"));
        c.current_dir(&self.root)
            .args(["scan", "."])
            .args(extra)
            .arg("--specs-file")
            .arg(manifest_dir().join("tests/fixtures/queue_capacity_specs.json"))
            .arg("--out")
            .arg(&doc)
            .env("PATH", d.join("tools"))
            .env("RVL_PYINDEX", d.join("pyindex"))
            .env("RVL_HELPER_DIR", d.join("helpers"))
            .env("HOME", d.join("home"))
            .env("RVL_CACHE_DIR", d.join("cache"))
            .env("RVL_INDEX_DIR", d.join("index"))
            .env("RVL_OFFLINE", "1");
        for k in [
            "RVL_BASE_REF",
            "GITHUB_BASE_REF",
            "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
            "RVL_CSINDEX",
            "RVL_TSINDEX",
            "RVL_JAVAINDEX",
            "RVL_GOINDEX",
            "RVL_API_KEY",
            "RVL_ALLOW_MISSING_HELPERS",
        ] {
            c.env_remove(k);
        }
        if let Some(ts) = tsindex {
            c.env("RVL_TSINDEX", ts);
        }
        if !python {
            c.env_remove("RVL_PYINDEX");
        }
        c.envs(env.iter().copied());
        let out = c.output().expect("run rvl scan");
        let doc = std::fs::read_to_string(&doc)
            .ok()
            .map(|t| serde_json::from_str(&t).expect("the --out document is JSON"));
        (out, doc)
    }
}

/// The verdict line: it starts with the mark. A blocked hook scan prints a
/// line about overriding the block after it.
fn verdict(all: &str) -> &str {
    all.lines()
        .rev()
        .find(|l| l.starts_with(['\u{26a0}', '\u{2713}', '\u{2717}']))
        .unwrap_or_else(|| panic!("no verdict line:\n{all}"))
}

fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into())
        .into()
}

/// The process exit code, checked against the `--out` document's `exit`.
fn exit_of(out: &std::process::Output, doc: &Option<serde_json::Value>, all: &str) -> i32 {
    let code = out.status.code().expect("rvl exited");
    let doc = doc
        .as_ref()
        .unwrap_or_else(|| panic!("no --out document:\n{all}"));
    assert_eq!(doc["exit"], code, "--out exit vs process exit:\n{all}");
    code
}

/// One row of the table: the files committed first, the files staged, the
/// scan's flags, and what the verdict line must and must not carry.
struct Case {
    name: &'static str,
    base: &'static [(&'static str, &'static str)],
    staged: &'static [(&'static str, &'static str)],
    flags: &'static [&'static str],
    has: &'static str,
    has_not: &'static [&'static str],
    exit: i32,
}

const NOT_INSTALLED: &str = "C# not checked: helper not installed";

const CASES: &[Case] = &[
    Case {
        name: "1: hook, Python only",
        base: &[("a.py", PY_BOUNDED_PUT)],
        staged: &[("b.py", PY_BOUNDED_PUT)],
        flags: PRE_COMMIT,
        has: "commit clean",
        has_not: &["C#"],
        exit: 0,
    },
    Case {
        name: "2: hook, C# committed, Python staged",
        base: &[
            ("a.py", PY_BOUNDED_PUT),
            ("L.csproj", CSPROJ),
            ("Main.cs", CS_MAIN),
        ],
        staged: &[("b.py", PY_BOUNDED_PUT)],
        flags: PRE_COMMIT,
        has: "commit clean",
        has_not: &["C#"],
        exit: 0,
    },
    Case {
        name: "3: hook, Python and C# staged",
        base: &[("a.py", PY_BOUNDED_PUT), ("L.csproj", CSPROJ)],
        staged: &[("b.py", PY_BOUNDED_PUT), ("Main.cs", CS_MAIN)],
        flags: PRE_COMMIT,
        has: NOT_INSTALLED,
        has_not: &["NOT CLEAN", "clean"],
        exit: 0,
    },
    Case {
        name: "4: hook, C# alone staged",
        base: &[("a.py", PY_BOUNDED_PUT), ("L.csproj", CSPROJ)],
        staged: &[("Main.cs", CS_MAIN)],
        flags: PRE_COMMIT,
        has: NOT_INSTALLED,
        has_not: &["NOT CLEAN", "rvl scan .", "retriever failed"],
        exit: 0,
    },
    Case {
        name: "5: full scan, Python only",
        base: &[("a.py", PY_BOUNDED_PUT)],
        staged: &[],
        flags: &[],
        has: "commit clean",
        has_not: &["C#"],
        exit: 0,
    },
    Case {
        name: "6: full scan, Python and C#",
        base: &[
            ("a.py", PY_BOUNDED_PUT),
            ("L.csproj", CSPROJ),
            ("Main.cs", CS_MAIN),
        ],
        staged: &[],
        flags: &[],
        has: NOT_INSTALLED,
        has_not: &["NOT CLEAN", "clean"],
        exit: 0,
    },
    Case {
        name: "7: C# only, full scan, no helper: exit 1",
        base: &[("L.csproj", CSPROJ), ("Main.cs", CS_MAIN)],
        staged: &[],
        flags: &[],
        has: CSINDEX_INSTALL,
        has_not: &[],
        exit: 1,
    },
];

#[cfg(unix)]
#[test]
fn a_helper_that_is_not_installed_never_blocks_and_is_named() {
    for case in CASES {
        let repo = NoHelper::new();
        for (rel, body) in case.base {
            repo.write(rel, body);
        }
        repo.commit_then_stage(case.staged);
        let (out, doc) = repo.scan(case.flags);
        let all = combined(&out);
        if case.exit == 1 {
            // Nothing could be read: a setup failure, with no verdict at all.
            assert_eq!(out.status.code(), Some(1), "{}:\n{all}", case.name);
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(case.has),
                "{}:\n{all}",
                case.name
            );
            assert_no_verdict(&all, case.name);
            continue;
        }
        assert_eq!(exit_of(&out, &doc, &all), 0, "{}:\n{all}", case.name);
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains("error:"),
            "{}:\n{all}",
            case.name
        );
        let foot = verdict(&all);
        assert!(foot.contains(case.has), "{}: {foot}\n{all}", case.name);
        for not in case.has_not {
            assert!(!foot.contains(not), "{}: {foot}\n{all}", case.name);
        }
        if case.has == NOT_INSTALLED {
            assert!(foot.starts_with('\u{26a0}'), "{}: {foot}", case.name);
            assert_eq!(
                all.matches(NOT_INSTALLED).count(),
                1,
                "{}: the not-installed line is printed once:\n{all}",
                case.name
            );
            assert!(
                all.contains("C#: not installed") && all.contains(CSINDEX_INSTALL),
                "{}: COVERAGE carries the install command:\n{all}",
                case.name
            );
            assert!(
                !all.contains("retriever failed"),
                "{}: a missing helper did not fail:\n{all}",
                case.name
            );
        }
    }
}

/// Case 8: `--strict` still fails over a missing helper, and names the
/// command that installs it.
#[cfg(unix)]
#[test]
fn strict_still_fails_over_a_helper_that_is_not_installed() {
    let repo = NoHelper::new();
    repo.write("a.py", PY_BOUNDED_PUT);
    repo.write("L.csproj", CSPROJ);
    repo.write("Main.cs", CS_MAIN);
    repo.commit_then_stage(&[]);
    let (out, _) = repo.scan(&["--strict"]);
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(1), "{all}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(CSINDEX_INSTALL),
        "{all}"
    );
}

/// A failing helper stub for TypeScript: installed, and broken.
fn failing_tsindex(repo: &NoHelper) -> PathBuf {
    let ts = repo.dir.path().join("tsindex");
    rvl_testgate::write_executable(
        &ts,
        "#!/bin/sh\necho 'tsindex: unexpected end of input' >&2\nexit 1\n",
    );
    ts
}

const TS_FETCH: &str = "export async function get(u: string) {\n  return await fetch(u);\n}\n";

/// A helper that is installed and fails, for the only language of a staged
/// change, keeps today's verdict: NOT CLEAN, exit 4.
#[cfg(unix)]
#[test]
fn an_installed_helper_that_fails_still_blocks_a_change_nothing_read() {
    let repo = NoHelper::new();
    repo.write("a.py", PY_BOUNDED_PUT);
    repo.commit_then_stage(&[("api.ts", TS_FETCH)]);
    let ts = failing_tsindex(&repo);
    let (out, doc) = repo.scan_with(PRE_COMMIT, Some(&ts));
    let all = combined(&out);
    assert_eq!(exit_of(&out, &doc, &all), 4, "{all}");
    let foot = verdict(&all);
    assert!(foot.contains("NOT CLEAN"), "{all}");
    assert!(all.contains("TypeScript: retriever failed"), "{all}");
    assert!(!all.contains("not checked: helper"), "{all}");
}

/// One language whose helper is not installed beside one whose helper fails:
/// the failure decides the verdict and the exit, as before, and the missing
/// one is still named as not installed.
#[cfg(unix)]
#[test]
fn a_failure_beside_a_missing_helper_decides_and_both_are_named() {
    // A hook scan of a change that is only those two languages: nothing read.
    let repo = NoHelper::new();
    repo.write("a.py", PY_BOUNDED_PUT);
    repo.write("L.csproj", CSPROJ);
    repo.commit_then_stage(&[("Main.cs", CS_MAIN), ("api.ts", TS_FETCH)]);
    let ts = failing_tsindex(&repo);
    let (out, doc) = repo.scan_with(PRE_COMMIT, Some(&ts));
    let all = combined(&out);
    assert_eq!(exit_of(&out, &doc, &all), 4, "{all}");
    assert!(verdict(&all).contains("NOT CLEAN"), "{all}");
    assert!(all.contains("TypeScript: retriever failed"), "{all}");
    assert!(
        all.contains("C#: not installed") && all.contains(CSINDEX_INSTALL),
        "{all}"
    );

    // A full scan that read the Python: NOT CLEAN names the failure, and the
    // missing helper is named beside it.
    let repo = NoHelper::new();
    repo.write("a.py", PY_BOUNDED_PUT);
    repo.write("L.csproj", CSPROJ);
    repo.write("Main.cs", CS_MAIN);
    repo.write("tsconfig.json", "{\"compilerOptions\":{}}\n");
    repo.write("api.ts", TS_FETCH);
    repo.commit_then_stage(&[]);
    let ts = failing_tsindex(&repo);
    let (out, doc) = repo.scan_with(&[], Some(&ts));
    let all = combined(&out);
    assert_eq!(exit_of(&out, &doc, &all), 0, "fails open:\n{all}");
    let foot = verdict(&all);
    assert!(
        foot.contains("NOT CLEAN \u{2014} TypeScript not scanned"),
        "{foot}\n{all}"
    );
    assert!(foot.contains(NOT_INSTALLED), "{foot}\n{all}");
    assert!(all.contains("C#: not installed"), "{all}");
    let langs = doc.as_ref().unwrap()["coverage"].to_string();
    assert!(langs.contains("not_installed"), "{langs}");
}

/// No verdict line, and nothing that says clean: the scan read no code.
fn assert_no_verdict(all: &str, name: &str) {
    assert!(
        !all.lines()
            .any(|l| l.starts_with(['\u{26a0}', '\u{2713}', '\u{2717}'])),
        "{name}: no verdict line:\n{all}"
    );
    assert!(
        !all.to_lowercase().contains("clean"),
        "{name}: nothing says clean:\n{all}"
    );
}

/// One language whose helper or toolchain is not installed under
/// [`NoHelper`]: the file that brings it into scope, and what names the tool
/// and its install command.
struct Tool {
    lang: &'static str,
    /// Committed beside the readable language before a hook scan.
    marker: &'static [(&'static str, &'static str)],
    file: (&'static str, &'static str),
    /// The scan has the Python stub; false hides it, so `python3` is missing.
    python: bool,
    tool: &'static str,
    install: &'static str,
}

const JAVA_MAIN: &str = "public class Tally {\n    public static void main(String[] a) {}\n}\n";

const TOOLS: &[Tool] = &[
    Tool {
        lang: "TypeScript",
        marker: &[],
        file: ("api.ts", TS_FETCH),
        python: true,
        tool: "`node` is not installed",
        install: "install Node.js (`node`)",
    },
    Tool {
        lang: "Java",
        marker: &[],
        file: ("Tally.java", JAVA_MAIN),
        python: true,
        tool: "`java` is not installed",
        install: "install a JDK 11+ (`java`)",
    },
    Tool {
        lang: "Python",
        marker: &[],
        file: ("b.py", PY_BOUNDED_PUT),
        python: false,
        tool: "`python3` is not installed",
        install: "install Python 3 (`python3`)",
    },
    Tool {
        lang: "C#",
        marker: &[("L.csproj", CSPROJ)],
        file: ("Main.cs", CS_MAIN),
        python: true,
        tool: "csindex",
        install: CSINDEX_INSTALL,
    },
];

const GO_MOD: &str = "module example.invalid/tally\n\ngo 1.22\n";
const GO_MAIN: &str = "package main\n\nfunc main() {}\n";

impl NoHelper {
    /// The scan with Go read by its stub and `tool`'s language unread.
    fn scan_missing(
        &self,
        tool: &Tool,
        extra: &[&str],
    ) -> (std::process::Output, Option<serde_json::Value>) {
        let go = self.dir.path().join("goindex");
        self.scan_env(
            extra,
            None,
            tool.python,
            &[("RVL_GOINDEX", go.to_str().unwrap())],
        )
    }
}

/// The verdict line names `tool`'s language as not checked, once, and
/// COVERAGE carries the command that installs it.
fn assert_named_not_checked(tool: &Tool, all: &str) {
    let note = format!(
        "{} not checked: helper not installed (install command under COVERAGE)",
        tool.lang
    );
    let foot = verdict(all);
    assert!(
        foot.starts_with('\u{26a0}') && foot.ends_with(&note),
        "{}: {foot}\n{all}",
        tool.lang
    );
    assert_eq!(
        all.lines().filter(|l| l.contains(&note)).count(),
        1,
        "{}: the line is printed once:\n{all}",
        tool.lang
    );
    let coverage = all
        .split_once("COVERAGE\n")
        .map(|(_, rest)| rest)
        .unwrap_or_else(|| panic!("{}: no COVERAGE:\n{all}", tool.lang));
    assert!(
        coverage.contains(&format!("{}: not installed", tool.lang))
            && coverage.contains(tool.install),
        "{}: COVERAGE carries the install command:\n{all}",
        tool.lang
    );
    assert!(!all.contains("NOT CLEAN"), "{}:\n{all}", tool.lang);
}

/// A hook scan whose only staged file is in a language nothing here can read
/// for want of an install: named, never blocking.
#[cfg(unix)]
#[test]
fn a_hook_never_blocks_on_a_missing_tool() {
    for tool in TOOLS {
        let repo = NoHelper::new();
        repo.write("go.mod", GO_MOD);
        repo.write("main.go", GO_MAIN);
        for (rel, body) in tool.marker {
            repo.write(rel, body);
        }
        repo.commit_then_stage(&[tool.file]);
        let (out, doc) = repo.scan_missing(tool, PRE_COMMIT);
        let all = combined(&out);
        assert_eq!(out.status.code(), Some(0), "{}:\n{all}", tool.lang);
        assert_eq!(exit_of(&out, &doc, &all), 0, "{}:\n{all}", tool.lang);
        assert_named_not_checked(tool, &all);
    }
}

/// A hook scan that is not incremental reads the whole repository, and still
/// never blocks when its only language went unread for want of an install.
#[cfg(unix)]
#[test]
fn a_whole_repository_hook_scan_never_blocks_on_a_missing_tool() {
    for tool in TOOLS {
        let repo = NoHelper::new();
        for (rel, body) in tool.marker {
            repo.write(rel, body);
        }
        repo.write(tool.file.0, tool.file.1);
        repo.commit_then_stage(&[]);
        let (out, doc) = repo.scan_missing(tool, &["--hook", "pre-commit"]);
        let all = combined(&out);
        assert_eq!(out.status.code(), Some(0), "{}:\n{all}", tool.lang);
        assert_eq!(exit_of(&out, &doc, &all), 0, "{}:\n{all}", tool.lang);
        assert_named_not_checked(tool, &all);
    }
}

/// A full scan that read Go beside the language that went unread: named, and
/// exit 0.
#[cfg(unix)]
#[test]
fn a_full_scan_that_reads_some_code_names_a_missing_tool() {
    for tool in TOOLS {
        let repo = NoHelper::new();
        repo.write("go.mod", GO_MOD);
        repo.write("main.go", GO_MAIN);
        for (rel, body) in tool.marker {
            repo.write(rel, body);
        }
        repo.write(tool.file.0, tool.file.1);
        repo.commit_then_stage(&[]);
        let (out, doc) = repo.scan_missing(tool, &[]);
        let all = combined(&out);
        assert_eq!(out.status.code(), Some(0), "{}:\n{all}", tool.lang);
        assert_eq!(exit_of(&out, &doc, &all), 0, "{}:\n{all}", tool.lang);
        assert_named_not_checked(tool, &all);
    }
}

/// A full scan of a repository whose only code is in that language reads no
/// code at all: a setup failure, exit 1, naming the tool and its install
/// command, with no verdict.
#[cfg(unix)]
#[test]
fn a_full_scan_that_reads_no_code_exits_1_and_names_the_tool() {
    for tool in TOOLS {
        let repo = NoHelper::new();
        for (rel, body) in tool.marker {
            repo.write(rel, body);
        }
        repo.write(tool.file.0, tool.file.1);
        repo.commit_then_stage(&[]);
        let (out, _) = repo.scan_missing(tool, &[]);
        let all = combined(&out);
        assert_eq!(out.status.code(), Some(1), "{}:\n{all}", tool.lang);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("setup problem, not a finding")
                && stderr.contains(tool.tool)
                && stderr.contains(tool.install),
            "{}: names the tool and its install command:\n{all}",
            tool.lang
        );
        assert_no_verdict(&all, tool.lang);
    }
}

/// `java` installed and broken keeps today's verdict: NOT CLEAN, exit 4 on a
/// hook scan that read nothing, and NOT CLEAN beside code that was read.
#[cfg(unix)]
#[test]
fn an_installed_java_that_fails_is_still_not_clean() {
    let broken = |repo: &NoHelper| {
        rvl_testgate::write_executable(
            &repo.dir.path().join("tools/java"),
            "#!/bin/sh\necho 'Error: could not reserve space for the object heap' >&2\nexit 1\n",
        );
    };
    let java = &TOOLS[1];

    let repo = NoHelper::new();
    repo.write("go.mod", GO_MOD);
    repo.write("main.go", GO_MAIN);
    repo.commit_then_stage(&[java.file]);
    broken(&repo);
    let (out, doc) = repo.scan_missing(java, PRE_COMMIT);
    let all = combined(&out);
    assert_eq!(exit_of(&out, &doc, &all), 4, "{all}");
    assert!(verdict(&all).contains("NOT CLEAN"), "{all}");
    assert!(all.contains("Java: retriever failed"), "{all}");
    assert!(!all.contains("not checked: helper"), "{all}");

    let repo = NoHelper::new();
    repo.write("go.mod", GO_MOD);
    repo.write("main.go", GO_MAIN);
    repo.write(java.file.0, java.file.1);
    repo.commit_then_stage(&[]);
    broken(&repo);
    let (out, doc) = repo.scan_missing(java, &[]);
    let all = combined(&out);
    assert_eq!(exit_of(&out, &doc, &all), 0, "fails open:\n{all}");
    assert!(
        verdict(&all).contains("NOT CLEAN \u{2014} Java not scanned"),
        "{all}"
    );
}

/// Python and C# staged, neither installed: one line names both, and the
/// commit is not blocked.
#[cfg(unix)]
#[test]
fn two_missing_tools_are_named_on_one_line() {
    let repo = NoHelper::new();
    repo.write("a.py", PY_BOUNDED_PUT);
    repo.write("L.csproj", CSPROJ);
    repo.commit_then_stage(&[("b.py", PY_BOUNDED_PUT), ("Main.cs", CS_MAIN)]);
    let (out, doc) = repo.scan_without_python(PRE_COMMIT, &[]);
    let all = combined(&out);
    assert_eq!(exit_of(&out, &doc, &all), 0, "{all}");
    let foot = verdict(&all);
    assert!(
        foot.ends_with(
            "Python, C# not checked: helpers not installed (install commands under COVERAGE)"
        ),
        "{foot}\n{all}"
    );
    assert!(!all.contains("NOT CLEAN"), "{all}");
    assert!(all.contains("install Python 3 (`python3`)"), "{all}");
    assert!(all.contains(CSINDEX_INSTALL), "{all}");
}

/// A full scan that can read none of a Go repository exits 1, and
/// RVL_ALLOW_MISSING_HELPERS still lets it run deliberately.
#[cfg(unix)]
#[test]
fn the_switch_still_lets_a_repository_no_helper_can_read_be_scanned() {
    let repo = NoHelper::new();
    repo.write("go.mod", GO_MOD);
    repo.write("main.go", GO_MAIN);
    repo.commit_then_stage(&[]);

    let (out, _) = repo.scan(&[]);
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(1), "{all}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("setup problem") && stderr.contains("RVL_ALLOW_MISSING_HELPERS"),
        "{all}"
    );

    let (out, doc) = repo.scan_env(&[], None, true, &[("RVL_ALLOW_MISSING_HELPERS", "1")]);
    let all = combined(&out);
    assert_eq!(exit_of(&out, &doc, &all), 0, "{all}");
    assert!(
        verdict(&all)
            .ends_with("Go not checked: helper not installed (install command under COVERAGE)"),
        "{all}"
    );
}

/// Every string in a JSON document, keys and values.
fn strings(v: &serde_json::Value, into: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => into.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, into)),
        serde_json::Value::Object(o) => {
            for (k, x) in o {
                into.push(k.clone());
                strings(x, into);
            }
        }
        _ => {}
    }
}

/// The `--out` document of a C#-only repository with no C# helper, scanned
/// with RVL_ALLOW_MISSING_HELPERS, names C# as not installed, exits 0, and
/// calls nothing clean.
#[cfg(unix)]
#[test]
fn the_out_document_names_a_missing_csharp_helper_and_never_says_clean() {
    let repo = NoHelper::new();
    repo.write("L.csproj", CSPROJ);
    repo.write("Main.cs", CS_MAIN);
    repo.commit_then_stage(&[]);
    let (out, doc) = repo.scan_env(&[], None, true, &[("RVL_ALLOW_MISSING_HELPERS", "1")]);
    let all = combined(&out);
    assert_eq!(exit_of(&out, &doc, &all), 0, "{all}");
    let doc = doc.unwrap();
    let cov = &doc["coverage"];
    let csharp = cov["lang_status"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["lang"] == "C#")
        .unwrap_or_else(|| panic!("C# is in lang_status: {cov}"));
    assert_eq!(csharp["state"], "not_installed", "{cov}");
    assert!(
        cov["degraded"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["lang"] == "C#" && d["not_installed"] == true),
        "{cov}"
    );
    let mut all_strings = Vec::new();
    strings(&doc, &mut all_strings);
    assert!(
        !all_strings
            .iter()
            .any(|s| s.to_lowercase().contains("clean")),
        "no field says clean: {all_strings:?}"
    );
}
