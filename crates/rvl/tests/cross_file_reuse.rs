//! A WARM SCAN NOTICES A CHANGE IN ONE FILE THAT AFFECTS ANOTHER.
//!
//! A Go or Python call site's packets hold facts from other files: the client
//! another file builds, the caller in another file that bounds the call. A
//! warm scan reused the call site's packets while its own content was the
//! same, so removing a timeout in the other file left a commit clean that an
//! empty index blocked, and adding one left it blocked.
//!
//! Each case scans, edits only the other file, and scans again: the warm
//! answer must be the one an empty index gives.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The crate directory, read at run time (see `http_client_whole_call.rs`).
fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into())
        .into()
}

/// A call site whose bound lives in another file.
struct Fixture {
    files: &'static [(&'static str, &'static str)],
    /// The other file, and its body with and without the bound.
    other: &'static str,
    bounded: &'static str,
    unbounded: &'static str,
    specs: &'static str,
    judgments: &'static str,
}

static GO: Fixture = Fixture {
    files: &[
        ("go.mod", "module example.invalid/ledger\n\ngo 1.22\n"),
        (
            "main.go",
            "package main\n\nimport \"net/http\"\n\nfunc main() {\n\
             \tr, _ := http.NewRequest(\"GET\", \"https://ledger.example.invalid/\", nil)\n\
             \tresp, err := c.Do(r)\n\tif err == nil {\n\t\tresp.Body.Close()\n\t}\n}\n",
        ),
    ],
    other: "client.go",
    bounded: "package main\n\nimport (\n\t\"net/http\"\n\t\"time\"\n)\n\n\
              var c = &http.Client{Timeout: 5 * time.Second}\n",
    unbounded: "package main\n\nimport \"net/http\"\n\nvar c = &http.Client{}\n",
    specs: r#"{"apis":[{"type":"net/http.Client","method":"Do","site_count":1,"blocking":"yes","bounded_by":["client_config","context"],"confidence":1,"rationale":"blocks on network I/O"}],
"configs":[{"type":"net/http.Client","bounds":"whole_call","scope":"this_client","confidence":1,"fields":["Timeout"],"rationale":"bounded end to end only when Timeout is set"}]}"#,
    judgments: r#"[{"api":"net/http.Client.Do","scope":"runtime","verdict":"surface","severity":"high","control":"RC-019"}]"#,
};

static PYTHON: Fixture = Fixture {
    files: &[(
        "main.py",
        "import aiohttp\n\n\nasync def fetch(url):\n    return await aiohttp.request(\"GET\", url)\n",
    )],
    other: "caller.py",
    bounded: "import asyncio\n\nfrom main import fetch\n\n\nasync def run():\n    \
              return await asyncio.wait_for(fetch(\"https://ledger.example.invalid/\"), timeout=5)\n",
    unbounded: "import asyncio\n\nfrom main import fetch\n\n\nasync def run():\n    \
                return await fetch(\"https://ledger.example.invalid/\")\n",
    specs: r#"{"apis":[{"type":"aiohttp","method":"request","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":1,"rationale":"blocks on network I/O"}],"configs":[]}"#,
    judgments: r#"[{"api":"aiohttp.request","scope":"runtime","verdict":"surface","severity":"high","control":"RC-019"}]"#,
};

#[derive(Clone, Copy)]
enum Mode {
    PreCommit,
    PrePush,
    /// `rvl scan --incremental` with no hook flags.
    Plain,
    /// `rvl scan` with no flags.
    Full,
}

/// goindex built once from this tree for every test here, or `None` (with the
/// reason given) when there is no Go toolchain.
fn goindex() -> Option<&'static Path> {
    static BUILT: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let dir =
                std::env::temp_dir().join(format!("cross-file-goindex-{}", std::process::id()));
            let bin = dir.join("goindex");
            match Command::new("go")
                .args(["build", "-o"])
                .arg(&bin)
                .arg(".")
                .current_dir(manifest_dir().join("../../helpers/goindex"))
                .env_remove("GOROOT")
                .output()
            {
                Ok(out) if out.status.success() => Some(bin),
                Ok(out) => panic!(
                    "goindex failed to build: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
                Err(e) => {
                    rvl_testgate::skip("goindex", format_args!("`go` not available: {e}"));
                    None
                }
            }
        })
        .as_deref()
}

struct Repo {
    dir: tempfile::TempDir,
    root: PathBuf,
    mode: Mode,
    goindex: Option<&'static Path>,
    /// PATH for rvl and its helpers; `None` inherits the test's.
    path: Option<std::ffi::OsString>,
}

impl Repo {
    /// The fixtures written and made the change under `mode`: staged for a
    /// commit, committed past the pushed base for a push.
    fn new(fixtures: &[&Fixture], other_bounded: bool, mode: Mode) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir_all(&root).unwrap();
        let (mut specs, mut judgments) = (Vec::new(), Vec::new());
        for fx in fixtures {
            for (rel, body) in fx.files {
                std::fs::write(root.join(rel), body).unwrap();
            }
            let body = if other_bounded {
                fx.bounded
            } else {
                fx.unbounded
            };
            std::fs::write(root.join(fx.other), body).unwrap();
            let s: serde_json::Value = serde_json::from_str(fx.specs).unwrap();
            specs.extend(s["apis"].as_array().unwrap().iter().cloned());
            let mut j: Vec<serde_json::Value> = serde_json::from_str(fx.judgments).unwrap();
            judgments.append(&mut j);
        }
        let configs: Vec<serde_json::Value> = fixtures
            .iter()
            .flat_map(|fx| {
                let s: serde_json::Value = serde_json::from_str(fx.specs).unwrap();
                s["configs"].as_array().unwrap().clone()
            })
            .collect();
        std::fs::write(
            dir.path().join("specs.json"),
            serde_json::json!({"apis": specs, "configs": configs}).to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("judgments.json"),
            serde_json::Value::from(judgments).to_string(),
        )
        .unwrap();
        let repo = Repo {
            dir,
            root,
            mode,
            goindex: if fixtures.iter().any(|f| std::ptr::eq(*f, &GO)) {
                goindex()
            } else {
                None
            },
            path: None,
        };
        repo.git(&["init", "-q", "-b", "main"]);
        repo.git(&["config", "user.email", "dev@example.invalid"]);
        repo.git(&["config", "user.name", "Dev"]);
        repo.git(&["config", "commit.gpgsign", "false"]);
        repo.git(&["commit", "-q", "--allow-empty", "-m", "seed"]);
        if let Mode::PrePush = mode {
            let origin = repo.dir.path().join("origin.git");
            repo.git(&["init", "-q", "--bare", origin.to_str().unwrap()]);
            repo.git(&["remote", "add", "origin", origin.to_str().unwrap()]);
            repo.git(&["push", "-q", "-u", "origin", "main"]);
        }
        repo.publish();
        repo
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

    /// Make the working tree the change the scan is asked about.
    fn publish(&self) {
        match self.mode {
            Mode::PreCommit => self.git(&["add", "-A"]),
            Mode::PrePush => {
                self.git(&["add", "-A"]);
                self.git(&["commit", "-q", "--allow-empty", "-m", "change"]);
            }
            Mode::Plain | Mode::Full => {}
        }
    }

    fn write(&self, rel: &str, body: &str) {
        std::fs::write(self.root.join(rel), body).unwrap();
        self.publish();
    }

    fn remove(&self, rel: &str) {
        std::fs::remove_file(self.root.join(rel)).unwrap();
        self.publish();
    }

    /// Scan with the packet index named `index`; returns the output, the
    /// exit code and the findings of `--out`.
    fn scan(&self, index: &str) -> (String, Option<i32>, serde_json::Value) {
        let d = self.dir.path();
        let out_json = d.join("out.json");
        let mut c = Command::new(env!("CARGO_BIN_EXE_rvl"));
        c.current_dir(&self.root)
            .args(["scan", "."])
            .args(match self.mode {
                Mode::PreCommit => &["--incremental", "--changed-only", "--hook", "pre-commit"][..],
                Mode::PrePush => &["--incremental", "--changed-only", "--hook", "pre-push"][..],
                Mode::Plain => &["--incremental"][..],
                Mode::Full => &[][..],
            })
            .arg("--specs-file")
            .arg(d.join("specs.json"))
            .arg("--judgments")
            .arg(d.join("judgments.json"))
            .arg("--out")
            .arg(&out_json)
            .env("HOME", d.join("home"))
            .env("RVL_CACHE_DIR", d.join("cache"))
            .env("RVL_INDEX_DIR", d.join(index))
            .env("RVL_OFFLINE", "1");
        if let Some(goindex) = self.goindex {
            c.env("RVL_GOINDEX", goindex);
        }
        if let Some(path) = &self.path {
            c.env("PATH", path);
        }
        for k in [
            "RVL_BASE_REF",
            "GITHUB_BASE_REF",
            "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
            "RVL_ALLOW_MISSING_HELPERS",
        ] {
            c.env_remove(k);
        }
        let out: Output = c.output().expect("run rvl scan");
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let findings = std::fs::read_to_string(&out_json)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .map(|doc| doc["findings"].clone())
            .unwrap_or_else(|| panic!("no --out written:\n{all}"));
        (all, out.status.code(), findings)
    }
}

/// The "reused N files" count of a warm pass.
fn reused(all: &str) -> usize {
    all.lines()
        .find_map(|l| l.strip_prefix("incremental: reused "))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no reuse line:\n{all}"))
}

fn verdict(all: &str) -> &str {
    all.lines()
        .rev()
        .find(|l| l.contains("advisory") || l.contains("blocked"))
        .unwrap_or_else(|| panic!("no verdict line:\n{all}"))
}

/// Scan, change only the other file's bound, scan again: the warm answer is
/// the empty index's, in both directions.
fn a_change_in_the_other_file_is_seen(fx: &Fixture, mode: Mode) {
    for bounded_first in [true, false] {
        let repo = Repo::new(&[fx], bounded_first, mode);
        if std::ptr::eq(fx, &GO) && repo.goindex.is_none() {
            return;
        }
        let blocked = |bounded: bool| Some(if bounded { 0 } else { 3 });
        let (all, code, _) = repo.scan("warm");
        assert_eq!(code, blocked(bounded_first), "first scan:\n{all}");

        let body = if bounded_first {
            fx.unbounded
        } else {
            fx.bounded
        };
        repo.write(fx.other, body);
        let (warm_all, warm_code, warm_findings) = repo.scan("warm");
        let (cold_all, cold_code, cold_findings) = repo.scan("cold");
        assert_eq!(
            cold_code,
            blocked(!bounded_first),
            "empty index:\n{cold_all}"
        );
        assert_eq!(
            (warm_code, &warm_findings),
            (cold_code, &cold_findings),
            "bounded first: {bounded_first}\nwarm:\n{warm_all}\nempty index:\n{cold_all}"
        );
    }
}

#[test]
fn go_pre_commit_sees_a_change_in_the_file_that_builds_the_client() {
    a_change_in_the_other_file_is_seen(&GO, Mode::PreCommit);
}

#[test]
fn go_pre_push_sees_a_change_in_the_file_that_builds_the_client() {
    a_change_in_the_other_file_is_seen(&GO, Mode::PrePush);
}

#[test]
fn go_incremental_scan_sees_a_change_in_the_file_that_builds_the_client() {
    a_change_in_the_other_file_is_seen(&GO, Mode::Plain);
}

#[test]
fn python_pre_commit_sees_a_change_in_the_calling_file() {
    a_change_in_the_other_file_is_seen(&PYTHON, Mode::PreCommit);
}

#[test]
fn python_pre_push_sees_a_change_in_the_calling_file() {
    a_change_in_the_other_file_is_seen(&PYTHON, Mode::PrePush);
}

/// The other file loses its bound while a full scan reads the code: the
/// commit scan after it gives the empty index's answer.
#[cfg(unix)]
#[test]
fn a_change_during_a_full_scan_is_seen_by_the_next_commit_scan() {
    use std::os::unix::fs::PermissionsExt;
    let mut repo = Repo::new(&[&GO], true, Mode::Full);
    let Some(goindex) = repo.goindex else {
        return;
    };
    // The real helper, then the edit, once its answer holds call sites.
    let d = repo.dir.path();
    std::fs::write(d.join("unbounded.go"), GO.unbounded).unwrap();
    let wrapper = d.join("goindex.sh");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nout=$('{}' \"$@\") || exit $?\nprintf '%s\\n' \"$out\"\n\
             case $out in *'\"site_key\"'*) cp '{}' '{}' ;; esac\n",
            goindex.display(),
            d.join("unbounded.go").display(),
            repo.root.join(GO.other).display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    repo.goindex = Some(Box::leak(wrapper.into_boxed_path()));
    let (all, code, _) = repo.scan("warm");
    assert_eq!(code, Some(0), "full scan:\n{all}");
    assert_eq!(
        std::fs::read_to_string(repo.root.join(GO.other)).unwrap(),
        GO.unbounded
    );

    repo.goindex = Some(goindex);
    repo.mode = Mode::PreCommit;
    repo.publish();
    let (warm_all, warm_code, warm_findings) = repo.scan("warm");
    let (cold_all, cold_code, cold_findings) = repo.scan("cold");
    assert_eq!(cold_code, Some(3), "empty index:\n{cold_all}");
    assert_eq!(
        (warm_code, &warm_findings),
        (cold_code, &cold_findings),
        "warm:\n{warm_all}\nempty index:\n{cold_all}"
    );
}

/// Nothing changed: every file is reused. Another file added or deleted:
/// none is.
#[test]
fn adding_or_deleting_another_file_makes_the_entries_a_miss() {
    let repo = Repo::new(&[&PYTHON], true, Mode::PreCommit);
    let (all, _, _) = repo.scan("warm");
    assert_eq!(reused(&all), 0, "{all}");
    let (all, _, _) = repo.scan("warm");
    assert_eq!(reused(&all), 2, "nothing changed:\n{all}");

    repo.write("NOTES.txt", "ledger notes\n");
    let (all, _, _) = repo.scan("warm");
    assert_eq!(reused(&all), 0, "a file was added:\n{all}");
    let (all, _, _) = repo.scan("warm");
    assert_eq!(reused(&all), 2, "nothing changed:\n{all}");

    repo.remove("NOTES.txt");
    let (all, _, _) = repo.scan("warm");
    assert_eq!(reused(&all), 0, "a file was deleted:\n{all}");
}

/// Go cannot be read (no `go` on PATH) and Python can: three pushes in a row
/// give one answer.
#[cfg(unix)]
#[test]
fn a_repeated_push_with_go_unreadable_gives_the_same_verdict() {
    let mut repo = Repo::new(&[&GO, &PYTHON], true, Mode::PrePush);
    if repo.goindex.is_none() {
        return;
    }
    // A closed PATH of the tools the scan needs: `git` and `go` can share a
    // directory, so dropping the directories that hold `go` can drop `git`.
    let bin = repo.dir.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let path = std::env::var_os("PATH").unwrap_or_default();
    for tool in ["git", "sh", "python3"] {
        let src = std::env::split_paths(&path)
            .map(|d| d.join(tool))
            .find(|c| c.is_file())
            .unwrap_or_else(|| panic!("{tool} must exist to run this test"));
        std::os::unix::fs::symlink(&src, bin.join(tool)).unwrap();
    }
    assert!(!bin.join("go").exists());
    repo.path = Some(bin.into_os_string());
    let mut seen = Vec::new();
    for run in 1..=3 {
        let (all, code, _) = repo.scan("warm");
        assert!(
            verdict(&all).contains("Go"),
            "run {run}: Go is unread:\n{all}"
        );
        seen.push((code, verdict(&all).to_string()));
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:#?}");
}
