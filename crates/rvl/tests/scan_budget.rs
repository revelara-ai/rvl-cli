//! A HUNG HELPER MUST NOT HANG THE SCAN.
//!
//! Helpers used to run through `Command::output()` with no timeout, so one
//! that never exited hung `rvl scan` and the CI job around it. These tests run
//! a stub retriever that starts a grandchild and then sleeps far past the
//! limit, and check the four things the limit promises: the scan ends near
//! the limit, the stub's whole process group is gone, COVERAGE says the
//! language is degraded, and `--strict` turns that into exit 1, the code for
//! "the scanner broke; your code was never judged".
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

/// Generous on purpose: the limit is what is under test, not how fast a
/// loaded CI machine runs the rest of the scan.
const MARGIN: Duration = Duration::from_secs(15);

struct Repo {
    dir: tempfile::TempDir,
    root: PathBuf,
    stub: PathBuf,
}

impl Repo {
    /// A Go-only repo whose retriever is a stub that records its own pid and
    /// a grandchild's, one line per run, then waits on the grandchild for a
    /// minute.
    fn new() -> Repo {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("main.go"), "package main\n\nfunc main() {}\n").unwrap();
        std::fs::write(dir.path().join("specs.json"), r#"{"apis":[],"configs":[]}"#).unwrap();
        let stub = dir.path().join("goindex-stub");
        rvl_testgate::write_executable(
            &stub,
            &format!(
                "#!/bin/sh\ncase \"$*\" in *packet-schema*) echo 2; exit 0;; esac\necho $$ >> {d}/leader\nsleep 60 &\necho $! >> {d}/grandchild\nwait\n",
                d = dir.path().display()
            ),
        );
        Repo { dir, root, stub }
    }

    fn scan(&self, args: &[&str]) -> (Output, Duration) {
        let start = Instant::now();
        let out = Command::new(env!("CARGO_BIN_EXE_rvl"))
            .current_dir(&self.root)
            .env("HOME", self.dir.path().join("home"))
            .env("RVL_CACHE_DIR", self.dir.path().join("cache"))
            .env("RVL_INDEX_DIR", self.dir.path().join("index"))
            .env("RVL_OFFLINE", "1")
            .env("RVL_GOINDEX", &self.stub)
            .args(["scan", "."])
            .arg("--specs-file")
            .arg(self.dir.path().join("specs.json"))
            .args(args)
            .output()
            .unwrap();
        (out, start.elapsed())
    }

    /// The pids the stub recorded under `name`, one per run, in run order.
    fn pids(&self, name: &str) -> Vec<i32> {
        let path = self.dir.path().join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("the stub never wrote {}: {e}", path.display()))
            .lines()
            .map(|l| l.trim().parse().unwrap())
            .collect()
    }

    /// Neither the stub nor the grandchild it started survived the scan. The
    /// scan's own run is the first: a background reindex runs it again later.
    fn assert_no_orphan(&self) {
        for name in ["leader", "grandchild"] {
            let pid = self.pids(name)[0];
            assert!(gone(pid), "the stub's {name} (pid {pid}) outlived the scan");
        }
    }

    /// Commit nothing, but stage `main.go` in a fresh git repo, as a
    /// pre-commit hook sees it.
    fn stage(&self) {
        for args in [
            &["init", "-q", "-b", "main"][..],
            &["config", "user.email", "t@example.com"],
            &["config", "user.name", "Test"],
            &["add", "main.go"],
        ] {
            let git = Command::new("git")
                .arg("-C")
                .arg(&self.root)
                .args(args)
                .output()
                .unwrap();
            assert!(git.status.success(), "git {args:?}: {}", combined(&git));
        }
    }

    /// Wait for the background reindex to run the stub a second time, then
    /// stop that run: the stub would otherwise sleep past the test.
    fn reap_background_reindex(&self) {
        let until = Instant::now() + MARGIN;
        let leader = loop {
            let path = self.dir.path().join("leader");
            let pids: Vec<i32> = std::fs::read_to_string(&path)
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.trim().parse().ok())
                .collect();
            if let Some(&pid) = pids.get(1) {
                break pid;
            }
            assert!(
                Instant::now() < until,
                "the cut hook scan started no background reindex of the unread file"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        // The helper leads its own process group; take the grandchild with it.
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{leader}")])
            .status();
        assert!(gone(leader), "the background reindex's stub (pid {leader})");
    }
}

/// Is `pid` gone? A killed orphan is a zombie until its new parent reaps it,
/// and a zombie runs nothing, so it counts as gone. Polled briefly: the
/// reparent and reap are not instant.
fn gone(pid: i32) -> bool {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let ps = Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        let stat = String::from_utf8_lossy(&ps.stdout).trim().to_string();
        if stat.is_empty() || stat.starts_with('Z') {
            return true;
        }
        if Instant::now() > until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn assert_degraded(all: &str, limit: &str) {
    assert!(
        all.contains("timed out") && all.contains(limit) && all.contains("degraded"),
        "COVERAGE must say the language timed out on {limit} and is degraded:\n{all}"
    );
    assert!(
        !all.contains("commit clean"),
        "a scan whose helper timed out read nothing and must not pass as clean:\n{all}"
    );
}

#[test]
fn a_helper_past_the_scan_budget_is_killed_and_the_scan_fails_open() {
    let r = Repo::new();
    let (out, took) = r.scan(&["--scan-budget", "2"]);
    let all = combined(&out);
    assert!(
        took < Duration::from_secs(2) + MARGIN,
        "took {took:?}:\n{all}"
    );
    assert_eq!(out.status.code(), Some(0), "fail-open by default:\n{all}");
    assert_degraded(&all, "--scan-budget");
    r.assert_no_orphan();
}

#[test]
fn strict_turns_a_timed_out_helper_into_exit_1() {
    let r = Repo::new();
    let (out, took) = r.scan(&["--scan-budget", "2", "--strict"]);
    let all = combined(&out);
    assert!(
        took < Duration::from_secs(2) + MARGIN,
        "took {took:?}:\n{all}"
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "--strict refuses a partial answer with the scanner-broke code, never the \
         blocked-findings code 3:\n{all}"
    );
    assert!(all.contains("timed out"), "{all}");
    r.assert_no_orphan();
}

#[test]
fn the_helper_timeout_bounds_one_helper_inside_a_larger_budget() {
    let r = Repo::new();
    let (out, took) = r.scan(&["--scan-budget", "10m", "--helper-timeout", "2s"]);
    let all = combined(&out);
    assert!(
        took < Duration::from_secs(2) + MARGIN,
        "took {took:?}:\n{all}"
    );
    assert_eq!(out.status.code(), Some(0), "{all}");
    assert_degraded(&all, "--helper-timeout");
    r.assert_no_orphan();
}

#[test]
fn the_budget_comes_from_the_repo_config_when_no_flag_is_given() {
    let r = Repo::new();
    std::fs::write(r.root.join(".revelara.yaml"), "scanner:\n  timeout: 2s\n").unwrap();
    let (out, took) = r.scan(&[]);
    let all = combined(&out);
    assert!(
        took < Duration::from_secs(2) + MARGIN,
        "took {took:?}:\n{all}"
    );
    assert_degraded(&all, "scan budget of 2s");
    r.assert_no_orphan();
}

#[test]
fn a_malformed_budget_is_a_usage_error() {
    let r = Repo::new();
    let (out, _) = r.scan(&["--scan-budget", "soon"]);
    assert_eq!(out.status.code(), Some(2), "{}", combined(&out));
    assert!(
        !Path::new(&r.dir.path().join("leader")).exists(),
        "nothing may run"
    );
}

/// The pre-commit gate with nothing set: the hook's own budget applies, the
/// commit is not held for the 30m default, and a scan the budget cut fails
/// open, since the installed hook stops the commit on any nonzero exit, but is
/// never clean: the verdict says NOT CLEAN, and its `--out` document says what
/// went unread. The unread file is read again in the background.
#[test]
fn a_pre_commit_scan_cut_by_its_default_budget_fails_open_and_is_not_clean() {
    let r = Repo::new();
    r.stage();
    let out_doc = r.dir.path().join("out.json");
    let (out, took) = r.scan(&[
        "--incremental",
        "--changed-only",
        "--hook",
        "pre-commit",
        "--out",
        out_doc.to_str().unwrap(),
    ]);
    let all = combined(&out);
    assert!(
        took >= Duration::from_secs(9) && took < Duration::from_secs(10) + MARGIN,
        "the pre-commit default budget is 10s; took {took:?}:\n{all}"
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "a hook cut by its budget lets the commit through:\n{all}"
    );
    assert!(all.contains("NOT CLEAN"), "{all}");
    assert!(all.contains("scan budget ran out"), "{all}");
    for clean in ["commit clean", "\u{2713}", "pass"] {
        assert!(!all.contains(clean), "a cut scan printed {clean:?}:\n{all}");
    }

    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_doc).unwrap()).unwrap();
    assert_eq!(doc["exit"], 0, "{doc:#}");
    let coverage = &doc["coverage"];
    assert_eq!(coverage["scan_budget_spent"], true, "{coverage:#}");
    let note = coverage["degraded_note"].as_str().unwrap_or_default();
    assert!(note.contains("scan budget of 10s"), "{coverage:#}");
    r.assert_no_orphan();
    r.reap_background_reindex();
}

/// `--strict` refuses the partial answer a cut hook scan gives.
#[test]
fn strict_turns_a_cut_hook_scan_into_exit_1() {
    let r = Repo::new();
    r.stage();
    let (out, _) = r.scan(&[
        "--incremental",
        "--changed-only",
        "--hook",
        "pre-commit",
        "--scan-budget",
        "2",
        "--strict",
    ]);
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(1), "{all}");
    assert!(!all.contains("commit clean"), "{all}");
    r.assert_no_orphan();
}

/// Outside a hook, an incremental scan the budget cut has no verdict on the
/// change: exit 4.
#[test]
fn an_incremental_scan_cut_outside_a_hook_exits_4() {
    let r = Repo::new();
    r.stage();
    let out_doc = r.dir.path().join("out.json");
    let (out, _) = r.scan(&[
        "--incremental",
        "--scan-budget",
        "2",
        "--out",
        out_doc.to_str().unwrap(),
    ]);
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(4), "{all}");
    assert!(all.contains("NOT CLEAN"), "{all}");
    assert!(!all.contains("commit clean"), "{all}");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_doc).unwrap()).unwrap();
    assert_eq!(doc["coverage"]["scan_budget_spent"], true, "{doc:#}");
    r.assert_no_orphan();
    assert_eq!(
        r.pids("leader").len(),
        1,
        "only a hook scan starts a background reindex"
    );
}
