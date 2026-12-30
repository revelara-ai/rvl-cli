//! ONE BACKGROUND REINDEX AT A TIME.
//!
//! A cut hook scan starts a detached reindex on every commit, and each one
//! runs the language helpers. These tests run a stub helper that records when
//! each of its runs starts and ends, and check that two reindex requests for
//! one index never run it at once, that neither request's files are lost, and
//! that a reindex killed mid-run does not block the next one.
#![cfg(unix)]

use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Generous on purpose: what is under test is the order of the runs, not how
/// fast a loaded CI machine starts a process.
const MARGIN: Duration = Duration::from_secs(20);

struct Repo {
    dir: tempfile::TempDir,
    root: PathBuf,
    stub: PathBuf,
}

impl Repo {
    /// A Go repo of two files whose retriever stub logs `start <pid>` and
    /// `end <pid>` around each run, waits while the file `hold` exists, and
    /// reports that it read what it was given.
    fn new() -> Repo {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("alpha.go"), "package quill\n\nfunc Alpha() {}\n").unwrap();
        std::fs::write(root.join("beta.go"), "package quill\n\nfunc Beta() {}\n").unwrap();
        let d = dir.path().display().to_string();
        let stub = dir.path().join("goindex-stub");
        rvl_testgate::write_executable(
            &stub,
            &format!(
                concat!(
                    "#!/bin/sh\n",
                    "case \"$*\" in *packet-schema*) echo 2; exit 0;; esac\n",
                    "echo \"start $$\" >> {d}/runs\n",
                    "while [ -e {d}/hold ]; do sleep 0.05; done\n",
                    "sleep 0.3\n",
                    "echo \"end $$\" >> {d}/runs\n",
                    "echo '{{\"packet_schema\":2,\"kind\":\"repo_config\",",
                    "\"snapshot_id\":\"stub\",\"constructions\":[]}}'\n",
                    "echo '{{\"packet_schema\":2,\"kind\":\"retrieval_stats\",",
                    "\"snapshot_id\":\"stub\",\"files_total\":1,\"files_parsed\":1}}'\n",
                ),
                d = d
            ),
        );
        Repo { dir, root, stub }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rvl"));
        cmd.current_dir(&self.root)
            .env("HOME", self.dir.path().join("home"))
            .env("RVL_CACHE_DIR", self.dir.path().join("cache"))
            .env("RVL_INDEX_DIR", self.dir.path().join("index"))
            .env("RVL_OFFLINE", "1")
            .env("RVL_GOINDEX", &self.stub)
            .args(args);
        cmd
    }

    fn rvl(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Start a reindex of `files` without waiting for it.
    fn spawn_reindex(&self, files: &str) -> Child {
        self.command(&["index", "reindex", ".", "--files", files])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn hold(&self) {
        std::fs::write(self.dir.path().join("hold"), "").unwrap();
    }

    fn release(&self) {
        std::fs::remove_file(self.dir.path().join("hold")).unwrap();
    }

    /// The stub's log: `(event, pid)` pairs in the order they happened.
    fn runs(&self) -> Vec<(String, i32)> {
        std::fs::read_to_string(self.dir.path().join("runs"))
            .unwrap_or_default()
            .lines()
            .map(|l| {
                let (event, pid) = l.split_once(' ').unwrap();
                (event.to_string(), pid.trim().parse().unwrap())
            })
            .collect()
    }

    fn starts(&self) -> usize {
        self.runs().iter().filter(|(e, _)| e == "start").count()
    }

    fn wait_for_starts(&self, n: usize) {
        let until = Instant::now() + MARGIN;
        while self.starts() < n {
            assert!(Instant::now() < until, "the helper never ran {n} time(s)");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Each run of the helper ended before the next one started.
    fn assert_never_concurrent(&self) {
        let runs = self.runs();
        assert!(!runs.is_empty(), "the helper never ran");
        for pair in runs.chunks(2) {
            match pair {
                [(start, a), (end, b)] if start == "start" && end == "end" && a == b => {}
                _ => panic!("two helper runs overlapped: {runs:?}"),
            }
        }
    }

    /// Both files are in the index: a reindex of them reads neither again.
    fn assert_both_indexed(&self) {
        let before = self.starts();
        let out = self.rvl(&["index", "reindex", ".", "--files", "alpha.go,beta.go"]);
        let all = combined(&out);
        assert!(out.status.success(), "{all}");
        assert!(
            all.contains("reused 2 unchanged, retrieved 0 changed"),
            "both requested files were indexed:\n{all}"
        );
        assert_eq!(self.starts(), before, "nothing was left to read");
    }
}

/// Is `pid` gone? A killed orphan is a zombie until its new parent reaps it,
/// and a zombie runs nothing, so it counts as gone.
fn gone_within(pid: i32, wait: Duration) -> bool {
    let until = Instant::now() + wait;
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

/// Wait for `child` up to `wait`; kill it and fail if it is still running.
fn finish_within(mut child: Child, wait: Duration, what: &str) -> Output {
    let until = Instant::now() + wait;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > until {
            child.kill().ok();
            let out = child.wait_with_output().unwrap();
            panic!(
                "{what} was still running after {wait:?}:\n{}",
                combined(&out)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().unwrap()
}

fn detached_pid(out: &Output) -> i32 {
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .split("detached (pid ")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
        .and_then(|pid| pid.parse().ok())
        .unwrap_or_else(|| panic!("no detached pid in:\n{}", combined(out)))
}

fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// A request that arrives while a reindex is running starts no helper and
/// returns at once; the running reindex reads its file before it exits.
#[test]
fn a_reindex_request_during_a_running_reindex_is_queued_for_it() {
    let r = Repo::new();
    r.hold();
    let first = r.spawn_reindex("alpha.go");
    r.wait_for_starts(1);

    let second = finish_within(r.spawn_reindex("beta.go"), MARGIN, "the second request");
    let all = combined(&second);
    assert!(second.status.success(), "{all}");
    assert!(
        all.contains("another reindex of this index is running"),
        "the second request says it was queued:\n{all}"
    );
    assert_eq!(r.starts(), 1, "the second request started no helper");

    r.release();
    let first = finish_within(first, MARGIN, "the first reindex");
    let all = combined(&first);
    assert!(first.status.success(), "{all}");
    assert_eq!(
        all.matches("reindexed:").count(),
        2,
        "the running reindex read the queued file too:\n{all}"
    );
    r.assert_never_concurrent();
    r.assert_both_indexed();
}

/// Two background reindex requests started together never run the helper at
/// once, and the union of their files is indexed afterward.
#[test]
fn two_detached_reindexes_started_together_run_the_helper_one_at_a_time() {
    let r = Repo::new();
    let spawn = |files: &str| {
        r.command(&["index", "reindex", ".", "--files", files, "--detach"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let (a, b) = (spawn("alpha.go"), spawn("beta.go"));
    for out in [a.wait_with_output().unwrap(), b.wait_with_output().unwrap()] {
        assert!(out.status.success(), "{}", combined(&out));
        let pid = detached_pid(&out);
        assert!(
            gone_within(pid, MARGIN),
            "the detached reindex {pid} never ended"
        );
    }
    r.assert_never_concurrent();
    r.assert_both_indexed();
}

/// A reindex killed while it holds the lock does not block the next one, and
/// the next one also reads the files the killed one never finished.
#[test]
fn a_killed_reindex_does_not_block_the_next_one() {
    let r = Repo::new();
    r.hold();
    let out = r.rvl(&["index", "reindex", ".", "--files", "alpha.go", "--detach"]);
    assert!(out.status.success(), "{}", combined(&out));
    let pid = detached_pid(&out);
    r.wait_for_starts(1);
    let _ = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status();
    assert!(
        gone_within(pid, MARGIN),
        "the reindex {pid} survived SIGKILL"
    );
    // The helper leads its own process group and outlives its parent's
    // SIGKILL; stop it so its half-done run does not reach the log.
    let stub = r.runs()[0].1;
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{stub}")])
        .status();
    assert!(gone_within(stub, MARGIN), "the stub {stub} survived");
    r.release();

    let next = finish_within(r.spawn_reindex("beta.go"), MARGIN, "the next reindex");
    let all = combined(&next);
    assert!(next.status.success(), "{all}");
    assert!(
        !all.contains("another reindex of this index is running"),
        "the killed reindex no longer holds the lock:\n{all}"
    );
    assert_eq!(r.starts(), 2, "the next reindex ran the helper:\n{all}");
    r.assert_both_indexed();
}
