//! ONE BACKGROUND REINDEX AT A TIME.
//!
//! A cut hook scan starts a detached reindex on every commit, and each one
//! runs the language helpers. These tests run a stub helper that records when
//! each of its runs starts and ends, and check that two reindex requests for
//! one index never run it at once, that neither request's files are lost, and
//! that a reindex killed mid-run does not block the next one. r1 and r2 run a
//! quick run of commits whose hook scans the budget cuts; r3 runs two
//! repositories with their own index directories side by side.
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
        Repo::with_stub(concat!(
            "echo \"start $$\" >> {d}/runs\n",
            "while [ -e {d}/hold ]; do sleep 0.05; done\n",
            "sleep 0.3\n",
            "echo \"end $$\" >> {d}/runs\n",
        ))
    }

    /// A Go repo of two files whose retriever stub runs `body` (with `{d}`
    /// naming the scratch directory) and then reports that it read what it
    /// was given.
    fn with_stub(body: &str) -> Repo {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("alpha.go"), "package quill\n\nfunc Alpha() {}\n").unwrap();
        std::fs::write(root.join("beta.go"), "package quill\n\nfunc Beta() {}\n").unwrap();
        let stub = dir.path().join("goindex-stub");
        rvl_testgate::write_executable(
            &stub,
            &format!(
                concat!(
                    "#!/bin/sh\n",
                    "case \"$*\" in *packet-schema*) echo 2; exit 0;; esac\n",
                    "{body}",
                    "echo '{{\"packet_schema\":2,\"kind\":\"repo_config\",",
                    "\"snapshot_id\":\"stub\",\"constructions\":[]}}'\n",
                    "echo '{{\"packet_schema\":2,\"kind\":\"retrieval_stats\",",
                    "\"snapshot_id\":\"stub\",\"files_total\":1,\"files_parsed\":1}}'\n",
                ),
                body = body.replace("{d}", &dir.path().display().to_string())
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

/// How many commits r1 and r2 make in quick order.
const COMMITS: usize = 20;

/// A stub for cut hook scans: run by a scan, it sleeps far past the scan's
/// budget, so the budget always cuts the scan; run by a reindex, it logs its
/// run and takes long enough that the next few commits' reindexes arrive
/// while it is still running.
const CUT_SCAN_STUB: &str = concat!(
    "case \"$(ps -ww -o args= -p $PPID)\" in\n",
    "  *' index reindex '*) ;;\n",
    "  *) sleep 60; exit 0;;\n",
    "esac\n",
    "echo \"start $$\" >> {d}/runs\n",
    "sleep 6\n",
    "echo \"end $$\" >> {d}/runs\n",
);

/// Long enough for a reindex that finds another running to queue its files
/// and exit; much shorter than one background run of [`CUT_SCAN_STUB`].
const SETTLE: Duration = Duration::from_secs(3);

/// The name of the file the `i`th commit adds.
fn wick(i: usize) -> String {
    format!("wick_{i:02}.go")
}

impl Repo {
    fn git(&self, args: &[&str]) {
        let git = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(args)
            .output()
            .unwrap();
        assert!(git.status.success(), "git {args:?}: {}", combined(&git));
    }

    /// Commit a Go file, then run [`COMMITS`] times: add a new Go file, run
    /// the pre-commit hook scan under a one-second budget the stub always
    /// cuts, and commit. Each scan must exit as a cut hook scan does: exit 0,
    /// NOT CLEAN, and its one unread file handed to a background reindex.
    /// Returns, once every background reindex those scans started has
    /// exited, how many background reindexes were still running
    /// [`SETTLE`] after each scan (or as soon as at most one was).
    fn commit_in_quick_order(&self) -> Vec<usize> {
        std::fs::write(
            self.dir.path().join("specs.json"),
            r#"{"apis":[],"configs":[]}"#,
        )
        .unwrap();
        for args in [
            &["init", "-q", "-b", "main"][..],
            &["config", "user.email", "dev@lantern.invalid"],
            &["config", "user.name", "Lantern Dev"],
            &["add", "alpha.go", "beta.go"],
            &["commit", "-q", "-m", "seed"],
        ] {
            self.git(args);
        }
        let root = self.root.to_str().unwrap();
        let specs = self.dir.path().join("specs.json");
        let mut live = Vec::new();
        for i in 0..COMMITS {
            let name = wick(i);
            std::fs::write(
                self.root.join(&name),
                format!("package quill\n\nfunc Wick{i:02}() {{}}\n"),
            )
            .unwrap();
            self.git(&["add", &name]);
            let out = self.rvl(&[
                "scan",
                root,
                "--specs-file",
                specs.to_str().unwrap(),
                "--incremental",
                "--changed-only",
                "--hook",
                "pre-commit",
                "--scan-budget",
                "1",
            ]);
            let all = combined(&out);
            assert_eq!(
                out.status.code(),
                Some(0),
                "scan {i} let the commit through:\n{all}"
            );
            assert!(all.contains("NOT CLEAN"), "scan {i}:\n{all}");
            assert!(all.contains("scan budget ran out"), "scan {i}:\n{all}");
            assert!(
                all.contains("reading 1 unread file(s) in the background"),
                "scan {i} handed {name} to a background reindex:\n{all}"
            );
            self.git(&["commit", "-q", "-m", &format!("add {name}")]);
            let until = Instant::now() + SETTLE;
            live.push(loop {
                let n = self.background_reindexes();
                if n <= 1 || Instant::now() > until {
                    break n;
                }
                std::thread::sleep(Duration::from_millis(50));
            });
        }
        self.wait_for_background_reindexes();
        live
    }

    /// How many `rvl index reindex` processes of this repo are running.
    fn background_reindexes(&self) -> usize {
        let marker = format!("index reindex {}", self.root.display());
        let ps = Command::new("ps")
            .args(["-ww", "-eo", "args="])
            .output()
            .unwrap();
        String::from_utf8_lossy(&ps.stdout)
            .lines()
            .filter(|l| l.contains(&marker))
            .count()
    }

    /// Wait until no `rvl index reindex` of this repo is running.
    fn wait_for_background_reindexes(&self) {
        let until = Instant::now() + 6 * MARGIN;
        loop {
            let running = self.background_reindexes();
            if running == 0 {
                return;
            }
            assert!(
                Instant::now() < until,
                "{running} background reindex(es) still running"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// r1: a run of quick commits whose hook scans the budget cuts each start a
/// background reindex, but at most one of them runs at any time: the helper
/// never runs twice at once, and a reindex that finds another running hands
/// it its file and exits instead of waiting. Each scan still exits as a cut
/// hook scan does.
#[test]
fn r1_twenty_cut_hook_scans_run_at_most_one_background_reindex_at_a_time() {
    let r = Repo::with_stub(CUT_SCAN_STUB);
    let live = r.commit_in_quick_order();
    assert!(
        live.iter().all(|&n| n <= 1),
        "background reindexes still running {SETTLE:?} after each commit: {live:?}"
    );
    r.assert_never_concurrent();
}

/// r2: once the background work of a run of cut hook scans ends, every file
/// any of those scans left unread is in the index. Each commit changes the
/// tree, so a later scan reads an earlier file again whatever the index
/// holds; what is checked here is that the index holds an entry for each
/// file's committed content.
#[test]
fn r2_every_file_twenty_cut_hook_scans_left_unread_is_indexed_afterward() {
    let r = Repo::with_stub(CUT_SCAN_STUB);
    r.commit_in_quick_order();
    let index =
        rvl_index::PacketIndex::open(&r.dir.path().join("index").join("packets.redb")).unwrap();
    let lost: Vec<String> = (0..COMMITS)
        .map(wick)
        .filter(|name| {
            let file = r.root.join(name);
            let hash = rvl_index::hash_file(&file).unwrap();
            index.lookup(&file, &hash).unwrap().is_none()
        })
        .collect();
    assert!(lost.is_empty(), "requested but never indexed: {lost:?}");
}

/// r3: the guard is per index directory. Two repositories with their own
/// index directories each run one reindex at the same time, and each still
/// queues a second request for its own running reindex.
#[test]
fn r3_two_index_directories_each_run_their_own_reindex_at_the_same_time() {
    let (a, b) = (Repo::new(), Repo::new());
    a.hold();
    b.hold();
    let a_first = a.spawn_reindex("alpha.go");
    a.wait_for_starts(1);
    let b_first = b.spawn_reindex("alpha.go");
    b.wait_for_starts(1);
    // Both helpers are running now: neither has logged its end.
    for (name, r) in [("a", &a), ("b", &b)] {
        assert_eq!(r.runs().len(), 1, "repo {name}: {:?}", r.runs());
    }

    for (name, r) in [("a", &a), ("b", &b)] {
        let second = finish_within(r.spawn_reindex("beta.go"), MARGIN, "the second request");
        let all = combined(&second);
        assert!(second.status.success(), "repo {name}: {all}");
        assert!(
            all.contains("another reindex of this index is running"),
            "repo {name}'s second request was queued for its own reindex:\n{all}"
        );
    }

    a.release();
    b.release();
    for (name, r, first) in [("a", &a, a_first), ("b", &b, b_first)] {
        let first = finish_within(first, MARGIN, "the first reindex");
        assert!(first.status.success(), "repo {name}: {}", combined(&first));
        r.assert_never_concurrent();
        r.assert_both_indexed();
    }
}
