//! THE GATE OVER A RETRIEVER THAT REPORTED SUCCESS AND READ NOTHING.
//!
//! Third in the family after an earlier change ("nothing to scan" wrongly blocked)
//! and an earlier change ("could not scan" wrongly read clean), and the only one
//! `--strict` did not catch. `goindex` printed `load failed: ... go command
//! required, not found` to stderr, emitted
//! `{"kind":"","snapshot_id":"","constructions":null}`, and EXITED 0 — so rvl
//! recorded a SUCCESSFUL retrieval of zero sites, `{"state":"scanned",
//! "detail":"0"}`, byte-identical to a genuinely empty repo. Everything an earlier change
//! built keys on a lane that FAILED, so the coverage note, the NOT CLEAN
//! verdict and `--strict` were all satisfied and all stayed silent. A Go
//! service in CI on an image without the Go toolchain had a green reliability
//! gate over code nothing had read, indefinitely.
//!
//! Two independent fixes are pinned here:
//!
//!   1. goindex exits non-zero when it cannot load the package graph, so the
//!      lane becomes `state:"failed"` and an earlier change's machinery does its job.
//!   2. A STRUCTURAL GUARD at the rvl layer: a language whose helper emitted no
//!      packets at all — not even the repo-scoped record it writes on every
//!      successful run — is a failed lane whatever its exit code said. That is
//!      the check that catches the next helper to acquire this bug without
//!      anyone knowing it is broken, and it is tested with a helper stub that
//!      exits 0 precisely so it cannot be passing for reason (1).
//!
//! That ruling is reversed for the incremental path the hooks run, for the
//! case where it read NO code site: the verdict goes NOT CLEAN, says 0 code
//! sites were scanned, names `rvl scan .` as the next step, and the run exits
//! 4. A change with nothing to read (no call sites) still exits 0, without the
//! word "clean". `--strict` still fails closed earlier, with exit 1.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The crate directory, read at run time. `cargo test` sets CARGO_MANIFEST_DIR
/// for every test process; a binary reused from a shared CARGO_TARGET_DIR still
/// carries the compile-time path of whichever checkout built it, which may be gone.
fn manifest_dir() -> std::path::PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into())
        .into()
}

/// git forwards a hook's stdout to ITS stderr, so a hook's ladder can land on
/// either stream depending on git version; assertions read both.
fn combined(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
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

/// First match for `name` on the CURRENT process PATH.
fn on_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join(name))
            .find(|c| c.is_file())
    })
}

/// The goindex FROM THIS TREE, compiled once per test process.
///
/// Deliberately NOT `which goindex`: the machine running these tests very
/// likely has an installed goindex on PATH, and an assertion about a fix that
/// silently exercised yesterday's binary is worth nothing. `cargo test` does
/// not build the Go helper, so the tests build it themselves and skip loudly if
/// there is no Go toolchain to build it with.
fn goindex_binary() -> Option<PathBuf> {
    static BUILT: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let src = manifest_dir()
                .join("../../helpers/goindex")
                .canonicalize()
                .ok()?;
            let out = PathBuf::from(env!("CARGO_BIN_EXE_rvl"))
                .parent()?
                .join("goindex-under-test");
            let st = Command::new("go")
                .arg("build")
                // A `go` binary locates its own root; an inherited GOROOT naming
                // another release fails every std package (see cli.rs
                // go_build_command).
                .env_remove("GOROOT")
                .arg("-o")
                .arg(&out)
                .arg(".")
                .current_dir(&src)
                .status()
                .ok()?;
            (st.success() && out.is_file()).then_some(out)
        })
        .clone()
}

/// The report's staged file: one unbounded `http.Get`.
const UNBOUNDED_GET: &str = "package main\n\nimport \"net/http\"\n\n\
     func fetch(url string) (*http.Response, error) {\n\treturn http.Get(url)\n}\n";

/// A fake AWS key, assembled so no key-shaped literal sits in this source. The
/// CONTENT lane blocks on it, which is what lets these tests prove "the gate
/// still blocks" with an empty spec file — the call-site lane's own judgment of
/// `http.Get` needs a signed corpus a test cannot produce.
fn planted_secret() -> String {
    format!(
        "package main\n\nconst AWSKey = \"{}\"\n",
        ["AKIA", "ZZ3RVL209SILENT2"].concat()
    )
}

/// A Go repo plus a PATH we control, so `go` can be present or absent by choice
/// rather than by luck of the test machine.
struct GoRepo {
    dir: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
}

impl GoRepo {
    fn new() -> Self {
        Self::with_seed(&[
            ("go.mod", "module example.com/silentzero\n\ngo 1.21\n"),
            ("seed.go", "package main\n\nfunc seed() int { return 1 }\n"),
        ])
    }

    /// The same sandbox seeded as a PYTHON repo: the guard's newly covered
    /// helper (pyindex emits site packets riding the same stream, plus its
    /// unconditional `retrieval_stats` record since this change's follow-up).
    fn new_python() -> Self {
        Self::with_seed(&[
            ("pyproject.toml", "[project]\nname = \"silentzero\"\n"),
            ("seed.py", "def seed():\n    return 1\n"),
        ])
    }

    fn with_seed(files: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir_all(&root).unwrap();
        // A marker and a source file, so the repo's ONLY language is
        // unambiguous and the helper has something to load.
        for (name, body) in files {
            let p = root.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        git(&root, &["init", "-q", "-b", "main"]);
        git(&root, &["config", "user.email", "t@example.com"]);
        git(&root, &["config", "user.name", "Test"]);
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-qm", "seed"]);

        // A CLOSED PATH, built from nothing. Inheriting the real PATH minus a
        // directory is not an option: `git` and `go` can live in the same
        // directory, so the only way to prove the absence is to enumerate what
        // may be present.
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for tool in ["git", "sh"] {
            let src = on_path(tool).unwrap_or_else(|| panic!("{tool} must exist to run this test"));
            #[cfg(unix)]
            std::os::unix::fs::symlink(&src, bin.join(tool)).unwrap();
        }
        let specs = dir.path().join("specs.json");
        std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
        // Two lines of sh so the shim can append `--specs-file <empty>`: the
        // deterministic scan needs a verifiable spec cache, which a test has no
        // way to sign. The hook the binary installs calls plain `rvl`, so this
        // is also what makes the installed shim resolve to the binary under
        // test.
        let wrapper = bin.join("rvl");
        rvl_testgate::write_executable(
            &wrapper,
            &format!(
                "#!/bin/sh\nexec {} \"$@\" --specs-file {}\n",
                env!("CARGO_BIN_EXE_rvl"),
                specs.display()
            ),
        );
        GoRepo { dir, root, bin }
    }

    fn with_go(self) -> Self {
        let src = on_path("go").expect("this test machine has no `go`");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&src, self.bin.join("go")).unwrap();
        self
    }

    /// Make `python3` resolvable on the sandbox PATH, so the EMBEDDED pyindex
    /// this binary carries can run against a closed PATH — the brew-install
    /// shape, where the helper extracts and the interpreter is the machine's.
    fn with_python3(self) -> Self {
        let src = on_path("python3").expect("this test machine has no `python3`");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&src, self.bin.join("python3")).unwrap();
        self
    }

    /// Point a helper override at an arbitrary script. Used to prove the
    /// rvl-layer guard fires on its own, with a "helper" that cannot possibly
    /// be exiting non-zero. The name carries NO extension on purpose, so
    /// resolution classifies it Executable and no interpreter is needed.
    fn with_helper_stub(&self, name: &str, body: &str) -> PathBuf {
        let stub = self.dir.path().join(name);
        rvl_testgate::write_executable(&stub, body);
        stub
    }

    fn with_goindex_stub(&self, body: &str) -> PathBuf {
        self.with_helper_stub("goindex-stub", body)
    }

    fn path(&self) -> std::ffi::OsString {
        self.bin.clone().into_os_string()
    }

    /// The empty spec file the direct-invocation tests pass explicitly. The
    /// installed hook gets it from the `rvl` shim on the sandbox PATH; a
    /// Command built here bypasses that shim, so it must say so itself.
    fn specs(&self) -> PathBuf {
        self.dir.path().join("specs.json")
    }

    fn install_hook(&self) {
        let out = self
            .rvl()
            .args(["hook", "install", "--pre-commit"])
            .output()
            .expect("run hook install");
        assert!(
            out.status.success(),
            "hook install failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// `git` in the repo, with ONLY the sandbox bin on PATH and an isolated
    /// HOME/cache/index — the hook inherits all of it.
    fn git(&self) -> Command {
        let mut c = Command::new("git");
        c.arg("-C").arg(&self.root);
        self.envs(&mut c);
        c
    }

    /// The binary under test, run directly (no wrapper, no hook).
    fn rvl(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rvl"));
        c.current_dir(&self.root);
        self.envs(&mut c);
        c
    }

    fn envs(&self, c: &mut Command) {
        c.env("PATH", self.path())
            .env("HOME", self.dir.path().join("home"))
            .env("RVL_CACHE_DIR", self.dir.path().join("cache"))
            .env("RVL_INDEX_DIR", self.dir.path().join("index"))
            .env("RVL_OFFLINE", "1");
        // CI'S OWN BASE REF MUST NOT REACH THE SCAN. A GitHub `pull_request`
        // run exports `GITHUB_BASE_REF`, which turns a `--changed-only` scan
        // here into `main...HEAD` of the fixture: an empty range, so nothing
        // is retrieved and the broken lane these tests pin is never asked.
        // Hooks inherit the git process's environment, so `git` gets it too.
        for k in [
            "RVL_BASE_REF",
            "GITHUB_BASE_REF",
            "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
        ] {
            c.env_remove(k);
        }
        // A real goindex is found by env override rather than by PATH, so the
        // ONLY variable these tests change is whether the `go` TOOLCHAIN
        // resolves — not whether the retriever itself does.
        if let Some(g) = goindex_binary() {
            c.env("RVL_GOINDEX", g);
        }
    }

    fn head(&self) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn stage(&self, name: &str, body: &str) {
        let p = self.root.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
        git(&self.root, &["add", name]);
    }
}

/// Guard: the sandbox PATH must genuinely have no `go`, or every assertion
/// below passes for the wrong reason.
fn assert_no_go(f: &GoRepo) {
    assert!(
        !f.bin.join("go").exists(),
        "the fixture must not leak a Go toolchain onto the closed PATH"
    );
}

/// Skip-with-a-reason rather than pass silently: a test that quietly does
/// nothing when goindex is not built is exactly the kind of green-over-nothing
/// this change is about.
fn require_goindex() -> bool {
    if goindex_binary().is_some() {
        return true;
    }
    rvl_testgate::skip(
        "require_goindex",
        "no goindex binary next to the rvl under test (build it with `make install`)",
    );
    false
}

/// THE CASE, end to end through the hook the product installs. Go is the
/// repo's only language, the `go` tool is absent so goindex can read nothing,
/// and the commit used to be sold as clean at exit 0. Now it is refused.
#[test]
fn a_go_repo_without_the_go_toolchain_is_never_called_clean() {
    if !require_goindex() {
        return;
    }
    let f = GoRepo::new();
    assert_no_go(&f);
    f.install_hook();
    let before = f.head();
    f.stage("app.go", UNBOUNDED_GET);

    let out = f
        .git()
        .args(["commit", "-m", "feat: fetch"])
        .output()
        .unwrap();
    let all = combined(&out);

    // A change nobody read has no verdict: the hook refuses the commit.
    assert!(
        !out.status.success(),
        "a commit whose code went unread must not pass the gate:\n{all}"
    );
    assert_eq!(f.head(), before, "no commit may be created");
    assert!(
        !all.contains("commit clean"),
        "THE CASE: a scan that read no Go reported a clean commit:\n{all}"
    );
    assert!(
        all.contains("NOT CLEAN") && all.contains("0 code sites scanned"),
        "the verdict line must state that nothing was scanned:\n{all}"
    );
    assert!(all.contains("rvl scan ."), "and name the next step:\n{all}");
    assert!(
        all.contains("INCOMPLETE"),
        "the coverage block must say the call-site lane never ran:\n{all}"
    );
    assert!(
        all.contains("Go"),
        "and must name the language that went unread:\n{all}"
    );
}

/// The control. The identical repo and file, with `go` resolvable, reaches a
/// real verdict — which is what makes the case above a bug rather than a repo
/// with nothing in it. The blocking finding is a content-lane secret (an empty
/// spec file cannot judge `http.Get`), so this pins "the gate still fires".
#[test]
fn the_same_commit_still_blocks_when_the_toolchain_works() {
    if !require_goindex() {
        return;
    }
    let f = GoRepo::new().with_go();
    f.install_hook();
    let before = f.head();
    f.stage("app.go", UNBOUNDED_GET);
    f.stage("keys.go", &planted_secret());

    let out = f
        .git()
        .args(["commit", "-m", "feat: fetch"])
        .output()
        .unwrap();
    let all = combined(&out);
    assert!(
        !out.status.success(),
        "the gate must still fire when it can see:\n{all}"
    );
    assert_eq!(f.head(), before, "no commit may be created");
    assert!(all.contains("BLOCKING"), "{all}");
    assert!(
        !all.contains("INCOMPLETE") && !all.contains("NOT CLEAN"),
        "a working retriever is not an incomplete scan:\n{all}"
    );
}

/// THE FALSE POSITIVE THE GUARD MUST NOT HAVE. A Go repo that genuinely
/// contains no client call sites is legitimate and common, and the retriever
/// answering "I loaded your code and there is nothing here" is a real answer,
/// not a silence. It must still commit, and say there was nothing to judge
/// rather than call the commit clean.
#[test]
fn a_go_repo_with_no_call_sites_at_all_still_commits() {
    if !require_goindex() {
        return;
    }
    let f = GoRepo::new().with_go();
    f.install_hook();
    f.stage(
        "math.go",
        "package main\n\nfunc add(a, b int) int { return a + b }\n",
    );

    let out = f
        .git()
        .args(["commit", "-m", "feat: add"])
        .output()
        .unwrap();
    let all = combined(&out);
    assert!(out.status.success(), "{all}");
    assert!(
        all.contains("0 code sites scanned (none in scope)"),
        "a language with no call sites is scanned, not degraded:\n{all}"
    );
    assert!(!all.contains("commit clean"), "{all}");
    assert!(!all.contains("NOT CLEAN"), "{all}");
    assert!(!all.contains("INCOMPLETE"), "{all}");
}

/// `--strict` is CI's opt-in: a whole answer or none. It was the one mechanism
/// the report explicitly reported as ALSO exiting 0, because the lane reported
/// success.
#[test]
fn strict_fails_closed_without_the_go_toolchain() {
    if !require_goindex() {
        return;
    }
    let f = GoRepo::new();
    assert_no_go(&f);
    f.stage("app.go", UNBOUNDED_GET);

    let out = f
        .rvl()
        .args(["scan", ".", "--incremental", "--changed-only", "--strict"])
        .output()
        .unwrap();
    let all = combined(&out);
    assert!(
        !out.status.success(),
        "--strict promises CI a whole answer or none:\n{all}"
    );
    assert!(
        !all.contains("commit clean"),
        "and must not print a verdict at all:\n{all}"
    );
    assert!(all.contains("--strict"), "{all}");
}

/// THE STRUCTURAL GUARD, ON ITS OWN. This helper EXITS 0 — so it cannot be
/// failing for the goindex fix — and emits nothing. rvl must still refuse to
/// call the lane scanned, because a helper contracted to write a repo-scoped
/// record on every successful run and writing none did not reach its own emit
/// path.
#[test]
fn a_helper_that_exits_zero_with_an_empty_stream_is_a_failed_lane() {
    let f = GoRepo::new();
    let stub = f.with_goindex_stub("#!/bin/sh\nexit 0\n");
    f.stage("app.go", UNBOUNDED_GET);

    let out = f
        .rvl()
        .env("RVL_GOINDEX", &stub)
        .args(["scan", ".", "--incremental", "--changed-only"])
        .arg("--specs-file")
        .arg(f.specs())
        .output()
        .unwrap();
    let all = combined(&out);
    assert_eq!(
        out.status.code(),
        Some(4),
        "a pass that read no code exits 4:\n{all}"
    );
    assert!(
        !all.contains("commit clean"),
        "a helper that emitted nothing has not scanned anything:\n{all}"
    );
    assert!(
        all.contains("NOT CLEAN") && all.contains("INCOMPLETE"),
        "{all}"
    );
    assert!(
        all.contains("no packets at all"),
        "the reason must say what the guard actually observed:\n{all}"
    );
}

/// The degenerate record the real bug emitted:
/// `{"kind":"","snapshot_id":"","constructions":null}`. It is a line of JSON,
/// so "did the helper print anything?" is not the question — an EMPTY `kind` is
/// a zero-valued record from a helper that bailed, and must not count as a
/// repo-scoped record.
#[test]
fn a_zero_valued_repo_record_does_not_count_as_having_scanned() {
    let f = GoRepo::new();
    let stub = f.with_goindex_stub(
        "#!/bin/sh\necho '{\"kind\":\"\",\"snapshot_id\":\"\",\"constructions\":null}'\nexit 0\n",
    );
    f.stage("app.go", UNBOUNDED_GET);

    let out = f
        .rvl()
        .env("RVL_GOINDEX", &stub)
        .args(["scan", ".", "--incremental", "--changed-only"])
        .arg("--specs-file")
        .arg(f.specs())
        .output()
        .unwrap();
    let all = combined(&out);
    assert_eq!(out.status.code(), Some(4), "{all}");
    assert!(
        !all.contains("commit clean") && all.contains("NOT CLEAN"),
        "the exact record the report reported must not read as a scan:\n{all}"
    );
}

/// The mirror image, and the second half of the false-positive question: a
/// helper that emitted its repo-scoped record and no sites HAS scanned. Zero
/// sites is a real answer.
#[test]
fn a_repo_record_with_no_sites_is_a_real_scan() {
    let f = GoRepo::new();
    let stub = f.with_goindex_stub(
        "#!/bin/sh\necho '{\"packet_schema\":2,\"kind\":\"repo_config\",\
         \"snapshot_id\":\"t\",\"constructions\":[]}'\n\
         echo '{\"packet_schema\":2,\"kind\":\"retrieval_stats\",\"snapshot_id\":\"t\",\
         \"lang\":\"go\",\"files_total\":1,\"files_parsed\":1}'\nexit 0\n",
    );
    f.stage("app.go", UNBOUNDED_GET);

    let out = f
        .rvl()
        .env("RVL_GOINDEX", &stub)
        .args(["scan", ".", "--incremental", "--changed-only"])
        .arg("--specs-file")
        .arg(f.specs())
        .output()
        .unwrap();
    let all = combined(&out);
    assert!(out.status.success(), "{all}");
    assert!(
        all.contains("0 code sites scanned (none in scope)") && !all.contains("NOT CLEAN"),
        "a helper that ran and found nothing must not be called degraded:\n{all}"
    );
    assert!(!all.contains("commit clean"), "{all}");
}

/// A DEGRADED LANGUAGE MUST NOT POISON THE INDEX. Without this, the fix is
/// hollow one run later: the first pass correctly renders NOT CLEAN, but the
/// changed files were written to the packet index as "scanned, zero packets",
/// so the second pass finds them unchanged, reuses the emptiness, never runs
/// the helper, never degrades, and prints a clean verdict over the same unread
/// code — a permanently green gate, which is the report's own title.
#[test]
fn a_degraded_language_is_not_recorded_in_the_index_as_scanned() {
    let f = GoRepo::new();
    let stub = f.with_goindex_stub("#!/bin/sh\nexit 0\n");
    f.stage("app.go", UNBOUNDED_GET);

    let run = || {
        let out = f
            .rvl()
            .env("RVL_GOINDEX", &stub)
            .args(["scan", ".", "--incremental", "--changed-only"])
            .arg("--specs-file")
            .arg(f.specs())
            .output()
            .unwrap();
        combined(&out)
    };
    let first = run();
    assert!(first.contains("NOT CLEAN"), "first pass:\n{first}");
    let second = run();
    assert!(
        second.contains("NOT CLEAN") && !second.contains("commit clean"),
        "the SECOND pass over identical content must not go quiet:\n{second}"
    );
}

/// THE GUARD NOW COVERS PYTHON. pyindex used to emit site packets only, so a
/// pyindex that bailed early with zero output was recorded as `scanned, 0
/// sites` — the exact bug, invisible for a whole language. The
/// helper now writes an unconditional `retrieval_stats` record and the
/// contract table says so; a stub that exits 0 with no output is a failed
/// lane, exactly like the goindex stub above.
#[test]
fn a_python_helper_that_exits_zero_with_an_empty_stream_is_a_failed_lane() {
    let f = GoRepo::new_python();
    let stub = f.with_helper_stub("pyindex-stub", "#!/bin/sh\nexit 0\n");
    f.stage(
        "app.py",
        "import requests\n\n\ndef f(u):\n    return requests.get(u)\n",
    );

    let out = f
        .rvl()
        .env("RVL_PYINDEX", &stub)
        .args(["scan", ".", "--incremental", "--changed-only"])
        .arg("--specs-file")
        .arg(f.specs())
        .output()
        .unwrap();
    let all = combined(&out);
    assert_eq!(
        out.status.code(),
        Some(4),
        "a pass that read no code exits 4:\n{all}"
    );
    assert!(
        !all.contains("commit clean") && all.contains("NOT CLEAN"),
        "a pyindex that emitted nothing has not scanned anything:\n{all}"
    );
    assert!(
        all.contains("no packets at all"),
        "the reason must say what the guard observed:\n{all}"
    );
    assert!(all.contains("Python"), "and name the language:\n{all}");
}

/// THE FALSE POSITIVE THE PYTHON GUARD MUST NOT HAVE, through the REAL
/// embedded pyindex on a closed PATH — the brew-install shape: the helper
/// extracts from the binary, `python3` is the machine's. A Python repo with
/// no client calls is legitimate and common; the helper's `retrieval_stats`
/// record proves it ran, and the repo still passes the gate.
#[test]
fn a_python_repo_with_no_call_sites_still_passes() {
    let f = GoRepo::new_python().with_python3();
    f.stage("app.py", "def add(a, b):\n    return a + b\n");

    let out = f
        .rvl()
        .args(["scan", ".", "--incremental", "--changed-only"])
        .arg("--specs-file")
        .arg(f.specs())
        .output()
        .unwrap();
    let all = combined(&out);
    assert!(out.status.success(), "{all}");
    assert!(
        all.contains("0 code sites scanned (none in scope)") && !all.contains("NOT CLEAN"),
        "a language with no call sites is scanned, not degraded:\n{all}"
    );
    assert!(!all.contains("INCOMPLETE"), "{all}");
}

/// One language of the read-none cases: a marker, one production file, the
/// helper override, and the repo-level record its helper writes besides the
/// one that counts what it read.
struct Stand {
    lang: &'static str,
    env: &'static str,
    marker: (&'static str, &'static str),
    source: (&'static str, &'static str),
    /// A repo-level record that says nothing about the files read.
    bare: &'static str,
}

const STANDS: &[Stand] = &[
    Stand {
        lang: "Go",
        env: "RVL_GOINDEX",
        marker: ("go.mod", "module example.invalid/lantern\n\ngo 1.22\n"),
        source: (
            "wick/flame.go",
            "package wick\n\nfunc Burn() int { return 1 }\n",
        ),
        bare: r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"t","constructions":[]}"#,
    },
    Stand {
        lang: "Python",
        env: "RVL_PYINDEX",
        marker: ("pyproject.toml", "[project]\nname = \"lantern\"\n"),
        source: ("wick/flame.py", "def burn():\n    return 1\n"),
        bare: r#"{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"t","lang":"python"}"#,
    },
    Stand {
        lang: "TypeScript",
        env: "RVL_TSINDEX",
        marker: ("package.json", "{\"name\":\"lantern\"}\n"),
        source: (
            "src/flame.ts",
            "export function burn(): number {\n  return 1;\n}\n",
        ),
        bare: r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"t","constructions":[]}"#,
    },
    Stand {
        lang: "Java",
        env: "RVL_JAVAINDEX",
        marker: (
            "pom.xml",
            "<project><artifactId>lantern</artifactId></project>\n",
        ),
        source: (
            "src/main/java/com/example/lantern/Flame.java",
            "package com.example.lantern;\n\nclass Flame {\n    int burn() { return 1; }\n}\n",
        ),
        bare: r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"t","constructions":[]}"#,
    },
    Stand {
        lang: "Rust",
        env: "RVL_RUSTINDEX",
        marker: (
            "Cargo.toml",
            "[package]\nname = \"lantern\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        source: ("src/main.rs", "fn main() {\n    println!(\"lit\");\n}\n"),
        bare: r#"{"packet_schema":2,"kind":"rust_workspace_provenance","snapshot_id":"t","workspaces":[]}"#,
    },
    Stand {
        lang: "C/C++",
        env: "RVL_CINDEX",
        marker: ("Makefile", "all:\n\tcc -c src/flame.c\n"),
        source: ("src/flame.c", "int burn(void) { return 1; }\n"),
        bare: r#"{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"t","lang":"c_cpp","mode":"allowlist"}"#,
    },
    Stand {
        lang: "C#",
        env: "RVL_CSINDEX",
        marker: (
            "Lantern.csproj",
            "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n",
        ),
        source: (
            "src/Flame.cs",
            "namespace Lantern;\n\npublic class Flame\n{\n    public int Burn() => 1;\n}\n",
        ),
        bare: r#"{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"t","lang":"csharp"}"#,
    },
];

/// A stand-in helper that exits 0 and prints `records`, and nothing else.
fn stand_in(f: &GoRepo, name: &str, records: &[String]) -> PathBuf {
    let mut body = String::from("#!/bin/sh\n");
    for r in records {
        body.push_str(&format!("echo '{r}'\n"));
    }
    body.push_str("exit 0\n");
    f.with_helper_stub(name, &body)
}

fn counted(total: u32, parsed: u32) -> String {
    format!(
        r#"{{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"t","files_total":{total},"files_parsed":{parsed}}}"#
    )
}

/// The two ways a helper says it read none of its files: a record counting
/// none read, and no record of what it read at all.
fn read_none(s: &Stand) -> [(&'static str, Vec<String>); 2] {
    [
        ("files_parsed 0", vec![s.bare.to_string(), counted(1, 0)]),
        ("no retrieval record", vec![s.bare.to_string()]),
    ]
}

fn scan(f: &GoRepo, s: &Stand, stub: &Path, extra: &[&str]) -> (Option<i32>, String) {
    let out = f
        .rvl()
        .env(s.env, stub)
        .args(["scan", "."])
        .args(extra)
        .arg("--specs-file")
        .arg(f.specs())
        .output()
        .unwrap();
    (out.status.code(), combined(&out))
}

/// A HELPER THAT RAN AND READ NONE OF ITS FILES HAS SCANNED NOTHING. It
/// exits 0 and writes its repo-level record, so the stream is not empty, but
/// it read none of the files it was given: the verdict names the language
/// NOT CLEAN, COVERAGE says the helper read none of them, and nothing is
/// checked green.
#[test]
fn a_helper_that_read_none_of_its_files_is_never_called_clean() {
    for s in STANDS {
        for (how, records) in read_none(s) {
            let f = GoRepo::with_seed(&[s.marker, s.source]);
            let stub = stand_in(&f, "helper-stub", &records);
            let (code, all) = scan(&f, s, &stub, &[]);
            let what = format!("{} ({how})", s.lang);
            assert_eq!(code, Some(0), "{what}: a full scan fails open:\n{all}");
            let verdict = all
                .lines()
                .find(|l| l.contains("NOT CLEAN"))
                .unwrap_or_else(|| panic!("{what}: no NOT CLEAN verdict:\n{all}"));
            assert!(
                verdict.contains(s.lang),
                "{what}: the verdict names the language:\n{all}"
            );
            assert!(
                all.contains("read none of the"),
                "{what}: COVERAGE says the helper read none of its files:\n{all}"
            );
            assert!(!all.contains('\u{2713}'), "{what}: no green check:\n{all}");
        }
    }
}

/// The same through the pre-commit hook scan, with only that language
/// changed: nothing else was read, so the commit is refused with exit 4.
#[test]
fn a_hook_scan_whose_helper_read_none_of_its_files_exits_4() {
    for s in STANDS {
        for (how, records) in read_none(s) {
            let f = GoRepo::with_seed(&[s.marker]);
            f.stage(s.source.0, s.source.1);
            let stub = stand_in(&f, "helper-stub", &records);
            let (code, all) = scan(
                &f,
                s,
                &stub,
                &["--incremental", "--changed-only", "--hook", "pre-commit"],
            );
            let what = format!("{} ({how})", s.lang);
            assert_eq!(code, Some(4), "{what}: nothing was read:\n{all}");
            assert!(all.contains("NOT CLEAN"), "{what}:\n{all}");
            assert!(all.contains(s.lang), "{what}: names the language:\n{all}");
            assert!(all.contains("read none of the"), "{what}:\n{all}");
            assert!(!all.contains("commit clean"), "{what}:\n{all}");
        }
    }
}

/// THE FALSE POSITIVE THE RULE MUST NOT HAVE: a helper that read its files
/// and found no call site has scanned them, for every language.
#[test]
fn a_helper_that_read_its_files_and_found_no_site_still_passes() {
    for s in STANDS {
        let f = GoRepo::with_seed(&[s.marker]);
        f.stage(s.source.0, s.source.1);
        let stub = stand_in(&f, "helper-stub", &[s.bare.to_string(), counted(1, 1)]);
        let (code, all) = scan(
            &f,
            s,
            &stub,
            &["--incremental", "--changed-only", "--hook", "pre-commit"],
        );
        assert_eq!(code, Some(0), "{}:\n{all}", s.lang);
        assert!(
            all.contains("0 code sites scanned (none in scope)") && !all.contains("NOT CLEAN"),
            "{}: a language with no call sites is scanned, not degraded:\n{all}",
            s.lang
        );
        assert!(!all.contains("read none of the"), "{}:\n{all}", s.lang);
    }
}
