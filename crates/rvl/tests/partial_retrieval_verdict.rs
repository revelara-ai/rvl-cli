//! A FULL SCAN THAT READ SOME LANGUAGES AND NOT ANOTHER IS NOT CLEAN.
//!
//! A Go + TypeScript repo whose TypeScript helper could not run printed
//! "1 advisory · commit clean", exit 0, while COVERAGE said TypeScript was not
//! read. The same repo with no Go printed NOT CLEAN. The verdict now names the
//! unread language either way; the exit code still fails open, and `--strict`
//! still exits 1. A language present only as test material does not count.
//!
//! A commit or push scan gives the same verdict over the code it was asked
//! about: a staged Go + TypeScript change whose TypeScript went unread printed
//! a check mark and "0 code sites scanned (none in scope)".

use std::path::PathBuf;
use std::process::Command;

fn combined(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// A Go repo with one call site, read by a stub goindex, plus a TypeScript
/// file at `ts_path` whose helper exits "prerequisite missing".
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
            "#!/bin/sh\necho 'the TypeScript compiler is not installed' >&2\nexit 4\n",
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
        all.contains("TypeScript: not installed"),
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
