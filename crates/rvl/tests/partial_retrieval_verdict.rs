//! A FULL SCAN THAT READ SOME LANGUAGES AND NOT ANOTHER IS NOT CLEAN.
//!
//! A Go + TypeScript repo whose TypeScript helper could not run printed
//! "1 advisory · commit clean", exit 0, while COVERAGE said TypeScript was not
//! read. The same repo with no Go printed NOT CLEAN. The verdict now names the
//! unread language either way; the exit code still fails open, and `--strict`
//! still exits 1. A language present only as test material does not count.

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
