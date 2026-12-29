//! THE PRE-COMMIT GATE RETRIEVES THE COMMIT, NOT THE INDEX'S DRIFT.
//!
//! `rvl scan . --incremental --changed-only --hook pre-commit` resolved its
//! changed set from the git index (the staged files) but RETRIEVED every file
//! whose content hash differed from the packet index, filtering to the staged
//! set only afterwards. In a long-lived checkout whose index was last warmed
//! thousands of files ago, a 3-file commit asked the helpers for all of them,
//! hit the 10 s retrieval cap, and failed open having scanned nothing:
//!
//!   incremental: degraded (fail-open): retrieval capped at 10s: 2424 changed
//!   file(s) not re-scanned; results cover the reused portion only
//!
//! These tests stand up that checkout: thousands of committed Go files and an
//! index that has never seen them, so every one is stale. The Go helper is a
//! stub that records the files it was asked for, and stalls for 30 s when
//! asked for more than the commit, the way a real helper does on a large set.
//! The pass no longer has a 10 s cap of its own (a cold index is now read
//! whole, see `incremental_index_seed.rs`); the scope is what keeps a commit
//! fast.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The baseline: committed files the index has never seen.
const BASELINE_FILES: usize = 3000;

/// The commit: three files, as in the report this pins.
const STAGED: [&str; 3] = ["svc/change/a.go", "svc/change/b.go", "svc/change/c.go"];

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

struct Checkout {
    dir: tempfile::TempDir,
    root: PathBuf,
    helper_log: PathBuf,
    stub: PathBuf,
    specs: PathBuf,
}

impl Checkout {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        for i in 0..BASELINE_FILES {
            let pkg = root.join(format!("pkg{:03}", i / 100));
            std::fs::create_dir_all(&pkg).unwrap();
            std::fs::write(
                pkg.join(format!("f{i}.go")),
                format!("package pkg\n\nfunc F{i}() int {{ return {i} }}\n"),
            )
            .unwrap();
        }
        std::fs::create_dir_all(root.join("svc/change")).unwrap();
        for f in STAGED {
            std::fs::write(root.join(f), "package change\n").unwrap();
        }
        git(&root, &["init", "-q", "-b", "main"]);
        git(&root, &["config", "user.email", "t@example.com"]);
        git(&root, &["config", "user.name", "Test"]);
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-qm", "baseline"]);

        // The stub Go helper: log the requested files, one per line, then
        // answer with the repo-scoped record every real helper writes. Asked
        // for more than the commit, it stalls for 30 s.
        let helper_log = dir.path().join("helper.log");
        let stub = dir.path().join("goindex-stub");
        rvl_testgate::write_executable(
            &stub,
            &format!(
                "#!/bin/sh\n\
                 files=''\n\
                 while [ $# -gt 0 ]; do\n\
                 \x20 if [ \"$1\" = --files ]; then files=\"$2\"; shift; fi\n\
                 \x20 shift\n\
                 done\n\
                 echo \"$files\" | tr , '\\n' >> {log}\n\
                 n=$(echo \"$files\" | tr , '\\n' | grep -c .)\n\
                 if [ \"$n\" -gt {staged} ]; then sleep 30; fi\n\
                 echo '{{\"packet_schema\":2,\"kind\":\"repo_config\",\"snapshot_id\":\"stub\",\"constructions\":[]}}'\n\
                 echo '{{\"packet_schema\":2,\"kind\":\"retrieval_stats\",\"snapshot_id\":\"stub\",\"files_total\":'$n',\"files_parsed\":'$n'}}'\n",
                log = helper_log.display(),
                staged = STAGED.len(),
            ),
        );
        let specs = dir.path().join("specs.json");
        std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
        Checkout {
            dir,
            root,
            helper_log,
            stub,
            specs,
        }
    }

    fn scan(&self, extra: &[&str]) -> (std::process::Output, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_rvl"))
            .current_dir(&self.root)
            .args(["scan", ".", "--incremental"])
            .args(extra)
            .arg("--specs-file")
            .arg(&self.specs)
            .env("RVL_GOINDEX", &self.stub)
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
        (out, all)
    }

    /// Every file the helper was asked to retrieve, sorted.
    fn retrieved(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_to_string(&self.helper_log)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        v.sort();
        v
    }
}

/// THE REPORT. A 3-file commit over a baseline thousands of files stale
/// retrieves exactly the staged files, quickly, and says so.
#[test]
fn a_three_file_commit_over_a_stale_index_retrieves_only_the_staged_files() {
    let co = Checkout::new();
    for f in STAGED {
        std::fs::write(co.root.join(f), "package change\n\nfunc Changed() {}\n").unwrap();
        git(&co.root, &["add", f]);
    }
    // Drift the commit does not carry: an unstaged edit to a committed file.
    // It is changed in the working tree and stale in the index, and it is
    // still not what is being committed.
    std::fs::write(co.root.join("pkg000/f0.go"), "package pkg\n\nfunc G() {}\n").unwrap();

    let started = std::time::Instant::now();
    let (out, all) = co.scan(&["--changed-only", "--hook", "pre-commit"]);
    let took = started.elapsed();

    assert!(out.status.success(), "{all}");
    assert_eq!(
        co.retrieved(),
        STAGED.to_vec(),
        "the changed set is the staged files, never the index's drift:\n{all}"
    );
    assert!(
        !all.contains("nothing was scanned"),
        "the staged files were scanned:\n{all}"
    );
    assert!(all.contains("re-parsed 3 stale"), "{all}");
    assert!(
        all.contains("changed set: 3 file(s)"),
        "the scope line names the staged set:\n{all}"
    );
    assert!(
        took < std::time::Duration::from_secs(10),
        "the scan took {took:?}: it read more than the commit"
    );
}

/// The content lane reads the commit too: a credential in a staged file is
/// reported, one in a file the commit leaves alone is not.
#[test]
fn a_pre_commit_scan_reports_the_staged_credential_only() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(root.join("deploy")).unwrap();
    std::fs::write(
        root.join("deploy/untouched.yaml"),
        concat!("api_token: gh", "p_W3nQ8vLr2KxT7cMz5HbJ9dYf4PgS6aUe1oRi\n"),
    )
    .unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["config", "user.email", "t@example.com"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "baseline"]);
    std::fs::write(
        root.join("deploy/staged.yaml"),
        concat!("api_token: gh", "p_q7Rk2mXv9LpT4wZs8NbC3yHd6FjG1aEu5oKi\n"),
    )
    .unwrap();
    git(&root, &["add", "deploy/staged.yaml"]);
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    // The secret finding's example site and how many sites it groups.
    let doc = dir.path().join("findings.json");
    let scan = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rvl"))
            .current_dir(&root)
            .args(["scan", ".", "--incremental"])
            .args(extra)
            .arg("--out")
            .arg(&doc)
            .arg("--specs-file")
            .arg(&specs)
            .env("HOME", dir.path().join("home"))
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("RVL_INDEX_DIR", dir.path().join("index"))
            .env("RVL_OFFLINE", "1")
            .output()
            .expect("run rvl");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&doc).expect("the findings document"))
                .unwrap();
        let f = doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["class"] == "secret.github_token")
            .cloned()
            .unwrap_or_default();
        (
            f["site"].as_str().unwrap_or("").to_string(),
            f["site_count"].as_u64(),
        )
    };

    assert_eq!(
        scan(&["--changed-only", "--hook", "pre-commit"]),
        ("deploy/staged.yaml:1".to_string(), Some(1)),
        "the staged credential alone is reported"
    );
    // Without --changed-only the whole tree is still read.
    assert_eq!(scan(&[]).1, Some(2), "both credentials are reported");
}

/// A RERUN NAMES THE SAME SITES. The first pre-commit scan of a staged change
/// parses the staged files again; a rerun of the same change reads them from
/// the index. The two hand the scan its sites in different orders (the stub
/// helper answers in reverse path order), and an aggregate finding, which
/// names its first few sites, must name the same ones both times.
#[test]
fn a_rerun_of_a_pre_commit_scan_gives_byte_identical_findings() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let routes = [
        ("anvil/routes.go", "/forge"),
        ("brook/routes.go", "/ripple"),
        ("cairn/routes.go", "/stones"),
        ("dune/routes.go", "/sand"),
        ("ember/routes.go", "/glow"),
    ];
    for (file, _) in routes {
        let p = root.join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "package p\n").unwrap();
    }
    std::fs::write(
        root.join("go.mod"),
        "module example.test/quarry\n\ngo 1.22\n",
    )
    .unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["config", "user.email", "t@example.com"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "baseline"]);
    // The change: each file registers its route on line 4.
    for (file, route) in routes {
        std::fs::write(
            root.join(file),
            format!("package p\n\nfunc r() {{\n\tmux.HandleFunc(\"{route}\", h)\n}}\n"),
        )
        .unwrap();
        git(&root, &["add", file]);
    }

    // The stub Go helper: one server-entry registration per requested file,
    // read back from the file's line 4, in reverse path order.
    let stub = dir.path().join("goindex-stub");
    rvl_testgate::write_executable(
        &stub,
        "#!/bin/sh\n\
         case \"$*\" in *packet-schema*) echo 2; exit 0;; esac\n\
         root=. files=''\n\
         while [ $# -gt 0 ]; do\n\
         \x20 case \"$1\" in --root) root=\"$2\"; shift;; --files) files=\"$2\"; shift;; esac\n\
         \x20 shift\n\
         done\n\
         cd \"$root\" || exit 1\n\
         if [ -z \"$files\" ]; then list=$(find . -name '*.go' | sed 's|^\\./||'); \
         else list=$(echo \"$files\" | tr , '\\n'); fi\n\
         for f in $(echo \"$list\" | sort -r); do\n\
         \x20 route=$(sed -n 4p \"$f\" | cut -d'\"' -f2)\n\
         \x20 [ -n \"$route\" ] || continue\n\
         \x20 echo \"{\\\"packet_schema\\\":2,\\\"snapshot_id\\\":\\\"stub\\\",\\\"file_path\\\":\\\"$f\\\",\\\"line_number\\\":4,\\\"func\\\":\\\"HandleFunc\\\",\\\"client_type\\\":\\\"net/http.ServeMux\\\",\\\"snippet\\\":\\\"mux.HandleFunc(\\\\\\\"$route\\\\\\\", h)\\\",\\\"lang\\\":\\\"go\\\",\\\"site_kind\\\":\\\"server_entry\\\"}\"\n\
         done\n\
         echo '{\"packet_schema\":2,\"kind\":\"repo_config\",\"snapshot_id\":\"stub\",\"constructions\":[]}'\n",
    );
    let specs = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/server_specs_seed.json");
    let doc = dir.path().join("findings.json");
    let scan = || {
        let _ = std::fs::remove_file(&doc);
        let out = Command::new(env!("CARGO_BIN_EXE_rvl"))
            .current_dir(&root)
            .args(["scan", ".", "--incremental", "--changed-only"])
            .args(["--hook", "pre-commit", "--verbose"])
            .arg("--out")
            .arg(&doc)
            .arg("--specs-file")
            .arg(&specs)
            .env("RVL_GOINDEX", &stub)
            .env("HOME", dir.path().join("home"))
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("RVL_INDEX_DIR", dir.path().join("index"))
            .env("RVL_OFFLINE", "1")
            .env_remove("RVL_BASE_REF")
            .env_remove("GITHUB_BASE_REF")
            .env_remove("CI_MERGE_REQUEST_TARGET_BRANCH_NAME")
            .output()
            .expect("run rvl");
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let bytes = std::fs::read(&doc).unwrap_or_else(|e| panic!("no findings ({e}):\n{all}"));
        (bytes, all)
    };

    let (first, first_out) = scan();
    let (rerun, rerun_out) = scan();
    assert!(first_out.contains("re-parsed 5 stale"), "{first_out}");
    assert!(rerun_out.contains("re-parsed 0 stale"), "{rerun_out}");
    let findings: serde_json::Value = serde_json::from_slice(&first).unwrap();
    assert!(
        findings.to_string().contains("RC-069"),
        "the routes are judged: {findings}"
    );
    assert!(
        first == rerun,
        "the rerun's findings differ from the first run's:\n{}\n---\n{}",
        String::from_utf8_lossy(&first),
        String::from_utf8_lossy(&rerun)
    );
}

// --- TypeScript: the hook reads the change and what it imports ---
//
// With the index holding every other TypeScript file at its current content,
// a pre-commit scan gives tsindex the changed files as its whole file list
// and takes the other files' construction facts from the index. These tests
// run the real tsindex, through a shim that logs each argv, and compare that
// path with the whole-program one the hook takes on a cold index.

/// A client package's declarations: a factory taking a timeout or a fetch.
const CLIENT_DTS: &str = "export interface ClientOptions { baseUrl?: string; timeout?: number; retries?: number; fetch?: (input: Request) => Promise<Response>; }\n\
     export interface Client { GET(path: string): Promise<unknown>; }\n\
     export default function createClient(options?: ClientOptions): Client;\n";

/// Each in its own family, so a client is bounded only by its own type's
/// constructions.
const CLIENT_PACKAGES: [(&str, &str); 3] = [
    ("lumenkit", "http"),
    ("quillkit", "rpc"),
    ("emberkit", "cache"),
];

/// The committed tree. The change edits `src/routes/dispatch.ts` and
/// `src/wire/quill.ts`.
const TS_BASELINE: [(&str, &str); 6] = [
    (
        "src/clients/beacon.ts",
        "import createClient from \"lumenkit\";\n\n\
         export const beacon = createClient({ baseUrl: \"/beacon\", timeout: 4_000 });\n",
    ),
    (
        "src/wire/fetchers.ts",
        "export function cappedFetch(input: Request): Promise<Response> {\n  \
         return fetch(input, { signal: AbortSignal.timeout(5_000) });\n}\n",
    ),
    (
        "src/other/ledger.ts",
        "import createClient from \"emberkit\";\n\n\
         export const ledger = createClient({ baseUrl: \"/ledger\", timeout: 9_000 });\n\n\
         export async function tally() {\n  return ledger.GET(\"/tally\");\n}\n",
    ),
    ("src/wire/quill.ts", "export {};\n"),
    ("src/routes/dispatch.ts", "export {};\n"),
    ("svc/relay.go", "package svc\n"),
];

/// The change: a client built in an unchanged file and used here, one built
/// in a changed file with a fetch function from an unchanged file, and two
/// built and used here.
const TS_CHANGE: [(&str, &str); 3] = [
    (
        "src/wire/quill.ts",
        "import createClient from \"quillkit\";\n\
         import { cappedFetch } from \"./fetchers\";\n\n\
         export const quill = createClient({ baseUrl: \"/quill\", fetch: cappedFetch });\n",
    ),
    (
        "src/routes/dispatch.ts",
        "import createEmber from \"emberkit\";\n\
         import { beacon } from \"../clients/beacon\";\n\
         import { quill } from \"../wire/quill\";\n\n\
         export const ember = createEmber({ baseUrl: \"/ember\", retries: 2 });\n\
         export const spark = createEmber({ baseUrl: \"/spark\", timeout: 1_500 });\n\n\
         export async function dispatch() {\n  \
         await beacon.GET(\"/ping\");\n  \
         await quill.GET(\"/feed\");\n  \
         await spark.GET(\"/flare\");\n  \
         return ember.GET(\"/glow\");\n}\n",
    ),
    ("svc/relay.go", "package svc\n\nfunc Relay() {}\n"),
];

/// Runs the real tsindex, logging its argv with the `--file-list` file's
/// paths in place of its name.
const TS_SHIM: &str = r#"const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const args = process.argv.slice(2);
const at = args.indexOf('--file-list');
const logged = args.map((a, i) =>
  at >= 0 && i === at + 1 ? fs.readFileSync(a, 'utf8').split('\0').filter(Boolean).join(',') : a,
);
fs.appendFileSync(process.env.TS_ARGV_LOG, JSON.stringify(logged) + '\n');
const r = spawnSync(process.execPath, [process.env.REAL_TSINDEX, ...args], { stdio: 'inherit' });
process.exit(r.status === null ? 1 : r.status);
"#;

/// The Go helper: logs its argv the same way and finds nothing.
const GO_STUB: &str = "#!/bin/sh\n\
     case \"$*\" in *packet-schema*) echo 2; exit 0;; esac\n\
     line=''\n\
     while [ $# -gt 0 ]; do\n\
     \x20 if [ \"$1\" = --file-list ]; then line=\"$line --file-list $(tr '\\000' ',' < \"$2\")\"; shift\n\
     \x20 else line=\"$line $1\"; fi\n\
     \x20 shift\n\
     done\n\
     echo \"$line\" >> \"$GO_ARGV_LOG\"\n\
     echo '{\"packet_schema\":2,\"kind\":\"repo_config\",\"snapshot_id\":\"stub\",\"constructions\":[]}'\n";

struct TsRepo {
    dir: tempfile::TempDir,
    root: PathBuf,
    specs: PathBuf,
    shim: PathBuf,
    go_stub: PathBuf,
    tsindex: PathBuf,
}

/// What one scan gave: its sites and findings, its stderr, and the argv
/// each helper was run with.
struct HookScan {
    sites: serde_json::Value,
    findings: serde_json::Value,
    stderr: String,
    ts_argv: Vec<Vec<String>>,
    go_argv: Vec<String>,
}

impl TsRepo {
    /// The committed tree, or `None` (the test skips) without node and the
    /// helper's TypeScript install.
    fn new(test: &str) -> Option<Self> {
        Self::with_tree(test, &TS_BASELINE)
    }

    /// [`TsRepo::new`] over the committed TypeScript and Go files `tree`.
    fn with_tree(test: &str, tree: &[(&str, &str)]) -> Option<Self> {
        if Command::new("node").arg("--version").output().is_err() {
            rvl_testgate::skip(test, "no node");
            return None;
        }
        let tsindex_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../helpers/tsindex");
        if !tsindex_dir.join("node_modules/typescript").is_dir() {
            rvl_testgate::skip(test, "run `npm install` in helpers/tsindex first");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("lanternworks");
        for (pkg, _) in CLIENT_PACKAGES {
            let at = root.join("node_modules").join(pkg);
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(
                at.join("package.json"),
                format!(r#"{{"name":"{pkg}","version":"2.4.0","types":"index.d.ts"}}"#),
            )
            .unwrap();
            std::fs::write(at.join("index.d.ts"), CLIENT_DTS).unwrap();
        }
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"lanternworks","private":true,"dependencies":{"lumenkit":"2.4.0","quillkit":"2.4.0","emberkit":"2.4.0"}}"#,
        )
        .unwrap();
        std::fs::write(root.join(".gitignore"), "node_modules/\n").unwrap();
        std::fs::write(root.join("go.mod"), "module example.invalid/lanternworks\n").unwrap();
        for (rel, src) in tree {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, src).unwrap();
        }
        git(&root, &["init", "-q", "-b", "main"]);
        git(&root, &["config", "user.email", "t@example.invalid"]);
        git(&root, &["config", "user.name", "Test"]);
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-qm", "baseline"]);

        let mut apis = Vec::new();
        let mut configs = Vec::new();
        for (pkg, family) in CLIENT_PACKAGES {
            apis.push(serde_json::json!({
                "type": format!("{pkg}.Client"), "method": "GET", "site_count": 1,
                "blocking": "yes", "bounded_by": ["client_config"], "confidence": 0.95,
                "rationale": "GET waits for the response",
            }));
            configs.push(serde_json::json!({
                "type": format!("{pkg}.Client"), "bounds": "whole_call", "scope": "this_client",
                "confidence": 1, "fields": ["timeout"], "family": family,
                "rationale": "a client bounds each request only when it is given a timeout",
            }));
        }
        let specs = dir.path().join("specs.json");
        std::fs::write(
            &specs,
            serde_json::json!({ "apis": apis, "configs": configs }).to_string(),
        )
        .unwrap();
        let shim = dir.path().join("tsindex-shim.js");
        std::fs::write(&shim, TS_SHIM).unwrap();
        let go_stub = dir.path().join("goindex-stub");
        rvl_testgate::write_executable(&go_stub, GO_STUB);
        Some(TsRepo {
            root,
            specs,
            shim,
            go_stub,
            tsindex: tsindex_dir.join("tsindex.js"),
            dir,
        })
    }

    fn rvl(&self, index: &str, tag: &str) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rvl"));
        c.current_dir(&self.root)
            .env("RVL_TSINDEX", &self.shim)
            .env("REAL_TSINDEX", &self.tsindex)
            .env("RVL_GOINDEX", &self.go_stub)
            .env("TS_ARGV_LOG", self.dir.path().join(format!("ts-{tag}.log")))
            .env("GO_ARGV_LOG", self.dir.path().join(format!("go-{tag}.log")))
            .env("HOME", self.dir.path().join("home"))
            .env(
                "RVL_CACHE_DIR",
                self.dir.path().join(format!("cache-{tag}")),
            )
            .env(
                "RVL_INDEX_DIR",
                self.dir.path().join(format!("index-{index}")),
            )
            .env("RVL_OFFLINE", "1");
        c
    }

    /// A full scan into the index `index`, which seeds it.
    fn warm(&self, index: &str) {
        let out = self
            .rvl(index, &format!("warm-{index}"))
            .args(["scan", "."])
            .arg("--specs-file")
            .arg(&self.specs)
            .output()
            .expect("run rvl");
        assert!(
            out.status.code().is_some_and(|c| c <= 3),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Stage the change.
    fn change(&self) {
        self.stage(&TS_CHANGE);
    }

    /// Stage new content for each of `files`.
    fn stage(&self, files: &[(&str, &str)]) {
        for (rel, src) in files {
            std::fs::write(self.root.join(rel), src).unwrap();
            git(&self.root, &["add", rel]);
        }
    }

    /// Stage the deletion of `rel`.
    fn delete(&self, rel: &str) {
        git(&self.root, &["rm", "-q", rel]);
    }

    /// The pre-commit scan over the index `index`.
    fn hook_scan(&self, index: &str, tag: &str) -> HookScan {
        let doc = self.dir.path().join(format!("findings-{tag}.json"));
        let out = self
            .rvl(index, tag)
            .args(["scan", ".", "--incremental", "--changed-only"])
            .args(["--hook", "pre-commit", "--verbose", "--scan-budget", "10m"])
            .arg("--specs-file")
            .arg(&self.specs)
            .arg("--out")
            .arg(&doc)
            .output()
            .expect("run rvl");
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(out.status.code().is_some_and(|c| c <= 3), "{stderr}");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&doc).expect("the findings document"))
                .unwrap();
        let log = |name: &str| {
            std::fs::read_to_string(self.dir.path().join(format!("{name}-{tag}.log")))
                .unwrap_or_default()
        };
        HookScan {
            sites: doc["sites"].clone(),
            findings: doc["findings"].clone(),
            stderr,
            ts_argv: log("ts")
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect(),
            go_argv: log("go").lines().map(str::to_string).collect(),
        }
    }
}

const NARROWED: &str = "TypeScript: read the changed files and what they import";
const WHOLE_PROGRAM: &str = "TypeScript: read the whole program";

/// The differences between two scans' sites and findings, each naming the
/// site or finding: empty when they agree.
fn differences(want: &HookScan, got: &HookScan) -> Vec<String> {
    let by_id = |v: &serde_json::Value, key: &str| -> std::collections::BTreeMap<String, String> {
        v.as_array()
            .into_iter()
            .flatten()
            .map(|r| (r[key].to_string(), r.to_string()))
            .collect()
    };
    let mut out = Vec::new();
    for (what, key, want, got) in [
        ("site", "site_id", &want.sites, &got.sites),
        ("finding", "site", &want.findings, &got.findings),
    ] {
        let (want, got) = (by_id(want, key), by_id(got, key));
        for (id, row) in &want {
            match got.get(id) {
                None => out.push(format!("missing {what} {id}")),
                Some(g) if g != row => out.push(format!("{what} {id} differs: {row} vs {g}")),
                Some(_) => {}
            }
        }
        for id in got.keys().filter(|id| !want.contains_key(*id)) {
            out.push(format!("extra {what} {id}"));
        }
    }
    out
}

/// The three clients' calls in the changed file, with their verdicts.
fn dispatch_verdicts(scan: &HookScan) -> Vec<String> {
    scan.sites
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| {
            r["site_id"]
                .as_str()
                .is_some_and(|s| s.contains("dispatch.ts"))
        })
        .map(|r| format!("{} {}", r["site_id"], r["verdict"]))
        .collect()
}

/// THE PARITY. Through the index the hook gives the same sites, bounds and
/// findings as the whole-program read, gives tsindex the changed file as
/// its whole file list with no `--files`, and runs Go as before.
#[test]
fn a_warm_hook_scan_reads_the_changed_typescript_and_agrees_with_the_whole_program() {
    let name = "a_warm_hook_scan_reads_the_changed_typescript_and_agrees_with_the_whole_program";
    let Some(repo) = TsRepo::new(name) else {
        return;
    };
    repo.warm("warm");
    repo.change();
    let narrowed = repo.hook_scan("warm", "narrowed");
    let whole = repo.hook_scan("cold", "whole");

    assert!(narrowed.stderr.contains(NARROWED), "{}", narrowed.stderr);
    assert!(whole.stderr.contains(WHOLE_PROGRAM), "{}", whole.stderr);
    let diff = differences(&whole, &narrowed);
    assert!(diff.is_empty(), "{diff:#?}");
    let verdicts = dispatch_verdicts(&narrowed);
    assert_eq!(verdicts.len(), 4, "{verdicts:#?}");

    assert_eq!(narrowed.ts_argv.len(), 1, "{:?}", narrowed.ts_argv);
    let argv = &narrowed.ts_argv[0];
    assert!(!argv.contains(&"--files".to_string()), "{argv:?}");
    let at = argv
        .iter()
        .position(|a| a == "--file-list")
        .expect("a file list");
    let mut listed: Vec<&str> = argv[at + 1].split(',').collect();
    listed.sort();
    assert_eq!(
        listed,
        ["src/routes/dispatch.ts", "src/wire/quill.ts"],
        "only the changed files are listed"
    );
    // The whole-program read lists every TypeScript source.
    let whole_list = &whole.ts_argv[0];
    let at = whole_list.iter().position(|a| a == "--file-list").unwrap();
    assert!(
        whole_list[at + 1].contains("src/clients/beacon.ts"),
        "{whole_list:?}"
    );
    assert!(
        whole_list.contains(&"--files".to_string()),
        "{whole_list:?}"
    );

    assert!(!narrowed.go_argv.is_empty());
    assert_eq!(narrowed.go_argv, whole.go_argv, "Go is run as before");
}

/// THE COLD INDEX. One unchanged TypeScript file the index does not hold, or
/// holds at other content, and the hook reads the whole program, with the
/// same result as on an empty index.
#[test]
fn a_hook_scan_reads_the_whole_program_when_the_index_lacks_a_typescript_file() {
    let name = "a_hook_scan_reads_the_whole_program_when_the_index_lacks_a_typescript_file";
    let Some(repo) = TsRepo::new(name) else {
        return;
    };
    repo.warm("warm");
    repo.change();

    // A file the index has never seen.
    let extra = repo.root.join("src/other/tinder.ts");
    std::fs::write(&extra, "export const tinder = 1;\n").unwrap();
    let missing = repo.hook_scan("warm", "missing");
    let cold = repo.hook_scan("cold-missing", "cold-missing");
    assert!(missing.stderr.contains(WHOLE_PROGRAM), "{}", missing.stderr);
    assert!(missing.ts_argv[0].contains(&"--files".to_string()));
    assert!(
        differences(&cold, &missing).is_empty(),
        "{:#?}",
        differences(&cold, &missing)
    );
    std::fs::remove_file(&extra).unwrap();

    // A file the index holds at content it no longer has.
    std::fs::write(
        repo.root.join("src/other/ledger.ts"),
        format!("{}// tallied nightly\n", TS_BASELINE[2].1),
    )
    .unwrap();
    let stale = repo.hook_scan("warm", "stale");
    let cold = repo.hook_scan("cold-stale", "cold-stale");
    assert!(stale.stderr.contains(WHOLE_PROGRAM), "{}", stale.stderr);
    assert!(stale.ts_argv[0].contains(&"--files".to_string()));
    assert!(
        differences(&cold, &stale).is_empty(),
        "{:#?}",
        differences(&cold, &stale)
    );
}

/// THE PLANTED FAULT. The narrowed read without the files the change imports
/// (the client built elsewhere, the fetch function) loses what they carry,
/// and the comparison with the whole-program read says which site.
#[test]
fn the_parity_check_names_what_a_narrowed_read_without_its_imports_loses() {
    let name = "the_parity_check_names_what_a_narrowed_read_without_its_imports_loses";
    let Some(repo) = TsRepo::new(name) else {
        return;
    };
    repo.warm("warm");
    repo.change();
    let whole = repo.hook_scan("cold", "whole");
    for rel in ["src/clients/beacon.ts", "src/wire/fetchers.ts"] {
        std::fs::remove_file(repo.root.join(rel)).unwrap();
    }
    let lost = repo.hook_scan("warm", "lost");
    assert!(lost.stderr.contains(NARROWED), "{}", lost.stderr);

    let diff = differences(&whole, &lost);
    assert!(
        diff.iter().any(|d| d.contains("src/routes/dispatch.ts:9")),
        "the beacon call is named: {diff:#?}"
    );
    assert!(
        diff.iter().any(|d| d.contains("src/routes/dispatch.ts:10")),
        "the client that lost its fetch function is named: {diff:#?}"
    );
}

// --- A stored fact that names another file ---
//
// A client built in an unchanged file with a fetch function from another
// file: its stored fact holds only while that file is as it was read.

/// The committed tree: the client, its fetch function, a caller, and an
/// unrelated client.
const VIA_BASELINE: [(&str, &str); 5] = [
    (
        "src/net/harbor.ts",
        "import createClient from \"lumenkit\";\n\
         import { boundedFetch } from \"./fetchers\";\n\n\
         export const harbor = createClient({ baseUrl: \"/harbor\", fetch: boundedFetch });\n",
    ),
    (
        "src/net/fetchers.ts",
        "export function boundedFetch(input: Request): Promise<Response> {\n  \
         return fetch(input, { signal: AbortSignal.timeout(3_000) });\n}\n",
    ),
    (
        "src/routes/caller.ts",
        "import { harbor } from \"../net/harbor\";\n\n\
         export async function moor() {\n  return harbor.GET(\"/moor\");\n}\n",
    ),
    (
        "src/other/ledger.ts",
        "import createClient from \"emberkit\";\n\n\
         export const ledger = createClient({ baseUrl: \"/ledger\", timeout: 9_000 });\n\n\
         export async function tally() {\n  return ledger.GET(\"/tally\");\n}\n",
    ),
    ("svc/relay.go", "package svc\n"),
];

/// An edit to the caller, which leaves its call on line 4.
const VIA_CALLER_EDIT: (&str, &str) = (
    "src/routes/caller.ts",
    "import { harbor } from \"../net/harbor\";\n\n\
     export async function moor() {\n  return harbor.GET(\"/moor\"); // berths\n}\n",
);

/// A second edit to the caller, for a later commit.
const VIA_CALLER_REEDIT: (&str, &str) = (
    "src/routes/caller.ts",
    "import { harbor } from \"../net/harbor\";\n\n\
     export async function moor() {\n  return harbor.GET(\"/moor\"); // quays\n}\n",
);

/// The fetch function without its timeout.
const VIA_FETCH_UNBOUNDED: (&str, &str) = (
    "src/net/fetchers.ts",
    "export function boundedFetch(input: Request): Promise<Response> {\n  \
     return fetch(input);\n}\n",
);

/// The verdict of the caller's call, from the scan's sites.
fn caller_verdict(scan: &HookScan) -> String {
    scan.sites
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| {
            r["site_id"]
                .as_str()
                .is_some_and(|s| s.contains("src/routes/caller.ts:4"))
        })
        .map(|r| r["verdict"].to_string())
        .unwrap_or_default()
}

/// THE STALE FACT. The change takes the timeout out of the fetch function an
/// unchanged file's client is built with, and edits a caller of that client.
/// The hook agrees with the whole-program read: the call is unbounded.
#[test]
fn a_hook_scan_does_not_trust_a_stored_fact_whose_fetch_function_changed() {
    let name = "a_hook_scan_does_not_trust_a_stored_fact_whose_fetch_function_changed";
    let Some(repo) = TsRepo::with_tree(name, &VIA_BASELINE) else {
        return;
    };
    repo.warm("warm");
    repo.stage(&[VIA_FETCH_UNBOUNDED, VIA_CALLER_EDIT]);
    let hook = repo.hook_scan("warm", "hook");
    let whole = repo.hook_scan("cold", "whole");

    assert!(whole.stderr.contains(WHOLE_PROGRAM), "{}", whole.stderr);
    let diff = differences(&whole, &hook);
    assert!(diff.is_empty(), "{diff:#?}");
    assert_eq!(caller_verdict(&whole), "\"violates\"", "{}", whole.sites);
    assert_eq!(caller_verdict(&hook), "\"violates\"", "{}", hook.sites);
}

/// THE CONTROL. With the fetch function unchanged, the hook still reads only
/// the change, and the call is bounded through the stored fact.
#[test]
fn a_hook_scan_trusts_a_stored_fact_whose_fetch_function_is_unchanged() {
    let name = "a_hook_scan_trusts_a_stored_fact_whose_fetch_function_is_unchanged";
    let Some(repo) = TsRepo::with_tree(name, &VIA_BASELINE) else {
        return;
    };
    repo.warm("warm");
    repo.stage(&[VIA_CALLER_EDIT]);
    let narrowed = repo.hook_scan("warm", "narrowed");
    let whole = repo.hook_scan("cold", "whole");

    assert!(narrowed.stderr.contains(NARROWED), "{}", narrowed.stderr);
    let diff = differences(&whole, &narrowed);
    assert!(diff.is_empty(), "{diff:#?}");
    assert_eq!(
        caller_verdict(&narrowed),
        "\"satisfies\"",
        "{}",
        narrowed.sites
    );
}

/// THE DELETED FILE. A commit that deletes a file the index holds facts for
/// gives the same sites, bounds and findings as the whole-program read, and
/// so does one that deletes the file a stored fact's fetch function is in.
#[test]
fn a_hook_scan_over_a_deleted_typescript_file_agrees_with_the_whole_program() {
    let name = "a_hook_scan_over_a_deleted_typescript_file_agrees_with_the_whole_program";
    let Some(repo) = TsRepo::with_tree(name, &VIA_BASELINE) else {
        return;
    };
    repo.warm("warm");
    repo.delete("src/other/ledger.ts");
    repo.stage(&[VIA_CALLER_EDIT]);
    let narrowed = repo.hook_scan("warm", "narrowed");
    let whole = repo.hook_scan("cold", "whole");
    assert!(narrowed.stderr.contains(NARROWED), "{}", narrowed.stderr);
    let diff = differences(&whole, &narrowed);
    assert!(diff.is_empty(), "{diff:#?}");
    assert!(
        !narrowed.sites.to_string().contains("src/other/ledger.ts"),
        "{}",
        narrowed.sites
    );

    repo.warm("warm-via");
    repo.delete("src/net/fetchers.ts");
    repo.stage(&[VIA_CALLER_REEDIT]);
    let hook = repo.hook_scan("warm-via", "hook-via");
    let whole = repo.hook_scan("cold-via", "whole-via");
    assert!(hook.stderr.contains(WHOLE_PROGRAM), "{}", hook.stderr);
    let diff = differences(&whole, &hook);
    assert!(diff.is_empty(), "{diff:#?}");
    assert_ne!(caller_verdict(&hook), "\"satisfies\"", "{}", hook.sites);
}
