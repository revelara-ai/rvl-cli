//! THE PRE-COMMIT GATE READS THE CHANGED JAVA AND THE CLASSES IT USES.
//!
//! With the packet index holding every other Java file at its current
//! content, a pre-commit scan runs javaindex with `--narrow`: it parses the
//! changed files and loads the classes they use, and the index supplies the
//! other files' construction facts. These tests run the real javaindex,
//! through a shim that logs each argv, and compare that path with the
//! whole-list one the hook takes on a cold index.

use std::path::{Path, PathBuf};
use std::process::Command;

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

/// The committed tree: three modules. The change edits
/// `edge/.../Relay.java` and the Go file.
const BASELINE: [(&str, &str); 4] = [
    (
        "core/src/main/java/net/fernhollow/core/Wiring.java",
        "package net.fernhollow.core;\n\n\
         public final class Wiring {\n    \
         public static final java.net.http.HttpClient SHARED = java.net.http.HttpClient.newBuilder()\n            \
         .connectTimeout(java.time.Duration.ofSeconds(4))\n            \
         .build();\n}\n",
    ),
    (
        "ledger/src/main/java/net/fernhollow/ledger/Tally.java",
        "package net.fernhollow.ledger;\n\n\
         public class Tally {\n    \
         private final java.net.http.HttpClient counter = java.net.http.HttpClient.newHttpClient();\n\n    \
         public int count(java.net.URI at) throws Exception {\n        \
         java.net.http.HttpRequest req = java.net.http.HttpRequest.newBuilder(at).build();\n        \
         return counter.send(req, java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode();\n    \
         }\n}\n",
    ),
    (
        "edge/src/main/java/net/fernhollow/edge/Relay.java",
        "package net.fernhollow.edge;\n\npublic class Relay {\n}\n",
    ),
    ("svc/relay.go", "package svc\n"),
];

/// The change: a call on a client built in an unchanged file, a client
/// built and used here, and a call on a client handed in, which only the
/// repository's constructions of its type can bound.
const CHANGE: [(&str, &str); 2] = [
    (
        "edge/src/main/java/net/fernhollow/edge/Relay.java",
        "package net.fernhollow.edge;\n\n\
         public class Relay {\n    \
         private final java.net.http.HttpClient local = java.net.http.HttpClient.newBuilder().build();\n\n    \
         public String hop(java.net.URI to) throws Exception {\n        \
         java.net.http.HttpRequest req = java.net.http.HttpRequest.newBuilder(to).build();\n        \
         net.fernhollow.core.Wiring.SHARED.send(req, java.net.http.HttpResponse.BodyHandlers.ofString());\n        \
         return local.send(req, java.net.http.HttpResponse.BodyHandlers.ofString()).body();\n    \
         }\n\n    \
         public String pass(java.net.http.HttpClient given, java.net.URI to) throws Exception {\n        \
         java.net.http.HttpRequest req = java.net.http.HttpRequest.newBuilder(to).build();\n        \
         return given.send(req, java.net.http.HttpResponse.BodyHandlers.ofString()).body();\n    \
         }\n}\n",
    ),
    ("svc/relay.go", "package svc\n\nfunc Relay() {}\n"),
];

/// Runs the real javaindex, logging its argv with the `--file-list` file's
/// paths in place of its name.
const JAVA_SHIM: &str = "#!/bin/sh\n\
     line=''\n\
     for a in \"$@\"; do\n\
     \x20 if [ \"$prev\" = --file-list ]; then line=\"$line $(tr '\\000' ',' < \"$a\")\"\n\
     \x20 else line=\"$line $a\"; fi\n\
     \x20 prev=\"$a\"\n\
     done\n\
     case \"$*\" in *--retrieve*) echo \"$line\" >> \"$JAVA_ARGV_LOG\";; esac\n\
     exec java \"$REAL_JAVAINDEX\" \"$@\"\n";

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

struct JavaRepo {
    dir: tempfile::TempDir,
    root: PathBuf,
    specs: PathBuf,
    shim: PathBuf,
    go_stub: PathBuf,
    javaindex: PathBuf,
}

/// What one scan gave: its sites and findings, its stderr, and the argv
/// each helper was run with.
struct HookScan {
    sites: serde_json::Value,
    findings: serde_json::Value,
    stderr: String,
    java_argv: Vec<Vec<String>>,
    go_argv: Vec<String>,
}

impl JavaRepo {
    /// The committed tree, or `None` (the test skips) without a JDK.
    fn new(test: &str) -> Option<Self> {
        Self::with_tree(test, &BASELINE)
    }

    /// [`JavaRepo::new`] over the committed Java and Go files `tree`.
    fn with_tree(test: &str, tree: &[(&str, &str)]) -> Option<Self> {
        match Command::new("javac").arg("-version").output() {
            Ok(out) if out.status.success() => {}
            _ => {
                rvl_testgate::skip(test, "no JDK (javac not available)");
                return None;
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("fernhollow");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("go.mod"), "module example.invalid/fernhollow\n").unwrap();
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

        let specs = dir.path().join("specs.json");
        std::fs::write(
            &specs,
            serde_json::json!({
                "apis": [{
                    "type": "java.net.http.HttpClient", "method": "send", "site_count": 1,
                    "blocking": "yes", "bounded_by": ["client_config"], "confidence": 0.95,
                    "rationale": "send waits for the response",
                }],
                "configs": [{
                    "type": "java.net.http.HttpClient", "bounds": "whole_call",
                    "scope": "this_client", "confidence": 1, "fields": ["connectTimeout"],
                    "family": "http",
                    "rationale": "a client bounds each request only when it is given a timeout",
                }],
            })
            .to_string(),
        )
        .unwrap();
        let shim = dir.path().join("javaindex-shim");
        rvl_testgate::write_executable(&shim, JAVA_SHIM);
        let go_stub = dir.path().join("goindex-stub");
        rvl_testgate::write_executable(&go_stub, GO_STUB);
        Some(JavaRepo {
            root,
            specs,
            shim,
            go_stub,
            javaindex: Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../helpers/javaindex/javaindex.java"),
            dir,
        })
    }

    fn rvl(&self, index: &str, tag: &str) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rvl"));
        c.current_dir(&self.root)
            .env("RVL_JAVAINDEX", &self.shim)
            .env("REAL_JAVAINDEX", &self.javaindex)
            .env("RVL_GOINDEX", &self.go_stub)
            .env(
                "JAVA_ARGV_LOG",
                self.dir.path().join(format!("java-{tag}.log")),
            )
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

    /// Stage new content for each of `files`.
    fn stage(&self, files: &[(&str, &str)]) {
        for (rel, src) in files {
            let p = self.root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, src).unwrap();
            git(&self.root, &["add", rel]);
        }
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
            java_argv: log("java")
                .lines()
                .map(|l| l.split_whitespace().map(str::to_string).collect())
                .collect(),
            go_argv: log("go").lines().map(str::to_string).collect(),
        }
    }
}

const NARROWED: &str = "Java: read the changed files and the classes they use";
const WHOLE_LIST: &str = "Java: read the whole program; the index does not hold";
const REFUSED: &str = "Java: read the whole program; the helper cannot read the changed files";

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

/// The verdict of the site in `file` at `line`, from the scan's sites.
fn verdict(scan: &HookScan, file: &str, line: u32) -> String {
    let at = format!("{file}:{line}");
    scan.sites
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["site_id"].as_str().is_some_and(|s| s.contains(&at)))
        .map(|r| r["verdict"].to_string())
        .unwrap_or_default()
}

const RELAY: &str = "edge/src/main/java/net/fernhollow/edge/Relay.java";

/// The value after `flag` in one logged argv.
fn arg_after<'a>(argv: &'a [String], flag: &str) -> Option<&'a str> {
    let at = argv.iter().position(|a| a == flag)?;
    argv.get(at + 1).map(String::as_str)
}

/// THE PARITY. Through the index the hook gives the same sites, bounds and
/// findings as the whole-list read, runs javaindex with `--narrow` over the
/// changed file and the whole list, and runs Go as before.
#[test]
fn a_warm_hook_scan_narrows_the_changed_java_and_agrees_with_the_whole_list() {
    let name = "a_warm_hook_scan_narrows_the_changed_java_and_agrees_with_the_whole_list";
    let Some(repo) = JavaRepo::new(name) else {
        return;
    };
    repo.warm("warm");
    repo.stage(&CHANGE);
    let narrowed = repo.hook_scan("warm", "narrowed");
    let whole = repo.hook_scan("cold", "whole");

    assert!(narrowed.stderr.contains(NARROWED), "{}", narrowed.stderr);
    assert!(whole.stderr.contains(WHOLE_LIST), "{}", whole.stderr);
    let diff = differences(&whole, &narrowed);
    assert!(diff.is_empty(), "{diff:#?}");
    // The call on the shared client, by its construction; the local one and
    // the one handed in, through the shared client's stored fact.
    assert_eq!(
        verdict(&narrowed, RELAY, 8),
        "\"satisfies\"",
        "{}",
        narrowed.sites
    );
    assert_eq!(
        verdict(&narrowed, RELAY, 9),
        "\"satisfies\"",
        "{}",
        narrowed.sites
    );
    assert_eq!(
        verdict(&narrowed, RELAY, 14),
        "\"satisfies\"",
        "{}",
        narrowed.sites
    );

    assert_eq!(narrowed.java_argv.len(), 1, "{:?}", narrowed.java_argv);
    let argv = &narrowed.java_argv[0];
    assert!(argv.contains(&"--narrow".to_string()), "{argv:?}");
    assert_eq!(arg_after(argv, "--files"), Some(RELAY), "{argv:?}");
    let mut listed: Vec<&str> = arg_after(argv, "--file-list")
        .expect("a file list")
        .split(',')
        .filter(|f| !f.is_empty())
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        [
            "core/src/main/java/net/fernhollow/core/Wiring.java",
            RELAY,
            "ledger/src/main/java/net/fernhollow/ledger/Tally.java",
        ],
        "the whole list, as today"
    );
    // Today's call is the same, without `--narrow`.
    let today = &whole.java_argv[0];
    assert!(!today.contains(&"--narrow".to_string()), "{today:?}");
    let without: Vec<&String> = argv.iter().filter(|a| *a != "--narrow").collect();
    let today: Vec<&String> = today.iter().collect();
    assert_eq!(without.len(), today.len(), "{without:?} vs {today:?}");

    assert!(!narrowed.go_argv.is_empty());
    assert_eq!(narrowed.go_argv, whole.go_argv, "Go is run as before");
}

/// THE COLD INDEX. One unchanged Java file the index does not hold, or holds
/// at other content, and the hook takes today's call, with the same result
/// as on an empty index.
#[test]
fn a_hook_scan_takes_the_whole_list_when_the_index_lacks_a_java_file() {
    let name = "a_hook_scan_takes_the_whole_list_when_the_index_lacks_a_java_file";
    let Some(repo) = JavaRepo::new(name) else {
        return;
    };
    repo.warm("warm");
    repo.stage(&CHANGE);

    // A file the index has never seen.
    let extra = repo
        .root
        .join("ledger/src/main/java/net/fernhollow/ledger/Abacus.java");
    std::fs::write(
        &extra,
        "package net.fernhollow.ledger;\n\nfinal class Abacus {\n}\n",
    )
    .unwrap();
    let missing = repo.hook_scan("warm", "missing");
    let cold = repo.hook_scan("cold-missing", "cold-missing");
    assert!(missing.stderr.contains(WHOLE_LIST), "{}", missing.stderr);
    assert!(!missing.java_argv[0].contains(&"--narrow".to_string()));
    let diff = differences(&cold, &missing);
    assert!(diff.is_empty(), "{diff:#?}");
    std::fs::remove_file(&extra).unwrap();

    // A file the index holds at content it no longer has.
    std::fs::write(
        repo.root
            .join("ledger/src/main/java/net/fernhollow/ledger/Tally.java"),
        format!("{}// counted nightly\n", BASELINE[1].1),
    )
    .unwrap();
    let stale = repo.hook_scan("warm", "stale");
    let cold = repo.hook_scan("cold-stale", "cold-stale");
    assert!(stale.stderr.contains(WHOLE_LIST), "{}", stale.stderr);
    assert!(!stale.java_argv[0].contains(&"--narrow".to_string()));
    let diff = differences(&cold, &stale);
    assert!(diff.is_empty(), "{diff:#?}");
}

/// THE PLANTED FAULT. The narrowed read without the unchanged file that
/// builds the shared client loses its construction and its fact, and the
/// comparison with the whole-list read names the sites.
#[test]
fn the_parity_check_names_what_a_narrowed_read_without_its_source_path_loses() {
    let name = "the_parity_check_names_what_a_narrowed_read_without_its_source_path_loses";
    let Some(repo) = JavaRepo::new(name) else {
        return;
    };
    repo.warm("warm");
    repo.stage(&CHANGE);
    let whole = repo.hook_scan("cold", "whole");
    std::fs::remove_file(
        repo.root
            .join("core/src/main/java/net/fernhollow/core/Wiring.java"),
    )
    .unwrap();
    let lost = repo.hook_scan("warm", "lost");
    assert!(lost.stderr.contains(NARROWED), "{}", lost.stderr);

    let diff = differences(&whole, &lost);
    assert!(
        diff.iter().any(|d| d.contains(&format!("{RELAY}:8"))),
        "the call on the shared client is named: {diff:#?}"
    );
    assert!(
        diff.iter().any(|d| d.contains(&format!("{RELAY}:14"))),
        "the call bounded through the lost fact is named: {diff:#?}"
    );
}

/// THE UNROOTED FILE. A listed file whose directory does not end in its
/// package's directories cannot be loaded from a source root: javaindex
/// `--narrow` says so, and the hook takes today's call, with today's result.
#[test]
fn a_hook_scan_takes_the_whole_list_when_a_listed_java_file_has_no_source_root() {
    let name = "a_hook_scan_takes_the_whole_list_when_a_listed_java_file_has_no_source_root";
    let mut tree = BASELINE.to_vec();
    tree.push((
        "misc/Stray.java",
        "package net.fernhollow.adrift;\n\npublic final class Stray {\n}\n",
    ));
    let Some(repo) = JavaRepo::with_tree(name, &tree) else {
        return;
    };
    repo.warm("warm");
    repo.stage(&CHANGE);
    let hook = repo.hook_scan("warm", "hook");
    let whole = repo.hook_scan("cold", "whole");

    assert!(hook.stderr.contains(REFUSED), "{}", hook.stderr);
    assert_eq!(hook.java_argv.len(), 2, "{:?}", hook.java_argv);
    assert!(hook.java_argv[0].contains(&"--narrow".to_string()));
    assert!(!hook.java_argv[1].contains(&"--narrow".to_string()));
    assert_eq!(hook.java_argv[1], whole.java_argv[0], "today's call");
    let diff = differences(&whole, &hook);
    assert!(diff.is_empty(), "{diff:#?}");
    assert_eq!(verdict(&hook, RELAY, 8), "\"satisfies\"", "{}", hook.sites);
}

// --- A stored fact that depends on a changed file ---
//
// An unchanged file builds a client from a builder another file configures:
// the construction, and its fact, are in that other file.

/// The committed tree: the client, the builder it is built from, a caller,
/// and an unrelated client.
const VIA_BASELINE: [(&str, &str); 5] = [
    (
        "core/src/main/java/net/fernhollow/core/Wiring.java",
        "package net.fernhollow.core;\n\n\
         public final class Wiring {\n    \
         public static final java.net.http.HttpClient SHARED = Tuning.base().build();\n}\n",
    ),
    (
        "core/src/main/java/net/fernhollow/core/Tuning.java",
        "package net.fernhollow.core;\n\n\
         final class Tuning {\n    \
         static java.net.http.HttpClient.Builder base() {\n        \
         return java.net.http.HttpClient.newBuilder()\n                \
         .connectTimeout(java.time.Duration.ofSeconds(2));\n    \
         }\n}\n",
    ),
    (
        "edge/src/main/java/net/fernhollow/edge/Caller.java",
        "package net.fernhollow.edge;\n\n\
         public class Caller {\n    \
         public String pass(java.net.http.HttpClient given, java.net.URI to) throws Exception {\n        \
         java.net.http.HttpRequest req = java.net.http.HttpRequest.newBuilder(to).build();\n        \
         return given.send(req, java.net.http.HttpResponse.BodyHandlers.ofString()).body();\n    \
         }\n}\n",
    ),
    BASELINE[1],
    ("svc/relay.go", "package svc\n"),
];

const CALLER: &str = "edge/src/main/java/net/fernhollow/edge/Caller.java";

/// An edit to the caller, which leaves its call on line 6.
const VIA_CALLER_EDIT: (&str, &str) = (
    CALLER,
    "package net.fernhollow.edge;\n\n\
     public class Caller {\n    \
     public String pass(java.net.http.HttpClient given, java.net.URI to) throws Exception {\n        \
     java.net.http.HttpRequest req = java.net.http.HttpRequest.newBuilder(to).build();\n        \
     return given.send(req, java.net.http.HttpResponse.BodyHandlers.ofString()).body(); // hops\n    \
     }\n}\n",
);

/// The builder without its timeout.
const VIA_TUNING_UNBOUNDED: (&str, &str) = (
    "core/src/main/java/net/fernhollow/core/Tuning.java",
    "package net.fernhollow.core;\n\n\
     final class Tuning {\n    \
     static java.net.http.HttpClient.Builder base() {\n        \
     return java.net.http.HttpClient.newBuilder();\n    \
     }\n}\n",
);

/// THE STALE FACT. The change takes the timeout out of the builder an
/// unchanged file's client is built from, and edits a caller of a client of
/// that type. The hook agrees with the whole-list read: the call is
/// unbounded.
#[test]
fn a_hook_scan_does_not_trust_a_stored_java_fact_whose_builder_changed() {
    let name = "a_hook_scan_does_not_trust_a_stored_java_fact_whose_builder_changed";
    let Some(repo) = JavaRepo::with_tree(name, &VIA_BASELINE) else {
        return;
    };
    repo.warm("warm");
    repo.stage(&[VIA_TUNING_UNBOUNDED, VIA_CALLER_EDIT]);
    let hook = repo.hook_scan("warm", "hook");
    let whole = repo.hook_scan("cold", "whole");

    assert!(hook.stderr.contains(NARROWED), "{}", hook.stderr);
    assert!(whole.stderr.contains(WHOLE_LIST), "{}", whole.stderr);
    let diff = differences(&whole, &hook);
    assert!(diff.is_empty(), "{diff:#?}");
    assert_eq!(
        verdict(&whole, CALLER, 6),
        "\"violates\"",
        "{}",
        whole.sites
    );
    assert_eq!(verdict(&hook, CALLER, 6), "\"violates\"", "{}", hook.sites);
}

/// THE CONTROL. With the builder unchanged, the call is bounded through the
/// stored fact.
#[test]
fn a_hook_scan_trusts_a_stored_java_fact_whose_builder_is_unchanged() {
    let name = "a_hook_scan_trusts_a_stored_java_fact_whose_builder_is_unchanged";
    let Some(repo) = JavaRepo::with_tree(name, &VIA_BASELINE) else {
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
        verdict(&narrowed, CALLER, 6),
        "\"satisfies\"",
        "{}",
        narrowed.sites
    );
}
