use std::process::Command;

/// The crate directory, read at run time. `cargo test` sets CARGO_MANIFEST_DIR
/// for every test process; a binary reused from a shared CARGO_TARGET_DIR still
/// carries the compile-time path of whichever checkout built it, which may be gone.
fn manifest_dir() -> std::path::PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into())
        .into()
}

#[test]
fn version_flag_reports_name_and_semver() {
    let out = Command::new(env!("CARGO_BIN_EXE_rvl"))
        .arg("--version")
        .output()
        .expect("failed to run rvl binary");

    assert!(out.status.success(), "--version exited non-zero");
    let stdout = String::from_utf8(out.stdout).expect("stdout not utf-8");
    assert_eq!(
        stdout.trim(),
        concat!("rvl ", env!("CARGO_PKG_VERSION")),
        "--version must print '<binary> <semver>'"
    );
}

// --- spec-cache distribution surface ---

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rvl"));
    // THE SUITE MUST NOT INHERIT CI'S OWN BASE REF. These very
    // tests run inside GitHub Actions, where a `pull_request` event exports
    // `GITHUB_BASE_REF` — which the scanner now READS. Left inherited, a
    // `--changed-only` test would silently change question between a laptop
    // and CI, and a base ref naming THIS repo's PR target would resolve
    // against whatever a temp fixture repo happens to call `main`. Every test
    // that wants the chain populates it explicitly.
    for k in [
        "RVL_BASE_REF",
        "GITHUB_BASE_REF",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
    ] {
        c.env_remove(k);
    }
    // THE SUITE MUST NOT REACH THE NETWORK. A scan on the
    // signed cache now starts a background cache check; offline turns it
    // off. auto_sync_cli.rs covers that check against a local server.
    c.env("RVL_OFFLINE", "1");
    c
}

/// The `scan` exit code that means "BLOCKING findings remain" — the gate
/// firing. Kept distinct from 1 (scanner broke) and 2 (usage error) so a CI
/// gate can tell "your code has a problem" from "the scanner is broken".
/// Mirrors `EXIT_BLOCKED` in `crates/rvl/src/main.rs`.
const EXIT_BLOCKED: i32 = 3;

/// "The scan RAN" — it reached a verdict, clean (0) or blocked (EXIT_BLOCKED).
/// For tests that assert on a lane's OUTPUT rather than on the gate: they must
/// not care whether the fixture happens to block, but they must still fail on
/// 1 (scanner error) and 2 (usage error).
fn scan_reached_a_verdict(out: &std::process::Output) -> bool {
    matches!(out.status.code(), Some(0) | Some(EXIT_BLOCKED))
}

#[test]
fn cache_status_reports_empty_store() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["cache", "status"])
        .env("RVL_CACHE_DIR", dir.path())
        .output()
        .expect("failed to run rvl");
    assert!(
        out.status.success(),
        "cache status must not fail on an empty store"
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("no spec cache"), "got: {stdout}");
}

#[test]
fn sync_respects_offline_kill_switch() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .arg("sync")
        .env("RVL_CACHE_DIR", dir.path())
        .env("RVL_OFFLINE", "1")
        .output()
        .expect("failed to run rvl");
    assert!(out.status.success(), "offline sync is a successful no-op");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.to_lowercase().contains("offline"), "got: {stdout}");
}

// The standing mint queue is a property of the binary, so it reports with no
// cache at all; it just has to say that nothing was there to compare against.
#[test]
fn cache_keys_lists_the_mint_queue_without_a_cache() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["cache", "keys"])
        .env("RVL_CACHE_DIR", dir.path())
        .output()
        .expect("failed to run rvl");
    assert!(out.status.success(), "cache keys must not need a cache");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("no spec cache installed"), "got: {stdout}");
    assert!(
        stdout.contains("kubernetes hpa.min-replicas")
            && stdout.contains("vocabulary only, not judged"),
        "got: {stdout}"
    );
}

#[test]
fn cache_keys_json_accounts_for_every_emitted_key() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["cache", "keys", "--json"])
        .env("RVL_CACHE_DIR", dir.path())
        .output()
        .expect("failed to run rvl");
    assert!(out.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    let n = |k: &str| doc[k].as_u64().unwrap_or_else(|| panic!("no {k} in {doc}"));
    assert_eq!(doc["artifact_loaded"], false);
    assert_eq!(n("specced"), 0);
    assert_eq!(n("mint_queue") + n("vocabulary_only"), n("emitted"));
    let keys = doc["keys"].as_array().unwrap();
    assert_eq!(keys.len() as u64, n("emitted"));
    assert!(keys.iter().any(|k| k["format"] == "terraform"
        && k["key"] == "module.source"
        && k["state"] == "vocabulary_only"));
    // A key awaiting a spec states its computed route; no other key has one.
    for k in keys {
        if k["state"] == "mint_queue" {
            assert_eq!(k["routing"]["quadrant"], "deterministic_transferable");
            assert_eq!(k["routing"]["lane"], "config_key_spec", "{k}");
        } else {
            assert!(k.get("routing").is_none(), "{k}");
        }
    }
}

#[test]
fn cache_import_refuses_missing_signature() {
    let dir = tempfile::tempdir().unwrap();
    let art = dir.path().join("specs.json");
    std::fs::write(&art, "{}").unwrap();
    let out = bin()
        .args(["cache", "import"])
        .arg(&art)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        !out.status.success(),
        "missing sig must fail the import (missing sig = failed sig)"
    );
}

// --- scan engine surface ---

fn write_scan_fixtures(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    // Packets name real files: the index hashes file CONTENT, so a fixture
    // whose paths do not exist can be parsed but never indexed.
    let src = dir.join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    let unknown_go = src.join("unknown.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    std::fs::write(&unknown_go, "package svc\n\nfunc m() { u.Mystery() }\n").unwrap();
    let packets = dir.join("retrieved.jsonl");
    std::fs::write(&packets, format!(
        "{{\"snapshot_id\":\"fixture\",\"file_path\":{db:?},\"line_number\":10,\"func\":\"Query\",\"client_type\":\"github.com/jackc/pgx/v5.Tx\",\"snippet\":\"tx.Query(ctx, q)\",\"lang\":\"go\"}}\n         {{\"snapshot_id\":\"fixture\",\"file_path\":{unk:?},\"line_number\":20,\"func\":\"Mystery\",\"client_type\":\"x.Unknown\",\"snippet\":\"u.Mystery()\",\"lang\":\"go\"}}\n",
        db = db_go.to_str().unwrap(),
        unk = unknown_go.to_str().unwrap(),
    )).unwrap();
    let specs = dir.join("specs.json");
    std::fs::write(&specs, r#"{"apis":[{"type":"github.com/jackc/pgx/v5.Tx","method":"Query","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.95,"rationale":"pgx query blocks"}],"configs":[]}"#).unwrap();
    (packets, specs)
}

/// the structure lane's verdicts reach `--out` as their own
/// array, every control included, and the call-site fields do not move.
#[test]
fn scan_out_carries_the_structure_lane_in_its_own_array() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_scan_fixtures(dir.path());
    let mut stream = std::fs::read_to_string(&packets).unwrap();
    stream.push_str(
        r#"{"kind":"repo_structure","snapshot_id":"fixture","ecosystems":[],"walk_complete":true}"#,
    );
    stream.push('\n');
    std::fs::write(&packets, stream).unwrap();
    let out_path = dir.path().join("scan.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("structure: 13 repo controls"),
        "COVERAGE must summarize the structure lane: {stdout}"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = doc["structure"].as_array().expect("structure array");
    assert_eq!(rows.len(), 13, "one row per control: {rows:?}");
    for r in rows {
        assert_eq!(r["site_id"], "repo");
        assert_eq!(r["snapshot_id"], "fixture");
        assert!(r["class"]
            .as_str()
            .unwrap()
            .starts_with("repo_structure.RC-"));
    }
    assert_eq!(doc["coverage"]["structure"]["total"], 13);
    // The call-site lane is exactly what it was without the record.
    assert_eq!(doc["sites"].as_array().unwrap().len(), 2);
    assert_eq!(doc["coverage"]["total"], 2);
    assert!(doc["undecided"]
        .as_array()
        .unwrap()
        .iter()
        .all(|u| !u["class"].as_str().unwrap().starts_with("repo_structure.")));
}

/// every `sites` row of the `--out` document carries the scope of its file,
/// resolved rows included.
#[test]
fn scan_out_site_rows_carry_the_scope_of_their_file() {
    let dir = tempfile::tempdir().unwrap();
    let paths = [
        "zerver/lib/outgoing_http.py",
        "zerver/migrations/0260_missed_message_addresses_from_redis_to_db.py",
        "zerver/management/commands/deliver_scheduled_emails.py",
    ]
    .map(|rel| dir.path().join(rel));
    let mut stream = String::new();
    for (i, path) in paths.iter().enumerate() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "import requests\n\ndef f():\n    requests.get(u)\n").unwrap();
        stream.push_str(&format!(
            "{{\"snapshot_id\":\"fixture\",\"file_path\":{:?},\"line_number\":{},\"func\":\"get\",\"client_type\":\"requests\",\"snippet\":\"requests.get(u)\",\"lang\":\"python\"}}\n",
            path.to_str().unwrap(),
            4 + i,
        ));
    }
    let packets = dir.path().join("retrieved.jsonl");
    std::fs::write(&packets, stream).unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[{"type":"requests","method":"get","site_count":3,"blocking":"yes","bounded_by":["call_arg"],"confidence":0.95,"rationale":"requests has no default timeout"}],"configs":[]}"#).unwrap();
    let out_path = dir.path().join("scan.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        scan_reached_a_verdict(&out),
        "scan did not run: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = doc["sites"].as_array().expect("sites array");
    assert_eq!(rows.len(), paths.len(), "{rows:?}");
    // The rows come in file order, whatever order the stream gave.
    let mut paths = paths;
    paths.sort();
    for (row, path) in rows.iter().zip(&paths) {
        let path = path.to_str().unwrap();
        assert_eq!(
            row["scope"],
            rvl_core::scope_of(path).as_str(),
            "scope of {path}: {row}"
        );
    }
    let scopes: Vec<_> = rows.iter().map(|r| r["scope"].as_str().unwrap()).collect();
    assert_eq!(scopes, ["runtime", "runtime", "migration"]);
    // Additive: the five fields a row had before are still there.
    for field in ["site_id", "snapshot_id", "verdict", "reason", "class"] {
        assert!(
            rows.iter().all(|r| r[field].is_string()),
            "{field}: {rows:?}"
        );
    }
}

#[test]
fn scan_with_specs_file_emits_findings_and_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_scan_fixtures(dir.path());
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");
    // dev override is loud: unverified specs never load silently
    assert!(
        stderr.to_uppercase().contains("UNVERIFIED"),
        "no unverified banner: {stderr}"
    );
    // The severity ladder renders a COVERAGE section reporting the decided
    // rate; undecided outcomes are folded into coverage, never counted as
    // violations. The footer states the blocking/advisory verdict.
    assert!(
        stdout.contains("COVERAGE"),
        "ladder must render a coverage section: {stdout}"
    );
    assert!(
        stdout.contains("surfaces resolved"),
        "coverage must report the decided count: {stdout}"
    );
    assert!(
        stdout.contains("commit clean")
            || stdout.contains("not checked (no spec)")
            || stdout.contains("blocked"),
        "ladder must render a verdict footer: {stdout}"
    );
    // findings written and well-formed
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = rows["sites"]
        .as_array()
        .expect("sites must be a JSON array");
    assert_eq!(rows.len(), 2);
    for r in rows {
        assert!(r.get("site_id").is_some() && r.get("verdict").is_some());
    }
}

#[test]
fn scan_without_cache_or_override_fails_closed_with_guidance() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, _) = write_scan_fixtures(dir.path());
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .env("RVL_CACHE_DIR", dir.path().join("empty-cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        !out.status.success(),
        "no verifiable spec cache must fail the scan"
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("rvl sync") || stderr.contains("cache import"),
        "error must point at sync/import: {stderr}"
    );
}

// --- the audited emergency gate bypass ---

/// A git repo to arm and force through, plus the path of its audit log.
fn init_force_repo() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let ok = Command::new("git")
        .arg("-C")
        .arg(dir.path())
        .args(["init", "-q"])
        .status()
        .expect("git init")
        .success();
    assert!(ok, "git init failed");
    let audit = dir.path().join(".git").join("rvl-audit.jsonl");
    (dir, audit)
}

/// The one force-through audit record, parsed. Fails loudly if the trail is
/// missing — "the bypass ran but left no record" is the failure mode the whole
/// mechanism exists to prevent.
fn sole_audit_event(audit: &std::path::Path) -> serde_json::Value {
    let log = std::fs::read_to_string(audit)
        .unwrap_or_else(|e| panic!("no audit record at {}: {e}", audit.display()));
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 1, "exactly one audit event: {log}");
    let ev: serde_json::Value = serde_json::from_str(lines[0]).expect("audit line is JSON");
    assert_eq!(ev["kind"], "force-through", "{log}");
    ev
}

/// `rvl scan force-next` is a SUBCOMMAND, not a path. Before this it parsed as
/// a directory named `force-next`, printed "commit clean", and exited 0 having
/// bypassed nothing — the documented safety valve reporting success.
///
/// Armed, then consumed by the next scan: the scan is SKIPPED (proved by an
/// empty cache dir, which otherwise fails the scan closed), the override is
/// announced, the audit record names `marker`, and the marker is gone so it
/// cannot apply to a later run.
#[test]
fn force_next_arms_a_one_shot_marker_consumed_by_the_next_scan() {
    let (dir, audit) = init_force_repo();
    let marker = dir.path().join(".git").join("rvl-force-next");

    let arm = bin()
        .args(["scan", "force-next", "--target"])
        .arg(dir.path())
        .output()
        .expect("failed to run rvl");
    let arm_out = String::from_utf8(arm.stdout).unwrap();
    assert!(
        arm.status.success(),
        "arming failed: {arm_out}{}",
        String::from_utf8_lossy(&arm.stderr)
    );
    assert!(arm_out.contains("Force-through armed:"), "{arm_out}");
    assert!(marker.exists(), "marker must exist at {}", marker.display());
    assert!(
        !audit.exists(),
        "arming alone records nothing; the bypass does"
    );

    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .env("RVL_CACHE_DIR", dir.path().join("empty-cache"))
        .env_remove("RVL_FORCE")
        .output()
        .expect("failed to run rvl");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        out.status.success(),
        "a force-through exits 0 even with no verifiable spec cache: {stderr}"
    );
    assert!(
        stderr.contains("FORCED THROUGH (mechanism: marker) - scan skipped, event audited"),
        "{stderr}"
    );
    assert_eq!(sole_audit_event(&audit)["detail"]["mechanism"], "marker");
    assert!(!marker.exists(), "the marker is one-shot");
}

/// `RVL_FORCE=1` is the CI / shell-one-liner mechanism: same skip, same exit 0,
/// same audit record, reported as `env`.
#[test]
fn rvl_force_env_var_bypasses_the_gate_and_is_audited() {
    let (dir, audit) = init_force_repo();
    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .env("RVL_FORCE", "1")
        .env("RVL_CACHE_DIR", dir.path().join("empty-cache"))
        .output()
        .expect("failed to run rvl");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("FORCED THROUGH (mechanism: env) - scan skipped, event audited"),
        "{stderr}"
    );
    assert_eq!(sole_audit_event(&audit)["detail"]["mechanism"], "env");
}

/// An `RVL_FORCE` run also CONSUMES a marker armed alongside it, so the marker
/// cannot silently apply to a later commit.
#[test]
fn env_force_consumes_a_marker_armed_alongside_it() {
    let (dir, audit) = init_force_repo();
    let marker = dir.path().join(".git").join("rvl-force-next");
    assert!(bin()
        .args(["scan", "force-next", "--target"])
        .arg(dir.path())
        .status()
        .unwrap()
        .success());
    assert!(marker.exists());

    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .env("RVL_FORCE", "1")
        .env("RVL_CACHE_DIR", dir.path().join("empty-cache"))
        .output()
        .expect("failed to run rvl");
    assert!(out.status.success());
    assert_eq!(sole_audit_event(&audit)["detail"]["mechanism"], "env");
    assert!(
        !marker.exists(),
        "a stale marker must not survive an env-mechanism force"
    );
}

/// `RVL_FORCE` set to anything but `1` is NOT a bypass: the scan runs (and here
/// fails closed on the empty cache) and nothing is audited.
#[test]
fn rvl_force_only_triggers_on_exactly_one() {
    let (dir, audit) = init_force_repo();
    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .env("RVL_FORCE", "true")
        .env("RVL_CACHE_DIR", dir.path().join("empty-cache"))
        .output()
        .expect("failed to run rvl");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stderr.contains("FORCED THROUGH"), "{stderr}");
    assert!(!audit.exists(), "nothing to audit when nothing was forced");
}

/// A scan target that does not exist is an ERROR, not a clean pass. This is the
/// root enabler behind `scan force-next` silently succeeding: a gate that
/// reports "commit clean" for input it never read will mislead again under some
/// other name. Message and exit code are rvl-cli's.
#[test]
fn nonexistent_scan_target_is_an_error_not_a_clean_pass() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-dir");
    let out = bin()
        .arg("scan")
        .arg(&missing)
        .env("RVL_CACHE_DIR", dir.path().join("empty-cache"))
        .env_remove("RVL_FORCE")
        .output()
        .expect("failed to run rvl");
    assert_eq!(out.status.code(), Some(2), "usage error, not 0 and not 1");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains(&format!(
            "Error: target is not a directory: {}",
            missing.display()
        )),
        "{stderr}"
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        !stdout.contains("commit clean"),
        "a target we never read must never read as clean: {stdout}"
    );
}

/// A file where a directory belongs gets the same refusal.
#[test]
fn scan_target_that_is_a_file_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("notes.txt");
    std::fs::write(&file, "x").unwrap();
    let out = bin()
        .arg("scan")
        .arg(&file)
        .env("RVL_CACHE_DIR", dir.path().join("empty-cache"))
        .env_remove("RVL_FORCE")
        .output()
        .expect("failed to run rvl");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .contains("Error: target is not a directory:"));
}

/// Arming outside a git work tree is refused rather than writing a marker
/// somewhere nothing would ever read.
#[test]
fn force_next_outside_a_repo_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["scan", "force-next", "--target"])
        .arg(dir.path())
        .output()
        .expect("failed to run rvl");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .contains("is not inside a git repository"));
}

// --- single-command scan: helper orchestration ---

/// `go build`, with any inherited GOROOT dropped. A `go` binary locates its
/// own root; an exported GOROOT that names another release (a gvm shell whose
/// PATH resolves to an auto-switched toolchain) makes every std package fail
/// with "compile: version ... does not match go tool version ...", which is
/// the host's toolchain and not our helper failing to build.
fn go_build_command() -> Command {
    let mut cmd = Command::new("go");
    cmd.arg("build").env_remove("GOROOT");
    cmd
}

/// End-to-end: `rvl scan <dir>` with NO `--retrieved` must detect the Go
/// source, run goindex itself, and feed the packets into the pipeline. Requires
/// a `go` toolchain to build the helper; if `go` is absent the test is skipped
/// with a log line rather than failing (the feature is exercised, the CI env is
/// just missing the compiler).
#[test]
fn scan_without_retrieved_runs_the_go_helper() {
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    let goindex_src = workspace.join("helpers").join("goindex");
    let fixture = goindex_src.join("testdata").join("fixture");
    assert!(fixture.join("go.mod").is_file(), "fixture module missing");

    // Build goindex from source so the test exercises a real helper run.
    let dir = tempfile::tempdir().unwrap();
    let goindex_bin = dir.path().join("goindex");
    let build = go_build_command()
        .args(["-o"])
        .arg(&goindex_bin)
        .arg(".")
        .current_dir(&goindex_src)
        .output();
    match build {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            // A toolchain we do not have is a skip; OUR code failing to build
            // is a defect. Swallowing this as a skip is how a helper that
            // could not compile shipped once already.
            panic!(
                "goindex failed to build: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Err(e) => {
            rvl_testgate::skip(
                "scan_without_retrieved_runs_the_go_helper",
                format_args!("`go` not available: {e}"),
            );
            return;
        }
    }

    // A minimal (empty) spec set: the assertion is that packets were produced
    // and parsed (sites N, N>0), not that anything is decided.
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    let out = bin()
        .arg("scan")
        .arg(&fixture)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    // The helper produced packets that parsed into at least one site.
    assert!(
        stdout.contains("sites "),
        "verbose summary must report parsed sites: {stdout}"
    );
    assert!(
        !stdout.contains("sites 0 "),
        "the fixture must yield at least one site: {stdout}"
    );
    assert!(
        stdout.contains("COVERAGE"),
        "ladder must render a coverage section: {stdout}"
    );
}

/// With no `--retrieved` and no source under the target, the scan fails closed
/// with guidance toward the escape hatch.
#[test]
fn scan_errors_with_guidance_when_a_needed_retriever_is_absent() {
    // an earlier change, the decided rule: do not bundle the helpers, probe for them
    // and error out when one is NEEDED and absent. A gate that cannot read a
    // language the repo contains must not pass -- reporting "commit clean"
    // there is a clean bill of health over a language nobody looked at.
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("gorepo");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("go.mod"), "module x\n\ngo 1.22\n").unwrap();
    std::fs::write(target.join("main.go"), "package main\n\nfunc main() {}\n").unwrap();
    let out = bin()
        .arg("scan")
        .arg(&target)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env_remove("RVL_GOINDEX")
        .env("PATH", "/nonexistent")
        .output()
        .expect("failed to run rvl");
    assert!(
        !out.status.success(),
        "a missing needed retriever must fail"
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("cannot check this repository") && stderr.contains("Go:"),
        "the error must name the language: {stderr}"
    );
    assert!(
        stderr.contains("RVL_ALLOW_MISSING_HELPERS"),
        "and it must name the deliberate escape hatch: {stderr}"
    );
}

#[test]
fn an_empty_dir_no_longer_fails_for_having_no_source() {
    // Nothing is NEEDED here, so there is nothing to error about. A repository
    // of pure infrastructure is the real case this unblocks; an empty directory
    // is its degenerate form. Whatever else this run does, it must not fail
    // because no language was detected.
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("empty");
    std::fs::create_dir_all(&target).unwrap();
    let out = bin()
        .arg("scan")
        .arg(&target)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        !stderr.contains("no supported source files"),
        "absence of source is not an error when no helper was needed: {stderr}"
    );
}

// --- G5 content lane: secrets, RC-043 ---

/// End-to-end: a repo with NO Go/Py/TS source but a planted (fake) token gets
/// a content-lane scan: the ladder names the `secret.<rule>` class, maps it to
/// RC-043, never prints the raw token, and blocks. A `.revelara.yaml` waiver
/// with the class matcher (the engine, unchanged) suppresses it.
#[test]
fn scan_detects_planted_secret_and_waiver_suppresses_it() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    // Fake token, assembled so no token-shaped literal sits in this source.
    let token = ["ghp", "_", "AbCd1234EfGh5678IjKl9012MnOp3456QrSt"].concat();
    std::fs::write(repo.join("prod.env"), format!("GH_TOKEN=\"{token}\"\n")).unwrap();

    let out = bin()
        .arg("scan")
        .arg(&repo)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    // The scan RAN (it is not a scanner error), and it BLOCKED. Asserting
    // `success()` here is what let the gate ship broken for months: the
    // footer said "blocked" while the shell said 0.
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "a blocking content-lane scan must exit {EXIT_BLOCKED}: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("secret.github_token"),
        "ladder must name the secret class: {stdout}"
    );
    assert!(
        stdout.contains("RC-043"),
        "finding must be born control-mapped: {stdout}"
    );
    assert!(
        !stdout.contains(&token),
        "the raw secret must never render: {stdout}"
    );
    assert!(
        stdout.contains("BLOCKING"),
        "a live token in runtime scope must block: {stdout}"
    );

    // Waive the class and re-scan: suppressed, not blocking.
    std::fs::write(
        repo.join(".revelara.yaml"),
        "scanner:\n  waivers:\n  - matcher: secret.github_token\n    reason: fixture\n",
    )
    .unwrap();
    let out2 = bin()
        .arg("scan")
        .arg(&repo)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout2 = String::from_utf8(out2.stdout).unwrap();
    assert!(out2.status.success(), "waived scan must succeed: {stdout2}");
    assert!(
        !stdout2.contains("BLOCKING"),
        "a waived finding must not block: {stdout2}"
    );
    assert!(
        stdout2.contains("suppressed"),
        "footer must report the suppression: {stdout2}"
    );
    // ...and a waived-clean scan is exit 0: waiving is how a repo un-blocks.
    assert_eq!(
        out2.status.code(),
        Some(0),
        "a waived (clean) scan must exit 0: {stdout2}"
    );
}

/// a waiver scoped with `paths:` must match the finding's FILE.
/// Every other waiver e2e omits `paths:`, which is the always-matches branch,
/// so the glob being fed `path:line` went unnoticed. An exact path and the
/// `**/*.env` idiom both suppress; a glob for another directory does not.
#[test]
fn path_scoped_waiver_matches_the_finding_file() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("internal/pay")).unwrap();
    // Fake token, assembled so no token-shaped literal sits in this source.
    let token = ["ghp", "_", "AbCd1234EfGh5678IjKl9012MnOp3456QrSt"].concat();
    std::fs::write(
        repo.join("internal/pay/prod.env"),
        format!("GH_TOKEN=\"{token}\"\n"),
    )
    .unwrap();

    let scan = |paths: &str| {
        std::fs::write(
            repo.join(".revelara.yaml"),
            format!(
                "scanner:\n  waivers:\n  - matcher: secret.github_token\n    reason: fixture\n    paths: {paths}\n"
            ),
        )
        .unwrap();
        let out = bin()
            .arg("scan")
            .arg(&repo)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl");
        let stdout = String::from_utf8(out.stdout).unwrap();
        (out.status.code(), stdout)
    };

    for paths in ["[\"internal/pay/prod.env\"]", "[\"**/*.env\"]"] {
        let (code, stdout) = scan(paths);
        assert_eq!(
            code,
            Some(0),
            "paths: {paths} must suppress the finding: {stdout}"
        );
        assert!(
            stdout.contains("suppressed"),
            "paths: {paths} must fold into Suppressed: {stdout}"
        );
    }

    let (code, stdout) = scan("[\"other/*.env\"]");
    assert_eq!(
        code,
        Some(EXIT_BLOCKED),
        "a waiver scoped to another directory must not suppress: {stdout}"
    );
}

/// A weak, human-chosen password in runtime code blocks, and its fix names
/// both actions: a strong password, and a secret store. The same password
/// in test support stays advisory, as every secret there does.
#[test]
fn a_weak_password_in_runtime_code_blocks_with_both_fixes() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("orchard")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();
    let line = "LEDGER_DB_PASSWORD = \"Orchard20240101\"\n";
    std::fs::write(repo.join("orchard/db.py"), line).unwrap();
    std::fs::write(repo.join("tests/test_ledger.py"), line).unwrap();
    // The Python files need a spec set; an empty one keeps the secret lane alone.
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
    let out_path = dir.path().join("out.json");
    let out = bin()
        .arg("scan")
        .arg(&repo)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(EXIT_BLOCKED), "{stdout}");
    assert!(!stdout.contains("Orchard20240101"), "{stdout}");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows: Vec<&serde_json::Value> = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["class"] == "secret.weak_default_credential")
        .collect();
    let runtime = rows
        .iter()
        .find(|f| f["site"] == "orchard/db.py:1")
        .unwrap_or_else(|| panic!("{rows:#?}"));
    assert_eq!(runtime["severity"], "blocking", "{rows:#?}");
    let fix = runtime["fix"].as_str().unwrap();
    assert!(
        fix.contains("strong password") && fix.contains("secret store"),
        "{fix}"
    );
    let test_row = rows
        .iter()
        .find(|f| f["site"] == "tests/test_ledger.py:1")
        .unwrap_or_else(|| panic!("{rows:#?}"));
    assert_ne!(test_row["severity"], "blocking", "{rows:#?}");
}

/// A weak secret in an example, sample, docs or demo directory is advisory,
/// as in test support; the same secret elsewhere keeps its grade. A provider
/// token there still blocks. A directory only counts by its whole name:
/// `my-examples/` and `docstring_utils.py` do not.
#[test]
fn weak_secrets_in_demonstration_directories_are_advisory() {
    // Fake token, assembled so no token-shaped literal sits in this source.
    let token = concat!("ghp", "_", "Zq7Wm3Kx9Lp2Rt5Vb8Nc4Hd6Jf1Gs0YuEaTo");
    let token_line = format!("quillmere_token: \"{token}\"\n");
    let weak_line = "BRAMBLE_DB_PASSWORD = \"Bramble20230615\"\n";
    // One file per scan: findings of one class and grade fold into one row.
    let severity = |file: &str, line: &str| {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let path = repo.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, line).unwrap();
        let specs = dir.path().join("specs.json");
        std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
        let out_path = dir.path().join("out.json");
        let out = bin()
            .arg("scan")
            .arg(&repo)
            .arg("--specs-file")
            .arg(&specs)
            .arg("--out")
            .arg(&out_path)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("HOME", dir.path().join("home"))
            .output()
            .expect("failed to run rvl");
        assert!(scan_reached_a_verdict(&out), "{out:?}");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        let rows = doc["findings"].as_array().unwrap().clone();
        let row = rows
            .iter()
            .find(|f| f["site"] == format!("{file}:1"))
            .unwrap_or_else(|| panic!("no finding at {file}: {rows:#?}"));
        row["severity"].as_str().unwrap().to_string()
    };
    assert_eq!(severity("examples/config.yaml", &token_line), "blocking");
    assert_eq!(severity("docs/setup.md", &token_line), "blocking");
    assert_eq!(severity("docs/app.py", weak_line), "advisory");
    assert_eq!(severity("src/config.yaml", &token_line), "blocking");
    assert_eq!(severity("my-examples/config.yaml", &token_line), "blocking");
    assert_eq!(severity("demo/app.py", weak_line), "advisory");
    assert_eq!(severity("app/settings.py", weak_line), "blocking");
    assert_eq!(severity("kit/docstring_utils.py", weak_line), "blocking");
}

/// `--verbose` adds one stderr line: the credential-shaped lines the secret
/// scan judged safe, by kind. Without it nothing new prints.
#[test]
fn verbose_prints_the_safe_count_line_and_only_with_the_flag() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("orchard")).unwrap();
    std::fs::write(
        repo.join("orchard/accounts.py"),
        "member.password = incoming_password\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("stack.env"),
        "LEDGER_PASSWORD=${ORCHARD_LEDGER_PASSWORD}\nBROKER_SECRET=$ORCHARD_BROKER\n",
    )
    .unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
    let scan = |verbose: bool| {
        let mut cmd = bin();
        cmd.arg("scan").arg(&repo).arg("--specs-file").arg(&specs);
        if verbose {
            cmd.arg("--verbose");
        }
        let out = cmd
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("HOME", dir.path().join("home"))
            .output()
            .expect("failed to run rvl");
        assert!(scan_reached_a_verdict(&out), "{out:?}");
        String::from_utf8(out.stderr).unwrap()
    };
    let loud = scan(true);
    let lines: Vec<&str> = loud.lines().filter(|l| l.contains("judged safe")).collect();
    assert_eq!(
        lines,
        vec!["3 credential-shaped lines judged safe: 1 reference, 2 templates"],
        "{loud}"
    );
    let quiet = scan(false);
    assert!(!quiet.contains("judged safe"), "{quiet}");
}

/// A connection URL with an inline weak password in runtime code blocks; the
/// same URL with a template slot or a placeholder word finds nothing, and
/// `--verbose` counts those lines as safe.
#[test]
fn an_inline_url_password_blocks_and_its_template_and_placeholder_forms_do_not() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("thistlewick")).unwrap();
    let url = |password: &str| {
        format!("postgresql://ledger:{password}@db.thistlewick.internal:5432/ledger")
    };
    std::fs::write(
        repo.join("thistlewick/settings.py"),
        format!("LEDGER_URL = \"{}\"\n", url("Thistle2024")),
    )
    .unwrap();
    std::fs::write(
        repo.join("thistlewick/stack.env"),
        format!(
            "LEDGER_URL={}\nREPLICA_URL={}\nARCHIVE_URL={}\n",
            url("${DB_PASS}"),
            url("%s"),
            url("password")
        ),
    )
    .unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
    let out_path = dir.path().join("out.json");
    let out = bin()
        .arg("scan")
        .arg(&repo)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .arg("--verbose")
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(EXIT_BLOCKED), "{stdout}");
    assert!(!stdout.contains("Thistle2024"), "{stdout}");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows: Vec<&serde_json::Value> = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            f["class"]
                .as_str()
                .is_some_and(|c| c.starts_with("secret."))
        })
        .collect();
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0]["class"], "secret.dsn_password", "{rows:#?}");
    assert_eq!(rows[0]["site"], "thistlewick/settings.py:1", "{rows:#?}");
    assert_eq!(rows[0]["severity"], "blocking", "{rows:#?}");
    let safe: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("judged safe"))
        .collect();
    assert_eq!(
        safe,
        vec!["3 credential-shaped lines judged safe: 2 templates, 1 placeholder"],
        "{stderr}"
    );
}

/// One secret class, two different tokens: one in `a.toml`, one in `b.toml`.
/// Scans with a `secret.github_token` waiver whose `paths:` line is `paths`
/// (none when empty) and returns (exit code, stdout, the `--out` document,
/// the temp dir holding the cache and home, the repo root).
fn scan_two_secret_files(
    paths: &str,
) -> (
    Option<i32>,
    String,
    serde_json::Value,
    tempfile::TempDir,
    std::path::PathBuf,
) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    // Fake tokens, assembled so no token-shaped literal sits in this source.
    for (file, body) in [
        ("a.toml", "AbCd1234EfGh5678IjKl9012MnOp3456QrSt"),
        ("b.toml", "ZyXw9876VuTs5432RqPo1098NmLk7654JiHg"),
    ] {
        let token = ["ghp", "_", body].concat();
        std::fs::write(repo.join(file), format!("token = \"{token}\"\n")).unwrap();
    }
    let scope = if paths.is_empty() {
        String::new()
    } else {
        format!("    paths: {paths}\n")
    };
    std::fs::write(
        repo.join(".revelara.yaml"),
        format!(
            "scanner:\n  waivers:\n  - matcher: secret.github_token\n    reason: fixture\n{scope}"
        ),
    )
    .unwrap();
    let out_path = dir.path().join("out.json");
    let out = bin()
        .arg("scan")
        .arg(&repo)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    (out.status.code(), stdout, doc, dir, repo)
}

/// The `--out` rows of class `secret.github_token`.
fn github_token_rows(doc: &serde_json::Value) -> Vec<&serde_json::Value> {
    doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["class"] == "secret.github_token")
        .collect()
}

/// A path waiver is judged for each site of a row, not for its first site:
/// a waiver for `a.toml` must not hide the token in `b.toml`, which sorts
/// after it. The ladder, the document's `exit` and the process agree, and
/// the row keeps its id, so the printed `explain:` hint and `suppress`
/// resolve it from the last scan.
#[test]
fn a_path_waiver_for_the_first_site_keeps_the_later_site_blocking() {
    let (code, stdout, doc, dir, _repo) = scan_two_secret_files("[\"a.toml\"]");
    assert_eq!(code, Some(EXIT_BLOCKED), "{stdout}");
    assert_eq!(doc["exit"], EXIT_BLOCKED, "{doc:#}");
    assert!(stdout.contains("b.toml:1"), "{stdout}");
    assert!(!stdout.contains("a.toml"), "{stdout}");
    let rows = github_token_rows(&doc);
    let blocking: Vec<_> = rows
        .iter()
        .filter(|f| f["severity"] == "blocking")
        .collect();
    assert_eq!(blocking.len(), 1, "{rows:#?}");
    assert_eq!(blocking[0]["site"], "b.toml:1", "{rows:#?}");
    assert_eq!(blocking[0]["site_count"], 1, "{rows:#?}");
    let suppressed: Vec<_> = rows
        .iter()
        .filter(|f| f["severity"] == "suppressed")
        .collect();
    assert_eq!(suppressed.len(), 1, "{rows:#?}");
    assert_eq!(suppressed[0]["site"], "a.toml:1", "{rows:#?}");
    assert_ne!(suppressed[0]["id"], blocking[0]["id"], "{rows:#?}");

    let id = blocking[0]["id"].as_str().unwrap();
    assert!(stdout.contains(&format!("explain {id}")), "{stdout}");
    let explain = bin()
        .args(["explain", id])
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let explained = String::from_utf8_lossy(&explain.stdout);
    assert!(explain.status.success(), "{explained}");
    assert!(explained.contains("b.toml:1"), "{explained}");
    assert!(!explained.contains("a.toml"), "{explained}");

    let suppress = bin()
        .args(["suppress", id, "--reason", "fixture"])
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let suppressed = String::from_utf8_lossy(&suppress.stdout);
    assert!(suppress.status.success(), "{suppressed}");
    assert!(
        suppressed.contains(&format!("waived rule `secret.github_token` (finding {id})")),
        "{suppressed}"
    );
}

/// The mirror case: a waiver for the later site keeps the first one, as it
/// did before the waiver was judged per site.
#[test]
fn a_path_waiver_for_the_later_site_keeps_the_first_site_blocking() {
    let (code, stdout, doc, _dir, _repo) = scan_two_secret_files("[\"b.toml\"]");
    assert_eq!(code, Some(EXIT_BLOCKED), "{stdout}");
    assert_eq!(doc["exit"], EXIT_BLOCKED, "{doc:#}");
    let rows = github_token_rows(&doc);
    let blocking: Vec<_> = rows
        .iter()
        .filter(|f| f["severity"] == "blocking")
        .collect();
    assert_eq!(blocking.len(), 1, "{rows:#?}");
    assert_eq!(blocking[0]["site"], "a.toml:1", "{rows:#?}");
    assert_eq!(blocking[0]["site_count"], 1, "{rows:#?}");
}

/// A path waiver that covers every site of a row suppresses the row whole.
#[test]
fn a_path_waiver_covering_every_site_suppresses_the_row() {
    let (code, stdout, doc, _dir, _repo) = scan_two_secret_files("[\"a.toml\", \"b.toml\"]");
    assert_eq!(code, Some(0), "{stdout}");
    assert_eq!(doc["exit"], 0, "{doc:#}");
    let rows = github_token_rows(&doc);
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0]["severity"], "suppressed", "{rows:#?}");
    assert_eq!(rows[0]["site_count"], 2, "{rows:#?}");
}

/// A class waiver with no `paths:` suppresses the row whole, as before.
#[test]
fn a_class_waiver_without_paths_suppresses_the_row() {
    let (code, stdout, doc, _dir, _repo) = scan_two_secret_files("");
    assert_eq!(code, Some(0), "{stdout}");
    assert_eq!(doc["exit"], 0, "{doc:#}");
    let rows = github_token_rows(&doc);
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0]["severity"], "suppressed", "{rows:#?}");
    assert_eq!(rows[0]["site_count"], 2, "{rows:#?}");
}

// --- exit-code contract ---
//
// `rvl scan` is wired into pre-commit hooks and CI gates, so its exit code
// IS the gate. The contract, in one place:
//
//   0  scan completed, nothing blocking remains after waivers
//   1  scan could not complete (scanner error)
//   2  usage error (bad flag/argument)
//   3  scan completed, BLOCKING findings remain  <- the gate firing
//
// These two tests are the whole contract for the blocking axis: a blocking
// result must be non-zero and specifically 3, an advisory-only result must be
// 0. Every other scan test asserts on printed strings; without these, exit-0
// -while-blocking regresses silently.

/// A blocking finding must fail the process, and with the dedicated blocked
/// code rather than the generic error code — a hook has to distinguish
/// "your code has a problem" from "the scanner is broken".
#[test]
fn blocking_scan_exits_with_the_blocked_code_not_zero() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    // Fake token, assembled so no token-shaped literal sits in this source.
    let token = ["ghp", "_", "AbCd1234EfGh5678IjKl9012MnOp3456QrSt"].concat();
    std::fs::write(repo.join("prod.env"), format!("GH_TOKEN=\"{token}\"\n")).unwrap();

    let out = bin()
        .arg("scan")
        .arg(&repo)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    // Guard against a vacuous pass: the run must actually have blocked.
    assert!(
        stdout.contains("BLOCKING") && stdout.contains("blocked"),
        "fixture must produce a blocking ladder: {stdout}\n{stderr}"
    );
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "a blocking scan must exit {EXIT_BLOCKED} so a CI gate fails: {stdout}\n{stderr}"
    );
}

/// The other half of the contract: advisory findings inform, they do not
/// block. An advisory-only scan stays exit 0, or the gate cries wolf and
/// teams disable it.
#[test]
fn advisory_only_scan_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    let (packets_path, _) = write_scan_fixtures(dir.path());
    let mut stream = std::fs::read_to_string(&packets_path).unwrap();
    // Server-entry registrations with no health endpoint and no rate limiter:
    // RC-020/RC-069 surface, and the G2 lane is advisory by construction.
    stream.push_str(&server_entry_line(
        "routes.go",
        10,
        r#"mux.HandleFunc("/users", usersHandler)"#,
    ));
    stream.push('\n');
    std::fs::write(&packets_path, stream).unwrap();
    let specs = dir.path().join("server_specs.json");
    std::fs::write(&specs, SERVER_SPECS_SEED).unwrap();

    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets_path)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    // Guard against a vacuous pass: there must be findings, just not blocking.
    assert!(
        stdout.contains("ADVISORY") && !stdout.contains("BLOCKING"),
        "fixture must produce an advisory-only ladder: {stdout}\n{stderr}"
    );
    // The fixture's call sites have no spec, so the footer names them
    // rather than saying "commit clean"; the verdict is still not blocked.
    assert!(
        stdout.contains("\u{2713} 2 advisory") && !stdout.contains("blocked"),
        "advisory-only must print the unblocked footer: {stdout}"
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "advisory findings must not fail the process: {stdout}\n{stderr}"
    );
}

// --- G2 server-entry lane ---

const SERVER_SPECS_SEED: &str = include_str!("testdata/server_specs_seed.json");

/// A Go packet identity a hand-authored stream in this file claims goindex
/// emits: (func, client_type, site_kind).
type GoIdentity = (&'static str, &'static str, &'static str);

/// `mux.HandleFunc(...)`, the G2 route registration.
const GO_SERVE_MUX_ROUTE: GoIdentity = ("HandleFunc", "net/http.ServeMux", "server_entry");
/// A `recover()` block, the G4 swallow aggregate.
const GO_RECOVER_BLOCK: GoIdentity = ("recover", "recover_block", "emission_point");
/// A method call on a `*slog.Logger`, the G4 log aggregate.
const GO_SLOG_LOGGER: GoIdentity = ("Warn", "log/slog.Logger", "emission_point");

/// Every Go identity the hand-authored streams use. Each is pinned against
/// goindex's live output by `go_hand_authored_identities_are_what_goindex_emits`,
/// so a stream can never encode an identity goindex does not produce.
const GO_HAND_AUTHORED_IDENTITIES: &[GoIdentity] =
    &[GO_SERVE_MUX_ROUTE, GO_RECOVER_BLOCK, GO_SLOG_LOGGER];

/// One JSONL server-entry registration record for a fixture stream.
fn server_entry_line(file: &str, line: u32, snippet: &str) -> String {
    let (func, client_type, site_kind) = GO_SERVE_MUX_ROUTE;
    serde_json::json!({
        "snapshot_id": "fixture",
        "file_path": file,
        "line_number": line,
        "func": func,
        "client_type": client_type,
        "snippet": snippet,
        "lang": "go",
        "site_kind": site_kind,
    })
    .to_string()
}

/// End-to-end: a `--retrieved` stream carrying server-entry registrations is
/// judged by the G2 lane against the seed specs. A route surface with no
/// health endpoint and no rate limiter surfaces RC-020 and RC-069 as ADVISORY
/// findings; the server-entry records stay out of the G1 site count and out
/// of the `--out` eval rows.
#[test]
fn scan_surfaces_server_entry_findings_from_a_retrieved_stream() {
    let dir = tempfile::tempdir().unwrap();
    let (packets_path, _) = write_scan_fixtures(dir.path());
    let mut stream = std::fs::read_to_string(&packets_path).unwrap();
    stream.push_str(&server_entry_line(
        "routes.go",
        10,
        r#"mux.HandleFunc("/users", usersHandler)"#,
    ));
    stream.push('\n');
    stream.push_str(&server_entry_line(
        "routes.go",
        11,
        r#"mux.HandleFunc("/orders", ordersHandler)"#,
    ));
    stream.push('\n');
    std::fs::write(&packets_path, stream).unwrap();
    let specs = dir.path().join("server_specs.json");
    std::fs::write(&specs, SERVER_SPECS_SEED).unwrap();

    let out_path = dir.path().join("findings.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets_path)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");
    assert!(
        stdout.contains("RC-020"),
        "missing health-endpoint violation must surface: {stdout}"
    );
    assert!(
        stdout.contains("RC-069"),
        "missing rate-limiter violation must surface: {stdout}"
    );
    assert!(
        !stdout.contains("RC-018"),
        "RC-018 is a judgement control; absence must abstain, never surface: {stdout}"
    );
    assert!(
        stdout.contains("ADVISORY") && !stdout.contains("BLOCKING"),
        "server-entry findings are advisory, never blocking: {stdout}"
    );
    // The G1 site count excludes server-entry records (2 fixture G1 sites),
    // and the verbose line reports the server-entry inventory separately.
    assert!(
        stdout.contains("sites 2") && stdout.contains("server-entry 2"),
        "server-entry records must not inflate the G1 site count: {stdout}"
    );
    // The --out eval rows are the G1 lane only.
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(
        rows["sites"].as_array().unwrap().len(),
        2,
        "server-entry records must not become eval rows: {rows}"
    );
}

/// Scan a route registration with no health endpoint and no rate limiter
/// against `specs`, writing `--out` into `dir`. Returns the ladder (stdout)
/// and the `--out` document.
fn scan_server_entry_with_specs(dir: &std::path::Path, specs: &str) -> (String, serde_json::Value) {
    let (packets_path, _) = write_scan_fixtures(dir);
    let mut stream = std::fs::read_to_string(&packets_path).unwrap();
    stream.push_str(&server_entry_line(
        "routes.go",
        10,
        r#"mux.HandleFunc("/users", usersHandler)"#,
    ));
    stream.push('\n');
    std::fs::write(&packets_path, stream).unwrap();
    let specs_path = dir.join("server_specs.json");
    std::fs::write(&specs_path, specs).unwrap();
    let out_path = dir.join("findings.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets_path)
        .arg("--specs-file")
        .arg(&specs_path)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");
    let doc = serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    (stdout, doc)
}

/// The `--out` row of the finding whose control is `control`.
fn out_finding<'a>(doc: &'a serde_json::Value, control: &str) -> &'a serde_json::Value {
    doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["control"] == control)
        .unwrap_or_else(|| panic!("no {control} finding: {doc}"))
}

/// A finding of a control that the spec cache's `control_factors` section
/// names carries those codes in `--out`, on the ladder's detail line and in
/// `explain`. A control with no entry carries none.
#[test]
fn scan_findings_carry_the_control_factors_of_the_spec_cache() {
    let dir = tempfile::tempdir().unwrap();
    let mut specs: serde_json::Value = serde_json::from_str(SERVER_SPECS_SEED).unwrap();
    specs["control_factors"] = serde_json::json!([
        {"control": "RC-020", "factors": ["CF-0007", "CF-0021"]},
        {"control": "RC-099", "factors": ["CF-0001"]},
    ]);
    let (stdout, doc) = scan_server_entry_with_specs(dir.path(), &specs.to_string());

    let rc020 = out_finding(&doc, "RC-020");
    assert_eq!(
        rc020["factors"],
        serde_json::json!(["CF-0007", "CF-0021"]),
        "{doc}"
    );
    assert_eq!(
        out_finding(&doc, "RC-069")["factors"],
        serde_json::json!([]),
        "a control with no entry has no factors: {doc}"
    );
    assert!(
        stdout.contains("control RC-020 (factors CF-0007, CF-0021)"),
        "the detail line shows the codes: {stdout}"
    );
    assert!(
        !stdout.contains("CF-0001"),
        "only the finding's own control's codes: {stdout}"
    );

    let id = rc020["id"].as_str().unwrap();
    let out = bin()
        .args(["explain", id])
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let explained = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "explain failed: {explained}");
    assert!(
        explained.contains("factors: CF-0007, CF-0021"),
        "explain lists the codes: {explained}"
    );
}

/// Scan the pgx call site of [`write_scan_fixtures`], which has no deadline,
/// with a spec cache that names the factors of RC-019 and of RC-043, and with
/// `judgments` when given. Returns the `--out` row of that call.
fn scan_missing_deadline(judgments: Option<&str>) -> serde_json::Value {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs_path) = write_scan_fixtures(dir.path());
    let mut specs: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&specs_path).unwrap()).unwrap();
    specs["control_factors"] = serde_json::json!([
        {"control": "RC-019", "factors": ["CF-0007", "CF-0021"]},
        {"control": "RC-043", "factors": ["CF-0028"]},
    ]);
    std::fs::write(&specs_path, specs.to_string()).unwrap();
    let out_path = dir.path().join("findings.json");
    let mut cmd = bin();
    cmd.args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs_path)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"));
    if let Some(judgments) = judgments {
        let path = dir.path().join("judgments.json");
        std::fs::write(&path, judgments).unwrap();
        cmd.arg("--judgments").arg(&path);
    }
    let out = cmd.output().expect("failed to run rvl");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(scan_reached_a_verdict(&out), "{all}");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "github.com/jackc/pgx/v5.Tx.Query")
        .unwrap_or_else(|| panic!("no pgx finding: {doc}"))
        .clone()
}

/// A call with no deadline that no judgment covers still names the control
/// it fails, and so carries that control's factors. It stays advisory.
#[test]
fn an_unjudged_missing_deadline_finding_names_its_control() {
    let f = scan_missing_deadline(None);
    assert_eq!(f["control"], "RC-019", "{f}");
    assert_eq!(
        f["factors"],
        serde_json::json!(["CF-0007", "CF-0021"]),
        "{f}"
    );
    assert_eq!(f["severity"], "advisory", "{f}");
}

/// A judgment that names a control keeps it, and the factors follow it.
#[test]
fn a_judged_finding_keeps_the_judgment_control() {
    let f = scan_missing_deadline(Some(
        r#"[{"api":"github.com/jackc/pgx/v5.Tx.Query","scope":"runtime","verdict":"surface","severity":"medium","control":"RC-043"}]"#,
    ));
    assert_eq!(f["control"], "RC-043", "{f}");
    assert_eq!(f["factors"], serde_json::json!(["CF-0028"]), "{f}");
}

/// A spec cache without the `control_factors` section, as every cache before
/// it is, scans exactly as before: the same findings, each with no factors.
#[test]
fn scan_without_a_control_factors_section_scans_as_before() {
    let with_dir = tempfile::tempdir().unwrap();
    let mut specs: serde_json::Value = serde_json::from_str(SERVER_SPECS_SEED).unwrap();
    specs["control_factors"] = serde_json::json!([
        {"control": "RC-020", "factors": ["CF-0007"]},
    ]);
    let (_, with) = scan_server_entry_with_specs(with_dir.path(), &specs.to_string());

    let dir = tempfile::tempdir().unwrap();
    assert!(!SERVER_SPECS_SEED.contains("control_factors"));
    let (stdout, doc) = scan_server_entry_with_specs(dir.path(), SERVER_SPECS_SEED);
    let findings = doc["findings"].as_array().unwrap();
    assert!(!findings.is_empty(), "fixture must produce findings: {doc}");
    for f in findings {
        assert_eq!(f["factors"], serde_json::json!([]), "{doc}");
    }
    assert!(!stdout.contains("factors"), "{stdout}");
    let ids = |d: &serde_json::Value| -> Vec<String> {
        d["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["id"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(ids(&doc), ids(&with), "the section changes no finding");
}

/// a liveness probe path in a manifest of the scanned repository
/// is joined to the route that serves it. A handler that holds an I/O call
/// site is an advisory finding. A probe path that no route serves abstains.
#[test]
fn scan_joins_a_liveness_probe_path_to_a_handler_that_calls_a_dependency() {
    let dir = tempfile::tempdir().unwrap();
    let (packets_path, _) = write_scan_fixtures(dir.path());
    let mut stream = std::fs::read_to_string(&packets_path).unwrap();
    stream.push_str(&server_entry_line(
        "routes.go",
        10,
        r#"mux.HandleFunc("/healthz", healthHandler)"#,
    ));
    stream.push('\n');
    stream.push_str(
        &serde_json::json!({
            "snapshot_id": "fixture",
            "file_path": "handlers.go",
            "line_number": 22,
            "symbol": "healthHandler",
            "func": "PingContext",
            "client_type": "database/sql.DB",
            "snippet": "db.PingContext(ctx)",
            "lang": "go",
        })
        .to_string(),
    );
    stream.push('\n');
    std::fs::write(&packets_path, stream).unwrap();
    let specs = dir.path().join("server_specs.json");
    std::fs::write(&specs, SERVER_SPECS_SEED).unwrap();
    let manifest = |probe_path: &str| {
        format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  \
             template:\n    spec:\n      containers:\n        - name: app\n          \
             image: web:v1\n          livenessProbe:\n            httpGet:\n              \
             path: {probe_path}\n              port: 8080\n"
        )
    };
    std::fs::create_dir_all(dir.path().join("k8s")).unwrap();
    let scan = |probe_path: &str| {
        std::fs::write(dir.path().join("k8s/deploy.yaml"), manifest(probe_path)).unwrap();
        let out = bin()
            .arg("scan")
            .arg(dir.path())
            .arg("--retrieved")
            .arg(&packets_path)
            .arg("--specs-file")
            .arg(&specs)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl");
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(out.status.success(), "scan failed: {stdout} {stderr}");
        stdout
    };

    let joined = scan("/healthz");
    assert!(
        joined.contains("liveness probe handler calls a dependency")
            && joined.contains("healthHandler"),
        "the joined probe must surface: {joined}"
    );
    assert!(
        joined.contains("handlers.go:22"),
        "the finding sits at the I/O call site: {joined}"
    );
    assert!(
        !joined.contains("BLOCKING"),
        "the finding is advisory: {joined}"
    );

    let unresolved = scan("/not-served-here");
    assert!(
        !unresolved.contains("liveness probe handler"),
        "a probe path no route serves must abstain: {unresolved}"
    );
}

/// The healthy shape: a health route plus rate-limiting middleware satisfies
/// RC-020/RC-069 and nothing from the server lane surfaces in the ladder.
#[test]
fn scan_with_health_route_and_limiter_surfaces_no_server_findings() {
    let dir = tempfile::tempdir().unwrap();
    let (packets_path, _) = write_scan_fixtures(dir.path());
    let mut stream = std::fs::read_to_string(&packets_path).unwrap();
    stream.push_str(&server_entry_line(
        "routes.go",
        10,
        r#"mux.HandleFunc("/healthz", healthHandler)"#,
    ));
    stream.push('\n');
    // A ServeMux has no middleware verb (goindex inventories no `Use` on it),
    // so the stdlib limiter shape is a wrapped handler on a registration.
    stream.push_str(&server_entry_line(
        "routes.go",
        12,
        r#"mux.HandleFunc("/users", throttle(usersHandler))"#,
    ));
    stream.push('\n');
    std::fs::write(&packets_path, stream).unwrap();
    let specs = dir.path().join("server_specs.json");
    std::fs::write(&specs, SERVER_SPECS_SEED).unwrap();

    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets_path)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}");
    assert!(
        !stdout.contains("RC-020") && !stdout.contains("RC-069"),
        "a satisfied server-entry control must not surface: {stdout}"
    );
}

// --- incremental index surface ---

#[test]
fn index_status_reports_empty_then_populated() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["index", "status"])
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .output()
        .expect("run rvl");
    assert!(
        out.status.success(),
        "index status must work on an empty index"
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("0 file"), "want empty count: {stdout}");
}

#[test]
fn index_init_indexes_packets_from_a_stream() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, _) = write_scan_fixtures(dir.path());
    let out = bin()
        .args(["index", "init", "--retrieved"])
        .arg(&packets)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .output()
        .expect("run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "index init failed: {stdout} {stderr}");
    assert!(
        stdout.contains("indexed"),
        "want an indexed summary: {stdout}"
    );

    // status now reflects the indexed files
    let out = bin()
        .args(["index", "status"])
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .output()
        .expect("run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        !stdout.contains("0 file"),
        "index should be non-empty: {stdout}"
    );
}

// --- SIGPIPE ---

#[test]
#[cfg(unix)]
fn output_piped_to_a_truncating_reader_does_not_panic() {
    use std::io::Read;
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_scan_fixtures(dir.path());
    let mut child = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rvl");

    // Read one byte, then drop the pipe: this is what `| head -1` does.
    let mut stdout = child.stdout.take().unwrap();
    let mut one = [0u8; 1];
    let _ = stdout.read(&mut one);
    drop(stdout);

    let out = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked"),
        "closing the pipe must not panic the scanner: {stderr}"
    );
}

// --- background re-index: live mode + --detach (slice C) ---

/// Build goindex from source, or None when no Go toolchain is available (the
/// test is then skipped with a log line, matching the scan e2e convention).
fn build_goindex(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    let goindex_src = workspace.join("helpers").join("goindex");
    let goindex_bin = dir.join("goindex");
    match go_build_command()
        .args(["-o"])
        .arg(&goindex_bin)
        .arg(".")
        .current_dir(&goindex_src)
        .output()
    {
        Ok(out) if out.status.success() => Some(goindex_bin),
        Ok(out) => {
            // See above: our own build failing is never a skip.
            panic!(
                "goindex failed to build: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Err(e) => {
            rvl_testgate::skip(
                "build_goindex",
                format_args!("go toolchain not available: {e}"),
            );
            None
        }
    }
}

fn goindex_fixture() -> std::path::PathBuf {
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    workspace
        .join("helpers")
        .join("goindex")
        .join("testdata")
        .join("fixture")
}

/// Every Go identity a hand-authored stream in this file uses is one goindex
/// really emits over its fixture. Those streams test the Rust side without a
/// Go toolchain; this is what keeps them describing goindex's behaviour and
/// not their author's intent.
#[test]
fn go_hand_authored_identities_are_what_goindex_emits() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex) = build_goindex(dir.path()) else {
        return;
    };
    let out = Command::new(&goindex)
        .args(["-retrieve", "-name", "fx", "-root"])
        .arg(goindex_fixture())
        .output()
        .expect("failed to run goindex");
    assert!(
        out.status.success(),
        "goindex -retrieve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let emitted: Vec<(String, String, String)> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|p| p.get("kind").is_none())
        .map(|p| {
            let field = |k: &str| p[k].as_str().unwrap_or_default().to_string();
            (field("func"), field("client_type"), field("site_kind"))
        })
        .collect();
    for &(func, client_type, site_kind) in GO_HAND_AUTHORED_IDENTITIES {
        assert!(
            emitted
                .iter()
                .any(|(f, t, k)| f == func && t == client_type && k == site_kind),
            "goindex never emits ({func}, {client_type}, {site_kind}) over its fixture, \
             so the hand-authored stream using it tests an intent, not goindex: {emitted:?}"
        );
    }
}

/// `index reindex <repo>` with NO --retrieved runs the helpers itself: this is
/// the background warm a post-commit hook triggers, so it cannot depend on a
/// pre-produced packet stream existing.
#[test]
fn index_reindex_live_mode_runs_the_go_helper() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let fixture = goindex_fixture();

    let out = bin()
        .args(["index", "reindex"])
        .arg(&fixture)
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        out.status.success(),
        "live reindex failed: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("retrieved"),
        "live reindex must report what it retrieved: {stdout}"
    );

    // The index now holds the fixture's files: a status check proves the
    // background warm actually landed packets.
    let status = bin()
        .args(["index", "status"])
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let status_out = String::from_utf8(status.stdout).unwrap();
    assert!(
        !status_out.starts_with("0 file(s)"),
        "index must not be empty after a live reindex: {status_out}"
    );

    // A second live pass over unchanged content retrieves nothing: the
    // hash-gate reuses everything, so the background warm is idempotent-cheap.
    let again = bin()
        .args(["index", "reindex"])
        .arg(&fixture)
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let again_out = String::from_utf8(again.stdout).unwrap();
    assert!(
        again_out.contains("retrieved 0"),
        "unchanged content must be fully reused on the second pass: {again_out}"
    );
}

/// `--detach` returns the parent immediately (this is the line a post-commit
/// hook runs; the commit must not wait) while the child warms the index
/// behind it.
#[test]
fn index_reindex_detach_returns_immediately_and_child_indexes() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let fixture = goindex_fixture();

    let started = std::time::Instant::now();
    let out = bin()
        .args(["index", "reindex", "--detach"])
        .arg(&fixture)
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let parent_elapsed = started.elapsed();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "detach parent must exit 0: {stdout}");
    assert!(
        stdout.contains("detached"),
        "parent must confirm the detached spawn: {stdout}"
    );
    // The whole point: the parent returns long before a helper run completes.
    assert!(
        parent_elapsed < std::time::Duration::from_secs(5),
        "detached parent took {parent_elapsed:?}; it must not wait for the reindex"
    );

    // The child eventually lands packets in the index.
    wait_for_indexed(&dir.path().join("index"), &dir.path().join("cache"), 60);
}

/// Poll `index status` until the index reports a non-zero file count.
///
/// A *failed* status is not evidence of anything. While a reindex holds
/// redb's exclusive lock, status cannot open the index at all: it exits
/// non-zero and prints nothing on stdout. Treating that empty stdout as
/// "populated" is exactly what made the original detach test vacuous,
/// so only a SUCCESSFUL status with a non-zero count ends the
/// wait; busy is a reason to keep waiting.
fn wait_for_indexed(index_dir: &std::path::Path, cache_dir: &std::path::Path, secs: u64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    let mut last;
    loop {
        let status = bin()
            .args(["index", "status"])
            .env("RVL_INDEX_DIR", index_dir)
            .env("RVL_CACHE_DIR", cache_dir)
            .output()
            .expect("failed to run rvl");
        if status.status.success() {
            let s = String::from_utf8(status.stdout).unwrap();
            if !s.starts_with("0 file(s)") {
                return;
            }
            last = s;
        } else {
            last = String::from_utf8_lossy(&status.stderr).trim().to_string();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "index never populated within {secs}s (last status: {last}); child log:\n{}",
            reindex_log(cache_dir)
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// An index written before the redb 2 -> 4 bump is in a file format the new
/// engine refuses to open. Every user has one, so the first command after an
/// upgrade must work AND say why the index is cold, not fail with the storage
/// engine's "manual upgrade required".
#[test]
fn index_status_rebuilds_an_old_format_index_and_says_so() {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    let index_dir = dir.path().join("index");
    std::fs::create_dir_all(&index_dir).unwrap();
    // A real index written by redb 2.6.3; shared with the rvl-index tests.
    let gz = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rvl-index/tests/testdata/packets-redb2.redb.gz");
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(gz).unwrap())
        .read_to_end(&mut bytes)
        .unwrap();
    std::fs::write(index_dir.join("packets.redb"), bytes).unwrap();

    let status = || {
        bin()
            .args(["index", "status"])
            .env("RVL_INDEX_DIR", &index_dir)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl")
    };
    let out = status();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "status must succeed: {stderr}");
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("0 file(s) indexed"),
        "a rebuilt index is empty"
    );
    assert!(
        stderr.contains("older on-disk format") && stderr.contains("rebuilt"),
        "the rebuild must be reported, got: {stderr}"
    );

    // Once rebuilt, the note does not repeat.
    let again = status();
    assert!(again.status.success());
    assert!(!String::from_utf8_lossy(&again.stderr).contains("rebuilt"));
}

/// The detached child's log, or a marker when it never wrote one. A detached
/// reindex that fails MUST leave this behind: "no log" is itself the finding.
fn reindex_log(cache_dir: &std::path::Path) -> String {
    let p = cache_dir.join("reindex.log");
    std::fs::read_to_string(&p).unwrap_or_else(|e| format!("<no {}: {e}>", p.display()))
}

/// A detached reindex must not silently lose its work when another process
/// already holds the index.
///
/// redb grants one process an exclusive lock on the database. Before
/// an earlier change the detached child called `PacketIndex::open` once, hit
/// `DatabaseAlreadyOpen`, and died — invisibly, because the child's stdout
/// AND stderr were `Stdio::null()` while the parent had already printed
/// "detached ... continues in the background" and exited 0. The background
/// warm a post-commit hook fires did nothing at all, and said nothing about
/// it. This holds the lock deterministically rather than racing for it, so
/// the regression cannot hide behind whichever process happens to win.
#[test]
fn detached_reindex_waits_out_a_busy_index_and_leaves_a_log() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let fixture = goindex_fixture();
    let index_dir = dir.path().join("index");
    let cache_dir = dir.path().join("cache");

    // Hold the exclusive lock exactly as a concurrent scan or status would.
    let held = rvl_index::PacketIndex::open(&index_dir.join("packets.redb"))
        .expect("test must be able to open the index first");

    let out = bin()
        .args(["index", "reindex", "--detach"])
        .arg(&fixture)
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_INDEX_DIR", &index_dir)
        .env("RVL_CACHE_DIR", &cache_dir)
        .output()
        .expect("failed to run rvl");
    assert!(
        out.status.success(),
        "detach parent must exit 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Long enough that a child which gives up on a busy index is already gone.
    std::thread::sleep(std::time::Duration::from_secs(3));
    drop(held);

    // A child that waited is still alive, and finishes the warm once free.
    wait_for_indexed(&index_dir, &cache_dir, 30);

    // ...and it is never silent again: the run left a readable trace.
    let log = reindex_log(&cache_dir);
    assert!(
        !log.trim().is_empty(),
        "detached child must log its run, got: {log}"
    );
}

// --- G6 config lane ---

/// A repo with one Go call site, one GitHub Actions workflow, and one
/// unsupported-format config file; specs cover the call AND two config keys.
fn write_config_lane_fixtures(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let src = dir.join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    let packets = dir.join("retrieved.jsonl");
    std::fs::write(&packets, format!(
        "{{\"snapshot_id\":\"fixture\",\"file_path\":{db:?},\"line_number\":10,\"func\":\"Query\",\"client_type\":\"github.com/jackc/pgx/v5.Tx\",\"snippet\":\"tx.Query(ctx, q)\",\"lang\":\"go\"}}\n",
        db = db_go.to_str().unwrap(),
    )).unwrap();
    std::fs::create_dir_all(dir.join(".github/workflows")).unwrap();
    std::fs::write(
        dir.join(".github/workflows/ci.yml"),
        "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join(".circleci")).unwrap();
    std::fs::write(dir.join(".circleci/config.yml"), "version: 2\n").unwrap();
    let specs = dir.join("specs.json");
    std::fs::write(&specs, r#"{
        "apis":[{"type":"github.com/jackc/pgx/v5.Tx","method":"Query","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.95,"rationale":"pgx query blocks"}],
        "configs":[],
        "config_keys":[
            {"format":"github-actions","key":"job.timeout-minutes","expect":{"kind":"present"},"confidence":0.9,"control":"RC-013","severity":"medium","fix":"set jobs.<id>.timeout-minutes","rationale":"6h default"},
            {"format":"github-actions","key":"step.uses.ref","expect":{"kind":"pattern","name":"sha40"},"confidence":0.9,"control":"RC-045","rationale":"pin actions to full SHAs"}
        ]
    }"#).unwrap();
    (packets, specs)
}

#[test]
fn scan_runs_the_config_lane_and_reports_config_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_config_lane_fixtures(dir.path());
    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .arg("--retrieved")
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");

    // Two config findings surface: the missing job timeout (explicit-Present
    // spec vs the 360-minute platform default) and the tag-pinned action
    // (sha40 pattern vs "v4").
    assert!(
        stdout.contains("github-actions job.timeout-minutes"),
        "missing timeout must surface: {stdout}"
    );
    assert!(
        stdout.contains("github-actions step.uses.ref"),
        "unpinned action must surface: {stdout}"
    );
    assert!(
        stdout.contains("RC-013"),
        "the config spec's control rides into the ladder: {stdout}"
    );
    // Coverage: the lane reports its own resolution line and the
    // identity-only sighting of the unsupported CircleCI config.
    assert!(
        stdout.contains("settings resolved"),
        "config coverage line: {stdout}"
    );
    assert!(
        stdout.contains("unsupported config formats sighted: circleci (1)"),
        "sightings line: {stdout}"
    );
}

#[test]
fn config_findings_are_waivable_by_format_key_rule() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_config_lane_fixtures(dir.path());
    // Waive both config classes via .revelara.yaml, the same mechanism code
    // classes use; the rule is `<format>.<key>`.
    std::fs::write(
        dir.path().join(".revelara.yaml"),
        "scanner:\n  waivers:\n    - matcher: github-actions.job.timeout-minutes\n      reason: accepted for now\n    - matcher: github-actions.step.uses.ref\n      reason: dependabot keeps refs fresh\n",
    )
    .unwrap();
    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .arg("--retrieved")
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}");
    assert!(
        !stdout.contains("github-actions job.timeout-minutes"),
        "waived config class must not render: {stdout}"
    );
    assert!(
        stdout.contains("suppressed"),
        "waived config classes are counted in the footer: {stdout}"
    );
}

// --- G6 dep-manifests family ---

/// A repo with a floating base image and a toolchain-less go.mod; SEED
/// test-grade ConfigKeySpecs judge both (the production corpus is a factory
/// follow-up). The G7 structure lane covers lockfile PRESENCE separately;
/// these specs judge per-KEY resolved values, the config-spec altitude.
#[test]
fn scan_runs_the_dep_manifests_family_with_seed_specs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let src = root.join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    let packets = root.join("retrieved.jsonl");
    std::fs::write(&packets, format!(
        "{{\"snapshot_id\":\"fixture\",\"file_path\":{db:?},\"line_number\":10,\"func\":\"Query\",\"client_type\":\"github.com/jackc/pgx/v5.Tx\",\"snippet\":\"tx.Query(ctx, q)\",\"lang\":\"go\"}}\n",
        db = db_go.to_str().unwrap(),
    )).unwrap();
    std::fs::write(root.join("Dockerfile"), "FROM alpine:latest\nRUN true\n").unwrap();
    std::fs::write(root.join("go.mod"), "module example.com/svc\n\ngo 1.22\n").unwrap();
    let specs = root.join("specs.json");
    std::fs::write(&specs, r#"{
        "apis":[{"type":"github.com/jackc/pgx/v5.Tx","method":"Query","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.95,"rationale":"pgx query blocks"}],
        "configs":[],
        "config_keys":[
            {"format":"dep-manifests","key":"dockerfile.base_image_pin","expect":{"kind":"one_of","values":["digest","tag"]},"confidence":0.9,"control":"RC-045","severity":"medium","fix":"pin the base image to an immutable tag or digest","rationale":"a floating base image changes under you"},
            {"format":"dep-manifests","key":"go_mod.toolchain","expect":{"kind":"present"},"confidence":0.9,"control":"RC-070","severity":"low","fix":"pin a toolchain directive in go.mod","rationale":"unpinned toolchain floats with the host"}
        ]
    }"#).unwrap();
    let out = bin()
        .arg("scan")
        .arg(root)
        .arg("--retrieved")
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");

    // The floating base image violates the pin-shape spec (the seed-spec
    // acceptance case) and the spec's control rides the ladder.
    assert!(
        stdout.contains("dep-manifests dockerfile.base_image_pin"),
        "floating base image must surface: {stdout}"
    );
    assert!(
        stdout.contains("RC-045"),
        "the pinning spec's control rides into the ladder: {stdout}"
    );
    // The absent toolchain resolves through the documented `local` default,
    // which an explicit-Present spec judges as a violation.
    assert!(
        stdout.contains("dep-manifests go_mod.toolchain"),
        "toolchain-less go.mod must surface: {stdout}"
    );
}

/// The Dockerfile final-stage user is a judgeable fact: a spec that wants
/// `non-root` turns a root final stage into a finding, and stays silent on a
/// Dockerfile whose final stage drops privileges.
#[test]
fn scan_judges_the_dockerfile_final_stage_user() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("api")).unwrap();
    std::fs::create_dir_all(root.join("worker")).unwrap();
    std::fs::write(
        root.join("api/Dockerfile"),
        "FROM golang:1.22 AS build\nUSER builder\nFROM alpine:3.20\nUSER root\n",
    )
    .unwrap();
    std::fs::write(
        root.join("worker/Dockerfile"),
        "FROM golang:1.22 AS build\nFROM alpine:3.20\nUSER 65532:65532\n",
    )
    .unwrap();
    let specs = root.join("specs.json");
    std::fs::write(&specs, r#"{
        "apis":[],
        "configs":[],
        "config_keys":[
            {"format":"dep-manifests","key":"dockerfile.final_stage_user","expect":{"kind":"one_of","values":["non-root"]},"confidence":0.9,"control":"RC-044","severity":"medium","fix":"add a USER instruction with an unprivileged user to the final stage","rationale":"a process that runs as root in the container widens a container escape"}
        ]
    }"#).unwrap();
    let doc = root.join("out.json");
    let out = bin()
        .arg("scan")
        .arg(root)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&doc)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stdout.contains("dep-manifests dockerfile.final_stage_user"),
        "a root final stage must surface: {stdout} {stderr}"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&doc).unwrap()).unwrap();
    let row = doc["coverage"]["config"]["by_key"]
        .as_array()
        .expect("coverage.config.by_key")
        .iter()
        .find(|r| r["key"] == "dockerfile.final_stage_user")
        .unwrap_or_else(|| panic!("no by_key row for the user fact: {doc}"));
    assert_eq!(row["violates"], 1, "api/Dockerfile runs as root: {row}");
    assert_eq!(row["satisfies"], 1, "worker/Dockerfile does not: {row}");
}

/// The effective user of a Kubernetes container is a judgeable fact: a spec
/// that wants `non-root` turns a container that sets a securityContext and
/// still runs as UID 0 into a finding.
#[test]
fn scan_judges_the_kubernetes_run_as_user_class() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("k8s")).unwrap();
    std::fs::write(
        root.join("k8s/api.yaml"),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n      containers:\n        - name: app\n          image: api:v1\n        - name: agent\n          image: agent:v1\n          securityContext:\n            runAsUser: 0\n",
    )
    .unwrap();
    let specs = root.join("specs.json");
    std::fs::write(&specs, r#"{
        "apis":[],
        "configs":[],
        "config_keys":[
            {"format":"kubernetes","key":"container.run-as-user-class","expect":{"kind":"one_of","values":["non-root"]},"confidence":0.9,"control":"RC-044","severity":"medium","fix":"set runAsNonRoot: true, or a runAsUser that is not 0","rationale":"a process that runs as root in the container widens a container escape"}
        ]
    }"#).unwrap();
    let doc = root.join("out.json");
    let out = bin()
        .arg("scan")
        .arg(root)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&doc)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stdout.contains("kubernetes container.run-as-user-class"),
        "a container that runs as UID 0 must surface: {stdout} {stderr}"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&doc).unwrap()).unwrap();
    let row = doc["coverage"]["config"]["by_key"]
        .as_array()
        .expect("coverage.config.by_key")
        .iter()
        .find(|r| r["key"] == "container.run-as-user-class")
        .unwrap_or_else(|| panic!("no by_key row for the user class: {doc}"));
    assert_eq!(
        row["violates"], 1,
        "the agent container runs as root: {row}"
    );
    assert_eq!(row["satisfies"], 1, "the app container does not: {row}");
}

// --- G6 Prometheus/sloth family ---

/// A repo with a literal Prometheus rules file (one alert missing `for:` and
/// severity, one carrying both), a sloth SLO file, and an alertmanager
/// config. Seed TEST-GRADE ConfigKeySpecs cover the family's two example
/// controls: for-duration presence and severity-label presence (the
/// production corpus is a follow-up factory change).
fn write_prometheus_family_fixtures(
    dir: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf) {
    std::fs::create_dir_all(dir.join("deploy/alerts")).unwrap();
    std::fs::write(
        dir.join("deploy/alerts/api.yml"),
        "groups:\n- name: api\n  rules:\n  - alert: HighErrorRate\n    expr: rate(errors[5m]) > 0.1\n  - alert: SlowRequests\n    expr: latency > 1\n    for: 5m\n    labels:\n      severity: page\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("deploy/alerts/slo.yml"),
        "version: prometheus/v1\nservice: api\nslos:\n- name: availability\n  objective: 99.9\n  alerting:\n    page_alert:\n      labels:\n        severity: page\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("alertmanager.yml"),
        "route:\n  receiver: default\nreceivers:\n- name: default\n",
    )
    .unwrap();
    // One minimal code packet: a scan refuses an empty retrieved stream.
    let src = dir.join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    let packets = dir.join("retrieved.jsonl");
    std::fs::write(&packets, format!(
        "{{\"snapshot_id\":\"fixture\",\"file_path\":{db:?},\"line_number\":3,\"func\":\"Query\",\"client_type\":\"github.com/jackc/pgx/v5.Tx\",\"snippet\":\"tx.Query(ctx, q)\",\"lang\":\"go\"}}\n",
        db = db_go.to_str().unwrap(),
    )).unwrap();
    let specs = dir.join("specs.json");
    std::fs::write(&specs, r#"{
        "apis":[{"type":"github.com/jackc/pgx/v5.Tx","method":"Query","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.95,"rationale":"pgx query blocks"}],
        "configs":[],
        "config_keys":[
            {"format":"prometheus-rules","key":"rule.for","expect":{"kind":"present"},"confidence":0.9,"control":"RC-001","severity":"medium","fix":"set a for: duration so the alert requires a sustained breach","rationale":"test-grade seed: an absent for fires on first evaluation (0s default)"},
            {"format":"prometheus-rules","key":"rule.labels.severity","expect":{"kind":"pattern","name":"nonempty"},"confidence":0.9,"control":"RC-001","severity":"medium","fix":"label the alert with a routing severity","rationale":"test-grade seed: unlabeled alerts cannot route"}
        ]
    }"#).unwrap();
    (packets, specs)
}

#[test]
fn scan_runs_the_prometheus_family_and_surfaces_missing_for_and_severity() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_prometheus_family_fixtures(dir.path());
    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .arg("--retrieved")
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");

    // HighErrorRate violates both seed specs (no for:, no severity); the
    // SlowRequests alert satisfies both, so each class has one site.
    assert!(
        stdout.contains("prometheus-rules rule.for"),
        "missing for: must surface: {stdout}"
    );
    assert!(
        stdout.contains("prometheus-rules rule.labels.severity"),
        "missing severity label must surface: {stdout}"
    );
    assert!(
        stdout.contains("RC-001"),
        "the seed spec's control rides into the ladder: {stdout}"
    );
    // The sloth file and the alertmanager config contribute packets
    // (unspecced: abstentions). Alertmanager is an inventoried family,
    // so it is no longer sighted as an unsupported format.
    assert!(
        !stdout.contains("unsupported config formats sighted"),
        "alertmanager is a supported format: {stdout}"
    );
}

// --- G6 Terraform family ---

/// A repo whose Terraform has one violation of each seed spec (an unpinned
/// provider, no state backend) and one satisfied key (an exactly-pinned
/// registry module), plus a Go call site so the scan mirrors the GHA fixture.
fn write_terraform_lane_fixtures(
    dir: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let src = dir.join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    let packets = dir.join("retrieved.jsonl");
    std::fs::write(&packets, format!(
        "{{\"snapshot_id\":\"fixture\",\"file_path\":{db:?},\"line_number\":10,\"func\":\"Query\",\"client_type\":\"github.com/jackc/pgx/v5.Tx\",\"snippet\":\"tx.Query(ctx, q)\",\"lang\":\"go\"}}\n",
        db = db_go.to_str().unwrap(),
    )).unwrap();
    std::fs::write(
        dir.join("main.tf"),
        r#"terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.1.0"
}
"#,
    )
    .unwrap();
    // SEED, test-grade config specs (the production corpus is a follow-up
    // factory run): unpinned provider violates, missing remote state
    // violates, an exact or ref pin satisfies.
    let specs = dir.join("specs.json");
    std::fs::write(&specs, r#"{
        "apis":[{"type":"github.com/jackc/pgx/v5.Tx","method":"Query","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.95,"rationale":"pgx query blocks"}],
        "configs":[],
        "config_keys":[
            {"format":"terraform","key":"provider.version-constraint","expect":{"kind":"present"},"confidence":0.9,"control":"RC-045","severity":"medium","fix":"pin provider versions in required_providers","rationale":"an unconstrained provider floats to the newest release"},
            {"format":"terraform","key":"terraform.backend","expect":{"kind":"present"},"confidence":0.9,"control":"RC-030","severity":"medium","fix":"configure a remote state backend in the terraform block","rationale":"local state cannot be shared, locked, or recovered"},
            {"format":"terraform","key":"module.pin-class","expect":{"kind":"one_of","values":["exact","ref-pinned"]},"confidence":0.9,"control":"RC-045","rationale":"registry/git modules pin to an exact version or ref"}
        ]
    }"#).unwrap();
    (packets, specs)
}

#[test]
fn scan_runs_the_terraform_family_with_seed_specs() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_terraform_lane_fixtures(dir.path());
    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .arg("--retrieved")
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");

    // The two seeded violations surface as config classes...
    assert!(
        stdout.contains("terraform provider.version-constraint"),
        "unpinned provider must surface: {stdout}"
    );
    assert!(
        stdout.contains("terraform terraform.backend"),
        "missing remote state must surface: {stdout}"
    );
    assert!(
        stdout.contains("RC-030"),
        "the config spec's control rides into the ladder: {stdout}"
    );
    // ...and the exactly-pinned registry module satisfies its spec, so
    // pin-class never renders as a finding.
    assert!(
        !stdout.contains("terraform module.pin-class"),
        "a satisfied config key is not a finding: {stdout}"
    );
    // Terraform is a supported format now: never sighted as unsupported.
    assert!(
        !stdout.contains("unsupported config formats sighted: terraform"),
        "supported formats must not be sighted: {stdout}"
    );
}

/// A repo with NO supported language: a planted (fake) token so the content
/// lane has a finding, and Terraform with an unpinned provider and no state
/// backend. This is the content-only early return in `run_scan`.
fn write_content_only_terraform_repo(dir: &std::path::Path) -> std::path::PathBuf {
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    // Fake token, assembled so no token-shaped literal sits in this source.
    let token = ["ghp", "_", "AbCd1234EfGh5678IjKl9012MnOp3456QrSt"].concat();
    std::fs::write(repo.join("prod.env"), format!("GH_TOKEN=\"{token}\"\n")).unwrap();
    std::fs::write(
        repo.join("main.tf"),
        "terraform {\n  required_providers {\n    aws = { source = \"hashicorp/aws\" }\n  }\n}\n",
    )
    .unwrap();
    repo
}

/// the content-only path used to return before any spec cache
/// was resolved, so the config lane never ran on the repos it was built for
/// (pure terraform/.env trees). Both lanes must report in one scan.
#[test]
fn content_only_repo_runs_the_config_lane() {
    let dir = tempfile::tempdir().unwrap();
    let repo = write_content_only_terraform_repo(dir.path());
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{
        "apis":[],
        "configs":[],
        "config_keys":[
            {"format":"terraform","key":"provider.version-constraint","expect":{"kind":"present"},"confidence":0.9,"control":"RC-045","severity":"medium","fix":"pin provider versions in required_providers","rationale":"an unconstrained provider floats to the newest release"},
            {"format":"terraform","key":"terraform.backend","expect":{"kind":"present"},"confidence":0.9,"control":"RC-030","severity":"medium","fix":"configure a remote state backend in the terraform block","rationale":"local state cannot be shared, locked, or recovered"}
        ]
    }"#).unwrap();
    let out = bin()
        .arg("scan")
        .arg(&repo)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    // The content lane still reports and still blocks...
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "the planted token must still block: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("secret.github_token"),
        "content lane must still report: {stdout}"
    );
    // ...and the config lane now runs beside it.
    assert!(
        stdout.contains("terraform provider.version-constraint"),
        "unpinned provider must surface on the content-only path: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("terraform terraform.backend"),
        "missing remote state must surface on the content-only path: {stdout}"
    );
    assert!(
        stdout.contains("RC-030"),
        "the config spec's control rides into the ladder: {stdout}"
    );
    assert!(
        stdout.contains("settings resolved"),
        "config coverage line: {stdout}"
    );
}

/// With no spec cache at all the config lane cannot run, but that must not
/// cost the content lane its verdict (a fresh install must still catch a
/// committed token), and the skipped lane must be named, not left silent.
#[test]
fn content_only_repo_without_a_spec_cache_still_blocks_and_names_the_skipped_lane() {
    let dir = tempfile::tempdir().unwrap();
    let repo = write_content_only_terraform_repo(dir.path());
    let out = bin()
        .arg("scan")
        .arg(&repo)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "a missing spec cache must not cost the content lane its verdict: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("secret.github_token"),
        "content lane must still report: {stdout}"
    );
    assert!(
        stderr.contains("config lane did not run"),
        "the skipped lane must be named on stderr: {stderr}"
    );
}

// --- declared bounds: out-of-code bound evidence via .revelara.yaml ---

/// A `scanner.bounds` declaration in `.revelara.yaml` is the out-of-code
/// bound channel: prod-level settings (statement_timeout, infra deadlines)
/// that NO retrieval depth can see. Declared whole-call this-client bounds
/// flip the exact client_type's findings from violates to satisfies, with
/// the policy provenance in the reason.
#[test]
fn declared_bound_converts_finding_to_satisfies_with_provenance() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { pool.Query(ctx, q) }\n").unwrap();
    let packets = dir.path().join("retrieved.jsonl");
    std::fs::write(&packets, format!(
        "{{\"snapshot_id\":\"fixture\",\"file_path\":{db:?},\"line_number\":10,\"func\":\"Query\",\"client_type\":\"db.RLSPool\",\"snippet\":\"pool.Query(ctx, q)\",\"lang\":\"go\"}}\n",
        db = db_go.to_str().unwrap(),
    )).unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[{"type":"db.RLSPool","method":"Query","site_count":1,"blocking":"yes","bounded_by":["client_config"],"confidence":0.95,"rationale":"pool query blocks"}],"configs":[]}"#).unwrap();

    let scan = |declared: bool| -> serde_json::Value {
        if declared {
            std::fs::write(
                dir.path().join(".revelara.yaml"),
                "scanner:\n  bounds:\n    - client_type: db.RLSPool\n      bounds: whole_call\n      reason: prod statement_timeout=15s bounds every pool query\n",
            )
            .unwrap();
        } else {
            let _ = std::fs::remove_file(dir.path().join(".revelara.yaml"));
        }
        let out_path = dir.path().join("findings.json");
        let out = bin()
            .arg("scan")
            .arg(dir.path())
            .arg("--retrieved")
            .arg(&packets)
            .arg("--specs-file")
            .arg(&specs)
            .arg("--out")
            .arg(&out_path)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl");
        assert!(
            out.status.success() || out.status.code() == Some(1),
            "scan errored: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap()
    };

    // Without the declaration: no bound evidence anywhere -> a finding.
    let without = scan(false);
    let verdict = without["sites"][0]["verdict"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert_eq!(
        verdict, "violates",
        "without a declaration the call has no bound: {without}"
    );

    // With the declaration: satisfied, and the reason carries the policy
    // provenance so the finding is auditable back to .revelara.yaml.
    let with = scan(true);
    let verdict = with["sites"][0]["verdict"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let reason = with["sites"][0]["reason"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert_eq!(
        verdict, "satisfies",
        "declared whole-call bound must satisfy: {with}"
    );
    assert!(
        reason.contains("declared") && reason.contains("statement_timeout"),
        "reason must carry the policy provenance: {reason}"
    );
}

/// Declarations are narrow by design: expired entries and non-whole_call
/// bounds are inert, and OTHER client types are never broadened.
#[test]
fn declared_bound_is_exact_type_and_expiry_scoped() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { c.Do(req) }\n").unwrap();
    let packets = dir.path().join("retrieved.jsonl");
    std::fs::write(&packets, format!(
        "{{\"snapshot_id\":\"fixture\",\"file_path\":{db:?},\"line_number\":10,\"func\":\"Do\",\"client_type\":\"http.Client\",\"snippet\":\"c.Do(req)\",\"lang\":\"go\"}}\n",
        db = db_go.to_str().unwrap(),
    )).unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[{"type":"http.Client","method":"Do","site_count":1,"blocking":"yes","bounded_by":["client_config"],"confidence":0.95,"rationale":"blocks"}],"configs":[]}"#).unwrap();
    // A declaration for a DIFFERENT type, plus an expired one for this type.
    std::fs::write(
        dir.path().join(".revelara.yaml"),
        "scanner:\n  bounds:\n    - client_type: db.RLSPool\n      bounds: whole_call\n      reason: other client\n    - client_type: http.Client\n      bounds: whole_call\n      reason: long gone\n      expires: \"2020-01-01\"\n",
    )
    .unwrap();

    let out_path = dir.path().join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .arg("--retrieved")
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(
        v["sites"][0]["verdict"].as_str().unwrap_or_default(),
        "violates",
        "an expired declaration and another type's declaration must both be inert: {v}"
    );
}

// --- G3 background-job lane ---

/// The SEED spec fixture for the background-job lane (RC-060 + job-altitude
/// timeout re-application).
fn background_jobs_specs() -> std::path::PathBuf {
    manifest_dir()
        .join("tests")
        .join("fixtures")
        .join("background_jobs_specs.json")
}

fn helper_fixture(helper: &str) -> std::path::PathBuf {
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    workspace
        .join("helpers")
        .join(helper)
        .join("testdata")
        .join("fixture")
}

/// Run `rvl scan <fixture>` with the seed background-job specs and return
/// the findings rows from `--out`. `envs` carries the helper override.
fn scan_fixture_findings(
    dir: &std::path::Path,
    fixture: &std::path::Path,
    envs: &[(&str, &std::ffi::OsStr)],
) -> Vec<serde_json::Value> {
    let out_path = dir.join("findings.json");
    let mut cmd = bin();
    cmd.arg("scan")
        .arg(fixture)
        .arg("--specs-file")
        .arg(background_jobs_specs())
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.join("cache"));
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("failed to run rvl");
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    rows["sites"]
        .as_array()
        .expect("sites must be an array")
        .clone()
}

/// (verdict, reason) of every finding whose site_id contains `path_frag`.
fn verdicts_for(rows: &[serde_json::Value], path_frag: &str) -> Vec<(String, String)> {
    rows.iter()
        .filter(|r| r["site_id"].as_str().is_some_and(|s| s.contains(path_frag)))
        .map(|r| {
            (
                r["verdict"].as_str().unwrap_or_default().to_string(),
                r["reason"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// Go e2e: goindex retrieves the cron/ticker fixture, and the job-altitude
/// timeout judgment (existing machinery, new sites) tells the bare cron
/// registration from the one whose closure derives a deadline.
#[test]
fn scan_decides_go_background_job_sites_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let rows = scan_fixture_findings(
        dir.path(),
        &helper_fixture("goindex"),
        &[("RVL_GOINDEX", goindex_bin.as_os_str())],
    );
    let jobs = verdicts_for(&rows, "jobs.go");
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "violates" && r.contains("no bound anywhere")),
        "the bare cron registration must violate: {jobs:?}"
    );
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "satisfies" && r.contains("deadline derived in scope")),
        "the deadline-deriving registration must satisfy: {jobs:?}"
    );
    // The ticker loop's seed spec is `depends`: routed to per-site judgment.
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "abstain" && r.contains("depends")),
        "the ticker worker loop must abstain on the depends spec: {jobs:?}"
    );
}

// --- G4 emission lane ---

/// A `--retrieved` stream carrying emission-point aggregates surfaces the
/// emission-lane findings (RC-027 swallow gap, RC-046 tracing gap) as
/// ADVISORY ladder items, while the aggregates themselves stay OUT of the G1
/// pipeline: coverage counts only the real call site, and `--out` rows carry
/// only G1 verdicts.
#[test]
fn scan_surfaces_emission_findings_and_keeps_them_out_of_g1_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    let db = db_go.to_str().unwrap();

    let packets = dir.path().join("retrieved.jsonl");
    let cat = |c: &str, n: u32| {
        format!(
            r#"[{{"index":0,"name":"emission_category","value":"{c}","how":"aggregate"}},{{"index":0,"name":"emission_count","value":"{n}","how":"aggregate"}}]"#
        )
    };
    std::fs::write(
        &packets,
        format!(
            "{}\n{}\n{}\n",
            format_args!(
                r#"{{"snapshot_id":"fx","file_path":{db:?},"line_number":10,"func":"Query","client_type":"github.com/jackc/pgx/v5.Tx","snippet":"tx.Query(ctx, q)","lang":"go"}}"#
            ),
            format_args!(
                r#"{{"snapshot_id":"fx","file_path":{db:?},"line_number":20,"symbol":"q","func":{f:?},"client_type":{t:?},"site_kind":{k:?},"const_args":{},"lang":"go"}}"#,
                cat("error_capture", 2),
                f = GO_RECOVER_BLOCK.0,
                t = GO_RECOVER_BLOCK.1,
                k = GO_RECOVER_BLOCK.2,
            ),
            format_args!(
                r#"{{"snapshot_id":"fx","file_path":{db:?},"line_number":12,"symbol":"q","func":{f:?},"client_type":{t:?},"site_kind":{k:?},"const_args":{},"lang":"go"}}"#,
                cat("log", 7),
                f = GO_SLOG_LOGGER.0,
                t = GO_SLOG_LOGGER.1,
                k = GO_SLOG_LOGGER.2,
            ),
        ),
    )
    .unwrap();

    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, concat!(
        r#"{"apis":[{"type":"github.com/jackc/pgx/v5.Tx","method":"Query","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.95,"rationale":"pgx query blocks"}],"#,
        r#""configs":[],"#,
        r#""emissions":["#,
        r#"{"type":"recover_block","category":"error_capture","control":"RC-027","role":"violates","confidence":0.9,"rationale":"a recover with no emission swallows the panic"},"#,
        r#"{"type":"log/slog.Logger","category":"log","control":"RC-061","role":"satisfies","confidence":0.9,"rationale":"structured log emission"},"#,
        r#"{"type":"go.opentelemetry.io/otel/trace.Tracer","category":"trace","control":"RC-046","role":"satisfies","confidence":0.9,"rationale":"otel span"}"#,
        r#"]}"#,
    )).unwrap();

    let out_path = dir.path().join("findings.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");

    // The emission lane surfaces both gaps, control-mapped and advisory.
    assert!(
        stdout.contains("emission.RC-027") && stdout.contains("swallow"),
        "RC-027 swallow gap missing from the ladder: {stdout}"
    );
    assert!(
        stdout.contains("emission.RC-046"),
        "RC-046 tracing gap missing from the ladder: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "emission findings are advisory, never blocking: {stdout}"
    );
    // The aggregates stay out of the G1 surface count (1 call site, not 3).
    assert!(
        stdout.contains("sites 1 "),
        "emission aggregates leaked into the G1 site list: {stdout}"
    );
    // --out rows are the G1 eval contract: one row, the call site.
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = rows["sites"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "only G1 findings belong in --out: {rows:?}");
}

// --- misuse lane (error handling and async misuse) ---

/// A `--retrieved` stream carrying misuse-shape packets surfaces one advisory
/// `misuse.<class>` item per class, under the control its spec names. An
/// identity the spec allows is not a finding, a class with no spec is not
/// judged, and the packets stay out of the G1 site count and `--out` rows.
#[test]
fn scan_surfaces_misuse_shapes_and_keeps_them_out_of_g1_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    let db = db_go.to_str().unwrap();

    let misuse_packet = |line: u32, class: &str, identity: &str, count: u32| {
        format!(
            r#"{{"snapshot_id":"fx","file_path":{db:?},"line_number":{line},"symbol":"f{line}","func":"x","client_type":{identity:?},"site_kind":"misuse_shape","const_args":[{{"index":0,"name":"misuse_class","value":{class:?},"how":"aggregate"}},{{"index":0,"name":"misuse_count","value":"{count}","how":"aggregate"}}],"lang":"go"}}"#
        )
    };
    let packets = dir.path().join("retrieved.jsonl");
    std::fs::write(
        &packets,
        [
            format!(
                r#"{{"snapshot_id":"fx","file_path":{db:?},"line_number":10,"func":"Query","client_type":"github.com/jackc/pgx/v5.Tx","snippet":"tx.Query(ctx, q)","lang":"go"}}"#
            ),
            misuse_packet(20, "discarded_error", "os.Remove", 2),
            misuse_packet(30, "discarded_error", "encoding/json.Unmarshal", 1),
            // An identity the spec allows: not a finding, not counted.
            misuse_packet(40, "discarded_error", "os.File.Close", 7),
            // A class no spec names: not judged.
            misuse_packet(50, "missing_await", "coroutine", 1),
        ]
        .join("\n"),
    )
    .unwrap();

    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, concat!(
        r#"{"apis":[{"type":"github.com/jackc/pgx/v5.Tx","method":"Query","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.95,"rationale":"pgx query blocks"}],"#,
        r#""configs":[],"#,
        r#""misuse_shapes":["#,
        r#"{"class":"discarded_error","type":"*","control":"RC-029","role":"violates","confidence":0.9,"rationale":"a discarded error hides a failure"},"#,
        r#"{"class":"discarded_error","type":"os.File.Close","role":"allowed","confidence":0.9,"rationale":"Close on a file opened for reading"}"#,
        r#"]}"#,
    )).unwrap();

    let out_path = dir.path().join("findings.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");

    assert!(
        stdout.contains("misuse.discarded_error") && stdout.contains("3 error value(s)"),
        "the two judged identities collapse into one finding of 3, the allowed one is left out: {stdout}"
    );
    assert!(
        stdout.contains("RC-029"),
        "the finding carries the control its spec names: {stdout}"
    );
    assert!(
        !stdout.contains("misuse.missing_await"),
        "a class with no spec is not judged: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "misuse findings are advisory: {stdout}"
    );
    assert!(
        stdout.contains("sites 1 "),
        "misuse packets leaked into the G1 site list: {stdout}"
    );
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = rows["sites"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "only G1 findings belong in --out: {rows:?}");
}

// --- construction rules (crypto, TLS and database constructions) ---

/// A spec cache with the construction rules the spec producer is asked to
/// publish, plus the deadline facts of the Go construction classes: each one
/// is in-memory work (`sql.Open` dials nothing), so the deadline lane does
/// not ask about it.
fn construction_specs(dir: &std::path::Path) -> std::path::PathBuf {
    let rules = manifest_dir().join("../rvl-config/testdata/construction_rules.json");
    let mut specs: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(rules).unwrap()).unwrap();
    let no = |t: &str, m: &str| {
        serde_json::json!({"type": t, "method": m, "blocking": "no", "confidence": 0.95,
                           "rationale": "builds a value in memory"})
    };
    specs["apis"] = serde_json::json!([
        no("crypto/tls.Config", "InsecureSkipVerify"),
        no("crypto/tls.Config", "MinVersion"),
        no("crypto/des", "NewCipher"),
        no("crypto/md5", "Sum"),
        no("database/sql", "Open"),
    ]);
    let path = dir.join("specs.json");
    std::fs::write(&path, specs.to_string()).unwrap();
    path
}

/// Go, live end to end: goindex reports the construction fixture's TLS,
/// cipher, hash and database constructions as call sites, and the
/// construction rules judge them. Each violated rule is one blocking
/// `construction.<key>` row under its control; the hash, the TLS field set
/// from a variable and the config that re-verifies the peer are not
/// findings; the skips behind an option field are one advisory row of their
/// own; no output carries the password.
#[test]
fn live_go_scan_judges_construction_rules() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let out_path = dir.path().join("out.json");
    let out = bin()
        .arg("scan")
        .arg(goindex_fixture().with_file_name("constructionfixture"))
        .arg("--specs-file")
        .arg(construction_specs(dir.path()))
        .arg("--out")
        .arg(&out_path)
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    let doc = std::fs::read_to_string(&out_path).unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "a high rule blocks: {stdout}\n{stderr}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&doc).unwrap();
    let mut classes: Vec<(String, String, String, u64)> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["class"].as_str().unwrap().starts_with("construction."))
        .map(|f| {
            (
                f["class"].as_str().unwrap().to_string(),
                f["control"].as_str().unwrap().to_string(),
                f["base_severity"].as_str().unwrap().to_string(),
                f["site_count"].as_u64().unwrap(),
            )
        })
        .collect();
    classes.sort();
    let skip = "construction.crypto/tls.Config.InsecureSkipVerify(InsecureSkipVerify)";
    // Unconditional: the package variable, the loopback dial, the closure
    // built under an if, the skip under a local and the one under an option
    // that turns TLS on. Behind an option: OptedOut, NotVerified, Skipped,
    // Verified's else branch, the parameter DialInsecure is called with and
    // the option outside NestedOptOut's type assertion. Pinned re-verifies.
    let want = [
        ("construction.crypto/des.NewCipher", "RC-059", "high", 1),
        (skip, "RC-059", "high", 5),
        (skip, "RC-059", "medium", 6),
        (
            "construction.crypto/tls.Config.MinVersion(MinVersion)",
            "RC-059",
            "medium",
            1,
        ),
        ("construction.database/sql.Open(arg1)", "RC-056", "high", 1),
    ]
    .map(|(c, r, s, n)| (c.to_string(), r.to_string(), s.to_string(), n));
    assert_eq!(classes, want, "{stdout}");
    for text in [&stdout, &stderr, &doc] {
        assert!(
            !text.contains("hunter2"),
            "a password reached the output: {text}"
        );
    }
}

/// Python, live end to end: pyindex reports the condition that guards each
/// TLS setting of the construction fixture, and a setting behind an option,
/// an attribute or the function's own parameter, is an advisory row of its
/// own. The unguarded settings, the one under a local read from a call and
/// the one in a closure still block.
#[test]
fn live_python_scan_judges_a_tls_opt_out_advisory() {
    let dir = tempfile::tempdir().unwrap();
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(
            "live_python_scan_judges_a_tls_opt_out_advisory",
            "no python3",
        );
        return;
    }
    let pyindex = helpers_dir().join("pyindex");
    let out_path = dir.path().join("out.json");
    let out = bin()
        .arg("scan")
        .arg(pyindex.join("testdata").join("fixture_constructions"))
        .arg("--specs-file")
        .arg(construction_specs(dir.path()))
        .arg("--out")
        .arg(&out_path)
        .env("RVL_PYINDEX", pyindex.join("pyindex.py"))
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(3), "{stdout}\n{stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let none = "construction.ssl.CERT_NONE";
    let hostname = "construction.ssl.SSLContext.check_hostname(check_hostname)";
    let mut got: Vec<(String, String, u64)> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| [none, hostname].contains(&f["class"].as_str().unwrap()))
        .map(|f| {
            (
                f["class"].as_str().unwrap().to_string(),
                f["base_severity"].as_str().unwrap().to_string(),
                f["site_count"].as_u64().unwrap(),
            )
        })
        .collect();
    got.sort();
    let want = [
        // app.py's unguarded context, the local read from a call, the closure.
        (none, "high", 3),
        // The attribute option, the keyword parameter, the parameter in a
        // conjunction.
        (none, "medium", 3),
        (hostname, "high", 1),
        // The attribute option, the parameter in a conjunction, the else
        // branch of an option, the option outside an if on a parameter.
        (hostname, "medium", 4),
    ]
    .map(|(c, s, n)| (c.to_string(), s.to_string(), n));
    assert_eq!(got, want, "{stdout}");
}

/// Go, live end to end, on a real repository's pre-commit gate: the
/// TLS-verification rule published with `gate: introduced` blocks the
/// unconditional skip the commit adds and nothing else. The skip already at
/// the base, the skip behind an option and the config that re-verifies the
/// peer do not block; a waiver clears the block; a full scan of the same
/// tree is advisory.
#[test]
fn live_go_pre_commit_blocks_only_the_tls_skip_a_change_introduces() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let skip = "crypto/tls.Config.InsecureSkipVerify(InsecureSkipVerify)";
    let specs = construction_specs(dir.path());
    let mut doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&specs).unwrap()).unwrap();
    for k in doc["config_keys"].as_array_mut().unwrap() {
        if k["key"] == skip {
            k["gate"] = "introduced".into();
        }
    }
    std::fs::write(&specs, doc.to_string()).unwrap();

    let root = dir.path().join("repo");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("go.mod"), "module gatefixture\n\ngo 1.21\n").unwrap();
    let base = "package gatefixture\n\nimport (\n\t\"crypto/tls\"\n\t\"crypto/x509\"\n)\n\n\
                // Dials its own loopback listener, since before this change.\n\
                func Loopback() *tls.Config {\n\treturn &tls.Config{InsecureSkipVerify: true}\n}\n";
    std::fs::write(root.join("tls.go"), base).unwrap();
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "user.email", "t@example.com"],
        &["config", "user.name", "Test"],
        &["add", "-A"],
        &["commit", "-qm", "seed"],
    ] {
        stage(&root, args);
    }
    let scan = |extra: &[&str]| {
        let out_path = dir.path().join("out.json");
        let out = bin()
            .arg("scan")
            .arg(&root)
            .arg("--incremental")
            .args(extra)
            .arg("--specs-file")
            .arg(&specs)
            .arg("--out")
            .arg(&out_path)
            .env("RVL_GOINDEX", &goindex_bin)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("RVL_INDEX_DIR", dir.path().join("index"))
            .env("HOME", dir.path().join("home"))
            .output()
            .expect("failed to run rvl");
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap_or_else(|e| panic!("{e}: {stdout}\n{stderr}"));
        let mut rows: Vec<(String, String, String, String)> = doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["class"] == format!("construction.{skip}"))
            .map(|f| {
                let s = |k: &str| f[k].as_str().unwrap().to_string();
                (
                    s("site"),
                    s("severity"),
                    s("base_severity"),
                    s("description"),
                )
            })
            .collect();
        rows.sort();
        (out.status.code(), rows, format!("{stdout}\n{stderr}"))
    };
    let hook = [
        "--changed-only",
        "--hook",
        "pre-commit",
        "--scan-budget",
        "0",
    ];

    // The same line at the base: the commit touches the file elsewhere.
    std::fs::write(root.join("tls.go"), format!("{base}\n// Reviewed.\n")).unwrap();
    stage(&root, &["add", "-A"]);
    let (code, rows, out) = scan(&hook);
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(rows.len(), 1, "{rows:?}\n{out}");
    assert_eq!(
        (rows[0].1.as_str(), rows[0].2.as_str()),
        ("advisory", "high")
    );

    // The commit adds an unconditional skip, an opt-out and a re-verified one.
    let change = "\ntype options struct{ Insecure bool }\n\n\
                  func Dial() *tls.Config {\n\treturn &tls.Config{InsecureSkipVerify: true}\n}\n\n\
                  func OptedOut(o options) *tls.Config {\n\tif o.Insecure {\n\
                  \t\treturn &tls.Config{InsecureSkipVerify: true}\n\t}\n\treturn &tls.Config{}\n}\n\n\
                  func Reverified() *tls.Config {\n\treturn &tls.Config{\n\
                  \t\tInsecureSkipVerify: true,\n\
                  \t\tVerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error { return nil },\n\
                  \t}\n}\n";
    std::fs::write(root.join("tls.go"), format!("{base}{change}")).unwrap();
    stage(&root, &["add", "-A"]);
    let (code, rows, out) = scan(&hook);
    assert_eq!(code, Some(EXIT_BLOCKED), "{out}");
    let blocking: Vec<_> = rows.iter().filter(|r| r.1 == "blocking").collect();
    assert_eq!(blocking.len(), 1, "{rows:#?}\n{out}");
    let (site, _, _, description) = blocking[0];
    assert_eq!(site, "tls.go:16", "the skip in Dial: {rows:#?}");
    for part in [
        "introduced by this change",
        "fix: verify the peer",
        &format!("scanner.waivers in .revelara.yaml: {{matcher: \"construction.{skip}\""),
    ] {
        assert!(description.contains(part), "{part}: {description}");
    }
    let advisory: Vec<_> = rows
        .iter()
        .filter(|r| r.1 == "advisory")
        .map(|r| (r.0.as_str(), r.2.as_str()))
        .collect();
    // The skip at the base, and the opt-out at its own severity. The
    // re-verified config is no finding at all.
    assert_eq!(
        advisory,
        [("tls.go:10", "high"), ("tls.go:21", "medium")],
        "{out}"
    );

    // A full scan of the same tree: the gated rule never blocks there.
    let (code, rows, out) = scan(&[]);
    assert!(rows.iter().all(|r| r.1 == "advisory"), "{rows:#?}\n{out}");
    assert_eq!(code, Some(0), "{out}");

    // A waiver on the rule clears the block.
    std::fs::write(
        root.join(".revelara.yaml"),
        format!(
            "scanner:\n  waivers:\n    - matcher: \"construction.{skip}\"\n      \
             paths: [\"tls.go\"]\n      reason: \"dials its own listener\"\n"
        ),
    )
    .unwrap();
    stage(&root, &["add", "-A"]);
    let (code, _, out) = scan(&hook);
    assert_eq!(code, Some(0), "{out}");
}

/// The hand-authored SEED misuse-shape corpus (test-grade).
fn misuse_seed_specs() -> std::path::PathBuf {
    manifest_dir()
        .join("tests")
        .join("fixtures")
        .join("misuse_seed_specs.json")
}

/// Go, live end to end: goindex inventories the misuse fixture's discarded
/// errors, the seed specs judge them, and the ladder surfaces one advisory
/// item. The count pins the rules: only an error-typed discard is counted, a
/// tuple and a parallel assignment count each error, and the identity the
/// seed allows (`os.File.Close`) is left out.
#[test]
fn live_go_scan_surfaces_discarded_errors() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let out = bin()
        .arg("scan")
        .arg(goindex_fixture().with_file_name("misusefixture"))
        .arg("--specs-file")
        .arg(misuse_seed_specs())
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("misuse.discarded_error")
            && stdout.contains("7 error value(s) are assigned to a discard, in 5 function(s)"),
        "eight discards, one of them an allowed Close: {stdout}"
    );
    assert!(
        stdout.contains("RC-029"),
        "the finding carries the control its spec names: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "misuse findings are advisory: {stdout}"
    );
}

/// Python, live end to end: pyindex inventories the misuse fixture, and the
/// seed specs judge it. One item per class, each with the total count. The
/// counts pin the rules that keep the lane honest: a handler that re-raises
/// and a handler the emission lane counts as a swallow are not overbroad
/// catches, a call handed to a worker is not on the event loop, a held task
/// is not forgotten, and an awaited or returned coroutine is not missing its
/// await.
#[test]
fn live_python_scan_surfaces_misuse_shapes() {
    let dir = tempfile::tempdir().unwrap();
    let pyindex = helpers_dir().join("pyindex");
    let out = bin()
        .arg("scan")
        .arg(pyindex.join("testdata").join("fixture_misuse"))
        .arg("--specs-file")
        .arg(misuse_seed_specs())
        .env("RVL_PYINDEX", pyindex.join("pyindex.py"))
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    for (class, why) in [
        (
            "misuse.overbroad_catch",
            "4 handler(s) catch the root exception type and do not re-raise, in 3 function(s)",
        ),
        (
            "misuse.blocking_in_async",
            "4 blocking call(s) inside an async function, in 1 function(s)",
        ),
        (
            "misuse.sync_over_async",
            "3 synchronous wait(s) on async work inside an async function, in 1 function(s)",
        ),
        (
            "misuse.fire_and_forget",
            "2 async task(s) are started and the result is not held, in 1 function(s)",
        ),
        (
            "misuse.missing_await",
            "3 async call(s) are never awaited, in 2 function(s)",
        ),
    ] {
        assert!(
            stdout.contains(class) && stdout.contains(why),
            "want {class}: {why}\n{stdout}"
        );
    }
    assert!(
        !stdout.contains("BLOCKING"),
        "misuse findings are advisory: {stdout}"
    );
}

/// Go, live end to end, for the local shapes: a retry delay, print-style
/// output and a latency metric that is not a histogram. The counts pin what
/// must NOT be reported: a jittered delay, a delay that a function computes,
/// a loop over items, a poll interval, a write to a writer, and a gauge that
/// is not a latency. goindex reports SQL text built in a query call, but no
/// spec names that class, so it is not judged.
#[test]
fn live_go_scan_surfaces_local_shapes() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let out = bin()
        .arg("scan")
        .arg(goindex_fixture().with_file_name("misusefixture"))
        .arg("--specs-file")
        .arg(misuse_seed_specs())
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    for (class, why, control) in [
        (
            "misuse.retry_shape",
            "6 retry delay shape(s) with a constant delay, no random term or no limit on \
             attempts, in 5 function(s)",
            "RC-022",
        ),
        (
            "misuse.print_logging",
            "4 print-style output call(s), in 1 function(s)",
            "RC-028",
        ),
        (
            "misuse.latency_scalar_metric",
            "3 latency metric(s) are registered as a gauge or a counter, in 2 function(s)",
            "RC-026",
        ),
    ] {
        assert!(
            stdout.contains(class) && stdout.contains(why) && stdout.contains(control),
            "want {class}: {why} ({control})\n{stdout}"
        );
    }
    assert!(
        !stdout.contains("misuse.loop_variable_query"),
        "goindex has no loop-variable query form: {stdout}"
    );
    assert!(
        !stdout.contains("misuse.sql_concat_in_call"),
        "a class with no spec is not judged: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "misuse findings are advisory: {stdout}"
    );
}

/// Python, live end to end, for the local shapes. The counts pin the same
/// limits as the Go test, and two more: a query method on a name that is not
/// the loop variable is not reported, and a `print` to a file object is a
/// write. As in Go, SQL text built in a query call is not judged.
#[test]
fn live_python_scan_surfaces_local_shapes() {
    let dir = tempfile::tempdir().unwrap();
    let pyindex = helpers_dir().join("pyindex");
    let out = bin()
        .arg("scan")
        .arg(pyindex.join("testdata").join("fixture_misuse"))
        .arg("--specs-file")
        .arg(misuse_seed_specs())
        .env("RVL_PYINDEX", pyindex.join("pyindex.py"))
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    for (class, why, control) in [
        (
            "misuse.retry_shape",
            "9 retry delay shape(s) with a constant delay, no random term or no limit on \
             attempts, in 7 function(s)",
            "RC-022",
        ),
        (
            "misuse.loop_variable_query",
            "4 query call(s) on a relation of a loop variable, in 3 function(s)",
            "RC-073",
        ),
        (
            "misuse.print_logging",
            "2 print-style output call(s), in 1 function(s)",
            "RC-028",
        ),
        (
            "misuse.latency_scalar_metric",
            "2 latency metric(s) are registered as a gauge or a counter, in 1 function(s)",
            "RC-026",
        ),
    ] {
        assert!(
            stdout.contains(class) && stdout.contains(why) && stdout.contains(control),
            "want {class}: {why} ({control})\n{stdout}"
        );
    }
    assert!(
        !stdout.contains("misuse.sql_concat_in_call"),
        "a class with no spec is not judged: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "misuse findings are advisory: {stdout}"
    );
}

/// Through the binary, with the seed specs: a misuse class the specs do not
/// name is not judged. A `--retrieved` stream carries a print-style output
/// packet and a packet of SQL text built in a query call; the first is a
/// finding under RC-028, the second is no finding at all.
#[test]
fn scan_does_not_judge_a_misuse_class_with_no_served_spec() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    let db = db_go.to_str().unwrap();

    let misuse_packet = |line: u32, class: &str, count: u32| {
        format!(
            r#"{{"snapshot_id":"fx","file_path":{db:?},"line_number":{line},"symbol":"f{line}","func":"x","client_type":"*","site_kind":"misuse_shape","const_args":[{{"index":0,"name":"misuse_class","value":{class:?},"how":"aggregate"}},{{"index":0,"name":"misuse_count","value":"{count}","how":"aggregate"}}],"lang":"go"}}"#
        )
    };
    let packets = dir.path().join("retrieved.jsonl");
    std::fs::write(
        &packets,
        [
            misuse_packet(20, "print_logging", 2),
            misuse_packet(30, "sql_concat_in_call", 3),
        ]
        .join("\n"),
    )
    .unwrap();

    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(misuse_seed_specs())
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");
    assert!(
        stdout.contains("misuse.print_logging") && stdout.contains("RC-028"),
        "a class the specs name is judged under its control: {stdout}"
    );
    assert!(
        !stdout.contains("misuse.sql_concat_in_call"),
        "a class with no spec is not judged: {stdout}"
    );
    assert!(
        !stdout.contains("RC-029"),
        "no finding carries a control the specs give neither class: {stdout}"
    );
}

// --- construction-bounds lane (pool, queue, cache, whole-body read) ---

/// A `--retrieved` stream carrying unsized-construction packets surfaces one
/// advisory `unsized.<class>` item per class with an unbounded construction,
/// under the control its spec names. A bound set through a non-constant is
/// credited, and the packets stay out of the G1 site count and `--out` rows.
#[test]
fn scan_surfaces_unsized_constructions_and_keeps_them_out_of_g1_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    let db = db_go.to_str().unwrap();

    let unsized_packet = |line: u32, t: &str, class: &str, seen: &str| {
        format!(
            r#"{{"snapshot_id":"fx","file_path":{db:?},"line_number":{line},"symbol":"open","func":"New","client_type":{t:?},"site_kind":"unsized_construction","const_args":[{{"index":0,"name":"bound_class","value":{class:?},"how":"aggregate"}}{seen}],"lang":"go"}}"#
        )
    };
    let packets = dir.path().join("retrieved.jsonl");
    std::fs::write(
        &packets,
        [
            format!(
                r#"{{"snapshot_id":"fx","file_path":{db:?},"line_number":10,"func":"Query","client_type":"github.com/jackc/pgx/v5.Tx","snippet":"tx.Query(ctx, q)","lang":"go"}}"#
            ),
            // A pool with no setter: unbounded.
            unsized_packet(20, "database/sql.DB", "pool", ""),
            // A pool bounded through a non-constant: a name, credited.
            unsized_packet(
                30,
                "database/sql.DB",
                "pool",
                r#",{"index":0,"name":"SetMaxOpenConns","value":"cfg.Max","how":"name"}"#,
            ),
            // A read wrapped in a limiter: bounded, so no `unsized.read`.
            unsized_packet(
                40,
                "io.ReadAll",
                "read",
                r#",{"index":0,"name":"io.LimitReader","value":"","how":"call"}"#,
            ),
            // A cache no spec names: not judged.
            unsized_packet(50, "example.com/x.Cache", "cache", ""),
        ]
        .join("\n"),
    )
    .unwrap();

    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, concat!(
        r#"{"apis":[{"type":"github.com/jackc/pgx/v5.Tx","method":"Query","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.95,"rationale":"pgx query blocks"}],"#,
        r#""configs":[],"#,
        r#""construction_bounds":["#,
        r#"{"type":"database/sql.DB","class":"pool","control":"RC-055","bounded_by":["SetMaxOpenConns"],"unbounded_values":["0"],"confidence":0.9,"rationale":"sql.DB opens connections without limit by default"},"#,
        r#"{"type":"io.ReadAll","class":"read","control":"RC-067","bounded_by":["io.LimitReader","net/http.MaxBytesReader"],"confidence":0.9,"rationale":"ReadAll reads until EOF"}"#,
        r#"]}"#,
    )).unwrap();

    let out_path = dir.path().join("findings.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");

    assert!(
        stdout.contains("unsized.pool") && stdout.contains("1 of 2 connection pool(s)"),
        "the unbounded pool must surface, and the named bound must be credited: {stdout}"
    );
    assert!(
        stdout.contains("RC-055"),
        "the finding carries the control its spec names: {stdout}"
    );
    assert!(
        !stdout.contains("unsized.read") && !stdout.contains("unsized.cache"),
        "a bounded read and an unspecced cache are not findings: {stdout}"
    );
    assert!(
        !stdout.contains("cfg.Max"),
        "a non-constant bound is a name, its value is never reported: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "construction-bound findings are advisory: {stdout}"
    );
    assert!(
        stdout.contains("sites 1 "),
        "unsized-construction packets leaked into the G1 site list: {stdout}"
    );
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = rows["sites"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "only G1 findings belong in --out: {rows:?}");
}

/// The hand-authored SEED construction-bound corpus (test-grade).
fn construction_bound_seed_specs() -> std::path::PathBuf {
    manifest_dir()
        .join("tests")
        .join("fixtures")
        .join("construction_bound_seed_specs.json")
}

/// Go, live end to end: goindex inventories the bounds fixture's pools, caches
/// and whole-body reads, the seed specs judge them, and the ladder surfaces
/// one advisory item per class. The counts pin the three rules that keep the
/// lane honest: a non-constant bound is credited, a value that leaves the
/// function with a setter on its type elsewhere is not a finding, and an
/// unbuffered channel is not a queue.
#[test]
fn live_go_scan_surfaces_unsized_constructions() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let fixture = goindex_fixture().with_file_name("boundsfixture");
    let out = bin()
        .arg("scan")
        .arg(fixture)
        .arg("--specs-file")
        .arg(construction_bound_seed_specs())
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    // Seven sql.Open calls: one unbounded in scope, two bounded (a literal
    // and a name), four that leave the function and abstain.
    assert!(
        stdout.contains("unsized.pool") && stdout.contains("1 of 7 connection pool(s)"),
        "only the in-scope unbounded pool is a finding: {stdout}"
    );
    assert!(
        stdout.contains("unsized.cache") && stdout.contains("1 of 3 cache(s)"),
        "only the NoExpiration cache is a finding: {stdout}"
    );
    assert!(
        stdout.contains("unsized.read") && stdout.contains("2 of 5 whole-body read(s)"),
        "the bare body and the bufio-wrapped body are findings, the three limited reads are not: {stdout}"
    );
    assert!(
        !stdout.contains("unsized.queue"),
        "make(chan T) is a rendezvous, not an unbounded queue: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "construction-bound findings are advisory: {stdout}"
    );
}

/// Python, live end to end: pyindex inventories the bounds fixture's queues,
/// pools and caches, and the seed specs judge them. The counts pin the rules:
/// a literal 0 or None is "no limit", a non-constant is credited, `**opts` and
/// a finite library default are not findings.
#[test]
fn live_python_scan_surfaces_unsized_constructions() {
    let dir = tempfile::tempdir().unwrap();
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(
            "live_python_scan_surfaces_unsized_constructions",
            "no python3",
        );
        return;
    }
    let pyindex = helpers_dir().join("pyindex");
    let out = bin()
        .arg("scan")
        .arg(pyindex.join("testdata").join("fixture_bounds"))
        .arg("--specs-file")
        .arg(construction_bound_seed_specs())
        .env("RVL_PYINDEX", pyindex.join("pyindex.py"))
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("unsized.queue") && stdout.contains("3 of 8 queue(s)"),
        "Queue(), Queue(maxsize=0) and deque() are the unbounded queues: {stdout}"
    );
    assert!(
        stdout.contains("unsized.pool") && stdout.contains("1 of 2 connection pool(s)"),
        "the bare ConnectionPool() is the unbounded pool: {stdout}"
    );
    assert!(
        stdout.contains("unsized.cache") && stdout.contains("2 of 3 cache(s)"),
        "lru_cache(maxsize=None) and functools.cache are unbounded, bare lru_cache is not: {stdout}"
    );
    assert!(
        !stdout.contains("settings."),
        "a non-constant bound is a name, its text is never reported as a value: {stdout}"
    );
}

fn g4_seed_specs() -> std::path::PathBuf {
    manifest_dir()
        .join("tests")
        .join("fixtures")
        .join("g4_seed_specs.json")
}

fn helpers_dir() -> std::path::PathBuf {
    let manifest = manifest_dir();
    manifest
        .parent()
        .and_then(|p| p.parent())
        .unwrap()
        .join("helpers")
}

/// The SEED corpus declaring UNBOUNDED SENTINELS: the values of
/// an API's own timeout argument that mean no bound.
fn sentinel_seed_specs() -> std::path::PathBuf {
    manifest_dir()
        .join("tests")
        .join("fixtures")
        .join("sentinel_seed_specs.json")
}

/// Python, live end to end: the whole pipeline (pyindex retrieval → schema-v2
/// const_args → value-aware propagation) must tell `timeout=5` from
/// `timeout=None`. Both calls carry a timeout ARGUMENT, so the pre-sentinel
/// engine passed both; only the resolved VALUE separates them, and the seed
/// corpus — not the engine — is where that knowledge lives.
#[test]
fn scan_violates_a_sentinel_timeout_argument_end_to_end() {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(
            "scan_violates_a_sentinel_timeout_argument_end_to_end",
            "no python3",
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("svc.py"),
        "import requests\n\n\
         def bounded():\n    \
             return requests.get(\"https://api.example.com/a\", timeout=5)\n\n\
         def unbounded():\n    \
             return requests.get(\"https://api.example.com/b\", timeout=None)\n",
    )
    .unwrap();
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(&src)
        .arg("--specs-file")
        .arg(sentinel_seed_specs())
        .arg("--out")
        .arg(&out_path)
        .env(
            "RVL_PYINDEX",
            helpers_dir().join("pyindex").join("pyindex.py"),
        )
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = verdicts_for(rows["sites"].as_array().unwrap(), "svc.py");
    assert!(
        rows.iter()
            .any(|(v, r)| v == "satisfies" && r.contains("timeout=5")),
        "a real timeout still bounds the call: {rows:?}"
    );
    let (verdict, reason) = rows
        .iter()
        .find(|(_, r)| r.contains("None"))
        .unwrap_or_else(|| panic!("no finding cited the sentinel value: {rows:?}"));
    assert_eq!(
        verdict, "violates",
        "timeout=None blocks forever and must not credit a bound: {reason}"
    );
    assert!(
        reason.contains("timeout=None") && reason.contains("literal"),
        "the reason must cite the resolved value and how it was determined: {reason}"
    );
}

/// Python, live end to end: a client built and called in one expression,
/// `Client().get(url)` or `slowpkg.Client().get(url)`, gets the same finding
/// as one assigned first, and the arguments it was built with bound the call
/// the same way. The package, its API and its config are invented.
#[test]
fn scan_judges_a_python_client_built_in_the_calling_expression_end_to_end() {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(
            "scan_judges_a_python_client_built_in_the_calling_expression_end_to_end",
            "no python3",
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("svc.py"),
        "import slowpkg\nfrom slowpkg import Client\n\n\n\
         def assigned(url):\n    client = Client()\n    return client.get(url)\n\n\n\
         def chained(url):\n    return Client().get(url)\n\n\n\
         def chained_module(url):\n    return slowpkg.Client().get(url)\n\n\n\
         def assigned_bounded(url):\n    client = Client(timeout=5)\n    return client.get(url)\n\n\n\
         def chained_bounded(url):\n    return Client(timeout=5).get(url)\n",
    )
    .unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(
        &specs,
        r#"{"apis":[{"type":"slowpkg.Client","method":"get","site_count":1,"blocking":"yes","bounded_by":["client_config"],"confidence":1,"rationale":"invented: get waits on the network"}],"configs":[{"type":"slowpkg.Client","bounds":"whole_call","scope":"this_client","confidence":1,"fields":["timeout"],"rationale":"invented: a client timeout bounds each call"}]}"#,
    )
    .unwrap();
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(&src)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env(
            "RVL_PYINDEX",
            helpers_dir().join("pyindex").join("pyindex.py"),
        )
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let by_line = |line: u32| {
        let rows = verdicts_for(doc["sites"].as_array().unwrap(), &format!("svc.py:{line}"));
        assert_eq!(rows.len(), 1, "one finding at svc.py:{line}: {rows:?}");
        rows.into_iter().next().unwrap()
    };

    let assigned = by_line(7);
    assert_eq!(assigned.0, "violates", "{}", assigned.1);
    assert_eq!(by_line(11), assigned, "Client().get(url)");
    assert_eq!(by_line(15), assigned, "slowpkg.Client().get(url)");

    let (verdict, reason) = by_line(20);
    assert_eq!(verdict, "satisfies", "{reason}");
    assert_eq!(
        reason,
        "client config slowpkg.Client sets timeout at svc.py:19"
    );
    let (verdict, reason) = by_line(24);
    assert_eq!(verdict, "satisfies", "{reason}");
    assert_eq!(
        reason,
        "client config slowpkg.Client sets timeout at svc.py:24"
    );
}

/// The SEED corpus declaring a CAPACITY PRECONDITION: the
/// constructor argument without which a queue's `put` cannot block.
fn queue_capacity_specs() -> std::path::PathBuf {
    manifest_dir()
        .join("tests")
        .join("fixtures")
        .join("queue_capacity_specs.json")
}

/// Python, live end to end: `put` on a `queue.Queue()` built with no maxsize
/// cannot block, so it is not_applicable, while the same call on a
/// `queue.Queue(maxsize=10)` with no timeout still violates. A queue that
/// arrives as a parameter has no construction to read and abstains.
#[test]
fn scan_does_not_flag_put_on_an_unbounded_queue_end_to_end() {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(
            "scan_does_not_flag_put_on_an_unbounded_queue_end_to_end",
            "no python3",
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("svc.py"),
        "import queue\nfrom queue import LifoQueue\n\n\n\
         def unbounded(x):\n    q = queue.Queue()\n    q.put(x)\n\n\n\
         def bounded(x):\n    q = queue.Queue(maxsize=10)\n    q.put(x)\n\n\n\
         def sized_by_caller(n, x):\n    stack = LifoQueue(n)\n    stack.put(x)\n\n\n\
         class Client:\n    \
             def __init__(self):\n        self._notifications = queue.Queue()\n\n    \
             def on_notification(self, notification):\n        \
                 self._notifications.put(notification)\n",
    )
    .unwrap();
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(&src)
        .arg("--specs-file")
        .arg(queue_capacity_specs())
        .arg("--out")
        .arg(&out_path)
        .env(
            "RVL_PYINDEX",
            helpers_dir().join("pyindex").join("pyindex.py"),
        )
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let by_line = |line: u32| {
        let rows = verdicts_for(doc["sites"].as_array().unwrap(), &format!("svc.py:{line}"));
        assert_eq!(rows.len(), 1, "one finding at svc.py:{line}: {rows:?}");
        rows.into_iter().next().unwrap()
    };

    let (verdict, reason) = by_line(7);
    assert_eq!(verdict, "not_applicable", "{reason}");
    assert_eq!(
        reason,
        "cannot block: unbounded queue (queue.Queue constructed with no maxsize at svc.py:6)"
    );

    let (verdict, reason) = by_line(12);
    assert_eq!(verdict, "violates", "{reason}");
    assert_eq!(reason, "no bound anywhere and the search was complete");

    let (verdict, reason) = by_line(17);
    assert_eq!(verdict, "abstain", "{reason}");
    assert!(reason.contains("could not be read"), "{reason}");

    let (verdict, reason) = by_line(25);
    assert_eq!(verdict, "not_applicable", "{reason}");
    assert!(reason.contains("svc.py:22"), "{reason}");
}

/// Python e2e: celery's decorator idiom IS the job bound — @shared_task with
/// time_limit satisfies, the bare @app.task violates, and a classic-call-site
/// spec (rq.Queue.enqueue, no site_kinds) must never decide a background_job
/// site (the applicability guard, end to end).
#[test]
fn scan_decides_python_background_job_sites_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(
            "scan_decides_python_background_job_sites_end_to_end",
            "no python3",
        );
        return;
    }
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    let pyindex = workspace.join("helpers").join("pyindex").join("pyindex.py");
    let rows = scan_fixture_findings(
        dir.path(),
        &helper_fixture("pyindex"),
        &[("RVL_PYINDEX", pyindex.as_os_str())],
    );
    let jobs = verdicts_for(&rows, "jobs.py");
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "satisfies" && r.contains("bounding decorator")),
        "@shared_task(time_limit=120) must satisfy via the decorator bound: {jobs:?}"
    );
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "violates" && r.contains("no bound anywhere")),
        "the bare @app.task must violate: {jobs:?}"
    );
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "abstain" && r.contains("site kind")),
        "the classic rq.Queue.enqueue spec must not decide the background_job dispatch: {jobs:?}"
    );
}

/// TypeScript e2e: the bullmq dispatch with a per-job timeout option
/// satisfies via the call-arg mechanism; the bare dispatch violates.
#[test]
fn scan_decides_typescript_background_job_sites_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    if std::process::Command::new("node")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(
            "scan_decides_typescript_background_job_sites_end_to_end",
            "no node",
        );
        return;
    }
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    let tsindex_dir = workspace.join("helpers").join("tsindex");
    if !tsindex_dir.join("node_modules").join("typescript").is_dir() {
        rvl_testgate::skip(
            "scan_decides_typescript_background_job_sites_end_to_end",
            "run `npm install` in helpers/tsindex first",
        );
        return;
    }
    let tsindex_js = tsindex_dir.join("tsindex.js");
    let rows = scan_fixture_findings(
        dir.path(),
        &helper_fixture("tsindex"),
        &[("RVL_TSINDEX", tsindex_js.as_os_str())],
    );
    let jobs = verdicts_for(&rows, "jobs.ts");
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "satisfies" && r.contains("timeout argument at the call")),
        "the timeout-carrying dispatch must satisfy: {jobs:?}"
    );
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "violates" && r.contains("no bound anywhere")),
        "the bare dispatch must violate: {jobs:?}"
    );
}

/// TypeScript e2e: a client built with a custom fetch that times out every
/// request bounds the calls made on it in another module, and the reason
/// says where the bound is set. The same client without that fetch is a
/// finding.
#[test]
fn a_timeout_in_a_clients_custom_fetch_bounds_its_calls() {
    let name = "a_timeout_in_a_clients_custom_fetch_bounds_its_calls";
    if std::process::Command::new("node")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(name, "no node");
        return;
    }
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    let tsindex_dir = workspace.join("helpers").join("tsindex");
    if !tsindex_dir.join("node_modules").join("typescript").is_dir() {
        rvl_testgate::skip(name, "run `npm install` in helpers/tsindex first");
        return;
    }
    let tsindex_js = tsindex_dir.join("tsindex.js");
    let specs = r#"{"apis":[{"type":"apiwire.Client","method":"GET","site_count":1,"blocking":"yes","bounded_by":["client_config"],"confidence":0.95,"rationale":"GET waits for the response"}],"configs":[{"type":"apiwire.Client","bounds":"whole_call","scope":"this_client","confidence":1,"fields":["timeout"],"family":"http","rationale":"a client bounds each request only when it is given a timeout"}]}"#;
    let scan = |client_options: &str| -> Vec<(String, String)> {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("shelf");
        let pkg = root.join("node_modules").join("apiwire");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::create_dir_all(root.join("src").join("routes")).unwrap();
        std::fs::write(
            pkg.join("package.json"),
            r#"{"name":"apiwire","version":"2.4.0","types":"index.d.ts"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg.join("index.d.ts"),
            "export interface ClientOptions { baseUrl?: string; fetch?: (input: Request) => Promise<Response>; }\n\
             export interface Client<P> { GET(path: string): Promise<unknown>; }\n\
             export default function createClient<P>(options?: ClientOptions): Client<P>;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"shelf","private":true,"dependencies":{"apiwire":"2.4.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src").join("client.ts"),
            format!(
                "import createClient from \"apiwire\";\n\n\
                 const SHELF_MS = 12_000;\n\n\
                 function shelfFetch(input: Request): Promise<Response> {{\n  \
                 return fetch(input, {{ signal: AbortSignal.timeout(SHELF_MS) }});\n}}\n\n\
                 export const api = createClient<{{}}>({client_options});\n"
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("src").join("routes").join("items.ts"),
            "import { api } from \"../client\";\n\n\
             export async function listItems() {\n  return api.GET(\"/items\");\n}\n",
        )
        .unwrap();
        let specs_path = dir.path().join("specs.json");
        std::fs::write(&specs_path, specs).unwrap();
        let out_path = dir.path().join("findings.json");
        let out = bin()
            .arg("scan")
            .arg(&root)
            .arg("--specs-file")
            .arg(&specs_path)
            .arg("--out")
            .arg(&out_path)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("RVL_TSINDEX", &tsindex_js)
            .output()
            .expect("failed to run rvl");
        assert!(
            out.status.success() || out.status.code() == Some(1),
            "scan errored: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let rows: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        verdicts_for(rows["sites"].as_array().expect("sites"), "items.ts")
    };

    let bounded = scan(r#"{ baseUrl: "/api", fetch: shelfFetch }"#);
    assert!(
        !bounded.is_empty() && bounded.iter().all(|(v, _)| v == "satisfies"),
        "the custom fetch bounds api.GET: {bounded:?}"
    );
    assert!(
        bounded
            .iter()
            .any(|(_, r)| r.contains("its fetch function at src/client.ts:5")),
        "the reason names where the bound is set: {bounded:?}"
    );

    let bare = scan(r#"{ baseUrl: "/api" }"#);
    assert!(
        bare.iter().any(|(v, _)| v == "violates"),
        "without the custom fetch api.GET is unbounded: {bare:?}"
    );
}

/// tsindex's construction facts as the per-type record it wrote before
/// they carried a file and line: a stand-in for tsindex that runs it and
/// rewrites its `repo_config` into that form.
const PER_TYPE_TSINDEX: &str = r#"const { execFileSync } = require('node:child_process');
const out = execFileSync(process.execPath, [process.env.REAL_TSINDEX, ...process.argv.slice(2)], {
  encoding: 'utf8',
  maxBuffer: 1 << 28,
});
const lines = out.split('\n').map((line) => {
  if (!line.trim()) return line;
  const rec = JSON.parse(line);
  if (rec.kind !== 'repo_config') return line;
  const byType = new Map();
  for (const c of rec.constructions) {
    const entry = byType.get(c.type) || { fields: new Set(), via: new Map() };
    for (const f of c.fields) entry.fields.add(f);
    for (const v of c.timeout_via || []) entry.via.set(`${v.symbol} ${v.file}:${v.line}`, v);
    byType.set(c.type, entry);
  }
  rec.constructions = [...byType.entries()]
    .map(([type, { fields, via }]) => {
      const c = { type, fields: [...fields] };
      if (via.size > 0) {
        c.timeout_via = [...via.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, v]) => v);
      }
      return c;
    })
    .sort((a, b) => a.type.localeCompare(b.type));
  return JSON.stringify(rec);
});
process.stdout.write(lines.join('\n'));
"#;

/// TypeScript e2e: several constructions of one client type in several
/// files give the same findings, reasons and bounds whether tsindex reports
/// one fact per construction or one per type.
#[test]
fn typescript_findings_are_the_same_from_per_construction_facts() {
    let name = "typescript_findings_are_the_same_from_per_construction_facts";
    if std::process::Command::new("node")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(name, "no node");
        return;
    }
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    let tsindex_dir = workspace.join("helpers").join("tsindex");
    if !tsindex_dir.join("node_modules").join("typescript").is_dir() {
        rvl_testgate::skip(name, "run `npm install` in helpers/tsindex first");
        return;
    }
    let tsindex_js = tsindex_dir.join("tsindex.js");
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("heron");
    let pkg = root.join("node_modules").join("ospreykit");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::create_dir_all(root.join("src").join("wire")).unwrap();
    std::fs::create_dir_all(root.join("src").join("routes")).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        r#"{"name":"ospreykit","version":"5.2.0","types":"index.d.ts"}"#,
    )
    .unwrap();
    std::fs::write(
        pkg.join("index.d.ts"),
        "export interface ClientOptions { baseUrl?: string; timeout?: number; fetch?: (input: Request) => Promise<Response>; }\n\
         export interface Client { GET(path: string): Promise<unknown>; }\n\
         export default function createClient(options?: ClientOptions): Client;\n",
    )
    .unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"heron","private":true,"dependencies":{"ospreykit":"5.2.0"}}"#,
    )
    .unwrap();
    let files = [
        (
            "src/wire/fetchers.ts",
            "export function slowFetch(input: Request): Promise<Response> {\n  \
             return fetch(input, { signal: AbortSignal.timeout(20_000) });\n}\n\n\
             export const quickFetch = (input: Request) =>\n  \
             fetch(input, { signal: AbortSignal.timeout(2_000) });\n",
        ),
        (
            "src/feeds.ts",
            "import createClient from \"ospreykit\";\n\
             import { slowFetch } from \"./wire/fetchers\";\n\n\
             export const feeds = createClient({ baseUrl: \"/feeds\", fetch: slowFetch });\n\
             export const backfill = createClient({ baseUrl: \"/backfill\", timeout: 60_000 });\n",
        ),
        (
            "src/perches.ts",
            "import createClient from \"ospreykit\";\n\
             import { quickFetch } from \"./wire/fetchers\";\n\n\
             export const perches = createClient({ timeout: 3_000, fetch: quickFetch });\n",
        ),
        (
            "src/routes/watch.ts",
            "import { feeds, backfill } from \"../feeds\";\n\
             import { perches } from \"../perches\";\n\n\
             export async function watch() {\n  \
             await feeds.GET(\"/latest\");\n  \
             await backfill.GET(\"/all\");\n  \
             return perches.GET(\"/near\");\n}\n",
        ),
    ];
    for (rel, src) in files {
        std::fs::write(root.join(rel), src).unwrap();
    }
    let specs_path = dir.path().join("specs.json");
    std::fs::write(
        &specs_path,
        r#"{"apis":[{"type":"ospreykit.Client","method":"GET","site_count":3,"blocking":"yes","bounded_by":["client_config"],"confidence":0.95,"rationale":"GET waits for the response"}],"configs":[{"type":"ospreykit.Client","bounds":"whole_call","scope":"this_client","confidence":1,"fields":["timeout"],"family":"http","rationale":"a client bounds each request only when it is given a timeout"}]}"#,
    )
    .unwrap();
    let per_type_js = dir.path().join("per_type_tsindex.js");
    std::fs::write(&per_type_js, PER_TYPE_TSINDEX).unwrap();

    let scan = |helper: &std::path::Path, tag: &str| -> serde_json::Value {
        let out_path = dir.path().join(format!("findings-{tag}.json"));
        let out = bin()
            .arg("scan")
            .arg(&root)
            .arg("--specs-file")
            .arg(&specs_path)
            .arg("--out")
            .arg(&out_path)
            .env("RVL_CACHE_DIR", dir.path().join(format!("cache-{tag}")))
            .env("RVL_TSINDEX", helper)
            .env("REAL_TSINDEX", &tsindex_js)
            .output()
            .expect("failed to run rvl");
        assert!(
            out.status.success() || out.status.code() == Some(1),
            "scan errored: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let rows: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        rows["sites"].clone()
    };

    let per_construction = scan(&tsindex_js, "construction");
    let per_type = scan(&per_type_js, "type");
    assert_eq!(per_construction, per_type);

    let watch = verdicts_for(per_construction.as_array().expect("sites"), "watch.ts");
    assert_eq!(watch.len(), 3, "{watch:?}");
    assert!(
        watch.iter().all(|(v, _)| v == "satisfies"),
        "every client of the type is bounded: {watch:?}"
    );
    assert!(
        watch
            .iter()
            .any(|(_, r)| r.contains("src/wire/fetchers.ts:1")
                && r.contains("src/wire/fetchers.ts:5")),
        "the reason names both fetch functions: {watch:?}"
    );
}

// --- C/C++ G1 lane ---

/// Locate the cindex helper (a workspace bin built alongside rvl) and
/// verify its libclang engine loads. None (with a SKIP log line) when the
/// binary is missing or no libclang is installed — the e2e is exercised
/// wherever the engine exists, and the environment gap is loud, not silent.
/// Under RVLSCAN_REQUIRE_ENGINES (CI) the gap is a failure, not a SKIP.
fn cindex_helper(test: &str) -> Option<std::path::PathBuf> {
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_rvl"))
        .parent()
        .unwrap()
        .join("cindex");
    if !bin.is_file() {
        rvl_testgate::skip(
            test,
            "cindex not built (run `cargo build -p rvl --bin cindex`)",
        );
        return None;
    }
    match std::process::Command::new(&bin)
        .arg("--engine-check")
        .output()
    {
        Ok(out) if out.status.success() => Some(bin),
        Ok(out) => {
            rvl_testgate::skip(
                test,
                format_args!("{}", String::from_utf8_lossy(&out.stderr).trim()),
            );
            None
        }
        Err(e) => {
            rvl_testgate::skip(test, format_args!("cannot run cindex: {e}"));
            None
        }
    }
}

/// Copy a fixture tree into a scratch directory the test can edit.
fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), &dest).unwrap();
        }
    }
}

/// Header -> TU invalidation, end to end with the real cindex.
/// A header edit changes no `.c` file, so the hash gate alone reused every
/// TU. The index now holds each TU's include list: the edit re-parses the
/// TUs that include the header, and a header named to `--files` (what the
/// background warm passes) maps to those TUs.
#[test]
fn a_c_header_edit_re_parses_the_tus_that_include_it() {
    let Some(cindex) = cindex_helper("a_c_header_edit_re_parses_the_tus_that_include_it") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    let repo = dir.path().join("repo");
    copy_tree(
        &workspace
            .join("crates")
            .join("cindex")
            .join("testdata")
            .join("fixture-fd"),
        &repo,
    );
    let reindex = |files: Option<&str>| -> String {
        let mut cmd = bin();
        cmd.args(["index", "reindex"]).arg(&repo);
        if let Some(files) = files {
            cmd.args(["--files", files]);
        }
        let out = cmd
            .env("RVL_CINDEX", &cindex)
            .env("RVL_INDEX_DIR", dir.path().join("index"))
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "reindex failed: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        stdout
    };
    let header = repo.join("include").join("proto.h");
    let edit = |note: &str| {
        let mut text = std::fs::read_to_string(&header).unwrap();
        text.push_str(&format!("/* {note} */\n"));
        std::fs::write(&header, text).unwrap();
    };

    let cold = reindex(None);
    assert!(cold.contains("retrieved 2 changed"), "{cold}");
    let warm = reindex(None);
    assert!(warm.contains("reused 2 unchanged, retrieved 0"), "{warm}");

    // Both TUs include proto.h: its edit makes both stale.
    edit("first edit");
    let after_edit = reindex(None);
    assert!(
        after_edit.contains("reused 0 unchanged, retrieved 2 changed"),
        "a header edit must re-parse the TUs that include it: {after_edit}"
    );

    // The background warm names the changed file. The two TUs come in
    // through the index's include graph (the third file is the header).
    edit("second edit");
    let named = reindex(Some("include/proto.h"));
    assert!(named.contains("retrieved 3 changed"), "{named}");
    let settled = reindex(None);
    assert!(
        settled.contains("reused 2 unchanged, retrieved 0"),
        "{settled}"
    );
}

/// an earlier change, end to end with the real cindex: a C file whose header is
/// missing loses its call sites to clang's error recovery. The full scan
/// says so in its roll-call; the incremental scan (what the git hooks run)
/// has no roll-call and reused the unit's index entry as a clean zero. It
/// must say INCOMPLETE on the cold pass and on the warm pass that re-parses
/// nothing.
#[test]
fn a_hook_scan_of_a_c_file_with_a_missing_header_says_incomplete_cold_and_warm() {
    let test = "a_hook_scan_of_a_c_file_with_a_missing_header_says_incomplete_cold_and_warm";
    let Some(cindex) = cindex_helper(test) else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("src").join("fetch.c"),
        "#include <curl/no_such_header.h>\nint fetch(void) {\n  CURL *h = curl_easy_init();\n  \
         CURLcode rc = curl_easy_perform(h);\n  curl_easy_cleanup(h);\n  return (int)rc;\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src").join("clean.c"),
        "int clean(void) { return 0; }\n",
    )
    .unwrap();

    for pass in ["cold", "warm"] {
        let out_path = dir.path().join(format!("findings-{pass}.json"));
        let out = bin()
            .arg("scan")
            .arg(&repo)
            .args(["--incremental", "--specs-file"])
            .arg(sentinel_seed_specs())
            .arg("--out")
            .arg(&out_path)
            .env("RVL_CINDEX", &cindex)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("RVL_INDEX_DIR", dir.path().join("index"))
            .env("HOME", dir.path().join("home"))
            .output()
            .expect("failed to run rvl");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            scan_reached_a_verdict(&out),
            "{pass} scan errored: {stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("C/C++: 1 file INCOMPLETE: parse errors"),
            "{pass}: the truncated parse must be visible in COVERAGE: {stdout}\n{stderr}"
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        assert_eq!(
            doc["coverage"]["parse_incomplete_files"], 1,
            "{pass}: {}",
            doc["coverage"]
        );
        if pass == "warm" {
            assert!(
                stderr.contains("re-parsed 0 stale"),
                "the warm pass must have reused the whole index, or this test \
                 proves nothing about reuse: {stderr}"
            );
        }
    }

    // `rvl index reindex` builds the same index behind a commit. It flags the
    // file the same way, and says so on the one line it prints.
    let out = bin()
        .args(["index", "reindex"])
        .arg(&repo)
        .env("RVL_CINDEX", &cindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index2"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "reindex failed: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("1 file parsed incompletely"),
        "the warm must say what it could not fully parse: {stdout}"
    );
}

/// C e2e: cindex retrieves the compile-db fixture LIVE (detection via
/// compile_commands.json, helper via RVL_CINDEX), the seed specs judge
/// the C identities, and the judgments map the surfaced classes to RC-019 /
/// RC-022 on the ladder. The macro-wrapped perform site flows through the
/// pipeline like any other — the v2 macro flag is packet evidence, never a
/// verdict gate.
#[test]
fn scan_decides_c_sites_end_to_end_with_seed_specs() {
    let Some(cindex) = cindex_helper("scan_decides_c_sites_end_to_end_with_seed_specs") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    let fixture = workspace
        .join("crates")
        .join("cindex")
        .join("testdata")
        .join("fixture-c");
    let fixtures = manifest.join("tests").join("fixtures");
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(&fixture)
        .arg("--specs-file")
        .arg(fixtures.join("c_seed_specs.json"))
        .arg("--judgments")
        .arg(fixtures.join("c_seed_judgments.json"))
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CINDEX", &cindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    // This fixture plants blocking identities, so a working scan exits
    // EXIT_BLOCKED, not 0. Exit 1 stays tolerated: cindex can be present but
    // fail at runtime without a system libclang.
    assert!(
        scan_reached_a_verdict(&out) || out.status.code() == Some(1),
        "scan errored: {stdout}\n{stderr}"
    );
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = rows["sites"]
        .as_array()
        .expect("sites must be an array")
        .clone();
    let main_c = verdicts_for(&rows, "src/main.c");

    // Every planted blocking identity with no visible bound violates: two
    // curl_easy_perform sites (the macro-wrapped one included), PQexec,
    // PQconnectdb, redisCommand, redisConnect, connect, recv.
    let violates = main_c
        .iter()
        .filter(|(v, r)| v == "violates" && r.contains("no bound anywhere"))
        .count();
    assert_eq!(
        violates, 8,
        "planted blocking sites must violate: {main_c:?}"
    );
    // The non-blocking setopt sites resolve as not_applicable, never noise.
    let not_applicable = main_c
        .iter()
        .filter(|(v, r)| v == "not_applicable" && r.contains("does not block"))
        .count();
    assert_eq!(
        not_applicable, 2,
        "both setopt sites are non-blocking: {main_c:?}"
    );

    // The judgments map the surfaced classes to their controls on the ladder.
    assert!(
        stdout.contains("RC-019"),
        "the curl/libpq timeout class must surface control-mapped: {stdout}"
    );
    assert!(
        stdout.contains("RC-022"),
        "the hiredis retry class must surface control-mapped: {stdout}"
    );
}

/// C G3 e2e: the `pthread_create` registration cindex emits as
/// a background_job site is decided by the job-altitude seed spec and by
/// nothing else. The seed is `depends` (the retriever does no loop-body
/// analysis), so the site routes to per-site judgment.
#[test]
fn scan_decides_c_background_job_sites_end_to_end() {
    let Some(cindex) = cindex_helper("scan_decides_c_background_job_sites_end_to_end") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    let fixture = workspace
        .join("crates")
        .join("cindex")
        .join("testdata")
        .join("fixture-c");
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(&fixture)
        .arg("--specs-file")
        .arg(manifest.join("tests/fixtures/c_seed_specs.json"))
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CINDEX", &cindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        scan_reached_a_verdict(&out) || out.status.code() == Some(1),
        "scan errored: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = rows["sites"]
        .as_array()
        .expect("sites must be an array")
        .clone();
    let workers = verdicts_for(&rows, "src/workers.c");
    assert_eq!(workers.len(), 1, "one registration site: {workers:?}");
    assert!(
        workers[0].0 == "abstain" && workers[0].1.contains("depends"),
        "the thread start must abstain on the depends spec: {workers:?}"
    );
}

/// C G2, live end to end: cindex inventories the civetweb and
/// mongoose registrations as server entries, rvl routes them to the G2 lane
/// and keeps them out of the G1 site count. The fixture registers `/healthz`,
/// so RC-020 is satisfied and stays off the ladder; it attaches no rate
/// limiter, so RC-069 surfaces.
#[test]
fn live_c_scan_judges_civetweb_and_mongoose_server_entries() {
    let Some(cindex) = cindex_helper("live_c_scan_judges_civetweb_and_mongoose_server_entries")
    else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let manifest = manifest_dir();
    let workspace = manifest.parent().and_then(|p| p.parent()).unwrap();
    let fixture = workspace
        .join("crates")
        .join("cindex")
        .join("testdata")
        .join("fixture-server");
    let specs = dir.path().join("server_specs.json");
    std::fs::write(&specs, SERVER_SPECS_SEED).unwrap();
    let out = bin()
        .arg("scan")
        .arg(&fixture)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CINDEX", &cindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("sites 0") && stdout.contains("server-entry 5"),
        "the five registrations are server entries, not G1 sites: {stdout}"
    );
    assert!(
        !stdout.contains("RC-020"),
        "the registered /healthz endpoint satisfies the health control: {stdout}"
    );
    assert!(
        stdout.contains("RC-069"),
        "no rate limiter is attached, so RC-069 must surface: {stdout}"
    );
}

/// Go, live end to end: goindex inventories the fixture's emissions (slog
/// aggregates, the recover_block swallow), the seed specs judge them, and the
/// ladder surfaces RC-027 (swallow) and RC-046 (no spans at I/O boundaries)
/// as advisory emission findings.
#[test]
fn live_go_scan_surfaces_g4_emission_findings() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let out = bin()
        .arg("scan")
        .arg(goindex_fixture())
        .arg("--specs-file")
        .arg(g4_seed_specs())
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("emission.RC-027") && stdout.contains("swallow"),
        "the recover_block swallow must surface under RC-027: {stdout}"
    );
    assert!(
        stdout.contains("emission.RC-046"),
        "untraced I/O boundaries must surface under RC-046: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "emission findings are advisory, never blocking: {stdout}"
    );
}

/// Python, live end to end: pyindex inventories except-blocks that swallow
/// vs log, and the seed specs surface the RC-027 gap.
#[test]
fn live_py_scan_surfaces_g4_emission_findings() {
    let dir = tempfile::tempdir().unwrap();
    let pyindex = helpers_dir().join("pyindex").join("pyindex.py");
    let fixture = helpers_dir()
        .join("pyindex")
        .join("testdata")
        .join("fixture");
    let out = bin()
        .arg("scan")
        .arg(&fixture)
        .arg("--specs-file")
        .arg(g4_seed_specs())
        .env("RVL_PYINDEX", &pyindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("emission.RC-027") && stdout.contains("swallow"),
        "the except_handler swallow must surface under RC-027: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "emission findings are advisory, never blocking: {stdout}"
    );
}

/// TypeScript, live end to end: the fixture's openai call has no surrounding
/// emission, so the seed specs surface the RC-061 emission-half gap (the LLM
/// call-site half rides G1). Skipped when node or the tsindex `typescript`
/// dependency is unavailable, matching the goindex skip convention.
#[test]
fn live_ts_scan_surfaces_llm_observability_gap() {
    let tsdir = helpers_dir().join("tsindex");
    let ready = Command::new("node")
        .args(["-e", "require('typescript')"])
        .current_dir(&tsdir)
        .output();
    match ready {
        Ok(out) if out.status.success() => {}
        Ok(_) => {
            rvl_testgate::skip(
                "live_ts_scan",
                "tsindex needs `npm install` (typescript missing)",
            );
            return;
        }
        Err(e) => {
            rvl_testgate::skip("live_ts_scan", format_args!("node not available: {e}"));
            return;
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .arg("scan")
        .arg(tsdir.join("testdata").join("fixture"))
        .arg("--specs-file")
        .arg(g4_seed_specs())
        .env("RVL_TSINDEX", tsdir.join("tsindex.js"))
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("emission.RC-061"),
        "the uninstrumented LLM call must surface under RC-061: {stdout}"
    );
    assert!(
        stdout.contains("emission.RC-027"),
        "the catch_clause swallow must surface under RC-027: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "emission findings are advisory, never blocking: {stdout}"
    );
}

// --- Java lane ---

/// The hand-authored SEED Java spec corpus (test-grade; RC-019 timeouts,
/// RC-022 retry-posture rationale, RC-060 job altitude, and a self-contained
/// emission section).
fn java_seed_specs() -> std::path::PathBuf {
    manifest_dir()
        .join("tests")
        .join("fixtures")
        .join("java_seed_specs.json")
}

/// The javaindex helper source, iff a JDK is available (the helper runs in
/// JEP 330 source-file mode and needs javac). Skip-if-no-jdk, matching the
/// goindex/node skip convention.
fn javaindex_ready() -> Option<std::path::PathBuf> {
    match std::process::Command::new("javac").arg("-version").output() {
        Ok(out) if out.status.success() => {}
        _ => {
            rvl_testgate::skip("java scan", "no JDK (javac not available)");
            return None;
        }
    }
    Some(helpers_dir().join("javaindex").join("javaindex.java"))
}

/// Java e2e: javaindex retrieves the fixture, and the seed specs decide all
/// three ways. The bare @Scheduled registration violates (job altitude, no
/// bound), the @Scheduled next to @Transactional(timeout = 30) satisfies via
/// the bounding-decorator mechanism, the classic-only java.util.Timer spec
/// abstains on a background_job site (applicability control), and the JDBC
/// executeQuery with no bound anywhere violates on the G1 lane.
#[test]
fn scan_decides_java_sites_end_to_end() {
    let Some(javaindex) = javaindex_ready() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(helper_fixture("javaindex"))
        .arg("--specs-file")
        .arg(java_seed_specs())
        .arg("--out")
        .arg(&out_path)
        .env("RVL_JAVAINDEX", &javaindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = rows["sites"]
        .as_array()
        .expect("sites must be an array")
        .clone();

    let jobs = verdicts_for(&rows, "Jobs.java");
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "violates" && r.contains("no bound anywhere")),
        "the bare @Scheduled registration must violate: {jobs:?}"
    );
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "satisfies" && r.contains("bounding decorator")),
        "@Scheduled beside @Transactional(timeout = 30) must satisfy via the decorator bound: {jobs:?}"
    );
    assert!(
        jobs.iter()
            .any(|(v, r)| v == "abstain" && r.contains("site kind")),
        "the classic java.util.Timer spec must not decide the background_job site: {jobs:?}"
    );

    let svc = verdicts_for(&rows, "Service.java");
    assert!(
        svc.iter()
            .any(|(v, r)| v == "violates" && r.contains("no bound anywhere")),
        "the unbounded JDBC executeQuery must violate: {svc:?}"
    );
}

/// Java, live end to end: javaindex inventories the bounds fixture's HikariCP
/// pools and Caffeine caches, and the seed specs judge them. The counts pin
/// the rules: a construction with its bound set is a packet and not a finding,
/// a non-constant bound is credited, and a value that leaves the method, or a
/// constructor that takes its options as an argument, is not a finding.
#[test]
fn live_java_scan_surfaces_unsized_constructions() {
    let Some(javaindex) = javaindex_ready() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .arg("scan")
        .arg(
            helpers_dir()
                .join("javaindex")
                .join("testdata")
                .join("fixture_bounds"),
        )
        .arg("--specs-file")
        .arg(construction_bound_seed_specs())
        .env("RVL_JAVAINDEX", &javaindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    // Nine pools: a HikariConfig and a HikariDataSource with no size set,
    // four with setMaximumPoolSize, and three the scanner abstains on (two
    // leave the method, one takes a config it cannot see).
    assert!(
        stdout.contains("unsized.pool") && stdout.contains("2 of 9 connection pool(s)"),
        "only the two pools with no size in scope are findings: {stdout}"
    );
    // Seven caches: the bare builder and the expiry-only builder have no
    // size, four set maximumSize or maximumWeight, one builder is returned.
    assert!(
        stdout.contains("unsized.cache") && stdout.contains("2 of 7 cache(s)"),
        "only the two builders with no size are findings: {stdout}"
    );
    assert!(
        !stdout.contains("settings."),
        "a non-constant bound is a name, its text is never reported as a value: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "construction-bound findings are advisory: {stdout}"
    );
}

/// Java, live end to end: the protobuf fixture's AdService.java builds `Ad`
/// and `AdResponse` messages with `newBuilder()...build()`. The classes are
/// generated from demo.proto and are not in the tree; the sites are dropped
/// as out of scope and COVERAGE counts them, while the vendor `Widget`
/// builder, which no `.proto` declares, stays a site.
#[test]
fn live_java_scan_drops_generated_protobuf_builder_sites() {
    let Some(javaindex) = javaindex_ready() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(
            helpers_dir()
                .join("javaindex")
                .join("testdata")
                .join("fixture_proto"),
        )
        .arg("--specs-file")
        .arg(java_seed_specs())
        .arg("--out")
        .arg(&out_path)
        .env("RVL_JAVAINDEX", &javaindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let classes: Vec<&str> = doc["sites"]
        .as_array()
        .expect("sites must be an array")
        .iter()
        .filter_map(|r| r["class"].as_str())
        .collect();
    assert!(
        !classes.iter().any(|c| c.starts_with("hipstershop.")),
        "a generated message builder is not a call site: {classes:?}"
    );
    assert!(
        classes.contains(&"com.acme.vendor.Widget.newBuilder"),
        "a builder no .proto declares stays a site: {classes:?}"
    );
    assert!(
        stdout.contains("2 generated protobuf builder sites excluded"),
        "the exclusion is counted in COVERAGE: {stdout}"
    );
}

/// Java, live end to end: javaindex inventories the fixture's emissions (the
/// slf4j aggregates, the swallowing catch), and the seed specs surface the
/// RC-027 swallow gap in the ladder.
#[test]
fn live_java_scan_surfaces_g4_emission_findings() {
    let Some(javaindex) = javaindex_ready() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .arg("scan")
        .arg(helper_fixture("javaindex"))
        .arg("--specs-file")
        .arg(java_seed_specs())
        .env("RVL_JAVAINDEX", &javaindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("emission.RC-027") && stdout.contains("swallow"),
        "the swallowing catch must surface under RC-027: {stdout}"
    );
}

/// Java, live end to end: javaindex inventories the misuse fixture's catch
/// clauses, and the seed specs judge them. The count pins the rules: a narrow
/// type, a handler that throws, a handler the emission lane counts as a
/// swallow, and a local class with the name `Exception` are not overbroad
/// catches.
#[test]
fn live_java_scan_surfaces_overbroad_catches() {
    let Some(javaindex) = javaindex_ready() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .arg("scan")
        .arg(
            helpers_dir()
                .join("javaindex")
                .join("testdata")
                .join("fixture_misuse"),
        )
        .arg("--specs-file")
        .arg(misuse_seed_specs())
        .env("RVL_JAVAINDEX", &javaindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("misuse.overbroad_catch")
            && stdout.contains(
                "4 handler(s) catch the root exception type and do not re-raise, in 2 function(s)"
            ),
        "three catches of Exception and one of Throwable, in two methods: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "misuse findings are advisory: {stdout}"
    );
}

// --- Rust G1 lane ---

fn rust_seed_specs() -> std::path::PathBuf {
    manifest_dir()
        .join("tests")
        .join("testdata")
        .join("rust_seed_specs.json")
}

/// The rustindex helper and the offline fixture workspace, or None (a skip)
/// when rust-analyzer is unavailable, matching the goindex skip convention.
/// The helper is a bin of this same package, so cargo has normally built it
/// next to rvl already.
fn rustindex_and_fixture(test: &str) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    match Command::new("rust-analyzer").arg("--version").output() {
        Ok(o) if o.status.success() => {}
        _ => {
            rvl_testgate::skip(test, "rust-analyzer not available (rustup component)");
            return None;
        }
    }
    let workspace = manifest_dir()
        .parent()
        .and_then(|p| p.parent())
        .unwrap()
        .to_path_buf();
    let rustindex = std::path::Path::new(env!("CARGO_BIN_EXE_rvl"))
        .parent()
        .unwrap()
        .join("rustindex");
    if !rustindex.is_file() {
        let build = Command::new("cargo")
            .args(["build", "-p", "rvl", "--bin", "rustindex"])
            .current_dir(&workspace)
            .output();
        match build {
            Ok(o) if o.status.success() && rustindex.is_file() => {}
            Ok(o) => {
                // Our own crate failing to build is a defect, not a skip.
                panic!(
                    "rustindex failed to build: {}",
                    String::from_utf8_lossy(&o.stderr)
                );
            }
            Err(e) => {
                rvl_testgate::skip(test, format_args!("cargo not available: {e}"));
                return None;
            }
        }
    }
    let fixture = workspace
        .join("crates")
        .join("rustindex")
        .join("testdata")
        .join("fixture");
    assert!(fixture.join("Cargo.toml").is_file(), "fixture missing");
    Some((rustindex, fixture))
}

/// Rust, live end to end: `rvl scan <fixture>` must detect Rust, run the
/// rustindex helper (a workspace binary — built by cargo next to rvl, the
/// same adjacency a release ships), and feed its packets through the pipeline
/// with the seed specs.
#[test]
fn live_rust_scan_runs_the_rustindex_helper() {
    let Some((rustindex, fixture)) = rustindex_and_fixture("live_rust_scan") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .arg("scan")
        .arg(&fixture)
        .arg("--specs-file")
        .arg(rust_seed_specs())
        .env("RVL_RUSTINDEX", &rustindex)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("sites ") && !stdout.contains("sites 0 "),
        "the fixture must yield parsed G1 sites: {stdout}"
    );
    assert!(
        stdout.contains("server-entry 2"),
        "both .route() registrations must ride the G2 partition: {stdout}"
    );
    assert!(
        stdout.contains("COVERAGE"),
        "ladder must render a coverage section: {stdout}"
    );
}

/// A cargo workspace above the crate limit is not handed to rust-analyzer,
/// whose memory grows with the crates it loads (about 12 MB each; 2015 crates
/// took a runner past 25 GB). The scan still finishes, and the Rust lane says
/// it is PARTIAL and why, in the roll-call and in the `--out` document, so
/// its zero is never read as "scanned and clean".
#[test]
fn a_rust_workspace_over_the_crate_limit_is_reported_partial_not_loaded() {
    let Some((rustindex, fixture)) = rustindex_and_fixture("rust_crate_limit") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("scan.json");
    let out = bin()
        .arg("scan")
        .arg(&fixture)
        .arg("--specs-file")
        .arg(rust_seed_specs())
        .arg("--out")
        .arg(&out_path)
        .env("RVL_RUSTINDEX", &rustindex)
        .env("RVL_RUSTINDEX_MAX_CRATES", "1")
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout}\n{stderr}");
    assert!(
        stdout
            .contains("Rust 0 sites, INCOMPLETE: workspace . (7 crates) is over the 1-crate limit"),
        "the roll-call names the lane partial with its reason: {stdout}"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rust = doc["coverage"]["lang_status"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["lang"] == "Rust")
        .unwrap_or_else(|| panic!("Rust lane missing from --out: {doc}"));
    assert_eq!(rust["state"], "partial", "{rust}");
    assert!(
        rust["detail"]
            .as_str()
            .unwrap()
            .contains("RVL_RUSTINDEX_MAX_CRATES"),
        "the reason names the lever: {rust}"
    );
}

// --- G7 repo-structure lane ---

/// A `--retrieved` stream carrying a `repo_structure` record surfaces its
/// violations in the ladder as ADVISORY findings with the control code, and
/// the record itself never pollutes the site list.
#[test]
fn scan_surfaces_repo_structure_findings_from_a_retrieved_stream() {
    let dir = tempfile::tempdir().unwrap();
    let (packets_path, specs) = write_scan_fixtures(dir.path());
    let mut stream = std::fs::read_to_string(&packets_path).unwrap();
    stream.push_str(concat!(
        r#"{"kind":"repo_structure","snapshot_id":"fixture","walk_complete":true,"#,
        r#""ecosystems":[{"name":"go","source_files":40,"test_files":0,"integration_markers":[]}],"#,
        r#""coverage_configs":[],"contract_frameworks":[],"manifests":[],"runbook_dirs":[]}"#,
        "\n"
    ));
    std::fs::write(&packets_path, stream).unwrap();

    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets_path)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");
    assert!(
        stdout.contains("RC-033"),
        "untested-repo violation missing from the ladder: {stdout}"
    );
    assert!(
        stdout.contains("ADVISORY") && !stdout.contains("BLOCKING"),
        "structure findings are advisory, never blocking: {stdout}"
    );
    // The sites|specs line counts only real sites: the structure record must
    // not have been misparsed into a junk site (2 fixture sites, not 3).
    assert!(
        stdout.contains("sites 2"),
        "repo_structure record leaked into the site list: {stdout}"
    );
}

/// RC-057 is decided end to end by a scan of a repository: sources and
/// tests with a CI workflow and a Makefile that run no coverage tool violate,
/// and the same repository with `go test -coverprofile` in its workflow
/// satisfies. No retriever is needed: the structure lane walks the tree.
#[test]
fn scan_decides_rc057_coverage_tooling_from_a_repository() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let svc = repo.join("internal/svc");
    let workflows = repo.join(".github/workflows");
    std::fs::create_dir_all(&svc).unwrap();
    std::fs::create_dir_all(&workflows).unwrap();
    std::fs::write(repo.join("go.mod"), "module example.com/svc\n\ngo 1.22\n").unwrap();
    for i in 0..6 {
        std::fs::write(
            svc.join(format!("f{i}.go")),
            format!("package svc\n\nfunc F{i}() {{}}\n"),
        )
        .unwrap();
    }
    std::fs::write(
        svc.join("f_test.go"),
        "package svc\n\nimport \"testing\"\n\nfunc TestF0(t *testing.T) { F0() }\n",
    )
    .unwrap();
    std::fs::write(repo.join("Makefile"), "test:\n\tgo test ./...\n").unwrap();
    let workflow = |run: &str| {
        std::fs::write(
            workflows.join("ci.yml"),
            format!(
                "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      \
                 - run: {run}\n"
            ),
        )
        .unwrap();
    };
    // The structure lane reads no spec: empty specs stand in for a cache.
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
    let rc057 = |n: usize| -> serde_json::Value {
        let out_path = dir.path().join(format!("out{n}.json"));
        let out = bin()
            .arg("scan")
            .arg(&repo)
            .arg("--specs-file")
            .arg(&specs)
            .arg("--out")
            .arg(&out_path)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("HOME", dir.path().join("home"))
            // The Go sources need goindex for the call-site lanes; the
            // structure lane under test does not.
            .env("RVL_ALLOW_MISSING_HELPERS", "1")
            .output()
            .expect("failed to run rvl");
        assert!(
            scan_reached_a_verdict(&out),
            "scan failed: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        doc["structure"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["class"] == "repo_structure.RC-057")
            .unwrap_or_else(|| panic!("no repo_structure.RC-057 row: {doc}"))
            .clone()
    };

    workflow("go test ./...");
    let row = rc057(0);
    assert_eq!(row["verdict"], "violates", "{row}");
    assert!(
        row["reason"]
            .as_str()
            .unwrap()
            .contains("no coverage tooling"),
        "{row}"
    );

    workflow("go test -coverprofile=cover.out ./...");
    let row = rc057(1);
    assert_eq!(row["verdict"], "satisfies", "{row}");
}

// --- hook-mode agent adjudication ---

/// Copy the goindex fixture into a writable temp repo so the test can commit
/// consent into `.revelara.yaml` without touching the shared fixture tree.
fn copy_fixture_to(dst: &std::path::Path) {
    fn copy_dir(src: &std::path::Path, dst: &std::path::Path) {
        std::fs::create_dir_all(dst).unwrap();
        for entry in std::fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let to = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &to);
            } else {
                std::fs::copy(entry.path(), &to).unwrap();
            }
        }
    }
    copy_dir(&goindex_fixture(), dst);
}

/// End-to-end hook lane: with EVERY consent layer on and a stub agent
/// (RVL_AGENT_CMD), an incremental hook scan makes ONE batched invocation
/// over the delta's undecided sites, renders the provenance-tagged AGENT
/// block, and records identity-only telemetry locally. The stub replies `[]`
/// (a valid, empty verdict set), so every site stays undecided and the
/// deterministic result is visibly unchanged.
#[cfg(unix)]
#[test]
fn hook_scan_with_consent_runs_the_stub_agent_and_records_telemetry() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let repo = dir.path().join("repo");
    copy_fixture_to(&repo);
    // Pre-warm the Go build/list cache: the first packages.Load on a cold CI
    // runner can exceed the hook's 10s deterministic fail-open cap on its
    // own, which would degrade this scan to zero sites and starve the agent
    // lane the test exists to exercise.
    let _ = std::process::Command::new(&goindex_bin)
        .args(["--retrieve", "--root"])
        .arg(&repo)
        .args(["--name", "warm"])
        .output();
    std::fs::write(
        repo.join(".revelara.yaml"),
        "scanner:\n  use_agent: allow\n  agent_hooks:\n    pre_commit:\n      enabled: true\n      budget_seconds: 20\n",
    )
    .unwrap();

    // The stub approved agent: proof of invocation + a valid empty verdict set.
    let stub = dir.path().join("agent-stub.sh");
    rvl_testgate::write_executable(&stub, "#!/bin/sh\necho '[]'\n");

    // Empty specs: every fixture site abstains (no spec), i.e. is undecided.
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    let home = dir.path().join("home"); // isolates org policy + user config
    std::fs::create_dir_all(&home).unwrap();
    // The hook's 10s retrieval cap fails OPEN: on a loaded host the scan
    // degrades to zero sites and, correctly, renders no agent block. That is
    // not the path under test, so a capped run is retried from a clean cache
    // and index; a run that is still capped fails naming the cap, not the
    // agent block.
    const ATTEMPTS: usize = 3;
    let mut attempt = 0;
    let (out, stdout) = loop {
        attempt += 1;
        for state in ["cache", "index", "agent-telemetry.jsonl"] {
            let path = dir.path().join(state);
            let _ = std::fs::remove_dir_all(&path);
            let _ = std::fs::remove_file(&path);
        }
        let out = bin()
            .args([
                "scan",
                "--incremental",
                "--hook",
                "pre-commit",
                "--scan-budget",
                "0",
            ])
            .arg(&repo)
            .arg("--specs-file")
            .arg(&specs)
            .env("RVL_GOINDEX", &goindex_bin)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("RVL_INDEX_DIR", dir.path().join("index"))
            .env("RVL_AGENT_CMD", &stub)
            .env("HOME", &home)
            .output()
            .expect("failed to run rvl");
        let stdout = String::from_utf8(out.stdout.clone()).unwrap();
        if !stdout.contains("retrieval capped") {
            break (out, stdout);
        }
        assert!(
            attempt < ATTEMPTS,
            "the hook retrieval cap fired on all {ATTEMPTS} attempts (host too loaded \
             to exercise the agent lane): {stdout}"
        );
    };
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "hook scan failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("AGENT"),
        "consented hook run must render the agent block: {stdout}"
    );
    assert!(
        stdout.contains("stay undecided"),
        "an empty verdict set leaves the sites undecided: {stdout}"
    );
    assert!(
        !stdout.contains("BLOCKING"),
        "advisory mode must never produce blocking rows: {stdout}"
    );

    // Identity-only telemetry landed locally, next to last-scan.json.
    let telemetry = dir.path().join("agent-telemetry.jsonl");
    let text = std::fs::read_to_string(&telemetry).expect("telemetry file must exist");
    let row: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(row["hook"], "pre-commit");
    assert_eq!(row["agent"], "custom");
    assert!(row["latency_ms"].is_u64());
    assert_eq!(row["timed_out"], false);
    assert!(
        !text.contains("svc.go") && !text.contains(repo.to_str().unwrap()),
        "telemetry must never carry file paths: {text}"
    );
}

/// The consent default: the SAME hook invocation with no `.revelara.yaml`
/// consent renders no agent block, invokes nothing, and records no telemetry.
#[test]
fn hook_scan_without_consent_stays_deterministic_only() {
    let dir = tempfile::tempdir().unwrap();
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let repo = dir.path().join("repo");
    copy_fixture_to(&repo);
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let out = bin()
        .args([
            "scan",
            "--incremental",
            "--hook",
            "pre-commit",
            "--scan-budget",
            "0",
        ])
        .arg(&repo)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", &home)
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "hook scan failed: {stdout}\n{stderr}");
    assert!(
        !stdout.contains("AGENT"),
        "no consent must mean no agent block: {stdout}"
    );
    assert!(
        !dir.path().join("agent-telemetry.jsonl").exists(),
        "no consent must mean no telemetry"
    );
}

// --- G6 Argo/Flux family ---

/// A repo with GitOps CRs only (no code lane): an Argo CD Application that
/// auto-syncs a floating branch with no selfHeal, a Flux
/// GitRepository tracking a branch, and an Argo Experiment the family does not
/// parse. Seed config-key specs cover the pin-shape and remediation keys.
fn write_argo_flux_fixtures(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    // The config lane is the subject; the code lane gets one unspecced Go
    // site so the packet stream is non-empty (the scan requires sites).
    let src = dir.join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    let packets = dir.join("retrieved.jsonl");
    std::fs::write(&packets, format!(
        "{{\"snapshot_id\":\"fixture\",\"file_path\":{db:?},\"line_number\":3,\"func\":\"Query\",\"client_type\":\"github.com/jackc/pgx/v5.Tx\",\"snippet\":\"tx.Query(ctx, q)\",\"lang\":\"go\"}}\n",
        db = db_go.to_str().unwrap(),
    )).unwrap();
    std::fs::create_dir_all(dir.join("deploy")).unwrap();
    std::fs::write(
        dir.join("deploy/app.yaml"),
        "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: guestbook\nspec:\n  project: default\n  destination:\n    server: https://kubernetes.default.svc\n    namespace: guestbook\n  source:\n    repoURL: https://example.com/repo.git\n    path: k8s\n    targetRevision: main\n  syncPolicy:\n    automated: {}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("deploy/gitrepo.yaml"),
        "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: podinfo\nspec:\n  interval: 1m\n  ref:\n    branch: main\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("deploy/rollout.yaml"),
        "apiVersion: argoproj.io/v1alpha1\nkind: Experiment\nmetadata:\n  name: web\n",
    )
    .unwrap();
    let specs = dir.join("specs.json");
    std::fs::write(&specs, r#"{
        "config_keys":[
            {"format":"argo-cd","key":"application.targetRevision.shape","expect":{"kind":"equals","value":"pinned"},"confidence":0.9,"control":"RC-050","severity":"medium","fix":"pin targetRevision to a tag or commit SHA","rationale":"HEAD/branch refs float"},
            {"format":"argo-cd","key":"application.syncPolicy.automated.selfHeal","expect":{"kind":"equals","value":"true"},"confidence":0.9,"control":"RC-036","severity":"medium","fix":"set syncPolicy.automated.selfHeal: true","rationale":"drift is not remediated by default"},
            {"format":"flux","key":"gitrepository.ref.shape","expect":{"kind":"one_of","values":["commit","semver","tag"]},"confidence":0.9,"control":"RC-050","severity":"medium","fix":"track a tag, semver range, or commit instead of a branch","rationale":"branch refs float"}
        ]
    }"#).unwrap();
    (packets, specs)
}

#[test]
fn scan_runs_the_argo_flux_family_and_reports_its_findings() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_argo_flux_fixtures(dir.path());
    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .arg("--retrieved")
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "scan failed: {stdout} {stderr}");

    // The floating targetRevision violates the pin-shape spec.
    assert!(
        stdout.contains("argo-cd application.targetRevision.shape"),
        "floating targetRevision must surface: {stdout}"
    );
    // Automated sync without selfHeal: the documented false default governs.
    assert!(
        stdout.contains("argo-cd application.syncPolicy.automated.selfHeal"),
        "selfHeal-off must surface: {stdout}"
    );
    // The Flux source tracks a branch: shape-only fact vs the pin spec.
    assert!(
        stdout.contains("flux gitrepository.ref.shape"),
        "branch-tracking GitRepository must surface: {stdout}"
    );
    assert!(
        stdout.contains("RC-050"),
        "the deciding spec's control rides into the ladder: {stdout}"
    );
    // The unparsed Argo Experiment is a product-identity sighting, never a
    // generic kubernetes one.
    assert!(
        stdout.contains("argo-rollouts (1)"),
        "unrecognized argo kind must be sighted by product: {stdout}"
    );
    assert!(
        !stdout.contains("kubernetes (1)"),
        "argo/flux CRs must never sight as generic kubernetes: {stdout}"
    );
}

// --- G6 config lane, Kubernetes family ---

/// A repo with a kustomize base+overlay pair and SEED (test-grade) Kubernetes
/// config-key specs for three representative controls: probe presence
/// (RC-020), resource-limit presence (RC-024), image pin shape (RC-045).
fn write_k8s_lane_fixtures(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    // A minimal code-lane fixture so the scan exercises both lanes at once.
    let src = dir.join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let db_go = src.join("db.go");
    std::fs::write(&db_go, "package svc\n\nfunc q() { tx.Query(ctx, q) }\n").unwrap();
    let packets = dir.join("retrieved.jsonl");
    std::fs::write(&packets, format!(
        "{{\"snapshot_id\":\"fixture\",\"file_path\":{db:?},\"line_number\":10,\"func\":\"Query\",\"client_type\":\"github.com/jackc/pgx/v5.Tx\",\"snippet\":\"tx.Query(ctx, q)\",\"lang\":\"go\"}}\n",
        db = db_go.to_str().unwrap(),
    )).unwrap();

    // Base: a deployment with limits but no probes, tag-pinned.
    std::fs::create_dir_all(dir.join("k8s/base")).unwrap();
    std::fs::write(
        dir.join("k8s/base/deployment.yaml"),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 2\n  template:\n    spec:\n      containers:\n        - name: app\n          image: web:v1.2.3\n          resources:\n            limits:\n              cpu: 500m\n              memory: 256Mi\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("k8s/base/kustomization.yaml"),
        "resources:\n  - deployment.yaml\n",
    )
    .unwrap();
    // Overlay: retags the image to latest — the violating pin shape must be
    // the TRANSFORMED one, proving the overlay chain end to end.
    std::fs::create_dir_all(dir.join("k8s/overlays/prod")).unwrap();
    std::fs::write(
        dir.join("k8s/overlays/prod/kustomization.yaml"),
        "resources:\n  - ../../base\nimages:\n  - name: web\n    newTag: latest\n",
    )
    .unwrap();

    let specs = dir.join("specs.json");
    std::fs::write(&specs, r#"{
        "apis":[{"type":"github.com/jackc/pgx/v5.Tx","method":"Query","site_count":1,"blocking":"yes","bounded_by":["context"],"confidence":0.95,"rationale":"pgx query blocks"}],
        "configs":[],
        "config_keys":[
            {"format":"kubernetes","key":"container.liveness-probe","expect":{"kind":"present"},"confidence":0.9,"control":"RC-020","severity":"medium","fix":"add a livenessProbe to the container","rationale":"no probe means no restart on hang"},
            {"format":"kubernetes","key":"container.resources.limits.cpu","expect":{"kind":"present"},"confidence":0.9,"control":"RC-024","severity":"medium","fix":"set resources.limits.cpu","rationale":"unbounded cpu"},
            {"format":"kubernetes","key":"container.image.pin","expect":{"kind":"one_of","values":["digest","tag"]},"confidence":0.9,"control":"RC-045","severity":"high","fix":"pin the image to a tag or digest","rationale":"latest is unpinned"}
        ]
    }"#).unwrap();
    (packets, specs)
}

#[test]
fn scan_runs_the_kubernetes_config_family_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_k8s_lane_fixtures(dir.path());
    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .arg("--retrieved")
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    // The `:latest` retag below is a high-severity config violation, so this
    // lane BLOCKS: exit EXIT_BLOCKED, not 0. (It exited 0 before an earlier change —
    // proof the config lane's gate was decorative too.)
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "blocking config lane must exit {EXIT_BLOCKED}: {stdout} {stderr}"
    );

    // The missing probe violates the Present spec (both base and overlay
    // units repeat it — one grouped class).
    assert!(
        stdout.contains("kubernetes container.liveness-probe"),
        "missing probe must surface: {stdout}"
    );
    assert!(
        stdout.contains("RC-020"),
        "the config spec's control rides into the ladder: {stdout}"
    );
    // The cpu limit is authored in the base: RC-024 must NOT surface.
    assert!(
        !stdout.contains("kubernetes container.resources.limits.cpu"),
        "an authored limit is not a finding: {stdout}"
    );
    // The overlay retagged web:v1.2.3 to :latest; the pin-shape violation
    // proves the images transformer resolved the EFFECTIVE value.
    assert!(
        stdout.contains("kubernetes container.image.pin"),
        "the overlay's latest tag must surface: {stdout}"
    );
    assert!(stdout.contains("RC-045"), "pin control missing: {stdout}");
    assert!(
        stdout.contains("settings resolved"),
        "config coverage line: {stdout}"
    );
}

// --- C# lane ---

/// The hand-authored SEED C# spec corpus (test-grade): RC-019 timeout and
/// RC-022 retry judgments at C# identities, plus the C# emission identities
/// for the G4 lane.
fn csharp_seed_specs() -> std::path::PathBuf {
    manifest_dir()
        .join("tests")
        .join("fixtures")
        .join("csharp_seed_specs.json")
}

/// The C# golden packet stream: csindex's own output over its fixture,
/// GENERATED by a live run and committed, never hand-authored.
/// A hand-authored stream encodes what its author meant csindex to emit, and
/// stayed green through an earlier change while csindex could not compile at all.
/// `csindex_live_output_matches_the_committed_golden` fails the moment the
/// two diverge; `RVL_UPDATE_GOLDEN=1` regenerates this file from csindex.
fn csharp_retrieved_golden() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("csharp_retrieved_golden.jsonl")
}

/// C#, golden packet stream: the committed csindex output is decided by the
/// seed C# specs WITHOUT a dotnet SDK present. This is the contract test for
/// the Rust side of the lane: the satisfies / violates / abstain shapes, G2
/// registrations routed out of the G1 lane, and a G4 catch_clause swallow
/// surfacing under RC-027.
#[test]
fn scan_decides_csharp_g1_sites_from_a_retrieved_stream() {
    let dir = tempfile::tempdir().unwrap();
    let packets = csharp_retrieved_golden();
    let golden = std::fs::read_to_string(&packets).expect(
        "the C# golden is missing: regenerate it with \
         RVL_UPDATE_GOLDEN=1 cargo test -p rvl --test cli csindex_live_output",
    );
    // Every site record gets an --out row except server_entry registrations,
    // the emission_point and misuse_shape aggregates and unsized
    // constructions, which their own
    // lanes judge.
    let g1_sites = golden
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|p| {
            p.get("kind").is_none()
                && !matches!(
                    p["site_kind"].as_str(),
                    Some(
                        "server_entry" | "emission_point" | "misuse_shape" | "unsized_construction"
                    )
                )
        })
        .count();

    let out_path = dir.path().join("findings.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(csharp_seed_specs())
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {stdout}\n{stderr}"
    );

    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = rows["sites"].as_array().unwrap().clone();
    let g1 = verdicts_for(&rows, "Svc.cs");
    assert!(
        g1.iter().any(
            |(v, r)| v == "satisfies" && r.contains("client config System.Net.Http.HttpClient")
        ),
        "HttpClient's default whole-call Timeout must satisfy via the config spec: {g1:?}"
    );
    assert!(
        g1.iter()
            .any(|(v, r)| v == "violates" && r.contains("no bound anywhere")),
        "the deadline-less gRPC call must violate: {g1:?}"
    );
    assert!(
        g1.iter()
            .any(|(v, r)| v == "abstain" && r.contains("depends")),
        "the Kafka produce must abstain on the depends spec: {g1:?}"
    );
    // The route registration and the emission aggregates stay OUT of the G1
    // verdict rows (their lanes judge them).
    assert!(
        verdicts_for(&rows, "Server.cs:14").is_empty(),
        "a server_entry registration must not be judged as a client call: {rows:?}"
    );
    assert!(
        verdicts_for(&rows, "Emitters.cs").is_empty(),
        "an emission_point aggregate must not be judged as a client call: {rows:?}"
    );
    assert_eq!(
        rows.len(),
        g1_sites,
        "only the golden's G1 and job sites belong in --out: {rows:?}"
    );
    // The G4 swallow surfaces in the ladder, control-mapped and advisory.
    assert!(
        stdout.contains("emission.RC-027") && stdout.contains("swallow"),
        "the catch_clause swallow must surface under RC-027: {stdout}"
    );
}

/// The unsized-construction packets of the C# golden, by enclosing function.
/// Two packets in one function fail: the fixture has one construction each.
fn csharp_golden_unsized() -> std::collections::BTreeMap<String, serde_json::Value> {
    let golden = std::fs::read_to_string(csharp_retrieved_golden()).unwrap();
    let mut by_symbol = std::collections::BTreeMap::new();
    for packet in golden
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|p| p["site_kind"] == "unsized_construction")
    {
        let symbol = packet["symbol"].as_str().unwrap().to_string();
        assert!(
            by_symbol.insert(symbol.clone(), packet).is_none(),
            "two unsized packets for {symbol}: one per construction"
        );
    }
    by_symbol
}

/// C#, the unsized-construction inventory: csindex emits one packet per named
/// identity (a MemoryCache with no SizeLimit, Channel.CreateUnbounded,
/// File.ReadAllText and File.ReadAllBytes) with the fields the contract in
/// docs/retrievers.md requires, and no packet for the bounded form of each.
/// It reads the committed golden, which
/// `csindex_live_output_matches_the_committed_golden` binds to the helper.
#[test]
fn csindex_emits_one_unsized_packet_per_identity_and_none_for_a_bounded_form() {
    const CACHE: &str = "Microsoft.Extensions.Caching.Memory.MemoryCache";
    let sites = csharp_golden_unsized();
    // (enclosing function, client_type, func, bound_class)
    let want = [
        (
            "UnboundedChannel",
            "System.Threading.Channels.Channel.CreateUnbounded",
            "CreateUnbounded",
            "queue",
        ),
        (
            "WholeText",
            "System.IO.File.ReadAllText",
            "ReadAllText",
            "read",
        ),
        (
            "WholeBytes",
            "System.IO.File.ReadAllBytes",
            "ReadAllBytes",
            "read",
        ),
        ("UnsizedCache", CACHE, "MemoryCache", "cache"),
        ("NullLimitCache", CACHE, "MemoryCache", "cache"),
        ("WrappedCache", CACHE, "MemoryCache", "cache"),
        ("InjectedOptionsCache", CACHE, "MemoryCache", "cache"),
        ("RegisterUnsized", CACHE, "AddMemoryCache", "cache"),
        ("RegisterUntracked", CACHE, "AddMemoryCache", "cache"),
    ];
    let observed = |p: &serde_json::Value, name: &str| -> Option<(String, String)> {
        p["const_args"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["name"] == name)
            .map(|a| {
                (
                    a["value"].as_str().unwrap().to_string(),
                    a["how"].as_str().unwrap().to_string(),
                )
            })
    };
    for (symbol, client_type, func, class) in want {
        let p = sites
            .get(symbol)
            .unwrap_or_else(|| panic!("no unsized packet for {symbol}: {:?}", sites.keys()));
        assert_eq!(p["client_type"], client_type, "{symbol}");
        assert_eq!(p["func"], func, "{symbol}");
        assert_eq!(
            observed(p, "bound_class"),
            Some((class.to_string(), "aggregate".to_string())),
            "{symbol}"
        );
        assert_eq!(p["packet_schema"], 2, "{symbol}");
        assert_eq!(p["lang"], "csharp", "{symbol}");
        assert_eq!(p["file_path"], "Bounds.cs", "{symbol}");
        assert_eq!(p["provenance"]["client_type_resolved"], true, "{symbol}");
        assert!(
            p["snippet"].as_str().unwrap().contains(func),
            "{symbol}: the snippet is the construction: {p}"
        );
        assert_eq!(
            p["site_key"].as_str().unwrap(),
            format!("Bounds.cs:{}:{client_type}:{func}", p["line_number"]),
            "{symbol}"
        );
    }
    // The bounded form of each identity: a channel with a capacity, a read
    // through a stream, and a cache whose options carry a SizeLimit (in the
    // initializer, on the options object, or in the registration lambda).
    assert_eq!(
        sites.keys().map(String::as_str).collect::<Vec<_>>(),
        {
            let mut names: Vec<&str> = want.iter().map(|w| w.0).collect();
            names.sort_unstable();
            names
        },
        "BoundedChannel, StreamedRead, SizedCache, LaterSizedCache and RegisterSized \
         must give no packet"
    );

    // What the packet says it saw. SizeLimit = null is a value, not a bound.
    assert_eq!(
        observed(&sites["NullLimitCache"], "SizeLimit"),
        Some(("null".to_string(), "literal".to_string()))
    );
    // An option that is not a constant is a name: its source text.
    assert_eq!(
        observed(&sites["WrappedCache"], "ExpirationScanFrequency"),
        Some(("ScanEvery".to_string(), "name".to_string()))
    );
    assert_eq!(
        observed(&sites["RegisterUntracked"], "TrackStatistics"),
        Some(("true".to_string(), "literal".to_string()))
    );
    // Options the function cannot see: the scanner abstains on bound_opaque.
    assert_eq!(
        observed(&sites["InjectedOptionsCache"], "bound_opaque"),
        Some(("options".to_string(), "aggregate".to_string()))
    );
    for symbol in ["UnsizedCache", "RegisterUnsized", "UnboundedChannel"] {
        assert_eq!(
            sites[symbol]["const_args"].as_array().unwrap().len(),
            1,
            "{symbol} has nothing to observe but its class: {}",
            sites[symbol]
        );
    }
}

/// C#, the Rust half of the same lane: the seed construction-bound specs judge
/// the golden's packets on `client_type` and class, with no dotnet SDK.
#[test]
fn scan_surfaces_csharp_unsized_constructions_from_the_golden() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(csharp_retrieved_golden())
        .arg("--specs-file")
        .arg(construction_bound_seed_specs())
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("unsized.queue") && stdout.contains("1 of 1 queue(s)"),
        "Channel.CreateUnbounded is the unbounded queue: {stdout}"
    );
    assert!(
        stdout.contains("unsized.read") && stdout.contains("2 of 2 whole-body read(s)"),
        "File.ReadAllText and File.ReadAllBytes are the whole-file reads: {stdout}"
    );
    // Six cache packets: five with no SizeLimit in scope, and one whose
    // options are injected, on which the scanner abstains.
    assert!(
        stdout.contains("unsized.cache") && stdout.contains("5 of 6 cache(s)"),
        "the injected-options cache is not a finding: {stdout}"
    );
}

/// Build csindex with the dotnet SDK, or skip (returns None) when the SDK or
/// its NuGet restore (Roslyn) is unavailable — matching the tsindex
/// "run npm install first" skip convention.
///
/// RVL_TEST_DOTNET_BUILD_TIMEOUT_SECS overrides the default of 600 s; a cold
/// NuGet restore plus Release build takes about a minute.
fn build_csindex(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let secs = std::env::var("RVL_TEST_DOTNET_BUILD_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600);
    build_csindex_with(
        std::ffi::OsStr::new("dotnet"),
        dir,
        std::time::Duration::from_secs(secs),
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

/// `build_csindex` with the dotnet program and the bound as parameters, so a
/// fake dotnet can prove the bound. Ok(None) is a skip, Err is a failure.
///
/// What each measure is for:
/// * The project is copied into `dir` and built there. Test binaries from
///   several worktrees run at once and otherwise all restore and compile
///   into the same helpers/csindex/obj.
/// * --disable-build-servers, -nodeReuse:false and UseSharedCompilation=false
///   stop the build from handing work to, or waiting on, a Roslyn compiler
///   server or MSBuild node that outlives it and is shared with other runs.
/// * Output goes to files, not pipes, and the build runs in its own process
///   group that is killed whole on timeout, so no descendant can keep the
///   test waiting.
fn build_csindex_with(
    dotnet: &std::ffi::OsStr,
    dir: &std::path::Path,
    timeout: std::time::Duration,
) -> Result<Option<std::path::PathBuf>, String> {
    match run_bounded(
        std::process::Command::new(dotnet).arg("--version"),
        dir,
        "dotnet-version",
        std::time::Duration::from_secs(60),
    ) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // CI provisions the SDK, so there a missing one is a broken
            // runner, not a skip: the C# lane is the one whose green skip hid
            // a helper that could not compile.
            if std::env::var_os("CI").is_some() {
                return Err("no dotnet SDK under CI: the C# live tests cannot run".to_string());
            }
            rvl_testgate::skip("csindex e2e", "no dotnet SDK (set CI=1 to make this fatal)");
            return Ok(None);
        }
        Err(e) => return Err(format!("`dotnet --version` did not run: {e}")),
        Ok(None) => return Err("`dotnet --version` timed out after 60s".to_string()),
        Ok(Some(_)) => {}
    }

    let src = dir.join("csindex-src");
    std::fs::create_dir_all(&src).map_err(|e| format!("create {src:?}: {e}"))?;
    for entry in std::fs::read_dir(helpers_dir().join("csindex")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            std::fs::copy(&path, src.join(path.file_name().unwrap()))
                .map_err(|e| format!("copy {path:?}: {e}"))?;
        }
    }
    let out_dir = dir.join("csindex-build");
    let args: [&std::ffi::OsStr; 8] = [
        "build".as_ref(),
        "-c".as_ref(),
        "Release".as_ref(),
        "--disable-build-servers".as_ref(),
        "-nodeReuse:false".as_ref(),
        "-p:UseSharedCompilation=false".as_ref(),
        "-o".as_ref(),
        out_dir.as_os_str(),
    ];
    let shown = format!(
        "{} {} (in {})",
        dotnet.to_string_lossy(),
        args.map(|a| a.to_string_lossy().into_owned()).join(" "),
        src.display()
    );
    let mut cmd = std::process::Command::new(dotnet);
    cmd.args(args)
        .current_dir(&src)
        .env("MSBUILDDISABLENODEREUSE", "1")
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .env("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1");
    let (status, output) = match run_bounded(&mut cmd, dir, "dotnet-build", timeout) {
        Ok(Some(done)) => done,
        Ok(None) => {
            return Err(format!(
                "csindex build timed out after {timeout:?} and was killed: {shown}"
            ))
        }
        Err(e) => return Err(format!("csindex build did not start: {shown}: {e}")),
    };
    if !status.success() {
        // NU1301: NuGet could not reach its feed, so Roslyn was never
        // restored. That is the environment (no network, cold cache), not our
        // helper, so it is a skip like a missing SDK.
        if output.contains("NU1301") {
            // Under CI the feed is part of the runner, so this is fatal there
            // for the same reason a missing SDK is.
            if std::env::var_os("CI").is_some() {
                return Err(format!(
                    "NuGet restore could not reach its feed (NU1301) under CI: {shown}\n{output}"
                ));
            }
            rvl_testgate::skip(
                "csindex e2e",
                "NuGet restore could not reach its feed (NU1301); \
                 run `make helpers-csindex` once with network to fill the cache",
            );
            return Ok(None);
        }
        // The SDK being absent is a skip (handled above); the SDK being
        // present while OUR helper fails to compile is a defect. This exact
        // branch hid four CS0103 errors through an entire work,
        // because a green skip reads identically to a green pass.
        return Err(format!("csindex failed to build: {shown}\n{output}"));
    }
    let dll = out_dir.join("csindex.dll");
    if dll.is_file() {
        Ok(Some(dll))
    } else {
        Err(format!(
            "csindex built but produced no csindex.dll at {out_dir:?}"
        ))
    }
}

/// Run `cmd` to completion or until `timeout`, with stdout and stderr in
/// files under `dir` named after `tag`. Ok(Some) carries the exit status and
/// the combined output; Ok(None) is a timeout, after which the command's
/// whole process group has been killed.
fn run_bounded(
    cmd: &mut std::process::Command,
    dir: &std::path::Path,
    tag: &str,
    timeout: std::time::Duration,
) -> std::io::Result<Option<(std::process::ExitStatus, String)>> {
    let out_path = dir.join(format!("{tag}.stdout"));
    let err_path = dir.join(format!("{tag}.stderr"));
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::fs::File::create(&out_path)?)
        .stderr(std::fs::File::create(&err_path)?);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(cmd, 0);
    let mut child = cmd.spawn()?;
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if std::time::Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let Some(status) = status else {
        // Kill the whole group before reaping the leader, so its pid (the
        // group id) cannot have been reused by an unrelated process.
        #[cfg(unix)]
        let group_killed = kill_process_group(child.id());
        let _ = child.kill();
        let _ = child.wait();
        #[cfg(unix)]
        if let Err(e) = group_killed {
            panic!("{tag} timed out and its process group could not be killed: {e}");
        }
        return Ok(None);
    };
    let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap_or_default();
    Ok(Some((
        status,
        format!("{}{}", read(&out_path), read(&err_path)),
    )))
}

/// SIGKILL every process in group `pgid` with killpg(2). Not by running
/// `kill`: a slim image has no kill binary, and a group kill that silently
/// did nothing left the build's children running with the cause hidden.
/// ESRCH (no such group, so nothing left to kill) is success; any other
/// failure is an error.
#[cfg(unix)]
fn kill_process_group(pgid: u32) -> std::io::Result<()> {
    let pgid = libc::pid_t::try_from(pgid).map_err(std::io::Error::other)?;
    // SAFETY: killpg takes two integers and touches no memory of ours.
    if unsafe { libc::killpg(pgid, libc::SIGKILL) } == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(std::io::Error::new(
        err.kind(),
        format!("killpg({pgid}, SIGKILL): {err}"),
    ))
}

/// Set in the child run of the test below, which is the one that holds the
/// assertions; the parent run only clears PATH for it.
const NO_KILL_ON_PATH_CHILD: &str = "RVL_TEST_NO_KILL_ON_PATH_CHILD";

/// run_bounded's group kill must not depend on a `kill` binary. The test
/// binary runs itself again with PATH empty, so no `kill` can be found; in
/// that run a bounded command times out with a grandchild sleeping in its
/// group, and the grandchild must be gone afterwards.
#[cfg(unix)]
#[test]
fn run_bounded_kills_the_group_with_no_kill_binary_on_path() {
    const NAME: &str = "run_bounded_kills_the_group_with_no_kill_binary_on_path";
    let Some(sleep) = std::env::var_os(NO_KILL_ON_PATH_CHILD) else {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let sleep = std::env::split_paths(&path)
            .map(|d| d.join("sleep"))
            .find(|p| p.is_file())
            .expect("this test machine has no `sleep` on PATH");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(NO_KILL_ON_PATH_CHILD, &sleep)
            .env("PATH", "")
            .output()
            .expect("rerun the test binary");
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "the PATH-less run failed:\n{all}");
        assert!(
            all.contains("1 passed"),
            "the PATH-less run ran no test:\n{all}"
        );
        return;
    };
    assert_eq!(std::env::var_os("PATH").as_deref(), Some("".as_ref()));

    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("sleeper.pid");
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.args(["-c", r#""$0" 600 & echo $! > "$1"; wait"#])
        .arg(&sleep)
        .arg(&pid_file);
    let ran = run_bounded(
        &mut cmd,
        dir.path(),
        "sleeper",
        std::time::Duration::from_secs(1),
    )
    .expect("the bounded command must start");
    assert!(ran.is_none(), "a command that sleeps 600s must time out");

    let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let gone_by = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let gone = loop {
        // SAFETY: signal 0 only checks that the pid exists.
        if unsafe { libc::kill(pid, 0) } != 0 {
            break std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        }
        if std::time::Instant::now() >= gone_by {
            break false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(gone, "the grandchild {pid} must be killed with its group");
}

/// A dotnet build that never ends must fail the test within the bound, name
/// the build command, and leave nothing running. The fake dotnet
/// answers `--version` and then sleeps in a CHILD on `build`, the way a
/// compiler server or MSBuild node outlives the process the test started:
/// killing only the direct child would leave that sleeper holding the pipes.
#[cfg(unix)]
#[test]
fn csindex_build_that_never_ends_fails_within_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("sleeper.pid");
    let fake = dir.path().join("dotnet");
    rvl_testgate::write_executable(
        &fake,
        &format!(
            "#!/bin/sh\n\
             if [ \"$1\" = --version ]; then echo 8.0.0; exit 0; fi\n\
             sleep 600 &\n\
             echo $! > '{}'\n\
             wait\n",
            pid_file.display()
        ),
    );

    let bound = std::time::Duration::from_secs(3);
    let start = std::time::Instant::now();
    let err = build_csindex_with(fake.as_os_str(), dir.path(), bound)
        .expect_err("a build that never ends must fail, not pass or skip");
    let elapsed = start.elapsed();

    assert!(
        elapsed < bound + std::time::Duration::from_secs(10),
        "the build must fail at the bound ({bound:?}), took {elapsed:?}"
    );
    assert!(
        err.contains("timed out") && err.contains(&format!("{} build -c Release", fake.display())),
        "the failure must say it timed out and name the build command: {err}"
    );
    let sleeper = std::fs::read_to_string(&pid_file).unwrap();
    let proc_dir = std::path::Path::new("/proc").join(sleeper.trim());
    if std::path::Path::new("/proc/self").exists() {
        let gone_by = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while proc_dir.exists() && std::time::Instant::now() < gone_by {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            !proc_dir.exists(),
            "the build's own children must be killed on timeout, {} still runs",
            sleeper.trim()
        );
    }
}

/// Run csindex over its fixture and return the JSONL stream it emits. The
/// snapshot name is fixed, so the stream is byte-stable across machines.
fn csindex_retrieve_fixture(csindex_dll: &std::path::Path) -> String {
    let out = std::process::Command::new("dotnet")
        .arg(csindex_dll)
        .args(["--retrieve", "--root"])
        .arg(helper_fixture("csindex"))
        .args(["--name", "fx"])
        .output()
        .expect("failed to run csindex");
    assert!(
        out.status.success(),
        "csindex --retrieve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("csindex emitted non-UTF-8")
}

/// The committed C# golden IS csindex's behaviour: a live run over the
/// fixture must reproduce it byte for byte. This is what binds the
/// no-SDK contract test above to the helper it stands in for. After an
/// intended csindex change, regenerate with
/// `RVL_UPDATE_GOLDEN=1 cargo test -p rvl --test cli csindex_live_output`
/// and review the diff like code.
#[test]
fn csindex_live_output_matches_the_committed_golden() {
    let dir = tempfile::tempdir().unwrap();
    let Some(csindex_dll) = build_csindex(dir.path()) else {
        return;
    };
    let live = csindex_retrieve_fixture(&csindex_dll);
    let golden_path = csharp_retrieved_golden();
    if std::env::var_os("RVL_UPDATE_GOLDEN").is_some() {
        std::fs::write(&golden_path, &live).unwrap();
        return;
    }
    let golden = std::fs::read_to_string(&golden_path).unwrap_or_default();
    if live == golden {
        return;
    }
    let first_diff = live
        .lines()
        .zip(golden.lines())
        .position(|(l, g)| l != g)
        .unwrap_or_else(|| live.lines().count().min(golden.lines().count()));
    panic!(
        "csindex's live output has drifted from {golden_path:?} at line {}:\n  live:   {}\n  golden: {}\n\
         If the csindex change is intended, regenerate with \
         RVL_UPDATE_GOLDEN=1 cargo test -p rvl --test cli csindex_live_output",
        first_diff + 1,
        live.lines().nth(first_diff).unwrap_or("<end of stream>"),
        golden.lines().nth(first_diff).unwrap_or("<end of stream>"),
    );
}

/// C#, misuse shapes: csindex over `testdata/fixture_misuse` emits one
/// `misuse_shape` aggregate per (function, class, identity), with the fields
/// the contract in docs/retrievers.md requires, and nothing for the bounded
/// form of each shape.
#[test]
fn csindex_emits_one_misuse_packet_per_identity() {
    let dir = tempfile::tempdir().unwrap();
    let Some(csindex_dll) = build_csindex(dir.path()) else {
        return;
    };
    let fixture = helper_fixture("csindex").with_file_name("fixture_misuse");
    let out = std::process::Command::new("dotnet")
        .arg(&csindex_dll)
        .args(["--retrieve", "--root"])
        .arg(&fixture)
        .args(["--name", "fx"])
        .output()
        .expect("failed to run csindex");
    assert!(
        out.status.success(),
        "csindex --retrieve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let packets: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let const_arg = |p: &serde_json::Value, name: &str| -> String {
        p["const_args"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["name"] == name && a["how"] == "aggregate")
            .unwrap_or_else(|| panic!("no aggregate const_arg {name}: {p}"))["value"]
            .as_str()
            .unwrap()
            .to_string()
    };
    // (symbol, class, identity) -> (packet, count)
    let mut shapes = std::collections::BTreeMap::new();
    for p in &packets {
        if p["site_kind"] != "misuse_shape" {
            continue;
        }
        let key = (
            p["symbol"].as_str().unwrap().to_string(),
            const_arg(p, "misuse_class"),
            p["client_type"].as_str().unwrap().to_string(),
        );
        let count: u32 = const_arg(p, "misuse_count").parse().unwrap();
        assert!(
            shapes.insert(key.clone(), (p.clone(), count)).is_none(),
            "one packet per key: {key:?}"
        );
    }

    let task = "System.Threading.Tasks.Task";
    let expected: [(&str, &str, String, &str, u32); 7] = [
        (
            "CatchesRoot",
            "overbroad_catch",
            "System.Exception".into(),
            "catch",
            2,
        ),
        ("CatchesBare", "overbroad_catch", "bare".into(), "catch", 1),
        // ImplicitUsings.cs has no `using System;`: the root type is read
        // from its written name, in the low-confidence tier.
        (
            "CatchesUnresolvedRoot",
            "overbroad_catch",
            "System.Exception".into(),
            "catch",
            1,
        ),
        (
            "WaitsOnResult",
            "sync_over_async",
            format!("{task}.Result"),
            "Result",
            2,
        ),
        (
            "WaitsOnWait",
            "sync_over_async",
            format!("{task}.Wait"),
            "Wait",
            1,
        ),
        (
            "WaitsOnGetResult",
            "sync_over_async",
            format!("{task}.GetAwaiter.GetResult"),
            "GetResult",
            2,
        ),
        (
            "WaitsOnValueTask",
            "sync_over_async",
            "System.Threading.Tasks.ValueTask.Result".into(),
            "Result",
            1,
        ),
    ];
    for (symbol, class, identity, func, count) in &expected {
        let key = (symbol.to_string(), class.to_string(), identity.clone());
        let (p, got) = shapes
            .get(&key)
            .unwrap_or_else(|| panic!("no packet for {key:?}; have {:?}", shapes.keys()));
        assert_eq!(got, count, "misuse_count of {key:?}");
        assert_eq!(p["func"], *func, "{p}");
        assert_eq!(p["packet_schema"], 2, "{p}");
        assert_eq!(p["lang"], "csharp", "{p}");
        let unresolved = *symbol == "CatchesUnresolvedRoot";
        let file = if unresolved {
            "ImplicitUsings.cs"
        } else {
            "Shapes.cs"
        };
        assert_eq!(p["file_path"], file, "{p}");
        assert_eq!(p["enclosing_function_body"], "", "no body on an aggregate");
        assert_eq!(p["provenance"]["client_type_resolved"], !unresolved, "{p}");
        let line = p["line_number"].as_u64().unwrap();
        assert_eq!(
            p["site_key"],
            format!("{file}:{line}:{identity}:{func}"),
            "{p}"
        );
    }
    // The line and the snippet are those of the FIRST occurrence.
    let (root, _) = &shapes[&(
        "CatchesRoot".to_string(),
        "overbroad_catch".to_string(),
        "System.Exception".to_string(),
    )];
    assert_eq!(root["line_number"], 48, "{root}");
    let (result, _) = &shapes[&(
        "WaitsOnResult".to_string(),
        "sync_over_async".to_string(),
        format!("{task}.Result"),
    )];
    assert_eq!(result["snippet"], "task.Result", "{result}");

    // Nothing else: the bounded form of each shape, a handler that throws
    // again, the emission lane's swallow, a narrow type that does not
    // resolve, and the same member names on a type that is not a task emit
    // no misuse packet.
    assert_eq!(
        shapes.len(),
        expected.len(),
        "unexpected misuse packets: {:?}",
        shapes.keys()
    );
    // The swallow rides the stream once, as the emission lane's aggregate.
    let swallows = packets
        .iter()
        .filter(|p| {
            p["site_kind"] == "emission_point"
                && p["symbol"] == "Swallows"
                && p["client_type"] == "catch_clause"
        })
        .count();
    assert_eq!(swallows, 1);
}

/// C#, live end to end: csindex retrieves the fixture (Roslyn engine), and
/// the seed specs decide the same three shapes the golden-stream test pins,
/// plus the catch_clause swallow from the fixture's emitters.
#[test]
fn scan_decides_csharp_sites_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let Some(csindex_dll) = build_csindex(dir.path()) else {
        return;
    };
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(helper_fixture("csindex"))
        .arg("--specs-file")
        .arg(csharp_seed_specs())
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CSINDEX", &csindex_dll)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        out.status.success() || out.status.code() == Some(1),
        "scan errored: {stdout}\n{stderr}"
    );
    let rows: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = rows["sites"].as_array().unwrap().clone();
    let g1 = verdicts_for(&rows, "Svc.cs");
    assert!(
        g1.iter().any(
            |(v, r)| v == "satisfies" && r.contains("client config System.Net.Http.HttpClient")
        ),
        "the fixture's HttpClient call must satisfy: {g1:?}"
    );
    assert!(
        g1.iter()
            .any(|(v, r)| v == "violates" && r.contains("no bound anywhere")),
        "the fixture's deadline-less gRPC call must violate: {g1:?}"
    );
    assert!(
        g1.iter()
            .any(|(v, r)| v == "abstain" && r.contains("depends")),
        "the fixture's Kafka produce must abstain: {g1:?}"
    );
    assert!(
        stdout.contains("emission.RC-027") && stdout.contains("swallow"),
        "the fixture's swallowing catch must surface under RC-027: {stdout}"
    );
}

// --- the shape-only report on the wire ---

/// A surface the scanned repository declares itself (`provenance.api_in_repo`)
/// stays out of the report payload, with its count stated, and so does a site
/// whose client type never resolved. The human view says both.
#[test]
fn report_leaves_out_repo_internal_and_unresolved_surfaces_and_counts_them() {
    let dir = tempfile::tempdir().unwrap();
    let (packets_path, specs) = write_scan_fixtures(dir.path());
    let src = dir.path().join("svc").join("unknown.go");
    let mut stream = std::fs::read_to_string(&packets_path).unwrap();
    for (line, client_type, in_repo) in [
        (31, "example.com/shop/internal/ledger.Writer", true),
        (32, "example.com/shop/internal/ledger.Writer", true),
        (33, "", false),
    ] {
        stream.push_str(
            &serde_json::json!({
                "snapshot_id": "fixture",
                "file_path": src.to_str().unwrap(),
                "line_number": line,
                "func": "Post",
                "client_type": client_type,
                "snippet": "w.Post(e)",
                "lang": "go",
                "provenance": {"api_in_repo": in_repo},
            })
            .to_string(),
        );
        stream.push('\n');
    }
    std::fs::write(&packets_path, stream).unwrap();

    let run = |extra: &[&str]| {
        let out = bin()
            .args(["report", "--retrieved"])
            .arg(&packets_path)
            .arg("--specs-file")
            .arg(&specs)
            .args(extra)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success(), "report failed: {stdout}");
        stdout
    };

    let json = run(&["--json"]);
    let payload: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(payload["repo_internal_surfaces"], 1, "{json}");
    assert_eq!(payload["repo_internal_sites"], 2, "{json}");
    assert_eq!(payload["unresolved_sites"], 1, "{json}");
    let surfaces = payload["surfaces"].as_array().unwrap();
    assert_eq!(surfaces.len(), 1, "only the dependency surface: {json}");
    assert_eq!(surfaces[0]["client_type"], "x.Unknown");
    assert!(
        !json.contains("example.com/shop"),
        "a repo-internal name left the machine: {json}"
    );

    let human = run(&[]);
    assert!(
        human.contains("1 repo-internal surface(s) at 2 site(s)"),
        "{human}"
    );
    assert!(
        human.contains("1 site(s) whose client type did not resolve"),
        "{human}"
    );
    assert!(!human.contains("example.com/shop"), "{human}");
}

/// `rvl report --queue` lists every finding with no spec, with its computed
/// quadrant and lane. A surface the repository declares itself is named here,
/// as deterministic and not transferable, and routed to no spec lane.
#[test]
fn report_queue_shows_the_quadrant_and_lane_of_every_unknown_finding() {
    let dir = tempfile::tempdir().unwrap();
    let (packets_path, specs) = write_scan_fixtures(dir.path());
    let src = dir.path().join("svc").join("unknown.go");
    let mut stream = std::fs::read_to_string(&packets_path).unwrap();
    for (line, func, client_type, in_repo) in [
        (31, "newIPQueue", "example.com/broker/server", true),
        (32, "newIPQueue", "example.com/broker/server", true),
        (33, "post", "", false),
        (34, "push", "invalid type", true),
    ] {
        stream.push_str(
            &serde_json::json!({
                "snapshot_id": "fixture",
                "file_path": src.to_str().unwrap(),
                "line_number": line,
                "func": func,
                "client_type": client_type,
                "snippet": "q := newIPQueue(s)",
                "lang": "go",
                "provenance": {"api_in_repo": in_repo},
            })
            .to_string(),
        );
        stream.push('\n');
    }
    std::fs::write(&packets_path, stream).unwrap();

    let run = |extra: &[&str]| {
        bin()
            .args(["report", "--retrieved"])
            .arg(&packets_path)
            .arg("--specs-file")
            .arg(&specs)
            .args(extra)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl")
    };

    let out = run(&["--queue", "--json"]);
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "report --queue failed: {json}");
    let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(doc["local_only"], true, "{json}");
    let entries = doc["entries"].as_array().unwrap();
    let routed: Vec<(&str, &str, u64, &str, &str)> = entries
        .iter()
        .map(|e| {
            (
                e["client_type"].as_str().unwrap(),
                e["method"].as_str().unwrap(),
                e["site_count"].as_u64().unwrap(),
                e["routing"]["quadrant"].as_str().unwrap(),
                e["routing"]["lane"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        routed,
        vec![
            (
                "x.Unknown",
                "Mystery",
                1,
                "deterministic_transferable",
                "api_spec"
            ),
            (
                "example.com/broker/server",
                "newIPQueue",
                2,
                "deterministic_not_transferable",
                "agent"
            ),
            ("", "post", 1, "transferable_not_deterministic", "agent"),
            ("invalid type", "push", 1, "neither", "agent"),
        ],
        "{json}"
    );
    assert_eq!(entries[1]["routing"]["deterministic"], true);
    assert_eq!(entries[1]["routing"]["transferable"], false);

    let out = run(&["--queue"]);
    let human = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "{human}");
    let row = |needle: &str| {
        human
            .lines()
            .find(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no {needle} row in {human}"))
    };
    let internal = row("example.com/broker/server.newIPQueue");
    assert!(
        internal.contains("yes") && internal.contains("no") && internal.contains("agent"),
        "{internal}"
    );
    assert!(
        row("x.Unknown.Mystery").contains("API spec (G1)"),
        "{human}"
    );
    assert!(row("(unresolved).post").contains("agent"), "{human}");
    assert!(
        human.contains("4 finding(s) with no spec: 1 to the API spec lane (G1), 3 to no spec."),
        "{human}"
    );
    assert!(human.contains("not the report payload"), "{human}");

    // The queue is not the payload, so it cannot be written as one.
    let out = run(&["--queue", "--out", "payload.json"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "--queue with --out is a usage error"
    );
}

/// `rvl report --combine` reads one payload per repository and ranks by how
/// many repositories have a surface, before how many sites.
#[test]
fn report_combine_ranks_surfaces_by_how_many_reports_have_them() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    std::fs::write(
        &a,
        r#"{"unresolved_sites":2,"repo_internal_surfaces":3,"repo_internal_sites":9,
            "scanner_version":"1.0.0","surfaces":[
            {"client_type":"vendor/big.Client","method":"Call","lang":"go","site_count":500},
            {"client_type":"net/http.Client","method":"Do","lang":"go","site_count":2}]}"#,
    )
    .unwrap();
    // No counts at all: a payload from before the counts existed still reads.
    std::fs::write(
        &b,
        r#"{"scanner_version":"0.9.0","surfaces":[
            {"client_type":"net/http.Client","method":"Do","lang":"go","site_count":1}]}"#,
    )
    .unwrap();
    let combined_path = dir.path().join("combined.json");

    let out = bin()
        .args(["report", "--json", "--out"])
        .arg(&combined_path)
        .arg("--combine")
        .arg(&a)
        .arg(&b)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "combine failed: {stdout} {stderr}");
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["reports"], 2);
    assert_eq!(v["unresolved_sites"], 2);
    assert_eq!(v["repo_internal_surfaces"], 3);
    assert_eq!(v["repo_internal_sites"], 9);
    assert_eq!(v["surfaces"][0]["client_type"], "net/http.Client");
    assert_eq!(v["surfaces"][0]["repo_count"], 2);
    assert_eq!(v["surfaces"][0]["site_count"], 3);
    assert_eq!(v["surfaces"][1]["client_type"], "vendor/big.Client");
    assert_eq!(v["surfaces"][1]["repo_count"], 1);
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&combined_path).unwrap()).unwrap();
    assert_eq!(written, v, "--out writes what --json prints");

    let out = bin()
        .args(["report", "--combine"])
        .arg(&a)
        .arg(&b)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let human = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "{human}");
    let shared = human.find("net/http.Client.Do").expect("shared surface");
    let big = human.find("vendor/big.Client.Call").expect("big surface");
    assert!(shared < big, "the shared surface is listed first: {human}");
    assert!(
        human.contains("2 unknown API surface(s), 1 in more than one report."),
        "{human}"
    );
    assert!(
        human.contains("3 repo-internal surface(s) at 9 site(s)"),
        "{human}"
    );
}

/// A combine input that is not a report payload fails the command and names
/// the file. Skipping it would lower every count without saying so.
#[test]
fn report_combine_refuses_an_input_that_is_not_a_report_payload() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.json");
    let bad = dir.path().join("bad.json");
    std::fs::write(&good, r#"{"scanner_version":"1.0.0","surfaces":[]}"#).unwrap();
    std::fs::write(&bad, "not json").unwrap();
    for second in [bad.clone(), dir.path().join("missing.json")] {
        let out = bin()
            .args(["report", "--combine"])
            .arg(&good)
            .arg(&second)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!out.status.success(), "must fail: {stderr}");
        assert!(
            stderr.contains(second.file_name().unwrap().to_str().unwrap()),
            "the error names the file: {stderr}"
        );
        assert!(out.stdout.is_empty(), "no partial ranking is printed");
    }
}

/// End to end through the real binary: the report payload names the language
/// each surface was written in, and a shape seen in TWO languages names
/// NEITHER. Unit tests cover the fold; this covers the plumbing — the language
/// has to survive packet parse, propagation, and serialization to be worth
/// anything, and none of that is exercised by testing `build_report` directly.
///
/// It is also the end-to-end privacy audit: the fixture's packets carry real
/// snippets and real absolute file paths, and neither may appear in the payload.
#[test]
fn report_payload_names_each_surface_language_and_never_carries_source() {
    let dir = tempfile::tempdir().unwrap();
    let (packets_path, specs) = write_scan_fixtures(dir.path());

    // Two sites, one shape, two languages: an unresolved receiver emits a bare
    // `HttpClient` in both C# and Java.
    let mixed_src = dir.path().join("Svc.cs");
    std::fs::write(&mixed_src, "class Svc { void M() { c.SendThing(r); } }\n").unwrap();
    let mut stream = std::fs::read_to_string(&packets_path).unwrap();
    for lang in ["csharp", "java"] {
        stream.push_str(
            &serde_json::json!({
                "snapshot_id": "fixture",
                "file_path": mixed_src.to_str().unwrap(),
                "line_number": 30,
                "func": "SendThing",
                "client_type": "HttpClient",
                "snippet": "c.SendThing(r)",
                "lang": lang,
            })
            .to_string(),
        );
        stream.push('\n');
    }
    std::fs::write(&packets_path, stream).unwrap();

    let out = bin()
        .args(["report", "--retrieved"])
        .arg(&packets_path)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--json")
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "report failed: {stdout} {stderr}");

    let payload: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let surfaces = payload["surfaces"].as_array().unwrap();
    let find = |ct: &str| {
        surfaces
            .iter()
            .find(|s| s["client_type"] == ct)
            .unwrap_or_else(|| panic!("{ct} missing from the payload: {stdout}"))
    };

    // The spec'd pgx call is DECIDED and never reported; the unknown Go call is.
    let unknown = find("x.Unknown");
    assert_eq!(unknown["lang"], "go", "a Go surface must say so: {stdout}");
    assert_eq!(unknown["site_count"], 1);

    // Two languages, one shape: still ONE surface, and it names neither.
    let mixed = find("HttpClient");
    assert_eq!(
        mixed["lang"], "",
        "a shape seen in two languages must claim neither: {stdout}"
    );
    assert_eq!(mixed["site_count"], 2, "both sites still count: {stdout}");

    // The privacy contract, on the real payload: no snippets, no paths.
    assert!(
        !stdout.contains("u.Mystery()") && !stdout.contains("c.SendThing(r)"),
        "a snippet leaked into the report payload: {stdout}"
    );
    assert!(
        !stdout.contains("unknown.go") && !stdout.contains("Svc.cs"),
        "a file path leaked into the report payload: {stdout}"
    );
}

// --- generated-code exclusion ---

/// A Go mini-repo: one hand-written file and one that declares itself generated.
fn repo_with_a_generated_file(root: &std::path::Path) {
    let w = |rel: &str, body: &str| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    w("go.mod", "module example.com/svc\n\ngo 1.22\n");
    w(
        "handler.go",
        "package svc\n\nimport \"net/http\"\n\nfunc Get() {\n\thttp.Get(\"http://x\")\n}\n",
    );
    w(
        "api.pb.go",
        "// Code generated by protoc-gen-go. DO NOT EDIT.\n// source: api.proto\n\n\
         package svc\n\nimport \"net/http\"\n\nfunc Gen() {\n\thttp.Get(\"http://y\")\n}\n",
    );
}

#[test]
fn generated_files_are_excluded_and_the_exclusion_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    repo_with_a_generated_file(&repo);
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let out = bin()
        .arg("scan")
        .arg(&repo)
        // Any seed corpus will do: the exclusion is reported in coverage,
        // whatever the specs judge.
        .arg("--specs-file")
        .arg(misuse_seed_specs())
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let text = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        scan_reached_a_verdict(&out),
        "the scan must reach a verdict with goindex built here: {text}\n{stderr}"
    );
    assert!(
        text.contains("languages: Go 1 sites"),
        "the Go lane must scan the one hand-written file: {text}\n{stderr}"
    );
    assert!(
        text.contains("machine-generated file"),
        "the exclusion must be reported, never silent: {text}"
    );
}

#[test]
fn a_generated_banner_is_matched_by_evidence_not_by_path() {
    // The banner decides, so a file named like generated code but written by
    // hand is still scanned, and a plainly-named file that declares itself
    // generated is still excluded. Path rules would get both backwards.
    let dir = tempfile::tempdir().unwrap();
    let w = |rel: &str, body: &str| {
        let p = dir.path().join("repo").join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    w("go.mod", "module example.com/svc\n\ngo 1.22\n");
    // Hand-written, despite living in a directory called proto.
    w(
        "proto/handler.go",
        "package proto\n\nimport \"net/http\"\n\nfunc A() {\n\thttp.Get(\"http://x\")\n}\n",
    );
    let Some(goindex_bin) = build_goindex(dir.path()) else {
        return;
    };
    let out = bin()
        .arg("scan")
        .arg(dir.path().join("repo"))
        // Any seed corpus will do: the exclusion is reported in coverage,
        // whatever the specs judge.
        .arg("--specs-file")
        .arg(misuse_seed_specs())
        .env("RVL_GOINDEX", &goindex_bin)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let text = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        scan_reached_a_verdict(&out),
        "the scan must reach a verdict with goindex built here: {text}\n{stderr}"
    );
    assert!(
        text.contains("languages: Go 1 sites"),
        "the Go lane must scan the one hand-written file: {text}\n{stderr}"
    );
    assert!(
        !text.contains("machine-generated file"),
        "a hand-written file under proto/ must not be excluded: {text}"
    );
}

// --- test-path exclusion ---

/// A Python mini-repo: one production file and one test file making the same
/// unbounded `requests.get` call, so each is a violating site if scanned.
fn repo_with_a_test_file(root: &std::path::Path) {
    let w = |rel: &str, body: &str| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    w(
        "svc/app.py",
        "import requests\n\n\ndef fetch():\n    return requests.get(\"https://x\", timeout=None)\n",
    );
    w(
        "tests/test_app.py",
        "import requests\n\n\ndef test_fetch():\n    return requests.get(\"https://y\", timeout=None)\n",
    );
}

/// Scan `root` on the live Python lane with the seed specs, returning the
/// ladder text and the `--out` document. `None` when python3 is absent.
fn scan_python_repo(
    root: &std::path::Path,
    extra: &[&str],
) -> Option<(String, String, serde_json::Value)> {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip("scan_python_repo", "no python3");
        return None;
    }
    let out_path = root.join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(root)
        .args(extra)
        .arg("--specs-file")
        .arg(sentinel_seed_specs())
        .arg("--out")
        .arg(&out_path)
        .env(
            "RVL_PYINDEX",
            helpers_dir().join("pyindex").join("pyindex.py"),
        )
        .env("RVL_CACHE_DIR", root.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        scan_reached_a_verdict(&out),
        "scan errored: {stdout}\n{stderr}"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    Some((stdout, stderr, doc))
}

fn site_paths(doc: &serde_json::Value) -> Vec<String> {
    doc["sites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["site_id"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn test_files_are_skipped_by_default_and_the_skip_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    repo_with_a_test_file(dir.path());
    let Some((stdout, _, doc)) = scan_python_repo(dir.path(), &[]) else {
        return;
    };
    let sites = site_paths(&doc);
    assert!(
        sites.iter().any(|s| s.contains("svc/app.py")),
        "the production site must still be scanned: {sites:?}"
    );
    assert!(
        !sites.iter().any(|s| s.contains("tests/test_app.py")),
        "a test file must not produce API-surface sites by default: {sites:?}"
    );
    assert_eq!(doc["coverage"]["total"], 1, "{}", doc["coverage"]);
    // Reported, never silent -- in COVERAGE and in the document, beside the
    // machine-generated count it is modelled on.
    assert!(
        stdout.contains("Python: 1 test file skipped (tests are not scanned for API surfaces)"),
        "the skip must be visible in COVERAGE: {stdout}"
    );
    assert_eq!(
        doc["coverage"]["test_files_skipped"], 1,
        "{}",
        doc["coverage"]
    );
    assert_eq!(doc["coverage"]["generated_skipped"], 0);
}

#[test]
fn include_tests_scans_test_files_and_reports_nothing_skipped() {
    let dir = tempfile::tempdir().unwrap();
    repo_with_a_test_file(dir.path());
    let Some((stdout, _, doc)) = scan_python_repo(dir.path(), &["--include-tests"]) else {
        return;
    };
    let sites = site_paths(&doc);
    assert!(
        sites.iter().any(|s| s.contains("tests/test_app.py")),
        "--include-tests must restore the test file's sites: {sites:?}"
    );
    assert_eq!(doc["coverage"]["total"], 2, "{}", doc["coverage"]);
    assert_eq!(
        doc["coverage"]["test_files_skipped"], 0,
        "{}",
        doc["coverage"]
    );
    assert!(
        !stdout.contains("test file"),
        "nothing was skipped, so nothing is reported: {stdout}"
    );
}

#[test]
fn include_tests_is_refused_on_the_incremental_path() {
    // The packet index caches what a helper returned, and the index is built
    // with test paths skipped; honoring the flag on a warm scan would apply it
    // to the re-parsed files only and report a partial answer as a whole one.
    let dir = tempfile::tempdir().unwrap();
    repo_with_a_test_file(dir.path());
    let out = bin()
        .args(["scan", dir.path().to_str().unwrap()])
        .args(["--incremental", "--include-tests"])
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(!out.status.success(), "the combination must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--include-tests") && stderr.contains("--incremental"),
        "the refusal must name both flags: {stderr}"
    );
}

/// The environment a warm (`--incremental`) scan of the Python mini-repo
/// needs: its own index, cache and home, and the in-tree pyindex.
fn warm_python_scan(
    dir: &std::path::Path,
    root: &std::path::Path,
    pass: usize,
) -> Option<(String, String, serde_json::Value)> {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip("warm_python_scan", "no python3");
        return None;
    }
    let out_path = dir.join(format!("findings{pass}.json"));
    let out = bin()
        .arg("scan")
        .arg(root)
        .args(["--incremental", "--specs-file"])
        .arg(sentinel_seed_specs())
        .arg("--out")
        .arg(&out_path)
        .env(
            "RVL_PYINDEX",
            helpers_dir().join("pyindex").join("pyindex.py"),
        )
        .env("RVL_CACHE_DIR", dir.join("cache"))
        .env("RVL_INDEX_DIR", dir.join("index"))
        .env("HOME", dir.join("home"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        scan_reached_a_verdict(&out),
        "warm scan errored: {stdout}\n{stderr}"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    Some((stdout, stderr, doc))
}

/// A warm scan reports the REPOSITORY-WIDE count, not the files this pass
/// re-parsed. The index flags each skipped test file when it is first
/// retrieved, so a second run that reuses every entry still prints the line
/// and writes the field. Without that, every hook scan after the first
/// reported zero, and the exclusion the line exists to announce was silent
/// on exactly the path the hooks use.
#[test]
fn a_warm_scan_reports_the_repo_wide_test_file_skip_from_the_index() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    repo_with_a_test_file(&root);
    for pass in 0..2 {
        let Some((stdout, stderr, doc)) = warm_python_scan(dir.path(), &root, pass) else {
            return;
        };
        let sites = site_paths(&doc);
        assert!(
            !sites.iter().any(|s| s.contains("tests/test_app.py")),
            "pass {pass}: a test file must not produce sites: {sites:?}"
        );
        assert!(
            stdout.contains("Python: 1 test file skipped (tests are not scanned for API surfaces)"),
            "pass {pass}: the skip must be visible in COVERAGE: {stdout}\n{stderr}"
        );
        assert_eq!(
            doc["coverage"]["test_files_skipped"], 1,
            "pass {pass}: {}",
            doc["coverage"]
        );
        if pass == 1 {
            assert!(
                stderr.contains("re-parsed 0 stale"),
                "the second pass must have reused the whole index, or this test \
                 proves nothing about reuse: {stderr}"
            );
        }
    }
}

/// `rvl index reindex` builds the index the warm scan reads, so it must
/// flag skipped test files the same way, or a repo indexed by the
/// post-commit warm rather than by a scan reports zero forever.
#[test]
fn index_reindex_flags_skipped_test_files_for_the_warm_scan() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    repo_with_a_test_file(&root);
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(
            "index_reindex_flags_skipped_test_files_for_the_warm_scan",
            "no python3",
        );
        return;
    }
    let out = bin()
        .args(["index", "reindex"])
        .arg(&root)
        .env(
            "RVL_PYINDEX",
            helpers_dir().join("pyindex").join("pyindex.py"),
        )
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "reindex failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("1 test file skipped"),
        "the warm must say what it declined to read: {stdout}"
    );
    let Some((stdout, stderr, doc)) = warm_python_scan(dir.path(), &root, 0) else {
        return;
    };
    assert!(
        stderr.contains("re-parsed 0 stale"),
        "the scan must run entirely off the reindexed entries: {stderr}"
    );
    assert!(
        stdout.contains("Python: 1 test file skipped (tests are not scanned for API surfaces)"),
        "the reindexed skip must reach COVERAGE: {stdout}"
    );
    assert_eq!(
        doc["coverage"]["test_files_skipped"], 1,
        "{}",
        doc["coverage"]
    );
}

/// A prebuilt stream's repo-scoped record carries the count too, and
/// `--retrieved` must not turn it into a false zero: a stream captured from
/// a helper that skipped 2 files scans as 2 skipped, not as nothing skipped.
#[test]
fn a_prebuilt_stream_keeps_its_test_file_skip_count() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_scan_fixtures(dir.path());
    let mut stream = std::fs::read_to_string(&packets).unwrap();
    stream.push_str(
        r#"{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"fixture","lang":"python","files_total":1,"files_parsed":1,"files_failed":0,"sites":0,"test_files_skipped":2,"test_files_skipped_paths":["tests/test_a.py","conftest.py"]}"#,
    );
    stream.push('\n');
    std::fs::write(&packets, stream).unwrap();
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        scan_reached_a_verdict(&out),
        "scan errored: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains(
            "retrieved stream: 2 test files skipped (tests are not scanned for API surfaces)"
        ),
        "the stream's own count must reach COVERAGE: {stdout}"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(
        doc["coverage"]["test_files_skipped"], 2,
        "{}",
        doc["coverage"]
    );
}

/// A stream from a tsindex run over an uninstalled tree says so on its
/// repo-scoped record, and the scan must repeat it: on the
/// COVERAGE block and on `--out`. Without the line, a scan resolved from
/// import syntax reads exactly like one resolved from the installed tree.
#[test]
fn a_scan_names_the_dependency_trees_that_were_not_installed() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_scan_fixtures(dir.path());
    let run = |stream: &str, out_name: &str| {
        let p = dir.path().join(format!("{out_name}.jsonl"));
        std::fs::write(&p, stream).unwrap();
        let out_path = dir.path().join(format!("{out_name}.json"));
        let out = bin()
            .args(["scan", "--retrieved"])
            .arg(&p)
            .arg("--specs-file")
            .arg(&specs)
            .arg("--out")
            .arg(&out_path)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            scan_reached_a_verdict(&out),
            "scan errored: {stdout}\n{stderr}"
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        (stdout, doc)
    };
    let base = std::fs::read_to_string(&packets).unwrap();

    let (stdout, doc) = run(&base, "installed");
    assert!(
        !stdout.contains("installed dependencies"),
        "a stream that reports nothing uninstalled prints nothing: {stdout}"
    );
    assert_eq!(
        doc["coverage"]["dependency_trees_uninstalled"], 0,
        "{}",
        doc["coverage"]
    );

    let degraded = format!(
        "{base}{}\n",
        r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"fixture","constructions":[],"dependency_trees_uninstalled":2,"dependency_trees_uninstalled_paths":["backend","frontend"]}"#
    );
    let (stdout, doc) = run(&degraded, "uninstalled");
    assert!(
        stdout.contains(
            "retrieved stream: 2 workspaces without installed dependencies \
             (client types resolved from import syntax: medium tier, no client versions)"
        ),
        "the stream's dependency state must reach COVERAGE: {stdout}"
    );
    assert_eq!(
        doc["coverage"]["dependency_trees_uninstalled"], 2,
        "{}",
        doc["coverage"]
    );
}

// --- scan submission mode (rvl-cli parity) ---

mod submit_mock {
    //! Just enough HTTP/1.1 for ureq: serves scripted responses in order and
    //! records every request, so the CLI-level submission tests are hermetic.
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[derive(Debug, Clone)]
    pub struct Recorded {
        pub method: String,
        pub path: String,
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
    }

    impl Recorded {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    pub struct MockServer {
        pub base_url: String,
        requests: Arc<Mutex<Vec<Recorded>>>,
    }

    impl MockServer {
        pub fn start(responses: Vec<(u16, &'static str)>) -> MockServer {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
            let base_url = format!("http://{}", listener.local_addr().unwrap());
            let requests: Arc<Mutex<Vec<Recorded>>> = Arc::new(Mutex::new(Vec::new()));
            let reqs = Arc::clone(&requests);
            std::thread::spawn(move || {
                let mut script = responses.into_iter();
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    let next = script.next().unwrap_or((500, "exhausted"));
                    let _ = handle(stream, next, &reqs);
                }
            });
            MockServer { base_url, requests }
        }

        pub fn recorded(&self) -> Vec<Recorded> {
            self.requests.lock().unwrap().clone()
        }
    }

    fn handle(
        stream: std::net::TcpStream,
        (status, resp_body): (u16, &str),
        reqs: &Arc<Mutex<Vec<Recorded>>>,
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut request_line = String::new();
        reader.read_line(&mut request_line)?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_string();
        let path = parts.next().unwrap_or_default().to_string();
        let mut headers = Vec::new();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let line = line.trim_end().to_string();
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let (k, v) = (k.trim().to_string(), v.trim().to_string());
                if k.eq_ignore_ascii_case("content-length") {
                    content_length = v.parse().unwrap_or(0);
                }
                headers.push((k, v));
            }
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body)?;
        }
        reqs.lock().unwrap().push(Recorded {
            method,
            path,
            headers,
            body,
        });
        let mut out = stream;
        write!(
            out,
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        )?;
        out.write_all(resp_body.as_bytes())?;
        Ok(())
    }
}

const SUBMIT_RESPONSE: &str = r#"{
  "scan_id": "scan-cli-1",
  "service": "checkout-api",
  "summary": {"total": 2, "created": 2, "updated": 0, "unchanged": 0,
              "critical": 0, "high": 0, "medium": 2, "low": 0},
  "findings": [
    {"risk_id": "u1", "risk_code": "R-101", "title": "Missing timeout",
     "status": "created", "score": 61, "priority": "medium"},
    {"risk_id": "u2", "risk_code": "R-102", "title": "No circuit breaker",
     "status": "created", "score": 55, "priority": "medium"}
  ],
  "timestamp": "2026-08-13T00:00:00Z",
  "effective_tolerance": {"tolerance_target": 25, "tolerance_headroom_pct": 20,
                          "strict_enforcement": false}
}"#;

/// The same body the server replays when an identical submission lands inside
/// the idempotency-key dedup window.
const CACHED_SUBMIT_RESPONSE: &str = r#"{
  "scan_id": "scan-cli-1",
  "service": "checkout-api",
  "summary": {"total": 2, "created": 2, "updated": 0, "unchanged": 0,
              "critical": 0, "high": 0, "medium": 2, "low": 0},
  "findings": [
    {"risk_id": "u1", "risk_code": "R-101", "title": "Missing timeout",
     "status": "created", "score": 61, "priority": "medium"},
    {"risk_id": "u2", "risk_code": "R-102", "title": "No circuit breaker",
     "status": "created", "score": 55, "priority": "medium"}
  ],
  "timestamp": "2026-08-13T00:00:00Z",
  "cached": true
}"#;

fn write_scan_parts(dir: &std::path::Path) -> std::path::PathBuf {
    let parts = dir.join("scan-parts");
    std::fs::create_dir_all(&parts).unwrap();
    std::fs::write(
        parts.join("01-stack.json"),
        r#"{"stack":{"languages":["go"]},"repo_url":"https://example.com/repo"}"#,
    )
    .unwrap();
    std::fs::write(
        parts.join("02-findings.json"),
        r#"{"findings":[{"title":"Missing timeout","category":"resilience","likelihood":"high","impact":"high","risk_score":61,"uca_type":"Not Provided"}]}"#,
    )
    .unwrap();
    std::fs::write(
        parts.join("03-findings.json"),
        r#"{"findings":[{"title":"No circuit breaker","category":"resilience","likelihood":"medium","impact":"high","risk_score":"55"}]}"#,
    )
    .unwrap();
    parts
}

/// The drop-in skill invocation `rvl scan --service X --target Y
/// --scan-dir DIR` works against this binary verbatim: parts merge in
/// alphabetical order, findings normalize (enum casing, numeric-as-string
/// risk_score), the wire body matches the rvl-cli contract, and the
/// success render names the created risk codes.
#[test]
fn scan_submission_merges_parts_and_posts_to_the_risk_register() {
    let dir = tempfile::tempdir().unwrap();
    let parts = write_scan_parts(dir.path());
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let server = submit_mock::MockServer::start(vec![(200, SUBMIT_RESPONSE)]);

    let out = bin()
        .args(["scan", "--service", "checkout-api", "--target"])
        .arg(dir.path())
        .arg("--scan-dir")
        .arg(&parts)
        .env("RVL_API_KEY", "pk_cli_test")
        .env("RVL_API_URL", &server.base_url)
        .env("HOME", &home)
        .env_remove("RVL_ORG_NAME")
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "submit failed: {stdout}\n{stderr}");

    // Success render: summary counts, created risk codes, tolerance line.
    assert!(stdout.contains("Scan submitted successfully"), "{stdout}");
    assert!(stdout.contains("Scan ID: scan-cli-1"), "{stdout}");
    assert!(
        stdout.contains("Total: 2 (Created: 2, Updated: 0, Unchanged: 0)"),
        "{stdout}"
    );
    assert!(stdout.contains("[NEW] R-101: Missing timeout"), "{stdout}");
    assert!(
        stdout.contains("[NEW] R-102: No circuit breaker"),
        "{stdout}"
    );
    // A fresh scan says nothing about the cache: the server
    // omits `cached` and the render is byte-for-byte what it always was.
    assert!(!stdout.contains("cached"), "{stdout}");
    assert!(!stderr.contains("cached scan replay"), "{stderr}");
    assert!(
        stdout.contains("Effective tolerance: target=25, headroom=20%, strict=false"),
        "{stdout}"
    );
    // Merge + normalization narration on stderr.
    assert!(stderr.contains("Merged: 01-stack.json"), "{stderr}");
    assert!(stderr.contains("Merged: 02-findings.json"), "{stderr}");
    assert!(stderr.contains("[coerced]"), "{stderr}");
    assert!(
        stderr.contains("Scan parts kept at"),
        "no --cleanup-on-success keeps the parts: {stderr}"
    );

    // The wire body: one POST carrying the merged, normalized request.
    let reqs = server.recorded();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/api/v1/risks/scan");
    assert_eq!(reqs[0].header("Authorization"), Some("Bearer pk_cli_test"));
    let body = String::from_utf8(reqs[0].body.clone()).unwrap();
    assert!(
        body.starts_with(r#"{"service":"checkout-api","scan_type":"full","scan_mode":"auto""#),
        "{body}"
    );
    assert!(body.contains(r#""title":"Missing timeout""#), "{body}");
    assert!(body.contains(r#""title":"No circuit breaker""#), "{body}");
    assert!(
        body.contains(r#""uca_type":"not_provided""#),
        "enum casing normalized on the wire: {body}"
    );
    assert!(
        body.contains(r#""risk_score":55"#),
        "numeric-as-string risk_score coerced: {body}"
    );
    assert!(
        body.contains(r#""repo_url":"https://example.com/repo""#),
        "{body}"
    );
    assert!(body.contains(r#""scanner_id":"rvl/"#), "{body}");
    assert!(body.contains(r#""idempotency_key":""#), "{body}");
}

/// The server deduplicates submissions by `idempotency_key` and replays the
/// first submission's stored response with `cached: true`. Nothing was created
/// or updated by the command that just ran, so the render must not reprint
/// `[NEW]`.
#[test]
fn scan_submission_labels_a_cached_replay_instead_of_reprinting_new() {
    let dir = tempfile::tempdir().unwrap();
    let parts = write_scan_parts(dir.path());
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let server = submit_mock::MockServer::start(vec![(200, CACHED_SUBMIT_RESPONSE)]);

    let out = bin()
        .args(["scan", "--service", "checkout-api", "--target"])
        .arg(dir.path())
        .arg("--scan-dir")
        .arg(&parts)
        .env("RVL_API_KEY", "pk_cli_test")
        .env("RVL_API_URL", &server.base_url)
        .env("HOME", &home)
        .env_remove("RVL_ORG_NAME")
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "submit failed: {stdout}\n{stderr}");

    assert!(
        stdout.contains(
            "Scan replayed from server cache (cached: no new processing; risks below are the previous result)"
        ),
        "{stdout}"
    );
    assert!(!stdout.contains("Scan submitted successfully"), "{stdout}");
    assert!(
        stdout.contains(
            "Findings (cached: from the earlier scan, nothing was created or updated by this run):"
        ),
        "{stdout}"
    );
    // A reader (or a grep) hunting for "[NEW]" must find none on a replay.
    assert!(!stdout.contains("[NEW]"), "{stdout}");
    assert!(
        stdout.contains("[was NEW] R-101: Missing timeout"),
        "{stdout}"
    );
    assert!(
        stdout.contains("[was NEW] R-102: No circuit breaker"),
        "{stdout}"
    );
    // The rest of the block is untouched.
    assert!(stdout.contains("Scan ID: scan-cli-1"), "{stdout}");
}

/// Team ownership declared in `.revelara.yaml` rides the submission, and
/// `--team` overrides the whole thing (repo default AND component teams)
/// [an earlier change].
#[test]
fn scan_submission_carries_team_ownership_and_honors_the_override() {
    let dir = tempfile::tempdir().unwrap();
    let parts = write_scan_parts(dir.path());
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        dir.path().join(".revelara.yaml"),
        "project: checkout-api\nteam: checkout\ncomponents:\n  - name: worker\n    path: cmd/worker\n    team: payments\n",
    )
    .unwrap();
    // Each run first asks the server for its known team slugs (best-effort,
    // never blocking), then POSTs the scan.
    const KNOWN_SLUGS: &str = r#"{"slugs":["checkout","payments"]}"#;
    let server = submit_mock::MockServer::start(vec![
        (200, KNOWN_SLUGS),
        (200, SUBMIT_RESPONSE),
        (200, KNOWN_SLUGS),
        (200, SUBMIT_RESPONSE),
    ]);

    let run = |extra: &[&str]| -> String {
        let mut cmd = bin();
        cmd.args(["scan", "--service", "checkout-api", "--target"])
            .arg(dir.path())
            .arg("--scan-dir")
            .arg(&parts)
            .args(extra)
            .env("RVL_API_KEY", "pk_cli_test")
            .env("RVL_API_URL", &server.base_url)
            .env("HOME", &home)
            .env_remove("RVL_ORG_NAME");
        let out = cmd.output().expect("failed to run rvl");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(out.status.success(), "submit failed: {stderr}");
        stderr
    };

    // Both declared teams are known: the did-you-mean stays silent.
    let stderr = run(&[]);
    assert!(!stderr.contains("is not a known team"), "{stderr}");
    // "platform" is not in the org's slug list: warn, never block.
    let stderr = run(&["--team", "platform"]);
    assert!(stderr.contains(r#"team "platform""#), "{stderr}");
    assert!(stderr.contains("is not a known team"), "{stderr}");
    assert!(
        stderr.contains("Proceeding creates a new team."),
        "{stderr}"
    );

    let reqs = server.recorded();
    let slug_lookups: Vec<_> = reqs
        .iter()
        .filter(|r| r.path == "/api/v1/teams/slugs")
        .collect();
    assert_eq!(slug_lookups.len(), 2, "one lookup per run");
    assert_eq!(slug_lookups[0].method, "GET");
    let posts: Vec<_> = reqs.iter().filter(|r| r.method == "POST").collect();
    assert_eq!(posts.len(), 2);

    // .revelara.yaml: repo-level team plus the per-component override. No
    // team_source, so the server records the default ("scan").
    let from_file = String::from_utf8(posts[0].body.clone()).unwrap();
    assert!(from_file.contains(r#""team":"checkout""#), "{from_file}");
    assert!(
        from_file.contains(r#""component_teams":{"worker":"payments"}"#),
        "{from_file}"
    );
    assert!(!from_file.contains(r#""team_source""#), "{from_file}");

    // --team replaces the whole submission and drops the component teams.
    let overridden = String::from_utf8(posts[1].body.clone()).unwrap();
    assert!(overridden.contains(r#""team":"platform""#), "{overridden}");
    assert!(
        overridden.contains(r#""team_source":"override""#),
        "{overridden}"
    );
    assert!(!overridden.contains(r#""component_teams""#), "{overridden}");
}

/// A `--team` value that slugifies to nothing is a usage error: the server
/// would silently drop it.
#[test]
fn scan_submission_rejects_an_unusable_team_slug() {
    let dir = tempfile::tempdir().unwrap();
    let parts = write_scan_parts(dir.path());
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let out = bin()
        .args([
            "scan",
            "--service",
            "checkout-api",
            "--team",
            "/",
            "--target",
        ])
        .arg(dir.path())
        .arg("--scan-dir")
        .arg(&parts)
        .env("RVL_API_KEY", "pk_cli_test")
        // Unroutable: a submit attempt would error, so the usage exit proves
        // the check fires before any network call.
        .env("RVL_API_URL", "http://127.0.0.1:9")
        .env("HOME", &home)
        .env_remove("RVL_ORG_NAME")
        .output()
        .expect("failed to run rvl");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("is not a usable team name (slugifies to nothing)"),
        "{stderr}"
    );
}

/// `--dry-run` validates and normalizes without submitting:
/// machine-readable JSON summary on stdout, human framing on stderr, no
/// HTTP request at all. The API URL points at an unroutable port to prove
/// nothing is sent.
#[test]
fn scan_submission_dry_run_prints_summary_and_never_posts() {
    let dir = tempfile::tempdir().unwrap();
    let parts = write_scan_parts(dir.path());
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let out = bin()
        .args(["scan", "--service", "checkout-api", "--dry-run"])
        .arg("--scan-dir")
        .arg(&parts)
        .env("RVL_API_KEY", "pk_cli_test")
        // Unroutable: a request attempt would error, so success proves
        // the dry run never touched the network.
        .env("RVL_API_URL", "http://127.0.0.1:9")
        .env("HOME", &home)
        .env_remove("RVL_ORG_NAME")
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "dry run failed: {stdout}\n{stderr}");

    assert!(
        stderr.contains("Dry run - would submit to http://127.0.0.1:9"),
        "{stderr}"
    );
    let summary: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout must be the JSON summary");
    assert_eq!(summary["dry_run"], serde_json::Value::Bool(true));
    assert_eq!(summary["service"], "checkout-api");
    assert_eq!(summary["findings"], 2);
    assert_eq!(summary["scan_type"], "full");
    // an earlier change counts ride the summary so CI can assert no STPA loss.
    assert_eq!(summary["findings_with_stpa"], 1);
    assert_eq!(summary["findings_coerced"], 2);
    assert_eq!(summary["findings_with_dropped"], 0);
    // No --target flag given: the key is absent, mirroring rvl-cli.
    assert!(summary.get("target").is_none(), "{stdout}");
}

/// `--cleanup-on-success` removes the scan-parts directory after a 2xx.
#[test]
fn scan_submission_cleanup_on_success_removes_parts() {
    let dir = tempfile::tempdir().unwrap();
    let parts = write_scan_parts(dir.path());
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let server = submit_mock::MockServer::start(vec![(200, SUBMIT_RESPONSE)]);

    let out = bin()
        .args(["scan", "--service", "checkout-api", "--cleanup-on-success"])
        .arg("--scan-dir")
        .arg(&parts)
        .env("RVL_API_KEY", "pk_cli_test")
        .env("RVL_API_URL", &server.base_url)
        .env("HOME", &home)
        .env_remove("RVL_ORG_NAME")
        .output()
        .expect("failed to run rvl");
    assert!(out.status.success());
    assert!(!parts.exists(), "scan parts must be removed after a 2xx");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("Removed scan parts at"), "{stderr}");
}

/// A failed submit preserves the parts and prints the re-run hint.
#[test]
fn scan_submission_failure_preserves_parts_with_rerun_hint() {
    let dir = tempfile::tempdir().unwrap();
    let parts = write_scan_parts(dir.path());
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let server = submit_mock::MockServer::start(vec![(
        400,
        r#"{"code":"validation_failed","message":"bad request"}"#,
    )]);

    let out = bin()
        .args(["scan", "--service", "checkout-api", "--cleanup-on-success"])
        .arg("--scan-dir")
        .arg(&parts)
        .env("RVL_API_KEY", "pk_cli_test")
        .env("RVL_API_URL", &server.base_url)
        .env("HOME", &home)
        .env_remove("RVL_ORG_NAME")
        .output()
        .expect("failed to run rvl");
    assert_eq!(out.status.code(), Some(1), "submit failure exits 1");
    assert!(parts.exists(), "scan parts survive a failed submit");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("Scan parts preserved at"), "{stderr}");
    assert!(
        stderr.contains("server error (400 validation_failed)"),
        "{stderr}"
    );
}

/// `--service` with no input source gets rvl-cli's error, and never runs
/// the deterministic scan.
#[test]
fn scan_service_without_input_source_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let out = bin()
        .args(["scan", "--service", "svc"])
        .env("RVL_API_KEY", "pk_cli_test")
        .env("HOME", &home)
        .env_remove("RVL_ORG_NAME")
        .output()
        .expect("failed to run rvl");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("Must specify --stdin, --file, or --scan-dir"),
        "{stderr}"
    );
}

// --- .revelara.yaml on the submission wire ---

/// A target repo declaring `project:`, `criticality:`, and `components:`, plus
/// a findings file whose evidence paths hit one component, miss both, and name
/// the other. This is the shape that exposed all three regressions.
fn write_revelara_target(
    dir: &std::path::Path,
    criticality: Option<&str>,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let repo = dir.join("audit-repo");
    std::fs::create_dir_all(&repo).unwrap();
    let crit_line = criticality
        .map(|c| format!("criticality: {c}\n"))
        .unwrap_or_default();
    std::fs::write(
        repo.join(".revelara.yaml"),
        format!(
            "project: audit-test\n\
             {crit_line}\
             components:\n\
             \x20 - name: api\n\
             \x20   path: cmd/api\n\
             \x20 - name: worker\n\
             \x20   path: cmd/worker\n"
        ),
    )
    .unwrap();
    let findings = dir.join("findings.json");
    std::fs::write(
        &findings,
        r#"{"findings":[
          {"title":"Missing timeout","category":"resilience","likelihood":"high","impact":"high","risk_score":61,
           "evidence":[{"path":"cmd/api/handler.go","line":12}]},
          {"title":"No circuit breaker","category":"resilience","likelihood":"medium","impact":"high","risk_score":55,
           "evidence":[{"path":"docs/architecture.md","line":3}]}
        ]}"#,
    )
    .unwrap();
    (repo, findings)
}

/// The wire contract in one submission: per-finding `linked_services`
/// resolved from the components, `business_criticality` derived from
/// `criticality:`, the service resolved from the target's `project:` (with the
/// explicit `--service` overridden and warned about), and a finding whose path
/// matches no component left unattributed rather than guessed at.
#[test]
fn scan_target_yaml_drives_service_linked_services_and_criticality() {
    let dir = tempfile::tempdir().unwrap();
    let (repo, findings) = write_revelara_target(dir.path(), Some("critical"));
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let server = submit_mock::MockServer::start(vec![(200, SUBMIT_RESPONSE)]);

    let out = bin()
        .args(["scan", "--service", "WRONG-NAME", "--target"])
        .arg(&repo)
        .arg("--file")
        .arg(&findings)
        .env("RVL_API_KEY", "pk_cli_test")
        .env("RVL_API_URL", &server.base_url)
        .env("HOME", &home)
        .env_remove("RVL_ORG_NAME")
        .output()
        .expect("failed to run rvl");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "submit failed: {stderr}");

    // The override warning, byte-for-byte with rvl-cli's.
    assert!(
        stderr.contains(
            "Warning: --service \"WRONG-NAME\" overridden by target's .revelara.yaml project: \"audit-test\""
        ),
        "{stderr}"
    );

    let reqs = server.recorded();
    assert_eq!(reqs.len(), 1);
    let body = String::from_utf8(reqs[0].body.clone()).unwrap();
    assert!(
        body.starts_with(r#"{"service":"audit-test","#),
        "the target's project: is authoritative: {body}"
    );
    assert!(
        body.contains(r#""linked_services":["audit-test/api"]"#),
        "the matching finding binds to its component: {body}"
    );
    assert!(
        body.contains(r#""business_criticality":1"#),
        "criticality: critical is 1.0 on the wire: {body}"
    );
    // The unmatched finding gets no attribution, and the operator is told.
    assert_eq!(
        body.matches("linked_services").count(),
        1,
        "only the matching finding is attributed: {body}"
    );
    assert!(
        stderr.contains("1/2 findings have no `component` or `linked_services`"),
        "{stderr}"
    );
}

/// Every documented `criticality:` label reaches the wire with the multiplier
/// rvl-cli sends, and a repo that declares none sends the field at all.
#[test]
fn scan_business_criticality_covers_every_label_and_absence() {
    for (label, want) in [
        (Some("critical"), Some(r#""business_criticality":1"#)),
        (
            Some("customer-facing"),
            Some(r#""business_criticality":0.6"#),
        ),
        (Some("internal"), Some(r#""business_criticality":0.25"#)),
        (None, None),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (repo, findings) = write_revelara_target(dir.path(), label);
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let server = submit_mock::MockServer::start(vec![(200, SUBMIT_RESPONSE)]);

        let out = bin()
            .args(["scan", "--target"])
            .arg(&repo)
            .arg("--file")
            .arg(&findings)
            .env("RVL_API_KEY", "pk_cli_test")
            .env("RVL_API_URL", &server.base_url)
            .env("HOME", &home)
            .env_remove("RVL_ORG_NAME")
            .output()
            .expect("failed to run rvl");
        assert!(
            out.status.success(),
            "criticality {label:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let reqs = server.recorded();
        let body = String::from_utf8(reqs[0].body.clone()).unwrap();
        match want {
            Some(fragment) => assert!(body.contains(fragment), "criticality {label:?}: {body}"),
            None => assert!(
                !body.contains("business_criticality"),
                "a repo declaring no criticality sends no multiplier: {body}"
            ),
        }
    }
}

/// `rvl scan --target <path> --file <f>` — rvl-cli's own documented example —
/// works with NO `--service`: the target's `project:` supplies it.
#[test]
fn scan_target_and_file_resolves_service_without_service_flag() {
    let dir = tempfile::tempdir().unwrap();
    let (repo, findings) = write_revelara_target(dir.path(), None);
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let server = submit_mock::MockServer::start(vec![(200, SUBMIT_RESPONSE)]);

    let out = bin()
        .args(["scan", "--target"])
        .arg(&repo)
        .arg("--file")
        .arg(&findings)
        .env("RVL_API_KEY", "pk_cli_test")
        .env("RVL_API_URL", &server.base_url)
        .env("HOME", &home)
        .env_remove("RVL_ORG_NAME")
        .output()
        .expect("failed to run rvl");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "{stderr}");
    // Nothing was overridden, so nothing is warned about.
    assert!(!stderr.contains("overridden by target's"), "{stderr}");
    let body = String::from_utf8(server.recorded()[0].body.clone()).unwrap();
    assert!(body.starts_with(r#"{"service":"audit-test","#), "{body}");
}

/// With no `.revelara.yaml` to resolve from, `--service` is still required and
/// the error names the escape hatch (rvl-cli's wording).
#[test]
fn scan_target_without_project_yaml_still_requires_service() {
    let dir = tempfile::tempdir().unwrap();
    let bare = dir.path().join("bare");
    std::fs::create_dir_all(&bare).unwrap();
    let findings = dir.path().join("findings.json");
    std::fs::write(&findings, r#"{"findings":[]}"#).unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let out = bin()
        .args(["scan", "--target"])
        .arg(&bare)
        .arg("--file")
        .arg(&findings)
        .env("RVL_API_KEY", "pk_cli_test")
        .env("RVL_API_URL", "http://127.0.0.1:9")
        .env("HOME", &home)
        .env_remove("RVL_ORG_NAME")
        .output()
        .expect("failed to run rvl");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains(
            "Error: --service is required (or use --target with a project that has .revelara.yaml)"
        ),
        "{stderr}"
    );
}

/// Plain `rvl scan <path>` (no submission flag) still runs the
/// deterministic scanner: no network, no submit output, same verdict
/// surface as before this feature landed.
#[test]
fn plain_scan_stays_deterministic_and_never_submits() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_scan_fixtures(dir.path());
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        scan_reached_a_verdict(&out),
        "deterministic scan must still reach a verdict"
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        !stdout.contains("Scan submitted"),
        "no submission on the deterministic path: {stdout}"
    );
}

// --- plugin command surface over the skills machinery ---

/// The `plugin agents --json` OUTPUT CONTRACT: the scan skill parses this
/// as the source of truth for available lenses, so the shape is exactly
/// {"agents":[{"id":"...","description":"..."}]} — read from the INSTALLED
/// agent files under the recorded Claude install location (rvl-cli parity),
/// never from the network.
#[test]
fn plugin_agents_json_contract_reads_installed_claude_agents() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let location = home.join(".revelara/marketplace/plugins/revelara");
    let agents_dir = location.join("agents");
    std::fs::create_dir_all(&agents_dir).unwrap();
    std::fs::write(
        agents_dir.join("rvl-rust-pro.md"),
        "---\nname: rvl-rust-pro\ndescription: \"Rust reliability lens\"\n---\nbody\n",
    )
    .unwrap();
    std::fs::write(
        agents_dir.join("rvl-golang-pro.md"),
        "---\ndescription: Go reliability lens\n---\n",
    )
    .unwrap();
    std::fs::write(agents_dir.join("notes.txt"), "not an agent").unwrap();

    // The install record anchoring the lookup, as `plugin install` writes it.
    let cache = dir.path().join("skills-cache");
    std::fs::create_dir_all(&cache).unwrap();
    let installed = serde_json::json!({
        "claude": {
            "version": "0.2.0",
            "location": location.to_str().unwrap(),
            "installed_at": "2026-08-13",
        }
    });
    std::fs::write(cache.join("installed.json"), installed.to_string()).unwrap();

    let out = bin()
        .args(["plugin", "agents", "--json"])
        .env("HOME", &home)
        .env("RVL_SKILLS_CACHE_DIR", &cache)
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "agents --json failed: {stderr}");

    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("stdout must be JSON");
    let agents = v["agents"].as_array().expect("agents must be an array");
    assert_eq!(agents.len(), 2, "only .md files count: {stdout}");
    for a in agents {
        let obj = a.as_object().unwrap();
        // serde_json::Value sorts keys, so assert the key SET here and the
        // wire-level field order on the raw stdout below.
        assert_eq!(
            obj.keys().collect::<Vec<_>>(),
            vec!["description", "id"],
            "entry shape is exactly id+description: {stdout}"
        );
    }
    assert!(
        stdout.trim().starts_with(r#"{"agents":[{"id":""#),
        "wire order is id then description: {stdout}"
    );
    assert_eq!(agents[0]["id"], "rvl-golang-pro", "sorted by id");
    assert_eq!(agents[0]["description"], "Go reliability lens");
    assert_eq!(agents[1]["id"], "rvl-rust-pro");
    assert_eq!(
        agents[1]["description"], "Rust reliability lens",
        "one quote layer stripped"
    );
}

/// With nothing installed, JSON mode still emits the empty contract shape
/// on stdout (warning on stderr, exit 0) so the scan skill's parser never
/// sees non-JSON.
#[test]
fn plugin_agents_json_emits_empty_contract_when_nothing_installed() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let out = bin()
        .args(["plugin", "agents", "--json"])
        .env("HOME", &home)
        .env("RVL_SKILLS_CACHE_DIR", dir.path().join("skills-cache"))
        .output()
        .expect("failed to run rvl");
    assert!(out.status.success(), "empty JSON listing must exit 0");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.trim(), r#"{"agents":[]}"#, "got: {stdout}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("no Revelara skills installed"),
        "got: {stderr}"
    );
}

/// `plugin editors` never hard-fails without a server: offline it degrades
/// to the built-in harness list.
#[test]
fn plugin_editors_degrades_to_builtin_list_offline() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let out = bin()
        .args(["plugin", "editors"])
        .env("HOME", &home)
        .env("RVL_SKILLS_CACHE_DIR", dir.path().join("skills-cache"))
        .env("RVL_OFFLINE", "1")
        .output()
        .expect("failed to run rvl");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("built-in"), "got: {stdout}");
    assert!(stdout.contains("claude"), "got: {stdout}");
    assert!(stdout.contains("plugin install"), "got: {stdout}");
}

/// `plugin remove --yes` is idempotent for Claude with nothing installed
/// and never runs `claude` when it is not on PATH (PATH is cleared here so
/// the test can never touch a real Claude Code installation).
#[test]
fn plugin_remove_yes_is_idempotent_for_claude() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let out = bin()
        .args(["plugin", "remove", "claude", "--yes"])
        .env("HOME", &home)
        .env("RVL_SKILLS_CACHE_DIR", dir.path().join("skills-cache"))
        .env("PATH", "")
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "remove failed: {stdout}\n{stderr}");
    assert!(stdout.contains("removed claude"), "got: {stdout}");
    assert!(
        stdout.contains("not found on PATH"),
        "unregistration commands must be printed, not run: {stdout}"
    );
}

/// Run `plugin install --all` with an isolated HOME and a SYNTHESIZED PATH,
/// returning stdout. Offline, so nothing is downloaded: the assertion is on
/// which harnesses the sweep SELECTED, which is printed before any fetch.
fn detect_sweep(home: &std::path::Path, path: &std::path::Path, cache: &std::path::Path) -> String {
    let out = bin()
        .args(["plugin", "install", "--all"])
        .env("HOME", home)
        .env("PATH", path)
        .env("RVL_SKILLS_CACHE_DIR", cache)
        .env("RVL_OFFLINE", "1")
        .output()
        .expect("failed to run rvl");
    String::from_utf8(out.stdout).unwrap()
}

fn put_executable(dir: &std::path::Path, name: &str) {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(name);
    rvl_testgate::write_executable(&path, "#!/bin/sh\nexit 0\n");
}

/// END TO END, BOTH HALVES OF THE INVERSION. rvl-cli detects
/// a harness by binary on PATH **OR** config directory. Probing only the
/// config directory made the two tools disagree on the same machine, in both
/// directions — `codex` on PATH installed NOTHING, with no error. Driven
/// through the real binary because `plugin install`, `plugin install --all`
/// and `init` all share this one sweep.
#[test]
fn plugin_install_sweep_detects_by_path_and_by_config_dir() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("skills-cache");

    // Half one: the binary is on PATH and the config dir does not exist.
    let home = dir.path().join("home-path-only");
    let path_dir = dir.path().join("bin");
    std::fs::create_dir_all(&home).unwrap();
    put_executable(&path_dir, "codex");
    let stdout = detect_sweep(&home, &path_dir, &cache);
    assert!(
        stdout.contains("Detected 1 coding-agent harness(es): codex"),
        "a PATH-only harness must be installed into: {stdout}"
    );
    assert!(!home.join(".codex").exists(), "no config dir was involved");

    // Half two: the config dir exists and no binary is anywhere on PATH.
    let home = dir.path().join("home-config-only");
    std::fs::create_dir_all(home.join(".cursor")).unwrap();
    let empty = dir.path().join("empty-bin");
    std::fs::create_dir_all(&empty).unwrap();
    let stdout = detect_sweep(&home, &empty, &cache);
    assert!(
        stdout.contains("Detected 1 coding-agent harness(es): cursor"),
        "a config-dir-only harness must be installed into: {stdout}"
    );

    // Neither signal: nothing installed, nothing skipped, and no error.
    let home = dir.path().join("home-empty");
    std::fs::create_dir_all(&home).unwrap();
    let stdout = detect_sweep(&home, &empty, &cache);
    assert!(
        stdout.contains("No supported coding-agent harness detected"),
        "got: {stdout}"
    );
    assert!(!stdout.contains("skipped"), "nothing to explain: {stdout}");

    // Evidence that was passed over is NAMED: a user who expects Codex and
    // gets nothing had no signal at all before.
    let home = dir.path().join("home-codex-dir");
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    let stdout = detect_sweep(&home, &empty, &cache);
    assert!(
        stdout.contains("No supported coding-agent harness detected"),
        "rvl-cli gives Codex no config dir, so ~/.codex alone is not it: {stdout}"
    );
    assert!(
        stdout.contains("skipped OpenAI Codex (codex): ~/.codex exists"),
        "the near miss must be reported: {stdout}"
    );
}

/// `--all` is an alias for the bare sweep. That equivalence
/// is only meaningful once both spellings compute the SAME set the way
/// rvl-cli does, so it is pinned against a machine where detection comes
/// from PATH, from a config dir, and from a binary whose name is not the
/// registry key.
#[test]
fn plugin_install_all_matches_the_bare_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("skills-cache");
    let home = dir.path().join("home");
    let path_dir = dir.path().join("bin");
    std::fs::create_dir_all(home.join(".cursor")).unwrap();
    put_executable(&path_dir, "codex");
    put_executable(&path_dir, "auggie"); // Augment Code's shipped command

    let with_all = detect_sweep(&home, &path_dir, &cache);
    let bare = String::from_utf8(
        bin()
            .args(["plugin", "install"])
            .env("HOME", &home)
            .env("PATH", &path_dir)
            .env("RVL_SKILLS_CACHE_DIR", &cache)
            .env("RVL_OFFLINE", "1")
            .output()
            .expect("failed to run rvl")
            .stdout,
    )
    .unwrap();

    let line = |s: &str| {
        s.lines()
            .find(|l| l.starts_with("Detected "))
            .unwrap_or_default()
            .to_string()
    };
    assert_eq!(line(&with_all), line(&bare), "--all must be the bare sweep");
    assert!(
        line(&bare).contains("codex")
            && line(&bare).contains("cursor")
            && line(&bare).contains("augment"),
        "got: {}",
        line(&bare)
    );
}

/// Day-one continuity after the rename: with NO rvl-store record but a
/// v1 rvl-cli install recorded in ~/.revelara/plugins.json, `plugin agents
/// --json` must list the installed agents via the v1 fallback, with the
/// contract shape unchanged.
#[test]
fn plugin_agents_json_falls_back_to_v1_rvl_cli_records() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    // rvl-cli's claude install location (version-dependent plugin cache
    // path), with agents under <location>/agents.
    let location = home.join(".claude/plugins/cache/revelara-api/revelara/0.9.0");
    let agents_dir = location.join("agents");
    std::fs::create_dir_all(&agents_dir).unwrap();
    std::fs::write(
        agents_dir.join("rvl-observability-pro.md"),
        "---\ndescription: Observability lens\n---\n",
    )
    .unwrap();
    std::fs::write(
        agents_dir.join("rvl-resilience-pro.md"),
        "---\ndescription: Resilience lens\n---\n",
    )
    .unwrap();

    // The v1 metadata file exactly as rvl-cli SavePluginInfo writes it: a
    // JSON ARRAY of {editor, version, installed, location}.
    std::fs::create_dir_all(home.join(".revelara")).unwrap();
    let v1 = serde_json::json!([{
        "editor": "claude",
        "version": "0.9.0",
        "installed": "2026-08-01T10:00:00Z",
        "location": location.to_str().unwrap(),
    }]);
    std::fs::write(home.join(".revelara/plugins.json"), v1.to_string()).unwrap();

    let out = bin()
        .args(["plugin", "agents", "--json"])
        .env("HOME", &home)
        .env("RVL_SKILLS_CACHE_DIR", dir.path().join("skills-cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "agents --json failed: {stderr}");
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("stdout must be JSON");
    let agents = v["agents"].as_array().expect("agents must be an array");
    assert_eq!(agents.len(), 2, "v1 fallback must list them: {stdout}");
    assert_eq!(agents[0]["id"], "rvl-observability-pro");
    assert_eq!(agents[0]["description"], "Observability lens");
    assert_eq!(agents[1]["id"], "rvl-resilience-pro");
}

/// `plugin list` must not claim nothing is installed on a machine where
/// rvl-cli recorded the install: v1 records surface, marked as such.
#[test]
fn plugin_list_surfaces_v1_installs_marked_as_rvl_cli() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".revelara")).unwrap();
    std::fs::write(
        home.join(".revelara/plugins.json"),
        r#"[{"editor":"claude","version":"0.9.0",
             "installed":"2026-08-01T10:00:00Z","location":"/v1/loc"}]"#,
    )
    .unwrap();

    let out = bin()
        .args(["plugin", "list"])
        .env("HOME", &home)
        .env("RVL_SKILLS_CACHE_DIR", dir.path().join("skills-cache"))
        .env("RVL_OFFLINE", "1")
        .output()
        .expect("failed to run rvl");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        !stdout.contains("No skills installed"),
        "a v1 install is still an install: {stdout}"
    );
    assert!(stdout.contains("Installed by rvl-cli"), "got: {stdout}");
    assert!(stdout.contains("claude"), "got: {stdout}");
    assert!(
        stdout.contains("adopt"),
        "must point at the adoption path: {stdout}"
    );
}

/// `plugin update` ADOPTS v1-recorded installs: the harness is targeted
/// even though rvl's own store is empty. (Offline here, so the install
/// itself fails without a cache — the assertion is about targeting.)
#[test]
fn plugin_update_targets_v1_recorded_installs_for_adoption() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".revelara")).unwrap();
    std::fs::write(
        home.join(".revelara/plugins.json"),
        r#"[{"editor":"claude","version":"0.9.0",
             "installed":"2026-08-01T10:00:00Z","location":"/v1/loc"}]"#,
    )
    .unwrap();

    let out = bin()
        .args(["plugin", "update"])
        .env("HOME", &home)
        .env("RVL_SKILLS_CACHE_DIR", dir.path().join("skills-cache"))
        .env("RVL_OFFLINE", "1")
        .env("PATH", "")
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stdout.contains("adopting claude"),
        "the v1 install must be targeted: {stdout}\n{stderr}"
    );
    // Without the harness detection fallback kicking in, the run must NOT
    // report "no harness detected" — it found the v1 record.
    assert!(
        !stdout.contains("No supported coding-agent harness detected"),
        "got: {stdout}"
    );
}

// --- rvl-cli parity: `config show` / `config set` + `completion`
// ---

/// A command with a tempdir HOME and every credential env override
/// removed, so config commands see ONLY the file under test.
fn config_bin(home: &std::path::Path) -> Command {
    let mut cmd = bin();
    cmd.env("HOME", home)
        .env_remove("RVL_API_KEY")
        .env_remove("RVL_API_URL")
        .env_remove("RVL_ORG_NAME")
        .env_remove("RVL_CONTEXT");
    cmd
}

/// Two named contexts in one file. No org_name, so `status` makes no org
/// lookup and prints its header before the (refused) connection check.
const TWO_CONTEXTS: &str = "\
current_context: prod
contexts:
  prod:
    api_url: http://127.0.0.1:1
    api_key: pk_prod_abcdef123456
  staging:
    api_url: http://localhost:1
    api_key: pk_staging_abcdef123456
";

/// A local URL whose server drops every connection at once, so `status`
/// fails fast instead of waiting for a connect timeout.
fn closing_server() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            drop(conn);
        }
    });
    url
}

#[test]
fn context_flag_selects_the_server_for_every_command_from_one_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    std::fs::create_dir_all(home.join(".revelara")).unwrap();
    let (prod, staging) = (closing_server(), closing_server());
    std::fs::write(
        home.join(".revelara/config.yaml"),
        TWO_CONTEXTS
            .replace("http://127.0.0.1:1", &prod)
            .replace("http://localhost:1", &staging),
    )
    .unwrap();

    for (args, name, url) in [
        (vec!["--context", "staging", "status"], "staging", &staging),
        (vec!["--context", "prod", "status"], "prod", &prod),
        (vec!["status", "--context", "staging"], "staging", &staging),
        (vec!["status"], "prod", &prod),
    ] {
        let out = config_bin(home).args(&args).output().unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            stdout.contains(&format!("Context: {name}\nAPI URL: {url}\n")),
            "{args:?}: {stdout}"
        );
        assert!(!stdout.contains("abcdef123456"), "key printed: {stdout}");
    }

    let out = config_bin(home)
        .env("RVL_CONTEXT", "staging")
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with(&format!("api_url: {staging}\n")));

    let out = config_bin(home)
        .args(["--context", "qa", "status"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("unknown context \"qa\"; known contexts: prod, staging"),
        "{stderr}"
    );

    // An unknown context fails a scan too, instead of reaching production.
    let out = config_bin(home)
        .args(["--context", "qa", "sync"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .contains("known contexts"));
}

#[test]
fn config_context_commands_list_switch_and_add() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    std::fs::create_dir_all(home.join(".revelara")).unwrap();
    let cfg_path = home.join(".revelara/config.yaml");
    std::fs::write(&cfg_path, TWO_CONTEXTS).unwrap();

    let out = config_bin(home)
        .args(["config", "get-contexts"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("*        prod"), "{stdout}");
    assert!(!stdout.contains("pk_"), "a key must never print: {stdout}");

    let out = config_bin(home)
        .args(["config", "use-context", "staging"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read_to_string(&cfg_path).unwrap(),
        TWO_CONTEXTS.replace("current_context: prod", "current_context: staging")
    );

    let out = config_bin(home)
        .args([
            "config",
            "set-context",
            "dev",
            "--url",
            "https://dev.example.com",
            "--key",
            "pk_dev",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = config_bin(home)
        .args(["--context", "dev", "config", "show"])
        .output()
        .unwrap();
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("api_url: https://dev.example.com\n"));

    let out = config_bin(home)
        .args(["config", "use-context", "nope"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn config_show_masks_the_api_key() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    std::fs::create_dir_all(home.join(".revelara")).unwrap();
    std::fs::write(
        home.join(".revelara/config.yaml"),
        "api_url: https://api.revelara.ai\napi_key: pk_live_abcdef123456\norg_name: acme\n",
    )
    .unwrap();

    let out = config_bin(home)
        .args(["config", "show"])
        .output()
        .expect("failed to run rvl");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        stdout,
        "api_url: https://api.revelara.ai\napi_key: (set)\norg_name: acme\n"
    );
    assert!(
        !stdout.contains("pk_live_abcdef123456"),
        "full key must never print: {stdout}"
    );
}

/// The upgrade needs no action: a file with no contexts reads as context
/// `default`, and no read rewrites it (an earlier change: a migration that ran on
/// every invocation moved files during `--help` and unknown commands).
#[test]
fn a_file_with_no_contexts_reads_as_default_and_no_read_rewrites_it() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    std::fs::create_dir_all(home.join(".revelara")).unwrap();
    let cfg_path = home.join(".revelara/config.yaml");
    let url = closing_server();
    let legacy = format!("api_url: {url}\napi_key: pk_live_abcdef123456\n");
    std::fs::write(&cfg_path, &legacy).unwrap();

    let out = config_bin(home).arg("status").output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains(&format!("Context: default\nAPI URL: {url}\n")),
        "{stdout}"
    );
    let out = config_bin(home)
        .args(["config", "get-contexts"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("*        default"), "{stdout}");

    for args in [
        vec!["config", "show"],
        vec!["--help"],
        vec!["no-such-command"],
    ] {
        config_bin(home).args(&args).output().unwrap();
    }
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), legacy);
}

#[test]
fn config_set_round_trips_and_preserves_unknown_yaml_keys() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    std::fs::create_dir_all(home.join(".revelara")).unwrap();
    let cfg_path = home.join(".revelara/config.yaml");
    std::fs::write(
        &cfg_path,
        "api_url: https://api.revelara.ai\napi_key: pk_live_abcdef123456\nfuture_key: keep-me\n",
    )
    .unwrap();

    let out = config_bin(home)
        .args(["config", "set", "org_name", "my-org"])
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        out.status.success(),
        "config set failed: {stdout}\n{stderr}"
    );
    assert_eq!(stdout, "Set org_name = my-org\n");

    // The first write moves a file with no contexts into context `default`,
    // keeping the unknown key and the sibling values.
    assert_eq!(
        std::fs::read_to_string(&cfg_path).unwrap(),
        "future_key: keep-me\ncontexts:\n  default:\n    api_url: https://api.revelara.ai\n    \
         api_key: pk_live_abcdef123456\n    org_name: my-org\ncurrent_context: default\n"
    );

    // Round-trip: show reads back the value just set.
    let out = config_bin(home)
        .args(["config", "show"])
        .output()
        .expect("failed to run rvl");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("org_name: my-org\n"), "{stdout}");
    assert!(stdout.contains("api_key: (set)\n"), "{stdout}");
}

#[test]
fn config_set_invalid_key_errors_with_rvl_cli_wording() {
    let dir = tempfile::tempdir().unwrap();
    let out = config_bin(dir.path())
        .args(["config", "set", "bogus", "v"])
        .output()
        .expect("failed to run rvl");
    assert_eq!(out.status.code(), Some(2), "usage errors exit 2");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("Unknown config key: bogus"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("Valid keys: api_url, api_key, org_name"),
        "stderr: {stderr}"
    );
}

#[test]
fn completion_generates_a_script_for_each_shell() {
    for shell in ["bash", "zsh", "fish"] {
        let out = bin()
            .args(["completion", shell])
            .output()
            .expect("failed to run rvl");
        assert!(out.status.success(), "completion {shell} exited non-zero");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.is_empty(), "completion {shell} produced no output");
        assert!(
            stdout.contains("rvl"),
            "completion {shell} does not mention the binary name"
        );
    }
}

// --- submission-only flags on the deterministic path ---

/// Every one of these used to be accepted and silently dropped: the scan ran
/// normally, the flag went nowhere, and the user believed it had taken
/// effect. `--format=json` was the worst of them — a script asked for JSON
/// and parsed the human ladder.
#[test]
fn deterministic_scan_rejects_each_submission_only_flag() {
    for (flag, value) in [
        ("--team", Some("backend-team")),
        ("--format", Some("json")),
        ("--timeout", Some("90s")),
        ("--cleanup-on-success", None),
        ("--target", Some(".")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut cmd = bin();
        cmd.arg("scan").arg(dir.path()).arg(flag);
        if let Some(v) = value {
            cmd.arg(v);
        }
        let out = cmd
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("HOME", dir.path())
            .output()
            .expect("failed to run rvl");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "`scan {flag}` must be a usage error (exit 2), got {:?}: {stderr}",
            out.status.code()
        );
        assert!(
            stderr.contains(flag),
            "the error must NAME the flag that was refused: {stderr}"
        );
        assert!(
            stderr.contains("--scan-dir") || stderr.contains("--service"),
            "the error must say what the flag requires: {stderr}"
        );
    }
}

/// The rejection is a USAGE error, so it must fire before the spec cache is
/// even consulted: a mistyped flag is wrong whether or not this machine has a
/// verifiable cache, and exit 1 ("the scanner broke") would hide it.
#[test]
fn the_stray_flag_error_precedes_the_spec_cache_check() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["scan"])
        .arg(dir.path())
        .args(["--team", "backend-team"])
        // An empty cache dir: a plain scan here exits 1 with "no verifiable
        // spec cache". The usage error must win.
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("HOME", dir.path())
        .output()
        .expect("failed to run rvl");
    assert_eq!(out.status.code(), Some(2));
}

/// A deterministic scan with NO submission flag is byte-for-byte what it was:
/// the check only ever looks at flags the user explicitly typed.
#[test]
fn a_plain_deterministic_scan_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_scan_fixtures(dir.path());
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        scan_reached_a_verdict(&out),
        "a flagless scan must still reach a verdict, got {:?}",
        out.status.code()
    );
}

/// Submission mode is untouched: the same flags that were refused above are
/// honored the moment an input selects submission.
#[test]
fn submission_mode_still_accepts_the_same_flags() {
    let dir = tempfile::tempdir().unwrap();
    let findings = dir.path().join("findings.json");
    std::fs::write(&findings, r#"{"findings":[]}"#).unwrap();
    let out = bin()
        .args([
            "scan",
            "--service",
            "checkout-api",
            "--team",
            "backend-team",
        ])
        .arg("--file")
        .arg(&findings)
        .args(["--dry-run", "--format", "json", "--timeout", "90s"])
        .env("HOME", dir.path())
        .env("RVL_API_KEY", "test-key")
        .env("RVL_API_URL", "http://127.0.0.1:1")
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_ne!(
        out.status.code(),
        Some(2),
        "submission mode must not be refused: {stdout} {stderr}"
    );
    assert!(
        stdout.contains("\"dry_run\"") && stdout.contains("checkout-api"),
        "the dry-run summary must describe the submission: {stdout} {stderr}"
    );
}
// --- judgments and the gate ---

/// A production-path `requests.get` with no timeout: one violating site, the
/// class the ratified corpus promotes to blocking.
///
/// The scan root is built under a NAME WE CHOOSE rather than a raw tempdir,
/// because scope is derived from the file path (`rvl_core::scope_of`) and a
/// random temp name containing "test" would silently reclassify the site as
/// test-support and demote it. The judgments match `scope: runtime` exactly.
fn write_runtime_python_fixture(
    tag: &str,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!("rvl-judgments-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let src = root.join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let http_py = src.join("http.py");
    std::fs::write(
        &http_py,
        "import requests\n\n\ndef fetch(url):\n    return requests.get(url)\n",
    )
    .unwrap();

    let packets = root.join("retrieved.jsonl");
    std::fs::write(
        &packets,
        format!(
            "{{\"snapshot_id\":\"fixture\",\"file_path\":{f:?},\"line_number\":5,\"func\":\"get\",\"client_type\":\"requests\",\"snippet\":\"return requests.get(url)\",\"lang\":\"python\"}}\n",
            f = http_py.to_str().unwrap(),
        ),
    )
    .unwrap();

    let specs = root.join("specs.json");
    std::fs::write(
        &specs,
        r#"{"apis":[{"type":"requests","method":"get","site_count":1,"blocking":"yes","bounded_by":["call_arg"],"confidence":0.95,"rationale":"requests defaults to no timeout"}],"configs":[]}"#,
    )
    .unwrap();
    (root, packets, specs)
}

/// A synthetic judgment.
const RELIABILITY_SEED: &str = r#"[{"api":"requests.get","scope":"runtime","verdict":"surface","severity":"high","fix":"Pass timeout=(connect, read); requests defaults to NO timeout. RC-019.","control":"RC-019"}]"#;

/// WITH judgments the same scan BLOCKS and exits 3.
#[test]
fn judged_findings_block_the_commit_and_exit_3() {
    let (root, packets, specs) = write_runtime_python_fixture("blocking");
    let judgments = root.join("judgments.json");
    std::fs::write(&judgments, RELIABILITY_SEED).unwrap();

    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--judgments")
        .arg(&judgments)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "a ratified high-severity judgment must wedge the commit:\n{stdout}\n{stderr}"
    );
    assert!(stdout.contains("BLOCKING"), "no BLOCKING section: {stdout}");
    assert!(
        stdout.contains("RC-019"),
        "the finding must be born control-mapped: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// WITHOUT judgments the identical scan finds the identical site, surfaces it,
/// and exits 0. The finding is never dropped — it is simply ungraded, and
/// ungraded is advisory. This is what every scan did before the corpus shipped,
/// and it is what an OLD cache (no judgments section) still does.
#[test]
fn unjudged_findings_stay_advisory_and_exit_0() {
    let (root, packets, specs) = write_runtime_python_fixture("advisory");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert_eq!(
        out.status.code(),
        Some(0),
        "an unjudged class must not block:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("not yet graded"),
        "the finding must still surface, honestly labelled: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Options passed with `**` that the scan cannot read may hold the timeout:
/// such a call is undecided, not a blocking missing timeout. A plain call in
/// the same scan still blocks.
#[test]
fn unread_expanded_options_are_undecided_not_a_missing_timeout() {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        rvl_testgate::skip(
            "unread_expanded_options_are_undecided_not_a_missing_timeout",
            "no python3",
        );
        return;
    }
    let root = std::env::temp_dir().join(format!("rvl-expanded-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let src = root.join("svc");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("fetcher.py"),
        "import requests\n\n\n\
         def fetch(url, options):\n    return requests.get(url, **options)\n\n\n\
         def fetch_session(url, options):\n    session = requests.Session()\n    \
         return session.get(url, **options)\n\n\n\
         def fetch_plain(url):\n    return requests.get(url)\n",
    )
    .unwrap();
    let specs = root.join("specs.json");
    std::fs::write(
        &specs,
        r#"{"apis":[{"type":"requests","method":"get","site_count":1,"blocking":"yes","bounded_by":["call_arg"],"confidence":0.95,"rationale":"invented"},{"type":"requests.Session","method":"get","site_count":1,"blocking":"yes","bounded_by":["call_arg"],"confidence":0.95,"rationale":"invented"}],"configs":[]}"#,
    )
    .unwrap();
    let judgments = root.join("judgments.json");
    std::fs::write(
        &judgments,
        r#"[{"api":"requests.get","scope":"runtime","verdict":"surface","severity":"high","fix":"Pass a timeout.","control":"RC-019"},{"api":"requests.Session.get","scope":"runtime","verdict":"surface","severity":"high","fix":"Pass a timeout.","control":"RC-019"}]"#,
    )
    .unwrap();
    let out_path = root.join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(&src)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--judgments")
        .arg(&judgments)
        .arg("--out")
        .arg(&out_path)
        .env(
            "RVL_PYINDEX",
            helpers_dir().join("pyindex").join("pyindex.py"),
        )
        .env("RVL_CACHE_DIR", root.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "the plain call still blocks:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let sites = doc["sites"].as_array().unwrap();
    for (line, verdict) in [(5, "abstain"), (10, "abstain"), (14, "violates")] {
        let rows = verdicts_for(sites, &format!("fetcher.py:{line}"));
        assert!(
            !rows.is_empty() && rows.iter().all(|(v, _)| v == verdict),
            "line {line}: {rows:?}"
        );
    }
    let undecided: Vec<&str> = doc["undecided"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|u| u["site"].as_str())
        .collect();
    for line in [5, 10] {
        assert!(
            undecided
                .iter()
                .any(|s| s.ends_with(&format!("fetcher.py:{line}"))),
            "line {line} is undecided: {undecided:?}"
        );
    }
    let blocking = stdout.split("BLOCKING").nth(1).unwrap_or_default();
    assert!(
        blocking.contains("fetcher.py:14") && !blocking.contains("fetcher.py:5"),
        "{stdout}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// One runtime call with no deadline on an invented client, scanned with
/// `judgments`. Returns the exit code, stdout and the `--out` document.
fn scan_invented_client(tag: &str, judgments: &str) -> (Option<i32>, String, serde_json::Value) {
    let root = std::env::temp_dir().join(format!("rvl-shadow-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let src = root.join("svc");
    std::fs::create_dir_all(&src).unwrap();
    let relay = src.join("relay.py");
    std::fs::write(
        &relay,
        "import quillwire\n\n\ndef pull(url):\n    return quillwire.fetch(url)\n",
    )
    .unwrap();
    let packets = root.join("retrieved.jsonl");
    std::fs::write(
        &packets,
        format!(
            "{{\"snapshot_id\":\"fixture\",\"file_path\":{f:?},\"line_number\":5,\"func\":\"fetch\",\"client_type\":\"quillwire\",\"snippet\":\"return quillwire.fetch(url)\",\"lang\":\"python\"}}\n",
            f = relay.to_str().unwrap(),
        ),
    )
    .unwrap();
    let specs = root.join("specs.json");
    std::fs::write(
        &specs,
        r#"{"apis":[{"type":"quillwire","method":"fetch","site_count":1,"blocking":"yes","bounded_by":["call_arg"],"confidence":0.9,"rationale":"waits with no deadline"}],"configs":[]}"#,
    )
    .unwrap();
    let judgments_path = root.join("judgments.json");
    std::fs::write(&judgments_path, judgments).unwrap();
    let out_path = root.join("out.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--judgments")
        .arg(&judgments_path)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let doc = std::fs::read_to_string(&out_path)
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap_or(serde_json::Value::Null);
    let _ = std::fs::remove_dir_all(&root);
    (
        out.status.code(),
        format!("{stdout}{}", String::from_utf8_lossy(&out.stderr)),
        doc,
    )
}

const SHADOWED_MEDIUM: &str = r#"[{"api":"quillwire.fetch","scope":"runtime","verdict":"surface","severity":"medium","shadow_severity":"high","fix":"pass a deadline","control":"RC-019","source_kind":"computed"}]"#;

/// A medium judgment whose shadow severity is high: advisory, listed again
/// under WOULD BLOCK, `would_block` in `--out`, and the advisory exit.
#[test]
fn a_shadow_severity_shows_would_block_and_keeps_the_advisory_exit() {
    let (code, out, doc) = scan_invented_client("shadow", SHADOWED_MEDIUM);
    let (plain_code, plain_out, _) = scan_invented_client(
        "plain",
        &SHADOWED_MEDIUM.replace(r#""shadow_severity":"high","#, ""),
    );
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(code, plain_code, "{plain_out}");
    assert!(
        out.contains("ADVISORY") && out.contains("WOULD BLOCK"),
        "{out}"
    );
    assert!(!plain_out.contains("WOULD BLOCK"), "{plain_out}");
    assert!(out.contains("severity: medium (computed)"), "{out}");
    let f = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "quillwire.fetch")
        .unwrap_or_else(|| panic!("no finding: {doc}"));
    assert_eq!(f["severity"], "advisory", "{f}");
    assert_eq!(f["shadow_severity"], "high", "{f}");
    assert_eq!(f["would_block"], true, "{f}");
    assert_eq!(doc["exit"], 0, "{doc}");
}

/// A shadow severity outside the four names refuses the judgments file and
/// says which judgment and value.
#[test]
fn an_unknown_shadow_severity_refuses_the_judgments_file() {
    let (code, out, _) = scan_invented_client(
        "unknown",
        &SHADOWED_MEDIUM.replace(
            r#""shadow_severity":"high""#,
            r#""shadow_severity":"urgent""#,
        ),
    );
    assert!(!matches!(code, Some(0) | Some(EXIT_BLOCKED)), "{out}");
    assert!(
        out.contains("quillwire.fetch") && out.contains("\"urgent\""),
        "{out}"
    );
}

/// The dev override announces itself every time, exactly as `--specs-file`
/// does. A grading layer that did not come out of the signed artifact must
/// never apply silently: it is the one input that can wedge a commit.
#[test]
fn the_judgments_override_is_loudly_announced() {
    let (root, packets, specs) = write_runtime_python_fixture("announce");
    let judgments = root.join("judgments.json");
    std::fs::write(&judgments, RELIABILITY_SEED).unwrap();

    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--judgments")
        .arg(&judgments)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.to_uppercase().contains("UNVERIFIED") && stderr.contains("--judgments"),
        "the judgments override must announce itself: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

// --- build/dev scope from repo evidence ---

/// `pyproject` is written verbatim, so a caller can vary the ONE thing under
/// test — whether the manifest declares the build hook.
///
/// Built under a name we choose, not a raw tempdir: scope is path-derived and
/// a random temp name containing "test" would demote every site to test
/// support. Packet paths are repo-relative, as the real retrievers emit them.
///
/// The scan artifacts (packets, specs, judgments) sit OUTSIDE the scanned
/// tree. Inside it they would be repo evidence themselves — the packet stream
/// names every file it carries, which is exactly the "something references
/// this script" signal the unreferenced-script rule looks for.
fn write_build_tooling_fixture(
    tag: &str,
    pyproject: &str,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let base = std::env::temp_dir().join(format!("rvl-devscope-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("repo");
    std::fs::create_dir_all(&root).unwrap();
    let w = |rel: &str, body: &str| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    w("pyproject.toml", pyproject);
    w(
        "hatch_build.py",
        "import subprocess\n\n\nclass CustomBuildHook:\n    def initialize(self):\n        \
         subprocess.run(['npm', 'run', 'build'])\n",
    );
    w(
        "contribution_stats.py",
        "import subprocess\n\n\ndef main():\n    subprocess.run(['git', 'ls-files'])\n\n\n\
         if __name__ == '__main__':\n    main()\n",
    );
    w(
        "pkg/plugin.py",
        "import subprocess\n\n\ndef install(name):\n    subprocess.run(['pip', 'install', name])\n",
    );

    let packets = base.join("retrieved.jsonl");
    let site = |f: &str, line: u32| {
        format!(
            "{{\"snapshot_id\":\"fixture\",\"file_path\":\"{f}\",\"line_number\":{line},\
             \"func\":\"run\",\"client_type\":\"subprocess\",\
             \"snippet\":\"subprocess.run(cmd)\",\"lang\":\"python\"}}\n"
        )
    };
    std::fs::write(
        &packets,
        format!(
            "{}{}{}",
            site("hatch_build.py", 6),
            site("contribution_stats.py", 5),
            site("pkg/plugin.py", 5),
        ),
    )
    .unwrap();

    let specs = base.join("specs.json");
    std::fs::write(
        &specs,
        r#"{"apis":[{"type":"subprocess","method":"run","site_count":3,"blocking":"yes","bounded_by":["call_arg"],"confidence":0.95,"rationale":"subprocess.run waits forever without timeout="}],"configs":[]}"#,
    )
    .unwrap();

    let judgments = base.join("judgments.json");
    std::fs::write(
        &judgments,
        r#"[{"api":"subprocess.run","scope":"runtime","verdict":"surface","severity":"high","fix":"Pass timeout=. RC-019.","control":"RC-019"}]"#,
    )
    .unwrap();
    (root, packets, specs)
}

/// Everything before the ADVISORY section: the findings that wedge a commit.
fn blocking_section(stdout: &str) -> &str {
    stdout.split("■ ADVISORY").next().unwrap_or(stdout)
}

fn scan_fixture(
    root: &std::path::Path,
    packets: &std::path::Path,
    specs: &std::path::Path,
) -> String {
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(packets)
        .arg(root)
        .arg("--specs-file")
        .arg(specs)
        .arg("--judgments")
        .arg(root.parent().unwrap().join("judgments.json"))
        .env("RVL_CACHE_DIR", root.parent().unwrap().join("cache"))
        .output()
        .expect("failed to run rvl");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Declared tooling must not block; product code must.
#[test]
fn declared_build_tooling_does_not_block_but_product_code_still_does() {
    let (root, packets, specs) = write_build_tooling_fixture(
        "declared",
        "[project]\nname = \"demo\"\n\n[tool.hatch.build.hooks.custom]\n",
    );
    let stdout = scan_fixture(&root, &packets, &specs);
    let blocking = blocking_section(&stdout);
    assert!(
        blocking.contains("pkg/plugin.py"),
        "a real runtime path must still wedge the commit: {stdout}"
    );
    assert!(
        !blocking.contains("hatch_build.py"),
        "a build hook the manifest declares must not block: {stdout}"
    );
    assert!(
        !blocking.contains("contribution_stats.py"),
        "a root script nothing in the repo references must not block: {stdout}"
    );
    // DEMOTED, NEVER HIDDEN. Both tooling sites collapse into one advisory
    // dev_only class (the ladder shows one example site per class, so the
    // count is what proves the second one is in there) — the finding is still
    // on screen, it just no longer wedges the commit.
    let advisory = stdout.split("■ ADVISORY").nth(1).unwrap_or_default();
    assert!(
        advisory.contains("contribution_stats.py") && advisory.contains("2 sites"),
        "both tooling sites must still be reported, as advisory: {stdout}"
    );
    let _ = std::fs::remove_dir_all(root.parent().unwrap());
}

/// The other half of the rule, and the reason this is evidence and not a
/// filename list: with no `[tool.hatch.build.hooks.custom]` table, hatchling
/// never runs `hatch_build.py`, so it is ordinary code and keeps blocking.
/// The FILE IS BYTE-IDENTICAL between the two tests; only the manifest differs.
#[test]
fn an_undeclared_hatch_build_py_still_blocks() {
    let (root, packets, specs) =
        write_build_tooling_fixture("undeclared", "[project]\nname = \"demo\"\n");
    let stdout = scan_fixture(&root, &packets, &specs);
    assert!(
        blocking_section(&stdout).contains("hatch_build.py"),
        "without the declaration the name proves nothing: {stdout}"
    );
    let _ = std::fs::remove_dir_all(root.parent().unwrap());
}

/// A root script the repo DOES wire up (a Makefile recipe here) is not
/// tooling-by-absence: one mention anywhere keeps it on the runtime path.
#[test]
fn a_referenced_root_script_still_blocks() {
    let (root, packets, specs) = write_build_tooling_fixture(
        "referenced",
        "[project]\nname = \"demo\"\n\n[tool.hatch.build.hooks.custom]\n",
    );
    std::fs::write(
        root.join("Makefile"),
        "stats:\n\tpython contribution_stats.py\n",
    )
    .unwrap();
    let stdout = scan_fixture(&root, &packets, &specs);
    assert!(
        blocking_section(&stdout).contains("contribution_stats.py"),
        "a script the repo invokes must keep blocking: {stdout}"
    );
    let _ = std::fs::remove_dir_all(root.parent().unwrap());
}
// --- the changed set comes from GIT, not from the packet index ---

/// A real git repo carrying a pre-existing BLOCKING finding (a hardcoded AWS
/// key in a committed file) that the author is not touching. The content lane
/// runs in-process on every warm scan, so this fixture blocks without needing
/// a language helper, a spec cache or a judgment corpus — the gate contract is
/// what is under test, not the detector.
fn git_repo_with_pre_existing_blocking_finding(dir: &std::path::Path) -> std::path::PathBuf {
    fn git(root: &std::path::Path, args: &[&str]) {
        let out = std::process::Command::new("git")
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

    let root = dir.join("repo");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("pyproject.toml"), "[project]\nname = \"svc\"\n").unwrap();
    std::fs::write(
        root.join("legacy.py"),
        "import requests\n\nAWS_KEY = \"AKIAZZ3RVLQ7SG7JBX2Q\"\n\n\ndef fetch(url):\n    \
         return requests.get(url)\n",
    )
    .unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["config", "user.email", "t@example.com"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "seed"]);
    root
}

fn stage(root: &std::path::Path, args: &[&str]) {
    let out = std::process::Command::new("git")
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

/// A hook scan of that repo with `--changed-only` unset DOES block: proof the
/// fixture's pre-existing finding is real, so the scoped runs below are
/// passing because of the scope and not because there was nothing to find.
#[test]
fn the_fixtures_pre_existing_finding_really_blocks_an_unscoped_scan() {
    let dir = tempfile::tempdir().unwrap();
    let root = git_repo_with_pre_existing_blocking_finding(dir.path());
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    let out = bin()
        .arg("scan")
        .arg(&root)
        .args(["--incremental", "--specs-file"])
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "fixture must carry a blocking finding: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// THE REGRESSION THAT MATTERS MOST: a COLD packet index plus one
/// trivial staged file must gate on that file alone. Before this fix the
/// changed set came from `plan_reload`, which on a cold index has no stored
/// hash to compare against and therefore called every file changed — so the
/// FIRST commit after installing the hook was blocked by the repository's
/// entire pre-existing debt, at the exact moment the author decides whether
/// to keep the hook.
#[test]
fn cold_index_gates_on_the_staged_file_only_not_the_whole_repo() {
    let dir = tempfile::tempdir().unwrap();
    let root = git_repo_with_pre_existing_blocking_finding(dir.path());
    std::fs::write(root.join("test.file"), "").unwrap();
    stage(&root, &["add", "test.file"]);
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    // No RVL_INDEX_DIR content anywhere: this is a first-ever hook run.
    let out = bin()
        .arg("scan")
        .arg(&root)
        .args([
            "--incremental",
            "--changed-only",
            "--hook",
            "pre-commit",
            "--scan-budget",
            "0",
            "--specs-file",
        ])
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "a cold index must not gate on findings the author did not \
         introduce:\n{stdout}\n{stderr}"
    );
    assert!(
        !stdout.contains("legacy.py"),
        "an untouched file must not appear in a change-scoped ladder: {stdout}"
    );
    assert!(
        stderr.contains("staged paths"),
        "the scan must state that its scope came from git: {stderr}"
    );
}

/// DETERMINISM ACROSS RUNS. The same command over identical code must reach
/// the same verdict whether or not a previous run warmed the index. Before the
/// fix run 1 blocked (cold index = everything changed) and run 2 passed
/// (warm index = nothing changed) — the gate was a function of cache state.
#[test]
fn the_gate_verdict_is_identical_cold_and_warm() {
    let dir = tempfile::tempdir().unwrap();
    let root = git_repo_with_pre_existing_blocking_finding(dir.path());
    std::fs::write(root.join("test.file"), "").unwrap();
    stage(&root, &["add", "test.file"]);
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    let mut codes = Vec::new();
    for _ in 0..2 {
        let out = bin()
            .arg("scan")
            .arg(&root)
            .args([
                "--incremental",
                "--changed-only",
                "--hook",
                "pre-commit",
                "--scan-budget",
                "0",
                "--specs-file",
            ])
            .arg(&specs)
            // The SAME index dir both times: run 1 warms it, run 2 reuses it.
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("RVL_INDEX_DIR", dir.path().join("index"))
            .env("HOME", dir.path().join("home"))
            .output()
            .expect("failed to run rvl");
        codes.push(out.status.code());
    }
    assert_eq!(
        codes[0], codes[1],
        "cold and warm runs over identical code must agree"
    );
    assert_eq!(codes[0], Some(0), "and both must be clean");
}

/// STAGED, NOT WORKING TREE. The offending file is present and dirty in the
/// working tree but NOT staged, so it is not being committed and cannot block.
#[test]
fn an_unstaged_edit_cannot_block_a_pre_commit_scan() {
    let dir = tempfile::tempdir().unwrap();
    let root = git_repo_with_pre_existing_blocking_finding(dir.path());
    // Author stages a clean new file; the secret-bearing file is merely dirty.
    std::fs::write(root.join("clean.py"), "VALUE = 1\n").unwrap();
    stage(&root, &["add", "clean.py"]);
    std::fs::write(
        root.join("legacy.py"),
        "import requests\n\nAWS_KEY = \"AKIAZZ3RVLQ7SG7JBX2Q\"\n# unstaged edit\n",
    )
    .unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    let out = bin()
        .arg("scan")
        .arg(&root)
        .args([
            "--incremental",
            "--changed-only",
            "--hook",
            "pre-commit",
            "--scan-budget",
            "0",
            "--specs-file",
        ])
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "an unstaged change is not part of the commit:\n{stdout}\n{stderr}"
    );
}

/// Run the pre-commit gate over `root`, exactly as the installed shim does.
fn pre_commit_gate(dir: &std::path::Path, root: &std::path::Path) -> std::process::Output {
    let specs = dir.join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
    bin()
        .arg("scan")
        .arg(root)
        .args([
            "--incremental",
            "--changed-only",
            "--hook",
            "pre-commit",
            "--scan-budget",
            "0",
            "--specs-file",
        ])
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.join("cache"))
        .env("RVL_INDEX_DIR", dir.join("index"))
        .env("HOME", dir.join("home"))
        .env_remove("RVL_FORCE")
        .output()
        .expect("failed to run rvl")
}

/// PARTIAL STAGING IS REFUSED. The staged hunk puts the file in
/// scope, but every lane reads WORKING-TREE bytes, so the scan would judge
/// content that is not the content being committed. That used to be a note on
/// stderr over a verdict the commit did not earn; it is now an error. Exit 1,
/// not `EXIT_BLOCKED`: the code was never judged.
#[test]
fn a_partially_staged_file_is_refused_not_judged_on_working_tree_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let root = git_repo_with_pre_existing_blocking_finding(dir.path());
    std::fs::write(root.join("half.py"), "VALUE = 1\n").unwrap();
    stage(&root, &["add", "half.py"]);
    // Further edit, deliberately NOT staged.
    std::fs::write(root.join("half.py"), "VALUE = 1\nOTHER = 2\n").unwrap();

    let out = pre_commit_gate(dir.path(), &root);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(1),
        "a partially staged file must fail the gate as 'not judged':\n{stdout}\n{stderr}"
    );
    assert!(
        stderr.contains("half.py") && stderr.contains("unstaged edits"),
        "the refusal must name the partially staged file: {stderr}"
    );
    assert!(
        stderr.contains("git stash --keep-index"),
        "the refusal must say how to get the staged content judged: {stderr}"
    );
    assert!(
        !stdout.contains("commit clean"),
        "a refused scan must not print a verdict: {stdout}"
    );
}

/// THE RACE THE REFUSAL CLOSES. The author stages a secret, then deletes it
/// from the working tree without staging the deletion. The working tree is
/// clean, the commit is not. A gate that read working-tree bytes passed this
/// commit; the verdict must never be `0` here.
#[test]
fn a_staged_secret_hidden_by_an_unstaged_edit_cannot_pass_the_gate() {
    let dir = tempfile::tempdir().unwrap();
    let root = git_repo_with_pre_existing_blocking_finding(dir.path());
    std::fs::write(
        root.join("leak.py"),
        "GITHUB_TOKEN = \"ghp_SG7jb0Qq2ZrvlScAn9xKdTm4Wp6Yh1Bc3Nf5\"\n",
    )
    .unwrap();
    stage(&root, &["add", "leak.py"]);
    std::fs::write(root.join("leak.py"), "VALUE = 1\n").unwrap();

    let out = pre_commit_gate(dir.path(), &root);
    assert_ne!(
        out.status.code(),
        Some(0),
        "the staged secret is what gets committed; a clean working tree must \
         not buy a clean verdict:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The refusal is scoped to the gap, not to staging in general: once the
/// working tree and the index agree on the file, the same commit is judged.
#[test]
fn a_fully_staged_file_is_still_judged_by_the_pre_commit_gate() {
    let dir = tempfile::tempdir().unwrap();
    let root = git_repo_with_pre_existing_blocking_finding(dir.path());
    std::fs::write(root.join("half.py"), "VALUE = 1\n").unwrap();
    stage(&root, &["add", "half.py"]);
    std::fs::write(root.join("half.py"), "VALUE = 1\nOTHER = 2\n").unwrap();
    stage(&root, &["add", "half.py"]);

    let out = pre_commit_gate(dir.path(), &root);
    assert_eq!(
        out.status.code(),
        Some(0),
        "index and working tree agree, so the scan must run:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// THE REFERENCE CI JOB SHIPS, and the copy in the docs is the file.
/// docs/gating.md names the required CI check as the guard and
/// the hook as the fast path; a guard nobody can copy is not a guard.
#[test]
fn gating_docs_ship_the_reference_ci_job_verbatim() {
    let docs = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into()),
    )
    .join("../../docs");
    let job = std::fs::read_to_string(docs.join("examples/rvl-gate.yml"))
        .expect("docs/examples/rvl-gate.yml must exist");
    let gating = std::fs::read_to_string(docs.join("gating.md")).unwrap();
    assert!(
        gating.contains(job.trim_end()),
        "docs/gating.md must carry docs/examples/rvl-gate.yml verbatim"
    );
    for needle in ["pull_request", "merge_group", "--strict", "lang_status"] {
        assert!(job.contains(needle), "reference job must mention {needle}");
    }
}

/// PRE-PUSH picks up the commits in the pushed range, so a finding introduced
/// by an unpushed commit blocks even though the working tree is clean — the
/// case a staged-paths-only gate would report as "nothing changed".
#[test]
fn pre_push_gates_on_the_pushed_range_not_the_working_tree() {
    let dir = tempfile::tempdir().unwrap();
    let root = git_repo_with_pre_existing_blocking_finding(dir.path());
    let remote = dir.path().join("remote.git");
    stage(&root, &["init", "-q", "--bare", remote.to_str().unwrap()]);
    stage(
        &root,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    stage(&root, &["push", "-q", "-u", "origin", "main"]);
    // A committed-but-unpushed secret: clean working tree, dirty range.
    std::fs::write(
        root.join("new_leak.py"),
        "GITHUB_TOKEN = \"ghp_SG7jb0Qq2ZrvlScAn9xKdTm4Wp6Yh1Bc3Nf5\"\n",
    )
    .unwrap();
    stage(&root, &["add", "-A"]);
    stage(&root, &["commit", "-qm", "leak"]);
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    let out = bin()
        .arg("scan")
        .arg(&root)
        .args([
            "--incremental",
            "--changed-only",
            "--hook",
            "pre-push",
            "--scan-budget",
            "0",
            "--specs-file",
        ])
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("branch upstream"),
        "pre-push must scope to the pushed range: {stderr}"
    );
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "a secret in an unpushed commit must block the push:\n{stdout}\n{stderr}"
    );
    assert!(
        !stdout.contains("legacy.py"),
        "and the already-pushed file must stay out of scope: {stdout}"
    );
    // The verdict and the bypass hint name the operation that was stopped:
    // both said "commit" here, to someone running `git push`.
    assert!(
        stdout.contains("blocking finding to push") && stdout.contains("push blocked; use"),
        "a blocked pre-push must say push: {stdout}"
    );
    assert!(
        !stdout.contains("to commit") && !stdout.contains("commit blocked"),
        "a blocked pre-push must not talk about a commit: {stdout}"
    );
}

/// The pre-commit half of an earlier change: the same block under `--hook
/// pre-commit` keeps saying commit.
#[test]
fn a_blocked_pre_commit_says_commit() {
    let dir = tempfile::tempdir().unwrap();
    let root = git_repo_with_pre_existing_blocking_finding(dir.path());
    std::fs::write(
        root.join("new_leak.py"),
        "GITHUB_TOKEN = \"ghp_SG7jb0Qq2ZrvlScAn9xKdTm4Wp6Yh1Bc3Nf5\"\n",
    )
    .unwrap();
    stage(&root, &["add", "new_leak.py"]);
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    let out = bin()
        .arg("scan")
        .arg(&root)
        .args([
            "--incremental",
            "--changed-only",
            "--hook",
            "pre-commit",
            "--scan-budget",
            "0",
            "--specs-file",
        ])
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "a staged secret must block the commit:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("blocking finding to commit") && stdout.contains("commit blocked; use"),
        "a blocked pre-commit must say commit: {stdout}"
    );
    assert!(
        !stdout.contains("to push") && !stdout.contains("push blocked"),
        "a blocked pre-commit must not talk about a push: {stdout}"
    );
}

/// NOT A GIT REPO: refuse, loudly. Falling back to a whole-repo gate is the
/// exact defect this fix removes, and silently reporting "nothing changed"
/// would be a gate that passes everything. Exit 1 ("the scanner could not do
/// what you asked"), never 0 and never EXIT_BLOCKED.
#[test]
fn changed_only_outside_a_git_repo_refuses_instead_of_gating_on_everything() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("plain");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("pyproject.toml"), "[project]\nname = \"svc\"\n").unwrap();
    std::fs::write(
        root.join("legacy.py"),
        "AWS_KEY = \"AKIAZZ3RVLQ7SG7JBX2Q\"\n",
    )
    .unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    let out = bin()
        .arg("scan")
        .arg(&root)
        .args(["--incremental", "--changed-only", "--specs-file"])
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(1),
        "an unanswerable scope must fail, not fall open or fall silent: {stderr}"
    );
    assert!(
        stderr.contains("could not determine the changed set from git"),
        "and it must say why: {stderr}"
    );
}

/// Without `--changed-only`, a scan outside a git work tree is unaffected: it
/// was never claiming to be scoped, so it reports the whole repo as before.
#[test]
fn a_full_scan_outside_a_git_repo_still_works() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("plain");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("pyproject.toml"), "[project]\nname = \"svc\"\n").unwrap();
    std::fs::write(
        root.join("legacy.py"),
        "AWS_KEY = \"AKIAZZ3RVLQ7SG7JBX2Q\"\n",
    )
    .unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();

    let out = bin()
        .arg("scan")
        .arg(&root)
        .args(["--incremental", "--specs-file"])
        .arg(&specs)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("failed to run rvl");
    assert!(
        scan_reached_a_verdict(&out),
        "unscoped scans must be unaffected by the git requirement: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// --- the CI base-ref chain: `--changed-only` in a PR checkout ---

/// THE SHAPE THE GATE EXISTS FOR, synthesized exactly as CI produces it: a
/// base branch, a feature branch whose commits carry the offending code, a
/// CLEAN working tree, and HEAD detached-equivalent on the feature tip. The
/// base branch also moves on afterwards, as it does in any real PR, so the
/// three-dot range has something to exclude.
///
/// The planted secret is the content lane's, so this runs with an empty spec
/// file and no language helper: what is under test is the SCOPE, not a
/// detector.
fn pr_checkout_repo(dir: &std::path::Path) -> std::path::PathBuf {
    fn git(root: &std::path::Path, args: &[&str]) {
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
    let root = dir.join("repo");
    std::fs::create_dir_all(&root).unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["config", "user.email", "t@example.com"]);
    git(&root, &["config", "user.name", "Test"]);
    std::fs::write(root.join("pyproject.toml"), "[project]\nname = \"svc\"\n").unwrap();
    std::fs::write(root.join("clean.py"), "VALUE = 1\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "seed"]);

    // The PR: one commit, carrying the finding, COMMITTED (so the tree is
    // clean, exactly as a CI checkout leaves it).
    git(&root, &["checkout", "-q", "-b", "feature"]);
    std::fs::write(
        root.join("leak.py"),
        format!("SECRET = \"{}\"\n", ["AKIA", "ZZ3RVLQ7SG7JBX2Q"].concat()),
    )
    .unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "pr work"]);

    // Meanwhile, unrelated work lands on the base branch.
    git(&root, &["checkout", "-q", "main"]);
    std::fs::write(root.join("other.py"), "OTHER = 2\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "unrelated"]);
    git(&root, &["checkout", "-q", "feature"]);
    root
}

fn pr_scan(root: &std::path::Path, dir: &std::path::Path, specs: &std::path::Path) -> Command {
    let mut c = bin();
    c.arg("scan")
        .arg(root)
        .args(["--incremental", "--changed-only", "--specs-file"])
        .arg(specs)
        .env("RVL_CACHE_DIR", dir.join("cache"))
        .env("RVL_INDEX_DIR", dir.join("index"))
        .env("HOME", dir.join("home"));
    c
}

fn empty_specs(dir: &std::path::Path) -> std::path::PathBuf {
    let specs = dir.join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
    specs
}

/// THE CASE, end to end. Same repo, same commit, same command — the only
/// difference is whether the base-ref chain is populated, which in a real
/// GitHub PR run it always is.
///
/// BEFORE (no base ref anywhere): the working-tree question, a clean tree, an
/// empty changed set, and exit 0 — a gate reporting success having read no
/// files. AFTER (`GITHUB_BASE_REF`, no flag): `main...HEAD`, the PR's own
/// file, and the gate fires.
#[test]
fn a_clean_pr_checkout_passes_with_no_base_ref_and_blocks_once_github_base_ref_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = pr_checkout_repo(dir.path());
    let specs = empty_specs(dir.path());

    // BEFORE: nothing in the chain. The clean tree answers "nothing changed".
    let out = pr_scan(&root, dir.path(), &specs)
        .output()
        .expect("run rvl");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "with no base ref the working-tree question is empty — this is the \
         silent pass: {stderr}"
    );
    assert!(
        stderr.contains("working tree"),
        "and it must at least say which question it asked: {stderr}"
    );

    // AFTER: the env var every `pull_request` event exports, and NO --base.
    let out = pr_scan(&root, dir.path(), &specs)
        .env("GITHUB_BASE_REF", "main")
        .output()
        .expect("run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "the PR's own committed finding must fire the gate:\n{stdout}\n{stderr}"
    );
    assert!(
        stderr.contains("main...HEAD") && stderr.contains("GITHUB_BASE_REF"),
        "the scan must state its scope and which link produced it: {stderr}"
    );
    assert!(
        !stdout.contains("other.py"),
        "work that landed on the base branch is not this PR's: {stdout}"
    );
}

/// `--base` is the TOP of the chain: it wins over an env var that would have
/// scoped the run somewhere else. `GITHUB_BASE_REF=feature` alone would make
/// the range empty (HEAD is `feature`) and pass; the flag makes it fire.
#[test]
fn the_base_flag_outranks_the_ci_environment() {
    let dir = tempfile::tempdir().unwrap();
    let root = pr_checkout_repo(dir.path());
    let specs = empty_specs(dir.path());

    let out = pr_scan(&root, dir.path(), &specs)
        .env("GITHUB_BASE_REF", "feature")
        .output()
        .expect("run rvl");
    assert_eq!(
        out.status.code(),
        Some(0),
        "control: HEAD...HEAD is genuinely empty"
    );

    let out = pr_scan(&root, dir.path(), &specs)
        .env("GITHUB_BASE_REF", "feature")
        .args(["--base", "main"])
        .output()
        .expect("run rvl");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "--base must outrank GITHUB_BASE_REF: {stderr}"
    );
    assert!(stderr.contains("--base flag"), "{stderr}");
}

/// `.revelara.yaml scanner.base_ref` is the BOTTOM of the chain, not the top:
/// it answers when nothing else does, and a CI event's base branch outranks a
/// checked-in default. Both halves are asserted, because getting this
/// backwards would silently pin every CI run to a stale repo default.
#[test]
fn the_yaml_base_ref_answers_last_and_the_ci_env_outranks_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = pr_checkout_repo(dir.path());
    let specs = empty_specs(dir.path());

    // Only the config: it answers, and the gate fires.
    std::fs::write(
        root.join(".revelara.yaml"),
        "project: svc\nscanner:\n  base_ref: main\n",
    )
    .unwrap();
    let out = pr_scan(&root, dir.path(), &specs)
        .output()
        .expect("run rvl");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "scanner.base_ref must be read: {stderr}"
    );
    assert!(stderr.contains("scanner.base_ref"), "{stderr}");

    // Config says `feature` (an empty range); the CI event says `main`. The
    // event wins, so the gate still fires.
    std::fs::write(
        root.join(".revelara.yaml"),
        "project: svc\nscanner:\n  base_ref: feature\n",
    )
    .unwrap();
    let out = pr_scan(&root, dir.path(), &specs)
        .env("GITHUB_BASE_REF", "main")
        .output()
        .expect("run rvl");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(EXIT_BLOCKED),
        "the CI event must outrank the checked-in default: {stderr}"
    );
    assert!(stderr.contains("GITHUB_BASE_REF"), "{stderr}");
}

/// Both remaining env links are honoured, at their own positions: GitLab's
/// merge-request variable, and rvl's own override which outranks both CI ones.
#[test]
fn the_gitlab_and_rvl_env_links_are_honoured_at_their_own_positions() {
    let dir = tempfile::tempdir().unwrap();
    let root = pr_checkout_repo(dir.path());
    let specs = empty_specs(dir.path());

    let out = pr_scan(&root, dir.path(), &specs)
        .env("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "main")
        .output()
        .expect("run rvl");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(EXIT_BLOCKED), "{stderr}");
    assert!(
        stderr.contains("CI_MERGE_REQUEST_TARGET_BRANCH_NAME"),
        "{stderr}"
    );

    // RVL_BASE_REF sits ABOVE both CI variables: it is the operator's
    // override, so it answers even when the CI event named something else.
    let out = pr_scan(&root, dir.path(), &specs)
        .env("RVL_BASE_REF", "main")
        .env("GITHUB_BASE_REF", "feature")
        .env("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "feature")
        .output()
        .expect("run rvl");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(EXIT_BLOCKED), "{stderr}");
    assert!(stderr.contains("RVL_BASE_REF"), "{stderr}");
}

/// UNFETCHED IS NOT UNSET, and it is NOT a pass. A shallow CI clone (the
/// `actions/checkout` default) has `GITHUB_BASE_REF` set to a branch it never
/// downloaded. Falling back to the working-tree question there would be the
/// original bug wearing a different hat: clean tree, no findings, exit 0.
/// Instead the run FAILS, names the unfetched ref, and prints the fix.
#[test]
fn a_configured_but_unfetched_base_ref_fails_loudly_instead_of_passing() {
    let dir = tempfile::tempdir().unwrap();
    let root = pr_checkout_repo(dir.path());
    let specs = empty_specs(dir.path());

    let out = pr_scan(&root, dir.path(), &specs)
        .env("GITHUB_BASE_REF", "release-2.0")
        .output()
        .expect("run rvl");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(1),
        "a base ref we cannot see must fail the run, never pass it: {stderr}"
    );
    assert!(
        stderr.contains("release-2.0") && stderr.contains("not fetched"),
        "the refusal must name the ref and say it is unfetched, not unset: {stderr}"
    );
    assert!(
        stderr.contains("fetch-depth: 0"),
        "and give the fix that actually applies: {stderr}"
    );
}

/// The refusal is scoped to callers who ASKED to be scoped. An unscoped
/// `--incremental` run never claimed a base-relative scope, so a shallow clone
/// must not start failing it.
#[test]
fn an_unreachable_base_ref_does_not_fail_a_run_that_never_asked_for_scoping() {
    let dir = tempfile::tempdir().unwrap();
    let root = pr_checkout_repo(dir.path());
    let specs = empty_specs(dir.path());

    let out = bin()
        .arg("scan")
        .arg(&root)
        .args(["--incremental", "--specs-file"])
        .arg(&specs)
        .env("GITHUB_BASE_REF", "release-2.0")
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("run rvl");
    assert!(
        scan_reached_a_verdict(&out),
        "an unscoped scan is not a base-ref question: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--hook pre-commit` READS THE INDEX and is untouched by the chain. A
/// developer whose shell exports `GITHUB_BASE_REF` (or who works in a repo
/// with `scanner.base_ref` set) must still have their commit judged on what is
/// STAGED — not on everything committed since the branch point, which would
/// block them for their colleagues' work.
#[test]
fn the_pre_commit_hook_is_unaffected_by_a_configured_base_ref() {
    let dir = tempfile::tempdir().unwrap();
    let root = pr_checkout_repo(dir.path());
    let specs = empty_specs(dir.path());
    // A clean staged file: the leak is already COMMITTED on this branch, so a
    // base-relative question would include it and block.
    std::fs::write(root.join("new.py"), "NEW = 3\n").unwrap();
    let out = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["add", "new.py"])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = bin()
        .arg("scan")
        .arg(&root)
        .args([
            "--incremental",
            "--changed-only",
            "--hook",
            "pre-commit",
            "--scan-budget",
            "0",
            "--specs-file",
        ])
        .arg(&specs)
        .env("GITHUB_BASE_REF", "main")
        .env("RVL_BASE_REF", "main")
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .env("RVL_INDEX_DIR", dir.path().join("index"))
        .env("HOME", dir.path().join("home"))
        .output()
        .expect("run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "a pre-commit gate judges the INDEX, not a base range:\n{stdout}\n{stderr}"
    );
    assert!(stderr.contains("staged paths"), "and must say so: {stderr}");
    assert!(
        !stderr.contains("main...HEAD"),
        "the chain must not reach the pre-commit path: {stderr}"
    );
}

/// `--base=` is "not given" and falls through to the next link, exactly as
/// rvl-cli's `TrimSpace`-then-`!= ""` chain does. It must not become a request
/// to diff against a ref named "" (which would error) nor silently disable the
/// scoping.
#[test]
fn an_empty_base_value_falls_through_to_the_next_link() {
    let dir = tempfile::tempdir().unwrap();
    let root = pr_checkout_repo(dir.path());
    let specs = empty_specs(dir.path());

    for empty in [vec!["--base="], vec!["--base", ""]] {
        let out = pr_scan(&root, dir.path(), &specs)
            .env("GITHUB_BASE_REF", "main")
            .args(&empty)
            .output()
            .expect("run rvl");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(
            out.status.code(),
            Some(EXIT_BLOCKED),
            "{empty:?} must fall through to GITHUB_BASE_REF: {stderr}"
        );
        assert!(stderr.contains("GITHUB_BASE_REF"), "{empty:?}: {stderr}");
    }
}

// --- an empty API corpus is a commercial-tier condition ---

/// The empty-corpus warning names the COMMERCIAL tier, so it must never fire
/// on a scan that loaded no such tier. `--specs-file` is the only spec source
/// a test can supply (the signed tiers need a private key this repo does not
/// hold), and an empty dev spec file is exactly what the hook-path suites scan
/// with on purpose: their stderr, their COVERAGE and their exit code must stay
/// as they are.
#[test]
fn an_empty_dev_spec_file_does_not_raise_the_commercial_corpus_warning() {
    let (root, packets, _) = write_runtime_python_fixture("empty-corpus");
    let specs = root.join("empty_specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert_eq!(out.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("0/1 API surfaces resolved"),
        "the one site must abstain as no_spec: {stdout}"
    );
    assert!(
        !stderr.contains("commercial spec cache carries 0 API specs"),
        "no commercial tier was loaded, so the warning must not fire: {stderr}"
    );
    assert!(!stdout.contains("0 API specs"), "{stdout}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The debug-only variable that adds test verifying keys to the pinned keyset.
/// Mirrors `TEST_KEYSET_ENV` in `crates/rvl/src/keyset.rs`.
const TEST_KEYSET_ENV: &str = "RVL_TEST_KEYSET_HEX";

/// Sign a commercial-tier envelope carrying `apis` with a fresh key and
/// install it as the cache under `<root>/cache`. Returns the public half, hex
/// encoded, which is the only thing a scan needs to trust the result.
fn install_signed_commercial_tier(root: &std::path::Path, apis: &str) -> String {
    install_signed_tier_with_judgments(root, apis, None)
}

/// [`install_signed_commercial_tier`], with a `judgments` section in the same
/// signed envelope when `judgments` is set.
fn install_signed_tier_with_judgments(
    root: &std::path::Path,
    apis: &str,
    judgments: Option<&str>,
) -> String {
    use base64::Engine;
    use ed25519_dalek::Signer;

    let signing = ed25519_dalek::SigningKey::from_bytes(&rand::random());
    let key_hex = hex::encode(signing.verifying_key().to_bytes());
    let keyset = rvl_cache::Keyset::from_hex(&[key_hex.as_str()]).unwrap();
    let bytes = format!(
        r#"{{"schema":1,"content_version":"{}.1","specs":{{"apis":{apis},"configs":[]}}{}}}"#,
        rvl_cache::today_utc(),
        judgments.map_or(String::new(), |j| format!(r#","judgments":{j}"#)),
    )
    .into_bytes();
    let sig = base64::engine::general_purpose::STANDARD.encode(signing.sign(&bytes).to_bytes());
    let store = rvl_cache::CacheStore::open(&root.join("cache")).unwrap();
    let outcome = store.install(&bytes, &sig, &keyset);
    assert!(
        matches!(outcome, rvl_cache::SyncOutcome::Installed { .. }),
        "the test envelope must install: {outcome:?}"
    );
    key_hex
}

/// Scan the runtime Python fixture on the SIGNED cache (no `--specs-file`),
/// trusting `key_hex` through the debug-only seam. With an API key, which the
/// commercial tier needs to load.
fn scan_on_the_signed_cache(
    root: &std::path::Path,
    packets: &std::path::Path,
    key_hex: &str,
) -> std::process::Output {
    bin()
        .args(["scan", "--retrieved"])
        .arg(packets)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .env("HOME", root.join("home"))
        .env("RVL_API_KEY", "pk_cli_test")
        .env(TEST_KEYSET_ENV, key_hex)
        .output()
        .expect("failed to run rvl")
}

/// The positive half, end to end: a commercial tier that verifies
/// and carries `apis: []` is the 2026-08-19 artifact. `commercial_loaded`
/// reaches `Coverage.empty_api_corpus` through the `ResolvedScan` tuple, and
/// until this test only the compiler checked that wiring.
#[cfg(debug_assertions)]
#[test]
fn a_signed_empty_commercial_tier_warns_on_stderr_and_in_coverage() {
    let (root, packets, _) = write_runtime_python_fixture("signed-empty-corpus");
    let key_hex = install_signed_commercial_tier(&root, "[]");
    let out = scan_on_the_signed_cache(&root, &packets, &key_hex);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert_eq!(
        out.status.code(),
        Some(0),
        "the warning is advisory, the exit code is unchanged:\n{stdout}\n{stderr}"
    );
    assert!(
        stderr.contains("warning: the commercial spec cache carries 0 API specs"),
        "{stderr}"
    );
    assert!(
        stdout.contains("0/1 API surfaces resolved"),
        "the one site must abstain as no_spec: {stdout}"
    );
    assert!(
        stdout.contains("0 API specs in the commercial spec cache"),
        "COVERAGE must name the empty corpus: {stdout}"
    );
    assert!(
        stderr.contains(TEST_KEYSET_ENV),
        "a widened keyset is never quiet: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The contrast: the same signed path with a populated tier says nothing, so
/// the warning above comes from the empty corpus and not from the seam.
#[cfg(debug_assertions)]
#[test]
fn a_signed_populated_commercial_tier_does_not_warn() {
    let (root, packets, _) = write_runtime_python_fixture("signed-populated-corpus");
    let key_hex = install_signed_commercial_tier(
        &root,
        r#"[{"type":"requests","method":"get","site_count":1,"blocking":"yes","bounded_by":["call_arg"],"confidence":0.95,"rationale":"requests defaults to no timeout"}]"#,
    );
    let out = scan_on_the_signed_cache(&root, &packets, &key_hex);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert_eq!(out.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(stdout.contains("1/1 API surfaces resolved"), "{stdout}");
    assert!(!stderr.contains("0 API specs"), "{stderr}");
    assert!(!stdout.contains("0 API specs"), "{stdout}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The `requests.get` spec, for a signed tier on which the fixture violates.
const REQUESTS_GET_API: &str = r#"[{"type":"requests","method":"get","site_count":1,"blocking":"yes","bounded_by":["call_arg"],"confidence":0.95,"rationale":"requests defaults to no timeout"}]"#;

/// Scan the runtime fixture on a signed tier whose one judgment is
/// `judgment`, then explain the finding. Returns the exit code, the `--out`
/// finding and the explain text.
fn scan_and_explain_signed_judgment(
    tag: &str,
    judgment: serde_json::Value,
) -> (Option<i32>, serde_json::Value, String) {
    let (root, packets, _) = write_runtime_python_fixture(tag);
    let judgments = serde_json::json!([judgment]).to_string();
    let key_hex = install_signed_tier_with_judgments(&root, REQUESTS_GET_API, Some(&judgments));
    let out_path = root.join("findings.json");
    let env = |c: &mut Command| {
        c.env("RVL_CACHE_DIR", root.join("cache"))
            .env("HOME", root.join("home"))
            .env("RVL_API_KEY", "pk_cli_test")
            .env(TEST_KEYSET_ENV, &key_hex);
    };
    let mut scan = bin();
    scan.args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--out")
        .arg(&out_path);
    env(&mut scan);
    let out = scan.output().expect("failed to run rvl");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let finding = out_finding(&doc, "RC-019").clone();

    let mut explain = bin();
    explain.args(["explain", finding["id"].as_str().unwrap()]);
    env(&mut explain);
    let ex = explain.output().expect("failed to run rvl");
    let explained = String::from_utf8_lossy(&ex.stdout).into_owned();
    assert!(ex.status.success(), "explain failed: {explained}");
    let _ = std::fs::remove_dir_all(&root);
    (out.status.code(), finding, explained)
}

fn requests_get_judgment() -> serde_json::Value {
    serde_json::from_str::<serde_json::Value>(RELIABILITY_SEED).unwrap()[0].clone()
}

/// Judgment provenance rides from the signed artifact through triage to
/// `explain` and the `--out` row, and changes nothing that grades: the same
/// judgment without it gives the same exit, severity and base severity.
#[cfg(debug_assertions)]
#[test]
fn judgment_provenance_rides_from_the_signed_artifact_to_explain() {
    let mut with = requests_get_judgment();
    with["source_kind"] = "incident".into();
    with["source_refs"] = serde_json::json!(["s3-us-east-1-2017", "gh-2018-10-21"]);
    with["source_note"] = "a hung dependency call held every worker".into();
    let (code, row, explained) = scan_and_explain_signed_judgment("provenance-with", with);

    assert!(
        explained.contains(
            "  authored from: incident s3-us-east-1-2017, gh-2018-10-21\n    \
             a hung dependency call held every worker\n"
        ),
        "{explained}"
    );
    assert_eq!(row["source_kind"], "incident", "{row}");
    assert_eq!(
        row["source_refs"],
        serde_json::json!(["s3-us-east-1-2017", "gh-2018-10-21"])
    );
    assert_eq!(
        row["source_note"],
        "a hung dependency call held every worker"
    );

    let (bare_code, bare_row, bare_explained) =
        scan_and_explain_signed_judgment("provenance-without", requests_get_judgment());
    assert!(
        !bare_explained.contains("authored from"),
        "{bare_explained}"
    );
    for key in ["source_kind", "source_refs", "source_note"] {
        assert!(bare_row.get(key).is_none(), "{key} absent: {bare_row}");
    }

    assert_eq!(code, Some(EXIT_BLOCKED));
    assert_eq!(code, bare_code, "provenance never decides the exit");
    for key in ["severity", "base_severity", "control", "fix", "class"] {
        assert_eq!(row[key], bare_row[key], "{key}");
    }
}

/// A key outside the keyset is still refused: the seam adds named keys, it
/// does not turn verification off.
#[cfg(debug_assertions)]
#[test]
fn the_test_keyset_does_not_trust_a_tier_signed_by_another_key() {
    let (root, packets, _) = write_runtime_python_fixture("signed-other-key");
    install_signed_commercial_tier(&root, "[]");
    let other = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&rand::random())
            .verifying_key()
            .to_bytes(),
    );
    let out = scan_on_the_signed_cache(&root, &packets, &other);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("no spec cache tier loadable"), "{stderr}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Sign `specs` (a synthetic `SpecFile` body) as an envelope of version
/// `version` with `signing`, and install it in the store at `dir`.
fn install_signed_specs(
    dir: &std::path::Path,
    signing: &ed25519_dalek::SigningKey,
    version: &str,
    specs: &str,
) {
    use base64::Engine;
    use ed25519_dalek::Signer;

    let key_hex = hex::encode(signing.verifying_key().to_bytes());
    let keyset = rvl_cache::Keyset::from_hex(&[key_hex.as_str()]).unwrap();
    let bytes =
        format!(r#"{{"schema":1,"content_version":"{version}","specs":{specs}}}"#).into_bytes();
    let sig = base64::engine::general_purpose::STANDARD.encode(signing.sign(&bytes).to_bytes());
    let store = rvl_cache::CacheStore::open(dir).unwrap();
    let outcome = store.install(&bytes, &sig, &keyset);
    assert!(
        matches!(outcome, rvl_cache::SyncOutcome::Installed { .. }),
        "the test envelope must install: {outcome:?}"
    );
}

/// WITHOUT A KEY, NOTHING COMMERCIAL LOADS. The cache holds what an earlier
/// keyed install left: a commercial tier (`current/` and `last-good/`) whose
/// one API spec would resolve the fixture's site, and a decision model the
/// repository turned on. The model is unreadable bytes, so reading it at all
/// would surface a manifest error. A keyless scan loads the OSS tier alone,
/// says on stderr what it did not load, and leaves the files on disk for the
/// day the key comes back. The same cache with a key loads both.
#[cfg(debug_assertions)]
#[test]
fn a_keyless_scan_loads_only_the_oss_tier_and_no_cached_model() {
    let (root, packets, _) = write_runtime_python_fixture("keyless-skips-commercial");
    let cache = root.join("cache");
    let signing = ed25519_dalek::SigningKey::from_bytes(&rand::random());
    let key_hex = hex::encode(signing.verifying_key().to_bytes());
    let today = rvl_cache::today_utc();
    let commercial_version = format!("{today}.commercial");
    let oss_version = format!("{today}.oss");
    // Installed twice, so the first artifact rotates into last-good/.
    for version in [format!("{today}.previous"), commercial_version.clone()] {
        install_signed_specs(
            &cache,
            &signing,
            &version,
            &format!(r#"{{"apis":{REQUESTS_GET_API},"configs":[]}}"#),
        );
    }
    install_signed_specs(
        &cache.join("oss"),
        &signing,
        &oss_version,
        r#"{"apis":[],"configs":[]}"#,
    );
    let model = cache.join("model/current");
    std::fs::create_dir_all(&model).unwrap();
    std::fs::write(model.join("manifest.json"), "not a manifest").unwrap();
    std::fs::write(model.join("manifest.json.sig"), "not a signature").unwrap();
    std::fs::write(
        root.join(".revelara.yaml"),
        "scanner:\n  decision_model: on\n",
    )
    .unwrap();
    let home = root.join("home");
    std::fs::create_dir_all(home.join(".revelara")).unwrap();
    // A config file with no key: the scan must not find one anywhere.
    std::fs::write(
        home.join(".revelara/config.yaml"),
        "api_url: http://127.0.0.1:9\n",
    )
    .unwrap();
    let on_disk = |dir: &std::path::Path| {
        ["current", "last-good"]
            .iter()
            .all(|slot| dir.join(slot).join("specs.json").is_file())
    };
    assert!(on_disk(&cache), "the fixture needs both commercial slots");
    let scan = |key: Option<&str>| {
        let mut c = bin();
        c.args(["scan", "--retrieved"])
            .arg(&packets)
            .current_dir(&root)
            .env("RVL_CACHE_DIR", &cache)
            .env("HOME", &home)
            .env(TEST_KEYSET_ENV, &key_hex)
            .env_remove("RVL_API_KEY")
            .env_remove("RVL_CONTEXT");
        if let Some(k) = key {
            c.env("RVL_API_KEY", k);
        }
        let out = c.output().expect("failed to run rvl");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    let (code, stdout, stderr) = scan(None);
    assert!(
        matches!(code, Some(0) | Some(EXIT_BLOCKED)),
        "{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains(&format!("oss tier {oss_version}")),
        "{stdout}"
    );
    assert!(!stdout.contains(&commercial_version), "{stdout}");
    assert!(
        stdout.contains("0/1 API surfaces resolved"),
        "the commercial API spec must not judge the site: {stdout}"
    );
    assert!(
        stderr.contains("no API key: the commercial spec tier and its judgments were not loaded"),
        "stderr must name the tier it skipped: {stderr}"
    );
    assert!(
        stderr.contains("no API key: the decision model was not loaded"),
        "stderr must name the model it skipped: {stderr}"
    );
    assert!(
        !stdout.contains("manifest") && !stderr.contains("manifest"),
        "the cached model must not be read:\n{stdout}\n{stderr}"
    );
    assert!(on_disk(&cache), "the commercial tier stays on disk");
    assert!(
        model.join("manifest.json").is_file(),
        "the model stays on disk"
    );

    let (code, stdout, stderr) = scan(Some("pk_cli_test"));
    assert!(
        matches!(code, Some(0) | Some(EXIT_BLOCKED)),
        "{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains(&format!("spec cache {commercial_version}")),
        "{stdout}"
    );
    assert!(stdout.contains("1/1 API surfaces resolved"), "{stdout}");
    assert!(
        stdout.contains("the cached model manifest does not verify"),
        "with a key the cached model is read: {stdout}"
    );
    assert!(!stderr.contains("no API key"), "{stderr}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The version a header line `<label> <version> (...)` prints, when the
/// header has that line.
fn header_version<'a>(stdout: &'a str, label: &str) -> Option<&'a str> {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix(label)?.strip_prefix(' '))
        .and_then(|rest| rest.split_whitespace().next())
}

/// `--out` names the rules the scan used, with the values the header prints:
/// the open tier alone without a key, both tiers with one.
#[cfg(debug_assertions)]
#[test]
fn the_out_document_names_the_rules_versions_the_header_prints() {
    let (root, packets, _) = write_runtime_python_fixture("out-rules-versions");
    let cache = root.join("cache");
    let signing = ed25519_dalek::SigningKey::from_bytes(&rand::random());
    let key_hex = hex::encode(signing.verifying_key().to_bytes());
    let today = rvl_cache::today_utc();
    install_signed_specs(
        &cache,
        &signing,
        &format!("{today}.keyed-rules-7"),
        &format!(r#"{{"apis":{REQUESTS_GET_API},"configs":[]}}"#),
    );
    install_signed_specs(
        &cache.join("oss"),
        &signing,
        &format!("{today}.open-rules-3"),
        r#"{"apis":[],"configs":[]}"#,
    );
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let scan = |key: Option<&str>| {
        let out_path = root.join("scan.json");
        let mut c = bin();
        c.args(["scan", "--retrieved"])
            .arg(&packets)
            .arg("--out")
            .arg(&out_path)
            .current_dir(&root)
            .env("RVL_CACHE_DIR", &cache)
            .env("HOME", &home)
            .env(TEST_KEYSET_ENV, &key_hex)
            .env_remove("RVL_API_KEY")
            .env_remove("RVL_CONTEXT");
        if let Some(k) = key {
            c.env("RVL_API_KEY", k);
        }
        let out = c.output().expect("failed to run rvl");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            matches!(out.status.code(), Some(0) | Some(EXIT_BLOCKED)),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        (stdout, doc)
    };

    let (stdout, doc) = scan(None);
    let oss = header_version(&stdout, "oss tier").expect("the header names the oss tier");
    assert_eq!(oss, format!("{today}.open-rules-3"));
    assert_eq!(doc["rules"]["oss_tier"], oss, "{}", doc["rules"]);
    assert!(header_version(&stdout, "spec cache").is_none(), "{stdout}");
    assert!(doc["rules"].get("spec_cache").is_none(), "{}", doc["rules"]);
    assert_eq!(doc["rules"]["override"], false);

    let (stdout, doc) = scan(Some("pk_cli_test"));
    let oss = header_version(&stdout, "oss tier").expect("the header names the oss tier");
    let keyed = header_version(&stdout, "spec cache").expect("the header names the spec cache");
    assert_eq!(keyed, format!("{today}.keyed-rules-7"));
    assert_eq!(doc["rules"]["oss_tier"], oss, "{}", doc["rules"]);
    assert_eq!(doc["rules"]["spec_cache"], keyed, "{}", doc["rules"]);
    assert_eq!(doc["rules"]["override"], false);
    let _ = std::fs::remove_dir_all(&root);
}

/// A scan on `--specs-file` says so in `--out`, and names no tier: it loaded
/// none.
#[test]
fn a_specs_file_scan_marks_its_out_document_as_an_override() {
    let (root, packets, specs) = write_runtime_python_fixture("out-rules-override");
    let out_path = root.join("scan.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .env("HOME", root.join("home"))
        .output()
        .expect("failed to run rvl");
    assert!(
        matches!(out.status.code(), Some(0) | Some(EXIT_BLOCKED)),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(doc["rules"], serde_json::json!({ "override": true }));
    let _ = std::fs::remove_dir_all(&root);
}

/// THE RELEASE BINARY HAS NO KEYSET OVERRIDE. Runs under `cargo test
/// --release` only: the variable is not read, so a tier signed by a key
/// outside the pinned keyset does not load whatever the environment says.
#[cfg(not(debug_assertions))]
#[test]
fn a_release_build_ignores_the_test_keyset_variable() {
    let (root, packets, _) = write_runtime_python_fixture("release-ignores-keyset");
    let key_hex = install_signed_commercial_tier(&root, "[]");
    let out = scan_on_the_signed_cache(&root, &packets, &key_hex);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("no spec cache tier loadable"), "{stderr}");
    assert!(!stderr.contains(TEST_KEYSET_ENV), "{stderr}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The seam is gated on `debug_assertions`, so a profile that turns them on
/// for a shipped build would ship the override. No profile may set the key.
#[test]
fn no_cargo_profile_turns_debug_assertions_on() {
    for rel in ["../../Cargo.toml", "Cargo.toml"] {
        let path = manifest_dir().join(rel);
        let text = std::fs::read_to_string(&path).unwrap();
        let offenders: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("debug-assertions"))
            .collect();
        assert!(offenders.is_empty(), "{}: {offenders:?}", path.display());
    }
}

// --- node helper heap limit ---

/// Scan a one-file TypeScript tree with `script` standing in for tsindex, and
/// return everything rvl printed. `None` when `node` is absent.
fn scan_with_fake_tsindex(script: &str, heap_mb: &str) -> Option<String> {
    if Command::new("node").arg("--version").output().is_err() {
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("index.ts"), "export const x = 1;\n").unwrap();
    let helper = dir.path().join("tsindex.js");
    std::fs::write(&helper, script).unwrap();
    let out = bin()
        .arg("scan")
        .arg(&repo)
        .arg("--specs-file")
        .arg(g4_seed_specs())
        .env("RVL_TSINDEX", &helper)
        .env("RVL_NODE_MAX_OLD_SPACE_MB", heap_mb)
        .env_remove("NODE_OPTIONS")
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    Some(format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ))
}

/// The limit must reach `node` itself, ahead of the script: V8 reads it at
/// startup, so a flag placed after `tsindex.js` would be a helper argument and
/// change nothing. The fake helper reports the flags node actually parsed.
#[test]
fn node_helper_runs_with_a_raised_heap_limit() {
    let script = "process.stderr.write('execArgv=' + process.execArgv.join(' ') + '\\n');\n\
                  process.exit(1);\n";
    let Some(text) = scan_with_fake_tsindex(script, "777") else {
        rvl_testgate::skip("node_helper_runs_with_a_raised_heap_limit", "no node");
        return;
    };
    assert!(
        text.contains("execArgv=--max-old-space-size=777"),
        "node must be started with the heap limit: {text}"
    );
}

/// A REAL V8 heap exhaustion, not a simulated exit code: the helper allocates
/// until node aborts under a 32 MB limit. The scan must say what happened and
/// which variable moves the ceiling, because "signal: 6" names neither.
#[test]
fn node_helper_heap_exhaustion_names_the_limit_and_the_override() {
    let script = "const hold = [];\n\
                  for (;;) hold.push(new Array(1e5).fill(hold.length));\n";
    let Some(text) = scan_with_fake_tsindex(script, "32") else {
        rvl_testgate::skip(
            "node_helper_heap_exhaustion_names_the_limit_and_the_override",
            "no node",
        );
        return;
    };
    assert!(
        text.contains("RVL_NODE_MAX_OLD_SPACE_MB") && text.contains("32 MB"),
        "a heap OOM must name the limit and the override: {text}"
    );
}

// --- `--oss-only`: load the OSS tier alone ---
//
// The layering itself is proven on signed stores in rvl-cache's tests; a CLI
// test cannot install a tier (the pinned keyset has no private half here), so
// these cover the flag's surface: it parses on `scan` and `report`, it names
// the tier it needs, and it refuses the dev overrides that bypass the tiers.

#[test]
fn oss_only_scan_names_the_oss_tier_when_it_is_not_installed() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, _) = write_scan_fixtures(dir.path());
    let out = bin()
        .args(["scan", "--oss-only", "--retrieved"])
        .arg(&packets)
        .env("RVL_CACHE_DIR", dir.path().join("empty-cache"))
        .output()
        .expect("failed to run rvl");
    assert_eq!(
        out.status.code(),
        Some(1),
        "an unloadable tier fails closed"
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--oss-only") && stderr.contains("OSS tier") && stderr.contains("rvl sync"),
        "error must name the flag, the tier and the fix: {stderr}"
    );
}

#[test]
fn oss_only_report_names_the_oss_tier_when_it_is_not_installed() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, _) = write_scan_fixtures(dir.path());
    let out = bin()
        .args(["report", "--oss-only", "--retrieved"])
        .arg(&packets)
        .env("RVL_CACHE_DIR", dir.path().join("empty-cache"))
        .output()
        .expect("failed to run rvl");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--oss-only") && stderr.contains("OSS tier"),
        "error must name the flag and the tier: {stderr}"
    );
}

#[test]
fn oss_only_refuses_the_dev_overrides_that_bypass_the_tiers() {
    let dir = tempfile::tempdir().unwrap();
    let (packets, specs) = write_scan_fixtures(dir.path());
    for (cmd, flag) in [
        ("scan", "--specs-file"),
        ("scan", "--judgments"),
        ("report", "--specs-file"),
    ] {
        let out = bin()
            .args([cmd, "--oss-only", "--retrieved"])
            .arg(&packets)
            .arg(flag)
            .arg(&specs)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl");
        assert_eq!(
            out.status.code(),
            Some(2),
            "{cmd} --oss-only {flag} must be a usage error"
        );
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("--oss-only") && stderr.contains(flag),
            "usage error must name both flags: {stderr}"
        );
    }
}

// --- causal factor lookup ---

/// An empty description is a usage error. It is decided before the
/// credentials are read, so the exit code is 2 with no login and no server.
#[test]
fn factor_lookup_with_an_empty_description_exits_2() {
    let home = tempfile::tempdir().unwrap();
    for description in ["", "  "] {
        let out = bin()
            .args(["factor", "lookup", description])
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path())
            .env_remove("RVL_API_KEY")
            .output()
            .expect("failed to run rvl");
        assert_eq!(out.status.code(), Some(2), "{description:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("the description is empty"), "{stderr}");
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn no_scan_output_carries_a_literal_credential() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "hunter2s3cr3t";
    let db = dir.path().join("app/db.py");
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    let source = format!(
        "import psycopg2\n\ndef f():\n    psycopg2.connect(\"postgresql://u:{secret}@db/app\", password='{secret}')\n"
    );
    std::fs::write(&db, &source).unwrap();
    let packet = serde_json::json!({
        "snapshot_id": "fixture",
        "file_path": db.to_str().unwrap(),
        "line_number": 4,
        "func": "connect",
        "client_type": "psycopg2",
        "lang": "python",
        "snippet": source.lines().nth(3).unwrap().trim(),
        "enclosing_function_body": source,
        "const_args": [
            {"index": 0, "value": format!("\"postgresql://u:{secret}@db/app\""), "how": "literal"},
            {"index": 1, "name": "password", "value": format!("'{secret}'"), "how": "literal"}
        ]
    });
    let packets = dir.path().join("retrieved.jsonl");
    std::fs::write(&packets, format!("{packet}\n")).unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
    let out_path = dir.path().join("scan.json");
    let run = |args: &[&str]| {
        let out = bin()
            .args(args)
            .arg("--retrieved")
            .arg(&packets)
            .arg("--specs-file")
            .arg(&specs)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .output()
            .expect("failed to run rvl");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    let printed = [
        run(&["scan", "--out", out_path.to_str().unwrap()]),
        run(&["scan", "--format", "json"]),
        run(&["report", "--json"]),
        run(&["report", "--queue", "--json"]),
    ];
    let doc = std::fs::read_to_string(&out_path).unwrap();
    for text in printed.iter().chain([&doc]) {
        assert!(!text.contains(secret), "a credential was written: {text}");
    }
}

/// A repository whose connection URL passwords sit only in documentation and
/// in URLs to the developer's own machine passes, with each one listed as
/// advisory. A runtime setting with the same password to a remote host
/// blocks, and its row shows that runtime site.
#[test]
fn url_passwords_in_documentation_and_for_the_local_machine_are_advisory() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    for sub in ["handbook/guides", "larkspur"] {
        std::fs::create_dir_all(repo.join(sub)).unwrap();
    }
    // Assembled so no credential-shaped URL sits whole in this source.
    let url = |host: &str| {
        [
            "postgres://",
            "ledger:",
            "Larkspur2024",
            "@",
            host,
            ":5432/ledger",
        ]
        .concat()
    };
    std::fs::write(
        repo.join("handbook/guides/backups.md"),
        format!("# Backups\n\n```\npg_dump {}\n```\n", url("db")),
    )
    .unwrap();
    std::fs::write(
        repo.join("larkspur/local.env"),
        format!("DATABASE_URL={}\n", url("localhost")),
    )
    .unwrap();
    std::fs::write(
        repo.join("larkspur/db.py"),
        format!("# for a local run: {}\nTIMEOUT = 5\n", url("127.0.0.1")),
    )
    .unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(&specs, r#"{"apis":[],"configs":[]}"#).unwrap();
    let out_path = dir.path().join("out.json");
    let scan = || {
        let out = bin()
            .arg("scan")
            .arg(&repo)
            .arg("--specs-file")
            .arg(&specs)
            .arg("--out")
            .arg(&out_path)
            .env("RVL_CACHE_DIR", dir.path().join("cache"))
            .env("HOME", dir.path().join("home"))
            .output()
            .expect("failed to run rvl");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(!stdout.contains("Larkspur2024"), "{stdout}");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        let rows: Vec<serde_json::Value> = doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["class"] == "secret.dsn_password")
            .cloned()
            .collect();
        (out.status.code(), stdout, rows)
    };

    let (code, stdout, rows) = scan();
    assert_eq!(code, Some(0), "{stdout}");
    assert!(!rows.is_empty(), "{stdout}");
    for row in &rows {
        assert_eq!(row["severity"], "advisory", "{rows:#?}");
    }
    let sites: u64 = rows.iter().filter_map(|r| r["site_count"].as_u64()).sum();
    assert_eq!(sites, 3, "{rows:#?}");

    std::fs::write(
        repo.join("larkspur/settings.py"),
        format!("LEDGER_URL = \"{}\"\n", url("db.larkspur.internal")),
    )
    .unwrap();
    let (code, stdout, rows) = scan();
    assert_eq!(code, Some(EXIT_BLOCKED), "{stdout}");
    let blocking: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|r| r["severity"] == "blocking")
        .collect();
    assert_eq!(blocking.len(), 1, "{rows:#?}");
    assert_eq!(blocking[0]["site"], "larkspur/settings.py:1", "{rows:#?}");
}

/// A keyless `status` lists the OSS tier a scan would load and says the
/// commercial tier on disk is not loaded, naming no version of it, then
/// fails on the missing credentials exactly as before.
#[cfg(debug_assertions)]
#[test]
fn a_keyless_status_shows_the_oss_tier_and_not_the_commercial_one() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let signing = ed25519_dalek::SigningKey::from_bytes(&rand::random());
    let key_hex = hex::encode(signing.verifying_key().to_bytes());
    let today = rvl_cache::today_utc();
    let oss_version = format!("{today}.oss");
    let commercial_version = format!("{today}.commercial");
    let empty = r#"{"apis":[],"configs":[]}"#;
    install_signed_specs(&cache, &signing, &commercial_version, empty);
    install_signed_specs(&cache.join("oss"), &signing, &oss_version, empty);

    let out = bin()
        .arg("status")
        .env("RVL_CACHE_DIR", &cache)
        .env("HOME", dir.path().join("home"))
        .env(TEST_KEYSET_ENV, &key_hex)
        .env_remove("RVL_API_KEY")
        .env_remove("RVL_CONTEXT")
        .output()
        .expect("failed to run rvl");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert_eq!(out.status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(stderr.contains("Not configured"), "{stderr}");
    assert!(stdout.starts_with("Specs:\n"), "{stdout}");
    assert!(
        stdout.contains(&format!("  oss tier {oss_version} (schema 1, Current)\n")),
        "{stdout}"
    );
    assert!(
        stdout.contains("  spec cache: not loaded (no API key)\n"),
        "{stdout}"
    );
    assert!(!stdout.contains(&commercial_version), "{stdout}");
    assert!(!stderr.contains(&commercial_version), "{stderr}");
}

/// A repository whose `uv.lock` locks example-http at `version`, with one
/// call of a client whose default the specs measured at example-http 2.4.1,
/// scanned end to end. Answers the call's verdict and reason, and the report.
fn scan_with_locked_default(version: &str) -> (String, String, String) {
    scan_with_locked_default_in(version, None)
}

/// [`scan_with_locked_default`] in a repository whose `.revelara.yaml` is
/// `revelara_yaml`, when one is given.
fn scan_with_locked_default_in(
    version: &str,
    revelara_yaml: Option<&str>,
) -> (String, String, String) {
    let dir = tempfile::tempdir().unwrap();
    if let Some(yaml) = revelara_yaml {
        std::fs::write(dir.path().join(".revelara.yaml"), yaml).unwrap();
    }
    let app = dir.path().join("app");
    std::fs::create_dir_all(&app).unwrap();
    let client_py = app.join("client.py");
    std::fs::write(
        &client_py,
        "import example_http\n\n\ndef fetch(s, url):\n    return s.get(url)\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("uv.lock"),
        format!("[[package]]\nname = \"example-http\"\nversion = \"{version}\"\n"),
    )
    .unwrap();
    let packets = dir.path().join("retrieved.jsonl");
    std::fs::write(
        &packets,
        format!(
            "{{\"snapshot_id\":\"fixture\",\"file_path\":{p:?},\"line_number\":5,\"func\":\"get\",\
             \"client_type\":\"example_http.Session\",\"snippet\":\"s.get(url)\",\"lang\":\"python\"}}\n",
            p = client_py.to_str().unwrap(),
        ),
    )
    .unwrap();
    let specs = dir.path().join("specs.json");
    std::fs::write(
        &specs,
        r#"{"apis":[{"type":"example_http.Session","method":"get","blocking":"yes",
             "bounded_by":["call_arg"],"confidence":0.9,
             "default_bounds":[{"package":"example-http","version":"2.4.1",
                                "kind":"seconds","seconds":30}]}],
           "configs":[]}"#,
    )
    .unwrap();
    let out_path = dir.path().join("findings.json");
    let out = bin()
        .arg("scan")
        .arg(dir.path())
        .arg("--retrieved")
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .arg("--out")
        .arg(&out_path)
        .env("RVL_CACHE_DIR", dir.path().join("cache"))
        .output()
        .expect("failed to run rvl");
    assert!(
        scan_reached_a_verdict(&out),
        "scan errored: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    let rows = verdicts_for(doc["sites"].as_array().unwrap(), "client.py:5");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (verdict, reason) = rows.into_iter().next().unwrap();
    (verdict, reason, String::from_utf8(out.stdout).unwrap())
}

#[test]
fn a_call_the_library_bounds_by_default_at_the_locked_version_is_bounded() {
    let (verdict, reason, _) = scan_with_locked_default("2.4.1");
    assert_eq!(verdict, "satisfies", "{reason}");
    assert_eq!(
        reason,
        "library default bounds the call (30s at example-http 2.4.1)"
    );

    let (verdict, reason, report) = scan_with_locked_default("2.5.0");
    assert_eq!(verdict, "violates", "{reason}");
    assert_eq!(reason, "no bound anywhere and the search was complete");
    assert!(
        report.contains("not measured for this version (example-http 2.5.0)"),
        "{report}"
    );
}

#[test]
fn a_library_default_over_the_user_limit_does_not_bound_the_call() {
    let (verdict, reason, _) =
        scan_with_locked_default_in("2.4.1", Some("scanner:\n  library_default_limit: 10\n"));
    assert_eq!(verdict, "violates", "{reason}");
    assert_eq!(
        reason,
        "library default exceeds the limit (30s at example-http 2.4.1; limit 10s)"
    );
}
